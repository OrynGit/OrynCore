// 协议握手与 UDP 包装参考 enfein/mieru apis/internal/handshake.go、apis/common/{packet_over_stream,udp_associate}.go
// @ a366b4a2d08a42178704f3126d71f82a27e014a5；Copyright (C) 2025 mieru authors.
// Modified for Oryn: 适配 Flow 出站与 Rust 有界生命周期。
// SPDX-License-Identifier: GPL-3.0-or-later
mod carrier;
#[cfg(test)]
mod key_lifecycle_tests;
pub(crate) mod pattern;
mod session;
#[cfg(test)]
#[path = "session_budget_tests.rs"]
mod session_budget_tests;
pub(crate) mod wire;
use crate::{BoxStream, Dialer, FrameReader, FrameWriter, Outbound, PacketConn, Resolver, SessionControl};
use async_trait::async_trait;
use bytes::Buf;
use carrier::Carrier;
use oryn_config::{MieruSpec, TargetAddr};
use oryn_protocol::socks5;
use oryn_udp::DatagramFactory;
use std::time::Duration;
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf},
    sync::{Mutex as AsyncMutex, Semaphore},
};

/// 满载时新连接在会话名额上排队的最长时间；外层 `with_timeout`（10 s）之内。
const SESSION_QUEUE: Duration = Duration::from_secs(2);

struct State {
    pool: Mutex<Vec<PooledCarrier>>,
    generation: AtomicU64,
    sleeping: AtomicBool,
}
impl State {
    fn reset(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let mut pool = self.pool.lock().unwrap();
        for c in pool.drain(..) {
            c.carrier.stop.cancel();
        }
    }
}
impl SessionControl for State {
    fn on_network_changed(&self) {
        self.reset();
    }
    fn on_sleep(&self) {
        self.sleeping.store(true, Ordering::SeqCst);
        self.reset();
    }
    fn on_wake(&self) {
        self.sleeping.store(false, Ordering::SeqCst);
    }
}
pub struct MieruOutbound {
    tag: String,
    spec: MieruSpec,
    dialer: Arc<dyn Dialer>,
    resolver: Arc<dyn Resolver>,
    target_resolver: Arc<dyn Resolver>,
    datagrams: Arc<dyn DatagramFactory>,
    /// 正在建立、尚未进池的载体数。
    connecting: AtomicUsize,
    state: Arc<State>,
    slots: Arc<Semaphore>,
    /// 载体池上限：与会话预算同值（载体按需扩展，官方实现无上限）。
    carrier_limit: usize,
}
struct PooledCarrier {
    carrier: Arc<Carrier>,
    key_time: u64,
}
impl PooledCarrier {
    fn accepts_open(&self, now: u64) -> bool {
        // 官方 v3.38.0 发现阶段尝试前/当前/后 rounded 120 秒槽。
        // 旧 UDP 即使本地还有会话，也不保证 OPEN 到达时服务端仍有旧会话；
        // 因而只让它排空，不再接纳新会话。TCP 首次发现后始终固定 key。
        !self.carrier.packet
            || (self.key_time.saturating_add(60) / 120).abs_diff(now.saturating_add(60) / 120) <= 1
    }

    fn retain(&self, now: u64) -> bool {
        if !self.accepts_open(now) && self.carrier.sessions.lock().unwrap().is_empty() {
            self.carrier.stop.cancel();
        }
        !self.carrier.stop.is_cancelled()
    }
}

/// 「正在建立的载体」计数；丢弃即减一。
struct ConnectingGuard<'a>(&'a AtomicUsize);

impl<'a> ConnectingGuard<'a> {
    fn new(count: &'a AtomicUsize) -> Self {
        count.fetch_add(1, Ordering::AcqRel);
        Self(count)
    }
}

impl Drop for ConnectingGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl MieruOutbound {
    pub fn new(
        tag: String,
        spec: MieruSpec,
        dialer: Arc<dyn Dialer>,
        resolver: Arc<dyn Resolver>,
        target_resolver: Arc<dyn Resolver>,
        datagrams: Arc<dyn DatagramFactory>,
        sessions: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            tag,
            spec,
            dialer,
            resolver,
            target_resolver,
            datagrams,
            connecting: AtomicUsize::new(0),
            state: Arc::new(State {
                pool: Mutex::new(Vec::new()),
                generation: AtomicU64::new(0),
                sleeping: AtomicBool::new(false),
            }),
            slots: Arc::new(Semaphore::new(sessions.max(1))),
            carrier_limit: sessions.max(1),
        })
    }
    async fn connect(&self, target: &TargetAddr, udp: bool) -> io::Result<BoxStream> {
        crate::with_timeout(
            async {
                // 满载时短暂排队而不是立即拒绝：浏览器式突发的连接多为短命，
                // 槽位毫秒级释放（应用关流即归还），排队把硬失败变成小延迟，
                // 对齐官方「从不拒绝」的失败形态（issue #5）。
                let permit =
                    match tokio::time::timeout(SESSION_QUEUE, self.slots.clone().acquire_owned())
                        .await
                    {
                        // 信号量从不关闭，Closed 分支同样按限额拒绝处理。
                        Ok(Ok(permit)) => permit,
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::WouldBlock,
                                "Mieru active session limit reached",
                            ))
                        }
                    };
                let mut request = vec![5, if udp { 3 } else { 1 }, 0];
                socks5::encode_addr(target, &mut request)?;
                let existing = {
                    let mut pool = self.state.pool.lock().unwrap();
                    if self.state.sleeping.load(Ordering::SeqCst) {
                        return Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "Mieru is sleeping",
                        ));
                    }
                    let now = wire::now();
                    pool.retain(|c| c.retain(now));
                    if let Some(c) = pool.iter().find(|c| {
                        c.accepts_open(now)
                            && c.carrier.sessions.lock().unwrap().len() < self.spec.multiplexing
                    }) {
                        Ok(Some(c.carrier.clone()))
                    } else if pool.len() + self.connecting.load(Ordering::Acquire)
                        >= self.carrier_limit
                    {
                        Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "Mieru carrier limit reached",
                        ))
                    } else {
                        Ok(None)
                    }
                }?;
                let carrier = match existing {
                    Some(c) => c,
                    None => {
                        let generation = self.state.generation.load(Ordering::SeqCst);
                        // 建连（DNS + TCP/TLS 或 UDP）期间不持有池锁，否则并发首连全部串行、集体超时；
                        // 正在建立的载体计入上限，取消（超时）时由守卫归还
                        let connecting = ConnectingGuard::new(&self.connecting);
                        let (c, key_time) = Carrier::connect(
                            &self.spec,
                            self.dialer.as_ref(),
                            self.resolver.as_ref(),
                            self.datagrams.as_ref(),
                        )
                        .await?;
                        {
                            let mut pool = self.state.pool.lock().unwrap();
                            if generation != self.state.generation.load(Ordering::SeqCst)
                                || self.state.sleeping.load(Ordering::SeqCst)
                            {
                                c.stop.cancel();
                                return Err(io::Error::new(
                                    io::ErrorKind::Interrupted,
                                    "Mieru network changed during connect",
                                ));
                            }
                            pool.push(PooledCarrier {
                                carrier: c.clone(),
                                key_time,
                            });
                        }
                        drop(connecting);
                        c
                    }
                };
                let id = loop {
                    let id = u32::from_be_bytes(wire::random()?);
                    if id != 0 && !carrier.sessions.lock().unwrap().contains_key(&id) {
                        break id;
                    }
                };
                let stream = session::open(
                    carrier,
                    id,
                    request,
                    permit,
                    self.slots.clone(),
                    self.carrier_limit,
                );
                let mut reply = ReplyStream {
                    inner: stream,
                    header: Vec::with_capacity(22),
                    done: false,
                    failed: false,
                    deadline: None,
                };
                if !self.spec.no_wait {
                    reply.handshake().await?;
                }
                Ok(Box::new(reply) as BoxStream)
            },
            "Mieru handshake",
        )
        .await
    }
}
#[async_trait]
impl Outbound for MieruOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &'static str {
        "mieru"
    }
    fn session_control(&self) -> Option<Arc<dyn SessionControl>> {
        Some(self.state.clone())
    }
    async fn connect_tcp(&self, target: &TargetAddr) -> io::Result<BoxStream> {
        self.connect(target, false).await
    }
    async fn bind_udp(&self, target: &TargetAddr) -> io::Result<Box<dyn PacketConn>> {
        if !self.spec.udp {
            return Err(crate::unsupported("Mieru UDP is disabled"));
        }
        let addresses = crate::resolve_target(self.target_resolver.as_ref(), target).await?;
        let stream = self.connect(&TargetAddr::Ip(addresses[0]), true).await?;
        let (reader, writer) = tokio::io::split(stream);
        let initial_cache = match target {
            TargetAddr::Domain(host, port) => Some((host.clone(), *port, addresses[0])),
            TargetAddr::Ip(_) => None,
        };
        Ok(Box::new(Packets {
            resolver: self.target_resolver.clone(),
            resolved_cache: Mutex::new(initial_cache),
            reader: AsyncMutex::new(FrameReader::new(reader)),
            writer: AsyncMutex::new(FrameWriter::new(writer)),
        }))
    }
}

/// NO_WAIT 仍检查响应，不把 SOCKS 回复泄漏给应用或忽略拒绝状态。
struct ReplyStream {
    inner: session::Stream,
    header: Vec<u8>,
    done: bool,
    failed: bool,
    /// 握手期限从第一次等待回复时起算，而不是从建连时刻：no_wait 下应用可能很晚才第一次读取。
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}
impl ReplyStream {
    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(wire::bad("Mieru handshake already failed")));
        }
        let mut result = self.poll_handshake_inner(cx);
        let expired = result.is_pending() && {
            let deadline = self
                .deadline
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(crate::CONNECT_TIMEOUT)));
            std::future::Future::poll(deadline.as_mut(), cx).is_ready()
        };
        if expired {
            result = Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Mieru deferred handshake timed out",
            )));
        }
        if matches!(result, Poll::Ready(Err(_))) {
            self.failed = true;
        }
        result
    }
    fn poll_handshake_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.done {
            let target_len = if self.header.len() < 4 {
                4
            } else {
                match self.header[3] {
                    1 => 10,
                    4 => 22,
                    3 if self.header.len() < 5 => 5,
                    3 => 7 + usize::from(self.header[4]),
                    _ => return Poll::Ready(Err(wire::bad("Mieru invalid reply address"))),
                }
            };
            let need = target_len - self.header.len();
            let mut tmp = [0u8; 262];
            let mut buf = ReadBuf::new(&mut tmp[..need]);
            match Pin::new(&mut self.inner).poll_read(cx, &mut buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) if buf.filled().is_empty() => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Mieru handshake closed",
                    )))
                }
                Poll::Ready(Ok(())) => self.header.extend_from_slice(buf.filled()),
            }
            let h = &self.header;
            if h.len() >= 3 && h[..3] != [5, 0, 0] {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "Mieru SOCKS request rejected",
                )));
            }
            if h.len() >= 4 {
                let expected = match h[3] {
                    1 => Some(10),
                    4 => Some(22),
                    3 if h.len() >= 5 => Some(7 + usize::from(h[4])),
                    3 => None,
                    _ => return Poll::Ready(Err(wire::bad("Mieru invalid reply address"))),
                };
                if expected == Some(h.len()) {
                    self.done = true;
                    self.header = Vec::new();
                }
            }
        }
        Poll::Ready(Ok(()))
    }
    async fn handshake(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_handshake(cx)).await
    }
}
impl AsyncRead for ReplyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.poll_handshake(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_read(cx, b),
            r => r,
        }
    }
}
impl AsyncWrite for ReplyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
struct Packets {
    resolver: Arc<dyn Resolver>,
    resolved_cache: Mutex<Option<(String, u16, SocketAddr)>>,
    reader: AsyncMutex<FrameReader<ReadHalf<BoxStream>>>,
    writer: AsyncMutex<FrameWriter<WriteHalf<BoxStream>>>,
}
#[async_trait]
impl PacketConn for Packets {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> io::Result<()> {
        if data.len() > 8192 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Mieru UDP payload exceeds 8192 bytes",
            ));
        }
        let dest = match target {
            TargetAddr::Ip(addr) => TargetAddr::Ip(*addr),
            TargetAddr::Domain(host, port) => {
                let cached = self
                    .resolved_cache
                    .lock()
                    .unwrap()
                    .as_ref()
                    .filter(|(h, p, _)| h == host && *p == *port)
                    .map(|(_, _, addr)| *addr);
                let addr = match cached {
                    Some(addr) => addr,
                    None => {
                        let resolved =
                            crate::resolve_target(self.resolver.as_ref(), target).await?;
                        let addr = resolved[0];
                        *self.resolved_cache.lock().unwrap() = Some((host.clone(), *port, addr));
                        addr
                    }
                };
                TargetAddr::Ip(addr)
            }
        };
        let packet = socks5::encode_udp(&dest, data)?;
        let mut frame = Vec::with_capacity(packet.len() + 4);
        frame.push(0);
        frame.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        frame.extend_from_slice(&packet);
        frame.push(255);
        self.writer.lock().await.send(frame).await
    }
    async fn recv_from(&self, out: &mut [u8]) -> io::Result<(usize, TargetAddr)> {
        self.reader
            .lock()
            .await
            .read_frame("Mieru UDP stream closed", |pending| {
                if pending.len() < 3 {
                    return Ok(None);
                }
                let n = usize::from(u16::from_be_bytes([pending[1], pending[2]]));
                if pending[0] != 0 || !(7..=8192 + 262).contains(&n) {
                    return Err(wire::bad("Mieru invalid UDP frame"));
                }
                if pending.len() < n + 4 {
                    return Ok(None);
                }
                if pending[n + 3] != 255 || pending[3..6] != [0, 0, 0] {
                    return Err(wire::bad("Mieru invalid UDP delimiter"));
                }
                let (from, data) = socks5::decode_udp(&pending[3..n + 3])
                    .ok_or_else(|| wire::bad("Mieru invalid UDP address"))?;
                let size = crate::copy_datagram(data, out, "Mieru");
                pending.advance(n + 4);
                Ok(Some((size, from)))
            })
            .await
    }
}

/// UDP 会话累计统计（数据报数、窗口外丢弃、重复、重传、窗口更新），诊断用。
pub fn counters() -> [u64; 5] {
    std::array::from_fn(|i| session::COUNTERS[i].load(std::sync::atomic::Ordering::Relaxed))
}
