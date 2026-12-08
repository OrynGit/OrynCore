//! Hysteria2 出站。线格式按公开协议独立实现。

use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
#[cfg(test)]
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::{
    inbox::{self, Inbox},
    next_nonzero_u16,
    reassembly::Reassembly,
    resolve_target, server_host,
    slots::{HeldStream, Slots},
    BoxStream, Outbound, PacketConn, QuicAuthGuard, Resolver, SessionControl,
    QUIC_FRAG_WAIT as FRAG_WAIT, QUIC_MAX_FRAGMENTS as MAX_FRAGMENTS,
    QUIC_PENDING_PER_SESSION as PENDING_PER_SESSION,
    QUIC_REASSEMBLY_BUDGET as REASSEMBLY_BUDGET, QUIC_UDP_MAX_SESSIONS as MAX_SESSIONS,
};
use async_trait::async_trait;
use bytes::Bytes;
use oryn_config::{Hysteria2Spec, TargetAddr};
use oryn_quic::{Congestion, Hop, QuicClient, QuicParams, MAX_BIDI};
use rand::rngs::SmallRng;
use rand::{RngCore, SeedableRng};
use tokio::task::JoinHandle;

/// 协议规定的 UDP 负载上限：服务端会截断更大的包，所以客户端直接拒绝。
const MAX_UDP_PAYLOAD: usize = 4096;

pub struct Hysteria2Outbound {
    name: String,
    spec: Hysteria2Spec,
    resolver: Arc<dyn Resolver>,
    quic: Arc<QuicClient>,
    brutal: Option<Arc<AtomicU64>>,
    auth: Mutex<Option<Arc<AuthCache>>>,
    /// 认证单飞锁，见 `authenticate`。
    auth_flight: tokio::sync::Mutex<()>,
    #[cfg(test)]
    auth_driver: Mutex<Option<tokio::task::AbortHandle>>,
    streams: Slots,
    udp: Arc<Mutex<Option<Arc<UdpHub>>>>,
}

struct AuthCache {
    id: usize,
    udp: bool,
    task: JoinHandle<()>,
    /// h3 的 `SendRequest` 句柄。最后一个句柄释放时 h3 会以 H3_NO_ERROR 关闭整条 QUIC 连接，
    /// 而认证之后的 TCP / UDP 都复用这条连接，所以句柄必须与连接同寿命。
    _send: Mutex<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>,
}

impl std::fmt::Debug for AuthCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthCache")
            .field("id", &self.id)
            .field("udp", &self.udp)
            .finish()
    }
}

impl Drop for AuthCache {
    fn drop(&mut self) {
        self.task.abort();
    }
}

type SessionInbox = Arc<Inbox<(Vec<u8>, TargetAddr)>>;

struct UdpHub {
    conn: quinn::Connection,
    sessions: Mutex<HashMap<u32, SessionInbox>>,
    reassembly: Mutex<Reassembly<u32, TargetAddr>>,
}

impl Hysteria2Outbound {
    pub fn new(
        name: String,
        spec: Hysteria2Spec,
        resolver: Arc<dyn Resolver>,
        dialer: Arc<dyn crate::Dialer>,
        datagrams: Arc<dyn oryn_udp::DatagramFactory>,
    ) -> Arc<Self> {
        let rendezvous = spec.realm.clone().map(|realm| {
            Arc::new(crate::realm::Realm::new(
                realm,
                resolver.clone(),
                dialer,
                datagrams.clone(),
            )) as Arc<dyn oryn_quic::Rendezvous>
        });
        let brutal = spec.up_bps.map(|rate| Arc::new(AtomicU64::new(rate)));
        let hop = spec.ports.as_ref().map(|ports| Hop {
            ranges: ports.ranges.clone(),
            count: ports.count,
            min: Duration::from_secs(spec.hop_min_secs),
            max: Duration::from_secs(spec.hop_max_secs),
        });
        let alpn = spec
            .tls
            .alpn
            .iter()
            .map(|item| item.as_bytes().to_vec())
            .collect();
        let mut params = QuicParams::new(datagrams);
        params.alpn = alpn;
        params.skip_verify = spec.tls.skip_cert_verify;
        params.fingerprint = spec.tls.fingerprint;
        params.congestion = Congestion::Bbr;
        params.brutal_rate = brutal.clone();
        params.obfs = spec.obfs_password.as_ref().map(|pw| match spec.gecko {
            Some((min, max)) => oryn_quic::Obfs::Gecko {
                key: pw.as_bytes().to_vec(),
                min: min as usize,
                max: max as usize,
            },
            None => oryn_quic::Obfs::Salamander(pw.as_bytes().to_vec()),
        });
        params.hop = hop;
        params.rendezvous = rendezvous;
        // 与官方客户端一致：服务端空闲超时（默认 30 s）前保活，长连接上的流不会因空闲被拆
        params.keep_alive = Some(oryn_quic::KEEP_ALIVE);
        let quic = QuicClient::new(params);
        Arc::new(Self {
            name,
            spec,
            resolver,
            quic,
            brutal,
            auth: Mutex::new(None),
            auth_flight: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            auth_driver: Mutex::new(None),
            streams: Slots::default(),
            udp: Arc::new(Mutex::new(None)),
        })
    }

    #[cfg(test)]
    async fn peer(&self) -> io::Result<(std::net::IpAddr, u16, String)> {
        let (addrs, name) = self.peers().await?;
        let first = addrs[0];
        Ok((first.ip(), first.port(), name))
    }

    async fn peers(&self) -> io::Result<(Vec<SocketAddr>, String)> {
        let name = server_host(&self.spec.server, self.spec.tls.sni.as_deref());
        if self.spec.realm.is_some() {
            // 实际对端由打洞决定；这里的地址只用来判断是否复用现有连接
            return Ok((vec![SocketAddr::from(([0, 0, 0, 0], 0))], name));
        }
        let addrs = crate::interleave_addrs(resolve_target(self.resolver.as_ref(), &self.spec.server).await?);
        if addrs.is_empty() {
            return Err(io::Error::other("cannot resolve hysteria2 server"));
        }
        Ok((addrs, name))
    }

    async fn ready(&self) -> io::Result<(quinn::Connection, bool, Arc<AuthCache>)> {
        // 认证改变 BBR / Brutal 模式时重建一次；稳定响应不重复关闭。
        // 服务端连续改变模式时仍最多两次尝试，避免无限重连。
        for _ in 0..2 {
            let conn = self
                .quic
                .connection_with_addrs(|| self.peers())
                .await?;
            let (udp, auth) = self.authenticate(&conn).await?;
            if conn.close_reason().is_none() {
                return Ok((conn, udp, auth));
            }
        }
        Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "hysteria2 connection closed after authentication",
        ))
    }

    fn cached_auth(&self, id: usize) -> Option<(bool, Arc<AuthCache>)> {
        self.auth
            .lock()
            .unwrap()
            .as_ref()
            .filter(|cache| cache.id == id)
            .map(|cache| (cache.udp, cache.clone()))
    }

    async fn authenticate(&self, conn: &quinn::Connection) -> io::Result<(bool, Arc<AuthCache>)> {
        let id = conn.stable_id();
        if let Some(cached) = self.cached_auth(id) {
            return Ok(cached);
        }
        // 单飞：同一条连接上只能有一个 h3 客户端（RFC 9114 每端只有一条控制流），
        // 并发首次使用的 Flow 在这里排队，等先到者认证完直接用缓存
        let _single = self.auth_flight.lock().await;
        if let Some(cached) = self.cached_auth(id) {
            return Ok(cached);
        }
        if conn.close_reason().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "hysteria2 connection closed before authentication",
            ));
        }
        let mut attempt = QuicAuthGuard::new(conn.clone(), 0, b"auth interrupted");
        let down = self.spec.down_bps.unwrap_or(0);
        let padding = padding();
        let request = http::Request::builder()
            .method("POST")
            .uri("https://hysteria/auth")
            .header("hysteria-auth", &self.spec.password)
            .header("hysteria-cc-rx", down.to_string())
            .header("hysteria-padding", padding)
            .body(())
            .map_err(io::Error::other)?;
        let (task, send, response) = crate::with_timeout(
            async {
                let (mut driver, mut send) =
                    h3::client::new(h3_quinn::Connection::new(conn.clone()))
                        .await
                        .map_err(io::Error::other)?;
                let task = tokio::spawn(async move {
                    let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
                });
                attempt.set_driver(task.abort_handle());
                #[cfg(test)]
                self.auth_driver
                    .lock()
                    .unwrap()
                    .replace(task.abort_handle());
                let mut stream = send.send_request(request).await.map_err(io::Error::other)?;
                stream.finish().await.map_err(io::Error::other)?;
                let response = stream.recv_response().await.map_err(io::Error::other)?;
                Ok((task, send, response))
            },
            "hysteria2 authentication",
        )
        .await?;
        if response.status().as_u16() != 233 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "hysteria2 authentication failed",
            ));
        }
        let udp = auth_udp(response.headers());
        // 缺失/非法数值与官方一样按 0（unlimited）处理，不能沿用上次连接的低速率。
        self.apply_server_rate(
            response
                .headers()
                .get("hysteria-cc-rx")
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
        );
        let keep = Arc::new(AuthCache {
            id,
            udp,
            task,
            _send: Mutex::new(send),
        });
        *self.auth.lock().unwrap() = Some(keep.clone());
        attempt.disarm();
        self.udp.lock().unwrap().take();
        self.spawn_idle_reaper(conn.clone());
        Ok((udp, keep))
    }

    /// 按需保活回收：无活跃 TCP/UDP 流持续 30 秒后关闭空闲 QUIC 连接，
    /// 避免 10 秒 QUIC PING 24 小时锁死蜂窝射频；有活跃流期间保持正常保活。
    fn spawn_idle_reaper(&self, conn: quinn::Connection) {
        let streams = self.streams.clone();
        let udp = self.udp.clone();
        tokio::spawn(async move {
            let id = conn.stable_id();
            let mut idle_rounds = 0u8;
            loop {
                tokio::select! {
                    _ = conn.closed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                }
                if conn.close_reason().is_some() {
                    break;
                }
                let udp_active = udp.lock().unwrap().as_ref().is_some_and(|hub| {
                    hub.conn.stable_id() == id && !hub.sessions.lock().unwrap().is_empty()
                });
                if streams.used() == 0 && !udp_active {
                    idle_rounds += 1;
                    if idle_rounds >= 1 {
                        conn.close(0u32.into(), b"idle");
                        break;
                    }
                } else {
                    idle_rounds = 0;
                }
            }
        });
    }

    fn apply_server_rate(&self, value: &str) {
        let Some(rate) = &self.brutal else {
            return;
        };
        if value == "auto" {
            let _ = self.quic.disable_brutal();
            return;
        }
        let configured = self
            .spec
            .up_bps
            .expect("Brutal requires configured upload rate");
        let server = value.parse::<u64>().unwrap_or(0);
        let negotiated = if server == 0 {
            configured
        } else {
            configured.min(server)
        };
        rate.store(negotiated, Ordering::Relaxed);
        let _ = self.quic.enable_brutal();
    }
}

#[async_trait]
impl Outbound for Hysteria2Outbound {
    fn tag(&self) -> &str {
        &self.name
    }
    fn kind(&self) -> &'static str {
        "hysteria2"
    }
    fn session_control(&self) -> Option<Arc<dyn SessionControl>> {
        Some(Arc::new(crate::QuicControl(self.quic.clone())))
    }
    async fn connect_tcp(&self, target: &TargetAddr) -> io::Result<BoxStream> {
        // 名额随流一起释放；失败时 slot 在这里被丢弃，同样归还
        let slot = self
            .streams
            .acquire(MAX_BIDI)
            .ok_or_else(|| io::Error::other("hysteria2 stream limit reached"))?;
        let (conn, _, auth) = self.ready().await?;
        Ok(HeldStream::boxed(
            open_tcp(&conn, target).await?,
            (slot, self.quic.clone(), auth),
        ))
    }
    async fn bind_udp(&self, _first: &TargetAddr) -> io::Result<Box<dyn PacketConn>> {
        if !self.spec.udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "hysteria2 udp is disabled",
            ));
        }
        let (conn, udp, auth) = self.ready().await?;
        if !udp {
            return Err(io::Error::other("hysteria2 server disabled udp"));
        }
        let hub = self.hub(conn).await?;
        hub.open_session((self.quic.clone(), auth))
    }
}

async fn open_tcp(
    conn: &quinn::Connection,
    target: &TargetAddr,
) -> io::Result<tokio::io::Join<ResponseHeaderReader, quinn::SendStream>> {
    let (mut send, recv) = conn.open_bi().await.map_err(io::Error::other)?;
    let addr = host_port(target);
    let pad = padding();
    let mut request = Vec::with_capacity(
        2 + varint_len(addr.len() as u64) + addr.len() + varint_len(pad.len() as u64) + pad.len(),
    );
    put_varint(&mut request, 0x401);
    put_varint(&mut request, addr.len() as u64);
    request.extend_from_slice(addr.as_bytes());
    put_varint(&mut request, pad.len() as u64);
    request.extend_from_slice(pad.as_bytes());
    send.write_all(&request).await.map_err(io::Error::other)?;
    // 不在这里等 TCP 响应：官方服务端拨号成功后马上回，但 mihomo / sing-quic 的服务端把它和第一份回程数据
    // 一起发，目标又是「客户端先说话」的协议（HTTP、TLS）时，在这里等就是死锁。
    // 与 sing-quic 的客户端一样，写入立即放行，响应头在第一次读时读取并校验。
    Ok(tokio::io::join(
        ResponseHeaderReader {
            recv,
            phase: HeaderPhase::Status,
            status: 0,
            buf: [0; 8],
            have: 0,
            need: 1,
            err_msg: Vec::new(),
        },
        send,
    ))
}

/// TCP 响应头增量状态机：按确切剩余字节批量读取（绝不多读载荷字节），
/// status == 0 时零堆分配，读完即进入直通。
enum HeaderPhase {
    Status,
    MsgLen,
    Msg(usize),
    PadLen,
    Pad(usize),
    Done,
    Rejected(String),
}

struct ResponseHeaderReader {
    recv: quinn::RecvStream,
    phase: HeaderPhase,
    status: u8,
    buf: [u8; 8],
    have: usize,
    need: usize,
    err_msg: Vec<u8>,
}

#[cfg(test)]
fn parse_response_header(buf: &[u8]) -> io::Result<Option<(u8, Vec<u8>)>> {
    let Some((&status, rest)) = buf.split_first() else {
        return Ok(None);
    };
    let Some((message_len, rest)) = take_varint(rest) else {
        return Ok(None);
    };
    if message_len > 4096 {
        return Err(io::Error::other("hysteria2 header too large"));
    }
    if (rest.len() as u64) < message_len {
        return Ok(None);
    }
    let (message, rest) = rest.split_at(message_len as usize);
    let Some((padding_len, rest)) = take_varint(rest) else {
        return Ok(None);
    };
    if padding_len > 4096 {
        return Err(io::Error::other("hysteria2 header too large"));
    }
    if (rest.len() as u64) < padding_len {
        return Ok(None);
    }
    Ok(Some((status, message.to_vec())))
}

impl ResponseHeaderReader {
    fn poll_exact(
        &mut self,
        cx: &mut std::task::Context<'_>,
        len: usize,
    ) -> std::task::Poll<io::Result<()>> {
        use std::task::{ready, Poll};
        use tokio::io::AsyncRead;
        while self.have < len {
            let mut rb = tokio::io::ReadBuf::new(&mut self.buf[self.have..len]);
            ready!(AsyncRead::poll_read(
                std::pin::Pin::new(&mut self.recv),
                cx,
                &mut rb
            ))?;
            let n = rb.filled().len();
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "hysteria2 tcp response truncated",
                )));
            }
            self.have += n;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_varint(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<usize>> {
        use std::task::{ready, Poll};
        if self.have == 0 {
            ready!(self.poll_exact(cx, 1))?;
            self.need = 1 << (self.buf[0] >> 6);
        }
        ready!(self.poll_exact(cx, self.need))?;
        let (val, _) = take_varint(&self.buf[..self.need]).expect("varint bytes ready");
        self.have = 0;
        self.need = 1;
        if val > 4096 {
            return Poll::Ready(Err(io::Error::other("hysteria2 header too large")));
        }
        Poll::Ready(Ok(val as usize))
    }

    fn poll_drain(
        &mut self,
        cx: &mut std::task::Context<'_>,
        left: &mut usize,
        collect: bool,
    ) -> std::task::Poll<io::Result<()>> {
        use std::task::{ready, Poll};
        use tokio::io::AsyncRead;
        let mut scratch = [0u8; 256];
        while *left > 0 {
            let take = (*left).min(scratch.len());
            let mut rb = tokio::io::ReadBuf::new(&mut scratch[..take]);
            ready!(AsyncRead::poll_read(
                std::pin::Pin::new(&mut self.recv),
                cx,
                &mut rb
            ))?;
            let filled = rb.filled();
            if filled.is_empty() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "hysteria2 tcp response truncated",
                )));
            }
            if collect {
                self.err_msg.extend_from_slice(filled);
            }
            *left -= filled.len();
        }
        Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncRead for ResponseHeaderReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::task::{ready, Poll};
        let this = &mut *self;
        loop {
            match this.phase {
                HeaderPhase::Done => {
                    return std::pin::Pin::new(&mut this.recv).poll_read(cx, out);
                }
                HeaderPhase::Rejected(ref text) => {
                    return Poll::Ready(Err(io::Error::other(text.clone())));
                }
                HeaderPhase::Status => {
                    ready!(this.poll_exact(cx, 1))?;
                    this.status = this.buf[0];
                    this.have = 0;
                    this.phase = HeaderPhase::MsgLen;
                }
                HeaderPhase::MsgLen => {
                    let len = ready!(this.poll_varint(cx))?;
                    this.phase = if len == 0 {
                        HeaderPhase::PadLen
                    } else {
                        HeaderPhase::Msg(len)
                    };
                }
                HeaderPhase::Msg(mut left) => {
                    let collect = this.status != 0;
                    let res = this.poll_drain(cx, &mut left, collect);
                    this.phase = HeaderPhase::Msg(left);
                    ready!(res)?;
                    this.phase = HeaderPhase::PadLen;
                }
                HeaderPhase::PadLen => {
                    let len = ready!(this.poll_varint(cx))?;
                    this.phase = if len == 0 {
                        this.finish_header()
                    } else {
                        HeaderPhase::Pad(len)
                    };
                }
                HeaderPhase::Pad(mut left) => {
                    let res = this.poll_drain(cx, &mut left, false);
                    this.phase = HeaderPhase::Pad(left);
                    ready!(res)?;
                    this.phase = this.finish_header();
                }
            }
        }
    }
}

impl ResponseHeaderReader {
    fn finish_header(&mut self) -> HeaderPhase {
        if self.status == 0 {
            HeaderPhase::Done
        } else {
            let msg = std::mem::take(&mut self.err_msg);
            HeaderPhase::Rejected(format!(
                "hysteria2 tcp rejected: {}",
                String::from_utf8_lossy(&msg)
            ))
        }
    }
}

fn host_port(target: &TargetAddr) -> String {
    match target {
        TargetAddr::Ip(addr) if addr.is_ipv6() => format!("[{}]:{}", addr.ip(), addr.port()),
        TargetAddr::Ip(addr) => format!("{}:{}", addr.ip(), addr.port()),
        TargetAddr::Domain(host, port) => format!("{host}:{port}"),
    }
}

fn padding() -> String {
    const ALPHABET: &[u8; 64] =
        b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_";
    thread_local! {
        static RNG: RefCell<SmallRng> = RefCell::new(SmallRng::from_os_rng());
    }
    let mut raw = [0u8; 65];
    RNG.with(|rng| rng.borrow_mut().fill_bytes(&mut raw));
    let n = 16 + (raw[0] as usize % 49);
    let mut out = String::with_capacity(n);
    for &b in &raw[1..=n] {
        out.push(ALPHABET[(b & 63) as usize] as char);
    }
    out
}

fn put_varint(out: &mut Vec<u8>, value: u64) {
    if value < 64 {
        out.push(value as u8);
    } else if value < 16_384 {
        out.extend_from_slice(&((0x4000 | value) as u16).to_be_bytes());
    } else if value < 1 << 30 {
        out.extend_from_slice(&((0x8000_0000 | value) as u32).to_be_bytes());
    } else {
        out.extend_from_slice(&(0xC000_0000_0000_0000 | value).to_be_bytes());
    }
}

impl Hysteria2Outbound {
    async fn hub(&self, conn: quinn::Connection) -> io::Result<Arc<UdpHub>> {
        let id = conn.stable_id();
        Ok(crate::shared_hub(
            &self.udp,
            |hub| hub.conn.stable_id() == id,
            || {
                let hub = Arc::new(UdpHub {
                    conn: conn.clone(),
                    sessions: Mutex::new(HashMap::new()),
                    reassembly: Mutex::new(Reassembly::new(
                        REASSEMBLY_BUDGET,
                        PENDING_PER_SESSION,
                        MAX_FRAGMENTS,
                        FRAG_WAIT,
                    )),
                });
                let reader = hub.clone();
                tokio::spawn(async move { reader.run().await });
                hub
            },
        ))
    }
}

impl UdpHub {
    async fn run(self: Arc<Self>) {
        loop {
            let datagram = match self.conn.read_datagram().await {
                Ok(bytes) => bytes,
                Err(_) => break,
            };
            self.ingest(&datagram);
        }
        // QUIC 连接已断：让所有会话立刻结束，而不是等上层空闲超时
        for inbox in self.sessions.lock().unwrap().values() {
            inbox.close();
        }
    }

    fn ingest(&self, datagram: &[u8]) {
        let Some((session, packet, frag, total, addr_str, payload)) = parse_udp_ref(datagram)
        else {
            return;
        };
        // 未知或已移除关联不能占共享重组预算；未知会话在拷贝载荷/分配地址前直接丢弃。
        let sessions = self.sessions.lock().unwrap();
        let Some(tx) = sessions.get(&session).cloned() else {
            return;
        };
        let addr =
            parse_host_port(addr_str).unwrap_or_else(|| TargetAddr::Domain(addr_str.to_string(), 0));
        if total == 1 {
            drop(sessions);
            if frag == 0 && payload.len() <= REASSEMBLY_BUDGET {
                let bytes = payload.len();
                let _ = tx.try_send_sized((payload.to_vec(), addr), bytes);
            }
            return;
        }
        let done = self.reassembly.lock().unwrap().insert(
            session,
            packet,
            frag,
            total,
            Some(addr),
            payload.to_vec(),
        );
        drop(sessions);
        if let Some((body, addr)) = done {
            let bytes = body.len();
            let _ = tx.try_send_sized((body, addr), bytes);
        }
    }

    fn open_session(
        self: &Arc<Self>,
        keep: (Arc<QuicClient>, Arc<AuthCache>),
    ) -> io::Result<Box<dyn PacketConn>> {
        let mut sessions = self.sessions.lock().unwrap();
        if sessions.len() >= MAX_SESSIONS {
            return Err(io::Error::other("hysteria2 udp session limit reached"));
        }
        let id = next_id(&sessions);
        let inbox = Arc::new(Inbox::with_bytes(
            inbox::SESSION_PACKETS,
            inbox::SESSION_BYTES,
        ));
        sessions.insert(id, inbox.clone());
        drop(sessions);
        Ok(Box::new(HyPacket {
            id,
            packet: AtomicU16::new(1),
            conn: self.conn.clone(),
            hub: self.clone(),
            rx: inbox,
            _keep: keep,
        }))
    }
}

fn next_id(sessions: &HashMap<u32, SessionInbox>) -> u32 {
    let mut id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(1);
    while sessions.contains_key(&id) || id == 0 {
        id = id.wrapping_add(1);
    }
    id
}

struct HyPacket {
    id: u32,
    packet: AtomicU16,
    conn: quinn::Connection,
    hub: Arc<UdpHub>,
    rx: SessionInbox,
    _keep: (Arc<QuicClient>, Arc<AuthCache>),
}

#[async_trait]
impl PacketConn for HyPacket {
    async fn send_to(&self, buf: &[u8], target: &TargetAddr) -> io::Result<()> {
        if buf.len() > MAX_UDP_PAYLOAD {
            return Err(io::Error::other("hysteria2 udp packet exceeds 4096 bytes"));
        }
        let addr = host_port(target);
        let max = self.conn.max_datagram_size().unwrap_or(1200);
        let header = 8 + varint_len(addr.len() as u64) + addr.len();
        if header >= max {
            return Err(io::Error::other("hysteria2 udp host exceeds datagram size"));
        }
        let room = max - header;
        let total = if buf.is_empty() {
            1
        } else {
            buf.len().div_ceil(room)
        };
        if total > usize::from(MAX_FRAGMENTS) {
            return Err(io::Error::other("hysteria2 udp packet is too large"));
        }
        let total_u8 = total as u8;
        // 未分片的包 ID 为 0；分片包每次换一个非 0 的 ID，避免丢片后与下一个包的分片拼在一起
        let packet = if total_u8 == 1 {
            0
        } else {
            next_nonzero_u16(&self.packet)
        };
        for index in 0..total {
            let piece = if buf.is_empty() {
                buf
            } else {
                let start = index * room;
                &buf[start..(start + room).min(buf.len())]
            };
            let mut frame = Vec::with_capacity(header + piece.len());
            frame.extend_from_slice(&self.id.to_be_bytes());
            frame.extend_from_slice(&packet.to_be_bytes());
            frame.push(index as u8);
            frame.push(total_u8);
            put_varint(&mut frame, addr.len() as u64);
            frame.extend_from_slice(addr.as_bytes());
            frame.extend_from_slice(piece);
            self.conn
                .send_datagram(Bytes::from(frame))
                .map_err(io::Error::other)?;
        }
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, TargetAddr)> {
        let Some((payload, addr)) = self.rx.recv().await else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "hysteria2 udp closed",
            ));
        };
        let n = crate::copy_datagram(&payload, buf, "Hysteria2");
        Ok((n, addr))
    }
}

impl Drop for HyPacket {
    fn drop(&mut self) {
        self.hub.sessions.lock().unwrap().remove(&self.id);
    }
}

type ParsedUdp<'a> = (u32, u16, u8, u8, &'a str, &'a [u8]);

fn parse_udp_ref(data: &[u8]) -> Option<ParsedUdp<'_>> {
    if data.len() < 8 {
        return None;
    }
    let session = u32::from_be_bytes(data[0..4].try_into().ok()?);
    let packet = u16::from_be_bytes(data[4..6].try_into().ok()?);
    let frag = data[6];
    let total = data[7];
    let (addr_len, rest) = take_varint(&data[8..])?;
    let addr_len = usize::try_from(addr_len).ok()?;
    if rest.len() < addr_len {
        return None;
    }
    let addr = std::str::from_utf8(&rest[..addr_len]).ok()?;
    let payload = &rest[addr_len..];
    Some((session, packet, frag, total, addr, payload))
}

fn take_varint(data: &[u8]) -> Option<(u64, &[u8])> {
    let first = *data.first()?;
    let extra = match first >> 6 {
        0 => 0,
        1 => 1,
        2 => 3,
        _ => 7,
    };
    if data.len() < 1 + extra {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &data[1..1 + extra] {
        value = (value << 8) | u64::from(*byte);
    }
    Some((value, &data[1 + extra..]))
}

fn varint_len(value: u64) -> usize {
    if value < 64 {
        1
    } else if value < 16_384 {
        2
    } else if value < 1 << 30 {
        4
    } else {
        8
    }
}

fn auth_udp(headers: &http::HeaderMap) -> bool {
    // Go strconv.ParseBool 只接受这些 true 表示；缺失、非法或任何 false 表示均禁用。
    matches!(
        headers.get("hysteria-udp").and_then(|v| v.to_str().ok()),
        Some("1" | "t" | "T" | "true" | "TRUE" | "True")
    )
}

fn parse_host_port(text: &str) -> Option<TargetAddr> {
    if let Some(rest) = text.strip_prefix('[') {
        let (ip, port) = rest.rsplit_once("]:")?;
        return Some(TargetAddr::from_host(ip, port.parse().ok()?));
    }
    let (host, port) = text.rsplit_once(':')?;
    Some(TargetAddr::from_host(host, port.parse().ok()?))
}

#[cfg(test)]
#[path = "hysteria2_audit_tests.rs"]
mod audit_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_response_header_is_parsed_incrementally_and_exactly() {
        let mut wire = vec![0u8]; // status ok
        put_varint(&mut wire, 2);
        wire.extend_from_slice(b"OK");
        put_varint(&mut wire, 70); // 两字节的变长整数
        wire.extend_from_slice(&[b'p'; 70]);
        // 逐字节喂入：只有最后一个字节到齐时才算完整，不会提前把数据当成头部
        for end in 0..wire.len() {
            assert!(
                parse_response_header(&wire[..end]).unwrap().is_none(),
                "{end}"
            );
        }
        let (status, message) = parse_response_header(&wire).unwrap().unwrap();
        assert_eq!((status, message.as_slice()), (0, &b"OK"[..]));
        // 拒绝：状态非 0，消息带回
        let mut rejected = vec![1u8];
        put_varint(&mut rejected, 4);
        rejected.extend_from_slice(b"nope");
        put_varint(&mut rejected, 0);
        let (status, message) = parse_response_header(&rejected).unwrap().unwrap();
        assert_eq!((status, message.as_slice()), (1, &b"nope"[..]));
        // 头部长度超限
        let mut huge = vec![0u8];
        put_varint(&mut huge, 5000);
        assert!(parse_response_header(&huge).is_err());
    }

    #[test]
    fn quic_varint_round_trips_all_lengths() {
        for value in [
            0,
            63,
            64,
            16_383,
            16_384,
            (1u64 << 30) - 1,
            1u64 << 30,
            (1u64 << 62) - 1,
        ] {
            let mut encoded = Vec::new();
            put_varint(&mut encoded, value);
            let (decoded, rest) = take_varint(&encoded).expect("encoded varint");
            assert_eq!(decoded, value);
            assert!(rest.is_empty());
        }
    }

    #[test]
    fn quic_varint_rejects_truncated_four_and_eight_byte_values() {
        assert!(take_varint(&[0x80, 1, 2]).is_none());
        assert!(take_varint(&[0xc0, 1, 2, 3, 4, 5, 6]).is_none());
    }
}
