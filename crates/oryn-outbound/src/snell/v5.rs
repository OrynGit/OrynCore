//! Snell v5 QUIC Proxy Mode（UDP-over-UDP）。
//!
//! 线格式对照 `missuo/opensnell` `components/snell/quic.go`
//! （commit `49a61f2f6cd94834a0e6256f30ceafa78127219c`，SPDX-License-Identifier: GPL-3.0-or-later，
//! 经官方 Surge `snell-server v5.0.1` 实测抓包确认），独立以 Rust 实现客户端封装与有界会话管理；
//! 出处登记在 `Oryn_dev/docs/oryncore/provenance.md`。
//!
//! 协议要点：
//! - 服务端在与 TCP 相同的端口上同时监听 UDP。
//! - 仅针对 QUIC 流量启用：首个上行 QUIC Initial 数据报封装在 Snell v5 QUIC 加密信封内发送，
//!   携带目标 `host:port` 与原始 QUIC Initial 载荷，避免明文暴露 SNI。
//! - 服务端按 `(client_src_ip, client_src_port)` 建立到目标的 UDP 映射，因此每个 QUIC 会话绑定
//!   独立的本地 UDP 套接字（经 `DatagramFactory`，兼容 `dialer-proxy`）。
//! - 映射建立后，双向所有后续数据包均作为原始未封装的 QUIC UDP 数据报转发，不引入额外加密或 MTU 开销。
//! - 非 QUIC UDP 流量或达到并发上限时，平滑回退到常规 Snell UDP-over-TCP。

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use oryn_config::TargetAddr;
use oryn_udp::Datagrams;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::{
    resolve_prefer_v4, Aead, SnellOutbound, HEADER_CIPHER, HEADER_VERSION, REQUEST_VERSION, SALT,
    TAG,
};
use crate::PacketConn;

/// 每个 Snell v5 出站允许同时存在的 QUIC Proxy UDP 会话上限；满载时回退 UDP-over-TCP。
pub(super) const MAX_QUIC_SESSIONS: usize = 128;
const QUIC_COMMAND_CONNECT: u8 = 0x01;
const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;

/// 判断数据报是否为 QUIC v1 / v2 的 Initial 长包头（RFC 9000 §17.2 / RFC 9369）。
pub(super) fn is_quic_initial(datagram: &[u8]) -> bool {
    if datagram.len() < 16 {
        return false;
    }
    let first = datagram[0];
    // Long Header (0x80) 与 Fixed Bit (0x40) 必须置位。
    if first & 0xc0 != 0xc0 {
        return false;
    }
    let version = u32::from_be_bytes([datagram[1], datagram[2], datagram[3], datagram[4]]);
    let pkt_type = (first >> 4) & 0x03;
    let is_initial = (version == QUIC_V1 && pkt_type == 0) || (version == QUIC_V2 && pkt_type == 1);
    if !is_initial {
        return false;
    }
    let dcid_len = datagram[5] as usize;
    if dcid_len > 20 || 6 + dcid_len >= datagram.len() {
        return false;
    }
    let scid_len = datagram[6 + dcid_len] as usize;
    scid_len <= 20 && 7 + dcid_len + scid_len < datagram.len()
}

/// 封装 Snell v5 QUIC Proxy 首包信封：
/// `salt(16B) || AEAD(nonce=0, header_7B) || AEAD(nonce=1, req_header || inner_quic)`。
pub(super) fn encode_quic_envelope(
    psk: &[u8],
    target: &TargetAddr,
    inner: &[u8],
) -> io::Result<Vec<u8>> {
    if inner.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snell v5 quic: inner packet is empty",
        ));
    }
    let host = match target {
        TargetAddr::Domain(h, _) => h.clone(),
        TargetAddr::Ip(addr) => addr.ip().to_canonical().to_string(),
    };
    if host.is_empty() || host.len() > 255 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snell v5 quic: invalid host length",
        ));
    }
    let payload_len = 3 + 1 + host.len() + 2 + inner.len();
    if payload_len > 0xffff {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snell v5 quic: envelope payload too large",
        ));
    }
    let mut payload = Vec::with_capacity(payload_len);
    payload.push(REQUEST_VERSION);
    payload.push(QUIC_COMMAND_CONNECT);
    payload.push(0); // client ID len = 0（v5 QUIC Proxy 不发送 v6 userkey）
    payload.push(host.len() as u8);
    payload.extend_from_slice(host.as_bytes());
    payload.extend_from_slice(&target.port().to_be_bytes());
    payload.extend_from_slice(inner);

    let salt = super::random_salt()?;
    let mut aead = Aead::new(psk, &salt)?;
    let mut out = Vec::with_capacity(SALT + HEADER_CIPHER + payload.len() + TAG);
    out.extend_from_slice(&salt);
    let mut hdr_buf = [0u8; HEADER_CIPHER];
    hdr_buf[0] = HEADER_VERSION;
    hdr_buf[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    aead.seal_in_place(&mut hdr_buf, &[]);
    out.extend_from_slice(&hdr_buf);
    aead.seal_into(&payload, &[], &mut out);
    Ok(out)
}

#[cfg(test)]
pub(super) fn decode_quic_envelope(psk: &[u8], packet: &[u8]) -> io::Result<(TargetAddr, Vec<u8>)> {
    let invalid = |msg: &str| io::Error::new(io::ErrorKind::InvalidData, msg.to_string());
    if packet.len() < SALT + HEADER_CIPHER + TAG {
        return Err(invalid("snell v5 quic: envelope too short"));
    }
    let salt = &packet[..SALT];
    let rest = &packet[SALT..];
    let mut aead = Aead::new(psk, salt)?;
    let header = aead
        .open(&rest[..HEADER_CIPHER], &[])
        .map_err(|_| invalid("snell v5 quic: open header failed"))?;
    if header[0] != HEADER_VERSION {
        return Err(invalid("snell v5 quic: bad header version"));
    }
    let pad_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
    let pay_off = HEADER_CIPHER + pad_len;
    let pay_end = pay_off
        .checked_add(payload_len)
        .and_then(|v| v.checked_add(TAG))
        .ok_or_else(|| invalid("snell v5 quic: length overflow"))?;
    if pay_end > rest.len() {
        return Err(invalid("snell v5 quic: truncated payload"));
    }
    let payload = aead
        .open(&rest[pay_off..pay_end], &[])
        .map_err(|_| invalid("snell v5 quic: open payload failed"))?;
    if payload.len() < 5 || payload[0] != REQUEST_VERSION || payload[1] == 0 {
        return Err(invalid("snell v5 quic: invalid request header"));
    }
    let client_id_len = payload[2] as usize;
    let host_len_off = 3 + client_id_len;
    let host_len = *payload
        .get(host_len_off)
        .ok_or_else(|| invalid("snell v5 quic: truncated host len"))? as usize;
    let host_start = host_len_off + 1;
    let port_start = host_start + host_len;
    if port_start + 2 >= payload.len() {
        return Err(invalid("snell v5 quic: truncated host/port or empty inner"));
    }
    let host = std::str::from_utf8(&payload[host_start..port_start])
        .map_err(|_| invalid("snell v5 quic: non-utf8 host"))?;
    let port = u16::from_be_bytes([payload[port_start], payload[port_start + 1]]);
    let inner = payload[port_start + 2..].to_vec();
    Ok((TargetAddr::from_host(host, port), inner))
}

/// 一个 Snell v5 出站的 QUIC Proxy 会话管理器（有界数量 + 换网取消）。
#[derive(Default)]
pub(super) struct QuicHub {
    state: Mutex<QuicHubState>,
}

#[derive(Default)]
struct QuicHubState {
    active: usize,
    generation: CancellationToken,
}

impl QuicHub {
    pub(super) fn try_acquire(self: &Arc<Self>) -> Option<(QuicPermit, CancellationToken)> {
        let mut state = self.state.lock().unwrap();
        if state.active >= MAX_QUIC_SESSIONS {
            return None;
        }
        state.active += 1;
        let cancel = state.generation.clone();
        Some((QuicPermit { hub: self.clone() }, cancel))
    }

    pub(super) fn generation(&self) -> CancellationToken {
        self.state.lock().unwrap().generation.clone()
    }

    /// 网络变化 / 唤醒：取消所有活跃 QUIC Proxy 会话。
    pub(super) fn clear(&self) {
        let mut state = self.state.lock().unwrap();
        state.generation.cancel();
        state.generation = CancellationToken::new();
    }

    #[cfg(test)]
    pub(super) fn active_count(&self) -> usize {
        self.state.lock().unwrap().active
    }
}

pub(super) struct QuicPermit {
    hub: Arc<QuicHub>,
}

impl Drop for QuicPermit {
    fn drop(&mut self) {
        let mut state = self.hub.state.lock().unwrap();
        state.active = state.active.saturating_sub(1);
    }
}

struct QuicSession {
    datagrams: Arc<dyn Datagrams>,
    server_addr: SocketAddr,
    target: TargetAddr,
    cancel: CancellationToken,
    _permit: QuicPermit,
}

impl QuicSession {
    fn send_raw(&self, buf: &[u8], target: &TargetAddr) -> io::Result<()> {
        if self.cancel.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "snell v5 quic session closed",
            ));
        }
        // Snell v5 QUIC Proxy Mode 按本地端口 1:1 绑定单一目标，禁止静默错发到不同目标。
        let same_target = match (&self.target, target) {
            (TargetAddr::Ip(a), TargetAddr::Ip(b)) => {
                a.ip().to_canonical() == b.ip().to_canonical() && a.port() == b.port()
            }
            (a, b) => a == b,
        };
        if !same_target {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "snell v5 quic session target mismatch",
            ));
        }
        match self.datagrams.try_send_to(buf, self.server_addr) {
            Ok(()) => Ok(()),
            // UDP 语义：发送缓冲瞬时满（WouldBlock / ENOBUFS 等）按丢包处理，由 QUIC 重传。
            Err(err) if crate::is_transient_udp_send_error(&err) => Ok(()),
            Err(err) => Err(err),
        }
    }

    async fn recv_raw(&self, buf: &mut [u8]) -> io::Result<(usize, TargetAddr)> {
        let expected_ip = self.server_addr.ip().to_canonical();
        let expected_port = self.server_addr.port();
        loop {
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "snell v5 quic session closed",
                    ));
                }
                res = self.datagrams.recv_from(buf) => {
                    let (n, from) = res?;
                    if from.ip().to_canonical() == expected_ip && from.port() == expected_port {
                        return Ok((n, self.target.clone()));
                    }
                }
            }
        }
    }
}

#[derive(Clone)]
enum Backend {
    Quic(Arc<QuicSession>),
    Tcp(Arc<dyn PacketConn>),
}

#[derive(Clone)]
enum V5State {
    Pending,
    Ready(Backend),
    Failed(String),
}

/// Snell v5 的延迟判别 UDP 会话：
/// 首包为 QUIC Initial 时走 QUIC Proxy Mode（UDP-over-UDP），否则走常规 UDP-over-TCP。
pub(super) struct V5Packet {
    outbound: Arc<SnellOutbound>,
    first_target: TargetAddr,
    hub_cancel: CancellationToken,
    init_lock: tokio::sync::Mutex<()>,
    ready_tx: watch::Sender<V5State>,
    ready_rx: watch::Receiver<V5State>,
}

impl V5Packet {
    pub(super) fn new(outbound: Arc<SnellOutbound>, first_target: TargetAddr) -> Self {
        let hub_cancel = outbound.quic_hub.generation();
        let (ready_tx, ready_rx) = watch::channel(V5State::Pending);
        Self {
            outbound,
            first_target,
            hub_cancel,
            init_lock: tokio::sync::Mutex::new(()),
            ready_tx,
            ready_rx,
        }
    }

    async fn try_open_quic(
        &self,
        first_packet: &[u8],
        target: &TargetAddr,
    ) -> io::Result<Option<Arc<QuicSession>>> {
        let Some((permit, cancel)) = self.outbound.quic_hub.try_acquire() else {
            log::debug!(
                "snell {}: QUIC proxy session limit ({MAX_QUIC_SESSIONS}) reached; falling back to UDP-over-TCP",
                self.outbound.name
            );
            return Ok(None);
        };
        let server_addr = match resolve_prefer_v4(
            self.outbound.proxy_resolver.as_ref(),
            &self.outbound.cfg.spec.server,
        )
        .await
        {
            Ok(addr) => addr,
            Err(err) => {
                log::debug!(
                    "snell {}: QUIC proxy server resolve failed ({err}); falling back to UDP-over-TCP",
                    self.outbound.name
                );
                return Ok(None);
            }
        };
        let envelope = match encode_quic_envelope(self.outbound.cfg.psk(), target, first_packet) {
            Ok(env) => env,
            Err(err) => {
                log::debug!(
                    "snell {}: QUIC proxy envelope failed ({err}); falling back to UDP-over-TCP",
                    self.outbound.name
                );
                return Ok(None);
            }
        };
        let datagrams = match self.outbound.datagrams.bind(server_addr).await {
            Ok(d) => d,
            Err(err) => {
                log::debug!(
                    "snell {}: QUIC proxy UDP bind failed ({err}); falling back to UDP-over-TCP",
                    self.outbound.name
                );
                return Ok(None);
            }
        };
        // 首包信封用于建立服务端 UDP 映射：含 WouldBlock 在内的任何发送失败都不得提交 QUIC 后端，
        // 否则服务端未建映射，后续裸 QUIC 包会被全部丢弃。
        if let Err(err) = datagrams.try_send_to(&envelope, server_addr) {
            log::debug!(
                "snell {}: QUIC proxy initial send failed ({err}); falling back to UDP-over-TCP",
                self.outbound.name
            );
            return Ok(None);
        }
        log::debug!(
            "snell {}: opened QUIC proxy UDP session to {server_addr} for {target}",
            self.outbound.name
        );
        Ok(Some(Arc::new(QuicSession {
            datagrams,
            server_addr,
            target: target.clone(),
            cancel,
            _permit: permit,
        })))
    }
}

#[async_trait]
impl PacketConn for V5Packet {
    async fn send_to(&self, buf: &[u8], target: &TargetAddr) -> io::Result<()> {
        let state = self.ready_rx.borrow().clone();
        match state {
            V5State::Ready(Backend::Quic(session)) => return session.send_raw(buf, target),
            V5State::Ready(Backend::Tcp(pc)) => return pc.send_to(buf, target).await,
            V5State::Failed(msg) => return Err(io::Error::other(msg)),
            V5State::Pending => {}
        }
        let _guard = self.init_lock.lock().await;
        let state = self.ready_rx.borrow().clone();
        match state {
            V5State::Ready(Backend::Quic(session)) => return session.send_raw(buf, target),
            V5State::Ready(Backend::Tcp(pc)) => return pc.send_to(buf, target).await,
            V5State::Failed(msg) => return Err(io::Error::other(msg)),
            V5State::Pending => {}
        }
        if is_quic_initial(buf) {
            if let Some(session) = self.try_open_quic(buf, target).await? {
                let _ = self.ready_tx.send(V5State::Ready(Backend::Quic(session)));
                return Ok(());
            }
        }
        let pc: Arc<dyn PacketConn> = match self
            .outbound
            .bind_udp_over_tcp(&self.first_target)
            .await
        {
            Ok(pc) => Arc::from(pc),
            Err(err) => {
                // 通知可能正在等待的 recv_from 立刻结束，不再无限期挂起。
                let _ = self.ready_tx.send(V5State::Failed(err.to_string()));
                return Err(err);
            }
        };
        let _ = self
            .ready_tx
            .send(V5State::Ready(Backend::Tcp(pc.clone())));
        pc.send_to(buf, target).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, TargetAddr)> {
        let backend = {
            let mut rx = self.ready_rx.clone();
            loop {
                match rx.borrow_and_update().clone() {
                    V5State::Ready(b) => break b,
                    V5State::Failed(msg) => return Err(io::Error::other(msg)),
                    V5State::Pending => {}
                }
                tokio::select! {
                    biased;
                    _ = self.hub_cancel.cancelled() => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "snell v5 udp session closed",
                        ));
                    }
                    changed = rx.changed() => {
                        if changed.is_err() {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "snell v5 udp session closed",
                            ));
                        }
                    }
                }
            }
        };
        match backend {
            Backend::Quic(session) => session.recv_raw(buf).await,
            Backend::Tcp(pc) => pc.recv_from(buf).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BoxStream, Dialer, Outbound, Resolver};
    use oryn_config::{SnellMode, SnellSpec, SnellVersion};
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::net::UdpSocket;

    fn sample_quic_initial(version: u32) -> Vec<u8> {
        let mut pkt = vec![0u8; 1200];
        let ty = if version == QUIC_V2 { 1u8 } else { 0u8 };
        pkt[0] = 0xc0 | (ty << 4);
        pkt[1..5].copy_from_slice(&version.to_be_bytes());
        pkt[5] = 8; // dcid len
        pkt[6..14].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        pkt[14] = 4; // scid len
        pkt[15..19].copy_from_slice(&[9, 10, 11, 12]);
        pkt
    }

    #[test]
    fn quic_initial_detection_v1_v2_and_negative() {
        assert!(is_quic_initial(&sample_quic_initial(QUIC_V1)));
        assert!(is_quic_initial(&sample_quic_initial(QUIC_V2)));
        // 非 Initial 的长包头（Handshake = 0x02）
        let mut hs = sample_quic_initial(QUIC_V1);
        hs[0] = 0xe0;
        assert!(!is_quic_initial(&hs));
        // 短包头
        let mut short = sample_quic_initial(QUIC_V1);
        short[0] = 0x40;
        assert!(!is_quic_initial(&short));
        // 普通 DNS 查询
        assert!(!is_quic_initial(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"));
    }

    #[test]
    fn quic_envelope_roundtrip_matches_v5_wire_layout() {
        let psk = b"test-psk-v5-2026";
        let target = TargetAddr::Domain("www.cloudflare.com".into(), 443);
        let inner = sample_quic_initial(QUIC_V1);
        let env = encode_quic_envelope(psk, &target, &inner).unwrap();
        // 16(salt) + 23(hdr) + (3 + 1 + 18 + 2 + 1200) + 16(tag) = 1279
        assert_eq!(env.len(), 16 + 23 + (3 + 1 + 18 + 2 + 1200) + 16);
        let (got_target, got_inner) = decode_quic_envelope(psk, &env).unwrap();
        assert_eq!(got_target, target);
        assert_eq!(got_inner, inner);
        // 错误 PSK 必须认证失败
        assert!(decode_quic_envelope(b"wrong-psk", &env).is_err());
    }

    struct CountingDialer(AtomicUsize);
    #[async_trait]
    impl Dialer for CountingDialer {
        async fn dial_tcp(&self, _: &TargetAddr) -> io::Result<BoxStream> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "tcp should not be dialed for QUIC proxy mode",
            ))
        }
    }

    struct LocalResolver;
    #[async_trait]
    impl Resolver for LocalResolver {
        async fn resolve(&self, _: &str) -> io::Result<Vec<IpAddr>> {
            Ok(vec!["127.0.0.1".parse().unwrap()])
        }
    }

    #[tokio::test]
    async fn v5_quic_proxy_wraps_first_packet_and_relays_subsequent_raw() {
        let server_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_udp.local_addr().unwrap();
        let psk = "snell-v5-quic-secret";
        let psk_bytes = psk.as_bytes().to_vec();

        // 模拟 Snell v5 服务端 UDP QUIC Proxy 端口：首包解信封，后续包原样接收与回传。
        let srv = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (n1, client_addr) = server_udp.recv_from(&mut buf).await.unwrap();
            let (target, inner1) = decode_quic_envelope(&psk_bytes, &buf[..n1]).unwrap();
            assert_eq!(target, TargetAddr::Domain("quic.example.com".into(), 443));
            assert_eq!(inner1, sample_quic_initial(QUIC_V1));
            // 服务端回传原始 QUIC 响应包（无 Snell 封装）
            server_udp
                .send_to(b"raw-quic-server-hello", client_addr)
                .await
                .unwrap();

            // 第二个客户端包必须是原始未封装数据，且来自同一 client_addr
            let (n2, client_addr2) = server_udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(client_addr2, client_addr);
            assert_eq!(&buf[..n2], b"raw-quic-1rtt-data");
            server_udp
                .send_to(b"raw-quic-server-data", client_addr)
                .await
                .unwrap();
        });

        let spec = SnellSpec {
            server: TargetAddr::Ip(server_addr),
            psk: psk.into(),
            version: SnellVersion::V5,
            obfs: None,
            mode: SnellMode::Default,
            userkey: None,
            client_fingerprint: "chrome".into(),
            reuse: true,
            udp: true,
        };
        let dialer = Arc::new(CountingDialer(AtomicUsize::new(0)));
        let out = SnellOutbound::new(
            "S5".into(),
            spec,
            dialer.clone(),
            Arc::new(LocalResolver),
            Arc::new(LocalResolver),
            Arc::new(oryn_udp::UdpFactory),
        );

        let target = TargetAddr::Domain("quic.example.com".into(), 443);
        let pc = out.bind_udp(&target).await.unwrap();
        assert_eq!(out.quic_hub.active_count(), 0);

        // 首包是 QUIC Initial：不拨 TCP，走 UDP-over-UDP 信封
        pc.send_to(&sample_quic_initial(QUIC_V1), &target)
            .await
            .unwrap();
        assert_eq!(dialer.0.load(Ordering::SeqCst), 0);
        assert_eq!(out.quic_hub.active_count(), 1);

        let mut rbuf = [0u8; 2048];
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), pc.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..n], b"raw-quic-server-hello");
        assert_eq!(from, target);

        // 后续包直接原始发送与接收
        pc.send_to(b"raw-quic-1rtt-data", &target).await.unwrap();
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), pc.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..n], b"raw-quic-server-data");
        assert_eq!(from, target);

        srv.await.unwrap();
        drop(pc);
        assert_eq!(out.quic_hub.active_count(), 0);
    }

    #[tokio::test]
    async fn v5_non_quic_falls_back_to_udp_over_tcp_and_network_change_closes_quic() {
        let server_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_udp.local_addr().unwrap();
        let spec = SnellSpec {
            server: TargetAddr::Ip(server_addr),
            psk: "snell-v5-quic-secret".into(),
            version: SnellVersion::V5,
            obfs: None,
            mode: SnellMode::Default,
            userkey: None,
            client_fingerprint: "chrome".into(),
            reuse: true,
            udp: true,
        };
        let dialer = Arc::new(CountingDialer(AtomicUsize::new(0)));
        let out = SnellOutbound::new(
            "S5".into(),
            spec,
            dialer.clone(),
            Arc::new(LocalResolver),
            Arc::new(LocalResolver),
            Arc::new(oryn_udp::UdpFactory),
        );

        // 1. 非 QUIC 数据报必须走 TCP（UDP-over-TCP）而非 UDP QUIC Proxy
        let target = TargetAddr::Ip("8.8.8.8:53".parse().unwrap());
        let pc_dns = out.bind_udp(&target).await.unwrap();
        assert!(pc_dns.send_to(b"not-a-quic-packet", &target).await.is_err());
        assert_eq!(dialer.0.load(Ordering::SeqCst), 1);
        assert_eq!(out.quic_hub.active_count(), 0);

        // 2. QUIC 会话在 on_network_changed 后立即结束并释放名额
        let q_target = TargetAddr::Domain("quic.example.com".into(), 443);
        let pc_q = out.bind_udp(&q_target).await.unwrap();
        pc_q.send_to(&sample_quic_initial(QUIC_V2), &q_target)
            .await
            .unwrap();
        assert_eq!(out.quic_hub.active_count(), 1);
        out.session_control().unwrap().on_network_changed();
        let mut buf = [0u8; 64];
        assert!(tokio::time::timeout(Duration::from_secs(1), pc_q.recv_from(&mut buf))
            .await
            .unwrap()
            .is_err());
        assert!(pc_q.send_to(b"after-change", &q_target).await.is_err());
        drop(pc_q);
        assert_eq!(out.quic_hub.active_count(), 0);
    }

    #[tokio::test]
    async fn v4_never_uses_quic_proxy_mode() {
        let server_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_udp.local_addr().unwrap();
        let spec = SnellSpec {
            server: TargetAddr::Ip(server_addr),
            psk: "snell-v4-secret".into(),
            version: SnellVersion::V4,
            obfs: None,
            mode: SnellMode::Default,
            userkey: None,
            client_fingerprint: "chrome".into(),
            reuse: true,
            udp: true,
        };
        let dialer = Arc::new(CountingDialer(AtomicUsize::new(0)));
        let out = SnellOutbound::new(
            "S4".into(),
            spec,
            dialer.clone(),
            Arc::new(LocalResolver),
            Arc::new(LocalResolver),
            Arc::new(oryn_udp::UdpFactory),
        );
        // v4 直接走 TCP 建连，不进入 QUIC Proxy Mode
        let q_target = TargetAddr::Domain("quic.example.com".into(), 443);
        assert!(out.bind_udp(&q_target).await.is_err());
        assert_eq!(dialer.0.load(Ordering::SeqCst), 1);
    }
}
