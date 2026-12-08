//! 每个出站一条 QUIC 连接。失败重试有上限，没有后台空转。

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use oryn_udp::{DatagramFactory, Datagrams};
use quinn::congestion::{BbrConfig, CubicConfig, NewRenoConfig};
use tokio::sync::{watch, Mutex as AsyncMutex};
use tokio::task::JoinHandle;

use crate::brutal::BrutalFactory;
use crate::socket::{HopPort, Obfs, QuicSocket};
use crate::{
    DATAGRAM_RECEIVE, DATAGRAM_SEND, MAX_BIDI, MAX_UDP_PAYLOAD, MAX_UNI, RECEIVE_WINDOW,
    BRUTAL_SEND_WINDOW, SEND_WINDOW, STREAM_RECEIVE_WINDOW,
};

#[derive(Clone, Copy)]
pub enum Congestion {
    Bbr,
    Cubic,
    NewReno,
}

pub struct Hop {
    pub ranges: Vec<(u16, u16)>,
    pub count: u32,
    pub min: Duration,
    pub max: Duration,
}

pub struct QuicParams {
    /// 创建到对端的数据报通道：直连是 UDP 套接字，`dialer-proxy` 时经由另一个出站。
    pub datagrams: Arc<dyn DatagramFactory>,
    pub alpn: Vec<Vec<u8>>,
    pub skip_verify: bool,
    pub fingerprint: Option<[u8; 32]>,
    pub disable_sni: bool,
    pub congestion: Congestion,
    /// 配置了上传带宽时存在。认证之后可以改小。
    pub brutal_rate: Option<Arc<AtomicU64>>,
    pub obfs: Option<Obfs>,
    pub hop: Option<Hop>,
    /// 对端在 NAT 之后时（Hysteria2 Realm），由它打洞并给出数据报通道与对端地址；
    /// 此时 `connection` 的地址参数只用来判断是否复用现有连接。
    pub rendezvous: Option<Arc<dyn Rendezvous>>,
    /// 有会话票据时以 0-RTT 发起连接（TUIC `reduce-rtt`）。服务器拒绝时，0-RTT 期间打开的流会失败。
    pub zero_rtt: bool,
    /// QUIC 层保活（PING）间隔。`None` 时连接空闲 30 s 即关闭，其上仍打开的流随之失效；
    /// 协议自带心跳（TUIC）或不需要长连接的出站保持 `None`。
    pub keep_alive: Option<Duration>,
}

impl QuicParams {
    /// 构建带默认参数的 `QuicParams`（BBR、无混淆、无端口跳跃、无 0-RTT、无保活）。
    pub fn new(datagrams: Arc<dyn DatagramFactory>) -> Self {
        Self {
            datagrams,
            alpn: Vec::new(),
            skip_verify: false,
            fingerprint: None,
            disable_sni: false,
            congestion: Congestion::Bbr,
            brutal_rate: None,
            obfs: None,
            hop: None,
            rendezvous: None,
            zero_rtt: false,
            keep_alive: None,
        }
    }
}

#[async_trait::async_trait]
pub trait Rendezvous: Send + Sync {
    /// 打通到对端的路径，返回已打洞的数据报通道与对端的实际地址。
    async fn establish(&self) -> std::io::Result<(Arc<dyn Datagrams>, SocketAddr)>;
}

/// 被服务器接受的 0-RTT 连接数，仅供测试与诊断。
static ZERO_RTT_ACCEPTED: AtomicU64 = AtomicU64::new(0);

pub fn zero_rtt_accepted() -> u64 {
    ZERO_RTT_ACCEPTED.load(Ordering::Relaxed)
}

/// 0-RTT 连接的握手结果：`None` 为仍在握手，`Some(true)` 为 0-RTT 被接受，`Some(false)` 为被拒绝或握手失败。
pub type Handshake = watch::Receiver<Option<bool>>;

struct Live {
    conn: quinn::Connection,
    // 端点拥有套接字。丢掉它会拆掉连接。
    _endpoint: quinn::Endpoint,
    epoch: u64,
    handshake: Option<Handshake>,
}

pub struct QuicClient {
    params: QuicParams,
    dial: AsyncMutex<()>,
    live: Arc<Mutex<Option<Live>>>,
    epoch: AtomicU64,
    epoch_tx: watch::Sender<u64>,
    asleep: Arc<AtomicBool>,
    use_brutal: AtomicBool,
    hop_port: Arc<HopPort>,
    hop_task: Arc<Mutex<Option<JoinHandle<()>>>>,
    /// TLS 配置跨连接复用，会话票据才能留到下一次拨号。
    tls: OnceLock<quinn::ClientConfig>,
    transport_override: Option<Arc<quinn::TransportConfig>>,
}

impl QuicClient {
    pub fn new(params: QuicParams) -> Arc<Self> {
        Self::configured(params, None, None)
    }

    /// 专用协议（JLS）提供独立 TLS 配置与有界传输参数，不改变普通 QUIC 路径。
    pub fn with_config(
        params: QuicParams,
        tls: quinn::ClientConfig,
        transport: Arc<quinn::TransportConfig>,
    ) -> Arc<Self> {
        Self::configured(params, Some(tls), Some(transport))
    }
    fn configured(
        params: QuicParams,
        tls_config: Option<quinn::ClientConfig>,
        transport_override: Option<Arc<quinn::TransportConfig>>,
    ) -> Arc<Self> {
        // 初始端口在区间集合内随机选取（与 Hysteria2 规范一致），避免冷启动固定打首个端口
        let initial = params
            .hop
            .as_ref()
            .map(|hop| pick(&hop.ranges, hop.count, rand::random()))
            .unwrap_or(0);
        let use_brutal = params.brutal_rate.is_some();
        let (epoch_tx, _) = watch::channel(0u64);
        let client = Arc::new(Self {
            params,
            dial: AsyncMutex::new(()),
            live: Arc::new(Mutex::new(None)),
            epoch: AtomicU64::new(0),
            epoch_tx,
            asleep: Arc::new(AtomicBool::new(false)),
            use_brutal: AtomicBool::new(use_brutal),
            hop_port: Arc::new(HopPort(std::sync::atomic::AtomicU16::new(initial))),
            hop_task: Arc::new(Mutex::new(None)),
            tls: OnceLock::new(),
            transport_override,
        });
        if let Some(tls) = tls_config {
            let _ = client.tls.set(tls);
        }
        client
    }

    /// 惰性启动端口跳跃任务（首次拨号启动；休眠或连接已空闲关闭时自动退出，下次建连再按需拉起）。
    fn ensure_hop_task(&self) {
        let Some(hop) = self.params.hop.as_ref().filter(|h| h.count > 1) else {
            return;
        };
        let mut slot = self.hop_task.lock().unwrap();
        if slot.as_ref().is_some_and(|t| !t.is_finished()) {
            return;
        }
        let port = self.hop_port.clone();
        let asleep = self.asleep.clone();
        let live = Arc::downgrade(&self.live);
        let hop_slot = Arc::downgrade(&self.hop_task);
        let ranges = hop.ranges.clone();
        let count = hop.count;
        let min = hop.min;
        let max = hop.max;
        let task = tokio::spawn(async move {
            loop {
                let wait = hop_delay(min, max, rand::random());
                tokio::time::sleep(wait).await;
                let alive = !asleep.load(Ordering::Relaxed)
                    && live.upgrade().is_some_and(|l| {
                        l.lock()
                            .unwrap()
                            .as_ref()
                            .is_some_and(|cur| cur.conn.close_reason().is_none())
                    });
                if !alive {
                    if let Some(s) = hop_slot.upgrade() {
                        *s.lock().unwrap() = None;
                    }
                    break;
                }
                let current = port.0.load(Ordering::Relaxed);
                let mut next = pick(&ranges, count, rand::random());
                if next == current {
                    next = pick(&ranges, count, rand::random());
                }
                port.0.store(next, Ordering::Relaxed);
            }
        });
        *slot = Some(task);
    }

    pub fn on_network_changed(&self) {
        self.bump_and_close(b"network changed");
    }

    pub fn on_sleep(&self) {
        self.asleep.store(true, Ordering::Relaxed);
        if let Some(task) = self.hop_task.lock().unwrap().take() {
            task.abort();
        }
        // 启用了 QUIC keep-alive 的连接若不关闭，quinn 在休眠期间会持续发 PING 唤醒射频
        if self.params.keep_alive.is_some() {
            self.bump_and_close(b"sleep");
        }
    }

    pub fn on_wake(&self) {
        self.asleep.store(false, Ordering::Relaxed);
        self.bump_and_close(b"wake");
    }

    /// 改用 BBR。拥塞控制器在建连时确定，所以要关掉当前连接；只在真正从 Brutal 切换时关一次，
    /// 之后每条新连接认证时再收到 `auto` 不再关闭（否则每条连接都会被立刻拆掉）。
    /// 返回是否关闭了当前连接，调用方据此在新连接上重试。
    pub fn disable_brutal(&self) -> bool {
        if self.use_brutal.swap(false, Ordering::Relaxed) {
            self.bump_and_close(b"bbr");
            true
        } else {
            false
        }
    }

    /// 恢复配置的 Brutal；与 disable_brutal 对称，仅模式变化时重建连接。
    /// 调用方须先更新协商速率；没有配置上传带宽时不能启用。
    pub fn enable_brutal(&self) -> bool {
        if self.params.brutal_rate.is_some() && !self.use_brutal.swap(true, Ordering::Relaxed) {
            self.bump_and_close(b"brutal");
            true
        } else {
            false
        }
    }

    /// `conn` 若是仍可能在握手中的 0-RTT 连接，返回其握手结果。
    pub fn handshake(&self, conn: &quinn::Connection) -> Option<Handshake> {
        let live = self.live.lock().unwrap();
        let live = live.as_ref()?;
        if live.conn.stable_id() != conn.stable_id() {
            return None;
        }
        live.handshake.clone()
    }

    pub fn is_asleep(&self) -> bool {
        self.asleep.load(Ordering::Relaxed)
    }

    fn bump_and_close(&self, reason: &[u8]) {
        let next = self.epoch.fetch_add(1, Ordering::Relaxed) + 1;
        // send_replace 在当前无订阅者时也会更新最新代次，避免后续新订阅者读到旧代次而误判取消
        self.epoch_tx.send_replace(next);
        if let Some(live) = self.live.lock().unwrap().take() {
            live.conn.close(0u32.into(), reason);
        }
    }

    /// 同步快路径：已有未关闭且属于当前 epoch 的连接时直接返回，无需 DNS 解析或异步拨号锁。
    pub fn live_connection(&self) -> Option<quinn::Connection> {
        let epoch = self.epoch.load(Ordering::Relaxed);
        let live = self.live.lock().unwrap();
        let live = live.as_ref()?;
        (live.epoch == epoch && live.conn.close_reason().is_none()).then(|| live.conn.clone())
    }

    /// 复用现有连接；无可用连接时调用 `resolve` 解析多个候选地址并依次快速回退拨号。
    pub async fn connection_with_addrs<F, Fut>(
        &self,
        resolve: F,
    ) -> std::io::Result<quinn::Connection>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = std::io::Result<(Vec<SocketAddr>, String)>>,
    {
        if let Some(conn) = self.live_connection() {
            return Ok(conn);
        }
        let _guard = self.dial.lock().await;
        if let Some(conn) = self.live_connection() {
            return Ok(conn);
        }
        let (peers, server_name) = resolve().await?;
        if peers.is_empty() {
            return Err(std::io::Error::other("no QUIC server address"));
        }
        let epoch = self.epoch.load(Ordering::Relaxed);
        if let Some(live) = self.live.lock().unwrap().as_ref() {
            if live.epoch == epoch && live.conn.close_reason().is_none() {
                return Ok(live.conn.clone());
            }
        }
        self.dial_loop(&peers, &server_name, epoch).await
    }

    /// 复用现有连接；只有无可用连接时才调用 `resolve` 解析服务器地址并拨号。
    pub async fn connection_with<F, Fut>(
        &self,
        resolve: F,
    ) -> std::io::Result<quinn::Connection>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = std::io::Result<(IpAddr, String, u16)>>,
    {
        self.connection_with_addrs(|| async {
            let (ip, name, port) = resolve().await?;
            Ok((vec![SocketAddr::new(ip, port)], name))
        })
        .await
    }

    /// 复用现有连接；连接已关闭或经历了网络变化 / 唤醒（epoch 变化）才重新拨号。
    ///
    /// 不因 `peer_ip` 与现有连接不同而重拨：服务器域名多条 A 记录轮换（CDN 常见）时，
    /// 每次解析得到的地址都可能不同，按地址重拨会让新 Flow 反复关闭仍健康的连接与其上全部活动流。
    pub async fn connection(
        &self,
        peer_ip: IpAddr,
        server_name: &str,
        stable_port: u16,
    ) -> std::io::Result<quinn::Connection> {
        if let Some(conn) = self.live_connection() {
            return Ok(conn);
        }
        let _guard = self.dial.lock().await;
        let peer = SocketAddr::new(peer_ip, stable_port);
        let epoch = self.epoch.load(Ordering::Relaxed);
        if let Some(live) = self.live.lock().unwrap().as_ref() {
            if live.epoch == epoch && live.conn.close_reason().is_none() {
                return Ok(live.conn.clone());
            }
        }
        self.dial_loop(&[peer], server_name, epoch).await
    }

    async fn dial_loop(
        &self,
        peers: &[SocketAddr],
        server_name: &str,
        epoch: u64,
    ) -> std::io::Result<quinn::Connection> {
        let mut epoch_rx = self.epoch_tx.subscribe();
        let mut delay = Duration::from_secs(1);
        let mut last = std::io::Error::other("quic connect failed");
        let attempts = peers.len().clamp(3, 4);
        for attempt in 0..attempts {
            if self.epoch.load(Ordering::Relaxed) != epoch {
                return Err(std::io::Error::other("quic connect cancelled"));
            }
            let peer = peers[attempt % peers.len()];
            let dial = self.dial_once(peer, server_name, epoch);
            let outcome = tokio::select! {
                biased;
                _ = epoch_rx.wait_for(|e| *e != epoch) => {
                    return Err(std::io::Error::other("quic connect cancelled"));
                }
                res = dial => res,
            };
            match outcome {
                Ok(conn) => return Ok(conn),
                Err(err) => {
                    last = err;
                    if attempt + 1 == attempts {
                        break;
                    }
                    // 还有未尝试的候选 IP 时立即切换，避免等 1s 退避；回到已试过的地址才退避。
                    if attempt + 1 < peers.len() {
                        continue;
                    }
                    tokio::select! {
                        biased;
                        _ = epoch_rx.wait_for(|e| *e != epoch) => {
                            return Err(std::io::Error::other("quic connect cancelled"));
                        }
                        _ = tokio::time::sleep(delay) => {}
                    }
                    delay = (delay * 2).min(Duration::from_secs(4));
                }
            }
        }
        Err(last)
    }

    async fn dial_once(
        &self,
        peer: SocketAddr,
        server_name: &str,
        epoch: u64,
    ) -> std::io::Result<quinn::Connection> {
        self.ensure_hop_task();
        if self.hop_port.0.load(Ordering::Relaxed) == 0 {
            self.hop_port.0.store(peer.port(), Ordering::Relaxed);
        }
        // Brutal 是否生效在建连时确定（模式切换会重建连接），速率本身可在认证后调低
        let pace = self
            .params
            .brutal_rate
            .clone()
            .filter(|_| self.use_brutal.load(Ordering::Relaxed));
        // 直连且无混淆 / 无端口跳跃 / 无 Brutal 步调 / 无打洞时，直接把 OS UDP 套接字交给 quinn：
        // 绕开 QuicSocket 的双任务、双 channel 与多次拷贝，并开启 quinn 原生 recvmmsg/sendmmsg/GSO/PMTUD。
        let (endpoint, remote) = if self.params.rendezvous.is_none()
            && self.params.obfs.is_none()
            && self.params.hop.is_none()
            && pace.is_none()
        {
            if let Some(std_udp) = self.params.datagrams.bind_std_udp(peer) {
                let endpoint = quinn::Endpoint::new(
                    quinn::EndpointConfig::default(),
                    None,
                    std_udp?,
                    Arc::new(quinn::TokioRuntime),
                )?;
                (endpoint, peer)
            } else {
                let udp = self.params.datagrams.bind(peer).await?;
                let socket = QuicSocket::bind(udp, peer, self.hop_port.clone(), None, None)?;
                let endpoint = quinn::Endpoint::new_with_abstract_socket(
                    quinn::EndpointConfig::default(),
                    None,
                    socket,
                    Arc::new(quinn::TokioRuntime),
                )?;
                (endpoint, peer)
            }
        } else {
            let (udp, remote) = match &self.params.rendezvous {
                Some(rendezvous) => rendezvous.establish().await?,
                None => (self.params.datagrams.bind(peer).await?, peer),
            };
            // 打洞得到的对端端口不能被跳跃端口改写
            let hop = match &self.params.rendezvous {
                Some(_) => Arc::new(HopPort(std::sync::atomic::AtomicU16::new(0))),
                None => self.hop_port.clone(),
            };
            let socket = QuicSocket::bind(udp, remote, hop, self.params.obfs.clone(), pace)?;
            let endpoint = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                socket,
                Arc::new(quinn::TokioRuntime),
            )?;
            (endpoint, remote)
        };
        let alpn = self
            .params
            .alpn
            .iter()
            .map(|item| item.as_slice())
            .collect::<Vec<_>>();
        let mut config = match self.tls.get() {
            Some(config) => config.clone(),
            None => {
                let config = oryn_tls::quic_client_config_ex(
                    &alpn,
                    self.params.skip_verify,
                    self.params.fingerprint,
                    !self.params.disable_sni,
                    self.params.zero_rtt,
                )?;
                self.tls.get_or_init(|| config).clone()
            }
        };
        config.transport_config(match &self.transport_override {
            Some(t) => t.clone(),
            None => Arc::new(self.transport()?),
        });
        let connecting = endpoint
            .connect_with(config, remote, server_name)
            .map_err(std::io::Error::other)?;
        let (conn, handshake) = match self.zero_rtt(connecting) {
            Ok((conn, handshake)) => (conn, Some(handshake)),
            Err(connecting) => {
                match tokio::time::timeout(Duration::from_secs(10), connecting).await {
                    Ok(result) => (result.map_err(std::io::Error::other)?, None),
                    Err(_) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "quic handshake timed out",
                        ))
                    }
                }
            }
        };
        if self.epoch.load(Ordering::Relaxed) != epoch {
            conn.close(0u32.into(), b"cancelled");
            return Err(std::io::Error::other("quic connect cancelled"));
        }
        let previous = self.live.lock().unwrap().replace(Live {
            conn: conn.clone(),
            _endpoint: endpoint,
            epoch,
            handshake,
        });
        if let Some(previous) = previous {
            previous.conn.close(0u32.into(), b"replaced");
        }
        Ok(conn)
    }

    /// 有票据且启用了 0-RTT 时立即返回连接；握手在后台完成，超时则关闭连接。
    fn zero_rtt(
        &self,
        connecting: quinn::Connecting,
    ) -> Result<(quinn::Connection, Handshake), quinn::Connecting> {
        if !self.params.zero_rtt {
            return Err(connecting);
        }
        let (conn, accepted) = connecting.into_0rtt()?;
        let (tx, rx) = watch::channel(None);
        let watched = conn.clone();
        tokio::spawn(async move {
            let accepted = match tokio::time::timeout(Duration::from_secs(10), accepted).await {
                Ok(accepted) => accepted,
                Err(_) => {
                    watched.close(0u32.into(), b"handshake timeout");
                    false
                }
            };
            if accepted {
                ZERO_RTT_ACCEPTED.fetch_add(1, Ordering::Relaxed);
            }
            let _ = tx.send(Some(accepted));
        });
        Ok((conn, rx))
    }

    fn transport(&self) -> std::io::Result<quinn::TransportConfig> {
        let mut transport = quinn::TransportConfig::default();
        let brutal = self.use_brutal.load(Ordering::Relaxed) && self.params.brutal_rate.is_some();
        let idle = Duration::from_secs(30)
            .try_into()
            .map_err(std::io::Error::other)?;
        transport
            .max_idle_timeout(Some(idle))
            .keep_alive_interval(self.params.keep_alive)
            .stream_receive_window(quinn::VarInt::from_u32(STREAM_RECEIVE_WINDOW))
            .receive_window(quinn::VarInt::from_u32(RECEIVE_WINDOW))
            .send_window(if brutal {
                BRUTAL_SEND_WINDOW
            } else {
                SEND_WINDOW
            })
            .max_concurrent_bidi_streams(quinn::VarInt::from_u32(MAX_BIDI as u32))
            .max_concurrent_uni_streams(quinn::VarInt::from_u32(MAX_UNI as u32))
            .datagram_receive_buffer_size(Some(DATAGRAM_RECEIVE))
            .datagram_send_buffer_size(DATAGRAM_SEND)
            .initial_mtu(MAX_UDP_PAYLOAD);
        let factory: Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> =
            if self.use_brutal.load(Ordering::Relaxed) {
                if let Some(rate) = &self.params.brutal_rate {
                    Arc::new(BrutalFactory { rate: rate.clone() })
                } else {
                    Arc::new(BbrConfig::default())
                }
            } else {
                match self.params.congestion {
                    Congestion::Bbr => Arc::new(BbrConfig::default()),
                    Congestion::Cubic => Arc::new(CubicConfig::default()),
                    Congestion::NewReno => Arc::new(NewRenoConfig::default()),
                }
            };
        transport.congestion_controller_factory(factory);
        Ok(transport)
    }
}

impl Drop for QuicClient {
    fn drop(&mut self) {
        if let Some(task) = self.hop_task.lock().unwrap().take() {
            task.abort();
        }
        if let Some(live) = self.live.lock().unwrap().take() {
            live.conn.close(0u32.into(), b"drop");
        }
    }
}

fn hop_delay(min: Duration, max: Duration, n: u32) -> Duration {
    if max <= min {
        return min;
    }
    let span = (max - min).as_millis() as u64;
    min + Duration::from_millis(u64::from(n) % (span + 1))
}

fn pick(ranges: &[(u16, u16)], count: u32, n: u32) -> u16 {
    let mut left = n % count.max(1);
    for &(start, end) in ranges {
        let width = u32::from(end - start) + 1;
        if left < width {
            return start + left as u16;
        }
        left -= width;
    }
    ranges.first().map(|range| range.0).unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 本机 QUIC 服务端，空闲超时 `idle`。
    fn server(idle: Duration) -> quinn::Endpoint {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(oryn_tls::provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
            )
            .unwrap();
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
        ));
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(idle.try_into().unwrap()));
        config.transport_config(Arc::new(transport));
        quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap()
    }

    fn client(keep_alive: Option<Duration>, brutal: Option<u64>) -> Arc<QuicClient> {
        QuicClient::new(QuicParams {
            datagrams: Arc::new(oryn_udp::UdpFactory),
            alpn: Vec::new(),
            skip_verify: true,
            fingerprint: None,
            disable_sni: false,
            congestion: Congestion::Bbr,
            brutal_rate: brutal.map(|rate| Arc::new(AtomicU64::new(rate))),
            obfs: None,
            hop: None,
            rendezvous: None,
            zero_rtt: false,
            keep_alive,
        })
    }

    /// 流上写一段、空闲超过服务端空闲超时、再写一段，返回服务端是否完整收到。
    async fn survives_idle(keep_alive: Option<Duration>) -> bool {
        let endpoint = server(Duration::from_secs(1));
        let addr = endpoint.local_addr().unwrap();
        let receiver = tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let mut stream = conn.accept_uni().await.ok()?;
            stream.read_to_end(64).await.ok()
        });
        let client = client(keep_alive, None);
        let conn = client
            .connection(addr.ip(), "localhost", addr.port())
            .await
            .unwrap();
        let mut stream = conn.open_uni().await.unwrap();
        stream.write_all(b"before").await.unwrap();
        tokio::time::sleep(Duration::from_millis(2500)).await;
        let sent = stream.write_all(b"after").await.is_ok() && stream.finish().is_ok();
        let received = receiver.await.unwrap();
        sent && received.as_deref() == Some(b"beforeafter".as_slice())
    }

    /// 空闲超过服务端超时后，长连接上的流仍可用（OrynCore#14）。
    #[tokio::test]
    async fn keep_alive_keeps_idle_stream_usable() {
        assert!(
            !survives_idle(None).await,
            "without keep-alive the idle connection should time out"
        );
        assert!(
            survives_idle(Some(Duration::from_millis(300))).await,
            "keep-alive should keep the idle connection alive"
        );
    }

    /// 上传 `bytes` 字节，返回服务端收完所用的时间。
    async fn upload(rate: u64, bytes: usize) -> Duration {
        let endpoint = server(Duration::from_secs(30));
        let addr = endpoint.local_addr().unwrap();
        let receiver = tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let mut stream = conn.accept_uni().await.unwrap();
            let start = tokio::time::Instant::now();
            let data = stream.read_to_end(usize::MAX).await.unwrap();
            (data.len(), start.elapsed())
        });
        let client = client(None, Some(rate));
        let conn = client
            .connection(addr.ip(), "localhost", addr.port())
            .await
            .unwrap();
        let mut stream = conn.open_uni().await.unwrap();
        stream.write_all(&vec![0u8; bytes]).await.unwrap();
        stream.finish().unwrap();
        let (received, elapsed) = receiver.await.unwrap();
        assert_eq!(received, bytes);
        elapsed
    }

    /// 本机回环往返不到 1 ms：只靠窗口时 Brutal 远超配置速率（OrynCore#15，修复前约 340 Mbit/s）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn brutal_upload_holds_configured_rate_on_loopback() {
        // 20 Mbit/s = 2.5 MB/s，上传 2.5 MB 应约 1 s
        let elapsed = upload(2_500_000, 2_500_000).await.as_secs_f64();
        assert!(
            (0.85..1.5).contains(&elapsed),
            "brutal upload took {elapsed:.3}s, expected about 1s"
        );
    }
}
