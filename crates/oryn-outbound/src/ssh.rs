//! SSH 出站：同一出站共享一条 SSH 连接，每个 Flow 打开一个 `direct-tcpip` 通道（与 mihomo 相同）。
//!
//! SSH 协议本身由 russh（Apache-2.0，ring 后端）实现。认证依次尝试私钥与密码；配置了 `host-key` 时
//! 服务端主机公钥必须与其中之一相同；未配置时首次连接记录公钥（TOFU，数据目录下 `ssh_known_hosts`），
//! 之后必须一致，没有数据目录才退回不校验。客户端标识随机取 `SSH-2.0-OpenSSH_7.x / 8.x`。
//! UDP 默认关闭；Oryn 可显式启用 BadVPN / tun2proxy 网关，访问服务器侧网关监听地址。
mod udpgw;
use std::io;
use std::str::FromStr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use oryn_config::{SshSpec, TargetAddr};
use ring::rand::{SecureRandom, SystemRandom};
use russh::client;
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};

use crate::{
    slots::{HeldStream, Slots},
    with_timeout, BoxStream, Dialer, Outbound, PacketConn, SessionControl,
};

/// 每个通道的接收窗口：并发通道数 × 窗口决定最坏情况的内存占用。
/// 512 KiB 时单流吞吐明显受限（arm64 实测 2 MiB 提升约 85%），故取 2 MiB；
/// 32 通道 × 2 MiB ≈ 64 MiB 最坏情况，受 `tcp_slots` 上限约束。
const CHANNEL_WINDOW: u32 = 2 * 1024 * 1024;
const MAX_TCP_CHANNELS: usize = 32;
/// 通道消息缓冲：32 时多流易反压抖动，100（russh 默认）实测更稳。
const CHANNEL_BUFFER: usize = 100;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// 未配置 `host-key` 时的 TOFU 记录文件（数据目录下，每行 `host:port 算法 base64`）。
const KNOWN_HOSTS: &str = "ssh_known_hosts";

struct Verifier {
    host_keys: Arc<Vec<PublicKey>>,
    /// 未配置 `host-key` 时的首次信任记录：`(文件, 服务器标识)`；没有数据目录则为 None。
    tofu: Option<(std::path::PathBuf, String)>,
}

impl Verifier {
    /// 首次使用即信任（TOFU）：记录过的服务器必须出示同一公钥，没记录过的记下来。
    /// 记录写失败时仍放行这一次（与旧行为相同），下次再尝试记录。
    fn trust_on_first_use(&self, key: &PublicKey) -> bool {
        let Some((path, server)) = &self.tofu else {
            log::warn!("ssh: host key not verified (no host-key configured and no data directory)");
            return true;
        };
        let text = std::fs::read_to_string(path).unwrap_or_default();
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            if parts.next() != Some(server.as_str()) {
                continue;
            }
            let known = parts
                .nth(1)
                .and_then(|b64| russh::keys::parse_public_key_base64(b64).ok());
            return match known {
                Some(known) if known.key_data() == key.key_data() => true,
                _ => {
                    log::warn!("ssh: host key for {server} changed; refusing connection (remove its line from {KNOWN_HOSTS} to accept the new key)");
                    false
                }
            };
        }
        match key.to_openssh() {
            Ok(openssh) => {
                use std::io::Write;
                let written = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .and_then(|mut file| writeln!(file, "{server} {openssh}"));
                if let Err(err) = written {
                    log::warn!("ssh: cannot record host key for {server}: {err}");
                } else {
                    log::info!("ssh: recorded host key for {server} (trust on first use)");
                }
            }
            Err(err) => log::warn!("ssh: cannot encode host key for {server}: {err}"),
        }
        true
    }
}

impl client::Handler for Verifier {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(match server {
            PublicKeyOrCertificate::PublicKey { key, .. } if self.host_keys.is_empty() => {
                self.trust_on_first_use(key)
            }
            PublicKeyOrCertificate::PublicKey { key, .. } => self
                .host_keys
                .iter()
                .any(|known| known.key_data() == key.key_data()),
            PublicKeyOrCertificate::Certificate(_) => false,
        })
    }
}

pub(crate) struct SshOutbound {
    name: String,
    spec: SshSpec,
    dialer: Arc<dyn Dialer>,
    resolver: Arc<dyn crate::Resolver>,
    tcp_slots: Slots,
    udp_slots: Arc<tokio::sync::Semaphore>,
    key: Option<Arc<PrivateKey>>,
    host_keys: Arc<Vec<PublicKey>>,
    known_hosts: Option<std::path::PathBuf>,
    config: Arc<client::Config>,
    session: Arc<StdMutex<Option<Arc<client::Handle<Verifier>>>>>,
    connect_flight: tokio::sync::Mutex<()>,
}

/// 按失败原因映射错误类型，上层据此决定是否重试：主机公钥不符是 PermissionDenied，
/// 通道被服务端拒绝是 ConnectionRefused，底层 IO 错误保留原类型，其余协议错误是 InvalidData。
fn ssh_error(what: &str, err: russh::Error) -> io::Error {
    let kind = match &err {
        russh::Error::UnknownKey => io::ErrorKind::PermissionDenied,
        russh::Error::ChannelOpenFailure(_) => io::ErrorKind::ConnectionRefused,
        russh::Error::IO(e) => e.kind(),
        russh::Error::Disconnect => io::ErrorKind::ConnectionReset,
        _ => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, format!("{what}: {err}"))
}

fn client_id() -> String {
    let mut r = [0u8; 2];
    let _ = SystemRandom::new().fill(&mut r);
    if r[0] & 1 == 0 {
        format!("SSH-2.0-OpenSSH_7.{}", r[1] % 10)
    } else {
        format!("SSH-2.0-OpenSSH_8.{}", r[1] % 9)
    }
}

impl SshOutbound {
    pub(crate) fn new(
        name: String,
        spec: SshSpec,
        dialer: Arc<dyn Dialer>,
        resolver: Arc<dyn crate::Resolver>,
        data_dir: Option<&std::path::Path>,
    ) -> io::Result<Arc<Self>> {
        let invalid = |m: String| io::Error::new(io::ErrorKind::InvalidInput, m);
        let key = match &spec.private_key {
            Some(text) => Some(Arc::new(
                russh::keys::decode_secret_key(text, spec.private_key_passphrase.as_deref())
                    .map_err(|e| invalid(format!("ssh private key: {e}")))?,
            )),
            None => None,
        };
        let mut host_keys = Vec::new();
        for line in &spec.host_keys {
            let base64 = line.split_whitespace().nth(1).unwrap_or_default();
            host_keys.push(
                russh::keys::parse_public_key_base64(base64)
                    .map_err(|e| invalid(format!("ssh host key: {e}")))?,
            );
        }
        let mut config = client::Config {
            client_id: russh::SshId::Standard(client_id().into()),
            window_size: CHANNEL_WINDOW,
            channel_buffer_size: CHANNEL_BUFFER,
            keepalive_interval: Some(Duration::from_secs(30)),
            ..Default::default()
        };
        // 客户端顺序决定协商结果。默认顺序把 chacha20-poly1305 排在第一，且完全不含
        // aes128-gcm；在带 AES 加速的 ARM/x86 上 AES-GCM 明显更快，故优先 AES-GCM，
        // 再退回 chacha20 与本版本默认的 CTR 系列。
        config.preferred.cipher = std::borrow::Cow::Owned(vec![
            russh::cipher::AES_128_GCM,
            russh::cipher::AES_256_GCM,
            russh::cipher::CHACHA20_POLY1305,
            russh::cipher::AES_256_CTR,
            russh::cipher::AES_192_CTR,
            russh::cipher::AES_128_CTR,
        ]);
        if !spec.host_key_algorithms.is_empty() {
            let algorithms = spec
                .host_key_algorithms
                .iter()
                .map(|name| {
                    russh::keys::Algorithm::from_str(name)
                        .map_err(|e| invalid(format!("ssh host-key-algorithms: {e}")))
                })
                .collect::<io::Result<Vec<_>>>()?;
            config.preferred.key = algorithms.into();
        }
        Ok(Arc::new(Self {
            name,
            resolver,
            tcp_slots: Slots::default(),
            udp_slots: Arc::new(tokio::sync::Semaphore::new(32)),
            spec,
            dialer,
            key,
            host_keys: Arc::new(host_keys),
            known_hosts: data_dir.map(|dir| dir.join(KNOWN_HOSTS)),
            config: Arc::new(config),
            session: Arc::new(StdMutex::new(None)),
            connect_flight: tokio::sync::Mutex::new(()),
        }))
    }

    async fn handshake(&self) -> io::Result<client::Handle<Verifier>> {
        let tcp = self.dialer.dial_tcp(&self.spec.server).await?;
        let server = match &self.spec.server {
            TargetAddr::Domain(host, port) => format!("{host}:{port}"),
            TargetAddr::Ip(addr) => addr.to_string(),
        };
        let verifier = Verifier {
            host_keys: self.host_keys.clone(),
            tofu: self.known_hosts.clone().map(|path| (path, server)),
        };
        let mut handle = client::connect_stream(self.config.clone(), tcp, verifier)
            .await
            .map_err(|e| ssh_error("ssh handshake", e))?;
        let user = self.spec.username.clone();
        if let Some(key) = &self.key {
            let hash = handle
                .best_supported_rsa_hash()
                .await
                .map_err(|e| ssh_error("ssh auth hash", e))?
                .flatten();
            let result = handle
                .authenticate_publickey(user.clone(), PrivateKeyWithHashAlg::new(key.clone(), hash))
                .await
                .map_err(|e| ssh_error("ssh publickey auth", e))?;
            if result.success() {
                return Ok(handle);
            }
        }
        if let Some(password) = &self.spec.password {
            let result = handle
                .authenticate_password(user, password.clone())
                .await
                .map_err(|e| ssh_error("ssh password auth", e))?;
            if result.success() {
                return Ok(handle);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ssh authentication failed",
        ))
    }

    /// 复用现有连接；它已关闭（或等于调用方刚失败的 `failed`）则重新握手。并发 Flow 等同一次握手。
    async fn session(
        &self,
        failed: Option<&Arc<client::Handle<Verifier>>>,
    ) -> io::Result<Arc<client::Handle<Verifier>>> {
        let usable = |h: &Arc<client::Handle<Verifier>>| {
            !h.is_closed() && failed.is_none_or(|bad| !Arc::ptr_eq(h, bad))
        };
        if let Some(handle) = self.session.lock().unwrap().as_ref().filter(|h| usable(h)) {
            return Ok(handle.clone());
        }
        let _flight = self.connect_flight.lock().await;
        if let Some(handle) = self.session.lock().unwrap().as_ref().filter(|h| usable(h)) {
            return Ok(handle.clone());
        }
        *self.session.lock().unwrap() = None;
        let handle = tokio::time::timeout(HANDSHAKE_TIMEOUT, self.handshake())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ssh handshake timed out"))??;
        let handle = Arc::new(handle);
        *self.session.lock().unwrap() = Some(handle.clone());
        // 空闲断开监控：连续 120s 无活跃 TCP/UDP 通道时关闭共享 SSH 连接，避免 30s keepalive 永久唤醒射频。
        let session_slot = self.session.clone();
        let tcp_slots = self.tcp_slots.clone();
        let udp_slots = self.udp_slots.clone();
        let watched = handle.clone();
        tokio::spawn(async move {
            let mut idle_checks = 0u8;
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                if watched.is_closed() {
                    break;
                }
                let still_current = session_slot
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|cur| Arc::ptr_eq(cur, &watched));
                if !still_current {
                    break;
                }
                if tcp_slots.used() == 0 && udp_slots.available_permits() == 32 {
                    idle_checks += 1;
                    if idle_checks >= 2 {
                        let mut guard = session_slot.lock().unwrap();
                        if guard.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &watched)) {
                            guard.take();
                        }
                        break;
                    }
                } else {
                    idle_checks = 0;
                }
            }
        });
        Ok(handle)
    }

    async fn open_channel(&self, target: &TargetAddr) -> io::Result<BoxStream> {
        let (host, port) = match target {
            TargetAddr::Domain(host, port) => (host.clone(), *port),
            TargetAddr::Ip(addr) => (addr.ip().to_string(), addr.port()),
        };
        let mut failed: Option<Arc<client::Handle<Verifier>>> = None;
        loop {
            let handle = self.session(failed.as_ref()).await?;
            match with_timeout(
                async {
                    handle
                        .channel_open_direct_tcpip(host.clone(), u32::from(port), "127.0.0.1", 0)
                        .await
                        .map_err(|err| ssh_error("ssh direct-tcpip", err))
                },
                "ssh direct-tcpip",
            )
            .await
            {
                Ok(channel) => return Ok(Box::new(channel.into_stream())),
                // 连接已断（网络切换、服务端重启）：仅当尚未重连过时重新握手一次
                Err(_) if handle.is_closed() && failed.is_none() => failed = Some(handle),
                Err(err) => return Err(err),
            }
        }
    }
}

struct SshControl(Arc<StdMutex<Option<Arc<client::Handle<Verifier>>>>>);
impl SshControl {
    fn clear(&self) {
        self.0.lock().unwrap().take();
    }
}
impl SessionControl for SshControl {
    fn on_network_changed(&self) {
        self.clear();
    }
    fn on_sleep(&self) {
        self.clear();
    }
    fn on_wake(&self) {
        self.clear();
    }
    fn on_config_replaced(&self) {
        self.clear();
    }
}

#[async_trait]
impl Outbound for SshOutbound {
    fn tag(&self) -> &str {
        &self.name
    }
    fn kind(&self) -> &'static str {
        "ssh"
    }
    fn session_control(&self) -> Option<Arc<dyn crate::SessionControl>> {
        Some(Arc::new(SshControl(self.session.clone())))
    }
    async fn connect_tcp(&self, target: &TargetAddr) -> io::Result<BoxStream> {
        let slot = self.tcp_slots.acquire(MAX_TCP_CHANNELS).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "SSH TCP channel limit reached",
            )
        })?;
        let stream = self.open_channel(target).await?;
        Ok(HeldStream::boxed(stream, slot))
    }
    async fn bind_udp(&self, _: &TargetAddr) -> io::Result<Box<dyn PacketConn>> {
        let gateway = self.spec.udp_gateway.ok_or_else(|| {
            io::Error::new(io::ErrorKind::Unsupported, "SSH UDP gateway is disabled")
        })?;
        let slot = self
            .udp_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| io::Error::other("SSH UDP gateway channel limit reached"))?;
        let stream = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            self.open_channel(&TargetAddr::Ip(gateway.server)),
        )
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "SSH UDP gateway channel timed out")
        })??;
        Ok(Box::new(udpgw::Gateway::new(
            stream,
            gateway.mode,
            self.resolver.clone(),
            slot,
        )))
    }
}
