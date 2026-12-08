//! 出站。
//!
//! 分层：`Protocol → Transport → Security → Dialer`。0.3.0 支持 raw / WebSocket、TLS 与 SOCKS5 / HTTP / SS / Trojan / VLESS；
//! DIRECT 本身就是最底层的 Dialer，也是一个 Outbound。
//!
//! 所有接口都是 `Send + Sync`，返回的 Future 也是 `Send`：出站可以在任意线程上使用，
//! 为以后把加解密放到小线程池留余地。只有 Netstack（lwIP）固定在事件循环线程上。

mod anytls;
mod chain;
mod direct;
mod group;
mod http;
#[cfg(feature = "hysteria2")]
mod hysteria;
#[cfg(feature = "hysteria2")]
mod hysteria2;
mod inbox;
mod mieru;
mod psl;
mod smart;
/// Mieru UDP 会话的诊断统计增量，供设备自测使用。
pub use mieru::counters as mieru_counters;
/// WG / Tailscale 出站的进程级资源（工作线程、全局缓冲预算、内存压力），由 Core 按资源档位设置。
pub use oryn_wireguard::resources as wireguard_resources;
mod mux;
mod muxcool;
mod naive;
mod packet_encoding;
#[cfg(feature = "hysteria2")]
mod realm;
#[cfg(any(feature = "hysteria2", feature = "tuic"))]
mod reassembly;
mod reject;
#[cfg(feature = "quic")]
mod shadowquic;
mod shadowsocks;
mod slots;
mod snell;
mod socks5;
mod ss_plugin;
mod ssh;
mod ssr;
mod stream_proxy;
mod sudoku;
pub mod tailscale;
#[cfg(feature = "tuic")]
mod tuic;
mod uot;
mod vision;
#[cfg(feature = "wireguard")]
mod wireguard;

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use oryn_config::{OutboundKind, OutboundSpec, RuntimeConfig, TargetAddr, TlsSpec};
use tokio::io::{AsyncRead, AsyncWrite};

pub use direct::{DirectDialer, DirectOutbound};
pub use group::{
    resolve, GroupOutbound, GroupStatus, Health, HealthStore, MemberStatus, PickMeta, Resolved,
};
pub use http::HttpOutbound;
pub use reject::RejectOutbound;
pub use shadowsocks::ShadowsocksOutbound;
pub use socks5::Socks5Outbound;
pub use stream_proxy::{StreamProtocol, StreamProxyOutbound};

/// 建立连接（含代理握手）的超时。
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// 出站返回的字节流，不绑定具体 socket 类型。
pub type BoxStream = Box<dyn AsyncStream>;

/// 域名解析。由 DNS Engine 实现，出站只用它解析代理服务器地址。
#[async_trait]
pub trait Resolver: Send + Sync {
    async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>>;
}

/// 最底层的拨号器。上层协议只依赖它提供的流，不直接创建 socket。
#[async_trait]
pub trait Dialer: Send + Sync {
    async fn dial_tcp(&self, target: &TargetAddr) -> io::Result<BoxStream>;
}

/// 逐包寻址的数据报连接：每个数据报都带目的地址。
#[async_trait]
pub trait PacketConn: Send + Sync {
    async fn send_to(&self, buf: &[u8], target: &TargetAddr) -> io::Result<()>;
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, TargetAddr)>;
}

#[async_trait]
pub trait Outbound: Send + Sync {
    fn tag(&self) -> &str;
    /// 协议类型名称，策略组为其类型名（如 select）。
    fn kind(&self) -> &'static str;
    /// Smart 回退后实际建立连接的节点，供连接列表更新。
    fn actual_tag(&self) -> Option<String> {
        None
    }
    fn is_reject(&self) -> bool {
        false
    }
    fn as_group(&self) -> Option<&GroupOutbound> {
        None
    }
    /// Tailscale 出站（登录状态与登录 / 登出命令）。
    fn as_tailscale(&self) -> Option<&tailscale::TailscaleOutbound> {
        None
    }
    fn session_control(&self) -> Option<Arc<dyn SessionControl>> {
        None
    }
    fn dns_scope(&self) -> Option<String> {
        None
    }
    /// 出站内的身份 DNS；普通出站不提供。
    async fn query_dns(&self, _name: &str, _qtype: u16) -> io::Result<TailnetDnsAnswer> {
        Err(unsupported("outbound does not provide identity DNS"))
    }
    async fn connect_tcp(&self, target: &TargetAddr) -> io::Result<BoxStream>;
    /// `first_target` 用于选择地址族等初始化工作；之后每个数据报仍各自带目的地址。
    async fn bind_udp(&self, first_target: &TargetAddr) -> io::Result<Box<dyn PacketConn>>;
}

/// 身份 DNS 的结构化结果；由 DNS Engine 生成有界 DNS 应答。
#[derive(Debug, Default)]
pub struct TailnetDnsAnswer {
    pub exists: bool,
    pub ips: Vec<IpAddr>,
    pub ptr: Option<String>,
}

/// QUIC / WireGuard 出站对网络切换和睡眠唤醒的响应。
pub trait SessionControl: Send + Sync {
    fn on_config_replaced(&self) {}
    fn on_network_changed(&self);
    fn on_sleep(&self);
    fn on_wake(&self);
}

#[cfg(feature = "quic")]
pub struct QuicControl(pub Arc<oryn_quic::QuicClient>);

#[cfg(feature = "quic")]
impl SessionControl for QuicControl {
    fn on_network_changed(&self) {
        self.0.on_network_changed();
    }
    fn on_sleep(&self) {
        self.0.on_sleep();
    }
    fn on_wake(&self) {
        self.0.on_wake();
    }
}

/// 创建出站所需的外部依赖。
pub struct BuildContext {
    /// 解析代理服务器域名（代理域名服务器 / 转发规则 / 引导 DNS）。
    pub proxy_resolver: Arc<dyn Resolver>,
    /// 解析 DIRECT 连接的目标域名（完整的 DNS 流程）。
    pub direct_resolver: Arc<dyn Resolver>,
    pub health: Arc<HealthStore>,
    /// select 策略组的已保存选择：策略组名称 → 成员名称。
    pub selections: HashMap<String, String>,
    /// 单个 Mieru 节点的活跃会话上限（资源档位化，见 issue #5）。
    pub mieru_sessions: usize,
}

/// 创建叶子出站所需的依赖。Smart 为每个服务器地址族传入受限的拨号器与解析器，
/// 因此各地址族变体拥有独立的连接池 / 会话，不共享任何状态。
pub(crate) struct LeafDeps<'a> {
    pub proxy_resolver: Arc<dyn Resolver>,
    pub direct_resolver: Arc<dyn Resolver>,
    pub direct_dialer: Arc<DirectDialer>,
    pub data_dir: Option<&'a std::path::Path>,
    pub mieru_sessions: usize,
}

/// 创建一个非策略组出站（含 SS / Trojan / VLESS / VMess 的多路复用包装）；策略组返回 `None`。
pub(crate) fn build_leaf(
    spec: &oryn_config::OutboundSpec,
    deps: &LeafDeps<'_>,
    dialer: Arc<dyn Dialer>,
    datagrams: Arc<dyn oryn_udp::DatagramFactory>,
) -> Option<Arc<dyn Outbound>> {
    let name = spec.name.clone();
    let data_dir = deps.data_dir;
    // 有 dialer-proxy 时 Tailscale 不做直连 UDP，只走 DERP（Oryn_dev/docs/oryncore/plans/plan-tailscale-disco.md）
    let direct_udp = spec.dialer.is_none();
    let o: Arc<dyn Outbound> = match &spec.kind {
        OutboundKind::Group(_) => return None,
        OutboundKind::Tailscale(spec) => tailscale::TailscaleOutbound::new(
            name,
            spec.clone(),
            dialer.clone(),
            deps.proxy_resolver.clone(),
            data_dir,
            direct_udp,
        ),
        OutboundKind::Direct => Arc::new(DirectOutbound::new(name, deps.direct_dialer.clone())),
        OutboundKind::Reject => Arc::new(RejectOutbound::new(name)),
        OutboundKind::Socks5 {
            server,
            auth,
            udp,
            tls,
        } => Arc::new(Socks5Outbound::new(
            name,
            server.clone(),
            auth.clone(),
            *udp,
            tls.clone(),
            dialer.clone(),
            deps.proxy_resolver.clone(),
            datagrams.clone(),
        )),
        OutboundKind::Http { server, auth, tls } => Arc::new(HttpOutbound::new(
            name,
            server.clone(),
            auth.clone(),
            tls.clone(),
            dialer.clone(),
        )),
        OutboundKind::Shadowsocks {
            server,
            cipher,
            password,
            udp,
            plugin,
            uot,
            mux: _,
        } => Arc::new(ShadowsocksOutbound::new(
            name,
            server.clone(),
            cipher,
            password,
            *udp,
            *uot,
            if matches!(plugin, oryn_config::SsPlugin::None) {
                dialer.clone()
            } else {
                Arc::new(ss_plugin::PluginDialer {
                    inner: dialer.clone(),
                    plugin: plugin.clone(),
                    server: server.clone(),
                })
            },
            deps.proxy_resolver.clone(),
            datagrams.clone(),
        )),
        OutboundKind::Trojan { stream, password } => Arc::new(StreamProxyOutbound::new(
            name,
            stream.clone(),
            StreamProtocol::Trojan(password.clone()),
            dialer.clone(),
            datagrams.clone(),
            deps.proxy_resolver.clone(),
        )),
        OutboundKind::Vless { stream, uuid } => Arc::new(StreamProxyOutbound::new(
            name,
            stream.clone(),
            StreamProtocol::Vless(*uuid),
            dialer.clone(),
            datagrams.clone(),
            deps.proxy_resolver.clone(),
        )),
        OutboundKind::Vmess { stream, protocol } => Arc::new(StreamProxyOutbound::new(
            name,
            stream.clone(),
            StreamProtocol::Vmess(protocol.clone()),
            dialer.clone(),
            datagrams.clone(),
            deps.proxy_resolver.clone(),
        )),
        OutboundKind::Ssr(spec) => match ssr::SsrOutbound::new(
            name.clone(),
            spec,
            dialer.clone(),
            deps.proxy_resolver.clone(),
            datagrams.clone(),
        ) {
            Ok(o) => Arc::new(o),
            // 配置阶段已校验；这里失败只可能是实现不支持的组合，按拒绝处理
            Err(e) => {
                log::warn!("outbound {name}: invalid SSR configuration ({e}); using REJECT");
                Arc::new(RejectOutbound::new(name))
            }
        },
        OutboundKind::Sudoku(spec) => sudoku::SudokuOutbound::new(
            name,
            spec.clone(),
            dialer.clone(),
            deps.direct_resolver.clone(),
        ),
        #[cfg(feature = "quic")]
        OutboundKind::ShadowQuic(spec) => match shadowquic::ShadowQuicOutbound::new(
            name.clone(),
            spec.clone(),
            deps.proxy_resolver.clone(),
            deps.direct_resolver.clone(),
            datagrams.clone(),
        ) {
            Ok(outbound) => outbound,
            Err(e) => {
                log::warn!(
                    "outbound {name}: invalid ShadowQUIC configuration ({e}); using REJECT"
                );
                Arc::new(RejectOutbound::new(name))
            }
        },
        #[cfg(not(feature = "quic"))]
        OutboundKind::ShadowQuic(_) => Arc::new(RejectOutbound::new(name)),
        OutboundKind::Mieru(spec) => mieru::MieruOutbound::new(
            name,
            spec.clone(),
            dialer.clone(),
            deps.proxy_resolver.clone(),
            deps.direct_resolver.clone(),
            datagrams.clone(),
            deps.mieru_sessions,
        ),
        OutboundKind::Snell(spec) => snell::SnellOutbound::new(
            name,
            spec.clone(),
            dialer.clone(),
            deps.proxy_resolver.clone(),
            deps.direct_resolver.clone(),
            datagrams.clone(),
        ),
        OutboundKind::Naive(spec) => naive::NaiveOutbound::new(
            name,
            spec.clone(),
            dialer.clone(),
            deps.proxy_resolver.clone(),
            datagrams.clone(),
        ),
        OutboundKind::Ssh(spec) => match ssh::SshOutbound::new(
            name.clone(),
            spec.clone(),
            dialer.clone(),
            deps.direct_resolver.clone(),
            deps.data_dir,
        ) {
            Ok(o) => o,
            // 私钥 / 主机公钥无法解析：节点不可用，按拒绝处理并记录告警便于排查
            Err(e) => {
                log::warn!("outbound {name}: invalid SSH configuration ({e}); using REJECT");
                Arc::new(RejectOutbound::new(name))
            }
        },
        OutboundKind::AnyTls(spec) => {
            let carrier = Arc::new(anytls::AnyCarrier::new(name, spec.clone(), dialer.clone()));
            Arc::new(mux::MuxOutbound::any(carrier, spec.clone()))
        }
        #[cfg(feature = "hysteria2")]
        OutboundKind::Hysteria2(spec) => hysteria2::Hysteria2Outbound::new(
            name,
            spec.clone(),
            deps.proxy_resolver.clone(),
            dialer.clone(),
            datagrams.clone(),
        ),
        #[cfg(not(feature = "hysteria2"))]
        OutboundKind::Hysteria2(_) => Arc::new(RejectOutbound::new(name)),
        #[cfg(feature = "hysteria2")]
        OutboundKind::Hysteria(spec) => hysteria::HysteriaOutbound::new(
            name,
            spec.clone(),
            deps.proxy_resolver.clone(),
            datagrams.clone(),
        ),
        #[cfg(not(feature = "hysteria2"))]
        OutboundKind::Hysteria(_) => Arc::new(RejectOutbound::new(name)),
        #[cfg(feature = "tuic")]
        OutboundKind::Tuic(spec) => tuic::TuicOutbound::new(
            name,
            spec.clone(),
            deps.proxy_resolver.clone(),
            datagrams.clone(),
        ),
        #[cfg(not(feature = "tuic"))]
        OutboundKind::Tuic(_) => Arc::new(RejectOutbound::new(name)),
        #[cfg(feature = "wireguard")]
        OutboundKind::WireGuard(spec) => wireguard::WireGuardOutbound::new(
            name,
            spec.clone(),
            deps.proxy_resolver.clone(),
            datagrams.clone(),
        ),
        #[cfg(not(feature = "wireguard"))]
        OutboundKind::WireGuard(_) => Arc::new(RejectOutbound::new(name)),
    };
    let (mux_spec, udp) = match &spec.kind {
        OutboundKind::Trojan { stream, .. }
        | OutboundKind::Vless { stream, .. }
        | OutboundKind::Vmess { stream, .. } => (stream.mux.as_ref(), stream.udp),
        OutboundKind::Shadowsocks { mux, udp, .. } => (mux.as_ref(), *udp),
        _ => (None, false),
    };
    let o: Arc<dyn Outbound> = if let Some(mux) = mux_spec {
        let mut outbound = mux::MuxOutbound::new(o, mux.clone());
        outbound.set_udp(udp);
        Arc::new(outbound)
    } else {
        o
    };
    Some(o)
}

/// 增量重载时传入的上一代出站切片（索引互相对应）。
pub struct PreviousOutbounds<'a> {
    pub specs: &'a [OutboundSpec],
    pub outbounds: &'a [Arc<dyn Outbound>],
}

/// 出站构造结果：出站数组与复用 / 重建计数。
pub struct BuildResult {
    pub outbounds: Vec<Arc<dyn Outbound>>,
    pub reused: usize,
    pub rebuilt: usize,
}

/// 按配置创建全部出站，下标与 `RuntimeConfig::outbounds` 一一对应。
///
/// 策略组按依赖顺序创建（成员先于策略组）；配置解析阶段已排除循环引用。
pub fn build_outbounds(config: &RuntimeConfig, ctx: &BuildContext) -> Vec<Arc<dyn Outbound>> {
    build_outbounds_with_data_dir(config, ctx, None)
}

pub fn build_outbounds_with_data_dir(
    config: &RuntimeConfig,
    ctx: &BuildContext,
    data_dir: Option<&std::path::Path>,
) -> Vec<Arc<dyn Outbound>> {
    build_outbounds_reusing(config, ctx, data_dir, None).outbounds
}

/// 增量创建或复用全部出站。
///
/// 同名、同规格且依赖链（`dialer` / 策略组成员 / `HealthStore`）未变的出站直接沿用旧实例，
/// 其余出站按依赖顺序重建，并在替换前 / 后对未复用的旧出站调用 [`SessionControl::on_config_replaced`]。
pub fn build_outbounds_reusing(
    config: &RuntimeConfig,
    ctx: &BuildContext,
    data_dir: Option<&std::path::Path>,
    previous: Option<PreviousOutbounds<'_>>,
) -> BuildResult {
    struct PrevState<'a> {
        specs: &'a [OutboundSpec],
        outbounds: &'a [Arc<dyn Outbound>],
        by_name: HashMap<&'a str, usize>,
        reused: Vec<bool>,
        notified: Vec<bool>,
    }

    struct BuildState<'a> {
        config: &'a RuntimeConfig,
        ctx: &'a BuildContext,
        proxy_dialer: Arc<DirectDialer>,
        direct_dialer: Arc<DirectDialer>,
        built: Vec<Option<Arc<dyn Outbound>>>,
        visiting: Vec<bool>,
        data_dir: Option<&'a std::path::Path>,
        prev: Option<PrevState<'a>>,
        reused: usize,
        rebuilt: usize,
    }

    fn dialers_match(
        prev: &PrevState<'_>,
        prev_dialer: Option<usize>,
        chain: &Option<Arc<dyn Outbound>>,
    ) -> bool {
        match (prev_dialer, chain) {
            (None, None) => true,
            (Some(pd), Some(cur)) => prev.outbounds.get(pd).is_some_and(|old| Arc::ptr_eq(old, cur)),
            _ => false,
        }
    }

    fn build_one(i: usize, state: &mut BuildState<'_>) -> Arc<dyn Outbound> {
        if let Some(o) = &state.built[i] {
            return o.clone();
        }
        let spec = &state.config.outbounds[i];
        let name = spec.name.clone();
        // 纵深防御：配置层已排除循环引用，但绕过它直接构造的 RuntimeConfig 不能让这里无限递归。
        // 正在构建中的出站再次被引用即为环，该引用退化为 REJECT。
        if state.visiting[i] {
            log::warn!("outbound {name} references itself through a cycle; using REJECT");
            return Arc::new(reject::RejectOutbound::new(name));
        }
        state.visiting[i] = true;
        // dialer-proxy：TCP 经另一个出站的 connect_tcp，UDP 经它的 bind_udp
        let chain: Option<Arc<dyn Outbound>> = spec.dialer.map(|d| build_one(d, state));
        let members: Option<Vec<Arc<dyn Outbound>>> = match &spec.kind {
            OutboundKind::Group(g) => Some(g.members.iter().map(|&m| build_one(m, state)).collect()),
            _ => None,
        };

        let prev_idx = state
            .prev
            .as_ref()
            .and_then(|p| p.by_name.get(name.as_str()).copied())
            .filter(|&pi| {
                state
                    .prev
                    .as_ref()
                    .is_some_and(|p| !p.reused[pi] && !p.notified[pi])
            });

        if let Some(pi) = prev_idx {
            let can_reuse = {
                let prev = state.prev.as_ref().expect("checked");
                let prev_spec = &prev.specs[pi];
                let prev_out = &prev.outbounds[pi];
                let dialer_ok = dialers_match(prev, prev_spec.dialer, &chain);
                match (&spec.kind, &prev_spec.kind, members.as_ref()) {
                    (OutboundKind::Group(g), OutboundKind::Group(old_g), Some(cur_members)) => {
                        prev_out.as_group().is_some_and(|old_group| {
                            dialer_ok
                                && old_g.kind == g.kind
                                && old_g.health == g.health
                                && old_g.disable_udp == g.disable_udp
                                && old_g.smart == g.smart
                                && Arc::ptr_eq(old_group.health_store(), &state.ctx.health)
                                && cur_members.len() == old_group.members().len()
                                && cur_members
                                    .iter()
                                    .zip(old_group.members())
                                    .all(|(a, b)| Arc::ptr_eq(a, b))
                        })
                    }
                    _ => {
                        dialer_ok
                            && members.is_none()
                            && prev_spec.name == spec.name
                            && prev_spec.kind == spec.kind
                    }
                }
            };
            if can_reuse {
                let reused_out = {
                    let prev = state.prev.as_mut().expect("checked");
                    prev.reused[pi] = true;
                    prev.outbounds[pi].clone()
                };
                if let Some(group) = reused_out.as_group() {
                    if group.kind() == oryn_config::GroupKind::Select {
                        if let Some(sel) = state.ctx.selections.get(&name) {
                            group.select(sel);
                        }
                    }
                }
                state.reused += 1;
                state.visiting[i] = false;
                state.built[i] = Some(reused_out.clone());
                return reused_out;
            }
        }

        let prev_group_now = if let Some(pi) = prev_idx {
            let prev = state.prev.as_mut().expect("checked");
            let prev_out = &prev.outbounds[pi];
            let now = prev_out.as_group().and_then(|g| g.current_member_name());
            // 同名不可复用时先通知旧出站释放外部资源（例如 Tailscale 状态目录），再构造新实例。
            if !prev.notified[pi] {
                prev.notified[pi] = true;
                if let Some(ctrl) = prev_out.session_control() {
                    ctrl.on_config_replaced();
                }
            }
            now
        } else {
            None
        };

        let dialer: Arc<dyn Dialer> = match &chain {
            Some(outbound) => Arc::new(chain::ChainDialer(outbound.clone())),
            None => state.proxy_dialer.clone(),
        };
        let datagrams: Arc<dyn oryn_udp::DatagramFactory> = match &chain {
            Some(outbound) => Arc::new(chain::ChainDatagrams(outbound.clone())),
            None => Arc::new(oryn_udp::UdpFactory),
        };
        let deps = LeafDeps {
            proxy_resolver: state.ctx.proxy_resolver.clone(),
            direct_resolver: state.ctx.direct_resolver.clone(),
            direct_dialer: state.direct_dialer.clone(),
            data_dir: state.data_dir,
            mieru_sessions: state.ctx.mieru_sessions,
        };
        let o: Arc<dyn Outbound> = match (&spec.kind, members) {
            (OutboundKind::Group(g), Some(members)) => {
                let smart = if g.kind == oryn_config::GroupKind::Smart {
                    Some(smart::build(
                        state.config,
                        g,
                        &members,
                        state.ctx,
                        &name,
                        state.data_dir,
                    ))
                } else {
                    None
                };
                let selected = state
                    .ctx
                    .selections
                    .get(&name)
                    .map(String::as_str)
                    .or(prev_group_now.as_deref());
                let mut group = GroupOutbound::new(
                    name.clone(),
                    g.kind,
                    members,
                    g.health.clone(),
                    g.disable_udp,
                    state.ctx.health.clone(),
                    selected,
                );
                group.smart = smart;
                Arc::new(group)
            }
            _ => build_leaf(spec, &deps, dialer, datagrams)
                .expect("non-group outbound kinds are always buildable"),
        };
        state.rebuilt += 1;
        state.visiting[i] = false;
        state.built[i] = Some(o.clone());
        o
    }

    let n = config.outbounds.len();
    let prev = previous.and_then(|p| {
        if p.specs.len() != p.outbounds.len() {
            return None;
        }
        let by_name = p
            .specs
            .iter()
            .enumerate()
            .map(|(idx, s)| (s.name.as_str(), idx))
            .collect();
        Some(PrevState {
            specs: p.specs,
            outbounds: p.outbounds,
            by_name,
            reused: vec![false; p.outbounds.len()],
            notified: vec![false; p.outbounds.len()],
        })
    });
    let mut state = BuildState {
        config,
        ctx,
        proxy_dialer: Arc::new(DirectDialer::new(ctx.proxy_resolver.clone())),
        direct_dialer: Arc::new(DirectDialer::new(ctx.direct_resolver.clone())),
        built: vec![None; n],
        visiting: vec![false; n],
        data_dir,
        prev,
        reused: 0,
        rebuilt: 0,
    };
    let outbounds = (0..n).map(|i| build_one(i, &mut state)).collect();
    if let Some(prev) = state.prev {
        for (pi, old) in prev.outbounds.iter().enumerate() {
            if !prev.reused[pi] && !prev.notified[pi] {
                if let Some(ctrl) = old.session_control() {
                    ctrl.on_config_replaced();
                }
            }
        }
    }
    BuildResult {
        outbounds,
        reused: state.reused,
        rebuilt: state.rebuilt,
    }
}

/// 取代理服务器的 TLS 主机名：显式 SNI 优先，否则域名或 IP 字符串。
pub(crate) fn server_host(server: &TargetAddr, sni: Option<&str>) -> String {
    if let Some(sni) = sni {
        return sni.to_string();
    }
    match server {
        TargetAddr::Domain(d, _) => d.clone(),
        TargetAddr::Ip(a) => a.ip().to_string(),
    }
}

/// 代理自身的 TLS（HTTPS 代理、SOCKS5 over TLS）。
pub(crate) async fn wrap_tls(
    stream: BoxStream,
    tls: &Option<TlsSpec>,
    server: &TargetAddr,
) -> io::Result<BoxStream> {
    let Some(tls) = tls else { return Ok(stream) };
    let host = server_host(server, tls.sni.as_deref());
    let s = oryn_tls::connect_proxy(stream, &host, tls).await?;
    Ok(Box::new(s))
}

#[cfg(feature = "quic")]
pub(crate) const QUIC_UDP_MAX_SESSIONS: usize = 32;
#[cfg(feature = "quic")]
pub(crate) const QUIC_REASSEMBLY_BUDGET: usize = 128 * 1024;
#[cfg(feature = "quic")]
pub(crate) const QUIC_MAX_FRAGMENTS: u8 = 16;
#[cfg(feature = "quic")]
pub(crate) const QUIC_FRAG_WAIT: Duration = Duration::from_secs(3);
#[cfg(feature = "quic")]
pub(crate) const QUIC_PENDING_PER_SESSION: usize = 4;

/// 复用已有 QUIC 连接；仅需新拨号时才解析代理服务器域名并按 RFC 8305 交错回退多地址。
#[cfg(feature = "quic")]
pub(crate) async fn quic_connection(
    quic: &oryn_quic::QuicClient,
    resolver: &dyn Resolver,
    server: &TargetAddr,
    sni: Option<&str>,
    err_msg: &str,
) -> io::Result<quinn::Connection> {
    quic.connection_with_addrs(|| async {
        let addrs = interleave_addrs(resolve_target(resolver, server).await?);
        if addrs.is_empty() {
            return Err(io::Error::other(err_msg.to_string()));
        }
        Ok((addrs, server_host(server, sni)))
    })
    .await
}

/// 认证单飞锁持有者使用的守卫：任一 await 失败或被取消时关闭本次 QUIC 连接并中止关联驱动任务。
#[cfg(feature = "quic")]
pub(crate) struct QuicAuthGuard {
    conn: Option<quinn::Connection>,
    code: u32,
    reason: &'static [u8],
    driver: Option<tokio::task::AbortHandle>,
}

#[cfg(feature = "quic")]
impl QuicAuthGuard {
    pub(crate) fn new(conn: quinn::Connection, code: u32, reason: &'static [u8]) -> Self {
        Self {
            conn: Some(conn),
            code,
            reason,
            driver: None,
        }
    }

    #[cfg(feature = "hysteria2")]
    pub(crate) fn set_driver(&mut self, handle: tokio::task::AbortHandle) {
        self.driver = Some(handle);
    }

    pub(crate) fn disarm(&mut self) {
        self.conn = None;
        self.driver = None;
    }
}

#[cfg(feature = "quic")]
impl Drop for QuicAuthGuard {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            if conn.close_reason().is_none() {
                conn.close(self.code.into(), self.reason);
            }
            if let Some(driver) = self.driver.take() {
                driver.abort();
            }
        }
    }
}

/// 返回下一个非 0 的 u16 分片包 ID（Hysteria v1 / v2 中 0 保留给未分片包）。
#[cfg(feature = "hysteria2")]
pub(crate) fn next_nonzero_u16(counter: &std::sync::atomic::AtomicU16) -> u16 {
    loop {
        let id = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

/// 取出（或创建）一条 QUIC 连接上共享的 UDP 分发器。
///
/// 检查与创建必须在同一把锁内完成：并发到来的第一批 UDP 会话如果各自「先查没有、再各建一个」，
/// 就会在同一条连接上出现多个分发器，它们抢着读数据报，回包被投递到没有该会话的分发器而丢失，
/// 会话 ID 也会重复（TUIC 的关联 ID 都从 1 开始），服务端把它们并成同一个关联，造成回包串会话。
/// `create` 在持锁期间调用，只能做同步工作（构造并 `tokio::spawn` 读取任务）。
#[cfg(any(test, feature = "hysteria2", feature = "tuic"))]
pub(crate) fn shared_hub<T>(
    slot: &std::sync::Mutex<Option<Arc<T>>>,
    is_current: impl FnOnce(&T) -> bool,
    create: impl FnOnce() -> Arc<T>,
) -> Arc<T> {
    let mut slot = slot.lock().unwrap();
    if let Some(hub) = slot.as_ref() {
        if is_current(hub) {
            return hub.clone();
        }
    }
    let hub = create();
    *slot = Some(hub.clone());
    hub
}

#[cfg(test)]
mod frame_writer_tests;

/// 流上数据报帧的取消安全写出：整帧先放进 `pending`，已写进度保存在结构里。
/// `send_to` 中途被取消（上层 select! / 超时）时，下一次发送先补完这一帧，TCP 流内的帧边界不会错位。
pub(crate) struct FrameWriter<W> {
    io: W,
    pending: Vec<u8>,
    sent: usize,
    active: bool,
}

impl<W: tokio::io::AsyncWrite + Unpin> FrameWriter<W> {
    pub(crate) fn new(io: W) -> Self {
        Self {
            io,
            pending: Vec::new(),
            sent: 0,
            active: false,
        }
    }

    pub(crate) async fn drain(&mut self) -> io::Result<()> {
        use tokio::io::AsyncWriteExt;
        // 无旧帧时不能在保存新帧前 await flush：UoT / XUDP 已更新首次请求状态。
        if !self.active {
            return Ok(());
        }
        while self.sent < self.pending.len() {
            let n = self.io.write(&self.pending[self.sent..]).await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.sent += n;
        }
        // flush 取消后仍保留屏障，下一帧不能越过上一帧的 flush。
        self.io.flush().await?;
        self.pending.clear();
        self.sent = 0;
        self.active = false;
        Ok(())
    }

    /// 写完上一帧的残留，再写出 `frame`。
    pub(crate) async fn send(&mut self, frame: Vec<u8>) -> io::Result<()> {
        self.drain().await?;
        self.pending = frame;
        self.active = true;
        self.drain().await
    }
}

/// 把收到的 UDP 载荷拷进调用方缓冲，返回拷贝长度。
///
/// 与 `recvfrom` 一样，缓冲不够时截断尾部；但截断会静默损坏 QUIC Initial、大 DNS 响应等，
/// 所以至少记一条 debug 日志，便于排查（各协议的 `recv_from` 统一走这里）。
/// 收 UDP 包用的 64 KiB 临时缓冲，按连接复用：每次 `recv_from` 不再重新分配并清零 64 KiB。
/// 内存与原来相同（读循环几乎总在等包，原来那块缓冲也一直活着），只是不再反复分配。
/// 并发调用时第二个调用方临时分配一块；守卫在取消时也会归还缓冲。
pub(crate) struct RecvScratch(std::sync::Mutex<Vec<u8>>);

impl RecvScratch {
    pub(crate) const SIZE: usize = 65535;

    pub(crate) fn new() -> Self {
        Self(std::sync::Mutex::new(Vec::new()))
    }

    pub(crate) fn take(&self) -> RecvScratchGuard<'_> {
        let mut buf = std::mem::take(&mut *self.0.lock().unwrap());
        if buf.len() != Self::SIZE {
            buf = vec![0; Self::SIZE];
        }
        RecvScratchGuard { slot: self, buf }
    }
}

pub(crate) struct RecvScratchGuard<'a> {
    slot: &'a RecvScratch,
    buf: Vec<u8>,
}

impl std::ops::Deref for RecvScratchGuard<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.buf
    }
}

impl std::ops::DerefMut for RecvScratchGuard<'_> {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

impl Drop for RecvScratchGuard<'_> {
    fn drop(&mut self) {
        let mut slot = self.slot.0.lock().unwrap();
        if slot.is_empty() {
            *slot = std::mem::take(&mut self.buf);
        }
    }
}

pub(crate) fn copy_datagram(payload: &[u8], buf: &mut [u8], proto: &str) -> usize {
    let n = payload.len().min(buf.len());
    if n < payload.len() {
        log::debug!(
            "{proto}: UDP payload of {} bytes truncated to {n} bytes by receive buffer",
            payload.len()
        );
    }
    buf[..n].copy_from_slice(&payload[..n]);
    n
}

/// UDP 发送的瞬时错误：发送缓冲满（EAGAIN / ENOBUFS，蜂窝高负载常见）、路由暂时不可达等。
/// 丢掉这一个数据报符合 UDP 语义；不能据此拆掉共享载体上的全部会话。
pub(crate) fn is_transient_udp_send_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::NetworkDown
    ) {
        return true;
    }
    matches!(
        err.raw_os_error(),
        Some(libc::ENOBUFS | libc::EHOSTUNREACH | libc::ENETUNREACH | libc::ENETDOWN)
    )
}

/// 流上数据报帧的取消安全读取：使用 `BytesMut` 避免零填充与 `Vec::drain` 搬移，
/// 且出错/EOF 后锁存失败状态，防止损坏的帧边界被后续调用误解析。
pub(crate) struct FrameReader<R> {
    io: R,
    buf: bytes::BytesMut,
    failed: bool,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub(crate) fn new(io: R) -> Self {
        Self {
            io,
            buf: bytes::BytesMut::new(),
            failed: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn buffered(&self) -> &[u8] {
        &self.buf
    }

    pub(crate) async fn read_frame<T>(
        &mut self,
        eof_err: &'static str,
        mut parse: impl FnMut(&mut bytes::BytesMut) -> io::Result<Option<T>>,
    ) -> io::Result<T> {
        use tokio::io::AsyncReadExt;
        if self.failed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, eof_err));
        }
        loop {
            match parse(&mut self.buf) {
                Ok(Some(item)) => {
                    if self.buf.is_empty() && self.buf.capacity() > 64 * 1024 {
                        self.buf = bytes::BytesMut::new();
                    }
                    return Ok(item);
                }
                Ok(None) => {}
                Err(err) => {
                    self.failed = true;
                    return Err(err);
                }
            }
            self.buf.reserve(16 * 1024);
            match self.io.read_buf(&mut self.buf).await {
                Ok(0) => {
                    self.failed = true;
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, eof_err));
                }
                Ok(_) => {}
                Err(err) => {
                    self.failed = true;
                    return Err(err);
                }
            }
        }
    }
}

pub(crate) fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

pub(crate) fn unsupported(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, msg.to_string())
}

pub(crate) async fn with_timeout<T>(
    fut: impl std::future::Future<Output = io::Result<T>> + Send,
    what: &str,
) -> io::Result<T> {
    match tokio::time::timeout(CONNECT_TIMEOUT, fut).await {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{what} timed out"),
        )),
    }
}

/// RFC 8305 地址族交错：保留首位地址所属族优先，随后严格在两个地址族间交替排列。
pub(crate) fn interleave_addrs(addrs: Vec<std::net::SocketAddr>) -> Vec<std::net::SocketAddr> {
    if addrs.len() <= 1 {
        return addrs;
    }
    let first_v6 = addrs[0].is_ipv6();
    let mut primary = Vec::with_capacity(addrs.len());
    let mut secondary = Vec::new();
    for a in addrs {
        if a.is_ipv6() == first_v6 {
            primary.push(a);
        } else {
            secondary.push(a);
        }
    }
    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    let (mut p, mut s) = (primary.into_iter(), secondary.into_iter());
    loop {
        match (p.next(), s.next()) {
            (Some(a), Some(b)) => {
                out.push(a);
                out.push(b);
            }
            (Some(a), None) => out.push(a),
            (None, Some(b)) => out.push(b),
            (None, None) => break,
        }
    }
    out
}

/// Happy Eyeballs (RFC 8305) TCP 拨号：按交错地址顺序 250 ms 错峰并发竞速，
/// 任一连接胜出即取消其余；若当前候选快速报错则不等 250 ms 立即拉起下一候选。
pub(crate) async fn dial_happy_eyeballs(
    addrs: Vec<std::net::SocketAddr>,
) -> io::Result<tokio::net::TcpStream> {
    use futures_util::stream::{FuturesUnordered, StreamExt};
    const STAGGER: Duration = Duration::from_millis(250);
    const MAX_CANDIDATES: usize = 8;

    let addrs = interleave_addrs(addrs);
    if addrs.is_empty() {
        return Err(io::Error::other("no usable address"));
    }
    if addrs.len() == 1 {
        let s = with_timeout(oryn_udp::iface::connect_tcp(addrs[0]), "connect").await?;
        let _ = s.set_nodelay(true);
        return Ok(s);
    }

    with_timeout(
        async {
            let mut iter = addrs.into_iter().take(MAX_CANDIDATES);
            let mut in_flight = FuturesUnordered::new();
            let mut last_err = None;
            if let Some(first) = iter.next() {
                in_flight.push(oryn_udp::iface::connect_tcp(first));
            }
            let delay = tokio::time::sleep(STAGGER);
            tokio::pin!(delay);
            let mut has_more = true;

            loop {
                tokio::select! {
                    biased;
                    res = in_flight.next(), if !in_flight.is_empty() => match res {
                        Some(Ok(s)) => {
                            let _ = s.set_nodelay(true);
                            return Ok(s);
                        }
                        Some(Err(e)) => {
                            last_err = Some(e);
                            // 当前所有在途尝试均已失败时不等 250ms，立即拉起下一候选。
                            if in_flight.is_empty() {
                                if let Some(next) = iter.next() {
                                    in_flight.push(oryn_udp::iface::connect_tcp(next));
                                    delay.as_mut().reset(tokio::time::Instant::now() + STAGGER);
                                } else {
                                    break;
                                }
                            }
                        }
                        None => break,
                    },
                    _ = &mut delay, if has_more => {
                        if let Some(next) = iter.next() {
                            in_flight.push(oryn_udp::iface::connect_tcp(next));
                            delay.as_mut().reset(tokio::time::Instant::now() + STAGGER);
                        } else {
                            has_more = false;
                        }
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| io::Error::other("no usable address")))
        },
        "connect",
    )
    .await
}

/// 依次尝试多个已交错解析地址绑定 UDP 数据报通道，避免 `addrs[0]` 不可达时整条代理失败。
pub(crate) async fn bind_datagrams_fallback(
    factory: &dyn oryn_udp::DatagramFactory,
    addrs: Vec<std::net::SocketAddr>,
) -> io::Result<(std::net::SocketAddr, Arc<dyn oryn_udp::Datagrams>)> {
    let addrs = interleave_addrs(addrs);
    let mut last = None;
    for addr in addrs.into_iter().take(4) {
        match factory.bind(addr).await {
            Ok(sock) => return Ok((addr, sock)),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("no usable address")))
}

/// 把目标解析为 IP 列表。
pub(crate) async fn resolve_target(
    resolver: &dyn Resolver,
    target: &TargetAddr,
) -> io::Result<Vec<std::net::SocketAddr>> {
    match target {
        TargetAddr::Ip(a) => Ok(vec![*a]),
        TargetAddr::Domain(host, port) => {
            let ips = resolver.resolve(host).await?;
            if ips.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("cannot resolve {host}"),
                ));
            }
            Ok(ips
                .into_iter()
                .map(|ip| std::net::SocketAddr::new(ip, *port))
                .collect())
        }
    }
}

#[cfg(test)]
mod shared_hub_tests {
    use super::shared_hub;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier, Mutex};

    struct Hub {
        generation: usize,
    }

    /// 回归：并发的第一批会话只能创建一个分发器。
    /// 创建里故意睡一会儿放大「先查没有、再各建一个」的窗口。
    #[test]
    fn concurrent_first_sessions_create_one_hub() {
        let slot: Arc<Mutex<Option<Arc<Hub>>>> = Arc::new(Mutex::new(None));
        let created = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(16));
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let (slot, created, barrier) = (slot.clone(), created.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    shared_hub(
                        &slot,
                        |hub: &Hub| hub.generation == 1,
                        || {
                            std::thread::sleep(std::time::Duration::from_millis(20));
                            created.fetch_add(1, Ordering::SeqCst);
                            Arc::new(Hub { generation: 1 })
                        },
                    )
                })
            })
            .collect();
        let hubs: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(created.load(Ordering::SeqCst), 1);
        assert!(hubs.iter().all(|h| Arc::ptr_eq(h, &hubs[0])));
    }

    #[test]
    fn replaced_when_the_connection_changed() {
        let slot = Mutex::new(None);
        let first = shared_hub(
            &slot,
            |h: &Hub| h.generation == 1,
            || Arc::new(Hub { generation: 1 }),
        );
        let again = shared_hub(
            &slot,
            |h: &Hub| h.generation == 1,
            || Arc::new(Hub { generation: 9 }),
        );
        assert!(Arc::ptr_eq(&first, &again));
        // 连接换了（is_current 不再成立）：创建新的并替换
        let next = shared_hub(
            &slot,
            |h: &Hub| h.generation == 2,
            || Arc::new(Hub { generation: 2 }),
        );
        assert_eq!(next.generation, 2);
        assert!(!Arc::ptr_eq(&first, &next));
    }

    #[test]
    fn build_outbounds_reusing_keeps_unchanged_and_prunes_health() {
        use std::collections::HashSet;
        use super::*;

        struct NoopDns;
        #[async_trait]
        impl Resolver for NoopDns {
            async fn resolve(&self, _: &str) -> io::Result<Vec<IpAddr>> {
                Ok(vec!["127.0.0.1".parse().unwrap()])
            }
        }

        let yaml1 = r#"
proxies:
  - {name: P1, type: socks5, server: 127.0.0.1, port: 1081}
  - {name: P2, type: socks5, server: 127.0.0.1, port: 1082}
  - {name: Hop, type: socks5, server: 127.0.0.1, port: 1083, dialer-proxy: P1}
  - {name: OldRemoved, type: socks5, server: 127.0.0.1, port: 1084}
proxy-groups:
  - {name: Auto, type: url-test, proxies: [P1, P2]}
  - {name: Proxy, type: select, proxies: [Auto, P1, P2, Hop]}
rules:
  - MATCH,Proxy
"#;
        let yaml2 = r#"
proxies:
  - {name: P1, type: socks5, server: 127.0.0.1, port: 1081}
  - {name: P2, type: socks5, server: 127.0.0.1, port: 2082}
  - {name: Hop, type: socks5, server: 127.0.0.1, port: 1083, dialer-proxy: P1}
proxy-groups:
  - {name: Auto, type: url-test, proxies: [P1, P2]}
  - {name: Proxy, type: select, proxies: [Auto, P1, P2, Hop]}
rules:
  - MATCH,Proxy
"#;
        let cfg1 = oryn_config::parse_config(yaml1).unwrap();
        let cfg2 = oryn_config::parse_config(yaml2).unwrap();
        let health = Arc::new(HealthStore::default());
        health.record("P1", Some(10));
        health.record("OldRemoved", Some(20));
        let mut ctx = BuildContext {
            proxy_resolver: Arc::new(NoopDns),
            direct_resolver: Arc::new(NoopDns),
            health: health.clone(),
            selections: HashMap::new(),
            mieru_sessions: 4,
        };

        let first = build_outbounds_reusing(&cfg1, &ctx, None, None);
        assert_eq!(first.reused, 0);
        let p1_first = first.outbounds[cfg1.outbound_index("P1").unwrap()].clone();
        let p2_first = first.outbounds[cfg1.outbound_index("P2").unwrap()].clone();
        let hop_first = first.outbounds[cfg1.outbound_index("Hop").unwrap()].clone();
        let proxy_idx1 = cfg1.outbound_index("Proxy").unwrap();
        assert!(first.outbounds[proxy_idx1].as_group().unwrap().select("P2"));

        // P2 端口变化，P1 与依赖 P1 的 Hop 保持指针复用；Proxy 虽成员变化需重建但延续当前选中 P2
        let second = build_outbounds_reusing(
            &cfg2,
            &ctx,
            None,
            Some(PreviousOutbounds {
                specs: &cfg1.outbounds,
                outbounds: &first.outbounds,
            }),
        );
        let p1_second = second.outbounds[cfg2.outbound_index("P1").unwrap()].clone();
        let p2_second = second.outbounds[cfg2.outbound_index("P2").unwrap()].clone();
        let hop_second = second.outbounds[cfg2.outbound_index("Hop").unwrap()].clone();
        let proxy_second = second.outbounds[cfg2.outbound_index("Proxy").unwrap()]
            .as_group()
            .unwrap();
        assert!(Arc::ptr_eq(&p1_first, &p1_second));
        assert!(Arc::ptr_eq(&hop_first, &hop_second));
        assert!(!Arc::ptr_eq(&p2_first, &p2_second));
        assert_eq!(proxy_second.current_member_name().as_deref(), Some("P2"));

        let keep: HashSet<&str> = cfg2.outbounds.iter().map(|o| o.name.as_str()).collect();
        health.retain_names(&keep);
        assert!(health.get("P1").is_some());
        assert!(health.get("OldRemoved").is_none());

        // 同配置再次复用并传入新 select 选择，应当全量复用并在原组更新选区
        ctx.selections.insert("Proxy".into(), "Hop".into());
        let third = build_outbounds_reusing(
            &cfg2,
            &ctx,
            None,
            Some(PreviousOutbounds {
                specs: &cfg2.outbounds,
                outbounds: &second.outbounds,
            }),
        );
        assert_eq!(third.rebuilt, 0);
        let proxy_third = third.outbounds[cfg2.outbound_index("Proxy").unwrap()]
            .as_group()
            .unwrap();
        assert_eq!(proxy_third.current_member_name().as_deref(), Some("Hop"));
    }

    #[test]
    fn held_stream_retains_handle_until_dropped() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let dropped = Arc::new(AtomicBool::new(false));
        let (duplex, _) = tokio::io::duplex(16);
        let stream = crate::slots::HeldStream::boxed(Box::new(duplex), DropFlag(dropped.clone()));
        assert!(!dropped.load(Ordering::SeqCst));
        drop(stream);
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn interleave_addrs_alternates_families_keeping_first_preferred() {
        let a = |s: &str| s.parse::<std::net::SocketAddr>().unwrap();
        let out = crate::interleave_addrs(vec![
            a("[2001:db8::1]:443"),
            a("[2001:db8::2]:443"),
            a("192.0.2.1:443"),
            a("192.0.2.2:443"),
            a("192.0.2.3:443"),
        ]);
        assert_eq!(
            out,
            vec![
                a("[2001:db8::1]:443"),
                a("192.0.2.1:443"),
                a("[2001:db8::2]:443"),
                a("192.0.2.2:443"),
                a("192.0.2.3:443"),
            ]
        );
    }

    #[tokio::test]
    async fn happy_eyeballs_falls_back_fast_past_refused_port() {
        let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let t0 = std::time::Instant::now();
        let conn = crate::dial_happy_eyeballs(vec![dead_addr, live_addr])
            .await
            .unwrap();
        assert_eq!(conn.peer_addr().unwrap(), live_addr);
        assert!(t0.elapsed() < std::time::Duration::from_secs(1));
    }
}
