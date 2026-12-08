//! 策略组健康检查：url-test / fallback / load-balance 定期测试成员延迟。

use std::future::Future;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oryn_config::TargetAddr;
use oryn_http::{probe_unified, OutboundConnector, Url};
use oryn_outbound::{Outbound, PickMeta};
use oryn_router::Network;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::context::RuntimeState;

/// 启动后等待一会儿再做第一次检查，让 DNS 等先就绪。
const INITIAL_DELAY: Duration = Duration::from_secs(1);

/// 同时进行的探测数上限，所有策略组共用。每个探测都是一次完整握手（TLS / QUIC / WireGuard 等），
/// 节点多时不加限制会让 Extension 内存瞬间越过 jetsam 上限（2026-10-03 真机实测 50 MB 被杀）。
static PROBE_LIMIT: Semaphore = Semaphore::const_new(6);

/// 每次调用最多保留六个未回收任务；共享探测预算仍由 PROBE_LIMIT 控制。
const PROBE_TASK_LIMIT: usize = 6;

/// 延迟探测沿嵌套策略组解析的最大深度，与 `oryn_outbound::resolve` 保持一致。
const MAX_PROBE_DEPTH: usize = 16;

enum ProbeTarget {
    /// 已解析到叶子出站，直接经该出站发起一次探测。
    Leaf(Arc<dyn Outbound>),
    /// 命中近期无使用记录的 Smart 策略组：并发探测其全部非 REJECT 成员并取最低延迟。
    SmartAll {
        members: Vec<Arc<dyn Outbound>>,
        depth: usize,
    },
    /// 不可达 / 被拒绝 / 超过嵌套上限。
    None,
}

/// 沿嵌套策略组解析延迟探测目标：
/// - 普通策略组按常规 `pick` 解析；
/// - Smart 策略组不走 `Smart::pick`（避免探测污染 Smart 使用量与目标学习证据）：
///   有近期使用时只测使用频率最高的成员，未使用时返回全部非 REJECT 成员并发测速取最低延迟。
fn resolve_probe_target(
    start: &Arc<dyn Outbound>,
    meta: &PickMeta,
    start_depth: usize,
) -> ProbeTarget {
    let mut cur = start.clone();
    for depth in start_depth..MAX_PROBE_DEPTH {
        let Some(g) = cur.as_group() else {
            return if cur.is_reject() {
                ProbeTarget::None
            } else {
                ProbeTarget::Leaf(cur)
            };
        };
        if g.kind() == oryn_config::GroupKind::Smart {
            if g.udp_disabled() && meta.network == Network::Udp {
                return ProbeTarget::None;
            }
            if let Some(most_used) = g.smart_most_used_member() {
                cur = most_used;
                continue;
            }
            let members: Vec<_> = g
                .members()
                .iter()
                .filter(|m| !m.is_reject())
                .cloned()
                .collect();
            return if members.is_empty() {
                ProbeTarget::None
            } else {
                ProbeTarget::SmartAll {
                    members,
                    depth: depth + 1,
                }
            };
        }
        let Some(next) = g.pick(meta) else {
            return ProbeTarget::None;
        };
        cur = next;
    }
    log::warn!(
        "policy group nesting exceeds {MAX_PROBE_DEPTH} levels starting at {}; skipping probe",
        start.tag()
    );
    ProbeTarget::None
}

async fn probe_min_bounded<F, Fut>(members: Vec<Arc<dyn Outbound>>, mut run: F) -> Option<u32>
where
    F: FnMut(Arc<dyn Outbound>) -> Fut,
    Fut: Future<Output = Option<u32>> + 'static,
{
    let mut set = JoinSet::new();
    let mut best: Option<u32> = None;
    for member in members {
        if set.len() >= probe_task_limit() {
            if let Some(Ok(Some(ms))) = set.join_next().await {
                best = Some(best.map_or(ms, |cur| cur.min(ms)));
            }
        }
        set.spawn_local(run(member));
    }
    while let Some(res) = set.join_next().await {
        if let Ok(Some(ms)) = res {
            best = Some(best.map_or(ms, |cur| cur.min(ms)));
        }
    }
    best
}

fn probe_outbound_tcp(
    member: Arc<dyn Outbound>,
    url: String,
    target: TargetAddr,
    timeout: Duration,
    depth: usize,
) -> Pin<Box<dyn Future<Output = Option<u32>> + 'static>> {
    Box::pin(async move {
        let meta = PickMeta {
            source: None,
            target: &target,
            network: Network::Tcp,
        };
        match resolve_probe_target(&member, &meta, depth) {
            ProbeTarget::Leaf(leaf) => {
                // 超时从拿到名额后才开始计，排队时间不算进延迟；名额仅在叶子探测持有，避免嵌套组死锁。
                let Ok(_permit) = PROBE_LIMIT.acquire().await else {
                    return None;
                };
                probe_unified(&OutboundConnector(leaf), &url, timeout, false)
                    .await
                    .ok()
                    .map(|d| d.as_millis().min(u32::MAX as u128) as u32)
            }
            ProbeTarget::SmartAll { members, depth } => {
                probe_min_bounded(members, |child| {
                    probe_outbound_tcp(child, url.clone(), target.clone(), timeout, depth)
                })
                .await
            }
            ProbeTarget::None => None,
        }
    })
}

fn probe_outbound_udp(
    member: Arc<dyn Outbound>,
    domain: String,
    target: TargetAddr,
    timeout: Duration,
    depth: usize,
) -> Pin<Box<dyn Future<Output = Option<u32>> + 'static>> {
    Box::pin(async move {
        let meta = PickMeta {
            source: None,
            target: &target,
            network: Network::Udp,
        };
        match resolve_probe_target(&member, &meta, depth) {
            ProbeTarget::Leaf(leaf) => {
                let Ok(_permit) = PROBE_LIMIT.acquire().await else {
                    return None;
                };
                udp_probe(leaf, &domain, &target, timeout).await
            }
            ProbeTarget::SmartAll { members, depth } => {
                probe_min_bounded(members, |child| {
                    probe_outbound_udp(child, domain.clone(), target.clone(), timeout, depth)
                })
                .await
            }
            ProbeTarget::None => None,
        }
    })
}

fn probe_task_limit() -> usize {
    #[cfg(test)]
    {
        scheduling_tests::window()
    }
    #[cfg(not(test))]
    {
        PROBE_TASK_LIMIT
    }
}

pub fn spawn_checks(state: &Rc<RuntimeState>) {
    if state.routing.outbounds.iter().any(|o| {
        o.as_group()
            .is_some_and(|g| g.kind() == oryn_config::GroupKind::Smart)
    }) {
        state.spawn(smart_loop(Rc::downgrade(state)));
    }
    for (i, o) in state.routing.outbounds.iter().enumerate() {
        if o.as_group().is_some_and(|g| g.kind().needs_health_check()) {
            state.spawn(group_loop(Rc::downgrade(state), i));
        }
    }
}

/// 代理集合自带的健康检查：定期测试集合的全部节点，结果写入共享的健康状态，
/// 所有引用这些节点的策略组都能看到（select 组显示延迟，url-test 等据此选择）。
pub fn spawn_provider_checks(state: &Rc<RuntimeState>) {
    for (i, p) in state.config.proxy_providers.iter().enumerate() {
        if p.health.is_some() && !p.members.is_empty() {
            state.spawn(provider_loop(Rc::downgrade(state), i));
        }
    }
}

async fn provider_loop(state: Weak<RuntimeState>, index: usize) {
    tokio::time::sleep(INITIAL_DELAY).await;
    let mut first = true;
    loop {
        let Some(st) = state.upgrade() else { return };
        let mut asleep = st.asleep.clone();
        drop(st);
        crate::context::wait_awake(&mut asleep).await;
        let Some(st) = state.upgrade() else { return };
        let Some(provider) = st.config.proxy_providers.get(index) else {
            return;
        };
        let Some(spec) = provider.health.clone() else {
            return;
        };
        let members: Vec<Arc<dyn Outbound>> = provider
            .members
            .iter()
            .filter_map(|&m| st.routing.outbounds.get(m).cloned())
            .collect();
        // lazy：引用这些节点的策略组近期都没有被使用时跳过（首次除外）
        let tags: std::collections::HashSet<&str> = members.iter().map(|m| m.tag()).collect();
        let used = st.routing.outbounds.iter().any(|o| {
            o.as_group().is_some_and(|g| {
                g.idle_secs().is_some_and(|s| s < spec.interval_secs)
                    && g.members().iter().any(|m| tags.contains(m.tag()))
            })
        });
        if first || !spec.lazy || used {
            test_members(&st, members, &spec).await;
        }
        drop(st);
        first = false;
        tokio::time::sleep(Duration::from_secs(spec.interval_secs)).await;
    }
}

async fn group_loop(state: Weak<RuntimeState>, index: usize) {
    tokio::time::sleep(INITIAL_DELAY).await;
    let mut first = true;
    loop {
        let Some(st) = state.upgrade() else { return };
        let mut asleep = st.asleep.clone();
        drop(st);
        crate::context::wait_awake(&mut asleep).await;
        let Some(st) = state.upgrade() else { return };
        let group = st.routing.outbounds[index].clone();
        let Some(g) = group.as_group() else { return };
        let spec = g.health_spec().clone();
        // lazy：近期没有被使用的策略组跳过检查（首次除外）
        let used = g.idle_secs().is_some_and(|s| s < spec.interval_secs);
        if first || !spec.lazy || used {
            let before = g.status().now;
            test_group(&st, &group).await;
            let after = g.status().now;
            if before.is_some() && after.is_some() && before != after {
                crate::events::push(
                    "policy_group",
                    format!("{} switched", group.tag()),
                    format!(
                        "{} → {}",
                        before.unwrap_or_default(),
                        after.unwrap_or_default()
                    ),
                );
            }
        }
        drop(st);
        first = false;
        tokio::time::sleep(Duration::from_secs(spec.interval_secs)).await;
    }
}

/// 并发测试策略组的所有成员，结果写入共享的健康状态。
pub async fn test_group(state: &RuntimeState, group: &Arc<dyn Outbound>) {
    test_group_member(state, group, None, None).await;
}

/// 手动延迟测试超时的允许范围（毫秒）。
const MANUAL_TIMEOUT_MS: std::ops::RangeInclusive<u64> = 500..=30_000;

/// 把 App 传来的手动测试超时限制在允许范围内。
pub fn clamp_manual_timeout(ms: u64) -> Duration {
    Duration::from_millis(ms.clamp(*MANUAL_TIMEOUT_MS.start(), *MANUAL_TIMEOUT_MS.end()))
}

/// 只测试策略组中名为 `only` 的成员（`None` 为全部成员）；使用该组的探测地址，
/// 超时取 `timeout`（手动测试），缺省时用该组的健康检查超时。
pub async fn test_group_member(
    state: &RuntimeState,
    group: &Arc<dyn Outbound>,
    only: Option<&str>,
    timeout: Option<Duration>,
) {
    let Some(g) = group.as_group() else { return };
    let mut spec = g.health_spec().clone();
    if let Some(timeout) = timeout {
        spec.timeout_ms = timeout.as_millis() as u64;
    }
    let members = g
        .members()
        .iter()
        .filter(|m| only.is_none_or(|name| m.tag() == name))
        .cloned()
        .collect();
    test_members(state, members, &spec).await;
}

async fn probe_members_bounded<F, Fut>(members: Vec<Arc<dyn Outbound>>, mut run: F)
where
    F: FnMut(Arc<dyn Outbound>) -> Fut,
    Fut: std::future::Future<Output = ()> + 'static,
{
    let mut set = JoinSet::new();
    for member in members {
        if set.len() >= probe_task_limit() {
            set.join_next().await;
        }
        set.spawn_local(run(member));
        #[cfg(test)]
        scheduling_tests::observe(set.len());
    }
    while set.join_next().await.is_some() {}
}

async fn test_members(
    state: &RuntimeState,
    members: Vec<Arc<dyn Outbound>>,
    spec: &oryn_config::HealthSpec,
) {
    let target = match Url::parse(&spec.url) {
        Ok(u) => TargetAddr::from_host(&u.host, u.port),
        Err(_) => return,
    };
    let members: Vec<_> = members.into_iter().filter(|m| !m.is_reject()).collect();
    let timeout = Duration::from_millis(spec.timeout_ms);
    probe_members_bounded(members, |member| {
        let health = state.health.clone();
        let url = spec.url.clone();
        let target = target.clone();
        async move {
            let delay = probe_outbound_tcp(member.clone(), url, target, timeout, 0).await;
            health.record(member.tag(), delay);
        }
    })
    .await;
}

/// 最近一次「经代理」探测的结果；只有一份，覆盖写入。
#[derive(Clone, Copy, Default)]
struct ProxyProbe {
    delay_ms: Option<u32>,
    checked_at_ms: Option<u64>,
    running: bool,
    started_at: Option<Instant>,
    generation: u64,
}

static PROXY_PROBE: std::sync::Mutex<ProxyProbe> = std::sync::Mutex::new(ProxyProbe {
    delay_ms: None,
    checked_at_ms: None,
    running: false,
    started_at: None,
    generation: 0,
});

const PROXY_PROBE_STALE: Duration = Duration::from_millis(*MANUAL_TIMEOUT_MS.end() + 5_000);

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn proxy_probe_active(probe: &ProxyProbe) -> bool {
    probe.running && probe.started_at.is_some_and(|t| t.elapsed() <= PROXY_PROBE_STALE)
}

/// 开始一次「经代理」探测：测试地址按分流规则选出口，与普通流量走同一条路。
/// 已有探测在进行时返回 None，不重复发起；超过最长超时仍未结束的视为已过期，分配新代际。
pub fn begin_proxy_probe() -> Option<u64> {
    let mut probe = PROXY_PROBE.lock().unwrap_or_else(|e| e.into_inner());
    if proxy_probe_active(&probe) {
        return None;
    }
    probe.generation = probe.generation.wrapping_add(1);
    probe.running = true;
    probe.started_at = Some(Instant::now());
    Some(probe.generation)
}

struct ProxyProbeGuard {
    generation: u64,
    finished: bool,
}

impl Drop for ProxyProbeGuard {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let mut probe = PROXY_PROBE.lock().unwrap_or_else(|e| e.into_inner());
        if probe.generation == self.generation {
            probe.running = false;
            probe.started_at = None;
        }
    }
}

/// 执行 [`begin_proxy_probe`] 登记的探测并写回结果；被取消时由 Drop 守卫及时清掉 running 状态。
pub async fn run_proxy_probe(
    routing: Arc<oryn_dns::Routing>,
    dns: Arc<oryn_dns::DnsEngine>,
    url: String,
    timeout: Duration,
    generation: u64,
) {
    let mut guard = ProxyProbeGuard {
        generation,
        finished: false,
    };
    let connector = crate::download::RulesConnector::with_dns(routing, dns);
    let delay = match PROBE_LIMIT.acquire().await {
        Ok(_permit) => probe_unified(&connector, &url, timeout, false)
            .await
            .ok()
            .map(|d| d.as_millis().min(u32::MAX as u128) as u32),
        Err(_) => None,
    };
    let mut probe = PROXY_PROBE.lock().unwrap_or_else(|e| e.into_inner());
    if probe.generation == generation {
        probe.delay_ms = delay;
        probe.checked_at_ms = Some(unix_ms());
        probe.running = false;
        probe.started_at = None;
    }
    guard.finished = true;
}

/// `proxy_probe` 命令的返回：`delay` 为毫秒（null 表示失败或未测），`checked_at` 为 Unix 毫秒。
pub fn proxy_probe_status() -> serde_json::Value {
    let probe = *PROXY_PROBE.lock().unwrap_or_else(|e| e.into_inner());
    serde_json::json!({
        "delay": probe.delay_ms,
        "checked_at": probe.checked_at_ms,
        "testing": proxy_probe_active(&probe),
    })
}

/// UDP 延迟测试地址的默认值，格式 `域名@DNS 服务器[:端口]`。
pub const DEFAULT_UDP_TEST: &str = "apple.com@1.1.1.1";

/// 解析 `域名@DNS 服务器[:端口]`，返回查询域名与服务器地址。
pub fn parse_udp_test(address: &str) -> Option<(String, TargetAddr)> {
    let (domain, server) = address.split_once('@')?;
    let (domain, server) = (domain.trim(), server.trim());
    if domain.is_empty() || server.is_empty() {
        return None;
    }
    let target = match server.parse::<std::net::SocketAddr>() {
        Ok(addr) if addr.port() != 0 => TargetAddr::from(addr),
        Ok(_) => return None,
        Err(_) => {
            let unbracketed = server
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(server);
            match unbracketed.parse::<std::net::IpAddr>() {
                Ok(ip) => TargetAddr::from(std::net::SocketAddr::new(ip, 53)),
                Err(_) => {
                    if server.starts_with('[') || server.ends_with(']') {
                        return None;
                    }
                    match server.rsplit_once(':') {
                        Some((host, port)) => {
                            let host = host.trim();
                            let port: u16 = port.parse().ok()?;
                            if host.is_empty() || port == 0 {
                                return None;
                            }
                            TargetAddr::from_host(host, port)
                        }
                        None => TargetAddr::from_host(server, 53),
                    }
                }
            }
        }
    };
    Some((domain.to_string(), target))
}

/// 并发做 UDP 延迟测试：经每个成员发一次 DNS 查询并计时，结果只用于展示。
pub async fn test_group_udp(
    state: &RuntimeState,
    group: &Arc<dyn Outbound>,
    address: &str,
    only: Option<&str>,
    timeout: Option<Duration>,
) {
    let Some(g) = group.as_group() else { return };
    let timeout = timeout.unwrap_or_else(|| Duration::from_millis(g.health_spec().timeout_ms));
    let Some((domain, target)) = parse_udp_test(address) else {
        return;
    };
    let members: Vec<_> = g
        .members()
        .iter()
        .filter(|m| !m.is_reject() && only.is_none_or(|name| m.tag() == name))
        .cloned()
        .collect();
    probe_members_bounded(members, |member| {
        let health = state.health.clone();
        let (domain, target) = (domain.clone(), target.clone());
        async move {
            let delay = probe_outbound_udp(member.clone(), domain, target, timeout, 0).await;
            health.record_udp(member.tag(), delay);
        }
    })
    .await;
}

/// 绑定 UDP、发一个 A 查询并等待同一事务号的应答；连接建立时间计入延迟。
async fn udp_probe(
    leaf: Arc<dyn Outbound>,
    domain: &str,
    target: &TargetAddr,
    timeout: Duration,
) -> Option<u32> {
    let id = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos())
        & 0xffff) as u16;
    let query = oryn_dns::message::Message {
        id,
        flags: 0x0100,
        questions: vec![oryn_dns::message::Question {
            name: domain.to_string(),
            qtype: 1,
            qclass: 1,
        }],
        answers: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
    }
    .serialize();
    let started = Instant::now();
    let run = async {
        let pc = leaf.bind_udp(target).await.ok()?;
        pc.send_to(&query, target).await.ok()?;
        let mut buf = [0_u8; 1500];
        loop {
            let (n, _) = pc.recv_from(&mut buf).await.ok()?;
            if n >= 2 && u16::from_be_bytes([buf[0], buf[1]]) == id {
                return Some(());
            }
        }
    };
    tokio::time::timeout(timeout, run).await.ok().flatten()?;
    Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32)
}

/// 一个 Engine 共用每 5 秒一次的探针预算，最多 12 次/分钟、并发 1；同一循环负责定期保存学习状态。
/// - 休眠期间完全暂停，0 射频发包；
/// - 清醒期若最近 60 秒无活跃流量且无待恢复熔断路径，跳过主动 TCP 拨号并退避至 30 秒，
///   避免空闲时 5 秒周期拨号锁死蜂窝 RRC 基带高功耗；
/// - 学习状态落盘放宽至 5 分钟（`sleep` / `stop` 时同步立即落盘）。
async fn smart_loop(state: Weak<RuntimeState>) {
    const ACTIVE_INTERVAL: Duration = Duration::from_secs(5);
    const IDLE_INTERVAL: Duration = Duration::from_secs(30);
    const SAVE_INTERVAL: Duration = Duration::from_secs(300);
    let mut round = 0usize;
    let mut last_save = Instant::now();
    let mut next_sleep = ACTIVE_INTERVAL;
    loop {
        tokio::time::sleep(next_sleep).await;
        let Some(st) = state.upgrade() else {
            return;
        };
        let mut asleep = st.asleep.clone();
        drop(st);
        crate::context::wait_awake(&mut asleep).await;
        let Some(st) = state.upgrade() else {
            return;
        };
        let groups: Vec<_> = st
            .routing
            .outbounds
            .iter()
            .filter(|o| {
                o.as_group()
                    .is_some_and(|g| g.kind() == oryn_config::GroupKind::Smart)
            })
            .cloned()
            .collect();
        if groups.is_empty() {
            return;
        }
        if last_save.elapsed() >= SAVE_INTERVAL {
            for group in groups.iter().filter_map(|g| g.as_group()) {
                group.smart_save();
            }
            last_save = Instant::now();
        }
        // 只探测近 60 秒内被使用或存在熔断/半开恢复路径的 Smart 组。
        let active_groups: Vec<_> = groups
            .into_iter()
            .filter(|o| {
                o.as_group().is_some_and(|g| {
                    g.idle_secs().is_some_and(|s| s < 60) || g.smart_needs_probe()
                })
            })
            .collect();
        drop(st);
        if active_groups.is_empty() {
            next_sleep = IDLE_INTERVAL;
            continue;
        }
        next_sleep = ACTIVE_INTERVAL;
        let selected = active_groups[round % active_groups.len()].clone();
        let path = round / active_groups.len();
        round = round.wrapping_add(1);
        if let Some(group) = selected.as_group() {
            group.smart_probe(path).await;
        }
    }
}

#[cfg(test)]
#[path = "health_scheduling_tests.rs"]
mod scheduling_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_test_address_forms() {
        let (domain, target) = parse_udp_test("apple.com@1.1.1.1").unwrap();
        assert_eq!(domain, "apple.com");
        assert_eq!(target.to_string(), "1.1.1.1:53");
        let (_, target) = parse_udp_test("a.com@dns.example:5353").unwrap();
        assert_eq!(target.to_string(), "dns.example:5353");
        let (_, target) = parse_udp_test("a.com@[2001:db8::1]").unwrap();
        assert_eq!(target.to_string(), "[2001:db8::1]:53");
        let (_, target) = parse_udp_test("a.com@[2001:db8::1]:5353").unwrap();
        assert_eq!(target.to_string(), "[2001:db8::1]:5353");
        assert!(parse_udp_test("apple.com").is_none());
        assert!(parse_udp_test("@1.1.1.1").is_none());
        assert!(parse_udp_test("apple.com@:53").is_none());
        assert!(parse_udp_test("apple.com@1.1.1.1:0").is_none());
        assert!(parse_udp_test("apple.com@dns.example:0").is_none());
    }

    #[test]
    fn manual_timeout_is_clamped() {
        assert_eq!(clamp_manual_timeout(3000), Duration::from_millis(3000));
        assert_eq!(clamp_manual_timeout(10), Duration::from_millis(500));
        assert_eq!(clamp_manual_timeout(120_000), Duration::from_secs(30));
    }
}
