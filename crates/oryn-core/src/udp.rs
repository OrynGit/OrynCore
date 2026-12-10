//! UDP：发往隧道 DNS 地址的查询交给 DNS Engine，其余按 (源, 目的) 建立会话。
//!
//! 每个会话是一个 Flow，只路由一次（路由前可对 QUIC 嗅探）；实际任务与队列均有硬上限。
//! 关闭会话会永久取消整条处理链；任务真正退出时才归还额度。

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::rc::{Rc, Weak};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use log::{debug, warn};
use oryn_config::TargetAddr;
use oryn_netstack::{NetStack, UdpDatagram};
use oryn_outbound::{resolve, PickMeta};
use oryn_router::{DomainSource, FlowContext, Network};
use tokio::sync::{mpsc, watch};

use crate::context::{EngineCtx, MAX_CONCURRENT_DNS};
use crate::sniff::{self, QuicProbe, SNIFF_TIMEOUT};

const SESSION_QUEUE: usize = 64;
const SESSION_QUEUE_BYTES: usize = 256 * 1024;
const TOTAL_SESSION_QUEUE_BYTES: usize = 4 * 1024 * 1024;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// 被拒绝或建立失败的会话只为吸收同一五元组的后续包（免得每包重新路由），
/// 不必活满正常会话的空闲时间：QUIC 洪泛被拒时空转任务不再堆积 60 秒。
const DEAD_SESSION_IDLE: Duration = Duration::from_secs(10);
/// 每个会话的接收缓冲。隧道 MTU 之上的数据报本来也无法写回，因此不需要 64 KiB。
const RECV_BUF: usize = 4096;

type Key = (SocketAddr, SocketAddr);

struct Session {
    close: watch::Sender<bool>,
    tx: mpsc::Sender<Vec<u8>>,
    queued_bytes: Rc<Cell<usize>>,
    generation: u64,
    #[cfg(test)]
    last_active: Rc<Cell<Instant>>,
    /// 布尔活跃位：热路径每包仅置位，不调用 `Instant::now()`，空闲定时器到期再消费。
    activity: Rc<Cell<bool>>,
}

impl Drop for Session {
    fn drop(&mut self) {
        // 独立于数据队列，移除即通知，不等待缓冲包排空。
        self.close.send_replace(true);
    }
}

pub struct UdpManager {
    sessions: RefCell<HashMap<Key, Session>>,
    generation: Cell<u64>,
    queued_bytes: Rc<Cell<usize>>,
    /// 删除表项不等于任务退出；额度必须跟随真实 future 的所有权。
    tasks: Rc<Cell<usize>>,
    max_sessions: usize,
}

struct TaskPermit(Rc<Cell<usize>>);
impl Drop for TaskPermit {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

/// 接收队列与预算同寿命：任务未 poll、取消或提前返回也归还剩余计费。
struct SessionQueue {
    _task: TaskPermit,
    rx: mpsc::Receiver<Vec<u8>>,
    bytes: Rc<Cell<usize>>,
    total: Rc<Cell<usize>>,
    ctx: Weak<EngineCtx>,
    key: Key,
    generation: u64,
}

impl SessionQueue {
    async fn recv(&mut self) -> Option<Vec<u8>> {
        let payload = self.rx.recv().await?;
        self.bytes
            .set(self.bytes.get().saturating_sub(payload.len()));
        self.total
            .set(self.total.get().saturating_sub(payload.len()));
        Some(payload)
    }
}

impl Drop for SessionQueue {
    fn drop(&mut self) {
        // 正常出队已经退账；这里只归还尚在队列内的剩余量。
        self.rx.close();
        self.total
            .set(self.total.get().saturating_sub(self.bytes.replace(0)));
        if let Some(ctx) = self.ctx.upgrade() {
            ctx.udp.remove_if(&self.key, self.generation);
        }
    }
}

impl Default for UdpManager {
    fn default() -> Self {
        Self::new(
            crate::options::ResourceProfile::Constrained
                .limits()
                .udp_sessions,
        )
    }
}

impl UdpManager {
    pub fn new(max_sessions: usize) -> Self {
        Self {
            sessions: RefCell::new(HashMap::new()),
            generation: Cell::new(0),
            queued_bytes: Rc::new(Cell::new(0)),
            tasks: Rc::new(Cell::new(0)),
            max_sessions,
        }
    }

    pub fn count(&self) -> usize {
        self.sessions.borrow().len()
    }

    #[cfg(test)]
    pub(crate) fn max_sessions(&self) -> usize {
        self.max_sessions
    }

    /// 丢弃全部表项并通知任务永久退出；额度仍由任务 RAII 归还。
    pub fn clear(&self) {
        self.sessions.borrow_mut().clear();
    }

    fn remove_if(&self, key: &Key, generation: u64) {
        let mut s = self.sessions.borrow_mut();
        if s.get(key).is_some_and(|x| x.generation == generation) {
            s.remove(key);
        }
    }

    fn acquire_task(&self) -> Option<TaskPermit> {
        if self.tasks.get() >= self.max_sessions {
            return None;
        }
        self.tasks.set(self.tasks.get() + 1);
        Some(TaskPermit(self.tasks.clone()))
    }

    fn reserve(&self, len: usize) -> bool {
        if len > SESSION_QUEUE_BYTES {
            return false;
        }
        let Some(next) = self.queued_bytes.get().checked_add(len) else {
            return false;
        };
        if next > TOTAL_SESSION_QUEUE_BYTES {
            return false;
        }
        self.queued_bytes.set(next);
        true
    }

    fn release(&self, len: usize) {
        self.queued_bytes
            .set(self.queued_bytes.get().saturating_sub(len));
    }
}

pub fn handle_datagram(ctx: &Rc<EngineCtx>, dg: UdpDatagram) {
    #[cfg(any(test, feature = "perf-debug"))]
    // 合成吞吐端点（198.18.0.4）：测量用，直接丢弃并计数，不进路由与出站
    if dg.dst.ip() == std::net::IpAddr::V4(crate::virtual_interface::SYNTHETIC_V4) {
        crate::perf::add(&crate::perf::LOOP.synth_udp_pkts, 1);
        crate::perf::add(&crate::perf::LOOP.synth_udp_bytes, dg.payload.len() as u64);
        return;
    }
    if ctx.is_dns_target(false, dg.dst.ip(), dg.dst.port()) {
        handle_dns(ctx, dg);
        return;
    }

    let key = (dg.src, dg.dst);
    {
        let sessions = ctx.udp.sessions.borrow();
        if let Some(s) = sessions.get(&key) {
            s.activity.set(true);
            // 队列满时丢弃：UDP 本身允许丢包
            let payload_len = dg.payload.len();
            if s.queued_bytes
                .get()
                .checked_add(payload_len)
                .is_some_and(|bytes| bytes <= SESSION_QUEUE_BYTES)
                && ctx.udp.reserve(payload_len)
            {
                if s.tx.try_send(dg.payload).is_ok() {
                    s.queued_bytes
                        .set(s.queued_bytes.get().saturating_add(payload_len));
                } else {
                    ctx.udp.release(payload_len);
                }
            }
            return;
        }
    }

    // 先拿实际任务名额，覆盖分配队列与 spawn 后尚未 poll 的时期。
    // 满额只丢新会话的数据报，保留现有会话；不能淘汰表项后无限创建 Pending 任务。
    let Some(task) = ctx.udp.acquire_task() else {
        return;
    };
    let mut sessions = ctx.udp.sessions.borrow_mut();
    let payload_len = dg.payload.len();
    if !ctx.udp.reserve(payload_len) {
        return;
    }
    let (tx, rx) = mpsc::channel(SESSION_QUEUE);
    let queued_bytes = Rc::new(Cell::new(0));
    if tx.try_send(dg.payload).is_ok() {
        queued_bytes.set(payload_len);
    } else {
        ctx.udp.release(payload_len);
        return;
    }
    let generation = ctx.udp.generation.get() + 1;
    ctx.udp.generation.set(generation);
    let last_active = Rc::new(Cell::new(Instant::now()));
    let activity = Rc::new(Cell::new(false));
    sessions.insert(
        key,
        Session {
            close: watch::channel(false).0,
            tx,
            queued_bytes: queued_bytes.clone(),
            generation,
            #[cfg(test)]
            last_active: last_active.clone(),
            activity: activity.clone(),
        },
    );
    drop(sessions);

    // 在 future 创建前构造，覆盖 spawn 后尚未首次 poll 就被取消的情况。
    let queue = SessionQueue {
        _task: task,
        rx,
        bytes: queued_bytes,
        total: ctx.udp.queued_bytes.clone(),
        ctx: Rc::downgrade(ctx),
        key,
        generation,
    };
    tokio::task::spawn_local(run_session(ctx.clone(), key, queue, last_active, activity));
}

async fn run_session(
    ctx: Rc<EngineCtx>,
    key: Key,
    mut rx: SessionQueue,
    last_active: Rc<Cell<Instant>>,
    activity: Rc<Cell<bool>>,
) {
    let Some(mut close) = ctx
        .udp
        .sessions
        .borrow()
        .get(&key)
        .filter(|s| s.generation == rx.generation)
        .map(|s| s.close.subscribe())
    else {
        return;
    };
    let idle = Cell::new(IDLE_TIMEOUT);
    // 清除首次调度前已入队初始包置下的活跃位，后续新包或回包才会延长空闲窗口。
    activity.set(false);
    // 整条处理链只创建一次；取消后丢弃 PacketConn，不重试部分完成的 send。
    // 共享协议既有的 fail-closed 边界仍可能关闭共享承载。
    tokio::select! {
        biased;
        _ = async { while !*close.borrow_and_update() {
            if close.changed().await.is_err() { break; }
        }} => {},
        _ = async { loop {
            tokio::time::sleep_until(tokio::time::Instant::from_std(last_active.get() + idle.get())).await;
            if activity.replace(false) {
                last_active.set(Instant::now());
            } else if last_active.get().elapsed() >= idle.get() {
                break;
            }
        }} => {},
        _ = run_session_io(&ctx, key, &mut rx, &last_active, &activity, &idle) => {},
    }
}

async fn run_session_io(
    ctx: &Rc<EngineCtx>,
    key: Key,
    rx: &mut SessionQueue,
    last_active: &Rc<Cell<Instant>>,
    activity: &Rc<Cell<bool>>,
    idle_limit: &Cell<Duration>,
) {
    let (source, destination) = key;
    let id = ctx.next_id();
    ctx.stats.udp_total.fetch_add(1, Ordering::Relaxed);
    if crate::virtual_interface::is_tunnel_subnet(destination.ip()) {
        warn!("UDP #{id} {source} → {destination} is inside the tunnel subnet; dropped");
        return;
    }

    let state = ctx.state();
    let fake_ip = ctx.dns.is_fake_ip(&destination.ip());
    let mut flow = FlowContext::new(id, Network::Udp, source, destination);
    if fake_ip {
        if let Some(domain) = ctx.dns.lookup_fake_domain(&destination.ip()) {
            flow.set_domain(domain, DomainSource::FakeIp);
        }
    } else if let Some(domain) = ctx.dns.lookup_domain(&destination.ip()) {
        flow.set_domain(domain, DomainSource::DnsMapping);
    }
    let mapping_missing = fake_ip && flow.domain.is_none();

    // 映射缺失时先从 QUIC Initial 找回域名，避免把 Fake-IP 当真实地址拨出去。
    let mut pending: Vec<Vec<u8>> = Vec::new();
    if mapping_missing {
        let mut probe = QuicProbe::new();
        let deadline = tokio::time::Instant::now() + SNIFF_TIMEOUT;
        loop {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(payload)) => match probe.push_any(payload) {
                    Some(Some(domain)) => {
                        warn!("UDP #{id} {source} → {destination} Fake-IP mapping missing; recovered {domain}");
                        ctx.dns.remember_fake_ip(&destination.ip(), &domain);
                        flow.set_domain(domain, DomainSource::Sniffed);
                        break;
                    }
                    Some(None) => break,
                    None => {}
                },
                Ok(None) => return,
                Err(_) => break,
            }
        }
        pending = probe.datagrams;
        if flow.domain.is_none() {
            warn!("UDP #{id} {source} → {destination} Fake-IP mapping missing; dropped");
            return;
        }
    }

    // 仅在当前规则表会走到 IP 类规则时解析一次真实地址；
    // Fake-IP 占位地址不能参与 IP / GEOIP 匹配，未解析或解析失败时置为未指定地址防止误命中 GEOIP,LAN。
    let mut resolved_ip = None;
    if fake_ip && state.router().needs_ip_resolution(&flow) {
        if let Some(domain) = flow.domain.clone() {
            if let Ok(ips) = ctx.dns.resolve_direct_target(&domain).await {
                resolved_ip = ips.into_iter().next();
            }
        }
    }
    if fake_ip {
        let route_ip = resolved_ip.unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        flow.destination = SocketAddr::new(route_ip, destination.port());
    }

    // QUIC 嗅探：路由前先收集首批数据报
    let mut override_destination = false;
    let global_quic_block = ctx.block_quic() == "always" && destination.port() == 443;
    let force_http_udp = state.config.force_http_hosts.iter().any(|s| {
        if oryn_config::listed_host_matches(
            s,
            flow.domain.as_deref(),
            destination.port(),
            oryn_config::ListedPort::Connection,
        ) {
            return true;
        }
        // 直连 IP 尚未嗅探 SNI 时，只对显式列出目标端口的 `host:port`（如 `*:4483`）嗅探 QUIC，
        // 避免无端口项误触其他无关 UDP 端口。
        flow.domain.is_none()
            && s.trim()
                .rsplit_once(':')
                .and_then(|(h, p)| p.parse::<u16>().ok().filter(|_| !h.is_empty()))
                == Some(destination.port())
    });
    let mitm_quic_block = ctx.block_quic() != "never"
        && state.config.mitm.enabled
        && state.config.mitm.auto_quic_block
        && (state.config.mitm.has_port(destination.port()) || force_http_udp);
    let sniffer_quic = !fake_ip && sniff::quic_applies(&state.config.sniffer, &flow);
    if !fake_ip && (sniffer_quic || global_quic_block || mitm_quic_block) {
        let mut probe = QuicProbe::new();
        let deadline = tokio::time::Instant::now() + SNIFF_TIMEOUT;
        loop {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(payload)) => {
                    if let Some(result) = probe.push_any(payload) {
                        if let Some(domain) = result {
                            let sni_force_http = state.config.force_http_hosts.iter().any(|s| {
                                oryn_config::listed_host_matches(
                                    s,
                                    Some(domain.as_str()),
                                    destination.port(),
                                    oryn_config::ListedPort::Connection,
                                )
                            });
                            if sniffer_quic {
                                if let Some(s) =
                                    sniff::accept_quic(&state.config.sniffer, domain.clone())
                                {
                                    flow.set_domain(s.domain, DomainSource::Sniffed);
                                    override_destination = s.override_destination;
                                } else if mitm_quic_block
                                    && state.config.mitm.matches_with_force_http(
                                        &domain,
                                        destination.port(),
                                        sni_force_http,
                                    )
                                {
                                    // `sniffer.skip_domain` 不应绕过 MITM 自动阻断 QUIC。
                                    flow.set_domain(domain, DomainSource::Sniffed);
                                }
                            } else if mitm_quic_block
                                && state.config.mitm.matches_with_force_http(
                                    &domain,
                                    destination.port(),
                                    sni_force_http,
                                )
                            {
                                flow.set_domain(domain, DomainSource::Sniffed);
                            }
                        }
                        break;
                    }
                }
                Ok(None) => return,
                Err(_) => break,
            }
        }
        pending = probe.datagrams;
    }

    // `PROTOCOL,QUIC` 等规则看首个数据报；会话由数据报创建，通常已在队列中。
    let payload_rules = state.router().needs_payload(&flow);
    if global_quic_block || mitm_quic_block || payload_rules {
        if pending.is_empty() {
            if let Ok(Some(data)) = tokio::time::timeout(SNIFF_TIMEOUT, rx.recv()).await {
                pending.push(data);
            }
        }
        flow.is_quic = pending.first().is_some_and(|d| is_quic_initial(d));
        if global_quic_block && flow.is_quic {
            if fake_ip && resolved_ip.is_none() {
                flow.destination = destination;
            }
            ctx.conns.record_failed(
                &flow,
                vec!["REJECT".to_string()],
                "BLOCK-QUIC".to_string(),
                "quic",
                "QUIC is blocked",
            );
            return;
        }
    }
    if state.router().needs_package(&flow) {
        flow.package = crate::android_package::lookup(flow.network, flow.source, destination);
    }
    let decision = state.router().route(&flow);
    flow.route = Some(decision);
    if fake_ip && resolved_ip.is_none() {
        flow.destination = destination;
    }
    let rule = state.router().rule_text_for(decision.rule, &flow);
    let target = match (&flow.domain, fake_ip || override_destination) {
        (Some(d), true) => TargetAddr::Domain(d.clone(), destination.port()),
        _ => TargetAddr::Ip(destination),
    };
    let pick_domain = match (&target, &flow.domain) {
        (TargetAddr::Ip(_), Some(d)) => Some(TargetAddr::Domain(d.clone(), destination.port())),
        _ => None,
    };
    let pick_target = pick_domain.as_ref().unwrap_or(&target);
    let start = state.routing.outbounds[decision.outbound].clone();
    let resolved = resolve(
        &start,
        &PickMeta {
            source: Some(source),
            target: pick_target,
            network: Network::Udp,
        },
    );
    let chain: Vec<String> = resolved
        .as_ref()
        .map(|r| r.chain.clone())
        .unwrap_or_else(|| vec![start.tag().to_string()]);
    let label = sniff::label(&flow, destination);
    debug!(
        "UDP #{id} {source} → {label} matched {rule} → {}",
        chain.join(" → ")
    );
    let conn = ctx.conns.register(&flow, chain.clone(), rule);
    if flow.is_quic || pending.first().is_some_and(|d| is_quic_initial(d)) {
        conn.set_protocol("quic");
    }
    drop(state);

    let cancelled = conn.cancelled();
    tokio::pin!(cancelled);
    // 覆盖 bind、嗅探保留首包与普通发送；任意阶段取消均永久结束。
    let io = async {
        let packet_conn = match resolved {
            Some(r) if !r.leaf.is_reject() => match r.leaf.bind_udp(&target).await {
                Ok(c) => Some(c),
                Err(e) => {
                    warn!(
                        "UDP #{id} {label} via {} failed to set up: {e}",
                        chain.join(" → ")
                    );
                    conn.set_error(&e);
                    None
                }
            },
            _ => {
                conn.set_error("Rejected by policy");
                None
            }
        };

        if let Some(pc) = &packet_conn {
            for payload in pending.drain(..) {
                if pc.send_to(&payload, &target).await.is_ok() {
                    conn.add_up(payload.len() as u64);
                    ctx.stats.add_up(payload.len() as u64);
                }
            }
        }

        // 被拒绝的会话不收包，不分配接收缓冲
        let mut buf = if packet_conn.is_some() {
            vec![0u8; RECV_BUF]
        } else {
            Vec::new()
        };
        let idle = if packet_conn.is_some() {
            IDLE_TIMEOUT
        } else {
            DEAD_SESSION_IDLE
        };
        idle_limit.set(idle);
        match &packet_conn {
            // 被拒绝或建立失败：外层超时为 60s，这里单独按 DEAD_SESSION_IDLE（10s）回收。
            // 复用单个固定 sleep，避免高包率洪泛时每包创建/取消一次定时器。
            None => {
                let sleep = tokio::time::sleep_until(tokio::time::Instant::from_std(
                    last_active.get() + idle,
                ));
                tokio::pin!(sleep);
                loop {
                    tokio::select! {
                        p = rx.recv() => match p {
                            Some(_) => {} // recv 已经退账。
                            None => break,
                        },
                        _ = &mut sleep => {
                            if activity.replace(false) {
                                last_active.set(Instant::now());
                            } else if last_active.get().elapsed() >= idle {
                                break;
                            }
                            sleep.as_mut().reset(tokio::time::Instant::from_std(
                                last_active.get() + idle,
                            ));
                        }
                    }
                }
            }
            // 正常会话的 60s 空闲超时已由外层 `run_session` 的单定时器负责，
            // 热路径不再为每个 UDP 包创建并取消 Tokio 定时器。
            Some(pc) => loop {
                tokio::select! {
                    p = rx.recv() => match p {
                        Some(payload) => {
                            let n = payload.len() as u64;
                            if let Err(e) = pc.send_to(&payload, &target).await {
                                debug!("UDP #{id} send failed: {e}");
                            } else {
                                conn.add_up(n);
                                ctx.stats.add_up(n);
                            }
                        }
                        None => break,
                    },
                    r = pc.recv_from(&mut buf) => match r {
                        Ok((n, from)) => {
                            let from = match from {
                                TargetAddr::Ip(a) if !override_destination && !fake_ip => a,
                                // 改写了目标（或返回域名）时，回包以应用原本的目的地址作为来源
                                _ => destination,
                            };
                            activity.set(true);
                            ctx.stack.send_udp(from, source, &buf[..n]);
                            conn.add_down(n as u64);
                            ctx.stats.add_down(n as u64);
                        }
                        Err(e) => {
                            debug!("UDP #{id} receive failed: {e}");
                            break;
                        }
                    },
                }
            },
        }
    };
    tokio::select! {
        biased;
        _ = &mut cancelled => {},
        _ = io => {},
    }
    drop(conn); // SessionQueue 退账并按 generation 移除会话。
}

use oryn_sniff::is_quic_initial;

#[cfg(test)]
#[path = "udp_performance_survey.rs"]
pub(crate) mod performance_survey;

#[cfg(test)]
#[path = "udp_pending_tests.rs"]
mod pending_tests;

struct DnsPermit(Rc<EngineCtx>);
impl Drop for DnsPermit {
    fn drop(&mut self) {
        self.0
            .dns_inflight
            .set(self.0.dns_inflight.get().saturating_sub(1));
    }
}

fn handle_dns(ctx: &Rc<EngineCtx>, dg: UdpDatagram) {
    if ctx.dns_inflight.get() >= MAX_CONCURRENT_DNS {
        debug!("too many concurrent DNS queries, dropping query");
        return;
    }
    ctx.dns_inflight.set(ctx.dns_inflight.get() + 1);
    let permit = DnsPermit(ctx.clone());
    tokio::task::spawn_local(async move {
        let ctx = &permit.0;
        ctx.stats.dns_queries.fetch_add(1, Ordering::Relaxed);
        let (resp, outcome) = ctx.dns.handle_query(&dg.payload, dg.src).await;
        if let Some(domain) = &outcome.domain {
            debug!(
                "DNS {domain} → {} via {}{}",
                outcome.upstream.as_deref().unwrap_or("-"),
                outcome.via.as_deref().unwrap_or("-"),
                if outcome.cached { " (cached)" } else { "" }
            );
        }
        ctx.stack.send_udp(dg.dst, dg.src, &resp);
    });
}
