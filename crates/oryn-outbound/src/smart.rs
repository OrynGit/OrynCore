//! 按目标学习的 Smart。物理拨号仅在可观测适配器中记账，未知路径不伪装成双栈。
use crate::{BoxStream, Dialer, Outbound, PacketConn, PickMeta, Resolver, SessionControl};
use async_trait::async_trait;
use oryn_config::{ServerStrategy, SmartSpec, SmartTuning, TargetAddr};
use oryn_router::Network;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_RECORDS: usize = 4096;
const MAX_LEASES: usize = 2048;
/// 端到端延迟样本上限（毫秒）：长轮询、服务端推送的首字节可能在几十秒后才到，
/// 不截断会让一次样本长期拖垮滑动平均。与承载拨号超时同量级。
const MAX_RESPONSE_DELAY_MS: f64 = 3000.0;
/// 延迟噪声下限（毫秒）：低于它的差别没有选路意义，局域网里亚毫秒的抖动不应决定胜负，
/// 并列时按配置顺序（OrynCore#55）。
const DELAY_FLOOR_MS: f64 = 10.0;
/// 抖动噪声下限（毫秒），含义同上。
const JITTER_FLOOR_MS: f64 = 5.0;
/// 使用状态标签：近期尝试（衰减和）占比与数量门槛（OrynCore#56）。
const MOST_USED_SHARE: f64 = 0.4;
const MOST_USED_MIN: f64 = 8.0;
const OCCASIONAL_MIN: f64 = 2.0;
/// 判定 Smart 组「有近期使用」的衰减尝试量下限，避免长久衰减后的极小浮点残余误判为活跃使用。
const MIN_USAGE_ATTEMPTS: f64 = 1e-3;

/// 评分用的延迟：端到端（首次写出到首个响应字节，池化协议热池命中也有）优先，
/// 其次承载拨号、探针；都没有时为 `None`（按 300 ms 计）。返回值与来源。
fn delay_of(
    target: Option<&Evidence>,
    carrier: Option<&Evidence>,
    probe: Option<&Evidence>,
) -> (Option<f64>, &'static str) {
    if let Some(d) = target.and_then(|e| e.delay) {
        return (Some(d), "end-to-end");
    }
    if let Some(d) = carrier.and_then(|e| e.delay) {
        return (Some(d), "carrier");
    }
    if let Some(d) = probe.and_then(|e| e.delay) {
        return (Some(d), "probe");
    }
    (None, "default")
}

/// 质量分：可靠性三次方 ÷ 延迟项 ÷ 抖动项。延迟、抖动先扣掉噪声下限。
fn quality(r: f64, delay: Option<f64>, jitter: f64) -> f64 {
    let d = delay.unwrap_or(300.0).max(DELAY_FLOOR_MS);
    let j = (jitter - JITTER_FLOOR_MS).max(0.0);
    r.powi(3) / (1.0 + d / 300.0) / (1.0 + j / 100.0)
}

fn score_bucket(score: f64) -> i64 {
    if score > 0.0 {
        (score.ln() * 200.0).floor() as i64
    } else {
        i64::MIN
    }
}

fn usage_label(attempts: f64, share: f64) -> Option<&'static str> {
    if attempts >= MOST_USED_MIN && share >= MOST_USED_SHARE {
        Some("most-used")
    } else if attempts >= OCCASIONAL_MIN {
        Some("occasional")
    } else {
        None
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    Unknown,
    V4,
    V6,
}
impl Family {
    fn name(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        }
    }
}
#[derive(Clone)]
pub struct Candidate {
    pub node: String,
    pub family: Family,
    pub outbound: Arc<dyn Outbound>,
    pub factor: f64,
    pub tcp_only: bool,
    pub server: Option<TargetAddr>,
    pub udp_only: bool,
    pub supports_udp: bool,
}
#[derive(Clone, Debug)]
struct Evidence {
    success: f64,
    failure: f64,
    delay: Option<f64>,
    jitter: f64,
    at: Instant,
    /// 最近一次失败；之后出现成功即清除。不持久化（只用于 failure-window 内的租约旁路）。
    last_failure: Option<Instant>,
}
impl Default for Evidence {
    fn default() -> Self {
        Self {
            success: 0.0,
            failure: 0.0,
            delay: None,
            jitter: 0.0,
            at: Instant::now(),
            last_failure: None,
        }
    }
}
impl Evidence {
    fn values(&self, now: Instant, t: &SmartTuning) -> (f64, f64) {
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        if dt == 0.0 {
            return (self.success, self.failure);
        }
        let decay = (-dt / t.half_life_secs).exp2();
        (self.success * decay, self.failure * decay)
    }
    fn reliability_from(s: f64, f: f64, prior: f64, t: &SmartTuning) -> f64 {
        (s + prior * t.prior_strength) / (s + f + t.prior_strength)
    }
    fn reliability(&self, now: Instant, t: &SmartTuning) -> f64 {
        let (s, f) = self.values(now, t);
        Self::reliability_from(s, f, 0.9, t)
    }
    fn record(&mut self, success: bool, delay: Option<f64>, now: Instant, t: &SmartTuning) {
        let (s, f) = self.values(now, t);
        self.success = s + f64::from(success);
        self.failure = f + f64::from(!success);
        self.at = now;
        self.last_failure = if success { None } else { Some(now) };
        if let Some(d) = delay {
            if let Some(old) = self.delay {
                self.jitter = self.jitter * 0.8 + (d - old).abs() * 0.2;
                self.delay = Some(old * 0.8 + d * 0.2);
            } else {
                self.delay = Some(d);
            }
        }
    }
}
#[derive(Default)]
struct PathHealth {
    evidence: Evidence,
    failures: u32,
    last_failure: Option<Instant>,
    open_until: Option<Instant>,
    cooldown: u64,
    recovering: bool,
}
impl PathHealth {
    fn eligible(&self, now: Instant) -> bool {
        self.open_until
            .is_none_or(|until| until <= now && !self.recovering)
    }
    fn record(&mut self, success: bool, delay: Option<f64>, now: Instant, t: &SmartTuning) {
        self.evidence.record(success, delay, now, t);
        self.recovering = false;
        if success {
            self.failures = 0;
            self.last_failure = None;
            self.open_until = None;
            self.cooldown = 0;
        } else {
            if self.last_failure.is_none_or(|at| {
                now.duration_since(at) > Duration::from_secs(t.failure_window_secs)
            }) {
                self.failures = 0;
            }
            self.failures += 1;
            self.last_failure = Some(now);
            if self.failures >= t.consecutive_failures || self.open_until.is_some() {
                self.cooldown = (self.cooldown * 2).clamp(t.open_initial_secs, t.open_max_secs);
                self.open_until = Some(now + Duration::from_secs(self.cooldown));
            }
        }
    }
}
#[derive(Clone, PartialEq, Eq, Hash)]
struct PathKey(String, Family);
#[derive(Clone, PartialEq, Eq, Hash)]
struct TargetKey(String, bool, PathKey);
#[derive(Clone, PartialEq, Eq, Hash)]
struct EndpointKey(PathKey, SocketAddr);
#[derive(Clone, PartialEq, Eq, Hash)]
struct LeaseKey(IpAddr, String, bool);

// 借用查找键：热路径在 HashMap 查询时不克隆节点 ID 或目标摘要字符串。
trait PathLookup {
    fn as_parts(&self) -> (&str, Family);
}
impl PathLookup for PathKey {
    fn as_parts(&self) -> (&str, Family) {
        (&self.0, self.1)
    }
}
struct PathRef<'a>(&'a str, Family);
impl PathLookup for PathRef<'_> {
    fn as_parts(&self) -> (&str, Family) {
        (self.0, self.1)
    }
}
impl<'a> std::borrow::Borrow<dyn PathLookup + 'a> for PathKey {
    fn borrow(&self) -> &(dyn PathLookup + 'a) {
        self
    }
}
impl PartialEq for dyn PathLookup + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.as_parts() == other.as_parts()
    }
}
impl Eq for dyn PathLookup + '_ {}
impl std::hash::Hash for dyn PathLookup + '_ {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let (n, f) = self.as_parts();
        n.hash(state);
        f.hash(state);
    }
}

trait TargetLookup {
    fn as_parts(&self) -> (&str, bool, &str, Family);
}
impl TargetLookup for TargetKey {
    fn as_parts(&self) -> (&str, bool, &str, Family) {
        (&self.0, self.1, &self.2 .0, self.2 .1)
    }
}
struct TargetRef<'a>(&'a str, bool, &'a str, Family);
impl TargetLookup for TargetRef<'_> {
    fn as_parts(&self) -> (&str, bool, &str, Family) {
        (self.0, self.1, self.2, self.3)
    }
}
impl<'a> std::borrow::Borrow<dyn TargetLookup + 'a> for TargetKey {
    fn borrow(&self) -> &(dyn TargetLookup + 'a) {
        self
    }
}
impl PartialEq for dyn TargetLookup + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.as_parts() == other.as_parts()
    }
}
impl Eq for dyn TargetLookup + '_ {}
impl std::hash::Hash for dyn TargetLookup + '_ {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let (t, u, n, f) = self.as_parts();
        t.hash(state);
        u.hash(state);
        n.hash(state);
        f.hash(state);
    }
}

trait EndpointLookup {
    fn as_parts(&self) -> (&str, Family, SocketAddr);
}
impl EndpointLookup for EndpointKey {
    fn as_parts(&self) -> (&str, Family, SocketAddr) {
        (&self.0 .0, self.0 .1, self.1)
    }
}
struct EndpointRef<'a>(&'a str, Family, SocketAddr);
impl EndpointLookup for EndpointRef<'_> {
    fn as_parts(&self) -> (&str, Family, SocketAddr) {
        (self.0, self.1, self.2)
    }
}
impl<'a> std::borrow::Borrow<dyn EndpointLookup + 'a> for EndpointKey {
    fn borrow(&self) -> &(dyn EndpointLookup + 'a) {
        self
    }
}
impl PartialEq for dyn EndpointLookup + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.as_parts() == other.as_parts()
    }
}
impl Eq for dyn EndpointLookup + '_ {}
impl std::hash::Hash for dyn EndpointLookup + '_ {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let (n, f, a) = self.as_parts();
        n.hash(state);
        f.hash(state);
        a.hash(state);
    }
}

trait LeaseLookup {
    fn as_parts(&self) -> (IpAddr, &str, bool);
}
impl LeaseLookup for LeaseKey {
    fn as_parts(&self) -> (IpAddr, &str, bool) {
        (self.0, &self.1, self.2)
    }
}
struct LeaseRef<'a>(IpAddr, &'a str, bool);
impl LeaseLookup for LeaseRef<'_> {
    fn as_parts(&self) -> (IpAddr, &str, bool) {
        (self.0, self.1, self.2)
    }
}
impl<'a> std::borrow::Borrow<dyn LeaseLookup + 'a> for LeaseKey {
    fn borrow(&self) -> &(dyn LeaseLookup + 'a) {
        self
    }
}
impl PartialEq for dyn LeaseLookup + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.as_parts() == other.as_parts()
    }
}
impl Eq for dyn LeaseLookup + '_ {}
impl std::hash::Hash for dyn LeaseLookup + '_ {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let (c, t, u) = self.as_parts();
        c.hash(state);
        t.hash(state);
        u.hash(state);
    }
}

struct CachedHmac {
    salt: [u8; 16],
    key: ring::hmac::Key,
}

struct Lease {
    path: PathKey,
    created: Instant,
    used: Instant,
    challenger: Option<PathKey>,
    confirmations: u8,
    evaluated: Instant,
}
#[derive(Default)]
pub struct State {
    epoch: u64,
    tuning: SmartTuning,
    /// 目标键的 HMAC 密钥；只有摘要进入统计与磁盘。
    salt: [u8; 16],
    hmac_cache: Option<CachedHmac>,
    loaded: bool,
    dirty: bool,
    store: Option<std::path::PathBuf>,
    probes: HashMap<PathKey, Evidence>,
    new_leases: u64,
    paths: HashMap<PathKey, PathHealth>,
    targets: HashMap<TargetKey, Evidence>,
    endpoints: HashMap<EndpointKey, PathHealth>,
    leases: HashMap<LeaseKey, Lease>,
    /// 每条路径的近期尝试量（成功 + 失败，衰减），只用于使用状态标签。键来自本组候选，天然有界。
    usage: HashMap<PathKey, Evidence>,
}
impl State {
    fn hmac_key(&mut self) -> ring::hmac::Key {
        if !self.hmac_cache.as_ref().is_some_and(|c| c.salt == self.salt) {
            self.hmac_cache = Some(CachedHmac {
                salt: self.salt,
                key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &self.salt),
            });
        }
        self.hmac_cache.as_ref().unwrap().key.clone()
    }
}
#[derive(Default)]
pub struct Registry {
    states: Mutex<HashMap<String, Arc<Mutex<State>>>>,
}
impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmartRegistry")
            .field("groups", &self.states.lock().unwrap().len())
            .finish()
    }
}
impl Registry {
    pub fn get(&self, key: String) -> Arc<Mutex<State>> {
        let mut states = self.states.lock().unwrap();
        if let Some(s) = states.get(&key) {
            return s.clone();
        }
        if states.len() >= 64 {
            states.retain(|_, s| Arc::strong_count(s) > 1);
        }
        // 满载只跳过跨重载复用，不扩大注册表。
        let state = Arc::new(Mutex::new(State {
            salt: rand::random(),
            ..State::default()
        }));
        if states.len() < 64 {
            states.insert(key, state.clone());
        }
        state
    }
}
pub struct Smart {
    pub resolver: Option<Arc<dyn Resolver>>,
    pub candidates: Vec<Candidate>,
    pub spec: SmartSpec,
    pub state: Arc<Mutex<State>>,
}
fn host(target: &TargetAddr) -> String {
    match target {
        TargetAddr::Domain(d, _) => d.trim_end_matches('.').to_lowercase(),
        TargetAddr::Ip(a) => a.ip().to_string(),
    }
}

/// 归一化租约的客户端标识：同一本机的回环（`127.0.0.0/8`、`::1`）与 Oryn TUN 双栈地址
/// （`198.18.0.0/24`、`fd00:6f72:796e::/64`）统一归为 `0.0.0.0`，避免同设备的 IPv4 / IPv6 或
/// TUN / 本地代理请求分裂为不同租约；局域网不同客户端 IP 仍保持隔离（IPv4-mapped IPv6 还原为 IPv4）。
fn lease_client(source: Option<SocketAddr>) -> IpAddr {
    const LOCAL: IpAddr = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
    let Some(src) = source else {
        return LOCAL;
    };
    let ip = match src.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    let is_local_device = match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || matches!(v4.octets(), [198, 18, 0, _])
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || matches!(v6.segments(), [0xfd00, 0x6f72, 0x796e, 0, _, _, _, _])
        }
    };
    if is_local_device {
        LOCAL
    } else {
        ip
    }
}

/// 返回域名所属的内置站点标识（不含 `site:` 前缀）。
///
/// 内置 Google 站点将 Google 全部核心域名（含各国家及地区域名、品牌顶级域、YouTube 及其视频与静态资源域、
/// reCAPTCHA、登录与核心 API 域）归并为同一站点 `site:google`，使同会话内跨域名请求共享同一策略并同步切换。
/// 刻意排除广告/统计域与第三方托管平台（如 `doubleclick.net`、`google-analytics.com`、`appspot.com`、
/// `web.app`、`blogspot.com`），避免上游拦截或无关站点故障污染 Google 统计与租约。
fn builtin_site(host: &str) -> Option<&'static str> {
    if is_google_domain(host) {
        Some("google")
    } else {
        None
    }
}

fn is_cc_label(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 2 && b[0].is_ascii_lowercase() && b[1].is_ascii_lowercase()
}

fn is_brand_tld_suffix(suffix: &str, allow_extra_tlds: bool) -> bool {
    if suffix == "com" || suffix == "cat" || is_cc_label(suffix) {
        return true;
    }
    if let Some(cc) = suffix
        .strip_prefix("co.")
        .or_else(|| suffix.strip_prefix("com."))
    {
        if is_cc_label(cc) {
            return true;
        }
    }
    allow_extra_tlds && matches!(suffix, "org" | "net" | "dev" | "ne.jp" | "off.ai")
}

/// 判断 `host` 是否为 `<brand>.<地区或通用后缀>` 或其子域名。
/// 逐标签检查 `<brand>.` 后的完整剩余后缀，既支持 `google.google.co.jp`，
/// 也避免匹配 `google.github.io`、`google.com.evil.com`、`notgoogle.com` 或单标签 `google`。
fn matches_brand_country_domain(host: &str, brand: &str, allow_extra_tlds: bool) -> bool {
    let bytes = host.as_bytes();
    let brand_bytes = brand.as_bytes();
    let mut start = 0usize;
    while start < bytes.len() {
        let end = bytes[start..]
            .iter()
            .position(|&b| b == b'.')
            .map_or(bytes.len(), |p| start + p);
        if &bytes[start..end] == brand_bytes && end < bytes.len() {
            let suffix = &host[end + 1..];
            if is_brand_tld_suffix(suffix, allow_extra_tlds) {
                return true;
            }
        }
        if end == bytes.len() {
            break;
        }
        start = end + 1;
    }
    false
}

fn matches_domain_suffix(host: &str, suffix: &str) -> bool {
    host == suffix
        || host
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn is_google_domain(host: &str) -> bool {
    if host.is_empty() || host.starts_with('.') || host.contains("..") {
        return false;
    }
    // 1. Google 封闭品牌顶级域（至少两级，排除单标签主机名）
    if [".google", ".youtube", ".goog", ".gle"]
        .iter()
        .any(|tld| host.ends_with(tld) && host.len() > tld.len())
    {
        return true;
    }
    // 2. Google / YouTube 全部国家及地区域名（覆盖全部官方 supported_domains 及各地区子域名）
    if matches_brand_country_domain(host, "google", true)
        || matches_brand_country_domain(host, "youtube", false)
    {
        return true;
    }
    // 3. Google 登录、reCAPTCHA、YouTube 播放与核心生态域名
    const GOOGLE_DOMAINS: &[&str] = &[
        "android.com",
        "chrome.com",
        "g.co",
        "g.page",
        "ggpht.cn",
        "ggpht.com",
        "gmail.com",
        "goo.gl",
        "googleapis.cn",
        "googleapis.com",
        "googleblog.com",
        "googlemail.com",
        "googlesource.com",
        "googleusercontent.com",
        "googlevideo.com",
        "googlezip.net",
        "gstatic.cn",
        "gstatic.com",
        "gvt1.com",
        "gvt2.com",
        "gvt3.com",
        "recaptcha.net",
        "withgoogle.com",
        "withyoutube.com",
        "youtu.be",
        "youtube-nocookie.com",
        "youtubeeducation.com",
        "youtubegaming.com",
        "youtubekids.com",
        "yt.be",
        "ytimg.com",
    ];
    GOOGLE_DOMAINS
        .iter()
        .any(|&d| matches_domain_suffix(host, d))
}

impl Smart {
    fn target_and_site_key(&self, target: &TargetAddr) -> (String, Option<String>) {
        let host = host(target);
        if matches!(target, TargetAddr::Domain(_, _)) {
            if let Some((id, _)) =
                self.spec.services.iter().find(|(_, patterns)| {
                    patterns.iter().any(|p| oryn_config::glob_match(p, &host))
                })
            {
                return (format!("service:{id}"), None);
            }
            if let Some(site) = builtin_site(&host) {
                return (format!("site:{site}"), None);
            }
            let site = if self.spec.tuning.site_prior {
                crate::psl::domain_str(&host)
                    .filter(|site| *site != host)
                    .map(|site| format!("site:{site}"))
            } else {
                None
            };
            return (host, site);
        }
        (host, None)
    }

    fn target_key(&self, target: &TargetAddr) -> String {
        self.target_and_site_key(target).0
    }

    /// 可注册域名（公共后缀列表）；本身就是可注册域名、IP、内置站点或显式服务时没有站点先验。
    #[cfg(test)]
    fn site_key(&self, target: &TargetAddr) -> Option<String> {
        self.target_and_site_key(target).1
    }

    pub fn pick(self: &Arc<Self>, meta: &PickMeta) -> Option<Arc<dyn Outbound>> {
        // 域名规范化与 PSL 解析移出组锁；HMAC 使用预计算密钥并在栈上格式化十六进制摘要。
        let (plain, site_plain) = self.target_and_site_key(meta.target);
        let udp = meta.network == Network::Udp;
        let client = lease_client(meta.source);
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        let hmac = state.hmac_key();
        let target_buf = digest_buf(&hmac, &plain);
        let target = std::str::from_utf8(&target_buf).unwrap();
        let site_buf = site_plain.as_deref().map(|s| digest_buf(&hmac, s));
        let site = site_buf.as_ref().map(|b| std::str::from_utf8(b).unwrap());
        let t = state.tuning;
        let idle = Duration::from_secs(t.idle_timeout_secs);
        let udp_blocked_by_family = udp
            && (self.spec.require_family_control
                || matches!(
                    self.spec.server_strategy,
                    ServerStrategy::V4Only | ServerStrategy::V6Only
                ));
        // 单遍扫描完成资格过滤、评分和目标可靠性计算；借用查找零堆分配。
        let mut scored = Vec::with_capacity(self.candidates.len());
        for (i, c) in self.candidates.iter().enumerate() {
            if c.outbound.is_reject()
                || (!udp && c.udp_only)
                || (udp && (c.tcp_only || !c.supports_udp || c.outbound.kind() == "http"))
                || udp_blocked_by_family
            {
                continue;
            }
            let path_ref = PathRef(&c.node, c.family);
            let path_health = state.paths.get(&path_ref as &dyn PathLookup);
            if path_health.is_some_and(|p| !p.eligible(now)) {
                continue;
            }
            let carrier = path_health.map(|p| &p.evidence);
            let target_ref = TargetRef(target, udp, &c.node, c.family);
            let target_stats = state.targets.get(&target_ref as &dyn TargetLookup);
            let target_vals = target_stats.map(|s| s.values(now, &t));
            // 站点先验只取兄弟主机的证据（站点总量减去本主机），避免同一批样本重复计数。
            let prior = site
                .and_then(|site| {
                    state
                        .targets
                        .get(&TargetRef(site, udp, &c.node, c.family) as &dyn TargetLookup)
                })
                .map_or(0.9, |p| {
                    let (ps, pf) = p.values(now, &t);
                    let (hs, hf) = target_vals.unwrap_or((0.0, 0.0));
                    let (s, f) = ((ps - hs).max(0.0), (pf - hf).max(0.0));
                    Evidence::reliability_from(s, f, 0.9, &t)
                });
            let (target_r, target_rel) = match target_vals {
                Some((hs, hf)) => (
                    Evidence::reliability_from(hs, hf, prior, &t),
                    Some((Evidence::reliability_from(hs, hf, 0.9, &t), hs + hf)),
                ),
                None => (prior, None),
            };
            // 未观测路径只有一份端到端证据，不重复相乘。
            let r = target_r
                * if c.family == Family::Unknown {
                    1.0
                } else {
                    carrier.map_or(0.9, |s| s.reliability(now, &t))
                };
            let (d, _) = delay_of(
                target_stats,
                carrier,
                state.probes.get(&path_ref as &dyn PathLookup),
            );
            let j = carrier.map_or(0.0, |s| s.jitter);
            let preferred = matches!(
                (self.spec.server_strategy, c.family),
                (ServerStrategy::PreferV4, Family::V4) | (ServerStrategy::PreferV6, Family::V6)
            );
            let score = quality(r, d, j)
                * c.factor
                * if preferred { 1.03 } else { 1.0 }
                * match c.family {
                    Family::V4 => t.family_v4,
                    Family::V6 => t.family_v6,
                    Family::Unknown => 1.0,
                };
            scored.push((i, score, target_rel));
        }
        // 有足够证据且显著不可靠时，名称权重不得让其回到正常池。
        let best_lower = scored
            .iter()
            .filter_map(|&(_, _, rel)| rel)
            .filter(|&(_, n)| n >= t.min_samples)
            .map(|(p, n)| p - 2.0 * (p * (1.0 - p) / (n + t.prior_strength)).sqrt())
            .fold(0.0, f64::max);
        scored.retain(|&(_, _, rel)| {
            rel.is_none_or(|(p, n)| {
                n < t.min_samples
                    || p + 2.0 * (p * (1.0 - p) / (n + t.prior_strength)).sqrt()
                        >= best_lower - 0.05
            })
        });
        // 分数按约 0.5% 宽的对数桶比较：衰减时刻、亚毫秒延迟之类的噪声不决定胜负，
        // 桶内并列按配置顺序（OrynCore#55）。桶是全序，排序比较保持一致。
        scored.sort_by(|a, b| {
            score_bucket(b.1)
                .cmp(&score_bucket(a.1))
                .then(a.0.cmp(&b.0))
        });
        let &(mut chosen, best, _) = scored.first()?;
        let lease_ref = LeaseRef(client, target, udp);
        let window = Duration::from_secs(t.failure_window_secs);
        let recent = |at: Option<Instant>| at.is_some_and(|at| now.duration_since(at) < window);
        let path_suspended = |state: &State, node: &str, family: Family, is_udp: bool| {
            state
                .paths
                .get(&PathRef(node, family) as &dyn PathLookup)
                .is_some_and(|ph| ph.failures > 0 && recent(ph.last_failure))
                || state
                    .targets
                    .get(&TargetRef(target, is_udp, node, family) as &dyn TargetLookup)
                    .is_some_and(|e| recent(e.last_failure))
        };
        // 同客户端、同目标已有活跃 TCP 租约时，UDP（如 HTTP/3 / QUIC）在对应节点支持 UDP、
        // 通过熔断与可靠性门槛且自身无近期 UDP 失败的前提下跟随该节点，并随 TCP 租约同步切换；
        // TCP 租约路径熔断（即使已过 failure-window，尚无新 TCP 请求刷新租约）或处于 failure-window
        // 旁路时，UDP 同样避开该节点（优先选无近期 UDP 失败的候选；熔断允许立即迁移，瞬时旁路不改写租约）。
        let tcp_follow = if udp {
            state
                .leases
                .get(&LeaseRef(client, target, false) as &dyn LeaseLookup)
                .filter(|l| now.duration_since(l.used) < idle)
                .and_then(|tcp_lease| {
                    let tcp_node = tcp_lease.path.0.as_str();
                    let tcp_open = state
                        .paths
                        .get(&tcp_lease.path)
                        .is_some_and(|ph| !ph.eligible(now));
                    let tcp_suspended = path_suspended(&state, tcp_node, tcp_lease.path.1, false);
                    if tcp_open || tcp_suspended {
                        scored
                            .iter()
                            .find(|&&(i, _, _)| {
                                let c = &self.candidates[i];
                                c.node != tcp_node
                                    && !path_suspended(&state, &c.node, c.family, true)
                            })
                            .or_else(|| {
                                scored
                                    .iter()
                                    .find(|&&(i, _, _)| self.candidates[i].node != tcp_node)
                            })
                            .map(|&(i, _, _)| (i, !tcp_open))
                    } else {
                        scored
                            .iter()
                            .find(|&&(i, _, _)| {
                                let c = &self.candidates[i];
                                c.node == tcp_node
                                    && !path_suspended(&state, &c.node, c.family, true)
                            })
                            .map(|&(i, _, _)| (i, false))
                    }
                })
        } else {
            None
        };
        let mut bypass = false;
        if let Some((followed, is_bypass)) = tcp_follow {
            chosen = followed;
            bypass = is_bypass;
            if let Some(lease) = state.leases.get_mut(&lease_ref as &dyn LeaseLookup) {
                if now.duration_since(lease.used) < idle {
                    lease.used = now;
                    lease.confirmations = 0;
                }
            }
        } else {
            let active_lease = state
                .leases
                .get(&lease_ref as &dyn LeaseLookup)
                .is_some_and(|l| now.duration_since(l.used) < idle);
            if !active_lease {
                state.new_leases = state.new_leases.wrapping_add(1);
                if t.explore_ratio > 0.0
                    && state
                        .new_leases
                        .is_multiple_of((1.0 / t.explore_ratio).round().max(1.0) as u64)
                {
                    chosen = scored
                        .iter()
                        .min_by(|a, b| {
                            let na = a.2.map_or(0.0, |(_, n)| n);
                            let nb = b.2.map_or(0.0, |(_, n)| n);
                            na.total_cmp(&nb)
                        })
                        .map_or(chosen, |&(i, _, _)| i);
                }
            }
            // 租约路径在 failure-window 内有可归因失败（承载或本目标）时，新连接暂时绕开它，
            // 但不改写租约：偶发失败不让出口漂移，持续失败经评分与确认门迁移（OrynCore#52）。
            let held_suspended = state
                .leases
                .get(&lease_ref as &dyn LeaseLookup)
                .filter(|l| now.duration_since(l.used) < idle)
                .is_some_and(|l| path_suspended(&state, &l.path.0, l.path.1, udp));
            if let Some(lease) = state.leases.get_mut(&lease_ref as &dyn LeaseLookup) {
                if now.duration_since(lease.used) < idle {
                    if let Some(&(current, score, _)) = scored.iter().find(|&&(i, _, _)| {
                        let c = &self.candidates[i];
                        lease.path.0 == c.node && lease.path.1 == c.family
                    }) {
                        if now.duration_since(lease.created) < Duration::from_secs(t.min_hold_secs)
                            || best <= score * (1.0 + t.switch_margin)
                        {
                            chosen = current;
                            lease.confirmations = 0;
                        } else {
                            let c = &self.candidates[chosen];
                            if now.duration_since(lease.evaluated) >= Duration::from_secs(10) {
                                let same = lease
                                    .challenger
                                    .as_ref()
                                    .is_some_and(|ch| ch.0 == c.node && ch.1 == c.family);
                                lease.confirmations =
                                    if same { lease.confirmations + 1 } else { 1 };
                                if !same {
                                    lease.challenger = Some(PathKey(c.node.clone(), c.family));
                                }
                                lease.evaluated = now;
                            }
                            if lease.confirmations < t.switch_confirmations {
                                chosen = current;
                            }
                        }
                        lease.used = now;
                        if chosen == current && held_suspended {
                            if let Some(&(other, _, _)) = scored.iter().find(|&&(i, _, _)| {
                                let c = &self.candidates[i];
                                lease.path.0 != c.node || lease.path.1 != c.family
                            }) {
                                chosen = other;
                                bypass = true;
                            }
                        }
                    }
                }
            }
        }
        let candidate = &self.candidates[chosen];
        let need_insert = !bypass
            && state
                .leases
                .get(&lease_ref as &dyn LeaseLookup)
                .is_none_or(|l| {
                    l.path.0 != candidate.node
                        || l.path.1 != candidate.family
                        || now.duration_since(l.used) >= idle
                });
        if need_insert {
            if state.leases.len() >= MAX_LEASES
                && !state.leases.contains_key(&lease_ref as &dyn LeaseLookup)
            {
                if let Some(old) = state
                    .leases
                    .iter()
                    .min_by_key(|(_, v)| v.used)
                    .map(|(k, _)| k.clone())
                {
                    state.leases.remove(&old);
                }
            }
            state.leases.insert(
                LeaseKey(client, target.to_owned(), udp),
                Lease {
                    path: PathKey(candidate.node.clone(), candidate.family),
                    created: now,
                    used: now,
                    challenger: None,
                    confirmations: 0,
                    evaluated: now,
                },
            );
        }
        let epoch = state.epoch;
        drop(state);
        // 以节点最佳路径排序；地址数量不产生额外抽签机会。
        let mut order = Vec::with_capacity(scored.len().max(usize::from(t.max_attempts)));
        order.push(chosen);
        order.extend(
            scored
                .iter()
                .map(|&(i, _, _)| i)
                .filter(|&i| i != chosen && self.candidates[i].node == candidate.node),
        );
        order.extend(
            scored
                .iter()
                .map(|&(i, _, _)| i)
                .filter(|&i| self.candidates[i].node != candidate.node),
        );
        if order.len() < usize::from(t.max_attempts) {
            let repeat: Vec<_> = order
                .iter()
                .copied()
                .filter(|&i| self.candidates[i].family != Family::Unknown)
                .collect();
            order.extend(repeat);
        }
        if log::log_enabled!(log::Level::Debug) {
            log::debug!(
                "smart select node={} family={} target={} network={:?} score={:.4}",
                candidate.outbound.tag(),
                candidate.family.name(),
                plain,
                meta.network,
                scored
                    .iter()
                    .find(|&&(i, _, _)| i == chosen)
                    .map_or(0.0, |&(_, s, _)| s)
            );
        }
        Some(Arc::new(Plan {
            smart: self.clone(),
            order,
            target: target.to_owned(),
            site: site.map(str::to_owned),
            udp,
            epoch,
            client,
            winner: Mutex::new(None),
        }))
    }

    fn forward_control(&self, f: impl Fn(&dyn SessionControl)) {
        // 仅转发给 Smart 私有构造的地址族变体；Unknown 共享主出站列表，已由外层直接通知。
        for c in &self.candidates {
            if c.family != Family::Unknown {
                if let Some(ctrl) = c.outbound.session_control() {
                    f(&*ctrl);
                }
            }
        }
    }
}
impl SessionControl for Smart {
    fn on_config_replaced(&self) {
        self.forward_control(|c| c.on_config_replaced());
    }
    fn on_network_changed(&self) {
        {
            let mut s = self.state.lock().unwrap();
            let epoch = s.epoch.wrapping_add(1);
            // 学习状态清空，但密钥与存储位置保留。标记为脏：下一次保存写出空快照覆盖磁盘上的旧证据，
            // 否则在新网络积累到证据之前重启，会把已失效网络的路径经验读回来。
            let store = s.store.take();
            let hmac_cache = s.hmac_cache.take();
            *s = State {
                epoch,
                salt: s.salt,
                hmac_cache,
                loaded: true,
                store,
                tuning: s.tuning,
                dirty: true,
                ..State::default()
            };
        }
        self.forward_control(|c| c.on_network_changed());
    }
    fn on_sleep(&self) {
        self.forward_control(|c| c.on_sleep());
    }
    /// 唤醒不等于换网：iOS 会在亮屏使用中每十几秒让扩展休眠 / 唤醒一次。若在此清空学习状态
    /// 并递增 epoch，Smart 永远积累不到证据，在途 Plan 也会全部报「network context changed」。
    /// 真正的网络切换由平台的路径监测经 `on_network_changed` 通知；旧证据靠时间衰减淘汰。
    fn on_wake(&self) {
        self.forward_control(|c| c.on_wake());
    }
}
struct Plan {
    smart: Arc<Smart>,
    order: Vec<usize>,
    target: String,
    site: Option<String>,
    udp: bool,
    epoch: u64,
    client: IpAddr,
    winner: Mutex<Option<usize>>,
}
#[derive(Clone)]
struct Trace {
    state: Arc<Mutex<State>>,
    path: PathKey,
    epoch: u64,
    carrier_ready: Arc<std::sync::atomic::AtomicBool>,
}
tokio::task_local! { static TRACE: Trace; }
/// 每个变体有独立拨号器；不修改传给协议的服务器身份。
pub struct FamilyDialer {
    pub resolver: Arc<dyn Resolver>,
    pub family: Family,
}
#[async_trait]
impl Dialer for FamilyDialer {
    async fn dial_tcp(&self, target: &TargetAddr) -> io::Result<BoxStream> {
        let addrs = crate::resolve_target(&*self.resolver, target).await?;
        let trace = TRACE.try_with(Clone::clone).ok();
        let addrs: Vec<_> = addrs
            .into_iter()
            .filter(|a| a.is_ipv6() == (self.family == Family::V6))
            .collect();
        // 排序与挑选在同一次加锁里完成，每个地址只查一次记录（借用查找零克隆）
        let addr = match &trace {
            None => addrs.first().copied(),
            Some(t) => {
                let state = t.state.lock().unwrap();
                let now = Instant::now();
                let mut ranked: Vec<_> = addrs
                    .iter()
                    .map(|addr| {
                        let record = state
                            .endpoints
                            .get(&EndpointRef(&t.path.0, t.path.1, *addr) as &dyn EndpointLookup);
                        (
                            record.and_then(|e| e.last_failure),
                            record.is_none_or(|e| e.eligible(now)),
                            *addr,
                        )
                    })
                    .collect();
                // 稳定排序：与原来 `sort_by_key(last_failure)` 的顺序一致
                ranked.sort_by_key(|(failure, _, _)| *failure);
                ranked
                    .into_iter()
                    .find(|(_, eligible, _)| *eligible)
                    .map(|(_, _, addr)| addr)
            }
        }
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no eligible server address for requested family",
            )
        })?;
        let start = Instant::now();
        let result =
            tokio::time::timeout(Duration::from_secs(3), oryn_udp::iface::connect_tcp(addr))
                .await
                .unwrap_or_else(|_| {
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "smart carrier connect timeout",
                    ))
                });
        if let Some(t) = trace {
            t.carrier_ready
                .store(result.is_ok(), std::sync::atomic::Ordering::Relaxed);
            let mut state = t.state.lock().unwrap();
            let tn = state.tuning;
            if state.epoch == t.epoch {
                let now = Instant::now();
                if result.is_err() {
                    if state.endpoints.len() >= MAX_RECORDS {
                        state.endpoints.retain(|_, v| {
                            v.last_failure
                                .is_some_and(|at| at.elapsed() < Duration::from_secs(600))
                        });
                        if state.endpoints.len() >= MAX_RECORDS {
                            state.endpoints.clear();
                        }
                    }
                    state
                        .endpoints
                        .entry(EndpointKey(t.path.clone(), addr))
                        .or_default()
                        .record(false, None, now, &tn);
                } else if let Some(ep) = state
                    .endpoints
                    .get_mut(&EndpointRef(&t.path.0, t.path.1, addr) as &dyn EndpointLookup)
                {
                    // 只维护出现过失败的端点记录，避免健康端点占满表触发清空
                    ep.record(true, Some(start.elapsed().as_secs_f64() * 1000.0), now, &tn);
                }
                // 单地址失败只作用于 Endpoint，成功可以作为路径级承载证据。
                state.dirty = true;
                if result.is_ok() {
                    state.paths.entry(t.path).or_default().record(
                        true,
                        Some(start.elapsed().as_secs_f64() * 1000.0),
                        now,
                        &tn,
                    );
                } else if addrs.iter().all(|a| {
                    state
                        .endpoints
                        .get(&EndpointRef(&t.path.0, t.path.1, *a) as &dyn EndpointLookup)
                        .is_some_and(|e| {
                            e.last_failure.is_some_and(|at| {
                                at.elapsed() < Duration::from_secs(tn.failure_window_secs)
                            })
                        })
                }) {
                    state
                        .paths
                        .entry(t.path)
                        .or_default()
                        .record(false, None, now, &tn);
                }
            }
        }
        let stream = result?;
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }
}
/// 记一次真实尝试（已发起的连接，不含熔断拒绝与取消）到使用量。
fn usage_event(smart: &Smart, path: PathKey, epoch: u64, success: bool) {
    let mut state = smart.state.lock().unwrap();
    if state.epoch != epoch {
        return;
    }
    let tn = state.tuning;
    state.dirty = true;
    state
        .usage
        .entry(path)
        .or_default()
        .record(success, None, Instant::now(), &tn);
}
fn target_event(
    smart: &Smart,
    key: TargetKey,
    site: Option<String>,
    epoch: u64,
    success: bool,
    delay: Option<f64>,
) {
    let mut state = smart.state.lock().unwrap();
    if state.epoch != epoch {
        return;
    }
    let now = Instant::now();
    if state.targets.len() >= MAX_RECORDS && !state.targets.contains_key(&key) {
        if let Some(old) = state
            .targets
            .iter()
            .min_by_key(|(_, v)| v.at)
            .map(|(k, _)| k.clone())
        {
            state.targets.remove(&old);
        }
    }
    state.dirty = true;
    let tn = state.tuning;
    let site_key = site.map(|s| TargetKey(s, key.1, key.2.clone()));
    state
        .targets
        .entry(key)
        .or_default()
        .record(success, delay, now, &tn);
    if let Some(site_key) = site_key {
        if state.targets.len() < MAX_RECORDS || state.targets.contains_key(&site_key) {
            state
                .targets
                .entry(site_key)
                .or_default()
                .record(success, delay, now, &tn);
        }
    }
}
#[async_trait]
impl Outbound for Plan {
    fn tag(&self) -> &str {
        self.smart.candidates[self.order[0]].outbound.tag()
    }
    fn kind(&self) -> &'static str {
        "smart-path"
    }
    fn dns_scope(&self) -> Option<String> {
        self.smart.candidates[self.order[0]].outbound.dns_scope()
    }
    async fn query_dns(&self, name: &str, qtype: u16) -> io::Result<crate::TailnetDnsAnswer> {
        self.smart.candidates[self.order[0]]
            .outbound
            .query_dns(name, qtype)
            .await
    }
    fn actual_tag(&self) -> Option<String> {
        self.winner
            .lock()
            .unwrap()
            .map(|i| self.smart.candidates[i].outbound.tag().to_string())
    }
    async fn connect_tcp(&self, target: &TargetAddr) -> io::Result<BoxStream> {
        let tn = self.smart.spec.tuning;
        tokio::time::timeout(Duration::from_secs(tn.total_timeout_secs), async {
            let mut attempts=0u8; let mut cursor=0;
            let mut last=io::Error::new(io::ErrorKind::NotConnected,"all Smart candidates unavailable");
            while cursor<self.order.len() && attempts<tn.max_attempts {
                let a=self.order[cursor]; cursor+=1; attempts+=1;
                let first=self.attempt(a,target); tokio::pin!(first);
                let second=self.order.get(cursor).copied().filter(|b| *b!=a && self.smart.candidates[*b].node==self.smart.candidates[a].node && self.smart.candidates[*b].family!=Family::Unknown && attempts<tn.max_attempts);
                if let Some(b)=second {
                    let early=tokio::select! {result=&mut first=>Some(result), _=tokio::time::sleep(Duration::from_millis(tn.fallback_delay_ms))=>None};
                    if let Some(result)=early {match result {Ok(stream)=>return Ok(stream),Err(e)=>last=e}}
                    else {
                        cursor+=1; attempts+=1;
                        let other=self.attempt(b,target); tokio::pin!(other);
                        let (result,remaining)=tokio::select! {r=&mut first=>(r,true),r=&mut other=>(r,false)};
                        if let Ok(stream)=result {return Ok(stream);}
                        let result=if remaining {other.await} else {first.await};
                        match result {Ok(stream)=>return Ok(stream),Err(e)=>last=e}
                    }
                } else {match first.await {Ok(stream)=>return Ok(stream),Err(e)=>last=e}}
            }
            Err(last)
        }).await.map_err(|_|io::Error::new(io::ErrorKind::TimedOut,"Smart total connection budget exhausted"))?
    }
    async fn bind_udp(&self, target: &TargetAddr) -> io::Result<Box<dyn PacketConn>> {
        let c = &self.smart.candidates[self.order[0]];
        // UDP socket 创建无远端证据；既不投成功票，也不进行业务数据重放。
        let inner = tokio::time::timeout(
            Duration::from_secs(self.smart.spec.tuning.total_timeout_secs),
            c.outbound.bind_udp(target),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Smart UDP setup timeout"))
        .and_then(|r| r);
        usage_event(
            &self.smart,
            PathKey(c.node.clone(), Family::Unknown),
            self.epoch,
            inner.is_ok(),
        );
        let inner = inner?;
        Ok(Box::new(ObservedPacket {
            inner,
            smart: self.smart.clone(),
            key: TargetKey(
                self.target.clone(),
                self.udp,
                PathKey(c.node.clone(), Family::Unknown),
            ),
            site: self.site.clone(),
            epoch: self.epoch,
            observed: std::sync::atomic::AtomicBool::new(false),
        }))
    }
}
struct ObservedStream {
    inner: BoxStream,
    smart: Arc<Smart>,
    key: TargetKey,
    site: Option<String>,
    epoch: u64,
    committed: Option<Instant>,
    responded: bool,
}
impl AsyncRead for ObservedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(&result, Poll::Ready(Ok(()))) && buf.filled().len() > before && !self.responded
        {
            self.responded = true;
            target_event(
                &self.smart,
                self.key.clone(),
                self.site.clone(),
                self.epoch,
                true,
                self.committed
                    .map(|t| (t.elapsed().as_secs_f64() * 1000.0).min(MAX_RESPONSE_DELAY_MS)),
            );
        }
        result
    }
}
impl AsyncWrite for ObservedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !buf.is_empty() && self.committed.is_none() {
            self.committed = Some(Instant::now());
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if bufs.iter().any(|b| !b.is_empty()) && self.committed.is_none() {
            self.committed = Some(Instant::now());
        }
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
}
struct ObservedPacket {
    inner: Box<dyn PacketConn>,
    smart: Arc<Smart>,
    key: TargetKey,
    site: Option<String>,
    epoch: u64,
    observed: std::sync::atomic::AtomicBool,
}
#[async_trait]
impl PacketConn for ObservedPacket {
    async fn send_to(&self, buf: &[u8], target: &TargetAddr) -> io::Result<()> {
        self.inner.send_to(buf, target).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, TargetAddr)> {
        let result = self.inner.recv_from(buf).await?;
        if !self
            .observed
            .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            target_event(
                &self.smart,
                self.key.clone(),
                self.site.clone(),
                self.epoch,
                true,
                None,
            );
        }
        Ok(result)
    }
}

pub fn build(
    config: &oryn_config::RuntimeConfig,
    group: &oryn_config::GroupSpec,
    members: &[Arc<dyn Outbound>],
    ctx: &crate::BuildContext,
    name: &str,
    data_dir: Option<&std::path::Path>,
) -> Arc<Smart> {
    fn identity(index: usize, config: &oryn_config::RuntimeConfig) -> String {
        let spec = &config.outbounds[index];
        let detour = spec.dialer.map(|i| identity(i, config)).unwrap_or_default();
        let providers: Vec<_> = config
            .proxy_providers
            .iter()
            .filter(|p| p.members.contains(&index))
            .map(|p| p.name.as_str())
            .collect();
        let material = format!("{:?}|{}|{:?}", spec.kind, detour, providers);
        ring::digest::digest(&ring::digest::SHA256, material.as_bytes())
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
    struct SharedLeafDeps {
        proxy_resolver: Arc<dyn Resolver>,
        direct_resolver: Arc<dyn Resolver>,
        direct_dialer: Arc<crate::DirectDialer>,
        data_dir: Option<std::path::PathBuf>,
        mieru_sessions: usize,
    }
    struct LazyFamilyControl(Arc<std::sync::OnceLock<Arc<dyn Outbound>>>);
    impl SessionControl for LazyFamilyControl {
        fn on_config_replaced(&self) {
            if let Some(c) = self.0.get().and_then(|o| o.session_control()) {
                c.on_config_replaced();
            }
        }
        fn on_network_changed(&self) {
            if let Some(c) = self.0.get().and_then(|o| o.session_control()) {
                c.on_network_changed();
            }
        }
        fn on_sleep(&self) {
            if let Some(c) = self.0.get().and_then(|o| o.session_control()) {
                c.on_sleep();
            }
        }
        fn on_wake(&self) {
            if let Some(c) = self.0.get().and_then(|o| o.session_control()) {
                c.on_wake();
            }
        }
    }
    struct LazyFamilyLeaf {
        tag: String,
        kind: &'static str,
        spec: Arc<oryn_config::OutboundSpec>,
        deps: Arc<SharedLeafDeps>,
        family: Family,
        built: Arc<std::sync::OnceLock<Arc<dyn Outbound>>>,
    }
    impl LazyFamilyLeaf {
        fn get_or_init(&self) -> &Arc<dyn Outbound> {
            self.built.get_or_init(|| {
                let dialer: Arc<dyn Dialer> = Arc::new(FamilyDialer {
                    resolver: self.deps.proxy_resolver.clone(),
                    family: self.family,
                });
                let deps = crate::LeafDeps {
                    proxy_resolver: self.deps.proxy_resolver.clone(),
                    direct_resolver: self.deps.direct_resolver.clone(),
                    direct_dialer: self.deps.direct_dialer.clone(),
                    data_dir: self.deps.data_dir.as_deref(),
                    mieru_sessions: self.deps.mieru_sessions,
                };
                crate::build_leaf(&self.spec, &deps, dialer, Arc::new(oryn_udp::UdpFactory))
                    .expect("family-capable kinds are leaf outbounds")
            })
        }
    }
    #[async_trait]
    impl Outbound for LazyFamilyLeaf {
        fn tag(&self) -> &str {
            &self.tag
        }
        fn kind(&self) -> &'static str {
            self.kind
        }
        fn session_control(&self) -> Option<Arc<dyn SessionControl>> {
            Some(Arc::new(LazyFamilyControl(self.built.clone())))
        }
        async fn connect_tcp(&self, target: &TargetAddr) -> io::Result<BoxStream> {
            self.get_or_init().connect_tcp(target).await
        }
        async fn bind_udp(&self, first_target: &TargetAddr) -> io::Result<Box<dyn PacketConn>> {
            self.get_or_init().bind_udp(first_target).await
        }
    }
    let shared_deps = Arc::new(SharedLeafDeps {
        proxy_resolver: ctx.proxy_resolver.clone(),
        direct_resolver: ctx.direct_resolver.clone(),
        direct_dialer: Arc::new(crate::DirectDialer::new(ctx.direct_resolver.clone())),
        data_dir: data_dir.map(std::path::Path::to_path_buf),
        mieru_sessions: ctx.mieru_sessions,
    });
    let mut candidates = Vec::new();
    for (&index, outbound) in group.members.iter().zip(members) {
        let spec = &config.outbounds[index];
        // REJECT 不作为可调度候选，避免进入 smart_usage / smart_explain。
        if matches!(spec.kind, oryn_config::OutboundKind::Reject) {
            continue;
        }
        let node = identity(index, config);
        let factor = group.smart.factor(outbound.tag());
        let precise = oryn_config::smart_family_capable(&spec.kind, spec.dialer.is_some());
        // 服务器是 IP 字面量时地址族已知，另一族的候选永远拨不通，只会消耗回退次数（OrynCore#53）
        let literal = match oryn_config::smart_server(&spec.kind) {
            Some(TargetAddr::Ip(addr)) => Some(if addr.is_ipv6() {
                Family::V6
            } else {
                Family::V4
            }),
            _ => None,
        };
        if precise {
            // V4/V6 变体共享一份 Arc<OutboundSpec>，按需首次拨号再构造具体叶子出站，
            // 消除千节点 Smart 组启动时 3× 叶子对象与连接池内存放大。
            let shared_spec = Arc::new(spec.clone());
            for family in [Family::V4, Family::V6] {
                if matches!(
                    (group.smart.server_strategy, family),
                    (ServerStrategy::V4Only, Family::V6) | (ServerStrategy::V6Only, Family::V4)
                ) || literal.is_some_and(|f| f != family)
                {
                    continue;
                }
                let variant: Arc<dyn Outbound> = Arc::new(LazyFamilyLeaf {
                    tag: outbound.tag().to_string(),
                    kind: outbound.kind(),
                    spec: shared_spec.clone(),
                    deps: shared_deps.clone(),
                    family,
                    built: Arc::new(std::sync::OnceLock::new()),
                });
                candidates.push(Candidate {
                    node: node.clone(),
                    family,
                    outbound: variant,
                    factor,
                    tcp_only: true,
                    server: oryn_config::smart_server(&spec.kind).cloned(),
                    udp_only: false,
                    supports_udp: false,
                });
            }
        }
        candidates.push(Candidate {
            node,
            family: Family::Unknown,
            outbound: outbound.clone(),
            factor,
            tcp_only: false,
            server: None,
            udp_only: precise,
            supports_udp: udp_capable(&spec.kind),
        });
    }
    // 状态键按指纹排序后取 16 字节定长摘要（成员换序仍复用学习状态），
    // 不在 HealthStore 中常驻整段 ~200 KiB 节点指纹明文串。
    let mut identity_order: Vec<_> = candidates.iter().map(|c| (&c.node, c.family)).collect();
    identity_order.sort_by(|a, b| a.0.cmp(b.0).then((a.1 as u8).cmp(&(b.1 as u8))));
    let key_hash = digest(&[0; 16], &format!("{name}:{identity_order:?}"));
    let state = ctx.health.smart.get(key_hash.clone());
    state.lock().unwrap().tuning = group.smart.tuning;
    if let Some(dir) = data_dir {
        let mut s = state.lock().unwrap();
        if !s.loaded {
            s.loaded = true;
            let path = dir.join("smart").join(format!("{key_hash}.json"));
            load(&mut s, &path);
            s.store = Some(path);
        }
    }
    Arc::new(Smart {
        resolver: Some(ctx.proxy_resolver.clone()),
        state,
        candidates,
        spec: group.smart.clone(),
    })
}

struct Recovery {
    state: Arc<Mutex<State>>,
    path: PathKey,
    epoch: u64,
}
impl Drop for Recovery {
    fn drop(&mut self) {
        let mut s = self.state.lock().unwrap();
        if s.epoch == self.epoch {
            if let Some(p) = s.paths.get_mut(&self.path) {
                p.recovering = false;
            }
        }
    }
}
impl Plan {
    async fn attempt(&self, i: usize, target: &TargetAddr) -> io::Result<BoxStream> {
        let c = &self.smart.candidates[i];
        let path = PathKey(c.node.clone(), c.family);
        {
            let mut s = self.smart.state.lock().unwrap();
            if s.epoch != self.epoch {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Smart network context changed",
                ));
            }
            if let Some(p) = s.paths.get_mut(&path) {
                if !p.eligible(Instant::now()) {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "Smart path circuit open",
                    ));
                }
                if p.open_until.is_some() {
                    p.recovering = true;
                }
            }
        }
        let _recovery = Recovery {
            state: self.smart.state.clone(),
            path: path.clone(),
            epoch: self.epoch,
        };
        let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let trace = Trace {
            state: self.smart.state.clone(),
            path: path.clone(),
            epoch: self.epoch,
            carrier_ready: ready.clone(),
        };
        let result = TRACE.scope(trace, c.outbound.connect_tcp(target)).await;
        // 熔断拒绝、网络切换与取消在上面就返回了；这里每个结果都是一次真实尝试
        if !matches!(&result, Err(e) if e.kind() == io::ErrorKind::Interrupted) {
            usage_event(&self.smart, path.clone(), self.epoch, result.is_ok());
        }
        match result {
            Ok(stream) => {
                *self.winner.lock().unwrap() = Some(i);
                let mut state = self.smart.state.lock().unwrap();
                if state.epoch == self.epoch {
                    // 回退成功不改写租约（OrynCore#52）：失败已记入证据，租约路径在
                    // failure-window 内被旁路；是否迁移交给评分与确认门。
                    if let Some(lease) = state
                        .leases
                        .get_mut(&LeaseRef(self.client, &self.target, false) as &dyn LeaseLookup)
                    {
                        if lease.path == path {
                            lease.used = Instant::now();
                        }
                    }
                }
                drop(state);
                log::debug!(
                    "smart connected node={} family={}",
                    c.outbound.tag(),
                    c.family.name()
                );
                Ok(Box::new(ObservedStream {
                    inner: stream,
                    smart: self.smart.clone(),
                    key: TargetKey(self.target.clone(), false, path),
                    site: self.site.clone(),
                    epoch: self.epoch,
                    committed: None,
                    responded: false,
                }))
            }
            Err(e) => {
                // Unknown 协议不经过 FamilyDialer，其连接失败同样记为可归因目标失败以驱动学习与租约旁路
                if (ready.load(std::sync::atomic::Ordering::Relaxed)
                    || c.family == Family::Unknown)
                    && !matches!(
                        e.kind(),
                        io::ErrorKind::Unsupported
                            | io::ErrorKind::AddrNotAvailable
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                    )
                {
                    target_event(
                        &self.smart,
                        TargetKey(self.target.clone(), false, path),
                        self.site.clone(),
                        self.epoch,
                        false,
                        None,
                    );
                }
                Err(e)
            }
        }
    }
}
impl Smart {
    pub fn explain(&self, target: &TargetAddr, network: Network) -> serde_json::Value {
        let target = self.target_key(target);
        let now = Instant::now();
        let mut s = self.state.lock().unwrap();
        let hmac = s.hmac_key();
        let hashed_buf = digest_buf(&hmac, &target);
        let hashed = std::str::from_utf8(&hashed_buf).unwrap();
        let labels = self.labels(&s, now);
        let udp = network == Network::Udp;
        let paths = self
            .candidates
            .iter()
            .filter(|c| if udp { !c.tcp_only } else { !c.udp_only })
            .map(|c| {
                let path_ref = PathRef(&c.node, c.family);
                let p = s.paths.get(&path_ref as &dyn PathLookup);
                let t = s
                    .targets
                    .get(&TargetRef(hashed, udp, &c.node, c.family) as &dyn TargetLookup);
                let (success, failure) = t.map_or((0.0, 0.0), |t| t.values(now, &s.tuning));
                let carrier = p.map_or(0.9, |p| p.evidence.reliability(now, &s.tuning));
                let response = t.map_or(0.9, |_| {
                    Evidence::reliability_from(success, failure, 0.9, &s.tuning)
                });
                let (delay, source) = delay_of(
                    t,
                    p.map(|p| &p.evidence),
                    s.probes.get(&path_ref as &dyn PathLookup),
                );
                let jitter = p.map_or(0.0, |p| p.evidence.jitter);
                let r = response * if c.family == Family::Unknown { 1.0 } else { carrier };
                let q = quality(r, delay, jitter);
                serde_json::json!({
                    "node": c.outbound.tag(),
                    "node_id": c.node,
                    "server_family": c.family.name(),
                    "label": labels.get(c.node.as_str()).copied().flatten(),
                    "delay_ms": delay,
                    "delay_source": source,
                    "target_delay_ms": t.and_then(|t| t.delay),
                    "carrier_delay_ms": p.and_then(|p| p.evidence.delay),
                    "success": success,
                    "failure": failure,
                    "confidence": if success + failure < s.tuning.min_samples { "warming" } else { "observed" },
                    "base_score": q,
                    "name_factor": c.factor,
                    "score": q * c.factor,
                    "eligible": p.is_none_or(|p| p.eligible(now)),
                    "circuit": p.map_or("closed", |p| if p.open_until.is_some() {
                        if p.eligible(now) { "half_open" } else { "open" }
                    } else {
                        "closed"
                    }),
                    "endpoints": s.endpoints.iter().filter(|(ep, _)| ep.0.0 == c.node && ep.0.1 == c.family).take(16)
                        .map(|(ep, e)| serde_json::json!({
                            "address": ep.1.to_string(),
                            "eligible": e.eligible(now),
                            "recent_failures": e.failures,
                        }))
                        .collect::<Vec<_>>(),
                })
            })
            .collect::<Vec<_>>();
        serde_json::json!({
            "target": target,
            "network": if udp { "udp" } else { "tcp" },
            "epoch": s.epoch,
            "target_family": "unknown",
            "paths": paths,
        })
    }

    /// 每个节点（按配置顺序、去重）的近期尝试量与各地址族明细。
    fn node_usage(
        &self,
        s: &State,
        now: Instant,
    ) -> Vec<(&Candidate, f64, serde_json::Map<String, serde_json::Value>)> {
        let mut nodes: Vec<(&Candidate, f64, serde_json::Map<String, serde_json::Value>)> =
            Vec::new();
        for c in &self.candidates {
            let attempts = s
                .usage
                .get(&PathRef(&c.node, c.family) as &dyn PathLookup)
                .map_or(0.0, |e| {
                    let (a, b) = e.values(now, &s.tuning);
                    a + b
                });
            let entry = match nodes.iter_mut().find(|(n, _, _)| n.node == c.node) {
                Some(entry) => entry,
                None => {
                    nodes.push((c, 0.0, serde_json::Map::new()));
                    nodes.last_mut().unwrap()
                }
            };
            entry.1 += attempts;
            entry.2.insert(c.family.name().into(), attempts.into());
        }
        nodes
    }

    fn labels<'a>(&'a self, s: &State, now: Instant) -> HashMap<&'a str, Option<&'static str>> {
        let nodes = self.node_usage(s, now);
        let total: f64 = nodes.iter().map(|(_, n, _)| n).sum();
        nodes
            .iter()
            .map(|(c, n, _)| {
                let share = if total > 0.0 { n / total } else { 0.0 };
                (c.node.as_str(), usage_label(*n, share))
            })
            .collect()
    }

    /// 使用状态（`smart_usage` 命令）：每个节点近期尝试量（衰减和）、占比与标签，按量降序、并列按配置顺序。
    pub fn usage(&self) -> serde_json::Value {
        let now = Instant::now();
        let s = self.state.lock().unwrap();
        let mut nodes = self.node_usage(&s, now);
        let total: f64 = nodes.iter().map(|(_, n, _)| n).sum();
        // 稳定排序：并列保持配置顺序
        nodes.sort_by(|a, b| b.1.total_cmp(&a.1));
        serde_json::json!({
            "epoch": s.epoch,
            "nodes": nodes.into_iter().map(|(c, n, families)| {
                let share = if total > 0.0 { n / total } else { 0.0 };
                serde_json::json!({
                    "node": c.outbound.tag(),
                    "node_id": c.node,
                    "attempts": n,
                    "share": share,
                    "label": usage_label(n, share),
                    "families": families,
                })
            }).collect::<Vec<_>>(),
        })
    }

    /// 近期使用频率最高的成员标签；近期无有效使用（衰减后尝试量低于阈值）时返回 `None`。
    /// 排名口径与 `smart_usage` 一致（同节点各地址族衰减尝试量之和，并列保持配置顺序）。
    pub fn most_used_tag(&self) -> Option<String> {
        let now = Instant::now();
        let s = self.state.lock().unwrap();
        let mut totals: Vec<(&str, &str, f64)> = Vec::new();
        for c in &self.candidates {
            let attempts = s
                .usage
                .get(&PathRef(&c.node, c.family) as &dyn PathLookup)
                .map_or(0.0, |e| {
                    let (a, b) = e.values(now, &s.tuning);
                    a + b
                });
            if let Some(entry) = totals
                .iter_mut()
                .find(|(node, _, _)| *node == c.node.as_str())
            {
                entry.2 += attempts;
            } else {
                totals.push((c.node.as_str(), c.outbound.tag(), attempts));
            }
        }
        totals
            .into_iter()
            .filter(|(_, _, attempts)| *attempts >= MIN_USAGE_ATTEMPTS)
            .fold(None::<(&str, f64)>, |best, (_, tag, attempts)| match best {
                Some((_, best_attempts)) if attempts <= best_attempts => best,
                _ => Some((tag, attempts)),
            })
            .map(|(tag, _)| tag.to_string())
    }

    /// 按成员列表直接构造默认 Smart 实例（仅 `Unknown` 地址族，用于不经完整配置表构造的策略组）。
    pub(crate) fn from_members(members: &[Arc<dyn Outbound>]) -> Arc<Self> {
        let candidates = members
            .iter()
            .filter(|m| !m.is_reject())
            .map(|m| Candidate {
                node: m.tag().to_string(),
                family: Family::Unknown,
                outbound: m.clone(),
                factor: 1.0,
                tcp_only: false,
                server: None,
                udp_only: false,
                supports_udp: true,
            })
            .collect();
        Arc::new(Self {
            resolver: None,
            state: Arc::new(Mutex::new(State::default())),
            candidates,
            spec: SmartSpec::default(),
        })
    }
}

const RETENTION_SECS: u64 = 7 * 24 * 3600;
const MAX_PERSISTED_TARGETS: usize = 4096;

/// 栈上生成 24 字节十六进制 HMAC-SHA256 截断摘要，零堆分配。
fn digest_buf(key: &ring::hmac::Key, text: &str) -> [u8; 24] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let tag = ring::hmac::sign(key, text.as_bytes());
    let mut out = [0u8; 24];
    for (i, &b) in tag.as_ref()[..12].iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}

/// 目标键的带密钥摘要：磁盘上只有它，不出现明文域名（仅防随手翻看，不防拿到整个文件的字典攻击）。
fn digest(salt: &[u8; 16], text: &str) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, salt);
    let buf = digest_buf(&key, text);
    std::str::from_utf8(&buf).unwrap().to_owned()
}
fn family_of(name: &str) -> Option<Family> {
    match name {
        "ipv4" => Some(Family::V4),
        "ipv6" => Some(Family::V6),
        "unknown" => Some(Family::Unknown),
        _ => None,
    }
}
fn unix_now() -> u64 {
    crate::group::now_secs()
}
fn snapshot(e: &Evidence, now: Instant, t: &SmartTuning) -> serde_json::Value {
    let (s, f) = e.values(now, t);
    serde_json::json!({"s": s, "f": f, "d": e.delay, "j": e.jitter})
}
/// 读回证据；按快照之后经过的墙钟时间继续衰减。
fn restore(v: &serde_json::Value, gap: f64, now: Instant, t: &SmartTuning) -> Option<Evidence> {
    let num = |k: &str| v.get(k).and_then(serde_json::Value::as_f64);
    let decay = 2f64.powf(-gap / t.half_life_secs);
    let (s, f) = (num("s")?, num("f")?);
    if !(s.is_finite() && f.is_finite() && (0.0..1e6).contains(&s) && (0.0..1e6).contains(&f)) {
        return None;
    }
    Some(Evidence {
        success: s * decay,
        failure: f * decay,
        delay: num("d").filter(|d| d.is_finite() && *d >= 0.0),
        jitter: num("j")
            .filter(|j| j.is_finite() && *j >= 0.0)
            .unwrap_or(0.0),
        at: now,
        last_failure: None,
    })
}
fn load(state: &mut State, path: &std::path::Path) {
    // 即使新成员集合尚无快照文件，也清理同目录里长期不用的旧快照（成员变化会换文件名）。
    if let Some(dir) = path.parent() {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let old = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age.as_secs() > RETENTION_SECS);
            if old && entry.path() != path {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if meta.len() > 8 << 20 {
        return;
    }
    let Some(doc) = std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
    else {
        return;
    };
    let saved = doc
        .get("saved")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let gap = unix_now().saturating_sub(saved);
    let salt = doc
        .get("salt")
        .and_then(serde_json::Value::as_str)
        .filter(|s| s.len() == 32)
        .and_then(|s| {
            let mut out = [0u8; 16];
            for (i, b) in out.iter_mut().enumerate() {
                *b = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
            }
            Some(out)
        });
    if doc.get("v").and_then(serde_json::Value::as_u64) != Some(1)
        || gap > RETENTION_SECS
        || salt.is_none()
    {
        return;
    }
    state.salt = salt.unwrap_or_default();
    let tn = state.tuning;
    let now = Instant::now();
    let gap = gap as f64;
    let entry = |v: &serde_json::Value| -> Option<(PathKey, Evidence)> {
        let node = v.get("n")?.as_str().filter(|n| n.len() <= 128)?;
        let family = family_of(v.get("fam")?.as_str()?)?;
        Some((
            PathKey(node.to_string(), family),
            restore(v, gap, now, &tn)?,
        ))
    };
    for v in doc
        .get("paths")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX_RECORDS)
    {
        if let Some((key, evidence)) = entry(v) {
            state.paths.entry(key).or_default().evidence = evidence;
        }
    }
    // 旧快照没有 usage，缺省为空
    for v in doc
        .get("usage")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX_RECORDS)
    {
        if let Some((key, evidence)) = entry(v) {
            state.usage.insert(key, evidence);
        }
    }
    for v in doc
        .get("targets")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX_PERSISTED_TARGETS)
    {
        let hash = v
            .get("h")
            .and_then(serde_json::Value::as_str)
            .filter(|h| h.len() == 24);
        let udp = v.get("udp").and_then(serde_json::Value::as_bool);
        if let (Some(hash), Some(udp), Some((path, evidence))) = (hash, udp, entry(v)) {
            state
                .targets
                .insert(TargetKey(hash.to_string(), udp, path), evidence);
        }
    }
}
impl Smart {
    /// 把学习状态写盘（原子替换）；无新证据或没有存储位置时什么也不做。热路径不调用。
    pub fn save(&self) {
        let (path, bytes) = {
            let mut s = self.state.lock().unwrap();
            let Some(path) = s.store.clone() else { return };
            if !s.dirty {
                return;
            }
            s.dirty = false;
            let tn = s.tuning;
            let now = Instant::now();
            let mut targets: Vec<_> = s.targets.iter().collect();
            targets.sort_by_key(|(_, e)| std::cmp::Reverse(e.at));
            targets.truncate(MAX_PERSISTED_TARGETS);
            let with_path = |mut v: serde_json::Value, p: &PathKey| {
                v["n"] = p.0.clone().into();
                v["fam"] = p.1.name().into();
                v
            };
            let doc = serde_json::json!({
                "v": 1,
                "saved": unix_now(),
                "salt": s.salt.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                "paths": s.paths.iter().map(|(k, p)| with_path(snapshot(&p.evidence, now, &tn), k)).collect::<Vec<_>>(),
                "usage": s.usage.iter().map(|(k, e)| with_path(snapshot(e, now, &tn), k)).collect::<Vec<_>>(),
                "targets": targets.iter().map(|(k, e)| {
                    let mut v = with_path(snapshot(e, now, &tn), &k.2);
                    v["h"] = k.0.clone().into();
                    v["udp"] = k.1.into();
                    v
                }).collect::<Vec<_>>(),
            });
            (path, serde_json::to_vec(&doc).unwrap_or_default())
        };
        if bytes.is_empty() {
            return;
        }
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        // 临时文件名带进程号与随机后缀：共享同一 state 的多个实例并发保存时不互踩
        let tmp = path.with_extension(format!(
            "{}.{:08x}.tmp",
            std::process::id(),
            rand::random::<u32>()
        ));
        if std::fs::write(&tmp, &bytes)
            .and_then(|()| std::fs::rename(&tmp, &path))
            .is_err()
        {
            let _ = std::fs::remove_file(&tmp);
            self.state.lock().unwrap().dirty = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    struct Mock {
        name: &'static str,
        slow: bool,
        calls: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl Outbound for Mock {
        fn tag(&self) -> &str {
            self.name
        }
        fn kind(&self) -> &'static str {
            "mock"
        }
        async fn connect_tcp(&self, _: &TargetAddr) -> io::Result<BoxStream> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.slow {
                std::future::pending::<()>().await;
            }
            let (client, mut server) = tokio::io::duplex(128);
            tokio::spawn(async move {
                let mut buf = [0; 16];
                if let Ok(n) = server.read(&mut buf).await {
                    let _ = server.write_all(&buf[..n]).await;
                }
            });
            Ok(Box::new(client))
        }
        async fn bind_udp(&self, _: &TargetAddr) -> io::Result<Box<dyn PacketConn>> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }
    fn smart() -> (Arc<Smart>, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let candidates = [(Family::V6, true, "v6"), (Family::V4, false, "v4")]
            .into_iter()
            .map(|(family, slow, name)| Candidate {
                node: "node-id".into(),
                family,
                outbound: Arc::new(Mock {
                    name,
                    slow,
                    calls: calls.clone(),
                }),
                factor: 1.0,
                tcp_only: true,
                server: None,
                udp_only: false,
                supports_udp: false,
            })
            .collect();
        (
            Arc::new(Smart {
                resolver: None,
                candidates,
                spec: SmartSpec::default(),
                state: Arc::new(Mutex::new(State::default())),
            }),
            calls,
        )
    }
    fn target() -> TargetAddr {
        TargetAddr::Domain("API.Example.COM.".into(), 443)
    }
    #[test]
    fn smart_decay_reduces_confidence_not_quality_to_zero() {
        let now = Instant::now();
        let mut e = Evidence::default();
        e.record(true, Some(50.0), now, &SmartTuning::default());
        let (s, f) = e.values(now + Duration::from_secs(600), &SmartTuning::default());
        assert!((s - 0.5).abs() < 0.0001);
        assert_eq!(f, 0.0);
        assert!(e.reliability(now + Duration::from_secs(86400), &SmartTuning::default()) > 0.89);
    }
    #[test]
    fn smart_circuit_weight_and_network_epoch() {
        let (smart, _) = smart();
        let p = PathKey("node-id".into(), Family::V6);
        {
            let mut s = smart.state.lock().unwrap();
            let p = s.paths.entry(p).or_default();
            for _ in 0..3 {
                p.record(false, None, Instant::now(), &SmartTuning::default());
            }
        }
        let target = target();
        let selected = smart
            .pick(&PickMeta {
                source: None,
                target: &target,
                network: Network::Tcp,
            })
            .unwrap();
        assert_eq!(selected.tag(), "v4");
        // 睡眠 / 唤醒保留学习状态与 epoch，在途 Plan 不失效。
        smart.on_sleep();
        smart.on_wake();
        assert!(!smart.state.lock().unwrap().paths.is_empty());
        assert_eq!(smart.state.lock().unwrap().epoch, 0);
        smart.on_network_changed();
        assert!(smart.state.lock().unwrap().paths.is_empty());
        assert_eq!(smart.state.lock().unwrap().epoch, 1);
    }
    #[tokio::test]
    async fn smart_dual_stack_race_cancel_neutral_and_payload_once() {
        let (smart, calls) = smart();
        let target = target();
        let plan = smart
            .pick(&PickMeta {
                source: None,
                target: &target,
                network: Network::Tcp,
            })
            .unwrap();
        let mut stream = tokio::time::timeout(Duration::from_secs(2), plan.connect_tcp(&target))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(plan.actual_tag().as_deref(), Some("v4"));
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert!(
            smart.state.lock().unwrap().targets.is_empty(),
            "ready is not target success"
        );
        stream.write_all(b"hello").await.unwrap();
        let mut b = [0; 5];
        stream.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hello");
        drop(stream);
        let state = smart.state.lock().unwrap();
        assert_eq!(state.targets.len(), 1);
        let e = state.targets.values().next().unwrap();
        assert_eq!(e.success, 1.0);
        assert_eq!(e.failure, 0.0);
        assert!(
            state.paths.is_empty(),
            "unobserved mock carrier and canceled loser stay neutral"
        );
    }
    #[tokio::test]
    async fn smart_user_cancel_is_neutral() {
        let (smart, _) = smart();
        let target = target();
        let plan = smart
            .pick(&PickMeta {
                source: None,
                target: &target,
                network: Network::Tcp,
            })
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), plan.connect_tcp(&target))
                .await
                .is_err()
        );
        let s = smart.state.lock().unwrap();
        assert!(s.targets.is_empty());
        assert!(s.paths.is_empty());
    }
    fn meta(target: &TargetAddr) -> PickMeta<'_> {
        PickMeta {
            source: None,
            target,
            network: Network::Tcp,
        }
    }
    #[test]
    fn smart_weight_cannot_bypass_reliability_gate() {
        let (base, _) = smart();
        let mut candidates = base.candidates.clone();
        candidates[0].factor = 5.0; // v6 获得最大偏好
        candidates[0].outbound = Arc::new(Mock {
            name: "v6",
            slow: false,
            calls: Arc::new(AtomicUsize::new(0)),
        });
        let smart = Arc::new(Smart {
            resolver: None,
            candidates,
            spec: SmartSpec::default(),
            state: Arc::new(Mutex::new(State::default())),
        });
        let target = target();
        let key = |family| {
            TargetKey(
                digest(&[0; 16], "api.example.com"),
                false,
                PathKey("node-id".into(), family),
            )
        };
        {
            let mut s = smart.state.lock().unwrap();
            for _ in 0..60 {
                s.targets.entry(key(Family::V6)).or_default().record(
                    false,
                    None,
                    Instant::now(),
                    &SmartTuning::default(),
                );
                s.targets.entry(key(Family::V4)).or_default().record(
                    true,
                    Some(40.0),
                    Instant::now(),
                    &SmartTuning::default(),
                );
            }
        }
        assert_eq!(smart.pick(&meta(&target)).unwrap().tag(), "v4");
    }
    #[test]
    fn smart_all_paths_open_fails_without_direct_fallback() {
        let (smart, _) = smart();
        {
            let mut s = smart.state.lock().unwrap();
            for family in [Family::V4, Family::V6] {
                let p = s
                    .paths
                    .entry(PathKey("node-id".into(), family))
                    .or_default();
                for _ in 0..3 {
                    p.record(false, None, Instant::now(), &SmartTuning::default());
                }
            }
        }
        assert!(smart.pick(&meta(&target())).is_none());
    }
    #[test]
    fn smart_lease_holds_and_is_bounded() {
        let (smart, _) = smart();
        let target = target();
        let first = smart.pick(&meta(&target)).unwrap().tag().to_string();
        // 保持期内即使对端路径证据明显更好也不切换。
        {
            let mut s = smart.state.lock().unwrap();
            let other = if first == "v4" {
                Family::V6
            } else {
                Family::V4
            };
            let k = TargetKey(
                digest(&[0; 16], "api.example.com"),
                false,
                PathKey("node-id".into(), other),
            );
            for _ in 0..50 {
                s.targets.entry(k.clone()).or_default().record(
                    true,
                    Some(10.0),
                    Instant::now(),
                    &SmartTuning::default(),
                );
            }
        }
        assert_eq!(smart.pick(&meta(&target)).unwrap().tag(), first);
        for i in 0..(MAX_LEASES + 50) {
            let t = TargetAddr::Domain(format!("h{i}.example"), 443);
            let _ = smart.pick(&meta(&t));
        }
        assert!(smart.state.lock().unwrap().leases.len() <= MAX_LEASES);
    }
    /// 本机微基准：只测真实 pick，不建连接；预生成目标和预填充不计时。
    #[test]
    #[ignore = "manual release-mode performance survey"]
    fn core_survey_smart_lease_cost() {
        const SAMPLES: usize = 2048;
        const ROUNDS: usize = 7;
        let seed: Vec<_> = (0..MAX_LEASES)
            .map(|i| TargetAddr::Domain(format!("seed-{i}.example"), 443))
            .collect();
        let fresh: Vec<_> = (0..SAMPLES)
            .map(|i| TargetAddr::Domain(format!("fresh-{i}.example"), 443))
            .collect();
        let mut medians = [Vec::new(), Vec::new(), Vec::new()];
        let mut tails = [Vec::new(), Vec::new(), Vec::new()];
        let labels = ["nonfull_new", "full_hit", "full_new"];
        for round in 0..ROUNDS {
            // 轮换执行顺序，避免固定顺序与预热/温度变化完全重合。
            for step in 0..3 {
                let case = (round + step) % 3;
                let (smart, calls) = smart();
                let prefill = if case == 0 { 512 } else { MAX_LEASES };
                for target in &seed[..prefill] {
                    assert!(smart.pick(&meta(target)).is_some());
                }
                assert_eq!(smart.state.lock().unwrap().leases.len(), prefill);
                let mut nanos = Vec::with_capacity(SAMPLES);
                for target in if case == 1 { &seed[..SAMPLES] } else { &fresh } {
                    let start = Instant::now();
                    let picked = std::hint::black_box(smart.pick(&meta(target)));
                    let elapsed = start.elapsed().as_nanos();
                    assert!(picked.is_some());
                    nanos.push(elapsed);
                }
                let expected = if case == 0 {
                    prefill + SAMPLES
                } else {
                    MAX_LEASES
                };
                assert_eq!(smart.state.lock().unwrap().leases.len(), expected);
                assert_eq!(calls.load(Ordering::SeqCst), 0);
                nanos.sort_unstable();
                let median = nanos[SAMPLES / 2];
                let p99 = nanos[(SAMPLES * 99).div_ceil(100) - 1];
                medians[case].push(median);
                tails[case].push(p99);
                println!("smart round={} case={} candidates=2 samples={} leases={} median_ns={} p99_ns={}",
                    round + 1, labels[case], SAMPLES, expected, median, p99);
            }
        }
        for case in 0..3 {
            medians[case].sort_unstable();
            tails[case].sort_unstable();
            println!(
                "smart summary case={} rounds={} median_of_medians_ns={} median_of_p99_ns={}",
                labels[case],
                ROUNDS,
                medians[case][ROUNDS / 2],
                tails[case][ROUNDS / 2]
            );
        }
    }

    #[test]
    fn smart_equivalent_reload_keeps_state() {
        let registry = Registry::default();
        let a = registry.get("group:[(\"n\", V4)]".into());
        a.lock().unwrap().new_leases = 7;
        let b = registry.get("group:[(\"n\", V4)]".into());
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(b.lock().unwrap().new_leases, 7);
        assert!(!Arc::ptr_eq(&a, &registry.get("other".into())));
    }
    #[test]
    fn smart_persistence_round_trip_hashes_targets_and_expires() {
        let dir = std::env::temp_dir().join(format!("oryn-smart-{}", unix_now()));
        let file = dir.join("smart/test.json");
        let (a, _) = smart();
        let hash = digest(&a.state.lock().unwrap().salt, "secret-host.example");
        {
            let mut s = a.state.lock().unwrap();
            s.store = Some(file.clone());
            let key = TargetKey(hash.clone(), false, PathKey("node-id".into(), Family::V4));
            for _ in 0..30 {
                s.targets.entry(key.clone()).or_default().record(
                    true,
                    Some(80.0),
                    Instant::now(),
                    &SmartTuning::default(),
                );
            }
            s.paths
                .entry(PathKey("node-id".into(), Family::V6))
                .or_default()
                .record(false, None, Instant::now(), &SmartTuning::default());
            s.dirty = true;
        }
        a.save();
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(!text.contains("secret-host"), "no plaintext host on disk");
        assert!(!a.state.lock().unwrap().dirty);
        // 无新证据不重复写。
        std::fs::remove_file(&file).unwrap();
        a.save();
        assert!(!file.exists());
        a.state.lock().unwrap().dirty = true;
        a.save();

        let mut fresh = State::default();
        load(&mut fresh, &file);
        assert_eq!(fresh.salt, a.state.lock().unwrap().salt);
        let key = TargetKey(hash, false, PathKey("node-id".into(), Family::V4));
        let (s, f) = fresh.targets[&key].values(Instant::now(), &SmartTuning::default());
        assert!((s - 30.0).abs() < 0.5 && f == 0.0);
        assert_eq!(
            fresh.paths[&PathKey("node-id".into(), Family::V6)]
                .evidence
                .failure
                .round(),
            1.0
        );
        // 熔断路径只存证据：熔断状态不随磁盘恢复。
        assert!(fresh.paths[&PathKey("node-id".into(), Family::V6)].eligible(Instant::now()));

        // 过期快照与损坏文件被忽略。
        let mut doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        doc["saved"] = 1.into();
        std::fs::write(&file, serde_json::to_vec(&doc).unwrap()).unwrap();
        let mut expired = State::default();
        load(&mut expired, &file);
        assert!(expired.targets.is_empty());
        std::fs::write(&file, b"{not json").unwrap();
        load(&mut expired, &file);
        assert!(expired.targets.is_empty() && expired.paths.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[tokio::test]
    async fn smart_tuning_changes_budget_and_circuit() {
        let (base, calls) = smart();
        let tuning = SmartTuning {
            max_attempts: 1,
            total_timeout_secs: 1,
            consecutive_failures: 1,
            ..SmartTuning::default()
        };
        let smart = Arc::new(Smart {
            resolver: None,
            candidates: base.candidates.clone(),
            spec: SmartSpec {
                tuning,
                ..SmartSpec::default()
            },
            state: Arc::new(Mutex::new(State {
                tuning,
                ..State::default()
            })),
        });
        let target = target();
        let plan = smart.pick(&meta(&target)).unwrap();
        // 只允许 1 次尝试：慢的 v6 不会触发 v4 回退，整体在 1 秒预算内失败。
        assert!(plan.connect_tcp(&target).await.is_err());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        // 一次失败即熔断。
        let path = PathKey("node-id".into(), Family::V6);
        {
            let mut s = smart.state.lock().unwrap();
            s.paths
                .entry(path.clone())
                .or_default()
                .record(false, None, Instant::now(), &tuning);
            assert!(!s.paths[&path].eligible(Instant::now()));
        }
    }
    #[test]
    fn smart_site_prior_uses_public_suffix_and_sibling_evidence() {
        let (base, _) = smart();
        let tuning = SmartTuning {
            site_prior: true,
            ..SmartTuning::default()
        };
        let smart = Arc::new(Smart {
            resolver: None,
            candidates: base.candidates.clone(),
            spec: SmartSpec {
                tuning,
                ..SmartSpec::default()
            },
            state: Arc::new(Mutex::new(State {
                tuning,
                ..State::default()
            })),
        });
        let dom = |h: &str| TargetAddr::Domain(h.into(), 443);
        assert_eq!(
            smart.site_key(&dom("a.example.co.uk")).as_deref(),
            Some("site:example.co.uk")
        );
        assert_eq!(
            smart.site_key(&dom("www.example.com")).as_deref(),
            Some("site:example.com")
        );
        assert!(
            smart.site_key(&dom("example.co.uk")).is_none(),
            "already registrable"
        );
        assert!(smart.site_key(&dom("foo.co.uk")).is_none());
        assert!(smart
            .site_key(&TargetAddr::Ip("1.2.3.4:443".parse().unwrap()))
            .is_none());
        // 兄弟主机在 v6 上反复失败、v4 上成功；新主机应借用这份先验。
        let site = digest(&[0; 16], "site:example.co.uk");
        let path = |f| PathKey("node-id".into(), f);
        for _ in 0..60 {
            target_event(
                &smart,
                TargetKey(digest(&[0; 16], "b.example.co.uk"), false, path(Family::V6)),
                Some(site.clone()),
                0,
                false,
                None,
            );
            target_event(
                &smart,
                TargetKey(digest(&[0; 16], "b.example.co.uk"), false, path(Family::V4)),
                Some(site.clone()),
                0,
                true,
                Some(40.0),
            );
        }
        assert_eq!(
            smart.pick(&meta(&dom("c.example.co.uk"))).unwrap().tag(),
            "v4"
        );
    }
    struct SilentUdp {
        reply: bool,
    }
    #[async_trait]
    impl PacketConn for SilentUdp {
        async fn send_to(&self, _: &[u8], _: &TargetAddr) -> io::Result<()> {
            Ok(())
        }
        async fn recv_from(&self, _: &mut [u8]) -> io::Result<(usize, TargetAddr)> {
            if self.reply {
                Ok((0, target()))
            } else {
                std::future::pending().await
            }
        }
    }
    #[tokio::test]
    async fn smart_udp_without_reply_is_neutral_and_reply_is_success() {
        let (smart, _) = smart();
        let key = TargetKey(
            digest(&[0; 16], "dns.example"),
            true,
            PathKey("node-id".into(), Family::Unknown),
        );
        let make = |reply| ObservedPacket {
            inner: Box::new(SilentUdp { reply }),
            smart: smart.clone(),
            key: key.clone(),
            site: None,
            epoch: 0,
            observed: std::sync::atomic::AtomicBool::new(false),
        };
        let silent = make(false);
        silent.send_to(b"q", &target()).await.unwrap();
        let mut buf = [0u8; 8];
        assert!(
            tokio::time::timeout(Duration::from_millis(50), silent.recv_from(&mut buf))
                .await
                .is_err()
        );
        assert!(
            smart.state.lock().unwrap().targets.is_empty(),
            "socket creation, send and silence carry no evidence"
        );
        let talking = make(true);
        talking.recv_from(&mut buf).await.unwrap();
        talking.recv_from(&mut buf).await.unwrap();
        let s = smart.state.lock().unwrap();
        assert_eq!(s.targets[&key].success, 1.0, "one vote per socket");
    }
    #[test]
    fn smart_records_stay_bounded() {
        let (smart, _) = smart();
        for i in 0..(MAX_RECORDS + 200) {
            target_event(
                &smart,
                TargetKey(format!("h{i}"), false, PathKey("n".into(), Family::V4)),
                Some(format!("site{}", i % 50)),
                0,
                true,
                None,
            );
        }
        assert!(smart.state.lock().unwrap().targets.len() <= MAX_RECORDS);
    }
    #[test]
    fn smart_target_failures_do_not_open_global_path() {
        let (smart, _) = smart();
        let key = TargetKey(
            "broken.example".into(),
            false,
            PathKey("node-id".into(), Family::V4),
        );
        for _ in 0..100 {
            target_event(&smart, key.clone(), None, 0, false, None);
        }
        assert!(smart.state.lock().unwrap().paths.is_empty());
        let target = TargetAddr::from_host("other.example", 443);
        assert!(smart
            .pick(&PickMeta {
                source: None,
                target: &target,
                network: Network::Tcp
            })
            .is_some());
    }
    struct Failing;
    #[async_trait]
    impl Outbound for Failing {
        fn tag(&self) -> &str {
            "bad"
        }
        fn kind(&self) -> &'static str {
            "mock"
        }
        async fn connect_tcp(&self, _: &TargetAddr) -> io::Result<BoxStream> {
            Err(io::ErrorKind::ConnectionRefused.into())
        }
        async fn bind_udp(&self, _: &TargetAddr) -> io::Result<Box<dyn PacketConn>> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }
    /// 多个节点、各一条 IPv4 路径，候选按给出顺序（即配置顺序）。
    fn nodes(list: Vec<(&'static str, Arc<dyn Outbound>)>) -> Arc<Smart> {
        Arc::new(Smart {
            resolver: None,
            candidates: list
                .into_iter()
                .map(|(node, outbound)| Candidate {
                    node: node.into(),
                    family: Family::V4,
                    outbound,
                    factor: 1.0,
                    tcp_only: true,
                    server: None,
                    udp_only: false,
                    supports_udp: false,
                })
                .collect(),
            spec: SmartSpec::default(),
            state: Arc::new(Mutex::new(State::default())),
        })
    }
    fn mock(name: &'static str) -> Arc<dyn Outbound> {
        Arc::new(Mock {
            name,
            slow: false,
            calls: Arc::new(AtomicUsize::new(0)),
        })
    }
    fn tkey(node: &str) -> TargetKey {
        TargetKey(
            digest(&[0; 16], "api.example.com"),
            false,
            PathKey(node.into(), Family::V4),
        )
    }
    /// OrynCore#52：持有路径偶发失败只在 failure-window 内被旁路，租约不迁移；回退成功也不改写租约。
    #[tokio::test]
    async fn smart_failure_bypasses_lease_without_migrating() {
        let smart = nodes(vec![("a", mock("a")), ("b", mock("b"))]);
        let target = target();
        assert_eq!(smart.pick(&meta(&target)).unwrap().tag(), "a");
        let lease = |smart: &Smart| {
            smart.state.lock().unwrap().leases[&LeaseKey(
                IpAddr::from([0, 0, 0, 0]),
                digest(&[0; 16], "api.example.com"),
                false,
            )]
                .path
                .0
                .clone()
        };
        {
            let mut s = smart.state.lock().unwrap();
            let t = s.tuning;
            s.targets
                .entry(tkey("a"))
                .or_default()
                .record(false, None, Instant::now(), &t);
        }
        // 窗口内：新连接走 b，租约仍是 a
        assert_eq!(smart.pick(&meta(&target)).unwrap().tag(), "b");
        assert_eq!(lease(&smart), "a");
        // 窗口过后：回到 a，出口不漂移
        {
            let mut s = smart.state.lock().unwrap();
            let past = Instant::now().checked_sub(Duration::from_secs(60)).unwrap();
            s.targets.get_mut(&tkey("a")).unwrap().last_failure = Some(past);
        }
        assert_eq!(smart.pick(&meta(&target)).unwrap().tag(), "a");
        assert_eq!(lease(&smart), "a");

        // 回退成功（持有节点拨号失败、次优成功）不改写租约
        let smart = nodes(vec![("a", Arc::new(Failing)), ("b", mock("b"))]);
        let plan = smart.pick(&meta(&target)).unwrap();
        assert_eq!(plan.tag(), "bad");
        assert!(plan.connect_tcp(&target).await.is_ok());
        assert_eq!(plan.actual_tag().as_deref(), Some("b"));
        assert_eq!(lease(&smart), "a");
    }
    /// OrynCore#54：池化协议没有承载拨号延迟，评分用端到端延迟；explain 标出来源。
    #[test]
    fn smart_scores_end_to_end_delay() {
        let smart = nodes(vec![("slow", mock("slow")), ("fast", mock("fast"))]);
        {
            let mut s = smart.state.lock().unwrap();
            let t = s.tuning;
            for _ in 0..30 {
                s.targets.entry(tkey("slow")).or_default().record(
                    true,
                    Some(900.0),
                    Instant::now(),
                    &t,
                );
                s.targets.entry(tkey("fast")).or_default().record(
                    true,
                    Some(40.0),
                    Instant::now(),
                    &t,
                );
            }
        }
        assert_eq!(smart.pick(&meta(&target())).unwrap().tag(), "fast");
        let explain = smart.explain(&target(), Network::Tcp);
        let fast = &explain["paths"][1];
        assert_eq!(fast["node"], "fast");
        assert_eq!(fast["delay_source"], "end-to-end");
        assert_eq!(fast["target_delay_ms"], 40.0);
        assert!(fast["carrier_delay_ms"].is_null());
        // 无证据的路径仍按默认 300 ms
        let fresh = nodes(vec![("x", mock("x"))]);
        assert_eq!(
            fresh.explain(&target(), Network::Tcp)["paths"][0]["delay_source"],
            "default"
        );
    }
    /// OrynCore#55：亚毫秒级延迟噪声不决定胜负，并列按配置顺序。
    #[test]
    fn smart_ties_follow_config_order_despite_delay_noise() {
        let smart = nodes(vec![("first", mock("first")), ("second", mock("second"))]);
        {
            let mut s = smart.state.lock().unwrap();
            let t = s.tuning;
            for (node, d) in [("first", 0.9), ("second", 0.2)] {
                s.paths
                    .entry(PathKey(node.into(), Family::V4))
                    .or_default()
                    .record(true, Some(d), Instant::now(), &t);
            }
        }
        assert_eq!(smart.pick(&meta(&target())).unwrap().tag(), "first");
        // 真实差距仍然生效
        let smart = nodes(vec![("first", mock("first")), ("second", mock("second"))]);
        {
            let mut s = smart.state.lock().unwrap();
            let t = s.tuning;
            for (node, d) in [("first", 250.0), ("second", 30.0)] {
                s.paths
                    .entry(PathKey(node.into(), Family::V4))
                    .or_default()
                    .record(true, Some(d), Instant::now(), &t);
            }
        }
        assert_eq!(smart.pick(&meta(&target())).unwrap().tag(), "second");
    }
    #[test]
    fn smart_usage_labels_buckets() {
        assert_eq!(usage_label(0.0, 0.0), None);
        assert_eq!(usage_label(1.5, 1.0), None);
        assert_eq!(usage_label(5.0, 1.0), Some("occasional"));
        assert_eq!(usage_label(20.0, 0.39), Some("occasional"));
        assert_eq!(usage_label(20.0, 0.4), Some("most-used"));
    }
    /// OrynCore#56：使用量来自真实尝试（含失败），网络变化后清空，并随快照持久化。
    #[tokio::test]
    async fn smart_usage_counts_attempts_and_resets_on_network_change() {
        let smart = nodes(vec![("a", mock("a")), ("b", mock("b")), ("c", mock("c"))]);
        assert!(smart.usage()["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|n| n["label"].is_null()));
        let target = target();
        for _ in 0..12 {
            let plan = smart.pick(&meta(&target)).unwrap();
            assert!(plan.connect_tcp(&target).await.is_ok());
        }
        usage_event(&smart, PathKey("b".into(), Family::V4), 0, false);
        for _ in 0..2 {
            usage_event(&smart, PathKey("b".into(), Family::V4), 0, true);
        }
        let usage = smart.usage();
        let nodes = usage["nodes"].as_array().unwrap();
        assert_eq!(nodes[0]["node"], "a");
        assert_eq!(nodes[0]["label"], "most-used");
        assert_eq!(nodes[1]["node"], "b");
        assert_eq!(nodes[1]["label"], "occasional");
        assert_eq!(nodes[2]["node"], "c");
        assert!(nodes[2]["label"].is_null());
        assert!(nodes[0]["families"]["ipv4"].as_f64().unwrap() > 11.0);
        assert_eq!(
            smart.explain(&target, Network::Tcp)["paths"][0]["label"],
            "most-used"
        );
        // 持久化往返
        let dir = std::env::temp_dir().join(format!("oryn-smart-usage-{}", rand::random::<u32>()));
        let file = dir.join("g.json");
        {
            let mut s = smart.state.lock().unwrap();
            s.store = Some(file.clone());
            s.dirty = true;
        }
        smart.save();
        let mut restored = State::default();
        load(&mut restored, &file);
        assert_eq!(restored.usage.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
        smart.on_network_changed();
        assert!(smart.usage()["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|n| n["attempts"] == 0.0));
    }

    #[test]
    fn smart_most_used_tag_picks_highest_respects_ties_and_decays() {
        let smart = nodes(vec![("a", mock("a")), ("b", mock("b")), ("c", mock("c"))]);
        assert_eq!(smart.most_used_tag(), None);

        // b 有更高使用量时返回 b
        usage_event(&smart, PathKey("a".into(), Family::V4), 0, true);
        usage_event(&smart, PathKey("b".into(), Family::V4), 0, true);
        usage_event(&smart, PathKey("b".into(), Family::V4), 0, false);
        assert_eq!(smart.most_used_tag().as_deref(), Some("b"));

        // 并列时按配置顺序返回排在前面的 a
        {
            let mut s = smart.state.lock().unwrap();
            let now = Instant::now();
            s.usage.clear();
            s.usage.insert(
                PathKey("a".into(), Family::V4),
                Evidence {
                    success: 3.0,
                    at: now,
                    ..Evidence::default()
                },
            );
            s.usage.insert(
                PathKey("b".into(), Family::V4),
                Evidence {
                    success: 3.0,
                    at: now,
                    ..Evidence::default()
                },
            );
        }
        assert_eq!(smart.most_used_tag().as_deref(), Some("a"));

        // 衰减到低于有效下限时按未使用处理
        {
            let mut s = smart.state.lock().unwrap();
            let now = Instant::now();
            s.usage.clear();
            s.usage.insert(
                PathKey("a".into(), Family::V4),
                Evidence {
                    success: MIN_USAGE_ATTEMPTS * 0.5,
                    at: now,
                    ..Evidence::default()
                },
            );
        }
        assert_eq!(smart.most_used_tag(), None);

        // 换网清空后返回 None
        usage_event(&smart, PathKey("c".into(), Family::V4), 0, true);
        assert_eq!(smart.most_used_tag().as_deref(), Some("c"));
        smart.on_network_changed();
        assert_eq!(smart.most_used_tag(), None);
    }

    #[test]
    fn smart_google_domains_share_single_site_key_and_reject_false_positives() {
        let tuning = SmartTuning {
            site_prior: true,
            ..SmartTuning::default()
        };
        let smart = Arc::new(Smart {
            resolver: None,
            candidates: nodes(vec![("a", mock("a")), ("b", mock("b"))])
                .candidates
                .clone(),
            spec: SmartSpec {
                tuning,
                ..SmartSpec::default()
            },
            state: Arc::new(Mutex::new(State {
                tuning,
                ..State::default()
            })),
        });
        let dom = |h: &str| TargetAddr::Domain(h.into(), 443);

        for host in [
            // Google 核心与全部国家/地区域名模式
            "google.com",
            "www.google.com",
            "WWW.GOOGLE.COM.",
            "accounts.google.com",
            "mail.google.com",
            "play.google.com",
            "google.co.jp",
            "www.google.co.jp",
            "accounts.google.com.hk",
            "www.google.com.tw",
            "www.google.com.sg",
            "www.google.co.uk",
            "www.google.de",
            "www.google.fr",
            "www.google.cn",
            "www.google.cat",
            "www.google.com.br",
            "www.google.com.au",
            "www.google.co.kr",
            "www.google.co.in",
            "www.google.ne.jp",
            "www.google.off.ai",
            "google.org",
            "google.net",
            "google.dev",
            "google.google.co.jp",
            "sub.google.com.co",
            // Google 品牌顶级域
            "dns.google",
            "ai.google",
            "labs.google",
            "about.google",
            "pki.goog",
            "translate.goog",
            "goo.gle",
            "forms.gle",
            "m.youtube",
            // YouTube 与视频播放域
            "youtube.com",
            "www.youtube.com",
            "m.youtube.com",
            "music.youtube.com",
            "accounts.youtube.com",
            "www.youtube.co.jp",
            "www.youtube.co.uk",
            "youtube.de",
            "youtube.com.hk",
            "youtu.be",
            "yt.be",
            "i.ytimg.com",
            "rr1---sn-o097znzk.googlevideo.com",
            "manifest.googlevideo.com",
            "www.youtube-nocookie.com",
            "www.youtubeeducation.com",
            "www.youtubekids.com",
            "www.youtubegaming.com",
            "withyoutube.com",
            "yt3.ggpht.com",
            "redirector.gvt1.com",
            "gcp.gvt2.com",
            "r1.gvt3.com",
            // reCAPTCHA、登录、API 与静态资源域
            "recaptcha.net",
            "www.recaptcha.net",
            "www.gstatic.com",
            "fonts.gstatic.com",
            "gstatic.cn",
            "youtubei.googleapis.com",
            "jnn-pa.googleapis.com",
            "oauth2.googleapis.com",
            "recaptchaenterprise.googleapis.com",
            "fonts.googleapis.cn",
            "lh3.googleusercontent.com",
            "gmail.com",
            "googlemail.com",
            "g.co",
            "goo.gl",
            "g.page",
            "withgoogle.com",
            "googlezip.net",
            "googlesource.com",
            "googleblog.com",
            "developer.android.com",
            "www.chrome.com",
        ] {
            let target = dom(host);
            assert_eq!(
                smart.target_key(&target),
                "site:google",
                "expected site:google for {host}"
            );
            assert_eq!(
                smart.site_key(&target),
                None,
                "builtin site should not add duplicate site_prior for {host}"
            );
        }

        // explain 同样将各 Google / YouTube / reCAPTCHA 域名映射到 site:google
        for host in [
            "www.google.co.jp",
            "accounts.google.com",
            "www.recaptcha.net",
            "www.youtube.com",
            "rr2---sn-abc.googlevideo.com",
        ] {
            assert_eq!(
                smart.explain(&dom(host), Network::Tcp)["target"],
                "site:google",
                "explain target mismatch for {host}"
            );
        }

        // 非 Google、私有后缀、伪造域名以及刻意排除的广告/第三方托管域不得归入 site:google
        for host in [
            "example.com",
            "apple.com",
            "google.github.io",
            "google.pages.dev",
            "google.vercel.app",
            "youtube.github.io",
            "google.com.evil.com",
            "www.google.co.uk.attacker.com",
            "notgoogle.com",
            "evil-google.com",
            "myyoutube.com",
            "mygooglevideo.com",
            "fakerecaptcha.net",
            "google",
            "youtube",
            ".google",
            "google.12",
            "google..com",
            "doubleclick.net",
            "googleads.g.doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "google-analytics.com",
            "googletagmanager.com",
            "my-app.appspot.com",
            "my-app.web.app",
            "my-app.firebaseapp.com",
            "my-svc.run.app",
            "my-blog.blogspot.com",
        ] {
            assert_ne!(
                smart.target_key(&dom(host)),
                "site:google",
                "unexpected site:google match for {host}"
            );
        }
    }

    #[test]
    fn smart_google_domains_share_policy_and_switch_synchronously() {
        // 提高探索比例以验证：首条租约建立后，Google 全家桶命中同一租约不会因新会话探索分裂。
        let tuning = SmartTuning {
            explore_ratio: 0.2,
            ..SmartTuning::default()
        };
        let smart = Arc::new(Smart {
            resolver: None,
            candidates: nodes(vec![("a", mock("a")), ("b", mock("b"))])
                .candidates
                .clone(),
            spec: SmartSpec {
                tuning,
                ..SmartSpec::default()
            },
            state: Arc::new(Mutex::new(State {
                tuning,
                ..State::default()
            })),
        });
        let domains = [
            "accounts.google.com",
            "www.google.com",
            "www.google.co.jp",
            "www.google.com.hk",
            "www.recaptcha.net",
            "www.gstatic.com",
            "www.youtube.com",
            "youtubei.googleapis.com",
            "i.ytimg.com",
            "rr1---sn-o097znzk.googlevideo.com",
        ];
        let dom = |h: &str| TargetAddr::Domain(h.into(), 443);

        // 冷启动所有 Google / YouTube / reCAPTCHA 域名共享同一策略与同一条租约
        let initial = smart.pick(&meta(&dom(domains[0]))).unwrap().tag().to_string();
        for _ in 0..3 {
            for host in domains {
                assert_eq!(
                    smart.pick(&meta(&dom(host))).unwrap().tag(),
                    initial,
                    "{host} must share initial policy"
                );
            }
        }
        assert_eq!(smart.state.lock().unwrap().leases.len(), 1);

        let other = if initial == "a" { "b" } else { "a" };
        let gkey = |node: &str| {
            TargetKey(
                digest(&[0; 16], "site:google"),
                false,
                PathKey(node.into(), Family::V4),
            )
        };
        let lease_key = LeaseKey(
            IpAddr::from([0, 0, 0, 0]),
            digest(&[0; 16], "site:google"),
            false,
        );
        // 让另一节点在 site:google 上显著领先，并越过 min-hold 期
        {
            let mut s = smart.state.lock().unwrap();
            let t = s.tuning;
            let now = Instant::now();
            for _ in 0..40 {
                s.targets
                    .entry(gkey(&initial))
                    .or_default()
                    .record(true, Some(900.0), now, &t);
                s.targets
                    .entry(gkey(other))
                    .or_default()
                    .record(true, Some(30.0), now, &t);
            }
            let l = s.leases.get_mut(&lease_key).unwrap();
            l.created = now.checked_sub(Duration::from_secs(300)).unwrap();
            l.evaluated = now.checked_sub(Duration::from_secs(20)).unwrap();
        }
        // 前 2 次评估确认未达阈值（3 次）：所有域名继续共同停留在原策略
        for step in 0..2 {
            assert_eq!(
                smart.pick(&meta(&dom("www.google.co.jp"))).unwrap().tag(),
                initial,
                "confirmation {step} should hold"
            );
            for host in domains {
                assert_eq!(smart.pick(&meta(&dom(host))).unwrap().tag(), initial);
            }
            let mut s = smart.state.lock().unwrap();
            let l = s.leases.get_mut(&lease_key).unwrap();
            l.evaluated = Instant::now().checked_sub(Duration::from_secs(20)).unwrap();
        }
        // 第 3 次确认触发切换：所有 Google / reCAPTCHA / YouTube 域名同步切到新策略
        assert_eq!(
            smart.pick(&meta(&dom("www.google.co.jp"))).unwrap().tag(),
            other
        );
        for host in domains {
            assert_eq!(
                smart.pick(&meta(&dom(host))).unwrap().tag(),
                other,
                "{host} must switch synchronously"
            );
        }
        assert_eq!(smart.state.lock().unwrap().leases.len(), 1);

        // failure-window 内偶发失败：全部域名同步旁路，窗口过后同步回原租约
        {
            let mut s = smart.state.lock().unwrap();
            let t = s.tuning;
            s.targets
                .entry(gkey(other))
                .or_default()
                .record(false, None, Instant::now(), &t);
        }
        for host in domains {
            assert_eq!(
                smart.pick(&meta(&dom(host))).unwrap().tag(),
                initial,
                "{host} must bypass synchronously"
            );
        }
        {
            let mut s = smart.state.lock().unwrap();
            let past = Instant::now().checked_sub(Duration::from_secs(60)).unwrap();
            s.targets.get_mut(&gkey(other)).unwrap().last_failure = Some(past);
        }
        for host in domains {
            assert_eq!(smart.pick(&meta(&dom(host))).unwrap().tag(), other);
        }

        // 当前节点熔断时全部域名立即同步切换
        {
            let mut s = smart.state.lock().unwrap();
            let t = s.tuning;
            let p = s
                .paths
                .entry(PathKey(other.into(), Family::V4))
                .or_default();
            for _ in 0..t.consecutive_failures {
                p.record(false, None, Instant::now(), &t);
            }
        }
        for host in domains {
            assert_eq!(
                smart.pick(&meta(&dom(host))).unwrap().tag(),
                initial,
                "{host} must switch immediately on circuit open"
            );
        }
    }

    #[test]
    fn smart_custom_service_overrides_builtin_google_site() {
        let mut spec = SmartSpec::default();
        spec.services.push((
            "yt_only".into(),
            vec!["*.youtube.com".into(), "*.googlevideo.com".into()],
        ));
        let smart = Arc::new(Smart {
            resolver: None,
            candidates: nodes(vec![("a", mock("a"))]).candidates.clone(),
            spec,
            state: Arc::new(Mutex::new(State::default())),
        });
        let dom = |h: &str| TargetAddr::Domain(h.into(), 443);
        assert_eq!(smart.target_key(&dom("www.youtube.com")), "service:yt_only");
        assert_eq!(
            smart.target_key(&dom("rr1---sn-a.googlevideo.com")),
            "service:yt_only"
        );
        assert_eq!(smart.target_key(&dom("www.google.com")), "site:google");
        assert_eq!(smart.target_key(&dom("www.google.co.jp")), "site:google");
        assert_eq!(smart.target_key(&dom("www.recaptcha.net")), "site:google");
    }

    #[test]
    fn smart_google_local_dual_stack_and_tcp_udp_stay_aligned() {
        let make_smart = |fast_udp: bool| {
            let candidates = vec![
                Candidate {
                    node: "slow".into(),
                    family: Family::V4,
                    outbound: mock("slow"),
                    factor: 1.0,
                    tcp_only: true,
                    server: None,
                    udp_only: false,
                    supports_udp: false,
                },
                Candidate {
                    node: "slow".into(),
                    family: Family::Unknown,
                    outbound: mock("slow"),
                    factor: 1.0,
                    tcp_only: false,
                    server: None,
                    udp_only: true,
                    supports_udp: true,
                },
                Candidate {
                    node: "fast".into(),
                    family: Family::V4,
                    outbound: mock("fast"),
                    factor: 1.0,
                    tcp_only: true,
                    server: None,
                    udp_only: false,
                    supports_udp: false,
                },
                Candidate {
                    node: "fast".into(),
                    family: Family::Unknown,
                    outbound: mock("fast"),
                    factor: 1.0,
                    tcp_only: false,
                    server: None,
                    udp_only: true,
                    supports_udp: fast_udp,
                },
            ];
            let smart = Arc::new(Smart {
                resolver: None,
                candidates,
                spec: SmartSpec::default(),
                state: Arc::new(Mutex::new(State::default())),
            });
            // 仅给 TCP 写延迟证据：UDP 侧两节点完全并列（默认按配置顺序会落到 slow）
            {
                let mut s = smart.state.lock().unwrap();
                let t = s.tuning;
                let now = Instant::now();
                let key = |node: &str| {
                    TargetKey(
                        digest(&[0; 16], "site:google"),
                        false,
                        PathKey(node.into(), Family::V4),
                    )
                };
                for _ in 0..30 {
                    s.targets
                        .entry(key("slow"))
                        .or_default()
                        .record(true, Some(900.0), now, &t);
                    s.targets
                        .entry(key("fast"))
                        .or_default()
                        .record(true, Some(30.0), now, &t);
                }
            }
            smart
        };
        let dom = |h: &str| TargetAddr::Domain(h.into(), 443);
        let pick_with = |s: &Arc<Smart>, src: &str, host: &str, net: Network| {
            let target = dom(host);
            s.pick(&PickMeta {
                source: Some(src.parse().unwrap()),
                target: &target,
                network: net,
            })
            .unwrap()
            .tag()
            .to_string()
        };

        let smart = make_smart(true);
        // 本机 IPv4 TUN / IPv6 TUN / IPv4 loopback / IPv6 loopback 共享同一份 TCP 租约
        assert_eq!(
            pick_with(&smart, "198.18.0.1:50000", "www.youtube.com", Network::Tcp),
            "fast"
        );
        assert_eq!(
            pick_with(
                &smart,
                "[fd00:6f72:796e::1]:50001",
                "accounts.google.com",
                Network::Tcp
            ),
            "fast"
        );
        assert_eq!(
            pick_with(&smart, "127.0.0.1:50002", "www.recaptcha.net", Network::Tcp),
            "fast"
        );
        assert_eq!(
            pick_with(&smart, "[::1]:50003", "www.google.co.jp", Network::Tcp),
            "fast"
        );
        assert_eq!(smart.state.lock().unwrap().leases.len(), 1);

        // QUIC / UDP（googlevideo.com）自动跟随本机活跃 TCP 租约到 fast，而非并列落到 slow
        assert_eq!(
            pick_with(
                &smart,
                "198.18.0.1:50004",
                "rr1---sn-xxx.googlevideo.com",
                Network::Udp
            ),
            "fast"
        );
        assert_eq!(
            pick_with(
                &smart,
                "[fd00:6f72:796e::1]:50005",
                "www.youtube.com",
                Network::Udp
            ),
            "fast"
        );
        assert_eq!(smart.state.lock().unwrap().leases.len(), 2);

        // TCP 租约在 failure-window 内被旁路时，UDP 同样暂时避开失败节点且不改写租约
        {
            let mut s = smart.state.lock().unwrap();
            let t = s.tuning;
            let k = TargetKey(
                digest(&[0; 16], "site:google"),
                false,
                PathKey("fast".into(), Family::V4),
            );
            s.targets
                .entry(k)
                .or_default()
                .record(false, None, Instant::now(), &t);
        }
        assert_eq!(
            pick_with(&smart, "198.18.0.1:50006", "www.youtube.com", Network::Tcp),
            "slow"
        );
        assert_eq!(
            pick_with(
                &smart,
                "198.18.0.1:50007",
                "rr1---sn-xxx.googlevideo.com",
                Network::Udp
            ),
            "slow"
        );
        {
            let mut s = smart.state.lock().unwrap();
            let k = TargetKey(
                digest(&[0; 16], "site:google"),
                false,
                PathKey("fast".into(), Family::V4),
            );
            s.targets.get_mut(&k).unwrap().last_failure =
                Instant::now().checked_sub(Duration::from_secs(60));
        }
        assert_eq!(
            pick_with(
                &smart,
                "198.18.0.1:50008",
                "rr1---sn-xxx.googlevideo.com",
                Network::Udp
            ),
            "fast"
        );

        // TCP 路径熔断切到 slow 后，UDP 立即同步切到 slow
        {
            let mut s = smart.state.lock().unwrap();
            let t = s.tuning;
            let p = s
                .paths
                .entry(PathKey("fast".into(), Family::V4))
                .or_default();
            for _ in 0..t.consecutive_failures {
                p.record(false, None, Instant::now(), &t);
            }
        }
        assert_eq!(
            pick_with(&smart, "198.18.0.1:50009", "www.google.com", Network::Tcp),
            "slow"
        );
        assert_eq!(
            pick_with(
                &smart,
                "198.18.0.1:50010",
                "rr2---sn-yyy.googlevideo.com",
                Network::Udp
            ),
            "slow"
        );

        // TCP 租约节点不支持 UDP 时，UDP 正常回落到支持 UDP 的候选节点
        let no_udp_fast = make_smart(false);
        assert_eq!(
            pick_with(
                &no_udp_fast,
                "198.18.0.1:50011",
                "www.youtube.com",
                Network::Tcp
            ),
            "fast"
        );
        assert_eq!(
            pick_with(
                &no_udp_fast,
                "198.18.0.1:50012",
                "rr1---sn-xxx.googlevideo.com",
                Network::Udp
            ),
            "slow"
        );

        // 局域网不同客户端 IP 仍保持独立租约；IPv4-mapped IPv6 与对应 IPv4 归一化为同一客户端
        assert_eq!(
            lease_client(Some("[::ffff:192.168.1.10]:1234".parse().unwrap())),
            "192.168.1.10".parse::<IpAddr>().unwrap()
        );
        assert_ne!(
            lease_client(Some("192.168.1.10:1234".parse().unwrap())),
            lease_client(Some("192.168.1.20:1234".parse().unwrap()))
        );
    }

    #[test]
    fn smart_udp_avoids_stale_open_tcp_lease_and_udp_suspended_fallback() {
        let make_three = || {
            let mut candidates = Vec::new();
            for name in ["a", "b", "c"] {
                candidates.push(Candidate {
                    node: name.into(),
                    family: Family::V4,
                    outbound: mock(name),
                    factor: 1.0,
                    tcp_only: true,
                    server: None,
                    udp_only: false,
                    supports_udp: false,
                });
                candidates.push(Candidate {
                    node: name.into(),
                    family: Family::Unknown,
                    outbound: mock(name),
                    factor: 1.0,
                    tcp_only: false,
                    server: None,
                    udp_only: true,
                    supports_udp: true,
                });
            }
            Arc::new(Smart {
                resolver: None,
                candidates,
                spec: SmartSpec::default(),
                state: Arc::new(Mutex::new(State::default())),
            })
        };
        let dom = |h: &str| TargetAddr::Domain(h.into(), 443);
        let pick_net = |s: &Arc<Smart>, host: &str, net: Network| {
            let t = dom(host);
            s.pick(&PickMeta {
                source: Some("198.18.0.1:51000".parse().unwrap()),
                target: &t,
                network: net,
            })
            .unwrap()
            .tag()
            .to_string()
        };

        // 场景 1：TCP 租约路径熔断且已超过 failure-window（但冷却仍未结束，且尚无新 TCP 请求改写租约），
        // UDP 不得被陈旧 TCP 租约钉在已熔断节点 a 上，应直接迁移到 b。
        let s1 = make_three();
        assert_eq!(pick_net(&s1, "www.youtube.com", Network::Tcp), "a");
        assert_eq!(
            pick_net(&s1, "rr1---sn-x.googlevideo.com", Network::Udp),
            "a"
        );
        {
            let mut s = s1.state.lock().unwrap();
            let t = s.tuning;
            let now = Instant::now();
            let p = s.paths.entry(PathKey("a".into(), Family::V4)).or_default();
            for _ in 0..t.consecutive_failures {
                p.record(false, None, now, &t);
            }
            // 模拟已过 failure-window（30s），但 open_until 冷却仍在（例如退避到 120s）
            p.last_failure = now.checked_sub(Duration::from_secs(60));
            p.open_until = Some(now + Duration::from_secs(120));
        }
        assert_eq!(
            pick_net(&s1, "rr1---sn-x.googlevideo.com", Network::Udp),
            "b"
        );
        // 熔断迁移应立即更新 UDP 租约到 b
        let udp_lease_key = LeaseKey(
            IpAddr::from([0, 0, 0, 0]),
            digest(&[0; 16], "site:google"),
            true,
        );
        assert_eq!(s1.state.lock().unwrap().leases[&udp_lease_key].path.0, "b");

        // 场景 2：TCP 租约 a 处于瞬时 failure-window 旁路，且备选 b 在 UDP 上也有近期失败，
        // UDP 旁路应跳过 b 选择健康的 c，且不改写原 UDP 租约。
        let s2 = make_three();
        assert_eq!(pick_net(&s2, "www.youtube.com", Network::Tcp), "a");
        assert_eq!(
            pick_net(&s2, "rr1---sn-x.googlevideo.com", Network::Udp),
            "a"
        );
        {
            let mut s = s2.state.lock().unwrap();
            let t = s.tuning;
            let now = Instant::now();
            s.targets
                .entry(TargetKey(
                    digest(&[0; 16], "site:google"),
                    false,
                    PathKey("a".into(), Family::V4),
                ))
                .or_default()
                .record(false, None, now, &t);
            s.targets
                .entry(TargetKey(
                    digest(&[0; 16], "site:google"),
                    true,
                    PathKey("b".into(), Family::Unknown),
                ))
                .or_default()
                .record(false, None, now, &t);
        }
        assert_eq!(
            pick_net(&s2, "rr1---sn-x.googlevideo.com", Network::Udp),
            "c"
        );
        assert_eq!(s2.state.lock().unwrap().leases[&udp_lease_key].path.0, "a");
    }
}

#[cfg(test)]
mod integration {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    struct LocalDns;
    #[async_trait]
    impl Resolver for LocalDns {
        async fn resolve(&self, _: &str) -> io::Result<Vec<IpAddr>> {
            Ok(vec!["127.0.0.1".parse().unwrap()])
        }
    }
    struct TwoAddrDns;
    #[async_trait]
    impl Resolver for TwoAddrDns {
        async fn resolve(&self, _: &str) -> io::Result<Vec<IpAddr>> {
            // 第一个地址无监听（连接被拒），第二个可用。
            Ok(vec![
                "127.0.0.2".parse().unwrap(),
                "127.0.0.1".parse().unwrap(),
            ])
        }
    }
    #[tokio::test]
    async fn smart_single_address_failure_stays_at_endpoint() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move { while server.accept().await.is_ok() {} });
        let state = Arc::new(Mutex::new(State::default()));
        let path = PathKey("node-id".into(), Family::V4);
        let dialer = FamilyDialer {
            resolver: Arc::new(TwoAddrDns),
            family: Family::V4,
        };
        let target = TargetAddr::Domain("server.test".into(), port);
        let dial = || {
            let trace = Trace {
                state: state.clone(),
                path: path.clone(),
                epoch: 0,
                carrier_ready: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            };
            TRACE.scope(trace, dialer.dial_tcp(&target))
        };
        assert!(dial().await.is_err(), "first address refuses");
        {
            let s = state.lock().unwrap();
            let bad: SocketAddr = format!("127.0.0.2:{port}").parse().unwrap();
            assert_eq!(s.endpoints[&EndpointKey(path.clone(), bad)].failures, 1);
            assert!(
                !s.paths.contains_key(&path),
                "one bad address must not mark the whole path"
            );
        }
        // 失败过的地址排到后面，第二次直接用可用地址。
        assert!(dial().await.is_ok());
        let s = state.lock().unwrap();
        assert!(s.paths[&path].eligible(Instant::now()));
        assert_eq!(s.paths[&path].evidence.success, 1.0);
    }
    fn config(name: &str, port: u16) -> oryn_config::RuntimeConfig {
        oryn_config::parse_config(&format!("proxies:\n - {{name: {name}, type: http, server: server.test, port: {port}}}\nproxy-groups:\n - {{name: Auto, type: smart, proxies: [{name}], smart: {{server-ip: ipv4_only}}}}\nrules: ['MATCH,Auto']")).unwrap()
    }
    #[test]
    fn smart_builds_dual_family_variants_for_supported_protocols() {
        let config = oryn_config::parse_config(
            "proxies:\n - {name: ss, type: ss, server: a.test, port: 1, cipher: aes-128-gcm, password: p}\n - {name: tw, type: trojan, server: b.test, port: 443, password: p, network: ws, ws-opts: {path: /}}\n - {name: hy, type: http, server: c.test, port: 80}\nproxy-groups:\n - {name: Auto, type: smart, proxies: [ss, tw, hy]}\nrules: ['MATCH,Auto']",
        )
        .unwrap();
        let ctx = crate::BuildContext {
            proxy_resolver: Arc::new(LocalDns),
            direct_resolver: Arc::new(LocalDns),
            health: Arc::new(crate::HealthStore::default()),
            selections: HashMap::new(),
            mieru_sessions: 64,
        };
        let built = crate::build_outbounds(&config, &ctx);
        let group = built.iter().find(|o| o.tag() == "Auto").unwrap();
        let smart = group.as_group().unwrap().smart.as_ref().unwrap();
        for family in [Family::V4, Family::V6, Family::Unknown] {
            assert_eq!(
                smart
                    .candidates
                    .iter()
                    .filter(|c| c.family == family)
                    .count(),
                3,
                "{family:?}"
            );
        }
    }
    fn smart_test_ctx() -> crate::BuildContext {
        crate::BuildContext {
            proxy_resolver: Arc::new(LocalDns),
            direct_resolver: Arc::new(LocalDns),
            health: Arc::new(crate::HealthStore::default()),
            selections: HashMap::new(),
            mieru_sessions: 64,
        }
    }
    fn smart_of(built: &[Arc<dyn Outbound>]) -> Arc<Smart> {
        built
            .iter()
            .find(|o| o.tag() == "Auto")
            .unwrap()
            .as_group()
            .unwrap()
            .smart
            .clone()
            .unwrap()
    }
    #[test]
    fn smart_family_matrix_covers_pooled_protocols_and_keeps_udp_native_opaque() {
        let config = oryn_config::parse_config(
            "proxies:
 - {name: sn, type: snell, server: s.test, port: 1, psk: k, version: 4, reuse: true}
 - {name: at, type: anytls, server: s.test, port: 1, password: p}
 - {name: tg, type: trojan, server: s.test, port: 1, password: p, network: grpc, grpc-opts: {grpc-service-name: g}}
 - {name: so, type: ss, server: s.test, port: 1, cipher: aes-128-gcm, password: p, plugin: obfs, plugin-opts: {mode: http, host: x.test}}
 - {name: sm, type: ss, server: s.test, port: 1, cipher: aes-128-gcm, password: p, smux: {enabled: true}}
 - {name: h2, type: hysteria2, server: s.test, port: 443, password: p}
 - {name: ch, type: trojan, server: s.test, port: 443, password: p, dialer-proxy: sm}
proxy-groups:
 - {name: Auto, type: smart, proxies: [sn, at, tg, so, sm, h2, ch]}
rules: ['MATCH,Auto']",
        )
        .unwrap();
        let smart = smart_of(&crate::build_outbounds(&config, &smart_test_ctx()));
        let count = |tag: &str, family: Family| {
            smart
                .candidates
                .iter()
                .filter(|c| c.outbound.tag() == tag && c.family == family)
                .count()
        };
        for tag in ["sn", "at", "tg", "so", "sm"] {
            assert_eq!(count(tag, Family::V4), 1, "{tag} v4");
            assert_eq!(count(tag, Family::V6), 1, "{tag} v6");
            assert_eq!(count(tag, Family::Unknown), 1, "{tag} unknown");
        }
        // UDP / QUIC 承载与链式节点没有可限定的地址族，只做节点级调度。
        for tag in ["h2", "ch"] {
            assert_eq!(count(tag, Family::V4) + count(tag, Family::V6), 0, "{tag}");
            assert_eq!(count(tag, Family::Unknown), 1, "{tag} unknown");
        }
        // 冷启动探针的服务器地址对新增协议同样可用。
        for tag in ["sn", "at", "tg", "so", "sm"] {
            assert!(
                smart
                    .candidates
                    .iter()
                    .filter(|c| c.outbound.tag() == tag && c.family != Family::Unknown)
                    .all(|c| c.server.is_some()),
                "{tag} server"
            );
        }
    }
    /// 每种连接池 / 复用 / 插件协议的地址族变体都必须经受限拨号器连接服务器：
    /// IPv4 变体到达监听端口，IPv6 变体在没有 IPv6 服务器地址时失败且不碰任何地址。
    #[tokio::test]
    async fn smart_pooled_protocol_variants_dial_only_their_own_family() {
        let mut listeners = Vec::new();
        for _ in 0..5 {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let port = l.local_addr().unwrap().port();
            let counter = hits.clone();
            tokio::spawn(async move {
                // 立即断开：握手失败即可，只关心连接是否到达。
                while let Ok((s, _)) = l.accept().await {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    drop(s);
                }
            });
            listeners.push((port, hits));
        }
        let p = |i: usize| listeners[i].0;
        let config = oryn_config::parse_config(&format!(
            "proxies:
 - {{name: sn, type: snell, server: s.test, port: {}, psk: k, version: 4, reuse: true}}
 - {{name: at, type: anytls, server: s.test, port: {}, password: p}}
 - {{name: tg, type: trojan, server: s.test, port: {}, password: p, network: grpc, grpc-opts: {{grpc-service-name: g}}}}
 - {{name: so, type: ss, server: s.test, port: {}, cipher: aes-128-gcm, password: p, plugin: obfs, plugin-opts: {{mode: http, host: x.test}}}}
 - {{name: sm, type: ss, server: s.test, port: {}, cipher: aes-128-gcm, password: p, smux: {{enabled: true}}}}
proxy-groups:
 - {{name: Auto, type: smart, proxies: [sn, at, tg, so, sm]}}
rules: ['MATCH,Auto']",
            p(0),
            p(1),
            p(2),
            p(3),
            p(4)
        ))
        .unwrap();
        let smart = smart_of(&crate::build_outbounds(&config, &smart_test_ctx()));
        for (i, tag) in ["sn", "at", "tg", "so", "sm"].into_iter().enumerate() {
            let target = TargetAddr::Domain("example.test".into(), 443);
            let variant = |family| {
                smart
                    .candidates
                    .iter()
                    .find(|c| c.outbound.tag() == tag && c.family == family)
                    .unwrap()
                    .outbound
                    .clone()
            };
            let hits = &listeners[i].1;
            let before = hits.load(std::sync::atomic::Ordering::SeqCst);
            let v6 = tokio::time::timeout(
                Duration::from_secs(3),
                variant(Family::V6).connect_tcp(&target),
            )
            .await
            .expect("v6 must fail fast");
            assert!(v6.is_err(), "{tag}: v6 variant must not connect");
            assert_eq!(
                hits.load(std::sync::atomic::Ordering::SeqCst),
                before,
                "{tag}: v6 variant reached an IPv4 server address"
            );
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                variant(Family::V4).connect_tcp(&target),
            )
            .await;
            // connect 在内核完成握手后即可返回，accept 任务稍后才计数。
            let mut reached = false;
            for _ in 0..50 {
                if hits.load(std::sync::atomic::Ordering::SeqCst) > before {
                    reached = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(reached, "{tag}: v4 variant never reached the server");
        }
    }
    #[tokio::test]
    async fn smart_real_http_server_identity_target_family_and_rename() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let peer = tokio::spawn(async move {
            let (mut s, _) = server.accept().await.unwrap();
            let mut request = Vec::new();
            let mut b = [0; 1];
            while !request.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut b).await.unwrap();
                request.push(b[0]);
                assert!(request.len() < 2048);
            }
            assert!(String::from_utf8_lossy(&request).contains("[2001:db8::1]:443"));
            s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
            let mut b = [0; 4];
            s.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"ping");
            s.write_all(b"pong").await.unwrap();
        });
        let ctx = crate::BuildContext {
            proxy_resolver: Arc::new(LocalDns),
            direct_resolver: Arc::new(LocalDns),
            health: Arc::new(crate::HealthStore::default()),
            selections: HashMap::new(),
            mieru_sessions: 64,
        };
        let first = crate::build_outbounds(&config("Before", port), &ctx);
        let group = first.iter().find(|o| o.tag() == "Auto").unwrap();
        let target = TargetAddr::from_host("2001:db8::1", 443);
        let selected = crate::resolve(
            group,
            &PickMeta {
                source: None,
                target: &target,
                network: Network::Tcp,
            },
        )
        .unwrap();
        let mut stream = selected.leaf.connect_tcp(&target).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut b = [0; 4];
        stream.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"pong");
        peer.await.unwrap();
        let smart = group.as_group().unwrap().smart.as_ref().unwrap();
        assert_eq!(smart.state.lock().unwrap().paths.len(), 1);
        let renamed = crate::build_outbounds(&config("After", port), &ctx);
        let next = renamed
            .iter()
            .find(|o| o.tag() == "Auto")
            .unwrap()
            .as_group()
            .unwrap()
            .smart
            .as_ref()
            .unwrap();
        assert!(Arc::ptr_eq(&smart.state, &next.state));
        assert_eq!(next.candidates[0].outbound.tag(), "After");
    }
    #[test]
    fn smart_service_grouping_and_network_separation() {
        let ctx = crate::BuildContext {
            proxy_resolver: Arc::new(LocalDns),
            direct_resolver: Arc::new(LocalDns),
            health: Arc::new(crate::HealthStore::default()),
            selections: HashMap::new(),
            mieru_sessions: 64,
        };
        let config=oryn_config::parse_config("proxy-groups:\n - name: Auto\n   type: smart\n   proxies: [DIRECT]\n   smart:\n     services:\n      - id: account\n        domains: [login.example, api.example]\n").unwrap();
        let built = crate::build_outbounds(&config, &ctx);
        let s = built
            .iter()
            .find(|o| o.tag() == "Auto")
            .unwrap()
            .as_group()
            .unwrap()
            .smart
            .as_ref()
            .unwrap();
        assert_eq!(
            s.target_key(&TargetAddr::from_host("api.example", 443)),
            "service:account"
        );
        assert_eq!(
            s.target_key(&TargetAddr::from_host("other.example", 443)),
            "other.example"
        );
        assert!(
            TargetKey(
                "service:account".into(),
                false,
                PathKey("x".into(), Family::Unknown)
            ) != TargetKey(
                "service:account".into(),
                true,
                PathKey("x".into(), Family::Unknown)
            )
        );
    }

    /// OrynCore#55 / #53：构建后候选保持配置顺序；IP 字面量服务器只生成本族候选。
    #[test]
    fn smart_build_keeps_config_order_and_literal_family() {
        let config = oryn_config::parse_config(
            "proxies:
 - {name: zz, type: ss, server: 172.19.0.3, port: 1, cipher: aes-128-gcm, password: p}
 - {name: aa, type: ss, server: '2001:db8::1', port: 1, cipher: aes-128-gcm, password: q}
 - {name: mm, type: ss, server: m.test, port: 1, cipher: aes-128-gcm, password: r}
proxy-groups:
 - {name: Auto, type: smart, proxies: [zz, aa, mm]}
rules: ['MATCH,Auto']",
        )
        .unwrap();
        let smart = smart_of(&crate::build_outbounds(&config, &smart_test_ctx()));
        let list: Vec<_> = smart
            .candidates
            .iter()
            .map(|c| (c.outbound.tag().to_string(), c.family))
            .collect();
        let expect = [
            ("zz", Family::V4),
            ("zz", Family::Unknown),
            ("aa", Family::V6),
            ("aa", Family::Unknown),
            ("mm", Family::V4),
            ("mm", Family::V6),
            ("mm", Family::Unknown),
        ];
        assert_eq!(
            list,
            expect
                .iter()
                .map(|(t, f)| (t.to_string(), *f))
                .collect::<Vec<_>>()
        );
        // 冷启动按配置顺序
        let target = TargetAddr::Domain("api.example.com".into(), 443);
        let meta = PickMeta {
            source: None,
            target: &target,
            network: Network::Tcp,
        };
        assert_eq!(smart.pick(&meta).unwrap().tag(), "zz");
    }

    #[tokio::test]
    async fn empty_smart_and_url_test_groups_resolve_to_reject() {
        let cfg = oryn_config::parse_config(
            r#"
proxies:
  - {name: HK, type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups:
  - {name: Softbank, type: smart, include-all: true, filter: "Softbank"}
  - {name: AutoJP, type: url-test, include-all: true, filter: "JP"}
  - {name: Manual, type: select, include-all: true, filter: "None"}
  - {name: FallbackEmpty, type: fallback, include-all: true, filter: "None"}
  - {name: LbEmpty, type: load-balance, include-all: true, filter: "None"}
rules:
  - MATCH,Softbank
"#,
        )
        .unwrap();
        let ctx = crate::BuildContext {
            proxy_resolver: Arc::new(LocalDns),
            direct_resolver: Arc::new(LocalDns),
            health: Arc::new(crate::HealthStore::default()),
            selections: HashMap::new(),
            mieru_sessions: 64,
        };
        let outbounds = crate::build_outbounds(&cfg, &ctx);
        let find = |tag: &str| outbounds.iter().find(|o| o.tag() == tag).unwrap().clone();
        let target = TargetAddr::Domain("example.com".into(), 443);

        for name in ["Softbank", "AutoJP"] {
            let group = find(name);
            for network in [Network::Tcp, Network::Udp] {
                let resolved = crate::resolve(
                    &group,
                    &PickMeta {
                        source: None,
                        target: &target,
                        network,
                    },
                )
                .expect("empty smart/url-test should resolve to REJECT");
                assert!(resolved.leaf.is_reject(), "{name} ({network:?})");
                assert_eq!(resolved.chain, [name, "REJECT"]);
            }
            assert_eq!(
                group.connect_tcp(&target).await.err().unwrap().kind(),
                io::ErrorKind::ConnectionRefused
            );
            assert_eq!(
                group.bind_udp(&target).await.err().unwrap().kind(),
                io::ErrorKind::ConnectionRefused
            );
        }

        let smart_group = find("Softbank");
        let g = smart_group.as_group().unwrap();
        assert_eq!(g.smart_usage().unwrap()["nodes"].as_array().unwrap().len(), 0);
        assert_eq!(
            g.smart_explain(&target, Network::Tcp).unwrap()["paths"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        g.smart_probe(0).await;

        // select / fallback / load-balance 仍保持退回 DIRECT。
        for name in ["Manual", "FallbackEmpty", "LbEmpty"] {
            let group = find(name);
            let resolved = crate::resolve(
                &group,
                &PickMeta {
                    source: None,
                    target: &target,
                    network: Network::Tcp,
                },
            )
            .unwrap();
            assert_eq!(resolved.leaf.kind(), "direct", "{name}");
            assert_eq!(resolved.chain, [name, "DIRECT"]);
        }
    }
}

impl Smart {
    /// 是否有熔断/恢复中的路径需要探活（用于空闲时决定是否跳过 5 秒主动 TCP 拨号）。
    pub fn needs_recovery_probe(&self) -> bool {
        let state = self.state.lock().unwrap();
        state
            .paths
            .values()
            .any(|p| p.open_until.is_some() || p.recovering)
    }

    /// 只探测显式配置的代理服务器 TCP 承载，不访问任意网站、不发送业务数据。
    pub async fn probe(&self, index: usize) {
        let Some(resolver) = &self.resolver else {
            return;
        };
        let paths: Vec<_> = self
            .candidates
            .iter()
            .filter(|c| c.server.is_some())
            .collect();
        if paths.is_empty() {
            return;
        }
        let c = paths[index % paths.len()];
        let path = PathKey(c.node.clone(), c.family);
        let epoch = self.state.lock().unwrap().epoch;
        let dialer = FamilyDialer {
            resolver: resolver.clone(),
            family: c.family,
        };
        let start = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(4),
            dialer.dial_tcp(c.server.as_ref().unwrap()),
        )
        .await;
        // 没有 TRACE，探针不能进入真实流量统计。
        if let Ok(Ok(_stream)) = result {
            let mut state = self.state.lock().unwrap();
            if state.epoch != epoch {
                return;
            }
            let tn = state.tuning;
            state.probes.entry(path.clone()).or_default().record(
                true,
                Some(start.elapsed().as_secs_f64() * 1000.0),
                Instant::now(),
                &tn,
            );
            if let Some(p) = state.paths.get_mut(&path) {
                p.failures = 0;
                p.last_failure = None;
                p.cooldown = 0;
                p.open_until = None;
                p.recovering = false;
            }
        }
    }
}
fn udp_capable(kind: &oryn_config::OutboundKind) -> bool {
    use oryn_config::OutboundKind::*;
    match kind {
        Direct | Sudoku(_) | ShadowQuic(_) => true,
        Reject | Http { .. } => false,
        Group(g) => !g.disable_udp,
        Socks5 { udp, .. } | Shadowsocks { udp, .. } => *udp,
        Trojan { stream, .. } | Vless { stream, .. } | Vmess { stream, .. } => stream.udp,
        AnyTls(s) => s.udp,
        Ssr(s) => s.udp,
        Mieru(s) => s.udp,
        Snell(s) => s.udp,
        Naive(s) => s.uot.is_some(),
        Ssh(s) => s.udp_gateway.is_some(),
        Hysteria2(s) => s.udp,
        Hysteria(s) => s.udp,
        Tuic(s) => s.udp,
        WireGuard(s) => s.udp,
        Tailscale(s) => s.enabled && s.udp,
    }
}
