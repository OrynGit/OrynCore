//! Flow 上下文与规则引擎。
//!
//! 一个 Flow 只调用一次 [`Router::route`]，结果存为 [`RouteDecision`]，后续数据不再匹配。

pub mod geoip;
mod matcher;
pub mod ruleset;
pub mod sets;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

use oryn_config::{Mode, Policy, RuntimeConfig};

use matcher::{payload_bit, Env, Matcher};

pub use geoip::{is_lan, GeoIp, GeoLookup, Mmdb};
pub use ruleset::{
    build_inline, parse_rule_set, ParseStats, RuleSet, RuleSetSlot, RuleSetStore, SlotInfo,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Tcp,
    Udp,
}

impl Network {
    pub fn as_str(self) -> &'static str {
        match self {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
        }
    }
}

/// 域名的来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainSource {
    None,
    /// DNS 解析结果的反查。
    DnsMapping,
    /// 从首包中嗅探。
    Sniffed,
    /// Fake-IP 地址池的权威映射。
    FakeIp,
    /// DNS 相关：查询本身携带的域名，或 DNS 上游连接的服务器域名。
    DnsQuery,
    /// 由本地 HTTP / SOCKS 入站明确携带的域名。
    Explicit,
}

impl DomainSource {
    pub fn as_str(self) -> &'static str {
        match self {
            DomainSource::None => "none",
            DomainSource::DnsMapping => "dns",
            DomainSource::Sniffed => "sniffed",
            DomainSource::FakeIp => "fake-ip",
            DomainSource::DnsQuery => "query",
            DomainSource::Explicit => "explicit",
        }
    }
}

/// 路由前从首包读到的明文 HTTP 请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestInfo {
    /// `http://主机[:端口]/路径`。
    pub url: String,
    pub user_agent: Option<String>,
}

/// 一个 TCP 连接、UDP 会话或 DNS 查询的上下文。
#[derive(Debug, Clone)]
pub struct FlowContext {
    pub is_quic: bool,
    /// TCP 首包是 TLS 记录（`PROTOCOL,HTTPS`）。
    pub is_tls: bool,
    /// 明文 HTTP 的第一个请求（`URL-REGEX` / `USER-AGENT` / `PROTOCOL,HTTP`）。
    pub http: Option<HttpRequestInfo>,
    pub id: u64,
    pub network: Network,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    /// 小写、无末尾点。
    pub domain: Option<String>,
    pub domain_source: DomainSource,
    /// Android 应用包名。其它平台保持为空，`PROCESS-NAME` 规则因此不会命中。
    pub package: Option<String>,
    pub started_at: SystemTime,
    pub route: Option<RouteDecision>,
}

impl FlowContext {
    pub fn new(id: u64, network: Network, source: SocketAddr, destination: SocketAddr) -> Self {
        FlowContext {
            is_quic: false,
            is_tls: false,
            http: None,
            id,
            network,
            source,
            destination,
            domain: None,
            domain_source: DomainSource::None,
            package: None,
            started_at: SystemTime::now(),
            route: None,
        }
    }

    pub fn set_domain(&mut self, domain: String, source: DomainSource) {
        self.domain = Some(oryn_config::normalize_domain(&domain));
        self.domain_source = source;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteDecision {
    /// `RuntimeConfig::outbounds` 的下标。
    pub outbound: usize,
    /// 命中的规则下标；Global / Direct 模式下为 `None`。
    pub rule: Option<usize>,
}

/// 单遍渐进求值结果：遇到缺少前置信息的规则时暂停并返回当前规则下标，补齐后从该下标续扫。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteStep {
    Decided(RouteDecision),
    NeedIp(usize),
    NeedPayload(usize),
    NeedPackage(usize),
}

struct CompiledRule {
    matcher: Matcher,
    policy: Policy,
    no_resolve: bool,
    /// 合并后的规则组不单独存规则原文，按命中项动态还原（大幅降低万条规则内存）。
    text: Option<String>,
}

pub struct Router {
    outbound_count: usize,
    outbound_names: Vec<String>,
    mitm: oryn_config::MitmSpec,
    force_http_hosts: Vec<String>,
    reject: usize,
    rules: Vec<CompiledRule>,
    /// 规则本身（非规则集）需要首包的网络位掩码（`PAYLOAD_TCP` / `PAYLOAD_UDP`）。
    static_payload_mask: u8,
    /// 规则本身（非规则集）是否包含 `PROCESS-NAME`。
    static_package_rules: bool,
    /// 本路由引用的规则集下标（已排序去重），用于在热更新后动态判断首包与包名需求。
    referenced_rule_sets: Vec<usize>,
    mode: AtomicU8,
    ipv6_support: AtomicBool,
    direct: usize,
    global: usize,
    rule_sets: Arc<RuleSetStore>,
    geoip: Arc<GeoIp>,
    asn: Arc<GeoIp>,
}

fn mode_code(m: Mode) -> u8 {
    match m {
        Mode::Rule => 0,
        Mode::Global => 1,
        Mode::Direct => 2,
    }
}

impl Router {
    pub fn new(config: &RuntimeConfig, rule_sets: Arc<RuleSetStore>, geoip: Arc<GeoIp>) -> Self {
        use oryn_config::{DomainPattern, RuleKind};
        let mut rules: Vec<CompiledRule> = Vec::with_capacity(config.rules.len().min(256));
        let src = &config.rules;
        let mut i = 0;
        while i < src.len() {
            let r = &src[i];
            // 归并连续 >= 2 条同策略的 DOMAIN / DOMAIN-SUFFIX 为紧凑二分 DomainSet，严格保持 first-match 顺序。
            if matches!(r.kind, RuleKind::Domain(_) | RuleKind::DomainSuffix(_)) {
                let mut end = i + 1;
                while end < src.len()
                    && src[end].policy == r.policy
                    && matches!(src[end].kind, RuleKind::Domain(_) | RuleKind::DomainSuffix(_))
                {
                    end += 1;
                }
                if end - i >= 2 {
                    let mut builder = sets::DomainSetBuilder::default();
                    for item in &src[i..end] {
                        match &item.kind {
                            RuleKind::Domain(d) => builder.add(DomainPattern::Exact(d.clone())),
                            RuleKind::DomainSuffix(s) => {
                                builder.add(DomainPattern::Suffix(s.clone()))
                            }
                            _ => unreachable!(),
                        }
                    }
                    rules.push(CompiledRule {
                        matcher: Matcher::DomainGroup(Box::new(builder.build())),
                        policy: r.policy,
                        no_resolve: false,
                        text: None,
                    });
                    i = end;
                    continue;
                }
            }
            // 归并连续 >= 2 条同策略同 no_resolve 的 IP-CIDR / IP-CIDR6 为紧凑区间 IpSet。
            if matches!(r.kind, RuleKind::IpCidr(_)) {
                let mut end = i + 1;
                while end < src.len()
                    && src[end].policy == r.policy
                    && src[end].no_resolve == r.no_resolve
                    && matches!(src[end].kind, RuleKind::IpCidr(_))
                {
                    end += 1;
                }
                if end - i >= 2 {
                    let cidrs: Vec<_> = src[i..end]
                        .iter()
                        .filter_map(|item| match item.kind {
                            RuleKind::IpCidr(c) => Some(c),
                            _ => None,
                        })
                        .collect();
                    rules.push(CompiledRule {
                        matcher: Matcher::IpGroup(Box::new(sets::IpSet::build(&cidrs))),
                        policy: r.policy,
                        no_resolve: r.no_resolve,
                        text: None,
                    });
                    i = end;
                    continue;
                }
            }
            rules.push(CompiledRule {
                matcher: Matcher::compile(&r.kind),
                policy: r.policy,
                no_resolve: r.no_resolve,
                text: Some(r.text.clone()),
            });
            i += 1;
        }
        rules.shrink_to_fit();
        let static_payload_mask = rules
            .iter()
            .fold(0u8, |acc, r| acc | r.matcher.payload_mask(None));
        let static_package_rules = rules.iter().any(|r| r.matcher.needs_package(None));
        let mut referenced_rule_sets = Vec::new();
        for rule in &rules {
            rule.matcher.collect_rule_sets(&mut referenced_rule_sets);
        }
        referenced_rule_sets.sort_unstable();
        referenced_rule_sets.dedup();
        Router {
            outbound_count: config.outbounds.len(),
            outbound_names: config.outbounds.iter().map(|o| o.name.clone()).collect(),
            static_payload_mask,
            static_package_rules,
            referenced_rule_sets,
            mitm: config.mitm.clone(),
            force_http_hosts: config.force_http_hosts.clone(),
            reject: config
                .outbound_index("REJECT")
                .unwrap_or(config.direct_index()),
            rules,
            mode: AtomicU8::new(mode_code(config.mode)),
            ipv6_support: AtomicBool::new(true),
            direct: config.direct_index(),
            global: config.global_index(),
            rule_sets,
            geoip,
            asn: Arc::new(GeoIp::default()),
        }
    }

    /// `IP-ASN` 规则使用的 ASN 数据库；未设置时这些规则不命中。
    pub fn with_asn(mut self, asn: Arc<GeoIp>) -> Self {
        self.asn = asn;
        self
    }

    pub fn mode(&self) -> Mode {
        match self.mode.load(Ordering::Relaxed) {
            1 => Mode::Global,
            2 => Mode::Direct,
            _ => Mode::Rule,
        }
    }

    pub fn set_mode(&self, mode: Mode) {
        self.mode.store(mode_code(mode), Ordering::Relaxed);
    }

    pub fn set_ipv6_support(&self, enabled: bool) {
        self.ipv6_support.store(enabled, Ordering::Relaxed);
    }

    fn blocks_ipv6(&self, ctx: &FlowContext) -> bool {
        // DNS 服务器连接独立于应用目标开关；IPv4-mapped 地址仍视为 IPv4。
        !self.ipv6_support.load(Ordering::Relaxed)
            && ctx.domain_source != DomainSource::DnsQuery
            && matches!(ctx.destination.ip(), std::net::IpAddr::V6(ip) if ip.to_ipv4_mapped().is_none())
    }

    pub fn rule_sets(&self) -> &Arc<RuleSetStore> {
        &self.rule_sets
    }

    pub fn geoip(&self) -> &Arc<GeoIp> {
        &self.geoip
    }

    /// 用户主动发起的诊断 Flow 使用显式出站，不改变普通流量的规则或运行模式。
    /// 同一个 Flow 已有决定时保持不变；调用者须使用当前配置的下标。
    pub fn route_explicit(&self, ctx: &mut FlowContext, outbound: usize) -> Option<RouteDecision> {
        if outbound >= self.outbound_count {
            return None;
        }
        let outbound = if self.blocks_ipv6(ctx) {
            self.reject
        } else {
            outbound
        };
        Some(*ctx.route.get_or_insert(RouteDecision {
            outbound,
            rule: None,
        }))
    }

    /// first-match；`PASS` 继续匹配下一条。编译阶段保证最后一条是 FINAL。
    pub fn route(&self, ctx: &FlowContext) -> RouteDecision {
        if self.blocks_ipv6(ctx) {
            return RouteDecision {
                outbound: self.reject,
                rule: None,
            };
        }
        if self.mitm.auto_quic_block
            && ctx.is_quic
            && ctx.domain.as_deref().is_some_and(|d| {
                let port = ctx.destination.port();
                let force_http = self.force_http_hosts.iter().any(|s| {
                    oryn_config::listed_host_matches(
                        s,
                        Some(d),
                        port,
                        oryn_config::ListedPort::Connection,
                    )
                });
                self.mitm.matches_with_force_http(d, port, force_http)
            })
        {
            return RouteDecision {
                outbound: self.reject,
                rule: Some(self.rules.len()),
            };
        }
        match self.mode() {
            Mode::Direct => {
                return RouteDecision {
                    outbound: self.direct,
                    rule: None,
                }
            }
            Mode::Global => {
                return RouteDecision {
                    outbound: self.global,
                    rule: None,
                }
            }
            Mode::Rule => {}
        }
        let env = self.env();
        let fake = ctx.domain_source == DomainSource::FakeIp;
        for (i, rule) in self.rules.iter().enumerate() {
            if rule
                .matcher
                .eval(&env, ctx, ctx.destination, rule.no_resolve, fake)
            {
                match rule.policy {
                    Policy::Pass => continue,
                    Policy::Outbound(o) => {
                        return RouteDecision {
                            outbound: o,
                            rule: Some(i),
                        }
                    }
                }
            }
        }
        RouteDecision {
            outbound: self.direct,
            rule: None,
        }
    }

    fn policy_name(&self, policy: Policy) -> &str {
        match policy {
            Policy::Pass => "PASS",
            Policy::Outbound(o) => self.outbound_names.get(o).map(String::as_str).unwrap_or(""),
        }
    }

    pub fn rule_text(&self, rule: Option<usize>) -> String {
        if rule == Some(self.rules.len()) {
            return "MITM,QUIC,REJECT".into();
        }
        match rule {
            Some(i) => self.rules.get(i).map_or(String::new(), |r| {
                if let Some(t) = &r.text {
                    t.clone()
                } else {
                    let p = self.policy_name(r.policy);
                    match &r.matcher {
                        Matcher::DomainGroup(_) => format!("DOMAIN-GROUP,{p}"),
                        Matcher::IpGroup(_) => format!("IP-CIDR-GROUP,{p}"),
                        _ => String::new(),
                    }
                }
            }),
            None => match self.mode() {
                Mode::Global => "Global mode".into(),
                Mode::Direct => "Direct mode".into(),
                Mode::Rule => "MATCH,DIRECT".into(),
            },
        }
    }

    /// 携带 `FlowContext` 还原可读规则文本：对归并后的 `DomainGroup`/`IpGroup` 给出具体命中项。
    pub fn rule_text_for(&self, rule: Option<usize>, ctx: &FlowContext) -> String {
        if let Some(i) = rule {
            if let Some(r) = self.rules.get(i) {
                if let Some(t) = &r.text {
                    return t.clone();
                }
                let p = self.policy_name(r.policy);
                match &r.matcher {
                    Matcher::DomainGroup(set) => {
                        if let Some((kind, item)) =
                            ctx.domain.as_deref().and_then(|d| set.find_match(d))
                        {
                            return format!("{kind},{item},{p}");
                        }
                        return format!("DOMAIN-GROUP,{p}");
                    }
                    Matcher::IpGroup(_) => {
                        let ip = ctx.destination.ip();
                        let kind = if ip.is_ipv6() { "IP-CIDR6" } else { "IP-CIDR" };
                        return format!("{kind},{ip},{p}");
                    }
                    _ => {}
                }
            }
        }
        self.rule_text(rule)
    }

    /// 单遍渐进求值：从规则下标 `start` 起扫描，遇到需要尚未获取的前置信息
    /// （真实 IP、首包载荷或应用包名）时暂停并返回对应 `RouteStep`，避免对同一条 Flow 扫描 4 遍。
    pub fn eval_from(
        &self,
        ctx: &FlowContext,
        start: usize,
        need_ip_if_rule_uses: bool,
        has_payload: bool,
        has_package: bool,
    ) -> RouteStep {
        if start == 0 {
            if self.blocks_ipv6(ctx) {
                return RouteStep::Decided(RouteDecision {
                    outbound: self.reject,
                    rule: None,
                });
            }
            if self.mitm.auto_quic_block
                && ctx.is_quic
                && ctx.domain.as_deref().is_some_and(|d| {
                    let port = ctx.destination.port();
                    let force_http = self.force_http_hosts.iter().any(|s| {
                        oryn_config::listed_host_matches(
                            s,
                            Some(d),
                            port,
                            oryn_config::ListedPort::Connection,
                        )
                    });
                    self.mitm.matches_with_force_http(d, port, force_http)
                })
            {
                return RouteStep::Decided(RouteDecision {
                    outbound: self.reject,
                    rule: Some(self.rules.len()),
                });
            }
            match self.mode() {
                Mode::Direct => {
                    return RouteStep::Decided(RouteDecision {
                        outbound: self.direct,
                        rule: None,
                    });
                }
                Mode::Global => {
                    return RouteStep::Decided(RouteDecision {
                        outbound: self.global,
                        rule: None,
                    });
                }
                Mode::Rule => {}
            }
        }
        let bit = payload_bit(ctx.network);
        let check_payload = !has_payload && {
            let dynamic_mask = self.referenced_rule_sets.iter().fold(0u8, |acc, &i| {
                acc | self
                    .rule_sets
                    .slot(i)
                    .map_or(0, |slot| slot.payload_mask())
            });
            (self.static_payload_mask | dynamic_mask) & bit != 0
        };
        let check_package = !has_package
            && (self.static_package_rules
                || self.referenced_rule_sets.iter().any(|&i| {
                    self.rule_sets
                        .slot(i)
                        .is_some_and(|slot| slot.needs_package())
                }));
        let env = self.env();
        let fake = ctx.domain_source == DomainSource::FakeIp;
        for (i, rule) in self.rules.iter().enumerate().skip(start) {
            if need_ip_if_rule_uses && rule.matcher.needs_ip(rule.no_resolve, Some(&self.rule_sets))
            {
                return RouteStep::NeedIp(i);
            }
            if check_payload && rule.matcher.payload_mask(Some(&self.rule_sets)) & bit != 0 {
                return RouteStep::NeedPayload(i);
            }
            if check_package && rule.matcher.needs_package(Some(&self.rule_sets)) {
                return RouteStep::NeedPackage(i);
            }
            if rule
                .matcher
                .eval(&env, ctx, ctx.destination, rule.no_resolve, fake)
            {
                match rule.policy {
                    Policy::Pass => continue,
                    Policy::Outbound(o) => {
                        return RouteStep::Decided(RouteDecision {
                            outbound: o,
                            rule: Some(i),
                        });
                    }
                }
            }
        }
        RouteStep::Decided(RouteDecision {
            outbound: self.direct,
            rule: None,
        })
    }

    /// 扫描规则链：遇到第一条依赖缺失信息（`requires`）的规则返回 `true`；
    /// 在那之前若有非 `PASS` 规则已经命中决定策略则短路返回 `false`。
    fn needs_before_decision(
        &self,
        ctx: &FlowContext,
        mut requires: impl FnMut(&CompiledRule) -> bool,
    ) -> bool {
        if self.mode() != Mode::Rule {
            return false;
        }
        let env = self.env();
        let fake = ctx.domain_source == DomainSource::FakeIp;
        for rule in &self.rules {
            if requires(rule) {
                return true;
            }
            if rule.policy != Policy::Pass
                && rule
                    .matcher
                    .eval(&env, ctx, ctx.destination, rule.no_resolve, fake)
            {
                return false;
            }
        }
        false
    }

    /// Fake-IP Flow 在进入 IP / GEOIP / IP 规则集前是否需要一次真实解析。
    /// 域名、端口、网络、源地址等前置规则已经决定策略时不解析，避免代理域名泄漏到本地 DNS。
    pub fn needs_ip_resolution(&self, ctx: &FlowContext) -> bool {
        self.needs_before_decision(ctx, |rule| {
            rule.matcher.needs_ip(rule.no_resolve, Some(&self.rule_sets))
        })
    }

    /// 路由前是否要先读首包（TCP 首批数据 / UDP 首个数据报）填入 `is_tls`、`http`、`is_quic`。
    /// 按连接网络类型区分：仅配置 `PROTOCOL,QUIC` 时绝不拖慢 TCP，仅配置 HTTP 规则时不拖慢 UDP。
    pub fn needs_payload(&self, ctx: &FlowContext) -> bool {
        if self.mode() != Mode::Rule {
            return false;
        }
        let bit = payload_bit(ctx.network);
        let dynamic_mask = self.referenced_rule_sets.iter().fold(0u8, |acc, &i| {
            acc | self
                .rule_sets
                .slot(i)
                .map_or(0, |slot| slot.payload_mask())
        });
        if (self.static_payload_mask | dynamic_mask) & bit == 0 {
            return false;
        }
        self.needs_before_decision(ctx, |rule| {
            rule.matcher.payload_mask(Some(&self.rule_sets)) & bit != 0
        })
    }

    /// 路由前是否需要向平台查询连接所属应用包名（`PROCESS-NAME`）。
    /// 无 `PROCESS-NAME` 规则、非 Rule 模式、或前置规则已决定策略时返回 `false`，避免每条连接跨 JNI 查询。
    pub fn needs_package(&self, ctx: &FlowContext) -> bool {
        if self.mode() != Mode::Rule {
            return false;
        }
        let dynamic_package = self.referenced_rule_sets.iter().any(|&i| {
            self.rule_sets
                .slot(i)
                .is_some_and(|slot| slot.needs_package())
        });
        if !self.static_package_rules && !dynamic_package {
            return false;
        }
        self.needs_before_decision(ctx, |rule| rule.matcher.needs_package(Some(&self.rule_sets)))
    }

    fn env(&self) -> Env<'_> {
        Env::new(&self.geoip, &self.asn, Some(&self.rule_sets))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oryn_config::parse_config;

    struct Fake;
    impl GeoLookup for Fake {
        fn country(&self, ip: std::net::IpAddr) -> Option<String> {
            ip.to_string().starts_with("114.").then(|| "CN".into())
        }
    }

    fn setup() -> (Router, RuntimeConfig) {
        let yaml = r#"
proxies: [{name: P, type: socks5, server: 1.2.3.4, port: 1080}]
rule-providers:
  cn: {type: inline, behavior: domain, payload: ['+.cn-site.example']}
rules:
  - DOMAIN,exact.com,REJECT
  - DOMAIN-SUFFIX,google.com,P
  - DOMAIN-KEYWORD,ads,REJECT
  - DOMAIN-WILDCARD,img?.cdn.*,DIRECT
  - DOMAIN-REGEX,^v\d+\.video\.,P
  - NETWORK,udp,PASS
  - IP-CIDR,91.108.0.0/16,P
  - IP-CIDR6,2001:b28::/32,P
  - GEOIP,CN,DIRECT
  - GEOIP,LAN,DIRECT
  - RULE-SET,cn,DIRECT
  - DST-PORT,22/6000-7000,P
  - MATCH,P
"#;
        let cfg = parse_config(yaml).unwrap();
        let store = Arc::new(RuleSetStore::new(&cfg.providers));
        let (set, _) = build_inline(
            &["+.cn-site.example".to_string()],
            oryn_config::Behavior::Domain,
        );
        store.slot(0).unwrap().set(set, SystemTime::now());
        let geo = Arc::new(GeoIp::default());
        geo.set(Some(Arc::new(Fake)));
        (Router::new(&cfg, store, geo), cfg)
    }

    #[test]
    fn ipv6_support_blocks_targets_in_all_modes_but_not_dns_servers() {
        let (router, cfg) = setup();
        router.set_ipv6_support(false);
        let reject = cfg.outbound_index("REJECT").unwrap();
        for mode in [Mode::Rule, Mode::Global, Mode::Direct] {
            router.set_mode(mode);
            for network in [Network::Tcp, Network::Udp] {
                let mut flow = ctx("[2001:db8::1]:443", None, network);
                assert_eq!(router.route(&flow).outbound, reject);
                assert_eq!(
                    router
                        .route_explicit(&mut flow, cfg.direct_index())
                        .unwrap()
                        .outbound,
                    reject
                );
            }
        }
        router.set_mode(Mode::Direct);
        let mut dns = ctx("[2001:db8::53]:53", None, Network::Udp);
        dns.set_domain("example.com".into(), DomainSource::DnsQuery);
        assert_eq!(router.route(&dns).outbound, cfg.direct_index());
        assert_eq!(
            router
                .route(&ctx("[::ffff:192.0.2.1]:443", None, Network::Tcp))
                .outbound,
            cfg.direct_index()
        );
        let mut existing = ctx("[2001:db8::1]:443", None, Network::Tcp);
        router.set_ipv6_support(true);
        let decision = router.route_explicit(&mut existing, cfg.direct_index());
        router.set_ipv6_support(false);
        assert_eq!(router.route_explicit(&mut existing, reject), decision);
    }

    fn ctx(dst: &str, domain: Option<&str>, network: Network) -> FlowContext {
        let mut c = FlowContext::new(
            1,
            network,
            "10.0.0.2:5000".parse().unwrap(),
            dst.parse().unwrap(),
        );
        if let Some(d) = domain {
            c.set_domain(d.into(), DomainSource::DnsMapping);
        }
        c
    }

    fn tag(r: &Router, cfg: &RuntimeConfig, c: &FlowContext) -> String {
        cfg.outbounds[r.route(c).outbound].name.clone()
    }

    #[test]
    fn logic_and_src_rules() {
        let yaml = r#"
proxies: [{name: P, type: socks5, server: 1.2.3.4, port: 1080}]
rule-providers:
  lan: {type: inline, behavior: ipcidr, payload: ['10.0.0.0/8']}
rules:
  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT
  - NOT,((OR,((DOMAIN-SUFFIX,a.com),(IP-CIDR,9.0.0.0/8)))),DIRECT
  - SRC-PORT,5001,REJECT
  - RULE-SET,lan,P,src
  - MATCH,DIRECT
"#;
        let cfg = parse_config(yaml).unwrap();
        let store = Arc::new(RuleSetStore::new(&cfg.providers));
        let (set, _) = build_inline(&["10.0.0.0/8".to_string()], oryn_config::Behavior::IpCidr);
        store.slot(0).unwrap().set(set, SystemTime::now());
        let r = Router::new(&cfg, store, Arc::new(GeoIp::default()));
        let t = |c: &FlowContext| tag(&r, &cfg, c);
        assert_eq!(t(&ctx("1.1.1.1:443", None, Network::Udp)), "REJECT");
        assert_eq!(t(&ctx("1.1.1.1:80", None, Network::Udp)), "DIRECT");
        // NOT(OR(...))：命中 a.com 或 9/8 时不命中，交给后面的规则；源地址 10.0.0.2 命中 src 规则集
        assert_eq!(t(&ctx("1.1.1.1:443", Some("x.a.com"), Network::Tcp)), "P");
        assert_eq!(t(&ctx("9.9.9.9:443", None, Network::Tcp)), "P");
        let mut c = ctx("9.9.9.9:443", None, Network::Tcp);
        c.source = "172.16.0.1:5001".parse().unwrap();
        assert_eq!(t(&c), "REJECT");
        c.source = "172.16.0.1:5000".parse().unwrap();
        assert_eq!(t(&c), "DIRECT");
    }

    #[test]
    fn logic_with_fake_ip() {
        let yaml = r#"
proxies: [{name: P, type: socks5, server: 1.2.3.4, port: 1080}]
rules:
  - AND,((DOMAIN,a.com),(DST-PORT,443)),P
  - AND,((DOMAIN,b.com),(IP-CIDR,198.18.0.0/16,no-resolve)),REJECT
  - AND,((DOMAIN,c.com),(IP-CIDR,9.0.0.0/8)),REJECT
  - MATCH,DIRECT
"#;
        let cfg = parse_config(yaml).unwrap();
        let store = Arc::new(RuleSetStore::new(&cfg.providers));
        let r = Router::new(&cfg, store, Arc::new(GeoIp::default()));
        let fake = |d: &str| {
            let mut c = ctx("198.18.0.5:443", None, Network::Tcp);
            c.set_domain(d.into(), DomainSource::FakeIp);
            c
        };
        // 只用域名与端口就能决定，不解析
        assert!(!r.needs_ip_resolution(&fake("a.com")));
        assert_eq!(tag(&r, &cfg, &fake("a.com")), "P");
        // no-resolve 的 IP 子规则在 Fake-IP 下不命中，也不触发解析
        assert_eq!(tag(&r, &cfg, &fake("b.com")), "DIRECT");
        // 含需要解析的 IP 子规则
        assert!(r.needs_ip_resolution(&fake("c.com")));
        // 解析失败时 Fake-IP 在路由阶段置为 0.0.0.0，不能误命中 GEOIP,LAN 或私网规则集
        let yaml_lan = r#"
proxies: [{name: P, type: socks5, server: 1.2.3.4, port: 1080}]
rule-providers:
  lan: {type: inline, behavior: classical, payload: ['GEOIP,LAN', 'IP-CIDR,198.18.0.0/15']}
rules:
  - GEOIP,LAN,DIRECT
  - RULE-SET,lan,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,P
"#;
        let cfg_lan = parse_config(yaml_lan).unwrap();
        let store_lan = Arc::new(RuleSetStore::new(&cfg_lan.providers));
        let oryn_config::ProviderSource::Inline { payload } = &cfg_lan.providers[0].source else {
            unreachable!()
        };
        let (set_lan, _) = build_inline(payload, cfg_lan.providers[0].behavior);
        store_lan.slot(0).unwrap().set(set_lan, SystemTime::now());
        let r_lan = Router::new(&cfg_lan, store_lan, Arc::new(GeoIp::default()));
        let mut unresolved = ctx("0.0.0.0:443", Some("v2ex.com"), Network::Tcp);
        unresolved.domain_source = DomainSource::FakeIp;
        assert_eq!(tag(&r_lan, &cfg_lan, &unresolved), "P");
    }

    #[test]
    fn rule_sets_with_fake_ip() {
        let yaml = r#"
proxies: [{name: P, type: socks5, server: 1.2.3.4, port: 1080}]
rule-providers:
  ads: {type: inline, behavior: domain, payload: ['+.ads.test']}
  mixed: {type: inline, behavior: classical, payload: ['DOMAIN-SUFFIX,m.test', 'IP-CIDR,9.0.0.0/8']}
  cn: {type: inline, behavior: ipcidr, payload: ['114.0.0.0/8']}
rules:
  - RULE-SET,ads,REJECT
  - RULE-SET,mixed,P,no-resolve
  - RULE-SET,cn,DIRECT
  - MATCH,P
"#;
        let cfg = parse_config(yaml).unwrap();
        let store = Arc::new(RuleSetStore::new(&cfg.providers));
        for (i, p) in cfg.providers.iter().enumerate() {
            let oryn_config::ProviderSource::Inline { payload } = &p.source else {
                unreachable!()
            };
            let (set, _) = build_inline(payload, p.behavior);
            store.slot(i).unwrap().set(set, SystemTime::now());
        }
        let r = Router::new(&cfg, store, Arc::new(GeoIp::default()));
        let fake = |d: &str| {
            let mut c = ctx("198.18.0.5:443", None, Network::Tcp);
            c.set_domain(d.into(), DomainSource::FakeIp);
            c
        };
        // 纯域名规则集命中即决定，不解析
        assert!(!r.needs_ip_resolution(&fake("x.ads.test")));
        assert_eq!(tag(&r, &cfg, &fake("x.ads.test")), "REJECT");
        // no-resolve 的规则集仍按域名命中，只是不用 Fake-IP 匹配 IP 条目
        assert!(!r.needs_ip_resolution(&fake("a.m.test")));
        assert_eq!(tag(&r, &cfg, &fake("a.m.test")), "P");
        // 后面的 IP 规则集需要真实地址
        assert!(r.needs_ip_resolution(&fake("other.test")));
    }

    #[test]
    fn first_match_semantics() {
        let (r, cfg) = setup();
        let t = |dst: &str, d: Option<&str>| tag(&r, &cfg, &ctx(dst, d, Network::Tcp));
        assert_eq!(t("1.1.1.1:443", Some("exact.com")), "REJECT");
        assert_eq!(t("1.1.1.1:443", Some("sub.exact.com")), "P");
        assert_eq!(t("1.1.1.1:443", Some("WWW.Google.com.")), "P");
        assert_eq!(t("1.1.1.1:443", Some("myads.net")), "REJECT");
        assert_eq!(t("1.1.1.1:443", Some("img1.cdn.example")), "DIRECT");
        assert_eq!(t("1.1.1.1:443", Some("v12.video.example")), "P");
        assert_eq!(t("91.108.4.1:443", None), "P");
        assert_eq!(t("[2001:b28:f23d::a]:443", None), "P");
        assert_eq!(t("114.114.114.114:53", None), "DIRECT");
        assert_eq!(t("192.168.1.1:80", None), "DIRECT");
        assert_eq!(t("8.8.8.8:443", Some("a.cn-site.example")), "DIRECT");
        assert_eq!(t("8.8.8.8:6500", None), "P");
        assert_eq!(t("8.8.8.8:443", None), "P");
        assert_eq!(
            r.rule_text(r.route(&ctx("8.8.8.8:443", None, Network::Tcp)).rule),
            "MATCH,P"
        );
        // PASS：UDP 流量跳过 NETWORK 规则，继续匹配
        assert_eq!(
            tag(&r, &cfg, &ctx("114.1.1.1:443", None, Network::Udp)),
            "DIRECT"
        );
    }

    #[test]
    fn modes() {
        let (r, cfg) = setup();
        let c = ctx("1.1.1.1:443", Some("exact.com"), Network::Tcp);
        r.set_mode(Mode::Global);
        assert_eq!(tag(&r, &cfg, &c), "GLOBAL");
        assert_eq!(r.route(&c).rule, None);
        r.set_mode(Mode::Direct);
        assert_eq!(tag(&r, &cfg, &c), "DIRECT");
        r.set_mode(Mode::Rule);
        assert_eq!(tag(&r, &cfg, &c), "REJECT");
    }

    #[test]
    fn payload_rules_use_first_bytes() {
        let yaml = r#"
proxies: [{name: P, type: socks5, server: 1.2.3.4, port: 1080}]
rules:
  - DOMAIN,early.test,P
  - AND,((URL-REGEX,^http:\/\/119\.29\.29\.90\/d\?),(USER-AGENT,%E5%98%80*)),DIRECT
  - AND,((DOMAIN-SUFFIX,spotify.com),(PROTOCOL,QUIC)),REJECT
  - PROTOCOL,HTTPS,DIRECT
  - MATCH,P
"#;
        let cfg = parse_config(yaml).unwrap();
        let r = Router::new(
            &cfg,
            Arc::new(RuleSetStore::new(&cfg.providers)),
            Arc::new(GeoIp::default()),
        );
        // 前面的域名规则已决定策略：不读首包
        assert!(!r.needs_payload(&ctx("1.1.1.1:443", Some("early.test"), Network::Tcp)));

        let mut c = ctx("119.29.29.90:80", None, Network::Tcp);
        assert!(r.needs_payload(&c));
        assert_eq!(tag(&r, &cfg, &c), "P");
        c.http = Some(HttpRequestInfo {
            url: "http://119.29.29.90/d?dn=a.test".into(),
            user_agent: Some("%E5%98%80%E5%97%92 1.0".into()),
        });
        assert_eq!(tag(&r, &cfg, &c), "DIRECT");

        let mut q = ctx("1.1.1.1:443", Some("audio.spotify.com"), Network::Udp);
        assert_eq!(tag(&r, &cfg, &q), "P");
        q.is_quic = true;
        assert_eq!(tag(&r, &cfg, &q), "REJECT");

        let mut t = ctx("1.1.1.1:443", None, Network::Tcp);
        t.is_tls = true;
        assert_eq!(tag(&r, &cfg, &t), "DIRECT");
    }

    #[test]
    fn dynamic_ruleset_updates_payload_requirement() {
        let yaml = r#"
proxies: [{name: P, type: socks5, server: 1.2.3.4, port: 1080}]
rule-providers:
  dyn:
    type: inline
    behavior: classical
    payload: []
rules:
  - RULE-SET,dyn,DIRECT
  - MATCH,P
"#;
        let cfg = parse_config(yaml).unwrap();
        let store = Arc::new(RuleSetStore::new(&cfg.providers));
        let r = Router::new(&cfg, Arc::clone(&store), Arc::new(GeoIp::default()));
        let slot = store.slot(0).unwrap();

        let flow = ctx("1.1.1.1:80", Some("example.com"), Network::Tcp);
        assert!(!r.needs_payload(&flow));

        assert!(slot.try_begin_update());
        assert!(!slot.try_begin_update(), "并发更新应被单飞锁拦住");
        assert!(slot.is_updating());
        let (with_http, _) = build_inline(&["PROTOCOL,HTTP".to_string()], oryn_config::Behavior::Classical);
        slot.set(with_http, SystemTime::now());
        slot.finish_update();
        assert!(!slot.is_updating());
        assert!(r.needs_payload(&flow));

        let (domain_only, _) = build_inline(
            &["DOMAIN,other.example".to_string()],
            oryn_config::Behavior::Classical,
        );
        slot.set(domain_only, SystemTime::now());
        assert!(!r.needs_payload(&flow));
    }

    #[test]
    fn needs_package_skips_when_absent_or_short_circuited() {
        let mut cfg = parse_config(
            "proxies: [{name: P, type: socks5, server: 1.2.3.4, port: 1080}]\nrules:\n  - DOMAIN,direct.test,DIRECT\n  - MATCH,P\n",
        )
        .unwrap();
        let store = Arc::new(RuleSetStore::new(&cfg.providers));
        let r_without = Router::new(&cfg, Arc::clone(&store), Arc::new(GeoIp::default()));
        let other = ctx("1.1.1.1:443", Some("other.test"), Network::Tcp);
        assert!(!r_without.needs_package(&other));

        let proxy_idx = cfg.outbound_index("P").unwrap();
        cfg.rules.insert(
            1,
            oryn_config::RuleSpec {
                kind: oryn_config::RuleKind::ProcessName("com.example.app".into()),
                policy: Policy::Outbound(proxy_idx),
                no_resolve: false,
                text: "PROCESS-NAME,com.example.app,P".into(),
            },
        );
        let r_with = Router::new(&cfg, Arc::clone(&store), Arc::new(GeoIp::default()));
        let matched_before = ctx("1.1.1.1:443", Some("direct.test"), Network::Tcp);
        assert!(!r_with.needs_package(&matched_before));
        assert!(r_with.needs_package(&other));

        r_with.set_mode(Mode::Direct);
        assert!(!r_with.needs_package(&other));
        r_with.set_mode(Mode::Global);
        assert!(!r_with.needs_package(&other));
    }

    #[test]
    fn mitm_auto_quic_block_respects_force_http_engine_hosts() {
        let mut cfg = parse_config(
            "mitm:\n  enabled: true\n  hostnames:\n    - '*.edge.test'\nrules:\n  - MATCH,DIRECT\n",
        )
        .unwrap();
        cfg.force_http_hosts = vec!["*:4483".into()];
        let store = Arc::new(RuleSetStore::new(&cfg.providers));
        let r = Router::new(&cfg, store, Arc::new(GeoIp::default()));

        let mut hit = ctx("1.2.3.4:4483", Some("a.edge.test"), Network::Udp);
        hit.is_quic = true;
        let decision = r.route(&hit);
        assert_eq!(cfg.outbounds[decision.outbound].name, "REJECT");
        assert_eq!(r.rule_text(decision.rule), "MITM,QUIC,REJECT");

        let mut other_port = ctx("1.2.3.4:9999", Some("a.edge.test"), Network::Udp);
        other_port.is_quic = true;
        assert_eq!(tag(&r, &cfg, &other_port), "DIRECT");

        let mut other_host = ctx("1.2.3.4:4483", Some("other.test"), Network::Udp);
        other_host.is_quic = true;
        assert_eq!(tag(&r, &cfg, &other_host), "DIRECT");
    }

    #[test]
    fn needs_payload_respects_network_and_unspecified_v4_mapped() {
        let cfg = parse_config(
            "proxies: [{name: P, type: socks5, server: 1.2.3.4, port: 1080}]\nrules:\n  - PROTOCOL,QUIC,REJECT\n  - GEOIP,LAN,DIRECT\n  - MATCH,P\n",
        )
        .unwrap();
        let store = Arc::new(RuleSetStore::new(&cfg.providers));
        let r = Router::new(&cfg, store, Arc::new(GeoIp::default()));
        // 仅含 PROTOCOL,QUIC 时绝不拖慢 TCP，但 UDP 仍需要嗅探
        assert!(!r.needs_payload(&ctx("1.1.1.1:443", None, Network::Tcp)));
        assert!(r.needs_payload(&ctx("1.1.1.1:443", None, Network::Udp)));
        // ::ffff:0.0.0.0 视同未指定地址，不得误命中 GEOIP,LAN
        assert_eq!(tag(&r, &cfg, &ctx("[::ffff:0.0.0.0]:443", None, Network::Tcp)), "P");
    }

    #[test]
    fn merges_contiguous_domain_and_ip_rules_and_evaluates_in_single_pass() {
        let yaml = r#"
proxies: [{name: P, type: socks5, server: 1.2.3.4, port: 1080}]
rules:
  - DOMAIN,a.example,P
  - DOMAIN-SUFFIX,b.example,P
  - DOMAIN,c.example,P
  - DOMAIN,blocked.example,REJECT
  - IP-CIDR,10.10.0.0/16,DIRECT
  - IP-CIDR,10.20.0.0/16,DIRECT
  - MATCH,P
"#;
        let cfg = parse_config(yaml).unwrap();
        let r = Router::new(
            &cfg,
            Arc::new(RuleSetStore::new(&cfg.providers)),
            Arc::new(GeoIp::default()),
        );
        // 3 条 P 域名归并为 1 条，2 条 DIRECT CIDR 归并为 1 条：总规则 7 → 4
        assert_eq!(r.rules.len(), 4);

        let f1 = ctx("8.8.8.8:443", Some("sub.b.example"), Network::Tcp);
        let RouteStep::Decided(d1) = r.eval_from(&f1, 0, true, false, false) else {
            panic!("domain match should decide before IP rule");
        };
        assert_eq!(cfg.outbounds[d1.outbound].name, "P");
        assert_eq!(r.rule_text_for(d1.rule, &f1), "DOMAIN-SUFFIX,b.example,P");

        // 未命中域名组：遇到合并后的 IP 组时在单遍中暂停请求 IP 解析，续扫命中 DIRECT
        let mut f2 = ctx("0.0.0.0:443", Some("other.example"), Network::Tcp);
        f2.domain_source = DomainSource::FakeIp;
        let RouteStep::NeedIp(cursor) = r.eval_from(&f2, 0, true, false, false) else {
            panic!("must pause for IP resolution at merged IpGroup");
        };
        assert_eq!(cursor, 2);
        f2.destination = "10.20.1.5:443".parse().unwrap();
        let RouteStep::Decided(d2) = r.eval_from(&f2, cursor, false, false, false) else {
            panic!("must decide after IP resolution");
        };
        assert_eq!(cfg.outbounds[d2.outbound].name, "DIRECT");
        assert_eq!(r.rule_text_for(d2.rule, &f2), "IP-CIDR,10.20.1.5,DIRECT");
    }
}
