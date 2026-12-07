//! 规则集：`domain` / `ipcidr` / `classical` 三种行为，`text` / `yaml` 两种格式。

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;

use oryn_config::{
    compile_regex, glob_match, normalize_domain, parse_rule_item, Behavior, CompactRegex,
    DomainPattern, DomainStyle, IpCidr, NetworkKind, PortRange, ProviderFormat, ProviderSpec,
    RuleKind,
};

use crate::geoip::GeoIp;
use crate::matcher::{is_unspecified_ip, Env, Matcher};
use crate::sets::{DomainSet, DomainSetBuilder, IpSet};
use crate::{FlowContext, Network};

#[derive(Debug)]
pub enum RuleSet {
    Domain(DomainSet),
    IpCidr(IpSet),
    Classical(Box<ClassicalSet>),
}

/// `classical` 规则集按类型归并，大部分规则走集合查找而不是逐条匹配。
/// `*_no_resolve` 保存带 `no-resolve` 的条目：真实 IP 照常匹配，Fake-IP 不触发解析也不命中。
#[derive(Debug, Default)]
pub struct ClassicalSet {
    domains: DomainSet,
    keywords: Vec<String>,
    wildcards: Vec<String>,
    regexes: Vec<CompactRegex>,
    ips: IpSet,
    ips_no_resolve: IpSet,
    geoip: Vec<String>,
    geoip_no_resolve: Vec<String>,
    /// 已排序去重，二分查找。
    asns: Vec<u32>,
    asns_no_resolve: Vec<u32>,
    ports: Vec<PortRange>,
    networks: Vec<NetworkKind>,
    /// 逻辑规则与源地址规则，保留逐项 `no_resolve`。
    others: Vec<(Matcher, bool)>,
}

impl ClassicalSet {
    fn matches_domain(&self, d: &str) -> bool {
        self.domains.contains(d)
            || self.keywords.iter().any(|k| d.contains(k.as_str()))
            || self.wildcards.iter().any(|w| glob_match(w, d))
            || self.regexes.iter().any(|r| r.is_match(d))
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ParseStats {
    pub loaded: usize,
    pub ignored: usize,
}

impl RuleSet {
    pub fn len(&self) -> usize {
        match self {
            RuleSet::Domain(d) => d.len(),
            RuleSet::IpCidr(i) => i.len(),
            RuleSet::Classical(c) => {
                c.domains.len()
                    + c.keywords.len()
                    + c.wildcards.len()
                    + c.regexes.len()
                    + c.ips.len()
                    + c.ips_no_resolve.len()
                    + c.geoip.len()
                    + c.geoip_no_resolve.len()
                    + c.asns.len()
                    + c.asns_no_resolve.len()
                    + c.ports.len()
                    + c.networks.len()
                    + c.others.len()
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 连接是否命中。`asn` 是 ASN 数据库，只有含 `IP-ASN` 的规则集会查询。
    pub fn matches_flow(&self, ctx: &FlowContext, geo: &GeoIp, asn: &GeoIp) -> bool {
        let env = Env::new(geo, asn, None);
        self.matches_at(ctx, ctx.destination, &env, false, false)
    }

    /// 以 `dst` 作为匹配地址（`src` 规则传入源地址），域名与网络类型仍取自 `ctx`。
    /// `fake && no_resolve` 时普通 IP 条目关闭；`fake` 时规则集内带 `no-resolve` 的条目关闭。
    pub(crate) fn matches_at(
        &self,
        ctx: &FlowContext,
        dst: SocketAddr,
        env: &Env,
        fake: bool,
        no_resolve: bool,
    ) -> bool {
        let ip = dst.ip();
        let ip_valid = !is_unspecified_ip(ip);
        let match_ip = ip_valid && !(fake && no_resolve);
        let match_nr_ip = ip_valid && !fake;
        match self {
            RuleSet::Domain(d) => ctx.domain.as_deref().is_some_and(|x| d.contains(x)),
            RuleSet::IpCidr(s) => match_ip && s.contains(ip),
            RuleSet::Classical(c) => {
                ctx.domain.as_deref().is_some_and(|d| c.matches_domain(d))
                    || match_ip && c.ips.contains(ip)
                    || match_nr_ip && c.ips_no_resolve.contains(ip)
                    || match_ip && env.matches_any_geoip(c.geoip.iter().map(String::as_str), ip)
                    || match_nr_ip
                        && env.matches_any_geoip(c.geoip_no_resolve.iter().map(String::as_str), ip)
                    || (match_ip
                        && !c.asns.is_empty()
                        && env
                            .lookup_asn(ip)
                            .is_some_and(|n| c.asns.binary_search(&n).is_ok()))
                    || (match_nr_ip
                        && !c.asns_no_resolve.is_empty()
                        && env
                            .lookup_asn(ip)
                            .is_some_and(|n| c.asns_no_resolve.binary_search(&n).is_ok()))
                    || c.ports.iter().any(|p| p.contains(dst.port()))
                    || c.networks.iter().any(|n| {
                        matches!(
                            (n, ctx.network),
                            (NetworkKind::Tcp, Network::Tcp) | (NetworkKind::Udp, Network::Udp)
                        )
                    })
                    || (!c.others.is_empty()
                        && c.others
                            .iter()
                            .any(|(m, nr)| m.eval(env, ctx, dst, *nr || no_resolve, fake)))
            }
        }
    }

    /// 首包需求位掩码（`PAYLOAD_TCP` / `PAYLOAD_UDP`）。
    pub(crate) fn payload_mask(&self) -> u8 {
        match self {
            RuleSet::Classical(c) => c
                .others
                .iter()
                .fold(0, |acc, (m, _)| acc | m.payload_mask(None)),
            _ => 0,
        }
    }

    /// 是否包含取决于首包的规则（`PROTOCOL,HTTP`、`USER-AGENT` 等）。
    #[cfg(test)]
    pub(crate) fn needs_payload(&self) -> bool {
        self.payload_mask() != 0
    }

    /// 是否包含取决于 Android 应用包名的规则（`PROCESS-NAME`）。
    pub(crate) fn needs_package(&self) -> bool {
        matches!(self, RuleSet::Classical(c) if c.others.iter().any(|(m, _)| m.needs_package(None)))
    }

    /// Fake-IP Flow 匹配本集合前是否需要真实目的 IP：纯域名、空 IP 集或全 `no-resolve` 集不需要。
    pub(crate) fn needs_ip(&self) -> bool {
        match self {
            RuleSet::Domain(_) => false,
            RuleSet::IpCidr(s) => !s.is_empty(),
            RuleSet::Classical(c) => {
                !c.ips.is_empty()
                    || !c.geoip.is_empty()
                    || !c.asns.is_empty()
                    || c.others.iter().any(|(m, nr)| m.needs_ip(*nr, None))
            }
        }
    }

    /// 是否包含需要 GEOIP / ASN 数据库的规则（`GEOIP,LAN` 除外）。
    pub fn uses_geoip(&self) -> bool {
        matches!(self, RuleSet::Classical(c) if !c.asns.is_empty()
            || !c.asns_no_resolve.is_empty()
            || c.geoip.iter().chain(&c.geoip_no_resolve).any(|g| g != "LAN")
            || c.others.iter().any(|(m, _)| m.uses_geo_db()))
    }

    /// 只按域名判断（DNS 转发规则使用）。`ipcidr` 规则集总是不命中。
    pub fn matches_domain(&self, domain: &str) -> bool {
        match self {
            RuleSet::Domain(d) => d.contains(domain),
            RuleSet::IpCidr(_) => false,
            RuleSet::Classical(c) => c.matches_domain(domain),
        }
    }

    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        match self {
            RuleSet::IpCidr(s) => s.contains(ip),
            RuleSet::Classical(c) => c.ips.contains(ip) || c.ips_no_resolve.contains(ip),
            RuleSet::Domain(_) => false,
        }
    }
}

/// 解析规则集内容。
pub fn parse_rule_set(
    content: &str,
    behavior: Behavior,
    format: ProviderFormat,
    style: DomainStyle,
) -> (RuleSet, ParseStats) {
    let lines = match format {
        ProviderFormat::Text => text_lines(content),
        ProviderFormat::Yaml => yaml_payload(content),
    };
    build(lines.iter().map(String::as_str), behavior, style)
}

/// 由 `inline` 规则集的 payload 构建。
pub fn build_inline(payload: &[String], behavior: Behavior) -> (RuleSet, ParseStats) {
    build(
        payload.iter().map(String::as_str),
        behavior,
        DomainStyle::Mihomo,
    )
}

fn build<'a>(
    lines: impl Iterator<Item = &'a str>,
    behavior: Behavior,
    style: DomainStyle,
) -> (RuleSet, ParseStats) {
    let mut stats = ParseStats::default();
    match behavior {
        Behavior::Domain => {
            let mut b = DomainSetBuilder::default();
            for l in lines {
                let p = match style {
                    DomainStyle::Mihomo => DomainPattern::parse(l),
                    DomainStyle::Surge => DomainPattern::parse_surge(l),
                };
                match p {
                    Some(p) => {
                        b.add(p);
                        stats.loaded += 1;
                    }
                    None => stats.ignored += 1,
                }
            }
            (RuleSet::Domain(b.build()), stats)
        }
        Behavior::IpCidr => {
            let mut cidrs = Vec::new();
            for l in lines {
                match IpCidr::parse(l.split(',').next().unwrap_or("").trim()) {
                    Some(c) => {
                        cidrs.push(c);
                        stats.loaded += 1;
                    }
                    None => stats.ignored += 1,
                }
            }
            (RuleSet::IpCidr(IpSet::build(&cidrs)), stats)
        }
        Behavior::Classical => {
            let mut domains = DomainSetBuilder::default();
            let mut cidrs = Vec::new();
            let mut cidrs_nr = Vec::new();
            let mut c = ClassicalSet::default();
            for l in lines {
                match parse_rule_item(l) {
                    Ok(Some((kind, no_resolve))) => {
                        let mut loaded = true;
                        match kind {
                            RuleKind::Domain(d) => domains.add(DomainPattern::Exact(d)),
                            RuleKind::DomainSuffix(d) => domains.add(DomainPattern::Suffix(d)),
                            RuleKind::DomainKeyword(k) => c.keywords.push(k),
                            RuleKind::DomainWildcard(w) => c.wildcards.push(w),
                            RuleKind::DomainRegex(r) => match compile_regex(&r) {
                                Ok(r) => c.regexes.push(r),
                                Err(_) => loaded = false,
                            },
                            RuleKind::IpCidr(cidr) => {
                                if no_resolve {
                                    cidrs_nr.push(cidr);
                                } else {
                                    cidrs.push(cidr);
                                }
                            }
                            RuleKind::GeoIp(code) => {
                                if no_resolve {
                                    c.geoip_no_resolve.push(code);
                                } else {
                                    c.geoip.push(code);
                                }
                            }
                            RuleKind::IpAsn(n) => {
                                if no_resolve {
                                    c.asns_no_resolve.push(n);
                                } else {
                                    c.asns.push(n);
                                }
                            }
                            RuleKind::DstPort(p) => c.ports.extend(p),
                            RuleKind::Network(n) => c.networks.push(n),
                            RuleKind::Logic(..)
                            | RuleKind::Src(_)
                            | RuleKind::Protocol(_)
                            | RuleKind::UserAgent(_)
                            | RuleKind::UrlRegex(_)
                            | RuleKind::ProcessName(_) => {
                                c.others.push((Matcher::compile(&kind), no_resolve));
                            }
                            RuleKind::RuleSet(_) | RuleKind::Final => loaded = false,
                        }
                        if loaded {
                            stats.loaded += 1;
                        } else {
                            stats.ignored += 1;
                        }
                    }
                    _ => stats.ignored += 1,
                }
            }
            c.domains = domains.build();
            c.ips = IpSet::build(&cidrs);
            c.ips_no_resolve = IpSet::build(&cidrs_nr);
            c.asns.sort_unstable();
            c.asns.dedup();
            c.asns_no_resolve.sort_unstable();
            c.asns_no_resolve.dedup();
            (RuleSet::Classical(Box::new(c)), stats)
        }
    }
}

fn is_comment(l: &str) -> bool {
    l.is_empty() || l.starts_with('#') || l.starts_with("//") || l.starts_with(';')
}

fn text_lines(content: &str) -> Vec<String> {
    content
        .lines()
        .map(str::trim)
        .filter(|l| !is_comment(l))
        .map(str::to_string)
        .collect()
}

/// 读取 YAML 的 `payload` 列表。常见的简单写法（`payload:` 后逐行 `- 项`）直接按行解析，
/// 避免为大文件构建完整的 YAML 树；其它写法交给 YAML 解析器。
fn yaml_payload(content: &str) -> Vec<String> {
    if let Some(v) = simple_payload(content) {
        return v;
    }
    let Ok(docs) = yaml_rust2::YamlLoader::load_from_str(content) else {
        return Vec::new();
    };
    let Some(doc) = docs.first() else {
        return Vec::new();
    };
    match &doc["payload"] {
        yaml_rust2::Yaml::Array(a) => a
            .iter()
            .filter_map(|y| match y {
                yaml_rust2::Yaml::String(s) | yaml_rust2::Yaml::Real(s) => {
                    Some(s.trim().to_string())
                }
                yaml_rust2::Yaml::Integer(i) => Some(i.to_string()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn simple_payload(content: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut in_payload = false;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !in_payload {
            if line == "payload:" {
                in_payload = true;
                continue;
            }
            return None;
        }
        let item = line.strip_prefix('-')?.trim();
        // 行尾注释（引号外的 ` #`）
        let item = match (item.starts_with(['\'', '"']), item.find(" #")) {
            (false, Some(i)) => item[..i].trim(),
            _ => item,
        };
        let item = if item.len() >= 2 && item.starts_with('\'') && item.ends_with('\'') {
            let inner = &item[1..item.len() - 1];
            // 含转义单引号（''）时交给完整 YAML 解析器
            if inner.contains('\'') {
                return None;
            }
            inner
        } else if item.len() >= 2 && item.starts_with('"') && item.ends_with('"') {
            let inner = &item[1..item.len() - 1];
            // 含反斜杠转义（如正则 `\\d+`）或内部引号时交给完整 YAML 解析器，避免破坏转义
            if inner.contains(['\\', '"']) {
                return None;
            }
            inner
        } else if item.starts_with(['\'', '"', '[', '{', '&', '*', '!', '|', '>']) {
            return None;
        } else {
            item
        };
        if !item.is_empty() {
            out.push(item.to_string());
        }
    }
    in_payload.then_some(out)
}

#[derive(Debug, Clone, Default)]
pub struct SlotInfo {
    pub count: usize,
    pub updated: Option<SystemTime>,
    pub error: Option<String>,
}

/// 一个规则集的运行时槽位：内容可在后台更新后原子替换。
#[derive(Debug)]
pub struct RuleSetSlot {
    pub name: String,
    pub behavior: Behavior,
    data: RwLock<Option<Arc<RuleSet>>>,
    info: Mutex<SlotInfo>,
    /// 当前已加载规则集需要首包的网络位掩码（动态随后台更新变化）。
    payload_mask: AtomicU8,
    /// 当前已加载规则集是否包含 `PROCESS-NAME` 规则（动态随后台更新变化）。
    needs_package: AtomicBool,
    /// 是否正在后台下载或解析更新。
    updating: AtomicBool,
}

impl RuleSetSlot {
    pub fn get(&self) -> Option<Arc<RuleSet>> {
        self.data.read().unwrap().clone()
    }

    pub fn set(&self, set: RuleSet, updated: SystemTime) {
        let count = set.len();
        let payload_mask = set.payload_mask();
        let needs_package = set.needs_package();
        *self.data.write().unwrap() = Some(Arc::new(set));
        self.payload_mask.store(payload_mask, Ordering::Release);
        self.needs_package.store(needs_package, Ordering::Release);
        let mut info = self.info.lock().unwrap();
        info.count = count;
        info.updated = Some(updated);
        info.error = None;
    }

    pub fn set_error(&self, error: String) {
        self.info.lock().unwrap().error = Some(error);
    }

    pub fn info(&self) -> SlotInfo {
        self.info.lock().unwrap().clone()
    }

    pub fn payload_mask(&self) -> u8 {
        self.payload_mask.load(Ordering::Acquire)
    }

    pub fn needs_package(&self) -> bool {
        self.needs_package.load(Ordering::Acquire)
    }

    /// 尝试标记开始更新；已有并发更新进行中时返回 `false`。
    pub fn try_begin_update(&self) -> bool {
        !self.updating.swap(true, Ordering::AcqRel)
    }

    pub fn finish_update(&self) {
        self.updating.store(false, Ordering::Release);
    }

    pub fn is_updating(&self) -> bool {
        self.updating.load(Ordering::Acquire)
    }
}

/// 全部规则集，下标与 `RuntimeConfig::providers` 一致。
#[derive(Debug, Default)]
pub struct RuleSetStore {
    slots: Vec<Arc<RuleSetSlot>>,
}

impl RuleSetStore {
    pub fn new(providers: &[ProviderSpec]) -> RuleSetStore {
        RuleSetStore {
            slots: providers.iter().map(Self::new_slot).collect(),
        }
    }

    pub fn new_slot(p: &ProviderSpec) -> Arc<RuleSetSlot> {
        Arc::new(RuleSetSlot {
            name: p.name.clone(),
            behavior: p.behavior,
            data: RwLock::new(None),
            info: Mutex::new(SlotInfo::default()),
            payload_mask: AtomicU8::new(0),
            needs_package: AtomicBool::new(false),
            updating: AtomicBool::new(false),
        })
    }

    pub fn from_slots(slots: Vec<Arc<RuleSetSlot>>) -> RuleSetStore {
        RuleSetStore { slots }
    }

    pub fn slot(&self, i: usize) -> Option<&Arc<RuleSetSlot>> {
        self.slots.get(i)
    }

    pub fn slots(&self) -> &[Arc<RuleSetSlot>] {
        &self.slots
    }

    pub fn matches_domain(&self, i: usize, domain: &str) -> bool {
        self.slot(i)
            .and_then(|s| s.get())
            .is_some_and(|s| s.matches_domain(&normalize_domain(domain)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classical_logic_and_src() {
        let (set, stats) = build_inline(
            &[
                "AND,((NETWORK,UDP),(DST-PORT,443))".to_string(),
                "SRC-IP-CIDR,10.9.0.0/16".to_string(),
                "IP-CIDR,8.8.8.0/24,src".to_string(),
                "DOMAIN-SUFFIX,x.com,DIRECT".to_string(),
                "AND,((DOMAIN,a),(PROCESS-NAME,b))".to_string(),
            ],
            Behavior::Classical,
        );
        assert_eq!((stats.loaded, stats.ignored), (4, 1));
        let geo = GeoIp::default();
        assert!(set.matches_flow(&flow("1.1.1.1:443", None, Network::Udp), &geo, &geo));
        assert!(!set.matches_flow(&flow("1.1.1.1:443", None, Network::Tcp), &geo, &geo));
        assert!(set.matches_flow(
            &flow("1.1.1.1:443", Some("a.x.com"), Network::Tcp),
            &geo,
            &geo
        ));
        // 源地址是 10.0.0.2，目的地址落在 src 段内也不命中
        assert!(!set.matches_flow(&flow("10.9.1.1:443", None, Network::Tcp), &geo, &geo));
        let mut c = flow("1.1.1.1:443", None, Network::Tcp);
        c.source = "10.9.3.3:5000".parse().unwrap();
        assert!(set.matches_flow(&c, &geo, &geo));
        c.source = "8.8.8.8:5000".parse().unwrap();
        assert!(set.matches_flow(&c, &geo, &geo));
    }

    fn flow(dst: &str, domain: Option<&str>, network: Network) -> FlowContext {
        let mut c = FlowContext::new(
            1,
            network,
            "10.0.0.2:5000".parse().unwrap(),
            dst.parse().unwrap(),
        );
        if let Some(d) = domain {
            c.set_domain(d.into(), crate::DomainSource::DnsMapping);
        }
        c
    }

    #[test]
    fn domain_text_and_yaml() {
        let text = "# comment\n+.google.com\n\n.sub.example\nexact.example\n*.one.example\n+.\n";
        let (set, stats) = parse_rule_set(
            text,
            Behavior::Domain,
            ProviderFormat::Text,
            DomainStyle::Mihomo,
        );
        assert_eq!(
            stats,
            ParseStats {
                loaded: 4,
                ignored: 1
            }
        );
        for d in [
            "google.com",
            "mail.google.com",
            "a.sub.example",
            "exact.example",
            "x.one.example",
        ] {
            assert!(set.matches_domain(d), "{d}");
        }
        assert!(!set.matches_domain("sub.example") && !set.matches_domain("a.exact.example"));

        let yaml =
            "payload:\n  - '+.google.com'\n  - \"exact.example\" \n  - plain.example # 注释\n";
        let (set, stats) = parse_rule_set(
            yaml,
            Behavior::Domain,
            ProviderFormat::Yaml,
            DomainStyle::Mihomo,
        );
        assert_eq!(stats.loaded, 3);
        assert!(set.matches_domain("a.google.com") && set.matches_domain("plain.example"));

        // 复杂 YAML 回退到完整解析器
        let yaml = "payload: ['+.flow.example', exact.example]\n";
        let (set, _) = parse_rule_set(
            yaml,
            Behavior::Domain,
            ProviderFormat::Yaml,
            DomainStyle::Mihomo,
        );
        assert!(set.matches_domain("a.flow.example"));
    }

    #[test]
    fn surge_domain_set() {
        let (set, _) = parse_rule_set(
            ".apple.com\nicloud.com\n",
            Behavior::Domain,
            ProviderFormat::Text,
            DomainStyle::Surge,
        );
        assert!(set.matches_domain("apple.com") && set.matches_domain("www.apple.com"));
        assert!(set.matches_domain("icloud.com") && !set.matches_domain("www.icloud.com"));
    }

    #[test]
    fn ipcidr_and_classical() {
        let (set, stats) = parse_rule_set(
            "10.0.0.0/8\n2001:db8::/32\nbad\n",
            Behavior::IpCidr,
            ProviderFormat::Text,
            DomainStyle::Mihomo,
        );
        assert_eq!(
            stats,
            ParseStats {
                loaded: 2,
                ignored: 1
            }
        );
        assert!(
            set.matches_ip("10.1.1.1".parse().unwrap())
                && !set.matches_ip("11.0.0.1".parse().unwrap())
        );
        assert!(!set.matches_domain("a.com"));

        let text = "DOMAIN-SUFFIX,google.com\nDOMAIN,exact.example\nDOMAIN-KEYWORD,youtube\nDOMAIN-WILDCARD,*.w.example\n\
                    DOMAIN-REGEX,^ad\\d+\\.\nIP-CIDR,17.0.0.0/8,no-resolve\nDST-PORT,5222\nNETWORK,udp\nGEOIP,LAN\nPROCESS-NAME,x\nUSER-AGENT,y*\nSCRIPT,z\n";
        let (set, stats) = parse_rule_set(
            text,
            Behavior::Classical,
            ProviderFormat::Text,
            DomainStyle::Mihomo,
        );
        assert_eq!(
            stats,
            ParseStats {
                loaded: 10,
                ignored: 2
            }
        );
        assert!(set.needs_payload());
        let geo = GeoIp::default();
        assert!(set.matches_flow(
            &flow("1.1.1.1:443", Some("www.google.com"), Network::Tcp),
            &geo,
            &geo
        ));
        assert!(set.matches_flow(
            &flow("1.1.1.1:443", Some("m.youtube.com"), Network::Tcp),
            &geo,
            &geo
        ));
        assert!(set.matches_flow(
            &flow("1.1.1.1:443", Some("a.b.w.example"), Network::Tcp),
            &geo,
            &geo
        ));
        assert!(set.matches_flow(
            &flow("1.1.1.1:443", Some("ad12.example"), Network::Tcp),
            &geo,
            &geo
        ));
        assert!(set.matches_flow(&flow("17.1.2.3:443", None, Network::Tcp), &geo, &geo));
        assert!(set.matches_flow(&flow("1.1.1.1:5222", None, Network::Tcp), &geo, &geo));
        assert!(set.matches_flow(&flow("1.1.1.1:443", None, Network::Udp), &geo, &geo));
        assert!(set.matches_flow(&flow("192.168.1.1:443", None, Network::Tcp), &geo, &geo));
        assert!(!set.matches_flow(
            &flow("1.1.1.1:443", Some("other.example"), Network::Tcp),
            &geo,
            &geo
        ));
        assert!(set.matches_domain("exact.example") && !set.matches_domain("x.exact.example"));
    }

    #[test]
    fn ip_asn() {
        struct Asn;
        impl crate::GeoLookup for Asn {
            fn country(&self, _: IpAddr) -> Option<String> {
                None
            }
            fn asn(&self, ip: IpAddr) -> Option<u32> {
                (ip == "114.114.114.114".parse::<IpAddr>().unwrap()).then_some(4134)
            }
        }
        // 与 GetSomeFries 的 ASN.China.yaml 相同的写法：注释掉的条目夹在 payload 中间。
        let text =
            "payload:\n  - IP-ASN,4837\n#   - IP-ASN,7720\n  - IP-ASN,4134\n  - IP-ASN,AS4134\n";
        let (set, stats) = parse_rule_set(
            text,
            Behavior::Classical,
            ProviderFormat::Yaml,
            DomainStyle::Mihomo,
        );
        assert_eq!(
            stats,
            ParseStats {
                loaded: 3,
                ignored: 0
            }
        );
        assert!(set.uses_geoip());
        let geo = GeoIp::default();
        let asn = GeoIp::default();
        let cn = flow("114.114.114.114:53", None, Network::Udp);
        assert!(!set.matches_flow(&cn, &geo, &asn));
        asn.set(Some(Arc::new(Asn)));
        assert!(set.matches_flow(&cn, &geo, &asn));
        assert!(!set.matches_flow(&flow("1.1.1.1:53", None, Network::Udp), &geo, &asn));
    }

    #[test]
    fn store() {
        let providers = oryn_config::parse_config(
            "rule-providers:\n  a: {type: inline, behavior: domain, payload: ['+.a.com']}\n",
        )
        .unwrap()
        .providers;
        let store = RuleSetStore::new(&providers);
        assert!(!store.matches_domain(0, "a.com"), "未加载时不命中");
        let (set, _) = build_inline(&["+.a.com".to_string()], Behavior::Domain);
        store.slot(0).unwrap().set(set, SystemTime::now());
        assert!(store.matches_domain(0, "X.A.COM."));
        assert_eq!(store.slot(0).unwrap().info().count, 1);
    }

    #[test]
    fn unspecified_ip_does_not_match_lan_or_cidr_rule_sets() {
        let geo = GeoIp::default();
        let asn = GeoIp::default();
        let (classical, _) = build_inline(
            &[
                "GEOIP,LAN".to_string(),
                "IP-CIDR,0.0.0.0/8".to_string(),
                "IP-CIDR,198.18.0.0/15".to_string(),
                "DOMAIN-SUFFIX,lan.test".to_string(),
            ],
            Behavior::Classical,
        );
        let (ipcidr, _) = build_inline(&["0.0.0.0/8".to_string(), "::/128".to_string()], Behavior::IpCidr);
        let unknown_v4 = flow("0.0.0.0:443", Some("v2ex.com"), Network::Tcp);
        let unknown_v6 = flow("[::]:443", Some("v2ex.com"), Network::Tcp);
        assert!(!classical.matches_flow(&unknown_v4, &geo, &asn));
        assert!(!classical.matches_flow(&unknown_v6, &geo, &asn));
        assert!(!ipcidr.matches_flow(&unknown_v4, &geo, &asn));
        assert!(!ipcidr.matches_flow(&unknown_v6, &geo, &asn));
        // 域名条目与真实局域网 IP 仍正常命中
        assert!(classical.matches_flow(&flow("0.0.0.0:443", Some("a.lan.test"), Network::Tcp), &geo, &asn));
        assert!(classical.matches_flow(&flow("192.168.1.1:443", None, Network::Tcp), &geo, &asn));
    }
}
