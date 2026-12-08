//! 编译后的单条规则：主规则与 `classical` 规则集里的逻辑 / 源地址规则共用。

use std::cell::RefCell;
use std::net::{IpAddr, SocketAddr};

use oryn_config::{
    compile_regex, glob_match, suffix_match, CompactRegex, IpCidr, LogicOp, NetworkKind, PortRange,
    ProtocolKind, RuleKind,
};

use crate::geoip::{is_lan, GeoIp};
use crate::ruleset::RuleSetStore;
use crate::{FlowContext, Network};

/// 首包需求位掩码：分别记录 TCP（HTTP/HTTPS）与 UDP（QUIC），避免 `PROTOCOL,QUIC` 拖慢 TCP。
pub(crate) const PAYLOAD_TCP: u8 = 1 << 0;
pub(crate) const PAYLOAD_UDP: u8 = 1 << 1;

pub(crate) fn payload_bit(network: Network) -> u8 {
    match network {
        Network::Tcp => PAYLOAD_TCP,
        Network::Udp => PAYLOAD_UDP,
    }
}

/// 未指定地址（含 IPv4-mapped `::ffff:0.0.0.0`）表示尚无真实 IP，不得命中 IP 类规则。
pub(crate) fn is_unspecified_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_unspecified() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_unspecified())
        }
    }
}

/// 匹配时用到的数据库与规则集；同一次 `route()` 内缓存 MMDB 国家 / ASN 查询结果，避免多条规则重复查库。
pub(crate) struct Env<'a> {
    pub geoip: &'a GeoIp,
    pub asn: &'a GeoIp,
    pub rule_sets: Option<&'a RuleSetStore>,
    country_cache: RefCell<Option<(IpAddr, Option<String>)>>,
    asn_cache: RefCell<Option<(IpAddr, Option<u32>)>>,
}

impl<'a> Env<'a> {
    pub fn new(geoip: &'a GeoIp, asn: &'a GeoIp, rule_sets: Option<&'a RuleSetStore>) -> Self {
        Self {
            geoip,
            asn,
            rule_sets,
            country_cache: RefCell::new(None),
            asn_cache: RefCell::new(None),
        }
    }

    pub fn matches_geoip(&self, code: &str, ip: IpAddr) -> bool {
        if code == "LAN" {
            return is_lan(ip);
        }
        let mut cache = self.country_cache.borrow_mut();
        if !cache.as_ref().is_some_and(|(k, _)| *k == ip) {
            *cache = Some((ip, self.geoip.country(ip)));
        }
        cache
            .as_ref()
            .and_then(|(_, c)| c.as_deref())
            .is_some_and(|c| c == code)
    }

    pub fn matches_any_geoip<'b>(
        &self,
        codes: impl IntoIterator<Item = &'b str>,
        ip: IpAddr,
    ) -> bool {
        codes.into_iter().any(|code| self.matches_geoip(code, ip))
    }

    pub fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
        let mut cache = self.asn_cache.borrow_mut();
        if !cache.as_ref().is_some_and(|(k, _)| *k == ip) {
            *cache = Some((ip, self.asn.asn(ip)));
        }
        cache.as_ref().and_then(|(_, n)| *n)
    }
}

#[derive(Debug)]
pub(crate) enum Matcher {
    Domain(String),
    DomainSuffix(String),
    /// 编译期归并的连续同策略 `DOMAIN` / `DOMAIN-SUFFIX` 规则集合（二分查找，省堆内存与线性扫描）。
    DomainGroup(Box<crate::sets::DomainSet>),
    DomainKeyword(String),
    DomainWildcard(String),
    DomainRegex(Option<CompactRegex>),
    IpCidr(IpCidr),
    /// 编译期归并的连续同策略同 `no-resolve` `IP-CIDR` / `IP-CIDR6` 规则集合。
    IpGroup(Box<crate::sets::IpSet>),
    GeoIp(String),
    IpAsn(u32),
    DstPort(Vec<PortRange>),
    Network(NetworkKind),
    Protocol(ProtocolKind),
    UserAgent(String),
    UrlRegex(Option<CompactRegex>),
    RuleSet(usize),
    Logic(LogicOp, Vec<(Matcher, bool)>),
    Src(Box<Matcher>),
    ProcessName(String),
    Final,
}

impl Matcher {
    pub fn compile(kind: &RuleKind) -> Matcher {
        match kind {
            RuleKind::Domain(d) => Matcher::Domain(d.clone()),
            RuleKind::DomainSuffix(d) => Matcher::DomainSuffix(d.clone()),
            RuleKind::DomainKeyword(k) => Matcher::DomainKeyword(k.clone()),
            RuleKind::DomainWildcard(w) => Matcher::DomainWildcard(w.clone()),
            RuleKind::DomainRegex(r) => Matcher::DomainRegex(compile_regex(r).ok()),
            RuleKind::IpCidr(c) => Matcher::IpCidr(*c),
            RuleKind::GeoIp(c) => Matcher::GeoIp(c.clone()),
            RuleKind::IpAsn(n) => Matcher::IpAsn(*n),
            RuleKind::DstPort(p) => Matcher::DstPort(p.clone()),
            RuleKind::Network(n) => Matcher::Network(*n),
            RuleKind::Protocol(p) => Matcher::Protocol(*p),
            RuleKind::UserAgent(u) => Matcher::UserAgent(u.clone()),
            RuleKind::UrlRegex(r) => Matcher::UrlRegex(compile_regex(r).ok()),
            RuleKind::RuleSet(i) => Matcher::RuleSet(*i),
            RuleKind::Logic(op, subs) => Matcher::Logic(
                *op,
                subs.iter()
                    .map(|s| (Matcher::compile(&s.kind), s.no_resolve))
                    .collect(),
            ),
            RuleKind::Src(k) => Matcher::Src(Box::new(Matcher::compile(k))),
            RuleKind::ProcessName(name) => Matcher::ProcessName(name.clone()),
            RuleKind::Final => Matcher::Final,
        }
    }

    /// 按目的 IP 匹配的规则（Fake-IP 下 `no-resolve` 时直接不命中）。
    pub fn is_ip(&self) -> bool {
        matches!(
            self,
            Matcher::IpCidr(_)
                | Matcher::IpGroup(_)
                | Matcher::GeoIp(_)
                | Matcher::IpAsn(_)
                | Matcher::RuleSet(_)
        )
    }

    /// Fake-IP Flow 匹配本条前是否需要真实解析目的地址。源地址规则不需要。
    pub fn needs_ip(&self, no_resolve: bool, rule_sets: Option<&RuleSetStore>) -> bool {
        if no_resolve {
            return false;
        }
        match self {
            Matcher::IpCidr(_) | Matcher::IpGroup(_) | Matcher::GeoIp(_) | Matcher::IpAsn(_) => true,
            Matcher::RuleSet(i) => rule_sets
                .and_then(|s| s.slot(*i))
                .and_then(|s| s.get())
                .is_some_and(|set| set.needs_ip()),
            Matcher::Logic(_, subs) => subs
                .iter()
                .any(|(m, nr)| m.needs_ip(*nr || no_resolve, rule_sets)),
            _ => false,
        }
    }

    /// `dst` 是参与匹配的地址：通常是目的地址，`Src` 内为源地址。
    /// `fake` 为 Fake-IP Flow 且 `dst` 是目的地址时为真，此时带 `no-resolve` 的 IP 类规则不命中。
    pub fn eval(
        &self,
        env: &Env,
        ctx: &FlowContext,
        dst: SocketAddr,
        no_resolve: bool,
        fake: bool,
    ) -> bool {
        // 规则集可能同时含域名与 IP 条目：no-resolve 只关掉其中的 IP 部分，见下面的 RuleSet 分支。
        if fake && no_resolve && self.is_ip() && !matches!(self, Matcher::RuleSet(_)) {
            return false;
        }
        let domain = ctx.domain.as_deref();
        match self {
            Matcher::Domain(d) => domain == Some(d.as_str()),
            Matcher::DomainSuffix(s) => domain.is_some_and(|d| suffix_match(d, s)),
            Matcher::DomainGroup(set) => domain.is_some_and(|d| set.contains(d)),
            Matcher::DomainKeyword(k) => domain.is_some_and(|d| d.contains(k.as_str())),
            Matcher::DomainWildcard(w) => domain.is_some_and(|d| glob_match(w, d)),
            Matcher::DomainRegex(r) => {
                domain.is_some_and(|d| r.as_ref().is_some_and(|r| r.is_match(d)))
            }
            // 未指定地址（0.0.0.0 / :: / ::ffff:0.0.0.0）表示「还不知道 IP」，IP 类规则不应据此命中。
            Matcher::IpCidr(c) => !is_unspecified_ip(dst.ip()) && c.contains(dst.ip()),
            Matcher::IpGroup(set) => !is_unspecified_ip(dst.ip()) && set.contains(dst.ip()),
            Matcher::GeoIp(code) => {
                !is_unspecified_ip(dst.ip()) && env.matches_geoip(code, dst.ip())
            }
            Matcher::IpAsn(n) => {
                !is_unspecified_ip(dst.ip()) && env.lookup_asn(dst.ip()) == Some(*n)
            }
            Matcher::DstPort(ports) => ports.iter().any(|p| p.contains(dst.port())),
            Matcher::Network(n) => matches!(
                (n, ctx.network),
                (NetworkKind::Tcp, Network::Tcp) | (NetworkKind::Udp, Network::Udp)
            ),
            Matcher::Protocol(p) => match p {
                ProtocolKind::Tcp => ctx.network == Network::Tcp,
                ProtocolKind::Udp => ctx.network == Network::Udp,
                ProtocolKind::Http => ctx.network == Network::Tcp && ctx.http.is_some(),
                ProtocolKind::Https => ctx.network == Network::Tcp && ctx.is_tls,
                ProtocolKind::Quic => ctx.network == Network::Udp && ctx.is_quic,
            },
            Matcher::UserAgent(p) => ctx
                .http
                .as_ref()
                .and_then(|h| h.user_agent.as_deref())
                .is_some_and(|ua| glob_match(p, ua)),
            Matcher::UrlRegex(r) => ctx
                .http
                .as_ref()
                .is_some_and(|h| r.as_ref().is_some_and(|r| r.is_match(&h.url))),
            Matcher::ProcessName(name) => ctx.package.as_deref() == Some(name.as_str()),
            Matcher::RuleSet(i) => env
                .rule_sets
                .and_then(|s| s.slot(*i))
                .and_then(|s| s.get())
                .is_some_and(|set| set.matches_at(ctx, dst, env, fake, no_resolve)),
            Matcher::Logic(op, subs) => {
                let mut each = subs
                    .iter()
                    .map(|(m, nr)| m.eval(env, ctx, dst, *nr || no_resolve, fake));
                match op {
                    LogicOp::And => each.all(|x| x),
                    LogicOp::Or => each.any(|x| x),
                    LogicOp::Not => !each.next().unwrap_or(false),
                }
            }
            Matcher::Src(m) => m.eval(env, ctx, ctx.source, false, false),
            Matcher::Final => true,
        }
    }

    /// 收集匹配器引用的规则集槽位下标。
    pub(crate) fn collect_rule_sets(&self, out: &mut Vec<usize>) {
        match self {
            Matcher::RuleSet(i) => out.push(*i),
            Matcher::Logic(_, subs) => {
                for (m, _) in subs {
                    m.collect_rule_sets(out);
                }
            }
            Matcher::Src(m) => m.collect_rule_sets(out),
            _ => {}
        }
    }

    /// 匹配结果取决于首包的网络位掩码（`PAYLOAD_TCP` / `PAYLOAD_UDP`）。
    pub fn payload_mask(&self, rule_sets: Option<&RuleSetStore>) -> u8 {
        match self {
            Matcher::Protocol(ProtocolKind::Http | ProtocolKind::Https)
            | Matcher::UserAgent(_)
            | Matcher::UrlRegex(_) => PAYLOAD_TCP,
            Matcher::Protocol(ProtocolKind::Quic) => PAYLOAD_UDP,
            Matcher::Logic(_, subs) => subs
                .iter()
                .fold(0, |acc, (m, _)| acc | m.payload_mask(rule_sets)),
            Matcher::Src(m) => m.payload_mask(rule_sets),
            Matcher::RuleSet(i) => rule_sets
                .and_then(|s| s.slot(*i))
                .map_or(0, |slot| slot.payload_mask()),
            _ => 0,
        }
    }

    /// 匹配结果是否取决于 Android 应用包名（`PROCESS-NAME`）。
    pub fn needs_package(&self, rule_sets: Option<&RuleSetStore>) -> bool {
        match self {
            Matcher::ProcessName(_) => true,
            Matcher::Logic(_, subs) => subs.iter().any(|(m, _)| m.needs_package(rule_sets)),
            Matcher::Src(m) => m.needs_package(rule_sets),
            Matcher::RuleSet(i) => rule_sets
                .and_then(|s| s.slot(*i))
                .is_some_and(|slot| slot.needs_package()),
            _ => false,
        }
    }

    /// 是否需要 GEOIP / ASN 数据库（`GEOIP,LAN` 除外）。
    pub fn uses_geo_db(&self) -> bool {
        match self {
            Matcher::GeoIp(c) => c != "LAN",
            Matcher::IpAsn(_) => true,
            Matcher::Logic(_, subs) => subs.iter().any(|(m, _)| m.uses_geo_db()),
            Matcher::Src(m) => m.uses_geo_db(),
            _ => false,
        }
    }
}
