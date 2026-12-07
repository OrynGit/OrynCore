use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// 连接目标：IP 地址或域名，均带端口。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    /// 由主机字符串和端口构造；能解析为 IP 时优先使用 IP。
    pub fn from_host(host: &str, port: u16) -> Self {
        let trimmed = host.trim_start_matches('[').trim_end_matches(']');
        match trimmed.parse::<IpAddr>() {
            Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
            Err(_) => TargetAddr::Domain(host.to_ascii_lowercase(), port),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            TargetAddr::Ip(a) => a.port(),
            TargetAddr::Domain(_, p) => *p,
        }
    }
}

impl From<SocketAddr> for TargetAddr {
    fn from(a: SocketAddr) -> Self {
        TargetAddr::Ip(a)
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TargetAddr::Ip(a) => write!(f, "{a}"),
            TargetAddr::Domain(d, p) => write!(f, "{d}:{p}"),
        }
    }
}

/// 拆分 `host:port` / `[ipv6]:port`；缺省端口时使用 `default_port`。
/// 端口必须非 0，裸 IPv6（多个 `:` 且无括号）不会误拆最后一个 `:`。
pub(crate) fn split_host_port(s: &str, default_port: Option<u16>) -> Option<(&str, u16)> {
    let s = s.trim();
    if let Some(inner) = s.strip_prefix('[') {
        let (h, tail) = inner.split_once(']')?;
        if h.is_empty() {
            return None;
        }
        if let Some(p) = tail.strip_prefix(':') {
            let port = p.parse::<u16>().ok().filter(|&p| p != 0)?;
            Some((h, port))
        } else if tail.is_empty() {
            default_port.map(|p| (h, p))
        } else {
            None
        }
    } else if let Some((h, p)) = s.rsplit_once(':') {
        if !h.contains(':') {
            if h.is_empty() {
                return None;
            }
            let port = p.parse::<u16>().ok().filter(|&p| p != 0)?;
            Some((h, port))
        } else {
            default_port.map(|p| (s, p))
        }
    } else if s.is_empty() {
        None
    } else {
        default_port.map(|p| (s, p))
    }
}

/// 拆分带可选端口的主机列表项（允许 `:0` 表示任意端口）；无显式端口或裸 IPv6 返回 `None`。
pub(crate) fn split_host_port_allow_zero(s: &str) -> Option<(&str, u16)> {
    if let Some(inner) = s.strip_prefix('[') {
        let (h, tail) = inner.split_once(']')?;
        if h.is_empty() {
            return None;
        }
        let port = tail.strip_prefix(':')?.parse::<u16>().ok()?;
        Some((h, port))
    } else {
        let (h, raw) = s.rsplit_once(':')?;
        if h.is_empty() || h.contains(':') {
            return None;
        }
        Some((h, raw.parse::<u16>().ok()?))
    }
}
