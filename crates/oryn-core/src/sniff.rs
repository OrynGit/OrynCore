//! 在路由之前嗅探域名（`sniffer` 配置）。

use std::net::SocketAddr;
use std::time::Duration;

use oryn_config::SnifferSpec;
use oryn_netstack::LwipTcpStream;
use oryn_router::{DomainSource, FlowContext, HttpRequestInfo};
use oryn_sniff::{sniff_http, sniff_tls, Head, QuicSniffer, Sniff};
use tokio::io::AsyncBufReadExt;

/// 等待首包的最长时间（收紧至 150ms，减少非 HTTP/TLS 连接的嗅探尾延迟）。
pub const SNIFF_TIMEOUT: Duration = Duration::from_millis(150);

/// 已知服务端先发协议端口（SSH / SMTP / POP3 / IMAP / MySQL / PostgreSQL / Redis）：
/// 客户端在收到服务端 banner 前不会发首包，跳过嗅探可直降 150-300 ms 建连延迟。
fn is_server_first_port(port: u16) -> bool {
    matches!(
        port,
        22 | 25 | 110 | 143 | 465 | 587 | 993 | 995 | 3306 | 5432 | 6379
    )
}
/// 嗅探最多读取的字节数。
pub const SNIFF_MAX: usize = 16 * 1024;
/// QUIC 嗅探最多缓存的数据报个数。
pub const SNIFF_MAX_DATAGRAMS: usize = 8;

pub fn looks_like_http(first: &[u8]) -> bool {
    first.starts_with(b"GET ")
        || first.starts_with(b"POST ")
        || first.starts_with(b"PUT ")
        || first.starts_with(b"PATCH ")
        || first.starts_with(b"DELETE ")
        || first.starts_with(b"HEAD ")
        || first.starts_with(b"OPTIONS ")
}

/// 嗅探结果：域名，以及是否用它改写连接目标。
pub struct Sniffed {
    pub domain: String,
    pub override_destination: bool,
}

/// 是否需要对该连接嗅探（不看端口）。
fn eligible(spec: &SnifferSpec, flow: &FlowContext) -> bool {
    if !spec.enable {
        return false;
    }
    if spec.skip_src.iter().any(|c| c.contains(flow.source.ip()))
        || spec
            .skip_dst
            .iter()
            .any(|c| c.contains(flow.destination.ip()))
    {
        return false;
    }
    match flow.domain.as_deref() {
        Some(d) if flow.domain_source == DomainSource::DnsMapping => {
            spec.force_dns_mapping || spec.force_domain.iter().any(|p| p.matches(d))
        }
        Some(_) => true,
        None => spec.parse_pure_ip,
    }
}

fn accept(spec: &SnifferSpec, domain: String, override_destination: bool) -> Option<Sniffed> {
    if spec.skip_domain.iter().any(|p| p.matches(&domain)) {
        return None;
    }
    Some(Sniffed {
        domain,
        override_destination,
    })
}

/// 在截止时间前从 `LwipTcpStream` 借用缓冲零分配读取一次数据追加到 `dst`（至多到 `max_len` 字节）。
/// 返回 `Ok(0)` 表示 EOF 或 I/O 错误，`Ok(n)` 表示读到 `n` 字节，`Err(())` 表示超时。
pub(crate) async fn read_once_into(
    stream: &mut LwipTcpStream,
    dst: &mut Vec<u8>,
    deadline: tokio::time::Instant,
    max_len: usize,
) -> Result<usize, ()> {
    let cap = max_len.saturating_sub(dst.len());
    if cap == 0 {
        return Ok(0);
    }
    match tokio::time::timeout_at(deadline, stream.fill_buf()).await {
        Ok(Ok(slice)) if !slice.is_empty() => {
            let take = slice.len().min(cap);
            dst.extend_from_slice(&slice[..take]);
            stream.consume(take);
            Ok(take)
        }
        Ok(_) => Ok(0),
        Err(_) => Err(()),
    }
}

async fn sniff_tcp_loop(
    stream: &mut LwipTcpStream,
    tls: bool,
    http: bool,
) -> (Option<(String, bool)>, Vec<u8>) {
    let deadline = tokio::time::Instant::now() + SNIFF_TIMEOUT;
    let mut buf = Vec::new();
    loop {
        match read_once_into(stream, &mut buf, deadline, SNIFF_MAX).await {
            Ok(n) if n > 0 => {}
            _ => return (None, buf),
        }
        let mut need_more = false;
        for (is_tls, enabled) in [(true, tls), (false, http)] {
            if !enabled {
                continue;
            }
            let result = if is_tls { sniff_tls(&buf) } else { sniff_http(&buf) };
            match result {
                Sniff::Found(domain) => return (Some((domain, is_tls)), buf),
                Sniff::NeedMore => need_more = true,
                Sniff::NotMatch => {}
            }
        }
        if !need_more || buf.len() >= SNIFF_MAX {
            return (None, buf);
        }
    }
}

/// TCP：读取首批数据尝试解析 TLS SNI 或 HTTP Host。已读取的数据通过返回值交回，必须原样转发。
pub async fn sniff_tcp(
    stream: &mut LwipTcpStream,
    spec: &SnifferSpec,
    flow: &FlowContext,
) -> (Option<Sniffed>, Vec<u8>) {
    let port = flow.destination.port();
    if is_server_first_port(port) {
        return (None, Vec::new());
    }
    let (tls, http) = (spec.tls.applies(port), spec.http.applies(port));
    if !(tls || http) || !eligible(spec, flow) {
        return (None, Vec::new());
    }
    let (found, buf) = sniff_tcp_loop(stream, tls, http).await;
    let sniffed = found.and_then(|(domain, is_tls)| {
        let over = if is_tls {
            spec.tls.override_destination
        } else {
            spec.http.override_destination
        };
        accept(spec, domain, over)
    });
    (sniffed, buf)
}

/// Fake-IP 映射缺失时恢复域名。不看嗅探开关：系统 DNS 缓存可能还拿着旧地址。
pub async fn recover_tcp_domain(stream: &mut LwipTcpStream) -> (Option<String>, Vec<u8>) {
    let (found, buf) = sniff_tcp_loop(stream, true, true).await;
    (found.map(|(domain, _)| domain), buf)
}

/// 规则要看首包时（`Router::needs_payload`）补读首批数据并填入 Flow：TLS 记录头即可判断，
/// 明文 HTTP 读到请求头结束。读到的数据追加到 `first`，必须原样转发。
pub async fn read_payload(stream: &mut LwipTcpStream, first: &mut Vec<u8>, flow: &mut FlowContext) {
    let deadline = tokio::time::Instant::now() + SNIFF_TIMEOUT;
    let mut last = false;
    loop {
        if !first.is_empty() && first[0] == 22 {
            flow.is_tls = true;
            return;
        }
        match oryn_sniff::http_head(first, last || first.len() >= SNIFF_MAX) {
            Head::Found(head) => {
                flow.http = Some(http_info(head, flow));
                return;
            }
            Head::NotHttp => return,
            Head::NeedMore if last => return,
            Head::NeedMore => {}
        }
        match read_once_into(stream, first, deadline, SNIFF_MAX).await {
            Ok(n) if n > 0 => {}
            _ => last = true,
        }
    }
}

/// `URL-REGEX` 匹配的完整地址：代理式目标原样，否则 `http://` + Host（缺省用域名或目的地址）+ 路径。
fn http_info(head: oryn_sniff::HttpHead, flow: &FlowContext) -> HttpRequestInfo {
    let url = if head.target.starts_with("http://") || head.target.starts_with("https://") {
        head.target
    } else {
        let port = flow.destination.port();
        let host = head.host.unwrap_or_else(|| {
            let name = flow
                .domain
                .clone()
                .unwrap_or_else(|| match flow.destination.ip() {
                    std::net::IpAddr::V6(ip) => format!("[{ip}]"),
                    ip => ip.to_string(),
                });
            if port == 80 {
                name
            } else {
                format!("{name}:{port}")
            }
        });
        format!("http://{host}{}", head.target)
    };
    HttpRequestInfo {
        url,
        user_agent: head.user_agent,
    }
}

/// UDP：是否需要对该会话做 QUIC 嗅探。
pub fn quic_applies(spec: &SnifferSpec, flow: &FlowContext) -> bool {
    spec.quic.applies(flow.destination.port()) && eligible(spec, flow)
}

/// 嗅探结果套用 `sniffer.skip_domain` 与 QUIC `override-destination`。
pub fn accept_quic(spec: &SnifferSpec, domain: String) -> Option<Sniffed> {
    accept(spec, domain, spec.quic.override_destination)
}

/// UDP：输入会话的首批数据报，直到解析出 SNI、确定不是 QUIC 或达到上限。
pub struct QuicProbe {
    sniffer: QuicSniffer,
    pub datagrams: Vec<Vec<u8>>,
}

impl QuicProbe {
    pub fn new() -> Self {
        QuicProbe {
            sniffer: QuicSniffer::new(),
            datagrams: Vec::new(),
        }
    }

    /// 不套用嗅探配置，只从 QUIC Initial 里取 SNI。
    pub fn push_any(&mut self, payload: Vec<u8>) -> Option<Option<String>> {
        let result = self.sniffer.push(&payload);
        self.datagrams.push(payload);
        match result {
            Sniff::Found(domain) => Some(Some(domain)),
            Sniff::NotMatch => Some(None),
            Sniff::NeedMore if self.datagrams.len() >= SNIFF_MAX_DATAGRAMS => Some(None),
            Sniff::NeedMore => None,
        }
    }

    #[cfg(test)]
    pub fn push(&mut self, spec: &SnifferSpec, payload: Vec<u8>) -> Option<Option<Sniffed>> {
        self.push_any(payload)
            .map(|domain| domain.and_then(|d| accept_quic(spec, d)))
    }
}

impl Default for QuicProbe {
    fn default() -> Self {
        Self::new()
    }
}

/// 日志中展示的目标。
pub fn label(flow: &FlowContext, destination: SocketAddr) -> String {
    match &flow.domain {
        Some(d) => format!("{d} ({destination})"),
        None => destination.to_string(),
    }
}

#[cfg(test)]
mod payload_tests {
    use super::*;
    use oryn_router::Network;

    #[test]
    fn http_url_from_host_or_destination() {
        let mut flow = FlowContext::new(
            1,
            Network::Tcp,
            "10.0.0.2:5000".parse().unwrap(),
            "119.29.29.90:8080".parse().unwrap(),
        );
        let head = |host: Option<&str>| oryn_sniff::HttpHead {
            target: "/d?dn=a".into(),
            host: host.map(Into::into),
            user_agent: None,
        };
        assert_eq!(
            http_info(head(Some("a.test")), &flow).url,
            "http://a.test/d?dn=a"
        );
        assert_eq!(
            http_info(head(None), &flow).url,
            "http://119.29.29.90:8080/d?dn=a"
        );
        flow.set_domain("b.test".into(), DomainSource::FakeIp);
        assert_eq!(
            http_info(head(None), &flow).url,
            "http://b.test:8080/d?dn=a"
        );
    }
}
