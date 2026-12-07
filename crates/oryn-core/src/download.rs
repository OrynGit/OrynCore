//! 远程资源（代理集合、规则集、GeoIP / ASN 数据库、模块与测速）的出站选择与路由连接器。

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use oryn_config::{ProviderVia, TargetAddr};
use oryn_dns::{DnsEngine, Routing};
use oryn_http::{fetch, Connector, Options, OutboundConnector, Request, Response};
use oryn_outbound::{resolve, BoxStream, PickMeta, Resolved};
use oryn_router::{DomainSource, FlowContext, Network, RouteDecision};

use crate::context::RuntimeState;

/// 按当前分流规则为目标主机做出路由决策；目标为 IP 字面量时直接填地址，否则在规则需要 IP 时解析域名。
pub(crate) async fn route_by_rules(
    routing: &Routing,
    dns: Option<&DnsEngine>,
    host: &str,
    port: u16,
) -> (RouteDecision, TargetAddr) {
    let literal_ip = host.parse::<IpAddr>().ok();
    let dest = match literal_ip {
        Some(ip) => SocketAddr::new(ip, port),
        None => SocketAddr::from(([0, 0, 0, 0], port)),
    };
    let mut flow = FlowContext::new(0, Network::Tcp, SocketAddr::from(([127, 0, 0, 1], 0)), dest);
    if literal_ip.is_none() {
        flow.set_domain(host.into(), DomainSource::Sniffed);
        if routing.router.needs_ip_resolution(&flow) {
            if let Some(dns) = dns {
                if let Ok(Ok(ips)) =
                    tokio::time::timeout(Duration::from_secs(5), dns.resolve_direct_target(host))
                        .await
                {
                    if let Some(ip) = ips.first() {
                        flow.destination.set_ip(*ip);
                    }
                }
            }
        }
    }
    (routing.router.route(&flow), TargetAddr::from_host(host, port))
}

/// 按名称显式解析目标出站（iperf、network_test、selftest 共用）。
pub(crate) fn resolve_explicit_outbound(
    state: &RuntimeState,
    outbound_name: &str,
    target: &TargetAddr,
    reject_err: &str,
) -> Result<(usize, Resolved), String> {
    let index = state
        .config
        .outbound_index(outbound_name)
        .ok_or_else(|| format!("unknown outbound `{outbound_name}`"))?;
    let mut flow = FlowContext::new(
        0,
        Network::Tcp,
        SocketAddr::from(([0, 0, 0, 0], 0)),
        SocketAddr::from(([0, 0, 0, 0], target.port())),
    );
    let unavailable = || "selected outbound is unavailable".to_string();
    let decision = state
        .router()
        .route_explicit(&mut flow, index)
        .ok_or_else(unavailable)?;
    let start = state
        .routing
        .outbounds
        .get(decision.outbound)
        .ok_or_else(unavailable)?;
    let meta = PickMeta {
        source: None,
        target,
        network: Network::Tcp,
    };
    let resolved = resolve(start, &meta).ok_or_else(|| reject_err.to_string())?;
    if resolved.leaf.is_reject() {
        return Err(reject_err.to_string());
    }
    Ok((index, resolved))
}

/// 遵循分流规则的连接方式：每次连接（含重定向）都按目标域名走一遍 Router，与普通流量一致。
pub(crate) struct RulesConnector {
    routing: Arc<Routing>,
    dns: Option<Arc<DnsEngine>>,
    direct_index: Option<usize>,
    any_connect: AtomicBool,
    only_direct: AtomicBool,
    reject_label: Option<&'static str>,
}

impl RulesConnector {
    pub(crate) fn with_dns(routing: Arc<Routing>, dns: Arc<DnsEngine>) -> Self {
        Self {
            routing,
            dns: Some(dns),
            direct_index: None,
            any_connect: AtomicBool::new(false),
            only_direct: AtomicBool::new(true),
            reject_label: None,
        }
    }

    #[cfg_attr(not(feature = "inspection"), allow(dead_code))]
    pub(crate) fn with_reject_label(mut self, label: &'static str) -> Self {
        self.reject_label = Some(label);
        self
    }

    fn for_fallback(routing: Arc<Routing>, dns: Option<Arc<DnsEngine>>, direct: usize) -> Self {
        Self {
            routing,
            dns,
            direct_index: Some(direct),
            any_connect: AtomicBool::new(false),
            only_direct: AtomicBool::new(true),
            reject_label: None,
        }
    }

    /// 如果整个请求没有经过任何非直连出站（或尚未发起连接就在本地报错），无需再重复试一次 DIRECT。
    fn skip_direct_retry(&self) -> bool {
        !self.any_connect.load(Ordering::Relaxed) || self.only_direct.load(Ordering::Relaxed)
    }
}

#[async_trait::async_trait]
impl Connector for RulesConnector {
    async fn connect(&self, host: &str, port: u16) -> io::Result<BoxStream> {
        self.any_connect.store(true, Ordering::Relaxed);
        let (route, target) =
            route_by_rules(&self.routing, self.dns.as_deref(), host, port).await;
        let meta = PickMeta {
            source: None,
            target: &target,
            network: Network::Tcp,
        };
        let resolved = resolve(&self.routing.outbounds[route.outbound], &meta).ok_or_else(|| {
            self.only_direct.store(false, Ordering::Relaxed);
            let msg = match self.reject_label {
                Some(label) => {
                    let rule_text = self.routing.router.rule_text(route.rule);
                    format!("{label} route rejected ({host}:{port}, {rule_text})")
                }
                None => "rejected by the routing rules".to_string(),
            };
            io::Error::new(io::ErrorKind::ConnectionRefused, msg)
        })?;
        let is_direct = self.direct_index.is_some_and(|d| {
            route.outbound == d || resolved.leaf.tag() == self.routing.outbounds[d].tag()
        });
        if !is_direct {
            self.only_direct.store(false, Ordering::Relaxed);
        }
        if let Some(label) = self.reject_label {
            if resolved.leaf.is_reject() {
                let rule_text = self.routing.router.rule_text(route.rule);
                let chain = resolved.chain.join(" → ");
                log::warn!("{label} {host}:{port} rejected by rule ({rule_text} → {chain})");
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("rejected by rule ({rule_text} → {chain})"),
                ));
            }
        }
        resolved.leaf.connect_tcp(&target).await
    }
}

fn is_ok_status(resp: &Response) -> bool {
    resp.is_success() || resp.status == 304
}

enum FetchKind<'a, F> {
    Memory(F),
    File { url: &'a str, path: &'a Path },
}

async fn run_fetch<'a, F>(
    connector: &dyn Connector,
    kind: &FetchKind<'a, F>,
    opts: &Options,
) -> io::Result<Response>
where
    F: Fn() -> Request<'a>,
{
    match kind {
        FetchKind::Memory(request) => fetch(connector, request(), opts).await,
        FetchKind::File { url, path } => fetch_file(connector, url, opts, path).await,
    }
}

async fn run_via<'a, F>(
    routing: &Arc<Routing>,
    dns: Option<&Arc<DnsEngine>>,
    direct: usize,
    via: ProviderVia,
    kind: FetchKind<'a, F>,
    opts: &Options,
) -> io::Result<Response>
where
    F: Fn() -> Request<'a>,
{
    match via {
        ProviderVia::Outbound(i) => {
            run_fetch(&OutboundConnector(routing.outbounds[i].clone()), &kind, opts).await
        }
        ProviderVia::Rules => {
            // 直连模式没有代理链可试。少走一遍相同的 DIRECT，避免一次更新占用两个超时。
            if routing.router.mode() == oryn_config::Mode::Direct {
                return run_fetch(
                    &OutboundConnector(routing.outbounds[direct].clone()),
                    &kind,
                    opts,
                )
                .await;
            }
            let connector = RulesConnector::for_fallback(routing.clone(), dns.cloned(), direct);
            let routed = run_fetch(&connector, &kind, opts).await;
            match routed {
                Ok(r) if is_ok_status(&r) => Ok(r),
                other if connector.skip_direct_retry() => other,
                other => {
                    let direct_conn = OutboundConnector(routing.outbounds[direct].clone());
                    match run_fetch(&direct_conn, &kind, opts).await {
                        Ok(r) if is_ok_status(&r) => Ok(r),
                        // 两条路径均非成功时，保留规则路径的 HTTP 响应（如 404）。
                        Ok(_) if other.is_ok() => other,
                        Ok(r) => Ok(r),
                        Err(_) => other,
                    }
                }
            }
        }
    }
}

/// 按 `via` 下载：指定出站时只用它；遵循分流规则时，规则指向的非直连出站连不上或返回非 2xx/304
/// （例如指向还没有节点的策略组）再直连试一次，两次都失败时返回规则路径的结果。
pub async fn fetch_via<'a>(
    routing: &Arc<Routing>,
    dns: Option<&Arc<DnsEngine>>,
    direct: usize,
    via: ProviderVia,
    request: impl Fn() -> Request<'a>,
    opts: &Options,
) -> io::Result<Response> {
    run_via(routing, dns, direct, via, FetchKind::Memory(request), opts).await
}

/// 数据库 GET 的文件版本：每次尝试重新截断临时文件，不能将重试正文接到失败的半文件后。
/// 仅最终 200 正文写入文件；重定向与非 200 由 HTTP 层处理且不写 sink。
/// 同步文件写每次最多 16 KiB，不派生脱离生命周期的文件任务，取消后可立即删除临时文件。
pub async fn get_via_file<'a>(
    routing: &Arc<Routing>,
    dns: Option<&Arc<DnsEngine>>,
    direct: usize,
    via: ProviderVia,
    url: &'a str,
    opts: &Options,
    path: &'a Path,
) -> io::Result<Response> {
    run_via::<fn() -> Request<'a>>(
        routing,
        dns,
        direct,
        via,
        FetchKind::File { url, path },
        opts,
    )
    .await
}

async fn fetch_file(
    connector: &dyn Connector,
    url: &str,
    opts: &Options,
    path: &Path,
) -> io::Result<Response> {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    let mut sink = FileSink(file);
    let (response, _) = oryn_http::fetch_to_writer(
        connector,
        Request {
            method: "GET",
            url,
            headers: &[],
            body: &[],
        },
        opts,
        &mut sink,
    )
    .await?;
    Ok(response)
}

struct FileSink(std::fs::File);
impl tokio::io::AsyncWrite for FileSink {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        use std::io::Write;
        std::task::Poll::Ready(self.0.write(&data[..data.len().min(16 * 1024)]))
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::io::Write;
        std::task::Poll::Ready(self.0.flush())
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

/// GET 版本的 [`fetch_via`]。
pub async fn get_via(
    routing: &Arc<Routing>,
    dns: Option<&Arc<DnsEngine>>,
    direct: usize,
    via: ProviderVia,
    url: &str,
    opts: &Options,
) -> io::Result<Response> {
    let request = || Request {
        method: "GET",
        url,
        headers: &[],
        body: &[],
    };
    fetch_via(routing, dns, direct, via, request, opts).await
}
