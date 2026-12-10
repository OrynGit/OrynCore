//! TCP Flow：`Flow → 嗅探 → Router → 策略组 → Outbound → relay`。

use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use log::{debug, info, warn};
use oryn_config::TargetAddr;
use oryn_netstack::LwipTcpStream;
use oryn_outbound::{resolve, PickMeta};
use oryn_router::{DomainSource, FlowContext, Network, RouteStep};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::context::EngineCtx;
use crate::{relay, sniff};

/// DNS over TCP 连接的空闲超时。
const DNS_TCP_IDLE: Duration = Duration::from_secs(30);

/// 同步 factory：未 poll / 取消同样归还额度。
/// 额度不足时连接（lwIP 已完成握手）进入有界等待队列，等额度释放后继续；队列满或等待超时才 RST。
pub fn admit(ctx: Rc<EngineCtx>, stream: LwipTcpStream) -> Option<impl std::future::Future<Output = ()>> {
    let destination = stream.destination();
    let dns = ctx.is_dns_target(true, destination.ip(), destination.port());
    let mut tcp_permit = if dns { None } else { ctx.admission.try_tcp() };
    let dns_permit = if dns { ctx.admission.try_dns() } else { None };
    let wait_slot = if !dns && tcp_permit.is_none() { ctx.admission.try_wait_slot() } else { None };
    if tcp_permit.is_none() && dns_permit.is_none() && wait_slot.is_none() {
        stream.abort();
        return None;
    }
    Some(async move {
        if let Some(slot) = wait_slot {
            tcp_permit = ctx.admission.wait_tcp(slot).await;
            if tcp_permit.is_none() {
                stream.abort();
                return;
            }
        }
        if let Some(permit) = tcp_permit {
            permit.run(handle(ctx, stream, permit.phase())).await;
        } else {
            let _permit = dns_permit;
            let source = stream.source();
            let id = ctx.next_id();
            ctx.stats.tcp_total.fetch_add(1, Ordering::Relaxed);
            dns_over_tcp(ctx, stream, id, source).await;
        }
    })
}

async fn handle(ctx: Rc<EngineCtx>, mut stream: LwipTcpStream, phase: &crate::admission::Establishing) {
    let source = stream.source();
    let destination = stream.destination();
    let id = ctx.next_id();
    ctx.stats.tcp_total.fetch_add(1, Ordering::Relaxed);

    if destination.ip() == std::net::IpAddr::V4(crate::virtual_interface::SELF_V4) {
        self_loopback(ctx, stream, phase, id, source, destination).await;
        return;
    }
    #[cfg(any(test, feature = "perf-debug"))]
    if destination.ip() == std::net::IpAddr::V4(crate::virtual_interface::SYNTHETIC_V4) {
        synthetic_endpoint(ctx, stream, phase, id, source, destination).await;
        return;
    }
    if crate::virtual_interface::is_tunnel_subnet(destination.ip()) {
        warn!("TCP #{id} {source} → {destination} is inside the tunnel subnet; reset");
        stream.abort();
        return;
    }

    let state = ctx.state();
    let fake_ip = ctx.dns.is_fake_ip(&destination.ip());
    let mut flow = FlowContext::new(id, Network::Tcp, source, destination);
    if fake_ip {
        if let Some(domain) = ctx.dns.lookup_fake_domain(&destination.ip()) {
            flow.set_domain(domain, DomainSource::FakeIp);
        }
    } else if let Some(domain) = ctx.dns.lookup_domain(&destination.ip()) {
        flow.set_domain(domain, DomainSource::DnsMapping);
    }

    // 路由之前嗅探首包；读到的数据稍后原样转发。
    // 映射缺失时仍读首包：系统解析器会缓存 Fake-IP，TLS SNI / HTTP Host 还能把连接接回去。
    let (sniffed, mut first) = if fake_ip && flow.domain.is_some() {
        (None, Vec::new())
    } else if fake_ip {
        let (domain, bytes) = sniff::recover_tcp_domain(&mut stream).await;
        if let Some(domain) = domain {
            warn!("TCP #{id} {source} → {destination} Fake-IP mapping missing; recovered {domain}");
            ctx.dns.remember_fake_ip(&destination.ip(), &domain);
            flow.set_domain(domain, DomainSource::Sniffed);
        }
        (None, bytes)
    } else {
        sniff::sniff_tcp(&mut stream, &state.config.sniffer, &flow).await
    };
    if fake_ip && flow.domain.is_none() {
        warn!("TCP #{id} {source} → {destination} Fake-IP mapping missing; reset");
        stream.abort();
        return;
    }

    let mut override_destination = false;
    if let Some(s) = sniffed {
        flow.set_domain(s.domain, DomainSource::Sniffed);
        override_destination = s.override_destination;
    }

    // 单遍渐进求值：每条规则最多评估一次，仅在确实走到需要真实 IP / 首包 / 包名的规则时才按需获取。
    // Fake-IP 在解析出真实地址前不能作为真实 IP 参与匹配；置为未指定地址防止误命中 GEOIP,LAN。
    let mut resolved_ip = None;
    let mut need_ip = fake_ip;
    if fake_ip {
        flow.destination = SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            destination.port(),
        );
    }
    let mut has_payload = false;
    let mut has_package = false;
    let mut cursor = 0usize;
    let decision = loop {
        match state
            .router()
            .eval_from(&flow, cursor, need_ip, has_payload, has_package)
        {
            RouteStep::Decided(d) => break d,
            RouteStep::NeedIp(idx) => {
                cursor = idx;
                need_ip = false;
                if let Some(domain) = flow.domain.clone() {
                    if let Ok(ips) = ctx.dns.resolve_direct_target(&domain).await {
                        resolved_ip = ips.into_iter().next();
                    }
                }
                let route_ip = resolved_ip
                    .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
                flow.destination = SocketAddr::new(route_ip, destination.port());
            }
            RouteStep::NeedPayload(idx) => {
                cursor = idx;
                has_payload = true;
                sniff::read_payload(&mut stream, &mut first, &mut flow).await;
            }
            RouteStep::NeedPackage(idx) => {
                cursor = idx;
                has_package = true;
                flow.package =
                    crate::android_package::lookup(flow.network, flow.source, destination);
            }
        }
    };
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
            network: Network::Tcp,
        },
    );
    let Some(resolved) = resolved else {
        if log::log_enabled!(log::Level::Debug) {
            let label = sniff::label(&flow, destination);
            debug!("TCP #{id} {source} → {label} matched {rule} → rejected by group");
        }
        stream.abort();
        return;
    };
    let label = || sniff::label(&flow, destination);
    let chain = || resolved.chain.join(" → ");
    if log::log_enabled!(log::Level::Debug) {
        debug!("TCP #{id} {source} → {} matched {rule} → {}", label(), chain());
    }
    let conn = Rc::new(ctx.conns.register(&flow, resolved.chain.clone(), rule));
    if first.first() == Some(&22) {
        conn.set_protocol("tls");
    } else if sniff::looks_like_http(&first) {
        conn.set_protocol("http");
    }

    if resolved.leaf.is_reject() {
        conn.set_error("Rejected by policy");
        stream.abort();
        return;
    }

    #[cfg(feature = "inspection")]
    {
        let mut tls_host = Some(
            flow.domain
                .clone()
                .unwrap_or_else(|| destination.ip().to_string()),
        );
        let list_match = |items: &[String]| {
            items.iter().any(|s| {
                oryn_config::listed_host_matches(
                    s,
                    flow.domain.as_deref(),
                    destination.port(),
                    oryn_config::ListedPort::Connection,
                )
            })
        };
        let raw = list_match(&state.config.raw_tcp_hosts);
        let force_http = list_match(&state.config.force_http_hosts);
        let mut mitm = !raw
            && tls_host
                .as_deref()
                .is_some_and(|h| state.config.mitm.matches_with_force_http(h, destination.port(), force_http));
        let inspect = !raw
            && (mitm
                || state.config.mitm.has_port(destination.port())
                || !state.http_plan.is_empty() && matches!(destination.port(), 80 | 443 | 8080)
                || force_http);
        if inspect && first.is_empty() {
            // 已知命中 MITM 的主机多等一会儿，避免预建连接或冷启动慢发 ClientHello 在 500ms 后
            // 静默退化为原始 TCP 直通；未确认域名但处于 MITM 端口的连接等待 1.5s 读取 SNI。
            let wait = if mitm {
                Duration::from_secs(5)
            } else if state.config.mitm.has_port(destination.port()) {
                Duration::from_millis(1500)
            } else {
                Duration::from_millis(500)
            };
            let deadline = tokio::time::Instant::now() + wait;
            if let Ok(0) = sniff::read_once_into(&mut stream, &mut first, deadline, 4096).await {
                // 客户端未发送任何字节即关闭或出错，不必再拨上游。
                return;
            }
        }
        if inspect && first.first() == Some(&22) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                match oryn_sniff::sniff_tls(&first) {
                    oryn_sniff::Sniff::Found(host) => {
                        let sni_raw = raw
                            || state.config.raw_tcp_hosts.iter().any(|s| {
                                oryn_config::listed_host_matches(
                                    s,
                                    Some(host.as_str()),
                                    destination.port(),
                                    oryn_config::ListedPort::Connection,
                                )
                            });
                        let sni_force_http = force_http
                            || state.config.force_http_hosts.iter().any(|s| {
                                oryn_config::listed_host_matches(
                                    s,
                                    Some(host.as_str()),
                                    destination.port(),
                                    oryn_config::ListedPort::Connection,
                                )
                            });
                        mitm = !sni_raw
                            && state
                                .config
                                .mitm
                                .matches_with_force_http(&host, destination.port(), sni_force_http);
                        conn.set_domain_if_none(&host);
                        tls_host = Some(host);
                        break;
                    }
                    oryn_sniff::Sniff::NeedMore if first.len() < 16384 => {
                        match sniff::read_once_into(&mut stream, &mut first, deadline, 16384).await {
                            Ok(n) if n > 0 => {}
                            _ => break,
                        }
                    }
                    _ => break,
                }
            }
        }
        // 之前握手失败（证书固定 App、超时）的主机暂时直通，不再解密。
        if mitm {
            if let Some(h) = tls_host.as_deref() {
                if ctx.mitm_bypassed(h, destination.port()) {
                    if log::log_enabled!(log::Level::Debug) {
                        debug!("TCP #{id} {} MITM bypassed after an earlier handshake failure", label());
                    }
                    mitm = false;
                }
            }
        }
        // 在证书创建之前取得 inspection 额度；容量拒绝不进入 bypass。
        let clear_http = inspect && sniff::looks_like_http(&first);
        let mut inspection_permit = if clear_http || mitm && first.first() == Some(&22) {
            match ctx.http_connections.as_ref() {
                // 额度满时等一会儿（其他检查连接结束即放行），超时才 RST；等待期间仍持有 establishing 额度，受 30 秒建立期限约束
                Some(semaphore) => match tokio::time::timeout(
                    crate::admission::patience(8),
                    semaphore.clone().acquire_owned(),
                )
                .await
                {
                    Ok(Ok(permit)) => Some(permit),
                    _ => { stream.abort(); return; }
                },
                None => None,
            }
        } else { None };
        // 还没向客户端发送任何数据前取得证书配置；失败时整条连接直通，不断流。
        let mut mitm_config = None;
        if mitm && first.first() == Some(&22) {
            let host = tls_host.clone().unwrap_or_else(|| destination.ip().to_string());
            let config = state
                .mitm_ca
                .as_ref()
                .ok_or_else(|| io::Error::other("MITM enabled without a valid CA"))
                .and_then(|c| c.borrow_mut().server_config(&host, state.config.mitm.http2));
            match config {
                Ok(c) => mitm_config = Some(c),
                Err(e) => {
                    warn!("TCP #{id} {} MITM unavailable, passing through: {e}", label());
                    mitm = false;
                    inspection_permit.take();
                }
            }
        }
        if clear_http {
            conn.set_protocol("http");
        } else if inspect && first.first() == Some(&22) {
            conn.set_protocol("tls");
        }
        if clear_http || mitm && first.first() == Some(&22) {
            if mitm {
                conn.set_modified();
            }
            let host = tls_host.unwrap_or_else(|| destination.ip().to_string());
            let authority = if host.contains(':') {
                format!("[{host}]")
            } else {
                host.clone()
            };
            let scheme = if mitm { "https" } else { "http" };
            let default_port = if mitm { 443 } else { 80 };
            let origin = if destination.port() == default_port {
                format!("{scheme}://{authority}")
            } else {
                format!("{scheme}://{authority}:{}", destination.port())
            };
            let inspector = crate::http::Inspector {
                scripts: state.scripts.clone(),
                plan: state.http_plan.clone(),
                outbound: resolved.leaf.clone(),
                origin,
                original_target: Some(target),
                skip_verify: state.config.mitm.skip_server_cert_verify,
                transactions: state.http_transactions.clone(),
                upstream_establish: ctx.http_upstream_establish.clone(),
                bodies: state.http_bodies.clone(),
                max_body: state.http_plan.max_body,
            };
            let io = crate::http::FlowIo::new(first, stream, conn.clone(), ctx.stats.clone());
            let operation = async {
                if let Some(config) = mitm_config {
                    let timeout_ctx = ctx.clone();
                    let timeout_host = host.clone();
                    phase.on_timeout(move || {
                        timeout_ctx.record_mitm_handshake_failure(
                            &timeout_host,
                            destination.port(),
                            false,
                        );
                    });
                    let handshake = tokio::time::timeout(
                        Duration::from_secs(10),
                        tokio_rustls::TlsAcceptor::from(config).accept(io),
                    )
                    .await;
                    phase.clear_timeout();
                    let failure = match handshake {
                        Ok(Ok(tls)) => {
                            ctx.record_mitm_handshake_success(&host, destination.port());
                            let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                            phase.complete();
                            return inspector.serve(tls, h2).await;
                        }
                        Ok(Err(e)) => e,
                        Err(_) => io::Error::new(io::ErrorKind::TimedOut, "MITM TLS handshake timeout"),
                    };
                    let cert_rejected = is_mitm_cert_rejection(&failure);
                    let bypassed = ctx.record_mitm_handshake_failure(
                        &host,
                        destination.port(),
                        cert_rejected,
                    );
                    if bypassed {
                        // 客户端拒绝证书或连续多次握手失败：之后 10 分钟内对该主机直通，
                        // 使证书固定的 App 重试即可恢复。
                        Err(io::Error::new(
                            failure.kind(),
                            format!("{failure}; {host} passes through without MITM for 10 minutes"),
                        ))
                    } else {
                        Err(failure)
                    }
                } else {
                    phase.complete();
                    inspector.serve(io, false).await
                }
            };
            let result = tokio::select! { result = operation => result, _ = conn.cancelled() => Ok(()) };
            if let Err(e) = result {
                if e.kind() == io::ErrorKind::TimedOut {
                    if log::log_enabled!(log::Level::Debug) {
                        debug!("TCP #{id} {} HTTP inspection idle timeout: {e}", label());
                    }
                } else {
                    conn.set_error(&e);
                    warn!("TCP #{id} {} HTTP inspection: {e}", label());
                }
            }
            return;
        }
    }
    drop(state);
    let connect_started = std::time::Instant::now();
    let leaf = resolved.leaf.clone();
    let dial_target = target.clone();
    let connected = tokio::select! {
        result = crate::offload::connect_on_workers(async move { leaf.connect_tcp(&dial_target).await }) => result,
        _ = conn.cancelled() => Err(io::Error::other("closed by policy switch")),
    };
    let is_direct = resolved.leaf.kind() == "direct";
    match connected {
        Ok(remote) => {
            conn.set_actual_outbound(resolved.leaf.actual_tag());
            conn.set_connect_ms(connect_started.elapsed());
            if is_direct {
                ctx.local_ipv6.connected(destination.ip());
            }
            let mut remote = remote;
            if !first.is_empty() {
                if let Err(e) = async {
                    remote.write_all(&first).await?;
                    remote.flush().await
                }
                .await
                {
                    warn!("TCP #{id} {} via {}: {e}", label(), chain());
                    conn.set_error(&e);
                    stream.abort();
                    return;
                }
                conn.add_up(first.len() as u64);
                ctx.stats.add_up(first.len() as u64);
            }
            phase.complete();
            let started = std::time::Instant::now();
            // 加密代理出站自动开启上行卸载（释放事件循环 CPU）；DIRECT 维持仅下行卸载。
            let offload = crate::offload::Offload::new_with_up(remote, !is_direct);
            let end = relay::relay_tunnel(stream, offload, &conn, &ctx.stats).await;
            if end.abnormal {
                conn.set_error(&end.reason);
                let ms = |d: Option<u64>| d.map_or_else(|| "-".to_string(), |v| format!("{v} ms"));
                warn!(
                    "TCP #{id} {} via {} ended: {} (up {} B, down {} B, {:.1}s, connect {}, first byte {})",
                    label(),
                    chain(),
                    end.reason,
                    conn.up_bytes(),
                    conn.down_bytes(),
                    started.elapsed().as_secs_f32(),
                    ms(conn.connect_ms()),
                    ms(end.first_down.map(|d| d.as_millis() as u64)),
                );
            } else if log::log_enabled!(log::Level::Debug) {
                let ms = |d: Option<u64>| d.map_or_else(|| "-".to_string(), |v| format!("{v} ms"));
                debug!(
                    "TCP #{id} {} via {} ended: {} (up {} B, down {} B, {:.1}s, connect {}, first byte {})",
                    label(),
                    chain(),
                    end.reason,
                    conn.up_bytes(),
                    conn.down_bytes(),
                    started.elapsed().as_secs_f32(),
                    ms(conn.connect_ms()),
                    ms(end.first_down.map(|d| d.as_millis() as u64)),
                );
            }
        }
        Err(e) => {
            if is_direct {
                ctx.local_ipv6
                    .connect_failed(&ctx, destination.ip(), &e, connect_started.elapsed());
            }
            warn!("TCP #{id} {} via {} failed to connect: {e}", label(), chain());
            conn.set_error(&e);
            stream.abort();
        }
    }
    drop(conn);
}

/// 隧道内自回环：完整经过 utun → Netstack → relay，再由本机直连 `127.0.0.1`，不经规则、嗅探与出站绑定接口。
/// 用于测量隧道自身吞吐；本机任何进程本可直连回环，不扩大可达范围。
async fn self_loopback(
    ctx: Rc<EngineCtx>,
    stream: LwipTcpStream,
    phase: &crate::admission::Establishing,
    id: u64,
    source: SocketAddr,
    destination: SocketAddr,
) {
    let target = SocketAddr::from(([127, 0, 0, 1], destination.port()));
    let flow = FlowContext::new(id, Network::Tcp, source, destination);
    let conn = Rc::new(ctx.conns.register(&flow, vec!["DIRECT".into()], "LOOPBACK".into()));
    let connect_started = std::time::Instant::now();
    let connected = tokio::select! {
        result = crate::offload::connect_on_workers(async move {
            tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(target))
                .await
                .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "loopback connect timeout")))
        }) => result,
        _ = conn.cancelled() => Err(io::Error::other("closed by policy switch")),
    };
    match connected {
        Ok(remote) => {
            let _ = remote.set_nodelay(true);
            conn.set_connect_ms(connect_started.elapsed());
            phase.complete();
            let end = relay::relay_tunnel(stream, crate::offload::Offload::new(Box::new(remote)), &conn, &ctx.stats).await;
            if end.abnormal {
                conn.set_error(&end.reason);
            }
            debug!("TCP #{id} {source} → {destination} (loopback {target}) ended: {}", end.reason);
        }
        Err(e) => {
            debug!("TCP #{id} {source} → {destination} loopback to {target} failed: {e}");
            conn.set_error(&e);
            stream.abort();
        }
    }
}

async fn dns_over_tcp(ctx: Rc<EngineCtx>, mut stream: LwipTcpStream, id: u64, source: SocketAddr) {
    let result: io::Result<()> = async {
        loop {
            tokio::time::timeout(DNS_TCP_IDLE, async {
            let len = stream.read_u16().await? as usize;
            let mut query = vec![0u8; len];
            stream.read_exact(&mut query).await?;
            ctx.stats.dns_queries.fetch_add(1, Ordering::Relaxed);
            let (resp, _) = ctx.dns.handle_query(&query, source).await;
            let mut out = Vec::with_capacity(resp.len() + 2);
            out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
            out.extend_from_slice(&resp);
            stream.write_all(&out).await?;
            Ok::<_, io::Error>(())
            }).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS TCP operation timeout"))??;
        }
    }
    .await;
    if let Err(e) = result {
        info!("DNS over TCP #{id} ended: {e}");
    }
}

/// `SYNTHETIC_V4`：内存里的吞吐源 / 汇，只用来测隧道自身（见 `synthetic.rs`）。
#[cfg(any(test, feature = "perf-debug"))]
async fn synthetic_endpoint(
    ctx: Rc<EngineCtx>,
    stream: LwipTcpStream,
    phase: &crate::admission::Establishing,
    id: u64,
    source: SocketAddr,
    destination: SocketAddr,
) {
    let flow = FlowContext::new(id, Network::Tcp, source, destination);
    let conn = Rc::new(ctx.conns.register(&flow, vec!["DIRECT".into()], "SYNTHETIC".into()));
    phase.complete();
    let end = relay::relay_lwip(stream, crate::synthetic::SyntheticStream::default(), &conn, &ctx.stats).await;
    if end.abnormal {
        conn.set_error(&end.reason);
    }
    debug!("TCP #{id} {source} → {destination} (synthetic) ended: {}", end.reason);
}

/// 区分客户端显式拒绝 MITM 证书（证书固定 / CA 未信任）与普通连接取消（EOF / RST / 超时）。
#[cfg(feature = "inspection")]
fn is_mitm_cert_rejection(err: &io::Error) -> bool {
    let Some(tls_err) = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
    else {
        return false;
    };
    matches!(
        tls_err,
        rustls::Error::AlertReceived(
            rustls::AlertDescription::BadCertificate
                | rustls::AlertDescription::UnknownCA
                | rustls::AlertDescription::CertificateUnknown
                | rustls::AlertDescription::UnsupportedCertificate
                | rustls::AlertDescription::CertificateRevoked
                | rustls::AlertDescription::CertificateExpired
                | rustls::AlertDescription::AccessDenied
                | rustls::AlertDescription::BadCertificateStatusResponse
                | rustls::AlertDescription::InternalError
        )
    )
}

#[cfg(all(test, feature = "inspection"))]
mod mitm_bypass_tests {
    use super::*;

    #[tokio::test]
    async fn cert_rejection_alert_is_detected_while_eof_is_not() {
        let mut ca = oryn_mitm::CertificateAuthority::generate("Untrusted Test CA").unwrap();
        let server_cfg = ca.server_config("pin.example.test", true).unwrap();

        // 1. 客户端校验系统信任链拒绝自签 CA → 发出 UnknownCA / BadCertificate 告警。
        let (client_io, server_io) = tokio::io::duplex(16384);
        let server = tokio::spawn(async move {
            tokio_rustls::TlsAcceptor::from(server_cfg.clone())
                .accept(server_io)
                .await
        });
        let client_res = oryn_tls::connect(client_io, "pin.example.test", &[b"h2"], false).await;
        assert!(client_res.is_err(), "untrusted CA should fail client verify");
        let server_err = server.await.unwrap().unwrap_err();
        assert!(
            is_mitm_cert_rejection(&server_err),
            "expected TLS certificate rejection alert, got: {server_err:?}"
        );

        // 2. 客户端在握手完成前主动断开（Happy Eyeballs / 预建连接取消）→ EOF，不判为证书拒绝。
        let server_cfg2 = ca.server_config("race.example.test", true).unwrap();
        let (client_io2, server_io2) = tokio::io::duplex(16384);
        let server2 = tokio::spawn(async move {
            tokio_rustls::TlsAcceptor::from(server_cfg2)
                .accept(server_io2)
                .await
        });
        drop(client_io2);
        let server_err2 = server2.await.unwrap().unwrap_err();
        assert!(
            !is_mitm_cert_rejection(&server_err2),
            "EOF must not be treated as cert rejection: {server_err2:?}"
        );
    }

    #[test]
    fn non_alert_failures_require_consecutive_threshold_and_reset_on_success() {
        let _lock = crate::udp::performance_survey::STACK_LOCK.lock().unwrap();
        let config = crate::proxy_providers::compile("rules: ['MATCH,DIRECT']", None, None).unwrap();
        let ctx = EngineCtx::new(
            oryn_netstack::LwipStack::new(1500).unwrap(),
            config,
            Default::default(),
            std::sync::Arc::new(crate::stats::Stats::default()),
        );
        // 1~2 次 EOF/取消不会拉黑主机
        assert!(!ctx.record_mitm_handshake_failure("app.example.com", 443, false));
        assert!(!ctx.mitm_bypassed("app.example.com", 443));
        assert!(!ctx.record_mitm_handshake_failure("app.example.com", 443, false));
        assert!(!ctx.mitm_bypassed("app.example.com", 443));
        // 只要中间有一次成功握手，计数立即归零
        ctx.record_mitm_handshake_success("app.example.com", 443);
        assert!(!ctx.record_mitm_handshake_failure("app.example.com", 443, false));
        assert!(!ctx.record_mitm_handshake_failure("app.example.com", 443, false));
        assert!(!ctx.mitm_bypassed("app.example.com", 443));
        // 连续 3 次失败后才进入直通保护
        assert!(ctx.record_mitm_handshake_failure("app.example.com", 443, false));
        assert!(ctx.mitm_bypassed("app.example.com", 443));
        // 重载/更新证书后清空
        ctx.clear_mitm_bypass();
        assert!(!ctx.mitm_bypassed("app.example.com", 443));
        // 显式证书告警立即直通
        assert!(ctx.record_mitm_handshake_failure("pinned.example.com", 443, true));
        assert!(ctx.mitm_bypassed("pinned.example.com", 443));
    }
}
