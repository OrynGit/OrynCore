//! HTTP/1.1 与 HTTP/2 的消息边界由 hyper 验证。未命中 Body 规则的流保持流式转发。
use crate::stats::{ConnGuard, Stats};
use bytes::Bytes;
use http::{Request, Response, Uri, Version};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full};
use hyper::{
    body::{Body, Frame, Incoming, SizeHint},
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use oryn_config::TargetAddr;
use oryn_http_inspect::{Message, Plan};
use oryn_outbound::Outbound;
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    convert::Infallible,
    future::Future,
    io,
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
};
type BoxBody = UnsyncBoxBody<Bytes, io::Error>;
/// 正文预算按 4 KiB 页计费，小正文可高并发共享同一预算池，大正文按实际页数扣减。
pub(crate) const BODY_PAGE: usize = 4096;
pub(crate) fn body_budget_pages(bytes: usize) -> usize {
    bytes.max(1).div_ceil(BODY_PAGE)
}
fn err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}
#[derive(Clone)]
struct LocalExecutor;
impl<F: Future + 'static> hyper::rt::Executor<F> for LocalExecutor
where
    F::Output: 'static,
{
    fn execute(&self, f: F) {
        tokio::task::spawn_local(f);
    }
}
#[derive(Clone)]
pub struct Inspector {
    pub scripts: Arc<crate::scripts::ScriptHost>,
    pub plan: Rc<Plan>,
    pub outbound: Arc<dyn Outbound>,
    pub origin: String,
    /// 客户端实际连接的原始目标（非 Fake-IP 时为真实 IP:端口，Fake-IP 时为域名:端口）。
    /// 请求未被改写到其他主机/端口/协议时直拨该目标，保留 HTTPDNS / 直连 IP 语义。
    pub original_target: Option<TargetAddr>,
    pub skip_verify: bool,
    pub transactions: Option<Arc<Semaphore>>,
    pub upstream_establish: Arc<Semaphore>,
    pub bodies: Arc<Semaphore>,
    pub max_body: usize,
}
#[derive(Clone, Default)]
struct UpgradeState {
    upgraded: Rc<Cell<bool>>,
    done: Rc<RefCell<Option<tokio::sync::oneshot::Receiver<()>>>>,
    task: Rc<RefCell<Option<Driver>>>,
}

impl Inspector {
    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin + 'static>(
        self,
        stream: S,
        http2: bool,
    ) -> io::Result<()> {
        let served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let served_for_service = Arc::clone(&served);
        let upgrade = UpgradeState::default();
        let upgrade_for_service = upgrade.clone();
        let service = service_fn(move |req| {
            served_for_service.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let this = self.clone();
            let upgrade = upgrade_for_service.clone();
            async move {
                let response =
                    match tokio::time::timeout(Duration::from_secs(120), this.exchange(req, upgrade)).await {
                        Ok(Ok(r)) => r,
                        Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionAborted => {
                            return Err(e)
                        }
                        Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => error_response(503),
                        Ok(Err(e)) if e.kind() == io::ErrorKind::TimedOut => error_response(504),
                        Ok(Err(e)) => {
                            log::warn!("HTTP inspection on {} failed: {e}", this.origin);
                            error_response(502)
                        }
                        Err(_) => error_response(504),
                    };
                Ok::<_, io::Error>(response)
            }
        });
        // HTTP/2 不走 HTTP/1.1 Upgrade，不需要 Send 的 I/O；直接在 lwIP 流上驱动 hyper，
        // 省去每连接 duplex(8192) 与两条 tokio::io::copy 缓冲任务（约 32 KiB 堆与两次内存拷贝）。
        if http2 {
            return hyper::server::conn::http2::Builder::new(LocalExecutor)
                .max_concurrent_streams(16)
                .initial_stream_window_size(65535)
                .initial_connection_window_size(262144)
                .max_header_list_size(32768)
                .max_send_buf_size(32768)
                .serve_connection(TokioIo::new(stream), service)
                .await
                .map_err(err);
        }
        // hyper 的 HTTP/1.1 Upgrade 要求 I/O 为 Send；lwIP 仍留在原线程，通过有界内存流接入。
        let (http_io, bridge) = tokio::io::duplex(8192);
        let (mut s_read, mut s_write) = tokio::io::split(stream);
        let (mut b_read, mut b_write) = tokio::io::split(bridge);
        let up = async {
            use tokio::io::AsyncWriteExt as _;
            let r = tokio::io::copy(&mut s_read, &mut b_write).await;
            let _ = b_write.shutdown().await;
            r
        };
        let down = async {
            use tokio::io::AsyncWriteExt as _;
            let r = tokio::io::copy(&mut b_read, &mut s_write).await;
            let _ = s_write.shutdown().await;
            r
        };
        let serving = async {
            let io = TokioIo::new(http_io);
            match hyper::server::conn::http1::Builder::new()
                .keep_alive(true)
                .half_close(true)
                .max_buf_size(32768)
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(30))
                .serve_connection(io, service)
                .with_upgrades()
                .await
            {
                Ok(()) => Ok(()),
                // HTTP/1.1 keep-alive 空闲超时关闭属于正常生命周期，不视为连接错误。
                Err(e)
                    if e.is_timeout()
                        && served.load(std::sync::atomic::Ordering::Relaxed) > 0 =>
                {
                    Ok(())
                }
                Err(e) if e.is_timeout() => {
                    Err(io::Error::new(io::ErrorKind::TimedOut, e.to_string()))
                }
                Err(e) => Err(err(e)),
            }
        };
        let serve_with_up = async {
            tokio::pin!(up, serving);
            tokio::select! {
                biased;
                res = &mut serving => {
                    res?;
                    if upgrade.upgraded.get() {
                        // HTTP/1.1 Upgrade 成功后 http_io 已移交 upgrade 任务；继续泵客户端上行字节直到对端或客户端结束。
                        let done = upgrade.done.borrow_mut().take();
                        match done {
                            Some(rx) => tokio::select! {
                                r = &mut up => r.map(|_| ()),
                                _ = rx => Ok(()),
                            },
                            None => up.await.map(|_| ()),
                        }
                    } else {
                        Ok(())
                    }
                }
                up_res = &mut up => match up_res {
                    Ok(_) => serving.await,
                    Err(e) => Err(e),
                },
            }
        };
        tokio::pin!(serve_with_up, down);
        tokio::select! {
            res = &mut serve_with_up => {
                res?;
                // serving 已正常结束并释放 http_io；冲刷残余响应字节并向客户端发送 FIN，
                // 不再等待客户端先关闭读端，避免 Connection: close 场景下连接任务滞留。
                down.await.map(|_| ())
            }
            down_res = &mut down => {
                down_res?;
                serve_with_up.await
            }
        }
    }
    async fn exchange(
        &self,
        mut req: Request<Incoming>,
        upgrade: UpgradeState,
    ) -> io::Result<Response<BoxBody>> {
        // 满额时排队等其他事务结束（有界等待），而不是立刻失败
        let _transaction = match self.transactions.clone() {
            Some(semaphore) => Some(
                tokio::time::timeout(crate::admission::patience(10), semaphore.acquire_owned())
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "HTTP concurrency limit"))?,
            ),
            None => None,
        };
        let downstream_h2 = req.version() == Version::HTTP_2;
        let upgrading = !downstream_h2 && req.headers().contains_key("upgrade");
        let downstream_upgrade = upgrading.then(|| hyper::upgrade::on(&mut req));
        let (parts, body) = req.into_parts();
        // 解密后的源站连接里不应出现 CONNECT。h2 扩展 CONNECT（RFC 8441）只在服务端通告
        // SETTINGS_ENABLE_CONNECT_PROTOCOL 后才会使用；这里不通告，浏览器的 WebSocket 会另开
        // HTTP/1.1 连接走 Upgrade（已支持双向桥接）。
        if parts.method == http::Method::CONNECT {
            return Ok(error_response(405));
        }
        let base: Uri = self.origin.parse().map_err(err)?;
        let (scheme, raw_authority, path_and_query) = if let Some(scheme) = parts.uri.scheme_str() {
            let auth = parts
                .uri
                .authority()
                .map(|a| a.as_str())
                .or_else(|| parts.headers.get("host").and_then(|v| v.to_str().ok()))
                .or_else(|| base.authority().map(|a| a.as_str()))
                .unwrap_or("");
            (
                scheme,
                auth,
                parts
                    .uri
                    .path_and_query()
                    .map(|p| p.as_str())
                    .unwrap_or("/"),
            )
        } else {
            let auth = parts
                .headers
                .get("host")
                .and_then(|v| v.to_str().ok())
                .or_else(|| base.authority().map(|x| x.as_str()))
                .unwrap_or("");
            (
                base.scheme_str().unwrap_or("http"),
                auth,
                parts
                    .uri
                    .path_and_query()
                    .map(|p| p.as_str())
                    .unwrap_or("/"),
            )
        };
        let preserve_origin_port = parts.uri.scheme_str().is_none()
            || (downstream_h2 && base.scheme_str() == Some(scheme));
        let authority = authority_with_origin_port(scheme, raw_authority, &base, preserve_origin_port);
        let url = format!("{scheme}://{authority}{path_and_query}");
        let mut headers = header_pairs(&parts.headers);
        // HTTP/2 下主机名位于 `:authority`，补齐 `Host` 供规则与脚本读取。
        if !authority.is_empty() && !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            headers.push(("Host".into(), authority.into_owned()));
        }
        let mut message = Message {
            url,
            method: parts.method.to_string(),
            status: None,
            headers,
            body: vec![],
        };
        let original = base;
        let requested: Uri = message.url.parse().map_err(err)?;
        if original.scheme_str() == Some("https")
            && (!requested
                .host()
                .zip(original.host())
                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
                || requested.scheme_str() != Some("https"))
        {
            log::debug!(
                "HTTP misdirected request: requested {:?} on TLS origin {:?}",
                requested.host(),
                original.host()
            );
            return Ok(error_response(421));
        }
        let need = self.plan.needs_body_after_rewrite(&message, None);
        let (passthrough_body, buffer, permit, request_trailers) =
            buffer_if_needed(body, need, self.bodies.clone(), self.max_body).await?;
        let buffered = buffer.is_some();
        let request_trailer_names = trailer_names(request_trailers.as_ref());
        if need && !buffered {
            let url_no_query = message
                .url
                .split(['?', '#'])
                .next()
                .unwrap_or(&message.url);
            log::warn!(
                "HTTP request body on {url_no_query} exceeds rewrite budget ({} bytes)",
                self.max_body
            );
            self.scripts.record_runtime_warning(format!(
                "HTTP request body on {url_no_query} exceeds rewrite budget ({} bytes)",
                self.max_body
            ));
            return Ok(error_response(413));
        }
        if let Some(data) = buffer {
            message.body = data;
        }
        let is_head = message.method.eq_ignore_ascii_case("HEAD");
        // 完整Rewrite只执行一次；请求脚本按改写后的URL/headers选择。
        let (mock, body_rewritten) = self.plan.apply_request_with_effects(&mut message)?;
        if let Some(mock) = mock {
            return self.local_response(mock, is_head, downstream_h2, _transaction, permit);
        }
        let scripts = self
            .plan
            .scripts(&message, None)
            .into_iter()
            .filter(|s| {
                !(s.requires_body && !buffered
                    || s.dialect == oryn_module::ModuleFormat::Loon
                        && body_rewritten)
            })
            .cloned()
            .collect::<Vec<_>>();
        // 依次执行，后一个脚本看到前一个的结果；某个脚本给出本地响应时后面的不再执行。
        // 后写出的出口覆盖前面的。
        let mut script_policy = None;
        for spec in &scripts {
            match self
                .scripts
                .execute(spec, &message, None, self.outbound.clone())
                .await
            {
                Ok(done) if done.message.as_ref().is_some_and(|m| m.status.is_some()) => {
                    return self.local_response(
                        done.message.unwrap(),
                        is_head,
                        downstream_h2,
                        _transaction,
                        permit,
                    )
                }
                Ok(done) => {
                    if let Some(mut updated) = done.message {
                        if !done.body_modified {
                            updated.body = std::mem::take(&mut message.body);
                        }
                        message = updated;
                    }
                    if done.policy.is_some() {
                        script_policy = done.policy;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => return Err(e),
                Err(e) => {
                    log::warn!("HTTP request script {} skipped: {e}", spec.name);
                    if !e.to_string().contains("cancelled by reload") {
                        self.scripts.record_runtime_warning(format!("script {}: {e}", spec.name));
                    }
                }
            }
        }
        // 仅当此请求本身可能命中响应正文脚本时，才跨网络等待期保留请求正文与页面配额。
        let might_need_resp_body = self.plan.might_need_response_body(&message);
        let keep_req_body = buffered && might_need_resp_body && self.plan.has_response_body_scripts();
        let (body, _request_body_permit, request_meta) = if buffered {
            if keep_req_body {
                let body = full_trailers(message.body.clone(), request_trailers);
                (body, permit, message)
            } else {
                let req_body = std::mem::take(&mut message.body);
                let inner = full_trailers(req_body, request_trailers);
                let body = GuardedBody {
                    inner,
                    _permit: permit,
                }
                .boxed_unsync();
                (body, None, message)
            }
        } else {
            let body = passthrough_body.expect("unbuffered request must have passthrough body");
            (body, None, message)
        };
        let target: Uri = request_meta.url.parse().map_err(err)?;
        let host = target.host().ok_or_else(|| err("HTTP URL missing host"))?;
        let https = target.scheme_str() == Some("https");
        let port = target.port_u16().unwrap_or(if https { 443 } else { 80 });
        let requested_https = requested.scheme_str() == Some("https");
        let requested_port = requested
            .port_u16()
            .unwrap_or(if requested_https { 443 } else { 80 });
        let unchanged_endpoint = requested_https == https
            && requested_port == port
            && requested
                .host()
                .is_some_and(|h| h.eq_ignore_ascii_case(host));
        let explicit_proxy_uri = parts.uri.scheme_str().is_some() && !downstream_h2;
        let dial_target = match &self.original_target {
            Some(orig) if unchanged_endpoint && !explicit_proxy_uri => orig.clone(),
            _ => TargetAddr::from_host(host, port),
        };
        // 跨主机重写不再匹配 Router。请求脚本点名的策略组或节点只影响这一次上游连接。
        let outbound = if let Some(name) = script_policy.as_deref() {
            match self.scripts.policy_outbound(name, host, port) {
                Ok(outbound) => outbound,
                Err(e) => {
                    log::warn!("HTTP request script policy {name}: {e}");
                    return Err(e);
                }
            }
        } else {
            Arc::clone(&self.outbound)
        };
        // 独立于入口预算，避免出站 DNS 再入时争抢入口额度；满载不排队。
        let establish = tokio::time::timeout(
            crate::admission::patience(20),
            self.upstream_establish.clone().acquire_owned(),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "HTTP upstream establish limit"))?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let timed_out = |_| io::Error::new(io::ErrorKind::TimedOut, "HTTP upstream establish timeout");
        let tcp = tokio::time::timeout_at(deadline, outbound.connect_tcp(&dial_target))
            .await.map_err(timed_out)??;
        let (stream, h2): (oryn_outbound::BoxStream, bool) = if https {
            let alpn: Vec<&[u8]> = if upgrading {
                vec![b"http/1.1"]
            } else {
                vec![b"h2", b"http/1.1"]
            };
            let tls = tokio::time::timeout_at(deadline,
                oryn_tls::connect(tcp, host, &alpn, self.skip_verify))
                .await.map_err(timed_out)??;
            let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
            (Box::new(tls), h2)
        } else {
            (tcp, false)
        };
        let mut outgoing = Request::builder()
            .method(request_meta.method.as_str())
            .uri(if h2 {
                request_meta.url.clone()
            } else {
                target
                    .path_and_query()
                    .map(|x| x.as_str())
                    .unwrap_or("/")
                    .to_string()
            })
            .version(if h2 {
                Version::HTTP_2
            } else {
                Version::HTTP_11
            })
            .body(body)
            .map_err(err)?;
        *outgoing.headers_mut() = headers_with(&request_meta.headers, Some(&parts.headers))?;
        if !upgrading {
            strip_hop(outgoing.headers_mut());
        }
        // 响应正文可能命中重写或脚本时，去掉不被本地解压器支持的压缩算法（如 zstd）。
        if might_need_resp_body {
            sanitize_accept_encoding(outgoing.headers_mut());
        }
        if h2 {
            // HTTP/2 使用 `:authority` 伪首部；移除冗余 Host，避免部分服务端或 hyper 拒绝。
            outgoing.headers_mut().remove("host");
        }
        if !h2 {
            if let Some(names) = request_trailer_names {
                outgoing.headers_mut().insert("trailer", names);
            }
            if outgoing.headers().contains_key("trailer") {
                outgoing.headers_mut().remove("content-length");
                outgoing.headers_mut().insert(
                    "transfer-encoding",
                    http::HeaderValue::from_static("chunked"),
                );
            }
            if !outgoing.headers().contains_key("host") {
                outgoing.headers_mut().insert(
                    "host",
                    target
                        .authority()
                        .ok_or_else(|| err("missing authority"))?
                        .as_str()
                        .parse()
                        .map_err(err)?,
                );
            }
            if !upgrading {
                outgoing
                    .headers_mut()
                    .insert("connection", http::HeaderValue::from_static("close"));
            }
        }
        let (mut response, driver) = if h2 {
            let (mut tx, connection) = tokio::time::timeout_at(deadline, hyper::client::conn::http2::Builder::new(LocalExecutor)
                .initial_stream_window_size(65535)
                .initial_connection_window_size(262144)
                .max_send_buf_size(32768)
                .handshake(TokioIo::new(stream)))
                .await.map_err(timed_out)?
                .map_err(err)?;
            drop(establish);
            let driver = Driver(tokio::task::spawn_local(async move {
                let _ = connection.await;
            }));
            (tx.send_request(outgoing).await.map_err(err)?, driver)
        } else {
            let (mut tx, connection) = tokio::time::timeout_at(
                deadline,
                hyper::client::conn::http1::Builder::new()
                    .ignore_invalid_headers_in_responses(true)
                    .allow_spaces_after_header_name_in_responses(true)
                    .handshake(TokioIo::new(stream)),
            )
            .await
            .map_err(timed_out)?
            .map_err(err)?;
            drop(establish);
            let driver = Driver(tokio::task::spawn_local(async move {
                let _ = connection.with_upgrades().await;
            }));
            (tx.send_request(outgoing).await.map_err(err)?, driver)
        };
        if upgrading && response.status() == http::StatusCode::SWITCHING_PROTOCOLS {
            if let Some(downstream_upgrade) = downstream_upgrade {
                let upstream_upgrade = hyper::upgrade::on(&mut response);
                let mut result = Response::builder()
                    .status(101)
                    .body(full(vec![]))
                    .map_err(err)?;
                *result.headers_mut() = response.headers().clone();
                let (done_tx, done_rx) = tokio::sync::oneshot::channel();
                upgrade.upgraded.set(true);
                *upgrade.done.borrow_mut() = Some(done_rx);
                let handle = tokio::task::spawn_local(async move {
                    let _driver = driver;
                    let _permit = _transaction;
                    let _done = done_tx;
                    let tunnel = async {
                        let (a, b) =
                            tokio::try_join!(downstream_upgrade, upstream_upgrade).map_err(err)?;
                        tokio::io::copy_bidirectional(&mut TokioIo::new(a), &mut TokioIo::new(b))
                            .await
                            .map(|_| ())
                    };
                    let _ = tokio::time::timeout(Duration::from_secs(3600), tunnel).await;
                });
                *upgrade.task.borrow_mut() = Some(Driver(handle));
                return Ok(result);
            }
        }
        let (parts, body) = response.into_parts();
        let mut msg = Message {
            url: request_meta.url.clone(),
            method: request_meta.method.clone(),
            status: Some(parts.status.as_u16()),
            headers: header_pairs(&parts.headers),
            body: vec![],
        };
        let need = self.plan.needs_body_after_rewrite(&msg, Some(&request_meta));
        let (passthrough_body, buffer, permit, response_trailers) =
            buffer_if_needed(body, need, self.bodies.clone(), self.max_body).await?;
        let response_trailer_names = trailer_names(response_trailers.as_ref());
        let buffered = buffer.is_some();
        if let Some(data) = buffer {
            msg.body = data;
        }
        let scripts = self
            .plan
            .scripts(&msg, Some(&request_meta))
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        // Response选择仍使用原始响应；Rewrite后只依据实际命中的正文动作抑制Loon。
        let body_rewritten = self.plan.apply_response_with_effects(&mut msg, &request_meta, !need || buffered)?;
        if need && !buffered {
            log::warn!("HTTP response body exceeds rewrite budget; passing through");
            let url_no_query = request_meta
                .url
                .split(['?', '#'])
                .next()
                .unwrap_or(&request_meta.url);
            self.scripts.record_runtime_warning(format!(
                "HTTP response body on {url_no_query} exceeds rewrite budget ({} bytes)",
                self.max_body
            ));
        }
        for spec in scripts.iter().filter(|s| (!s.requires_body || buffered)
            && !(s.dialect == oryn_module::ModuleFormat::Loon && body_rewritten)) {
            if let Err(e) = self
                .scripts
                .execute(spec, &request_meta, Some(&mut msg), self.outbound.clone())
                .await
            {
                if e.kind() == io::ErrorKind::ConnectionAborted {
                    return Err(e);
                }
                log::warn!("HTTP response script {} skipped: {e}", spec.name);
                if !e.to_string().contains("cancelled by reload") {
                    self.scripts.record_runtime_warning(format!("script {}: {e}", spec.name));
                }
            }
        }
        let mut response_trailers = response_trailers;
        let response_bodyless = request_meta.method.eq_ignore_ascii_case("HEAD")
            || matches!(msg.status, Some(204 | 304));
        if buffered && response_bodyless {
            msg.body.clear();
            response_trailers = None;
            if msg.status == Some(204) {
                msg.delete_header("Content-Length");
            }
        }
        if buffered
            && !response_bodyless
            && downstream_h2
            && is_grpc_content_type(&msg.headers)
            && !msg.body.is_empty()
        {
            // gRPC 响应带有正文时，grpc-status / grpc-message 等必须作为 HTTP/2 trailers 发送；
            // 脚本（如 Fix Headers）补写进 headers 的 grpc-* 合并到 trailers，不在初始头重复出现。
            if let Some(extra) = extract_grpc_trailers(&mut msg.headers) {
                let target = response_trailers.get_or_insert_with(http::HeaderMap::new);
                for (k, v) in extra {
                    if let Some(name) = k {
                        target.entry(name).or_insert(v);
                    }
                }
            }
            if response_trailers.is_some() {
                msg.delete_header("Content-Length");
            }
        }
        let body = if buffered {
            full_trailers(std::mem::take(&mut msg.body), response_trailers)
        } else {
            passthrough_body.expect("unbuffered response must have passthrough body")
        };
        let mut response = response_from_message(msg, body, false, Some(&parts.headers))?;
        if original.scheme_str() == Some("https") {
            // MITM HTTPS 响应移除 Alt-Svc，避免源站引导客户端升级 HTTP/3 / QUIC 绕过解密。
            response.headers_mut().remove("alt-svc");
        }
        if !downstream_h2 {
            if let Some(names) = response_trailer_names {
                response.headers_mut().insert("trailer", names);
            }
        }
        if (h2 || response.headers().contains_key("trailer"))
            && !downstream_h2
            && request_meta.method != "HEAD"
            && !matches!(response.status().as_u16(), 204 | 304)
        {
            // h2 的 trailers 要在 HTTP/1.1 中通过 chunked 发送，不能同时保留 Content-Length。
            response.headers_mut().remove("content-length");
            response.headers_mut().insert(
                "transfer-encoding",
                http::HeaderValue::from_static("chunked"),
            );
        }
        // 已缓冲完上游正文时立刻释放上游 driver；未缓冲流式转发时保活至消费或取消。
        let driver = if buffered { None } else { Some(driver) };
        let body = std::mem::replace(response.body_mut(), full(vec![]));
        *response.body_mut() = DrivenBody::wrap(body, driver, _transaction, permit);
        Ok(response)
    }
    fn local_response(
        &self,
        mut message: Message,
        is_head: bool,
        downstream_h2: bool,
        transaction: Option<OwnedSemaphorePermit>,
        permit: Option<OwnedSemaphorePermit>,
    ) -> io::Result<Response<BoxBody>> {
        let status = message.status.unwrap_or(200);
        let bodyless = is_head || matches!(status, 204 | 304);
        if bodyless {
            // RFC 9110 §9.3.2 / §15.3.5 / §15.4.5：HEAD / 204 / 304 不得发送正文帧；
            // HEAD 保留原有 Content-Length 与业务响应头，204 移除 Content-Length。
            message.body.clear();
            if status == 204 {
                message.delete_header("Content-Length");
            }
        }
        let permit = if message.body.is_empty() {
            drop(permit);
            None
        } else {
            let need_pages = u32::try_from(body_budget_pages(message.body.len())).unwrap_or(u32::MAX);
            match permit {
                Some(mut p) => {
                    if p.num_permits() < need_pages as usize {
                        let extra = need_pages - p.num_permits() as u32;
                        let Ok(more) = self.bodies.clone().try_acquire_many_owned(extra) else {
                            return Ok(error_response(503));
                        };
                        p.merge(more);
                    } else if p.num_permits() > need_pages as usize {
                        let _ = p.split(p.num_permits() - need_pages as usize);
                    }
                    Some(p)
                }
                None => match self.bodies.clone().try_acquire_many_owned(need_pages) {
                    Ok(p) => Some(p),
                    Err(_) => return Ok(error_response(503)),
                },
            }
        };
        let grpc_trailers = if !bodyless
            && downstream_h2
            && is_grpc_content_type(&message.headers)
            && !message.body.is_empty()
        {
            extract_grpc_trailers(&mut message.headers)
        } else {
            None
        };
        let mut response = if let Some(trailers) = grpc_trailers {
            // 带正文的本地 gRPC 响应（Map Local 或请求脚本 $done({response})）在 HTTP/2 下须将
            // grpc-status 等放到 trailing HEADERS，避免客户端判定缺少 gRPC 状态尾帧。
            message.delete_header("Content-Length");
            let data = std::mem::take(&mut message.body);
            response_from_message(message, full_trailers(data, Some(trailers)), false, None)?
        } else {
            response_from_message(message, full(vec![]), true, None)?
        };
        let body = std::mem::replace(response.body_mut(), full(vec![]));
        *response.body_mut() = DrivenBody::wrap(body, None, transaction, permit);
        Ok(response)
    }
}
pub(crate) fn is_grpc_content_type(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-type") && {
            let ct = v.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
            ct == "application/grpc" || ct.starts_with("application/grpc+")
        }
    })
}
fn extract_grpc_trailers(headers: &mut Vec<(String, String)>) -> Option<http::HeaderMap> {
    let mut trailers = http::HeaderMap::new();
    headers.retain(|(k, v)| {
        let is_trailer = k.eq_ignore_ascii_case("grpc-status")
            || k.eq_ignore_ascii_case("grpc-message")
            || k.eq_ignore_ascii_case("grpc-status-details-bin");
        if is_trailer {
            if let (Ok(name), Ok(val)) = (
                http::header::HeaderName::from_bytes(k.to_ascii_lowercase().as_bytes()),
                http::HeaderValue::from_str(v),
            ) {
                trailers.append(name, val);
                return false;
            }
        }
        true
    });
    (!trailers.is_empty()).then_some(trailers)
}
fn strip_default_port<'a>(scheme: &str, authority: &'a str) -> &'a str {
    let default = match scheme {
        "https" => ":443",
        "http" => ":80",
        _ => return authority,
    };
    authority.strip_suffix(default).unwrap_or(authority)
}
/// 透明拦截的非默认端口连接（如 `force-http-engine-hosts` 的 `:8000` / `:4480` / `:4483`）下，
/// 部分客户端会在 `Host` / `:authority` 中省略端口号；构造消息 URL 时补回实际连接端口，
/// 避免脚本匹配丢端口或回源误拨默认 80/443。
fn authority_with_origin_port<'a>(
    scheme: &str,
    raw: &'a str,
    base: &Uri,
    preserve_origin_port: bool,
) -> std::borrow::Cow<'a, str> {
    let stripped = strip_default_port(scheme, raw.trim());
    if !preserve_origin_port || stripped.is_empty() {
        return std::borrow::Cow::Borrowed(stripped);
    }
    let has_port = stripped
        .parse::<http::uri::Authority>()
        .ok()
        .and_then(|a| a.port_u16())
        .is_some();
    if !has_port {
        if let Some(port) = base.port_u16() {
            let default = match scheme {
                "https" => Some(443),
                "http" => Some(80),
                _ => None,
            };
            if default != Some(port) {
                return std::borrow::Cow::Owned(format!("{stripped}:{port}"));
            }
        }
    }
    std::borrow::Cow::Borrowed(stripped)
}
pub(crate) fn sanitize_accept_encoding(h: &mut http::HeaderMap) {
    let Some(raw) = h
        .get("accept-encoding")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return;
    };
    let kept: Vec<&str> = raw
        .split(',')
        .map(str::trim)
        .filter(|part| {
            let name = part
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            matches!(
                name.as_str(),
                "gzip" | "x-gzip" | "deflate" | "br" | "identity"
            )
        })
        .collect();
    if kept.is_empty() {
        h.insert(
            "accept-encoding",
            http::HeaderValue::from_static("gzip, deflate, br"),
        );
    } else if let Ok(v) = http::HeaderValue::from_str(&kept.join(", ")) {
        h.insert("accept-encoding", v);
    }
}
fn error_response(code: u16) -> Response<BoxBody> {
    Response::builder().status(code).body(full(vec![])).unwrap()
}
/// 带 trailers 的缓冲正文不暴露精确 `size_hint`，避免 hyper 在 HTTP/2 初始头里
/// 重新注入已删除的 `Content-Length`（gRPC 等协议要求初始头不带 `Content-Length`）。
struct TrailerBody {
    inner: BoxBody,
}
impl Body for TrailerBody {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}
fn full_trailers(data: Vec<u8>, trailers: Option<http::HeaderMap>) -> BoxBody {
    let has_trailers = trailers.as_ref().is_some_and(|t| !t.is_empty());
    let inner = Full::new(Bytes::from(data))
        .map_err(|e: Infallible| match e {})
        .with_trailers(std::future::ready(trailers.map(Ok)))
        .boxed_unsync();
    if has_trailers {
        TrailerBody { inner }.boxed_unsync()
    } else {
        inner
    }
}
fn trailer_names(trailers: Option<&http::HeaderMap>) -> Option<http::HeaderValue> {
    let names = trailers?
        .keys()
        .map(|k| k.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    if names.is_empty() {
        None
    } else {
        names.parse().ok()
    }
}
fn full(data: Vec<u8>) -> BoxBody {
    Full::new(Bytes::from(data))
        .map_err(|e: Infallible| match e {})
        .boxed_unsync()
}
fn response_from_message(
    m: Message,
    body: BoxBody,
    local: bool,
    original: Option<&http::HeaderMap>,
) -> io::Result<Response<BoxBody>> {
    let mut r = Response::builder()
        .status(m.status.unwrap_or(200))
        .body(if local { full(m.body) } else { body })
        .map_err(err)?;
    *r.headers_mut() = headers_with(&m.headers, original)?;
    strip_hop(r.headers_mut());
    Ok(r)
}
fn header_pairs(h: &http::HeaderMap) -> Vec<(String, String)> {
    h.iter()
        .map(|(k, v)| {
            (
                k.as_str().into(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect()
}
/// 规则与脚本只看到 UTF-8 文本；原值不是合法 UTF-8 且未被改写时，转发原始字节，
/// 不把 `from_utf8_lossy` 的替换字符写回线上。
fn headers_with(
    h: &[(String, String)],
    original: Option<&http::HeaderMap>,
) -> io::Result<http::HeaderMap> {
    let mut out = http::HeaderMap::new();
    for (k, v) in h {
        let name = http::header::HeaderName::from_bytes(k.as_bytes()).map_err(err)?;
        let raw = original.and_then(|o| {
            o.get_all(&name)
                .iter()
                .find(|ov| {
                    std::str::from_utf8(ov.as_bytes()).is_err()
                        && String::from_utf8_lossy(ov.as_bytes()) == v.as_str()
                })
                .cloned()
        });
        let value = match raw {
            Some(raw) => raw,
            None => v.parse::<http::HeaderValue>().map_err(err)?,
        };
        out.append(name, value);
    }
    Ok(out)
}
fn strip_hop(h: &mut http::HeaderMap) {
    if let Some(v) = h
        .get("connection")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    {
        for n in v.split(',') {
            h.remove(n.trim());
        }
    }
    for name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
        "proxy-authenticate",
        "proxy-authorization",
    ] {
        h.remove(name);
    }
    if h.get("te").is_some_and(|v| v != "trailers") {
        h.remove("te");
    }
}
async fn buffer_if_needed(
    mut body: Incoming,
    need: bool,
    budget: Arc<Semaphore>,
    max_body: usize,
) -> io::Result<(
    Option<BoxBody>,
    Option<Vec<u8>>,
    Option<OwnedSemaphorePermit>,
    Option<http::HeaderMap>,
)> {
    if !need {
        return Ok((Some(body.map_err(err).boxed_unsync()), None, None, None));
    }
    let Ok(Ok(mut permit)) =
        tokio::time::timeout(crate::admission::patience(3), budget.clone().acquire_many_owned(1))
            .await
    else {
        return Ok((Some(body.map_err(err).boxed_unsync()), None, None, None));
    };
    let mut covered_pages = 1usize;
    let mut first: Option<Bytes> = None;
    let mut buf: Vec<u8> = Vec::new();
    let mut n = 0usize;
    let mut trailers = None;
    // 每帧之间最多等 5 秒，整体最多 30 秒：慢速但持续的上传不会因总时长被判为超时。
    let total = tokio::time::Instant::now() + Duration::from_secs(30);
    let make_prefix = |first: Option<Bytes>, buf: Vec<u8>, extra: Option<Frame<Bytes>>| {
        let mut prefix = VecDeque::new();
        if let Some(b) = first {
            if !b.is_empty() {
                prefix.push_back(Frame::data(b));
            }
        } else if !buf.is_empty() {
            prefix.push_back(Frame::data(Bytes::from(buf)));
        }
        if let Some(f) = extra {
            prefix.push_back(f);
        }
        prefix
    };
    loop {
        let deadline = (tokio::time::Instant::now() + Duration::from_secs(5)).min(total);
        let frame = match tokio::time::timeout_at(deadline, body.frame()).await {
            Ok(Some(frame)) => frame.map_err(err)?,
            Ok(None) => break,
            Err(_) => {
                return Ok((
                    Some(
                        ReplayBody {
                            prefix: make_prefix(first, buf, None),
                            inner: body,
                            permit: Some(permit),
                        }
                        .boxed_unsync(),
                    ),
                    None,
                    None,
                    None,
                ))
            }
        };
        if frame.is_data() {
            let chunk_len = frame.data_ref().map_or(0, |d| d.len());
            let next_n = n.saturating_add(chunk_len);
            if next_n > max_body {
                return Ok((
                    Some(
                        ReplayBody {
                            prefix: make_prefix(first, buf, Some(frame)),
                            inner: body,
                            permit: Some(permit),
                        }
                        .boxed_unsync(),
                    ),
                    None,
                    None,
                    None,
                ));
            }
            let target_pages = body_budget_pages(next_n);
            if target_pages > covered_pages {
                let extra = u32::try_from(target_pages - covered_pages).unwrap_or(u32::MAX);
                match tokio::time::timeout(
                    crate::admission::patience(2),
                    budget.clone().acquire_many_owned(extra),
                )
                .await
                {
                    Ok(Ok(more)) => {
                        permit.merge(more);
                        covered_pages = target_pages;
                    }
                    _ => {
                        return Ok((
                            Some(
                                ReplayBody {
                                    prefix: make_prefix(first, buf, Some(frame)),
                                    inner: body,
                                    permit: Some(permit),
                                }
                                .boxed_unsync(),
                            ),
                            None,
                            None,
                            None,
                        ))
                    }
                }
            }
            let bytes = frame.into_data().expect("is_data");
            if !bytes.is_empty() {
                if first.is_none() && buf.is_empty() {
                    first = Some(bytes);
                } else {
                    if let Some(b) = first.take() {
                        buf = Vec::from(b);
                    }
                    let new_len = buf.len() + bytes.len();
                    if new_len > buf.capacity() {
                        let target = (buf.capacity().saturating_mul(2))
                            .max(new_len)
                            .min(max_body);
                        buf.reserve_exact(target - buf.len());
                    }
                    buf.extend_from_slice(&bytes);
                }
            }
            n = next_n;
        } else if let Some(h) = frame.trailers_ref() {
            trailers = Some(h.clone());
        }
    }
    let data = if let Some(b) = first {
        Vec::from(b)
    } else {
        buf
    };
    Ok((None, Some(data), Some(permit), trailers))
}
struct GuardedBody {
    inner: BoxBody,
    _permit: Option<OwnedSemaphorePermit>,
}
impl Body for GuardedBody {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
struct ReplayBody {
    prefix: VecDeque<Frame<Bytes>>,
    inner: Incoming,
    permit: Option<OwnedSemaphorePermit>,
}
impl Body for ReplayBody {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if let Some(f) = self.prefix.pop_front() {
            return Poll::Ready(Some(Ok(f)));
        }
        self.permit.take();
        Pin::new(&mut self.inner)
            .poll_frame(cx)
            .map(|f| f.map(|r| r.map_err(err)))
    }
    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}
struct Driver(JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}
/// 客户端停止读取响应正文多久后释放事务 / 正文配额并断开上游。
const BODY_STALL: Duration = Duration::from_secs(60);
/// 正文转发期间持有的资源；客户端长时间不读取时由看门狗提前释放。
struct BodyHold {
    /// 上次把一帧交给客户端的时间。
    last: std::time::Instant,
    driver: Option<Driver>,
    transaction: Option<OwnedSemaphorePermit>,
    body: Option<OwnedSemaphorePermit>,
}
struct BodyWatch {
    /// 正在等待上游数据（返回了 Pending）：这时没有数据可写，不算客户端停读。
    waiting: std::sync::atomic::AtomicBool,
    expired: std::sync::atomic::AtomicBool,
    hold: std::sync::Mutex<BodyHold>,
}
struct DrivenBody {
    inner: BoxBody,
    watch: Arc<BodyWatch>,
    watchdog: Option<JoinHandle<()>>,
}
impl DrivenBody {
    fn wrap(
        inner: BoxBody,
        driver: Option<Driver>,
        transaction: Option<OwnedSemaphorePermit>,
        body: Option<OwnedSemaphorePermit>,
    ) -> BoxBody {
        if driver.is_none() && transaction.is_none() && body.is_none() {
            return inner;
        }
        Self::new(inner, driver, transaction, body).boxed_unsync()
    }
    fn new(
        inner: BoxBody,
        driver: Option<Driver>,
        transaction: Option<OwnedSemaphorePermit>,
        body: Option<OwnedSemaphorePermit>,
    ) -> Self {
        use std::sync::atomic::{AtomicBool, Ordering};
        let ended = inner.is_end_stream();
        let watch = Arc::new(BodyWatch {
            waiting: AtomicBool::new(false),
            expired: AtomicBool::new(false),
            hold: std::sync::Mutex::new(BodyHold {
                last: std::time::Instant::now(),
                driver,
                transaction,
                body,
            }),
        });
        let watchdog = if ended {
            None
        } else {
            let w = Arc::downgrade(&watch);
            Some(tokio::task::spawn_local(async move {
                loop {
                    tokio::time::sleep(BODY_STALL / 6).await;
                    let Some(watch) = w.upgrade() else { break };
                    if !watch.waiting.load(Ordering::Relaxed) {
                        let mut hold = watch.hold.lock().unwrap_or_else(|e| e.into_inner());
                        if hold.last.elapsed() >= BODY_STALL {
                            watch.expired.store(true, Ordering::Relaxed);
                            hold.driver = None;
                            hold.transaction = None;
                            hold.body = None;
                            drop(hold);
                            log::debug!("HTTP response body stalled by client; resources released");
                            break;
                        }
                    }
                }
            }))
        };
        Self {
            inner,
            watch,
            watchdog,
        }
    }
}
impl Drop for DrivenBody {
    fn drop(&mut self) {
        if let Some(w) = self.watchdog.take() {
            w.abort();
        }
        let mut hold = self.watch.hold.lock().unwrap_or_else(|e| e.into_inner());
        hold.driver = None;
        hold.transaction = None;
        hold.body = None;
    }
}
impl Body for DrivenBody {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        use std::sync::atomic::Ordering;
        if self.watch.expired.load(Ordering::Relaxed) {
            return Poll::Ready(Some(Err(err("response body stalled by client"))));
        }
        let poll = Pin::new(&mut self.inner).poll_frame(cx);
        let pending = poll.is_pending();
        self.watch.waiting.store(pending, Ordering::Relaxed);
        if !pending {
            self.watch
                .hold
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .last = std::time::Instant::now();
        }
        poll
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}
/// 首包回放不额外拨出本地 Socket；读写计数覆盖 TLS 与 HTTP/2 线格式。
pub struct FlowIo<S> {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: S,
    conn: Rc<ConnGuard>,
    stats: Arc<Stats>,
}
impl<S> FlowIo<S> {
    pub fn new(prefix: Vec<u8>, inner: S, conn: Rc<ConnGuard>, stats: Arc<Stats>) -> Self {
        Self {
            prefix: std::io::Cursor::new(prefix),
            inner,
            conn,
            stats,
        }
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for FlowIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = if (self.prefix.position() as usize) < self.prefix.get_ref().len() {
            Pin::new(&mut self.prefix).poll_read(cx, buf)
        } else {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        };
        if let Poll::Ready(Ok(())) = &poll {
            let n = (buf.filled().len() - before) as u64;
            self.conn.add_up(n);
            self.stats.add_up(n);
        }
        poll
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for FlowIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        let p = Pin::new(&mut self.inner).poll_write(cx, b);
        if let Poll::Ready(Ok(n)) = p {
            self.conn.add_down(n as u64);
            self.stats.add_down(n as u64);
        }
        p
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    struct Peer(std::net::SocketAddr);
    #[async_trait::async_trait]
    impl Outbound for Peer {
        fn tag(&self) -> &str {
            "test"
        }
        fn kind(&self) -> &'static str {
            "test"
        }
        async fn connect_tcp(&self, _: &TargetAddr) -> io::Result<oryn_outbound::BoxStream> {
            Ok(Box::new(tokio::net::TcpStream::connect(self.0).await?))
        }
        async fn bind_udp(&self, _: &TargetAddr) -> io::Result<Box<dyn oryn_outbound::PacketConn>> {
            Err(err("no UDP"))
        }
    }
    /// 已建立入口的 h2 扇出共用独立的 8 个上游建立额度，满载立即 503。
    #[tokio::test(flavor = "current_thread")]
    async fn h2_slow_tls_upstream_fanout_after_entry_established() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        #[derive(Default)]
        struct Counts {
            dialed: AtomicUsize,
            active: AtomicUsize,
            peak: AtomicUsize,
            hellos: AtomicUsize,
            cancelled: AtomicUsize,
        }
        struct SlowTls(Arc<Counts>);
        #[async_trait::async_trait]
        impl Outbound for SlowTls {
            fn tag(&self) -> &str { "slow-tls-test" }
            fn kind(&self) -> &'static str { "test" }
            async fn connect_tcp(&self, _: &TargetAddr) -> io::Result<oryn_outbound::BoxStream> {
                let (stream, mut peer) = tokio::io::duplex(8192);
                let counts = self.0.clone();
                counts.dialed.fetch_add(1, SeqCst);
                let active = counts.active.fetch_add(1, SeqCst) + 1;
                counts.peak.fetch_max(active, SeqCst);
                tokio::spawn(async move {
                    // 接收真实 rustls ClientHello，但不发送任何 TLS 字节。
                    let mut header = [0; 5];
                    peer.read_exact(&mut header).await.unwrap();
                    assert_eq!(header[0], 22);
                    let mut record = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
                    peer.read_exact(&mut record).await.unwrap();
                    assert_eq!(record[0], 1);
                    counts.hellos.fetch_add(1, SeqCst);
                    let mut buffer = [0; 4096];
                    while peer.read(&mut buffer).await.unwrap() != 0 {}
                    counts.active.fetch_sub(1, SeqCst);
                    counts.cancelled.fetch_add(1, SeqCst);
                });
                Ok(Box::new(stream))
            }
            async fn bind_udp(&self, _: &TargetAddr) -> io::Result<Box<dyn oryn_outbound::PacketConn>> {
                Err(err("no UDP"))
            }
        }
        tokio::task::LocalSet::new().run_until(async {
            tokio::time::timeout(Duration::from_secs(10), async {
                let counts = Arc::new(Counts::default());
                let transactions = Arc::new(Semaphore::new(32));
                let upstream_establish = Arc::new(Semaphore::new(8));
                let ir = oryn_module::parse("[Rewrite]\nrequest if ${url} ~= /never-match/ then request.header.set(\"X-Test\", \"yes\")", Some(oryn_module::ModuleFormat::Loon)).unwrap();
                let inspector = Inspector {
                    scripts: Arc::new(crate::scripts::ScriptHost::new(None)),
                    plan: Rc::new(oryn_http_inspect::compile_module(&ir, &Default::default(), &Default::default()).unwrap()),
                    outbound: Arc::new(SlowTls(counts.clone())),
                    origin: "https://fixture.test".into(), original_target: None, skip_verify: true,
                    transactions: Some(transactions.clone()),
                    bodies: Arc::new(Semaphore::new(body_budget_pages(6 * 1024 * 1024))),
                    upstream_establish: upstream_establish.clone(),
                    max_body: oryn_http_inspect::MAX_BODY,
                };
                let admission = crate::admission::Admission::from_limits(Some(64), 8, 8, 4);
                let entries: Vec<_> = (0..8).map(|_| admission.try_tcp().unwrap()).collect();
                assert!(admission.try_tcp().is_none());
                let mut clients = Vec::new();
                let mut drivers = Vec::new();
                let mut servers = Vec::new();
                let mut requests = Vec::new();
                for entry in entries {
                    let (app, server) = tokio::io::duplex(65536);
                    let inspector = inspector.clone();
                    let (established, ready) = tokio::sync::oneshot::channel();
                    servers.push(tokio::task::spawn_local(async move {
                        // 与生产进入 inspection 的边界一致；不模拟入口 TLS/嗅探。
                        entry.phase().complete();
                        established.send(()).unwrap();
                        entry.run(inspector.serve(server, true)).await
                    }));
                    let (client, driver) = hyper::client::conn::http2::handshake(LocalExecutor, TokioIo::new(app)).await.unwrap();
                    clients.push(client);
                    drivers.push(tokio::task::spawn_local(driver));
                    ready.await.unwrap();
                }
                // 原 8 条 active 仍存活，但全部 establish 已释放。
                let spare: Vec<_> = (0..8).map(|_| admission.try_tcp().unwrap()).collect();
                assert!(admission.try_tcp().is_none());
                drop(spare);
                for client in &mut clients {
                    for _ in 0..4 {
                        let response = client.send_request(Request::builder().uri("https://fixture.test/slow").body(full(vec![])).unwrap());
                        requests.push(tokio::task::spawn_local(response));
                    }
                }
                while counts.hellos.load(SeqCst) != 8 || requests.iter().filter(|r| r.is_finished()).count() != 24 { tokio::task::yield_now().await; }
                let mut pending = Vec::new();
                for request in requests {
                    if request.is_finished() {
                        assert_eq!(request.await.unwrap().unwrap().status(), 503);
                    } else {
                        pending.push(request);
                    }
                }
                let requests = pending;
                assert_eq!(counts.active.load(SeqCst), 8);
                assert_eq!(counts.peak.load(SeqCst), 8);
                assert_eq!(transactions.available_permits(), 24);
                assert_eq!(upstream_establish.available_permits(), 0);
                let rejected = clients[0].send_request(Request::builder().uri("https://fixture.test/overflow").body(full(vec![])).unwrap()).await.unwrap();
                assert_eq!(rejected.status(), 503);
                drop(rejected);
                assert_eq!(counts.dialed.load(SeqCst), 8);
                // 应用侧关闭连接；不得通过 abort Inspector/上游任务伪造资源回收。
                drop(clients);
                for request in requests { request.abort(); let _ = request.await; }
                for driver in drivers { driver.abort(); let _ = driver.await; }
                for server in servers { let _ = server.await.unwrap(); }
                while counts.cancelled.load(SeqCst) != 8 { tokio::task::yield_now().await; }
                assert_eq!(upstream_establish.available_permits(), 8);
                assert_eq!(counts.active.load(SeqCst), 0);
                assert_eq!(transactions.available_permits(), 32);
                let restored: Vec<_> = (0..64).map(|_| {
                    let entry = admission.try_tcp().unwrap();
                    entry.phase().complete();
                    entry
                }).collect();
                assert!(admission.try_tcp().is_none());
                drop(restored);
                eprintln!("h2 slow TLS: dialed/peak=8; overflow=503; application drop restores upstream=8 transactions=32 entries=64");
            }).await.expect("h2 fanout or application-drop cleanup timed out");
        }).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn upstream_establish_released_before_pending_response() {
        tokio::task::LocalSet::new().run_until(async {
            tokio::time::timeout(Duration::from_secs(10), async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let (seen, mut received) = tokio::sync::mpsc::channel(32);
                let peer = tokio::task::spawn_local(async move {
                    loop {
                        let (stream, _) = listener.accept().await.unwrap();
                        let seen = seen.clone();
                        tokio::task::spawn_local(async move {
                            let _ = hyper::server::conn::http1::Builder::new().serve_connection(
                                TokioIo::new(stream), service_fn(move |_req| {
                                    let seen = seen.clone();
                                    async move {
                                        seen.send(()).await.unwrap();
                                        std::future::pending::<Result<Response<Full<Bytes>>, Infallible>>().await
                                    }
                                })).await;
                        });
                    }
                });
                let upstream_establish = Arc::new(Semaphore::new(8));
                let transactions = Arc::new(Semaphore::new(32));
                let ir = oryn_module::parse("[Rewrite]\nrequest if ${url} ~= /never-match/ then request.header.set(\"X-Test\", \"yes\")", Some(oryn_module::ModuleFormat::Loon)).unwrap();
                let inspector = Inspector {
                    scripts: Arc::new(crate::scripts::ScriptHost::new(None)),
                    plan: Rc::new(oryn_http_inspect::compile_module(&ir, &Default::default(), &Default::default()).unwrap()),
                    outbound: Arc::new(Peer(addr)), origin: "http://fixture.test".into(), original_target: None, skip_verify: false,
                    transactions: Some(transactions.clone()), upstream_establish: upstream_establish.clone(),
                    bodies: Arc::new(Semaphore::new(body_budget_pages(6 * 1024 * 1024))),
                    max_body: oryn_http_inspect::MAX_BODY,
                };
                let mut servers = Vec::new();
                let mut drivers = Vec::new();
                let mut clients = Vec::new();
                let mut requests = Vec::new();
                // 逐个确认 HTTP 握手完成、响应仍 Pending；可超过 8，但事务上限仍是 32。
                for _ in 0..3 {
                    let (app, server) = tokio::io::duplex(65536);
                    servers.push(tokio::task::spawn_local(inspector.clone().serve(server, true)));
                    let (mut client, driver) = hyper::client::conn::http2::handshake(LocalExecutor, TokioIo::new(app)).await.unwrap();
                    drivers.push(tokio::task::spawn_local(driver));
                    for _ in 0..if clients.len() < 2 { 16 } else { 0 } {
                        requests.push(tokio::task::spawn_local(client.send_request(Request::builder()
                            .uri("http://fixture.test/pending").body(full(vec![])).unwrap())));
                        received.recv().await.unwrap();
                        assert_eq!(upstream_establish.available_permits(), 8);
                    }
                    clients.push(client);
                }
                assert!(requests.iter().all(|r| !r.is_finished()));
                assert_eq!(transactions.available_permits(), 0);
                let rejected = clients[2].send_request(Request::builder().uri("http://fixture.test/overflow")
                    .body(full(vec![])).unwrap()).await.unwrap();
                assert_eq!(rejected.status(), 503);
                drop(rejected);
                drop(clients);
                for request in requests { request.abort(); let _ = request.await; }
                for driver in drivers { driver.abort(); let _ = driver.await; }
                for server in servers { let _ = server.await.unwrap(); }
                assert_eq!(transactions.available_permits(), 32);
                assert_eq!(upstream_establish.available_permits(), 8);
                peer.abort();
            }).await.expect("pending response test timed out");
        }).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn scripts_select_after_request_rewrite_with_full_body() {
        tokio::task::LocalSet::new().run_until(async {
            let module = r#"[Rewrite]
request if ${url} ~= /fixture/ then request.header.add("X-Once", "yes") | request.header.set("X-Select", "new")
[Script]
request if ${request.header['X-Select']} == "old" then script("old.js")
request if ${request.header['X-Select']} == "new" then script("new.js") with requires_body=true
"#;
            let ir = oryn_module::parse(module, Some(oryn_module::ModuleFormat::Loon)).unwrap();
            let resources = [
                ("old.js".into(), b"$done({response:{status:500,body:'wrong'}});".as_slice().into()),
                ("new.js".into(), b"$done({response:{status:200,body:$request.body+'|'+$request.headers['X-Once']}});".as_slice().into()),
            ].into();
            let plan = oryn_http_inspect::compile_module(&ir, &Default::default(), &resources).unwrap();
            let inspector = Inspector {
                scripts: Arc::new(crate::scripts::ScriptHost::new(None)), plan: Rc::new(plan),
                outbound: Arc::new(Peer("127.0.0.1:1".parse().unwrap())),
                origin:"http://fixture.test".into(), original_target: None, skip_verify:false,
                transactions:Some(Arc::new(Semaphore::new(32))),
                bodies:Arc::new(Semaphore::new(body_budget_pages(6 * 1024 * 1024))),
                upstream_establish: Arc::new(Semaphore::new(8)),
                max_body: oryn_http_inspect::MAX_BODY,
            };
            let (app, server) = tokio::io::duplex(65536);
            let serving = tokio::task::spawn_local(inspector.serve(server, false));
            let (mut client, driver) = hyper::client::conn::http1::handshake(TokioIo::new(app)).await.unwrap();
            let driving = tokio::task::spawn_local(driver);
            let response = client.send_request(Request::builder().method("POST").uri("http://fixture.test/api")
                .header("X-Select", "old").body(full(b"nonempty-body".to_vec())).unwrap()).await.unwrap();
            assert_eq!(response.status(),200);
            assert_eq!(response.into_body().collect().await.unwrap().to_bytes(), "nonempty-body|yes");
            drop(client); driving.abort(); serving.abort();
        }).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unrelated_upload_streams_and_response_selection_is_original() {
        tokio::task::LocalSet::new().run_until(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr=listener.local_addr().unwrap();
            let peer=tokio::task::spawn_local(async move {
                let (socket,_) = listener.accept().await.unwrap();
                let service=service_fn(|req:Request<Incoming>| async move {
                    let b=req.into_body().collect().await.unwrap().to_bytes();
                    assert_eq!(b.len(), oryn_http_inspect::MAX_BODY+1);
                    Ok::<_,Infallible>(Response::builder().header("X-State","old")
                        .body(full(b"original-body".to_vec())).unwrap())
                });
                let _=hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(socket),service).await;
            });
            let ir=oryn_module::parse(r#"[Rewrite]
request if ${url} ~= /a\.example/ then request.header.set("X", "yes")
request if ${url} ~= /b\.example/ then request.json.replace("value", 2)
response if ${url} ~= /fixture/ then response.header.set("X-State", "new")
[Script]
response if ${url} ~= /fixture/ && ${response.header['X-State']} == "old" then script("old.js") with requires_body=true
response if ${url} ~= /fixture/ && ${response.header['X-State']} == "new" then script("new.js") with requires_body=true
"#,Some(oryn_module::ModuleFormat::Loon)).unwrap();
            let resources=[("old.js".into(),b"$done({body:$response.body+'|'+$response.headers['X-State']});".as_slice().into()),
                ("new.js".into(),b"$done({body:'wrong'});".as_slice().into())].into();
            let plan=oryn_http_inspect::compile_module(&ir,&Default::default(),&resources).unwrap();
            let inspector=Inspector { scripts:Arc::new(crate::scripts::ScriptHost::new(None)),plan:Rc::new(plan),outbound:Arc::new(Peer(addr)),origin:"http://fixture.test".into(),original_target:None,skip_verify:false,transactions:Some(Arc::new(Semaphore::new(32))),bodies:Arc::new(Semaphore::new(body_budget_pages(6*1024*1024))),upstream_establish:Arc::new(Semaphore::new(8)),max_body:oryn_http_inspect::MAX_BODY };
            let (app,server)=tokio::io::duplex(65536);
            let serving=tokio::task::spawn_local(inspector.serve(server,false));
            let (mut client,driver)=hyper::client::conn::http1::handshake(TokioIo::new(app)).await.unwrap();
            let driving=tokio::task::spawn_local(driver);
            let response=client.send_request(Request::builder().method("POST").uri("http://fixture.test/api")
                .body(full(vec![b'x';oryn_http_inspect::MAX_BODY+1])).unwrap()).await.unwrap();
            assert_eq!(response.status(),200);
            assert_eq!(response.into_body().collect().await.unwrap().to_bytes(),"original-body|new");
            drop(client); driving.abort(); serving.abort(); peer.abort();
        }).await;
    }

    async fn fixture(h2: bool, upstream_h2: bool) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut upstream_ca =
            oryn_mitm::CertificateAuthority::generate("Upstream fixture CA").unwrap();
        let upstream_tls = upstream_ca.server_config("fixture.test", true).unwrap();
        let peer = tokio::task::spawn_local(async move {
            let mut tasks = vec![];
            for _ in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                if upstream_h2 {
                    let tls = tokio_rustls::TlsAcceptor::from(upstream_tls.clone())
                        .accept(s)
                        .await
                        .unwrap();
                    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                    tasks.push(tokio::task::spawn_local(async move {
                        let service = service_fn(|_req: Request<Incoming>| async {
                            let mut trailers = http::HeaderMap::new();
                            trailers.insert(
                                "x-fixture-trailer",
                                http::HeaderValue::from_static("kept"),
                            );
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .header("Content-Type", "application/json")
                                    .body(full_trailers(
                                        br#"{"ad":true,"ok":1}"#.to_vec(),
                                        Some(trailers),
                                    ))
                                    .unwrap(),
                            )
                        });
                        let _ = hyper::server::conn::http2::Builder::new(LocalExecutor)
                            .serve_connection(TokioIo::new(tls), service)
                            .await;
                    }));
                } else {
                    let mut header = vec![];
                    while !header.ends_with(b"\r\n\r\n") {
                        header.push(s.read_u8().await.unwrap());
                        assert!(header.len() < 32768);
                    }
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n12\r\n{\"ad\":true,\"ok\":1}\r\n0\r\n\r\n").await.unwrap();
                }
            }
            for task in tasks {
                let _ = task.await;
            }
        });
        let ir = oryn_module::parse(
            "[Body Rewrite]\nhttp-response-jq ^https?://fixture.test/ 'del(.ad)'",
            None,
        )
        .unwrap();
        let plan = oryn_http_inspect::compile_module(&ir, &Default::default(), &Default::default())
            .unwrap();
        let inspector = Inspector {
            scripts: Arc::new(crate::scripts::ScriptHost::new(None)),
            plan: Rc::new(plan),
            outbound: Arc::new(Peer(addr)),
            origin: if upstream_h2 {
                "https://fixture.test".into()
            } else {
                "http://fixture.test".into()
            },
            original_target: None,
            skip_verify: upstream_h2, // 测试上游是独立自签 CA；产品默认严格验证。
            transactions: Some(Arc::new(Semaphore::new(32))),
            upstream_establish: Arc::new(Semaphore::new(8)),
            bodies: Arc::new(Semaphore::new(body_budget_pages(6 * 1024 * 1024))),
            max_body: oryn_http_inspect::MAX_BODY,
        };
        let (app, local) = tokio::io::duplex(65536);
        let mut ca = oryn_mitm::CertificateAuthority::generate("Oryn Test CA").unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(
                ca.material().certificate_der.clone(),
            ))
            .unwrap();
        let server = ca.server_config("fixture.test", h2).unwrap();
        let mut client = rustls::ClientConfig::builder_with_provider(oryn_tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![if h2 {
            b"h2".to_vec()
        } else {
            b"http/1.1".to_vec()
        }];
        let server_task = tokio::task::spawn_local(async move {
            let tls = tokio_rustls::TlsAcceptor::from(server)
                .accept(local)
                .await
                .unwrap();
            assert_eq!(
                tls.get_ref().1.alpn_protocol(),
                Some(if h2 {
                    b"h2".as_slice()
                } else {
                    b"http/1.1".as_slice()
                })
            );
            inspector.serve(tls, h2).await.unwrap();
        });
        let tls = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(oryn_tls::server_name("fixture.test").unwrap(), app)
            .await
            .unwrap();
        if h2 {
            let (mut tx, c) =
                hyper::client::conn::http2::handshake(LocalExecutor, TokioIo::new(tls))
                    .await
                    .unwrap();
            let driver = tokio::task::spawn_local(async move {
                let _ = c.await;
            });
            let a = tx.send_request(
                Request::builder()
                    .uri("https://fixture.test/a")
                    .body(full(vec![]))
                    .unwrap(),
            );
            let b = tx.send_request(
                Request::builder()
                    .uri("https://fixture.test/b")
                    .body(full(vec![]))
                    .unwrap(),
            );
            let (a, b) = tokio::join!(a, b);
            for response in [a, b] {
                let r = response.unwrap();
                assert_eq!(r.version(), Version::HTTP_2);
                let collected = r.into_body().collect().await.unwrap();
                assert_eq!(
                    collected
                        .trailers()
                        .and_then(|h| h.get("x-fixture-trailer"))
                        .and_then(|v| v.to_str().ok()),
                    Some("kept")
                );
                assert_eq!(collected.to_bytes(), Bytes::from_static(br#"{"ok":1}"#));
            }
            drop(tx);
            driver.abort();
            let _ = driver.await;
        } else {
            let (mut tx, c) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .unwrap();
            let driver = tokio::task::spawn_local(async move {
                let _ = c.await;
            });
            for p in ["/a", "/b"] {
                tx.ready().await.unwrap();
                let r = tx
                    .send_request(
                        Request::builder()
                            .uri(p)
                            .header("host", "fixture.test")
                            .header("te", "trailers")
                            .body(full(vec![]))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let collected = r.into_body().collect().await.unwrap();
                if upstream_h2 {
                    assert_eq!(
                        collected
                            .trailers()
                            .and_then(|h| h.get("x-fixture-trailer"))
                            .and_then(|v| v.to_str().ok()),
                        Some("kept")
                    );
                }
                assert_eq!(collected.to_bytes(), Bytes::from_static(br#"{"ok":1}"#));
            }
            drop(tx);
            driver.abort();
            let _ = driver.await;
        }
        peer.await.unwrap();
        server_task.abort();
        let _ = server_task.await;
    }
    #[tokio::test]
    async fn tls_http1_rewrites_chunked_and_keepalive() {
        tokio::task::LocalSet::new()
            .run_until(async {
                tokio::time::timeout(Duration::from_secs(10), fixture(false, false))
                    .await
                    .unwrap()
            })
            .await;
    }
    #[tokio::test]
    async fn tls_http1_client_to_http2_upstream() {
        tokio::task::LocalSet::new()
            .run_until(async {
                tokio::time::timeout(Duration::from_secs(10), fixture(false, true))
                    .await
                    .unwrap()
            })
            .await;
    }
    #[tokio::test]
    async fn tls_http2_concurrent_streams_rewrite() {
        tokio::task::LocalSet::new()
            .run_until(async {
                tokio::time::timeout(Duration::from_secs(10), fixture(true, true))
                    .await
                    .unwrap()
            })
            .await;
    }

    /// 请求脚本点名的出口必须真正拨出去，策略头不能出现在上游请求里。
    #[tokio::test(flavor = "current_thread")]
    async fn script_policy_dials_the_named_outbound() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        tokio::task::LocalSet::new()
            .run_until(async {
                tokio::time::timeout(Duration::from_secs(10), async {
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    let policy_hits = Arc::new(AtomicUsize::new(0));
                    let direct_hits = Arc::new(AtomicUsize::new(0));
                    tokio::task::spawn_local(async move {
                        let (mut sock, _) = listener.accept().await.unwrap();
                        let mut buf = [0u8; 2048];
                        let n = sock.read(&mut buf).await.unwrap();
                        let text = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                        assert!(!text.contains("x-surge-policy"), "{text}");
                        assert!(text.starts_with("get /play "), "{text}");
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                            .await;
                    });
                    struct Marked {
                        tag: &'static str,
                        addr: Option<std::net::SocketAddr>,
                        hits: Arc<AtomicUsize>,
                    }
                    #[async_trait::async_trait]
                    impl Outbound for Marked {
                        fn tag(&self) -> &str {
                            self.tag
                        }
                        fn kind(&self) -> &'static str {
                            "test"
                        }
                        async fn connect_tcp(&self, _: &TargetAddr) -> io::Result<oryn_outbound::BoxStream> {
                            self.hits.fetch_add(1, SeqCst);
                            let Some(addr) = self.addr else {
                                return Err(io::Error::other("original outbound was dialed"));
                            };
                            Ok(Box::new(tokio::net::TcpStream::connect(addr).await?))
                        }
                        async fn bind_udp(&self, _: &TargetAddr) -> io::Result<Box<dyn oryn_outbound::PacketConn>> {
                            Err(io::Error::other("no udp"))
                        }
                    }
                    let config = oryn_config::parse_config("rules: ['MATCH,DIRECT']").unwrap();
                    let sets = Arc::new(oryn_router::RuleSetStore::new(&[]));
                    let router = oryn_router::Router::new(&config, sets.clone(), Arc::new(oryn_router::GeoIp::default()));
                    let dns = Arc::new(oryn_dns::DnsEngine::new(config.dns.clone(), vec![], sets));
                    let routing = Arc::new(oryn_dns::Routing {
                        router,
                        outbounds: vec![
                            Arc::new(Marked { tag: "DIRECT", addr: None, hits: direct_hits.clone() }) as Arc<dyn Outbound>,
                            Arc::new(Marked { tag: "HK", addr: Some(addr), hits: policy_hits.clone() }),
                        ],
                    });
                    let scripts = Arc::new(crate::scripts::ScriptHost::new(None));
                    scripts.set_network(routing, dns);
                    let ir = oryn_module::parse(
                        "[Script]\npick = type=http-request, pattern=^http://example\\.test/, ability=http-client-policy, script-path=p.js\n",
                        Some(oryn_module::ModuleFormat::Surge),
                    )
                    .unwrap();
                    let mut resources = oryn_module::Resources::new();
                    resources.insert(
                        "p.js".into(),
                        std::sync::Arc::<[u8]>::from(
                            &b"$done({policy:'HK', headers:{Host:'example.test','X-Surge-Policy':'HK'}});"[..],
                        ),
                    );
                    let plan = oryn_http_inspect::compile_module(&ir, &Default::default(), &resources).unwrap();
                    assert!(plan.warnings.iter().all(|w| !w.contains("skipped")), "{:?}", plan.warnings);
                    let inspector = Inspector {
                        scripts,
                        plan: Rc::new(plan),
                        outbound: Arc::new(Marked { tag: "DIRECT", addr: None, hits: direct_hits.clone() }),
                        origin: "http://example.test".into(),
                        original_target: None,
                        skip_verify: false,
                        transactions: Some(Arc::new(Semaphore::new(4))),
                        upstream_establish: Arc::new(Semaphore::new(4)),
                        bodies: Arc::new(Semaphore::new(body_budget_pages(6 * 1024 * 1024))),
                        max_body: oryn_http_inspect::MAX_BODY,
                    };
                    let (mut client, server) = tokio::io::duplex(8192);
                    let serve = tokio::task::spawn_local(async move {
                        let result = inspector.serve(server, false).await;
                        result
                    });
                    client
                        .write_all(b"GET /play HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n")
                        .await
                        .unwrap();
                    let mut response = vec![0u8; 512];
                    let n = tokio::time::timeout(Duration::from_secs(3), client.read(&mut response))
                        .await
                        .expect("no HTTP response")
                        .unwrap();
                    let text = String::from_utf8_lossy(&response[..n]);
                    assert!(text.contains("200"), "{text}");
                    assert!(text.contains("ok"), "{text}");
                    assert_eq!(policy_hits.load(SeqCst), 1, "named outbound was not dialed");
                    assert_eq!(direct_hits.load(SeqCst), 0, "original outbound was dialed");
                    drop(client);
                    let _ = serve.await;
                })
                .await
                .unwrap();
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn four_mib_text_and_binary_response_scripts_succeed() {
        tokio::task::LocalSet::new().run_until(async {
            for binary in [false, true] {
                let payload = if binary {
                    vec![0x5au8; oryn_http_inspect::MAX_BODY]
                } else {
                    vec![b'a'; oryn_http_inspect::MAX_BODY]
                };
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let upstream_body = payload.clone();
                let peer = tokio::task::spawn_local(async move {
                    let (socket, _) = listener.accept().await.unwrap();
                    let service = service_fn(move |_req: Request<Incoming>| {
                        let body = upstream_body.clone();
                        async move {
                            Ok::<_, Infallible>(Response::builder().body(full(body)).unwrap())
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(socket), service)
                        .await;
                });
                let module = if binary {
                    "[Script]\ntransform = type=http-response, pattern=^http://fixture\\.test/big$, script-path=s.js, requires-body=true, binary-body-mode=true"
                } else {
                    "[Script]\ntransform = type=http-response, pattern=^http://fixture\\.test/big$, script-path=s.js, requires-body=true"
                };
                let ir = oryn_module::parse(module, Some(oryn_module::ModuleFormat::Surge)).unwrap();
                let script_code: &[u8] = if binary {
                    b"let b = new Uint8Array($response.body); b[0] = 0xa5; $done({body: b});"
                } else {
                    b"let s = $response.body; $done({body: 'Z' + s.slice(1)});"
                };
                let resources = [("s.js".into(), script_code.into())].into();
                let plan = oryn_http_inspect::compile_module(&ir, &Default::default(), &resources).unwrap();
                let inspector = Inspector {
                    scripts: Arc::new(crate::scripts::ScriptHost::new(None)),
                    plan: Rc::new(plan),
                    outbound: Arc::new(Peer(addr)),
                    origin: "http://fixture.test".into(),
                    original_target: None,
                    skip_verify: false,
                    transactions: Some(Arc::new(Semaphore::new(32))),
                    upstream_establish: Arc::new(Semaphore::new(8)),
                    bodies: Arc::new(Semaphore::new(body_budget_pages(6 * 1024 * 1024))),
                    max_body: oryn_http_inspect::MAX_BODY,
                };
                let (app, server) = tokio::io::duplex(65536);
                let serving = tokio::task::spawn_local(inspector.serve(server, false));
                let (mut client, driver) = hyper::client::conn::http1::handshake(TokioIo::new(app)).await.unwrap();
                let driving = tokio::task::spawn_local(driver);
                let response = client
                    .send_request(
                        Request::builder()
                            .method("GET")
                            .uri("http://fixture.test/big")
                            .body(full(vec![]))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), 200);
                let got = response.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(got.len(), oryn_http_inspect::MAX_BODY);
                assert_eq!(got[0], if binary { 0xa5 } else { b'Z' });
                assert_eq!(got[1], if binary { 0x5a } else { b'a' });
                drop(client);
                driving.abort();
                serving.abort();
                peer.abort();
            }
        }).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn page_weighted_budget_allows_many_concurrent_small_bodies() {
        tokio::task::LocalSet::new().run_until(async {
            let budget = Arc::new(Semaphore::new(body_budget_pages(6 * 1024 * 1024)));
            // 与旧固定 2 条计数相比，6 MiB 页预算应允许 >2 条小正文并发占用；同时阻止两条 4 MiB 并发缓冲。
            let small_count = 8usize;
            let mut responses = Vec::new();
            let mut guards = Vec::new();
            let ir = oryn_module::parse(
                "[Script]\ns = type=http-response, pattern=^http://fixture\\.test/small$, script-path=s.js, requires-body=true",
                Some(oryn_module::ModuleFormat::Surge),
            )
            .unwrap();
            let resources = [("s.js".into(), b"$done({body: $response.body + '!'});".as_slice().into())].into();
            let plan = Rc::new(oryn_http_inspect::compile_module(&ir, &Default::default(), &resources).unwrap());

            for _ in 0..small_count {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let peer = tokio::task::spawn_local(async move {
                    let (socket, _) = listener.accept().await.unwrap();
                    let service = service_fn(|_req: Request<Incoming>| async move {
                        Ok::<_, Infallible>(Response::builder().body(full(vec![b'x'; 16 * 1024])).unwrap())
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(socket), service)
                        .await;
                });
                let inspector = Inspector {
                    scripts: Arc::new(crate::scripts::ScriptHost::new(None)),
                    plan: plan.clone(),
                    outbound: Arc::new(Peer(addr)),
                    origin: "http://fixture.test".into(),
                    original_target: None,
                    skip_verify: false,
                    transactions: Some(Arc::new(Semaphore::new(32))),
                    upstream_establish: Arc::new(Semaphore::new(32)),
                    bodies: budget.clone(),
                    max_body: oryn_http_inspect::MAX_BODY,
                };
                let (app, server) = tokio::io::duplex(65536);
                let serving = tokio::task::spawn_local(inspector.serve(server, false));
                let (mut client, driver) = hyper::client::conn::http1::handshake(TokioIo::new(app)).await.unwrap();
                let driving = tokio::task::spawn_local(driver);
                let response = client
                    .send_request(Request::builder().method("GET").uri("http://fixture.test/small").body(full(vec![])).unwrap())
                    .await
                    .unwrap();
                responses.push(response);
                guards.push((client, driving, serving, peer));
            }
            for response in responses {
                let bytes = response.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(bytes.len(), 16 * 1024 + 1);
                assert!(bytes.ends_with(b"!"));
            }
            drop(guards);

            let four_mib_pages = u32::try_from(body_budget_pages(4 * 1024 * 1024)).unwrap();
            let first = budget.clone().try_acquire_many_owned(four_mib_pages).unwrap();
            assert!(budget.clone().try_acquire_many_owned(four_mib_pages).is_err());
            drop(first);
            assert!(budget.clone().try_acquire_many_owned(four_mib_pages).is_ok());
        }).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn normalizes_default_port_and_strips_unsupported_accept_encoding_for_rewrites() {
        tokio::task::LocalSet::new().run_until(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let seen_ae = Arc::new(std::sync::Mutex::new(String::new()));
            let seen_ae_peer = Arc::clone(&seen_ae);
            let peer = tokio::task::spawn_local(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let service = service_fn(move |req: Request<Incoming>| {
                    let seen = Arc::clone(&seen_ae_peer);
                    async move {
                        let ae = req
                            .headers()
                            .get("accept-encoding")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        *seen.lock().unwrap() = ae;
                        Ok::<_, Infallible>(
                            Response::builder()
                                .header("Content-Type", "application/json")
                                .body(full(br#"{"ad":true,"ok":1}"#.to_vec()))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(socket), service)
                    .await;
            });
            // 规则要求 URL 不含 `:80` 默认端口。
            let ir = oryn_module::parse(
                "[Body Rewrite]\nhttp-response-jq ^http://fixture\\.test/feed$ 'del(.ad)'\n",
                Some(oryn_module::ModuleFormat::Surge),
            )
            .unwrap();
            let plan = oryn_http_inspect::compile_module(&ir, &Default::default(), &Default::default()).unwrap();
            let inspector = Inspector {
                scripts: Arc::new(crate::scripts::ScriptHost::new(None)),
                plan: Rc::new(plan),
                outbound: Arc::new(Peer(addr)),
                origin: "http://fixture.test:80".into(),
                original_target: None,
                skip_verify: false,
                transactions: Some(Arc::new(Semaphore::new(8))),
                upstream_establish: Arc::new(Semaphore::new(8)),
                bodies: Arc::new(Semaphore::new(body_budget_pages(6 * 1024 * 1024))),
                max_body: oryn_http_inspect::MAX_BODY,
            };
            let (app, server) = tokio::io::duplex(65536);
            let serving = tokio::task::spawn_local(inspector.serve(server, false));
            let (mut client, driver) = hyper::client::conn::http1::handshake(TokioIo::new(app)).await.unwrap();
            let driving = tokio::task::spawn_local(driver);
            let response = client
                .send_request(
                    Request::builder()
                        .uri("/feed")
                        .header("Host", "fixture.test:80")
                        .header("Accept-Encoding", "gzip, deflate, br, zstd")
                        .body(full(vec![]))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            let got = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(got, Bytes::from_static(br#"{"ok":1}"#));
            let ae = seen_ae.lock().unwrap().clone();
            assert_eq!(ae, "gzip, deflate, br");
            drop(client);
            driving.abort();
            serving.abort();
            peer.abort();
        }).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn grpc_over_http2_local_and_script_responses_send_status_in_trailers() {
        tokio::task::LocalSet::new().run_until(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let peer = tokio::task::spawn_local(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    tokio::task::spawn_local(async move {
                        let service = service_fn(|_req: Request<Incoming>| async move {
                            let mut trailers = http::HeaderMap::new();
                            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .header("content-type", "application/grpc")
                                    .body(full_trailers(vec![0, 0, 0, 0, 1, 0x2a], Some(trailers)))
                                    .unwrap(),
                            )
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(socket), service)
                            .await;
                    });
                }
            });

            let mut resources = oryn_http_inspect::Resources::new();
            resources.insert(
                "empty.js".into(),
                Arc::<[u8]>::from(
                    &b"$done({response:{status:200,headers:{'Content-Type':'application/grpc','grpc-status':'0','grpc-message':''}}});"[..],
                ),
            );
            resources.insert(
                "resp.js".into(),
                Arc::<[u8]>::from(
                    &b"const h=Object.assign({},$response.headers);h['grpc-status']='0';$done({headers:h,body:$response.body});"[..],
                ),
            );
            let ir = oryn_module::parse(
                "[Map Local]\n\
                 ^http://grpc\\.test/svc/DefaultWords$ data-type=base64 data=\"AAAAAAA=\" status-code=200 header=\"Content-Type:application/grpc|Content-Length:5|grpc-status:0\"\n\
                 [Script]\n\
                 empty = type=http-request, pattern=^http://grpc\\.test/svc/Empty$, script-path=empty.js\n\
                 resp = type=http-response, pattern=^http://grpc\\.test/svc/View$, requires-body=1, binary-body-mode=1, script-path=resp.js\n",
                Some(oryn_module::ModuleFormat::Surge),
            )
            .unwrap();
            let plan = oryn_http_inspect::compile_module(&ir, &Default::default(), &resources).unwrap();
            let inspector = Inspector {
                scripts: Arc::new(crate::scripts::ScriptHost::new(None)),
                plan: Rc::new(plan),
                outbound: Arc::new(Peer(addr)),
                origin: "http://grpc.test".into(),
                original_target: None,
                skip_verify: false,
                transactions: Some(Arc::new(Semaphore::new(16))),
                upstream_establish: Arc::new(Semaphore::new(8)),
                bodies: Arc::new(Semaphore::new(body_budget_pages(6 * 1024 * 1024))),
                max_body: oryn_http_inspect::MAX_BODY,
            };
            let (app, server) = tokio::io::duplex(65536);
            let serving = tokio::task::spawn_local(inspector.serve(server, true));
            let (mut client, driver) =
                hyper::client::conn::http2::handshake(LocalExecutor, TokioIo::new(app))
                    .await
                    .unwrap();
            let driving = tokio::task::spawn_local(driver);

            // 1. Map Local 带 5 字节空帧的 gRPC 响应：grpc-status 在 HTTP/2 trailers 中。
            let r1 = client
                .send_request(
                    Request::builder()
                        .method("POST")
                        .uri("http://grpc.test/svc/DefaultWords")
                        .header("content-type", "application/grpc")
                        .body(full(vec![0, 0, 0, 0, 0]))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r1.status(), 200);
            assert!(r1.headers().get("grpc-status").is_none());
            assert!(r1.headers().get("content-length").is_none());
            let c1 = r1.into_body().collect().await.unwrap();
            assert_eq!(
                c1.trailers().and_then(|t| t.get("grpc-status")).and_then(|v| v.to_str().ok()),
                Some("0")
            );
            assert_eq!(c1.to_bytes(), Bytes::from_static(&[0, 0, 0, 0, 0]));

            // 2. 空正文 gRPC 本地响应（Trailers-Only）：grpc-status 留在初始头中。
            let r2 = client
                .send_request(
                    Request::builder()
                        .method("POST")
                        .uri("http://grpc.test/svc/Empty")
                        .header("content-type", "application/grpc")
                        .body(full(vec![0, 0, 0, 0, 0]))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r2.status(), 200);
            assert_eq!(
                r2.headers().get("grpc-status").and_then(|v| v.to_str().ok()),
                Some("0")
            );
            let c2 = r2.into_body().collect().await.unwrap();
            assert!(c2.to_bytes().is_empty());

            // 3. 上游 gRPC 响应经 response 脚本改写（脚本往 headers 补写了 grpc-status）：
            //    初始头不重复带 grpc-status，trailers 正确送达 grpc-status: 0。
            let r3 = client
                .send_request(
                    Request::builder()
                        .method("POST")
                        .uri("http://grpc.test/svc/View")
                        .header("content-type", "application/grpc")
                        .body(full(vec![0, 0, 0, 0, 0]))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r3.status(), 200);
            assert!(r3.headers().get("grpc-status").is_none());
            assert!(r3.headers().get("content-length").is_none());
            let c3 = r3.into_body().collect().await.unwrap();
            assert_eq!(
                c3.trailers().and_then(|t| t.get("grpc-status")).and_then(|v| v.to_str().ok()),
                Some("0")
            );
            assert_eq!(c3.to_bytes(), Bytes::from_static(&[0, 0, 0, 0, 1, 0x2a]));

            drop(client);
            driving.abort();
            serving.abort();
            peer.abort();
        }).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn https_mitm_strips_alt_svc_header() {
        tokio::task::LocalSet::new().run_until(async {
            let mut ca = oryn_mitm::CertificateAuthority::generate("AltSvc Test CA").unwrap();
            let upstream_cfg = ca.server_config("alt.example.test", true).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let peer = tokio::task::spawn_local(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let tls = tokio_rustls::TlsAcceptor::from(upstream_cfg)
                    .accept(socket)
                    .await
                    .unwrap();
                let service = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .header("alt-svc", "h3=\":443\"; ma=86400, h3-29=\":443\"; ma=86400")
                            .body(full(b"ok".to_vec()))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http2::Builder::new(LocalExecutor)
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });

            let server_cfg = ca.server_config("alt.example.test", true).unwrap();
            let inspector = Inspector {
                scripts: Arc::new(crate::scripts::ScriptHost::new(None)),
                plan: Rc::new(Plan::default()),
                outbound: Arc::new(Peer(addr)),
                origin: "https://alt.example.test".into(),
                original_target: None,
                skip_verify: true,
                transactions: Some(Arc::new(Semaphore::new(8))),
                upstream_establish: Arc::new(Semaphore::new(8)),
                bodies: Arc::new(Semaphore::new(body_budget_pages(1024 * 1024))),
                max_body: oryn_http_inspect::MAX_BODY,
            };
            let (app, server) = tokio::io::duplex(65536);
            let serving = tokio::task::spawn_local(async move {
                let tls = tokio_rustls::TlsAcceptor::from(server_cfg)
                    .accept(server)
                    .await
                    .unwrap();
                let _ = inspector.serve(tls, true).await;
            });
            let client_tls = oryn_tls::connect(app, "alt.example.test", &[b"h2"], true)
                .await
                .unwrap();
            let (mut client, driver) =
                hyper::client::conn::http2::handshake(LocalExecutor, TokioIo::new(client_tls))
                    .await
                    .unwrap();
            let driving = tokio::task::spawn_local(driver);
            let resp = client
                .send_request(
                    Request::builder()
                        .method("GET")
                        .uri("https://alt.example.test/")
                        .body(full(vec![]))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            assert!(
                resp.headers().get("alt-svc").is_none(),
                "MITM HTTPS response must strip Alt-Svc: {:?}",
                resp.headers()
            );
            drop(client);
            driving.abort();
            serving.abort();
            peer.abort();
        })
        .await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn head_local_response_omits_body_over_h2_and_h1() {
        tokio::task::LocalSet::new().run_until(async {
            let module_text = concat!(
                "[Map Local]\n",
                r#"^https://head\.example\.test/api/meta$ data-type=file data="meta.json" status-code=200 header="Content-Type:application/json; charset=utf-8|X-App-Version:1.2.3""#,
                "\n[Script]\n",
                r#"head-script = type=http-request, pattern=^https://head\.example\.test/api/script$, script-path=mock.js"#,
                "\n",
            );
            let ir = oryn_module::parse(module_text, Some(oryn_module::ModuleFormat::Surge)).unwrap();
            let mut resources = oryn_http_inspect::Resources::new();
            let payload = br#"{"name":"demo","enabled":true}"#;
            resources.insert("meta.json".into(), Arc::from(payload.as_slice()));
            resources.insert(
                "mock.js".into(),
                Arc::from(&br#"$done({response:{status:200,headers:{"Content-Type":"application/json","X-From-Script":"yes"},body:'{"ok":true}'}});"#[..]),
            );
            let plan = oryn_http_inspect::compile_module(&ir, &Default::default(), &resources).unwrap();
            let dummy_addr: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();

            for use_h2 in [true, false] {
                let inspector = Inspector {
                    scripts: Arc::new(crate::scripts::ScriptHost::new(None)),
                    plan: Rc::new(plan.clone()),
                    outbound: Arc::new(Peer(dummy_addr)),
                    origin: "https://head.example.test".into(),
                    original_target: None,
                    skip_verify: true,
                    transactions: Some(Arc::new(Semaphore::new(8))),
                    upstream_establish: Arc::new(Semaphore::new(8)),
                    bodies: Arc::new(Semaphore::new(body_budget_pages(1024 * 1024))),
                    max_body: oryn_http_inspect::MAX_BODY,
                };
                let (app, server) = tokio::io::duplex(65536);
                let serving = tokio::task::spawn_local(inspector.serve(server, use_h2));
                if use_h2 {
                    let (mut client, driver) =
                        hyper::client::conn::http2::handshake(LocalExecutor, TokioIo::new(app))
                            .await
                            .unwrap();
                    let driving = tokio::task::spawn_local(driver);

                    let r1 = client
                        .send_request(
                            Request::builder()
                                .method("HEAD")
                                .uri("https://head.example.test/api/meta")
                                .body(full(vec![]))
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    assert_eq!(r1.status(), 200);
                    assert_eq!(
                        r1.headers().get("x-app-version").and_then(|v| v.to_str().ok()),
                        Some("1.2.3")
                    );
                    assert_eq!(
                        r1.headers().get("content-length").and_then(|v| v.to_str().ok()),
                        Some(payload.len().to_string().as_str())
                    );
                    let b1 = r1.into_body().collect().await.unwrap().to_bytes();
                    assert!(b1.is_empty(), "H2 HEAD Map Local must send empty body");

                    let r2 = client
                        .send_request(
                            Request::builder()
                                .method("HEAD")
                                .uri("https://head.example.test/api/script")
                                .body(full(vec![]))
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    assert_eq!(r2.status(), 200);
                    assert_eq!(
                        r2.headers().get("x-from-script").and_then(|v| v.to_str().ok()),
                        Some("yes")
                    );
                    let b2 = r2.into_body().collect().await.unwrap().to_bytes();
                    assert!(b2.is_empty(), "H2 HEAD local script response must send empty body");

                    // GET 仍正常返回完整正文
                    let r3 = client
                        .send_request(
                            Request::builder()
                                .method("GET")
                                .uri("https://head.example.test/api/meta")
                                .body(full(vec![]))
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    assert_eq!(r3.status(), 200);
                    let b3 = r3.into_body().collect().await.unwrap().to_bytes();
                    assert_eq!(b3.as_ref(), payload);

                    drop(client);
                    driving.abort();
                } else {
                    let (mut client, driver) =
                        hyper::client::conn::http1::handshake(TokioIo::new(app))
                            .await
                            .unwrap();
                    let driving = tokio::task::spawn_local(driver);

                    let r1 = client
                        .send_request(
                            Request::builder()
                                .method("HEAD")
                                .uri("/api/meta")
                                .header("host", "head.example.test")
                                .body(full(vec![]))
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    assert_eq!(r1.status(), 200);
                    assert_eq!(
                        r1.headers().get("x-app-version").and_then(|v| v.to_str().ok()),
                        Some("1.2.3")
                    );
                    assert_eq!(
                        r1.headers().get("content-length").and_then(|v| v.to_str().ok()),
                        Some(payload.len().to_string().as_str())
                    );
                    let b1 = r1.into_body().collect().await.unwrap().to_bytes();
                    assert!(b1.is_empty(), "H1 HEAD Map Local must send empty body");

                    drop(client);
                    driving.abort();
                }
                serving.abort();
            }
        })
        .await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn response_script_body_change_strips_stale_etag_and_md5() {
        tokio::task::LocalSet::new().run_until(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let peer = tokio::task::spawn_local(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    tokio::task::spawn_local(async move {
                        let service = service_fn(|_req: Request<Incoming>| async move {
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .header("content-type", "application/json")
                                    .header("etag", "\"upstream-v1\"")
                                    .header("content-md5", "deadbeef==")
                                    .body(full(br#"{"v":1}"#.to_vec()))
                                    .unwrap(),
                            )
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(socket), service)
                            .await;
                    });
                }
            });

            let module_text = concat!(
                "[Script]\n",
                r#"strip-etag = type=http-response, pattern=^http://etag\.test/strip$, requires-body=1, script-path=strip.js"#,
                "\n",
                r#"custom-etag = type=http-response, pattern=^http://etag\.test/custom$, requires-body=1, script-path=custom.js"#,
                "\n",
            );
            let ir = oryn_module::parse(module_text, Some(oryn_module::ModuleFormat::Surge)).unwrap();
            let mut resources = oryn_http_inspect::Resources::new();
            resources.insert(
                "strip.js".into(),
                Arc::from(&br#"$done({headers:$response.headers,body:'{"v":2}'});"#[..]),
            );
            resources.insert(
                "custom.js".into(),
                Arc::from(&br#"const h = Object.assign({}, $response.headers, {ETag:'"script-v2"'}); $done({headers:h,body:'{"v":2}'});"#[..]),
            );
            let plan = oryn_http_inspect::compile_module(&ir, &Default::default(), &resources).unwrap();
            let inspector = Inspector {
                scripts: Arc::new(crate::scripts::ScriptHost::new(None)),
                plan: Rc::new(plan),
                outbound: Arc::new(Peer(addr)),
                origin: "http://etag.test".into(),
                original_target: None,
                skip_verify: true,
                transactions: Some(Arc::new(Semaphore::new(8))),
                upstream_establish: Arc::new(Semaphore::new(8)),
                bodies: Arc::new(Semaphore::new(body_budget_pages(1024 * 1024))),
                max_body: oryn_http_inspect::MAX_BODY,
            };
            let (app, server) = tokio::io::duplex(65536);
            let serving = tokio::task::spawn_local(inspector.serve(server, true));
            let (mut client, driver) =
                hyper::client::conn::http2::handshake(LocalExecutor, TokioIo::new(app))
                    .await
                    .unwrap();
            let driving = tokio::task::spawn_local(driver);

            let r1 = client
                .send_request(
                    Request::builder()
                        .method("GET")
                        .uri("http://etag.test/strip")
                        .body(full(vec![]))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r1.status(), 200);
            assert!(r1.headers().get("etag").is_none());
            assert!(r1.headers().get("content-md5").is_none());
            assert_eq!(r1.into_body().collect().await.unwrap().to_bytes(), Bytes::from_static(br#"{"v":2}"#));

            let r2 = client
                .send_request(
                    Request::builder()
                        .method("GET")
                        .uri("http://etag.test/custom")
                        .body(full(vec![]))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r2.status(), 200);
            assert_eq!(
                r2.headers().get("etag").and_then(|v| v.to_str().ok()),
                Some("\"script-v2\"")
            );
            assert!(r2.headers().get("content-md5").is_none());

            drop(client);
            driving.abort();
            serving.abort();
            peer.abort();
        })
        .await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn preserves_non_default_origin_port_and_original_target_unless_rewritten() {
        struct RecordingPeer {
            addr: std::net::SocketAddr,
            dialed: Arc<std::sync::Mutex<Vec<TargetAddr>>>,
        }
        #[async_trait::async_trait]
        impl Outbound for RecordingPeer {
            fn tag(&self) -> &str { "record" }
            fn kind(&self) -> &'static str { "test" }
            async fn connect_tcp(&self, target: &TargetAddr) -> io::Result<oryn_outbound::BoxStream> {
                self.dialed.lock().unwrap().push(target.clone());
                Ok(Box::new(tokio::net::TcpStream::connect(self.addr).await?))
            }
            async fn bind_udp(&self, _: &TargetAddr) -> io::Result<Box<dyn oryn_outbound::PacketConn>> {
                Err(err("no UDP"))
            }
        }
        tokio::task::LocalSet::new().run_until(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let seen = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
            let seen_peer = Arc::clone(&seen);
            let peer = tokio::task::spawn_local(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    let seen = Arc::clone(&seen_peer);
                    tokio::task::spawn_local(async move {
                        let service = service_fn(move |req: Request<Incoming>| {
                            let seen = Arc::clone(&seen);
                            async move {
                                let host = req
                                    .headers()
                                    .get("host")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_owned();
                                let uri = req.uri().to_string();
                                seen.lock().unwrap().push((host, uri));
                                Ok::<_, Infallible>(
                                    Response::builder().status(200).body(full(b"ok".to_vec())).unwrap(),
                                )
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(socket), service)
                            .await;
                    });
                }
            });

            let dialed = Arc::new(std::sync::Mutex::new(Vec::<TargetAddr>::new()));
            let outbound = Arc::new(RecordingPeer {
                addr,
                dialed: Arc::clone(&dialed),
            });

            // 1) 未命中改写：直连 IP:8000 且 Host 省略端口，回源应保持原始 IP:8000 与原始 Host。
            let empty_plan = Rc::new(Plan::default());
            let orig_8000: std::net::SocketAddr = "198.51.100.7:8000".parse().unwrap();
            let inspector_pass = Inspector {
                scripts: Arc::new(crate::scripts::ScriptHost::new(None)),
                plan: empty_plan,
                outbound: outbound.clone(),
                origin: "http://198.51.100.7:8000".into(),
                original_target: Some(TargetAddr::Ip(orig_8000)),
                skip_verify: false,
                transactions: Some(Arc::new(Semaphore::new(8))),
                upstream_establish: Arc::new(Semaphore::new(8)),
                bodies: Arc::new(Semaphore::new(body_budget_pages(1024 * 1024))),
                max_body: oryn_http_inspect::MAX_BODY,
            };
            let (mut c1, s1) = tokio::io::duplex(8192);
            let serve1 = tokio::task::spawn_local(inspector_pass.serve(s1, false));
            c1.write_all(b"GET /chunk HTTP/1.1\r\nHost: edge.example.test\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut resp1 = Vec::new();
            c1.read_to_end(&mut resp1).await.unwrap();
            assert!(String::from_utf8_lossy(&resp1).contains("200 OK"));
            let _ = serve1.await;

            // 2) 命中跨主机脚本：Host 省略 :4480 时 URL 仍补齐 :4480 以匹配脚本；
            //    脚本改写目标主机并设置 `:authority` 伪首部，回源应拨新主机:80 且不因伪首部 502。
            let ir = oryn_module::parse(
                "[Script]\nredir = type=http-request, pattern=^http://(.+):4480/media/, script-path=r.js\n",
                Some(oryn_module::ModuleFormat::Surge),
            )
            .unwrap();
            let mut resources = oryn_http_inspect::Resources::new();
            resources.insert(
                "r.js".into(),
                Arc::from(&b"const h = Object.assign({}, $request.headers, {Host:'cdn.example.test', ':authority':'cdn.example.test'}); $done({url:'http://cdn.example.test/media/ok', headers:h});"[..]),
            );
            let plan_redir = Rc::new(oryn_http_inspect::compile_module(&ir, &Default::default(), &resources).unwrap());
            let orig_4480: std::net::SocketAddr = "198.51.100.7:4480".parse().unwrap();
            let inspector_redir = Inspector {
                scripts: Arc::new(crate::scripts::ScriptHost::new(None)),
                plan: plan_redir,
                outbound: outbound.clone(),
                origin: "http://198.51.100.7:4480".into(),
                original_target: Some(TargetAddr::Ip(orig_4480)),
                skip_verify: false,
                transactions: Some(Arc::new(Semaphore::new(8))),
                upstream_establish: Arc::new(Semaphore::new(8)),
                bodies: Arc::new(Semaphore::new(body_budget_pages(1024 * 1024))),
                max_body: oryn_http_inspect::MAX_BODY,
            };
            let (mut c2, s2) = tokio::io::duplex(8192);
            let serve2 = tokio::task::spawn_local(inspector_redir.serve(s2, false));
            c2.write_all(b"GET /media/1.m4s HTTP/1.1\r\nHost: 198.51.100.7\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut resp2 = Vec::new();
            c2.read_to_end(&mut resp2).await.unwrap();
            assert!(String::from_utf8_lossy(&resp2).contains("200 OK"));
            let _ = serve2.await;

            let dialed_targets = dialed.lock().unwrap().clone();
            assert_eq!(
                dialed_targets,
                vec![
                    TargetAddr::Ip(orig_8000),
                    TargetAddr::Domain("cdn.example.test".into(), 80),
                ]
            );
            let seen_reqs = seen.lock().unwrap().clone();
            assert_eq!(
                seen_reqs,
                vec![
                    ("edge.example.test".into(), "/chunk".into()),
                    ("cdn.example.test".into(), "/media/ok".into()),
                ]
            );
            peer.abort();
        })
        .await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn serves_http1_response_after_client_half_close() {
        tokio::task::LocalSet::new().run_until(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let peer = tokio::task::spawn_local(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let service = service_fn(|_req: Request<Incoming>| async move {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(200)
                            .body(full(b"streamed-after-half-close".to_vec()))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(socket), service)
                    .await;
            });

            let inspector = Inspector {
                scripts: Arc::new(crate::scripts::ScriptHost::new(None)),
                plan: Rc::new(Plan::default()),
                outbound: Arc::new(Peer(addr)),
                origin: "http://halfclose.test:8000".into(),
                original_target: None,
                skip_verify: false,
                transactions: Some(Arc::new(Semaphore::new(8))),
                upstream_establish: Arc::new(Semaphore::new(8)),
                bodies: Arc::new(Semaphore::new(body_budget_pages(1024 * 1024))),
                max_body: oryn_http_inspect::MAX_BODY,
            };
            let (mut client, server) = tokio::io::duplex(8192);
            let serving = tokio::task::spawn_local(inspector.serve(server, false));
            client
                .write_all(b"GET /video.m4s HTTP/1.1\r\nHost: halfclose.test:8000\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            // 客户端发完请求后立即半关闭写端（SHUT_WR），仍继续读取完整响应。
            client.shutdown().await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp);
            assert!(text.contains("200 OK"), "{text}");
            assert!(text.contains("streamed-after-half-close"), "{text}");
            let serve_res = serving.await.unwrap();
            assert!(serve_res.is_ok(), "unexpected serve error: {serve_res:?}");
            peer.abort();
        })
        .await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn http1_websocket_upgrade_relays_bidirectional_frames() {
        tokio::task::LocalSet::new().run_until(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let peer = tokio::task::spawn_local(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let b = socket.read_u8().await.unwrap();
                    head.push(b);
                }
                socket
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\n\
                          Connection: Upgrade\r\n\
                          Upgrade: websocket\r\n\r\n",
                    )
                    .await
                    .unwrap();
                let mut frame = [0u8; 11];
                socket.read_exact(&mut frame).await.unwrap();
                assert_eq!(&frame, b"ping-client");
                socket.write_all(b"pong-server").await.unwrap();
            });

            let inspector = Inspector {
                scripts: Arc::new(crate::scripts::ScriptHost::new(None)),
                plan: Rc::new(Plan::default()),
                outbound: Arc::new(Peer(addr)),
                origin: "http://ws.test:8000".into(),
                original_target: None,
                skip_verify: false,
                transactions: Some(Arc::new(Semaphore::new(8))),
                upstream_establish: Arc::new(Semaphore::new(8)),
                bodies: Arc::new(Semaphore::new(body_budget_pages(1024 * 1024))),
                max_body: oryn_http_inspect::MAX_BODY,
            };
            let (mut client, server) = tokio::io::duplex(8192);
            let serving = tokio::task::spawn_local(inspector.serve(server, false));
            client
                .write_all(
                    b"GET /chat HTTP/1.1\r\n\
                      Host: ws.test:8000\r\n\
                      Connection: Upgrade\r\n\
                      Upgrade: websocket\r\n\r\n",
                )
                .await
                .unwrap();
            let mut head = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), async {
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(client.read_u8().await.unwrap());
                }
            })
            .await
            .expect("101 response timed out");
            let text = String::from_utf8_lossy(&head);
            assert!(text.contains("101 Switching Protocols"), "{text}");

            // 升级后客户端到服务端和服务端到客户端均必须持续双向转发，不能在 serving 返回时断流。
            client.write_all(b"ping-client").await.unwrap();
            let mut reply = [0u8; 11];
            tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut reply))
                .await
                .expect("upgraded echo timed out")
                .unwrap();
            assert_eq!(&reply, b"pong-server");
            drop(client);
            let _ = tokio::time::timeout(Duration::from_secs(2), serving).await;
            peer.await.unwrap();
        })
        .await;
    }
}
