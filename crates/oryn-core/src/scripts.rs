//! JS 在有界 blocking worker 运行，lwIP 事件循环不执行脚本计算。
use oryn_http_inspect::{Message, ScriptRule};
use oryn_outbound::Outbound;
use oryn_script::{BodyData, HostReply, HttpReply};
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    io,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::Semaphore;
/// 一次脚本执行的结果。请求脚本可以带出口名；内部策略头已经从消息里去掉。
pub struct ScriptDone {
    pub message: Option<Message>,
    pub policy: Option<String>,
    pub body_modified: bool,
}

/// 脚本通过 `$surge` 发起的策略切换 / 模式切换事件，回传事件循环以同步 `EngineCtx`。
pub(crate) enum ScriptControl {
    Select { group: String, name: String },
    Mode(oryn_config::Mode),
}

pub struct ScriptHost {
    generation: Arc<std::sync::atomic::AtomicU64>,
    network: std::sync::RwLock<Option<(Arc<oryn_dns::Routing>, Arc<oryn_dns::DnsEngine>)>>,
    control_tx: std::sync::RwLock<Option<tokio::sync::mpsc::Sender<ScriptControl>>>,
    pub results: Mutex<BTreeMap<String, Value>>,
    pub notifications: Mutex<std::collections::VecDeque<Value>>,
    /// 运行时脚本/正文超限或执行异常（有界去重，完整重载时清空），经 `warnings` 控制命令暴露给用户。
    runtime_warnings: Mutex<std::collections::VecDeque<String>>,
    /// 前台 HTTP 脚本与后台 cron/event 脚本分池，避免后台慢 `$httpClient` 阻塞 HTTP 请求。
    http_slots: Arc<Semaphore>,
    bg_slots: Arc<Semaphore>,
    http_pending: Arc<Semaphore>,
    bg_pending: Arc<Semaphore>,
    store: Arc<Mutex<Arc<BTreeMap<String, String>>>>,
    store_dirty: Arc<std::sync::atomic::AtomicBool>,
    store_save_pending: Arc<std::sync::atomic::AtomicBool>,
    persist_lock: Arc<Mutex<()>>,
    path: Option<std::path::PathBuf>,
    max_heap: usize,
    bg_max_heap: usize,
    max_body: usize,
    max_scripts: usize,
}
impl Drop for ScriptHost {
    fn drop(&mut self) {
        self.flush_store();
    }
}
impl ScriptHost {
    pub fn new(dir: Option<&std::path::Path>) -> Self {
        Self::new_with_pools(
            dir,
            1,
            1,
            oryn_script::HEAP_LIMIT,
            oryn_script::HEAP_LIMIT.min(8 << 20),
            oryn_http_inspect::MAX_BODY,
            256,
        )
    }
    pub fn new_with_pools(
        dir: Option<&std::path::Path>,
        http_workers: usize,
        bg_workers: usize,
        max_heap: usize,
        bg_max_heap: usize,
        max_body: usize,
        max_scripts: usize,
    ) -> Self {
        let path = dir.map(|d| d.join("script-store.json"));
        let store: BTreeMap<String, String> = path
            .as_ref()
            .and_then(|p| {
                crate::providers::read_bounded(p, oryn_script::MAX_STORE_BYTES * 2).ok()
            })
            .and_then(|v| serde_json::from_slice::<BTreeMap<String, String>>(&v).ok())
            .filter(|m| {
                m.len() <= oryn_script::MAX_STORE_KEYS
                    && m.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>()
                        <= oryn_script::MAX_STORE_BYTES
            })
            .unwrap_or_default();
        Self {
            generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            network: Default::default(),
            control_tx: Default::default(),
            results: Mutex::new(BTreeMap::new()),
            notifications: Mutex::new(Default::default()),
            runtime_warnings: Mutex::new(Default::default()),
            http_slots: Arc::new(Semaphore::new(http_workers.max(1))),
            bg_slots: Arc::new(Semaphore::new(bg_workers.max(1))),
            http_pending: Arc::new(Semaphore::new(64)),
            bg_pending: Arc::new(Semaphore::new(32)),
            store: Arc::new(Mutex::new(Arc::new(store))),
            store_dirty: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            store_save_pending: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            persist_lock: Arc::new(Mutex::new(())),
            path,
            max_heap,
            bg_max_heap,
            max_body,
            max_scripts,
        }
    }
    pub(crate) fn set_control_sender(&self, tx: tokio::sync::mpsc::Sender<ScriptControl>) {
        *self.control_tx.write().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    }
    pub fn max_scripts(&self) -> usize {
        self.max_scripts
    }
    pub fn record_runtime_warning(&self, warning: String) {
        let mut queue = self
            .runtime_warnings
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let trimmed: String = warning.chars().take(512).collect();
        if queue.iter().any(|existing| existing == &trimmed) {
            return;
        }
        if queue.len() >= 32 {
            queue.pop_front();
        }
        queue.push_back(trimmed);
    }
    pub fn runtime_warnings(&self) -> Vec<String> {
        self.runtime_warnings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }
    pub fn runtime_warning_count(&self) -> usize {
        self.runtime_warnings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
    pub fn clear_runtime_warnings(&self) {
        self.runtime_warnings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
    fn record_result(&self, name: &str, result: Value) {
        let mut results = self.results.lock().unwrap_or_else(|e| e.into_inner());
        if results.len() >= 128 && !results.contains_key(name) {
            if let Some(first) = results.keys().next().cloned() {
                results.remove(&first);
            }
        }
        let result = if result.to_string().len() <= 16384 {
            result
        } else {
            json!({"error":"script result exceeds display limit"})
        };
        results.insert(name.to_owned(), result);
    }
    pub fn cancel(&self) {
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.flush_store();
    }
    /// 把防抖缓存中的脚本持久存储立即同步落盘（`sleep` / `stop` / `Drop` 调用）。
    pub fn flush_store(&self) {
        let Some(path) = self.path.as_ref() else {
            return;
        };
        if !self.store_dirty.swap(false, std::sync::atomic::Ordering::AcqRel) {
            return;
        }
        let _serial = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snapshot = Arc::clone(&*self.store.lock().unwrap_or_else(|e| e.into_inner()));
        match serde_json::to_vec(&*snapshot)
            .map_err(io::Error::other)
            .and_then(|bytes| crate::providers::write_atomic(path, &bytes))
        {
            Ok(()) => {}
            Err(e) => {
                self.store_dirty.store(true, std::sync::atomic::Ordering::Release);
                log::warn!("script store persist failed: {e}");
            }
        }
    }
    fn schedule_store_save(&self) {
        let Some(path) = self.path.clone() else {
            return;
        };
        self.store_dirty.store(true, std::sync::atomic::Ordering::Release);
        if self
            .store_save_pending
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return;
        }
        let store = Arc::clone(&self.store);
        let dirty = Arc::clone(&self.store_dirty);
        let pending = Arc::clone(&self.store_save_pending);
        let persist_lock = Arc::clone(&self.persist_lock);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                pending.store(false, std::sync::atomic::Ordering::Release);
                if !dirty.swap(false, std::sync::atomic::Ordering::AcqRel) {
                    return;
                }
                let ok = tokio::task::spawn_blocking(move || {
                    let _serial = persist_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let snapshot = Arc::clone(&*store.lock().unwrap_or_else(|e| e.into_inner()));
                    serde_json::to_vec(&*snapshot)
                        .map_err(io::Error::other)
                        .and_then(|bytes| crate::providers::write_atomic(&path, &bytes))
                })
                .await
                .map_err(io::Error::other)
                .and_then(|r| r);
                if let Err(e) = ok {
                    dirty.store(true, std::sync::atomic::Ordering::Release);
                    log::warn!("script store persist failed: {e}");
                }
            });
        } else {
            self.store_save_pending
                .store(false, std::sync::atomic::Ordering::Release);
            self.flush_store();
        }
    }
    pub fn set_network(&self, routing: Arc<oryn_dns::Routing>, dns: Arc<oryn_dns::DnsEngine>) {
        *self.network.write().unwrap_or_else(|e| e.into_inner()) = Some((routing, dns));
    }
    pub async fn execute(
        self: &Arc<Self>,
        spec: &ScriptRule,
        request: &Message,
        response: Option<&mut Message>,
        outbound: Arc<dyn Outbound>,
    ) -> io::Result<ScriptDone> {
        let max_size = spec.max_size.min(self.max_body);
        if spec.requires_body && response.as_deref().unwrap_or(request).body.len() > max_size {
            return Err(io::Error::other("script max-size exceeded"));
        }
        let is_http = matches!(spec.kind.as_str(), "http-request" | "http-response");
        let (slots, pending, heap_limit) = if is_http {
            (&self.http_slots, &self.http_pending, self.max_heap)
        } else {
            (&self.bg_slots, &self.bg_pending, self.bg_max_heap)
        };
        let epoch = self.generation.load(std::sync::atomic::Ordering::Relaxed);
        let _pending = pending
            .clone()
            .try_acquire_owned()
            .map_err(|_| io::Error::other("script pending queue is full"))?;
        // HTTP 与后台脚本各用独立槽位池；排队最多等一个 timeout，
        // 拿到槽位后才开始计脚本自身的 timeout，排队时间不挤占执行预算。
        let permit = tokio::time::timeout(
            Duration::from_secs(spec.timeout),
            slots.clone().acquire_owned(),
        )
        .await
        .map_err(|_| io::Error::other("script queue timeout"))?
        .map_err(io::Error::other)?;
        let deadline = std::time::Instant::now() + Duration::from_secs(spec.timeout);
        if self.generation.load(std::sync::atomic::Ordering::Relaxed) != epoch {
            return Err(io::Error::other("script cancelled by reload"));
        }
        let to_json = |m: &Message| {
            let mut v = json!({"url":m.url,"method":m.method,"headers":m.headers.iter().cloned().collect::<BTreeMap<_,_>>()});
            if spec.full_headers {
                v["headers"] = Value::Array(
                    m.headers
                        .iter()
                        .map(|(k, v)| json!({"field":k,"value":v}))
                        .collect(),
                );
            }
            if let Some(status) = m.status {
                v["status"] = status.into();
            }
            v
        };
        let request_body = if spec.requires_body {
            // 无正文请求（如 GET/HEAD）在 binary-body-mode 下不传空的 Uint8Array(0)，
            // 避免把 truthy 空数组交给把 `if ($request.body)` 当作「存在请求体」判断的脚本。
            if (response.is_some() && request.body.len() > max_size)
                || (spec.binary && request.body.is_empty())
            {
                BodyData::None
            } else {
                body_for_script(request, max_size, spec.binary)?
            }
        } else {
            BodyData::None
        };
        let response_body = if spec.requires_body {
            response
                .as_deref()
                .map(|r| body_for_script(r, max_size, spec.binary))
                .transpose()?
                .unwrap_or(BodyData::None)
        } else {
            BodyData::None
        };
        let input = oryn_script::Input {
            cancellation: Some((self.generation.clone(), epoch)),
            event: spec
                .event
                .clone()
                .map(|name| json!({"name":name}))
                .unwrap_or(Value::Null),
            cron: spec.cron.clone(),
            kind: spec.kind.clone(),
            loon: spec.dialect == oryn_module::ModuleFormat::Loon,
            request: to_json(request),
            response: response.as_deref().map(to_json).unwrap_or(Value::Null),
            request_body,
            response_body,
            argument: spec.argument.clone(),
            env: Arc::clone(&spec.env),
            binary: spec.binary,
            timeout: deadline.saturating_duration_since(std::time::Instant::now()),
            name: spec.name.clone(),
            store: Arc::clone(&*self.store.lock().unwrap_or_else(|e| e.into_inner())),
            max_heap: heap_limit,
            max_body: self.max_body,
        };
        let code = spec.code.clone();
        let host_max_body = self.max_body;
        let handle = tokio::runtime::Handle::current();
        let (routing, dns) = self
            .network
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .map(|(r, d)| (Some(r), Some(d)))
            .unwrap_or((None, None));
        let control_tx = self
            .control_tx
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let (output, _permit) = tokio::task::spawn_blocking(move || {
            let result = oryn_script::run(code.as_str(), input, move |options| {
                if let Some(name) = options["control"].as_str() {
                    return control(routing.as_deref(), control_tx.as_ref(), name, &options)
                        .map(HostReply::Control);
                }
                let url = options["url"].as_str().ok_or("script HTTP URL missing")?;
                let headers: Vec<(String, String)> = options["headers"]
                    .as_object()
                    .map(|o| {
                        o.iter()
                            .filter_map(|(k, v)| match v {
                                Value::String(s) => Some((k.clone(), s.clone())),
                                Value::Number(n) => Some((k.clone(), n.to_string())),
                                Value::Bool(b) => Some((k.clone(), b.to_string())),
                                _ => None,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let body = if let Some(b64) = options["body_base64"].as_str() {
                    if b64.len() > host_max_body.saturating_mul(4) / 3 + 4 {
                        return Err("script HTTP request body too large".into());
                    }
                    use base64::Engine as _;
                    base64::engine::general_purpose::STANDARD
                        .decode(b64)
                        .map_err(|e| format!("invalid script HTTP binary body: {e}"))?
                } else {
                    match &options["body"] {
                        Value::String(s) => s.as_bytes().to_vec(),
                        Value::Null => vec![],
                        v => v.to_string().into_bytes(),
                    }
                };
                if body.len() > host_max_body {
                    return Err("script HTTP request body too large".into());
                }
                let policy_name = options["policy"]
                    .as_str()
                    .or_else(|| options["node"].as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or_else(|| {
                        POLICY_HEADERS.iter().find_map(|name| {
                            headers
                                .iter()
                                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                                .map(|(_, v)| v.trim())
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                        })
                    });
                let max_redirects = if options["auto-redirect"]
                    .as_bool()
                    .or_else(|| options["redirection"].as_bool())
                    .or_else(|| options["followRedirect"].as_bool())
                    == Some(false)
                {
                    0
                } else {
                    8
                };
                let remaining = deadline
                    .saturating_duration_since(std::time::Instant::now())
                    .min(Duration::from_secs(30));
                let timeout = options["timeout"]
                    .as_f64()
                    .filter(|n| n.is_finite() && *n > 0.0)
                    .map(|secs| Duration::from_secs_f64(secs.min(30.0)).min(remaining))
                    .unwrap_or(remaining);
                let binary = options["binary-mode"].as_bool() == Some(true)
                    || options["binary-mode"].as_i64() == Some(1);
                let method = options["method"].as_str().unwrap_or("GET");
                let response = handle
                    .block_on(script_http_fetch(ScriptHttpParams {
                        method,
                        url,
                        headers: &headers,
                        body: &body,
                        policy: policy_name.as_deref(),
                        max_redirects,
                        max_body: host_max_body,
                        timeout,
                        skip_verify: false,
                        fallback_outbound: &outbound,
                        routing: routing.as_ref(),
                        dns: dns.as_ref(),
                    }))
                    .map_err(|e| e.to_string())?;
                let body = if binary {
                    BodyData::Binary(response.body)
                } else {
                    let text = match String::from_utf8(response.body) {
                        Ok(s) => s,
                        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
                    };
                    BodyData::Text(text)
                };
                Ok(HostReply::Http(HttpReply {
                    status: response.status,
                    headers: response.headers.into_iter().collect(),
                    body,
                    binary,
                }))
            });
            // 脚本堆在本线程分配，用完就把空页还给系统
            crate::alloc::trim();
            (result, permit)
        })
        .await
        .map_err(io::Error::other)?;
        let output = output.map_err(io::Error::other)?;
        if self.generation.load(std::sync::atomic::Ordering::Relaxed) != epoch {
            return Err(io::Error::other("script cancelled by reload"));
        }
        // 仅在发生写/删键时才拷贝持久存储并在后台阻塞池落盘，避免阻塞事件循环或因磁盘失败中止已完成的请求。
        if !output.store_delta.is_empty() {
            let changed = {
                let mut guard = self.store.lock().unwrap_or_else(|e| e.into_inner());
                let mut next = (**guard).clone();
                for (k, v) in output.store_delta {
                    match v {
                        Some(val) => {
                            next.insert(k, val);
                        }
                        None => {
                            next.remove(&k);
                        }
                    }
                }
                let total_bytes: usize = next.iter().map(|(k, v)| k.len() + v.len()).sum();
                if next.len() <= oryn_script::MAX_STORE_KEYS
                    && total_bytes <= oryn_script::MAX_STORE_BYTES
                {
                    *guard = Arc::new(next);
                    true
                } else {
                    false
                }
            };
            if changed {
                self.schedule_store_save();
            }
        }
        for line in output.logs {
            log::info!("script {}: {line}", spec.name);
        }
        for n in output.notifications {
            let mut queue = self.notifications.lock().unwrap_or_else(|e| e.into_inner());
            if queue.len() == 16 {
                queue.pop_front();
            }
            queue.push_back(json!({"title":n["title"],"subtitle":n["subtitle"],"body":n["body"]}));
        }
        if !matches!(spec.kind.as_str(), "http-request" | "http-response") {
            self.record_result(&spec.name, output.result.clone());
        }
        let mut result = output.result;
        if result["abort"].as_bool() == Some(true) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "script aborted HTTP request",
            ));
        }
        let local = result.get("response").is_some_and(Value::is_object);
        let returned_body = if local {
            output.response_body
        } else {
            output.body
        };
        let has_new_body = !matches!(returned_body, BodyData::None);
        let mut m = if local {
            result = result["response"].clone();
            let status = parse_status_code(&result["status"])
                .or_else(|| parse_status_code(&result["statusCode"]))
                .unwrap_or(200);
            request.response(status, vec![], "text/plain")
        } else {
            let meta = response.as_deref().unwrap_or(request);
            Message {
                url: meta.url.clone(),
                method: meta.method.clone(),
                status: meta.status,
                headers: meta.headers.clone(),
                body: Vec::new(),
            }
        };
        let new_url = result["url"].as_str().filter(|u| *u != m.url).map(str::to_owned);
        if let Some(url) = &new_url {
            m.url = url.clone();
        }
        if let Some(status) = parse_status_code(&result["status"])
            .or_else(|| parse_status_code(&result["statusCode"]))
        {
            m.status = Some(status);
        }
        if let Some(headers) = result["headers"].as_object() {
            m.headers = headers
                .iter()
                .filter(|(k, _)| !k.starts_with(':'))
                .filter_map(|(k, v)| match v {
                    Value::String(s) => Some((k.clone(), s.clone())),
                    Value::Number(n) => Some((k.clone(), n.to_string())),
                    Value::Bool(b) => Some((k.clone(), b.to_string())),
                    _ => None,
                })
                .collect();
        }
        if let Some(headers) = result["headers"].as_array() {
            m.headers = headers
                .iter()
                .map(|h| {
                    Ok((
                        h["field"]
                            .as_str()
                            .ok_or_else(|| io::Error::other("invalid full header field"))?
                            .into(),
                        h["value"]
                            .as_str()
                            .ok_or_else(|| io::Error::other("invalid full header value"))?
                            .into(),
                    ))
                })
                .filter(|item: &io::Result<(String, String)>| {
                    item.as_ref().map_or(true, |(k, _)| !k.starts_with(':'))
                })
                .collect::<io::Result<Vec<_>>>()?;
        }
        // 请求脚本改到别的主机时 Host 跟着改（与 URL 重写一致）；脚本常把原请求头整份传回，
        // 里面的旧 Host 会让上游按原主机处理。主机没变时尊重脚本给的 Host。
        if response.is_none() && !local {
            if let Some(url) = &new_url {
                let authority = |u: &str| {
                    u.parse::<http::Uri>()
                        .ok()
                        .and_then(|u| u.authority().map(|a| a.as_str().to_owned()))
                };
                if let Some(new) = authority(url) {
                    if authority(&request.url).as_deref() != Some(new.as_str()) {
                        m.set_header("Host", new);
                    }
                }
            }
        }
        if m.headers.len() > 128
            || m.headers
                .iter()
                .map(|(k, v)| k.len() + v.len())
                .sum::<usize>()
                > 32768
        {
            return Err(io::Error::other("script headers exceed limit"));
        }
        if !local && !has_new_body {
            let original = response.as_deref().unwrap_or(request);
            for key in ["Content-Length", "Transfer-Encoding"] {
                if m.header(key) != original.header(key) {
                    return Err(io::Error::other(
                        "script cannot change framing without body",
                    ));
                }
            }
        }
        if has_new_body {
            if !spec.requires_body && !local {
                return Err(io::Error::other(
                    "script returned body without requires-body",
                ));
            }
            m.body = match returned_body {
                BodyData::Text(s) => s.into_bytes(),
                BodyData::Binary(b) => b,
                BodyData::None => unreachable!(),
            };
            if m.body.len() > self.max_body {
                return Err(io::Error::other("script output body exceeds limit"));
            }
            m.delete_header("Content-Encoding");
            m.delete_header("Transfer-Encoding");
            if !local {
                if let Some(original) = response.as_deref() {
                    // 响应脚本改写正文后移除上游遗留校验头，避免客户端按旧 ETag 缓存或命中 304；
                    // 若脚本显式写出了新值则保留。
                    for key in ["ETag", "Content-MD5"] {
                        if m.header(key) == original.header(key) {
                            m.delete_header(key);
                        }
                    }
                }
            }
            m.set_header("Content-Length", m.body.len().to_string());
        }
        let policy = if response.is_none() && !local {
            take_script_policy(&result, &mut m)
        } else {
            strip_policy_headers(&mut m);
            None
        };
        if let Some(resp) = response {
            if !has_new_body && !local {
                m.body = std::mem::take(&mut resp.body);
            }
            *resp = m;
            Ok(ScriptDone {
                message: None,
                policy: None,
                body_modified: has_new_body || local,
            })
        } else {
            Ok(ScriptDone {
                message: Some(m),
                policy,
                body_modified: has_new_body || local,
            })
        }
    }
    /// 按策略组或节点名选出这条请求的叶子出站。名称必须与 `tag` 完全一致。
    pub fn policy_outbound(&self, policy: &str, host: &str, port: u16) -> io::Result<Arc<dyn Outbound>> {
        let guard = self.network.read().unwrap_or_else(|e| e.into_inner());
        let routing = guard.as_ref().map(|(routing, _)| routing).ok_or_else(|| io::Error::other("script policy routing is unavailable"))?;
        let index = routing.outbounds.iter().position(|outbound| outbound.tag() == policy).ok_or_else(|| io::Error::other(format!("unknown script policy {policy}")))?;
        let target = oryn_config::TargetAddr::from_host(host, port);
        oryn_outbound::resolve(&routing.outbounds[index], &oryn_outbound::PickMeta { source: None, target: &target, network: oryn_router::Network::Tcp })
            .map(|resolved| resolved.leaf)
            .ok_or_else(|| io::Error::other(format!("script policy {policy} rejected the connection")))
    }
}

/// 解析脚本返回的 HTTP 状态码：支持数字（`200`）、数字串（`"404"`）和状态行（`"HTTP/1.1 404 Not Found"`）。
fn parse_status_code(value: &Value) -> Option<u16> {
    if let Some(n) = value.as_u64() {
        return u16::try_from(n).ok().filter(|n| (100..=999).contains(n));
    }
    let s = value.as_str()?.trim();
    if let Ok(n) = s.parse::<u16>() {
        return (100..=999).contains(&n).then_some(n);
    }
    let mut parts = s.split_whitespace();
    let first = parts.next()?;
    if first.len() >= 5 && first[..5].eq_ignore_ascii_case("HTTP/") {
        let code = parts.next()?.parse::<u16>().ok()?;
        return (100..=999).contains(&code).then_some(code);
    }
    None
}

fn body_for_script(message: &Message, max_size: usize, binary: bool) -> io::Result<BodyData> {
    let decoded = oryn_http_inspect::decode_body_cow(message, max_size)?;
    if binary {
        return Ok(BodyData::Binary(decoded.into_owned()));
    }
    let text = match decoded {
        Cow::Borrowed(slice) => String::from_utf8_lossy(slice).into_owned(),
        Cow::Owned(bytes) => match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        },
    };
    Ok(BodyData::Text(text))
}

const POLICY_HEADERS: &[&str] = &["X-Surge-Policy", "X-Surge-Proxy", "X-Stash-Selected-Proxy"];

fn strip_policy_headers(message: &mut Message) {
    for name in POLICY_HEADERS {
        message.delete_header(name);
    }
}

/// 请求脚本用 `policy` / `node`，或 Surge / Stash / Shadowrocket 的策略头指定出口。
fn take_script_policy(result: &Value, message: &mut Message) -> Option<String> {
    let named = result.get("policy").and_then(|v| v.as_str()).or_else(|| result.get("node").and_then(|v| v.as_str())).map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
    let header = POLICY_HEADERS.iter().find_map(|name| message.header(name).map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned));
    strip_policy_headers(message);
    named.or(header)
}

/// 网络/定时/手动脚本共用同一 worker 配额，满载时跳过本次触发，不积累待执行队列。
pub async fn auxiliary(state: std::rc::Rc<crate::context::RuntimeState>, spec: ScriptRule) {
    let target = oryn_config::TargetAddr::Domain("script.internal".into(), 443);
    let meta = oryn_outbound::PickMeta {
        source: None,
        target: &target,
        network: oryn_router::Network::Tcp,
    };
    let out = oryn_outbound::resolve(&state.routing.outbounds[state.config.global_index()], &meta)
        .or_else(|| {
            oryn_outbound::resolve(&state.routing.outbounds[state.config.direct_index()], &meta)
        });
    let Some(out) = out else {
        return;
    };
    let request = Message {
        url: spec.source.clone(),
        method: "GET".into(),
        status: None,
        headers: vec![],
        body: vec![],
    };
    if let Err(e) = state.scripts.execute(&spec, &request, None, out.leaf).await {
        if !*state.aux_cancel.borrow() {
            state
                .scripts
                .record_result(&spec.name, json!({"error":e.to_string()}));
            if !e.to_string().contains("cancelled by reload") {
                state
                    .scripts
                    .record_runtime_warning(format!("script {}: {e}", spec.name));
            }
        }
        log::warn!("script {}: {e}", spec.name);
    }
}
pub fn event(state: &std::rc::Rc<crate::context::RuntimeState>, name: &str) {
    for spec in state
        .http_plan
        .scripts
        .iter()
        .filter(|s| s.enabled && s.kind == "event" && s.event.as_deref() == Some(name))
        .take(state.scripts.max_scripts())
    {
        let st = state.clone();
        let spec = spec.clone();
        state.spawn(async move { auxiliary(st, spec).await });
    }
}
pub fn schedule(state: &std::rc::Rc<crate::context::RuntimeState>) {
    use std::str::FromStr;
    for spec in state
        .http_plan
        .scripts
        .iter()
        .filter(|s| s.enabled && s.kind == "cron")
        .take(state.scripts.max_scripts())
    {
        let Some(expression) = &spec.cron else {
            continue;
        };
        let expression = if expression.split_whitespace().count() == 5 {
            format!("0 {expression}")
        } else {
            expression.clone()
        };
        let schedule = match cron::Schedule::from_str(&expression) {
            Ok(s) => s,
            Err(e) => {
                log::warn!("script {} invalid cron: {e}", spec.name);
                continue;
            }
        };
        let weak = std::rc::Rc::downgrade(state);
        let mut asleep = state.asleep.clone();
        let spec = spec.clone();
        state.spawn(async move {
            let mut last_fire: Option<chrono::DateTime<chrono::Local>> = None;
            loop {
                crate::context::wait_awake(&mut asleep).await;
                let now = chrono::Local::now();
                let after = last_fire.map_or(now, |prev| prev.max(now));
                let Some(next) = schedule.after(&after).next() else {
                    break;
                };
                let delay = (next - now)
                    .to_std()
                    .unwrap_or(Duration::ZERO)
                    .max(Duration::from_secs(1));
                tokio::time::sleep(delay).await;
                if *asleep.borrow_and_update() {
                    continue;
                }
                last_fire = Some(next);
                let Some(state) = weak.upgrade() else { break };
                auxiliary(state, spec.clone()).await;
            }
        });
    }
}
fn control(
    routing: Option<&oryn_dns::Routing>,
    control_tx: Option<&tokio::sync::mpsc::Sender<ScriptControl>>,
    name: &str,
    options: &Value,
) -> Result<Value, String> {
    let routing = routing.ok_or("script control is unavailable")?;
    match name {
        "groups" => {
            let mut groups = BTreeMap::new();
            let mut decisions = BTreeMap::new();
            for out in &routing.outbounds {
                if let Some(group) = out.as_group() {
                    let status = group.status();
                    groups.insert(
                        status.name.clone(),
                        status
                            .members
                            .into_iter()
                            .map(|m| m.name)
                            .collect::<Vec<_>>(),
                    );
                    decisions.insert(status.name, status.now);
                }
            }
            Ok(json!({"groups":groups,"decisions":decisions}))
        }
        "select" => {
            let group = options["group"].as_str().ok_or("missing group")?;
            let name = options["name"].as_str().ok_or("missing policy")?;
            let ok = routing
                .outbounds
                .iter()
                .find(|o| o.tag() == group)
                .and_then(|o| o.as_group())
                .is_some_and(|g| g.select(name));
            if ok {
                if let Some(tx) = control_tx {
                    let _ = tx.try_send(ScriptControl::Select {
                        group: group.to_owned(),
                        name: name.to_owned(),
                    });
                }
            }
            Ok(json!({"ok":ok}))
        }
        "mode" => {
            let mode = options["mode"].as_str().unwrap_or("");
            let mode = oryn_config::Mode::parse(if mode == "global-proxy" {
                "global"
            } else {
                mode
            })
            .ok_or("invalid outbound mode")?;
            routing.router.set_mode(mode);
            if let Some(tx) = control_tx {
                let _ = tx.try_send(ScriptControl::Mode(mode));
            }
            Ok(json!({"ok":true}))
        }
        _ => Err(format!("unknown script control {name}")),
    }
}

struct ScriptHttpParams<'a> {
    method: &'a str,
    url: &'a str,
    headers: &'a [(String, String)],
    body: &'a [u8],
    policy: Option<&'a str>,
    max_redirects: u8,
    max_body: usize,
    timeout: Duration,
    skip_verify: bool,
    fallback_outbound: &'a Arc<dyn Outbound>,
    routing: Option<&'a Arc<oryn_dns::Routing>>,
    dns: Option<&'a Arc<oryn_dns::DnsEngine>>,
}

struct ScriptHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// `$httpClient` 专用请求执行：支持 HTTPS ALPN `h2` + `http/1.1`（覆盖 gRPC 请求与 HTTP/2
/// trailers 合并）、透明解压 `Content-Encoding`、清洗重复 `Host`/`Content-Length` 与逐跳重定向路由。
async fn script_http_fetch(params: ScriptHttpParams<'_>) -> io::Result<ScriptHttpResponse> {
    tokio::time::timeout(params.timeout, script_http_fetch_inner(&params))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP request timed out"))?
}

async fn script_http_fetch_inner(params: &ScriptHttpParams<'_>) -> io::Result<ScriptHttpResponse> {
    let mut current = url::Url::parse(params.url)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let mut method = params.method.to_ascii_uppercase();
    let mut body = params.body;
    let mut strip_content_type = false;
    let origin = (
        current.scheme().to_owned(),
        current.host_str().unwrap_or("").to_ascii_lowercase(),
        current.port_or_known_default().unwrap_or(0),
    );
    let stripped_headers: Vec<(String, String)> = params
        .headers
        .iter()
        .filter(|(k, _)| {
            !["authorization", "proxy-authorization", "cookie"]
                .iter()
                .any(|s| k.eq_ignore_ascii_case(s))
        })
        .cloned()
        .collect();

    for hop in 0..=params.max_redirects {
        let https = match current.scheme() {
            "https" => true,
            "http" => false,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsupported URL scheme {other}"),
                ));
            }
        };
        let raw_host = current
            .host_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "HTTP host missing"))?;
        let host = raw_host.trim_matches(['[', ']']);
        let port = current
            .port_or_known_default()
            .unwrap_or(if https { 443 } else { 80 });
        let target = oryn_config::TargetAddr::from_host(host, port);
        let selected = if let Some(routing) = params.routing {
            let index = if let Some(policy) = params.policy {
                routing
                    .outbounds
                    .iter()
                    .position(|o| o.tag() == policy)
                    .ok_or_else(|| io::Error::other(format!("unknown script policy {policy}")))?
            } else {
                crate::download::route_by_rules(
                    routing,
                    params.dns.map(Arc::as_ref),
                    host,
                    port,
                )
                .await
                .0
                .outbound
            };
            oryn_outbound::resolve(
                &routing.outbounds[index],
                &oryn_outbound::PickMeta {
                    source: None,
                    target: &target,
                    network: oryn_router::Network::Tcp,
                },
            )
            .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionRefused, "script HTTP route rejected"))?
            .leaf
        } else {
            Arc::clone(params.fallback_outbound)
        };

        let same_origin = (
            current.scheme(),
            raw_host.to_ascii_lowercase(),
            port,
        ) == (origin.0.as_str(), origin.1.clone(), origin.2);
        let hop_headers = if same_origin {
            params.headers
        } else {
            &stripped_headers[..]
        };

        let resp = script_http_once(
            &selected,
            &method,
            &current,
            https,
            host,
            raw_host,
            port,
            hop_headers,
            body,
            strip_content_type,
            params.max_body,
            params.skip_verify,
        )
        .await?;

        if hop < params.max_redirects && matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            if let Some((_, loc)) = resp
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            {
                let next = current
                    .join(loc)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                if https && next.scheme() != "https" {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "HTTPS redirect downgrade rejected",
                    ));
                }
                current = next;
                if resp.status == 303
                    || ((resp.status == 301 || resp.status == 302) && method == "POST")
                {
                    method = "GET".into();
                    body = &[];
                    strip_content_type = true;
                }
                continue;
            }
        }
        return Ok(resp);
    }
    Err(io::Error::other("too many redirects"))
}

async fn drive_http_request<C, F>(
    conn: C,
    resp_fut: F,
    max_body: usize,
) -> io::Result<(http::response::Parts, Vec<u8>, Option<http::HeaderMap>)>
where
    C: std::future::Future<Output = Result<(), hyper::Error>>,
    F: std::future::Future<Output = Result<http::Response<hyper::body::Incoming>, hyper::Error>>,
{
    use http_body_util::BodyExt;

    tokio::pin!(conn, resp_fut);
    let mut conn_done = false;
    let response = loop {
        tokio::select! {
            res = &mut resp_fut => break res.map_err(|e| io::Error::other(e.to_string()))?,
            res = &mut conn, if !conn_done => {
                conn_done = true;
                res.map_err(|e| io::Error::other(e.to_string()))?;
            }
        }
    };
    let (parts, mut incoming) = response.into_parts();
    let mut data = Vec::new();
    let mut trailers: Option<http::HeaderMap> = None;
    loop {
        let next = tokio::select! {
            f = incoming.frame() => Some(f),
            res = &mut conn, if !conn_done => {
                conn_done = true;
                if let Err(e) = res {
                    return Err(io::Error::other(e.to_string()));
                }
                None
            }
        };
        let Some(frame) = next else { continue };
        match frame {
            Some(Ok(f)) => {
                if let Some(chunk) = f.data_ref() {
                    if data.len().saturating_add(chunk.len()) > max_body {
                        return Err(io::Error::other("HTTP response body too large"));
                    }
                    data.extend_from_slice(chunk);
                } else if let Some(t) = f.trailers_ref() {
                    trailers = Some(t.clone());
                }
            }
            Some(Err(e)) => return Err(io::Error::other(e.to_string())),
            None => break,
        }
    }
    Ok((parts, data, trailers))
}

#[allow(clippy::too_many_arguments)]
async fn script_http_once(
    outbound: &Arc<dyn Outbound>,
    method: &str,
    url: &url::Url,
    https: bool,
    host: &str,
    raw_host: &str,
    port: u16,
    headers: &[(String, String)],
    body: &[u8],
    strip_content_type: bool,
    max_body: usize,
    skip_verify: bool,
) -> io::Result<ScriptHttpResponse> {
    use bytes::Bytes;
    use http::{Request, Version};
    use http_body_util::Full;
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let target = oryn_config::TargetAddr::from_host(host, port);
    let tcp = outbound.connect_tcp(&target).await?;
    let (stream, h2): (oryn_outbound::BoxStream, bool) = if https {
        let tls = oryn_tls::connect(tcp, host, &[b"h2", b"http/1.1"], skip_verify).await?;
        let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
        (Box::new(tls), h2)
    } else {
        (tcp, false)
    };

    let path_and_query = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    };
    let uri = if h2 {
        url.as_str().to_owned()
    } else {
        path_and_query
    };
    let parsed_method: http::Method = method
        .parse()
        .map_err(|e: http::method::InvalidMethod| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut outgoing = Request::builder()
        .method(parsed_method)
        .uri(&uri)
        .version(if h2 {
            Version::HTTP_2
        } else {
            Version::HTTP_11
        })
        .body(Full::new(Bytes::copy_from_slice(body)))
        .map_err(|e| io::Error::other(e.to_string()))?;

    let is_grpc = !strip_content_type && crate::http::is_grpc_content_type(headers);
    let mut has_ua = false;
    for (k, v) in headers {
        let trimmed = k.trim();
        if trimmed.is_empty() || trimmed.starts_with(':') {
            continue;
        }
        if strip_content_type && trimmed.eq_ignore_ascii_case("content-type") {
            continue;
        }
        if POLICY_HEADERS
            .iter()
            .any(|p| trimmed.eq_ignore_ascii_case(p))
        {
            continue;
        }
        if matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "host"
                | "content-length"
                | "connection"
                | "keep-alive"
                | "transfer-encoding"
                | "proxy-connection"
                | "upgrade"
                | "proxy-authenticate"
                | "proxy-authorization"
        ) {
            continue;
        }
        if trimmed.eq_ignore_ascii_case("te") && (!h2 || !v.eq_ignore_ascii_case("trailers")) {
            continue;
        }
        if trimmed.eq_ignore_ascii_case("user-agent") {
            has_ua = true;
        }
        let Ok(name) = http::header::HeaderName::from_bytes(trimmed.as_bytes()) else {
            continue;
        };
        let Ok(val) = http::header::HeaderValue::from_str(v) else {
            continue;
        };
        outgoing.headers_mut().append(name, val);
    }
    if !has_ua {
        outgoing.headers_mut().insert(
            http::header::USER_AGENT,
            http::HeaderValue::from_static(crate::modules::MODULE_USER_AGENT),
        );
    }
    crate::http::sanitize_accept_encoding(outgoing.headers_mut());
    if h2 {
        if is_grpc && !outgoing.headers().contains_key("te") {
            outgoing
                .headers_mut()
                .insert("te", http::HeaderValue::from_static("trailers"));
        }
    } else {
        let default_port = if https { 443 } else { 80 };
        let host_header = if port == default_port {
            raw_host.to_owned()
        } else {
            format!("{raw_host}:{port}")
        };
        outgoing.headers_mut().insert(
            http::header::HOST,
            http::HeaderValue::from_str(&host_header)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?,
        );
        if !body.is_empty() || method == "POST" || method == "PUT" {
            outgoing.headers_mut().insert(
                http::header::CONTENT_LENGTH,
                http::HeaderValue::from_str(&body.len().to_string()).unwrap(),
            );
        }
        outgoing.headers_mut().insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("close"),
        );
    }

    let (parts, mut resp_body, trailers) = if h2 {
        let (mut tx, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .initial_stream_window_size(65535)
            .initial_connection_window_size(262144)
            .max_send_buf_size(32768)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        let resp_fut = tx.send_request(outgoing);
        drive_http_request(conn, resp_fut, max_body).await?
    } else {
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        let resp_fut = tx.send_request(outgoing);
        drive_http_request(conn, resp_fut, max_body).await?
    };

    let mut resp_headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_owned(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    if let Some(t) = trailers {
        for (k, v) in t.iter() {
            let key = k.as_str().to_owned();
            let val = String::from_utf8_lossy(v.as_bytes()).into_owned();
            if let Some(existing) = resp_headers
                .iter_mut()
                .find(|(ek, _)| ek.eq_ignore_ascii_case(&key))
            {
                existing.1 = val;
            } else {
                resp_headers.push((key, val));
            }
        }
    }

    // 透明解压 HTTP Content-Encoding（gzip / deflate / br），不影响 gRPC 的 grpc-encoding。
    if !resp_body.is_empty()
        && resp_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
    {
        let probe = Message {
            url: url.as_str().to_owned(),
            method: method.to_owned(),
            status: Some(parts.status.as_u16()),
            headers: resp_headers.clone(),
            body: std::mem::take(&mut resp_body),
        };
        match oryn_http_inspect::decode_body_cow(&probe, max_body) {
            Ok(Cow::Owned(decoded)) => {
                resp_body = decoded;
                resp_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding"));
                if let Some(cl) = resp_headers
                    .iter_mut()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                {
                    cl.1 = resp_body.len().to_string();
                }
            }
            Ok(Cow::Borrowed(_)) => {
                resp_body = probe.body;
            }
            Err(_) => {
                resp_body = probe.body;
            }
        }
    }

    Ok(ScriptHttpResponse {
        status: parts.status.as_u16(),
        headers: resp_headers,
        body: resp_body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_policy_comes_from_field_or_header_and_is_not_forwarded() {
        let mut message = Message {
            url: "http://api.bilibili.com/x".into(),
            method: "GET".into(),
            status: None,
            headers: vec![
                ("Host".into(), "api.bilibili.com".into()),
                ("X-Surge-Policy".into(), "🇭🇰香港".into()),
            ],
            body: vec![],
        };
        let from_field = json!({"policy": "DIRECT", "headers": {"X-Surge-Policy": "🇭🇰香港"}});
        assert_eq!(take_script_policy(&from_field, &mut message).as_deref(), Some("DIRECT"));
        assert!(message.header("X-Surge-Policy").is_none());
        assert_eq!(message.header("Host"), Some("api.bilibili.com"));

        message.set_header("X-Stash-Selected-Proxy", "🇹🇼台湾".to_owned());
        assert_eq!(take_script_policy(&json!({}), &mut message).as_deref(), Some("🇹🇼台湾"));
        assert!(message.header("X-Stash-Selected-Proxy").is_none());
        assert!(take_script_policy(&json!({"policy": "  "}), &mut message).is_none());
    }

    #[tokio::test]
    async fn bg_script_pool_does_not_block_http_script_pool() {
        struct DummyOutbound;
        #[async_trait::async_trait]
        impl Outbound for DummyOutbound {
            fn tag(&self) -> &str {
                "dummy"
            }
            fn kind(&self) -> &'static str {
                "reject"
            }
            async fn connect_tcp(
                &self,
                _target: &oryn_config::TargetAddr,
            ) -> io::Result<oryn_outbound::BoxStream> {
                Err(io::Error::other("unused"))
            }
            async fn bind_udp(
                &self,
                _first_target: &oryn_config::TargetAddr,
            ) -> io::Result<Box<dyn oryn_outbound::PacketConn>> {
                Err(io::Error::other("unused"))
            }
        }

        let host = Arc::new(ScriptHost::new_with_pools(
            None,
            1,
            1,
            oryn_script::HEAP_LIMIT,
            8 << 20,
            oryn_http_inspect::MAX_BODY,
            256,
        ));
        // 占满后台脚本槽位，模拟慢 cron/event `$httpClient` 正在运行。
        let _bg_busy = host.bg_slots.clone().acquire_owned().await.unwrap();
        assert!(host.bg_slots.try_acquire().is_err());

        let http_spec = ScriptRule {
            enabled: true,
            event: None,
            cron: None,
            name: "fast_http".into(),
            kind: "http-response".into(),
            condition: oryn_http_inspect::Condition::Always,
            source: "test".into(),
            code: r#"$done({body: '{"ok":true}'});"#.into(),
            argument: Value::Null,
            env: Arc::new(BTreeMap::new()),
            requires_body: true,
            binary: false,
            full_headers: false,
            timeout: 2,
            max_size: oryn_http_inspect::MAX_BODY,
            dialect: oryn_module::ModuleFormat::Surge,
        };
        let req = Message {
            url: "https://example.test/api".into(),
            method: "GET".into(),
            status: None,
            headers: vec![],
            body: vec![],
        };
        let mut resp = Message {
            url: req.url.clone(),
            method: "GET".into(),
            status: Some(200),
            headers: vec![],
            body: br#"{"ok":false}"#.to_vec(),
        };
        let done = host
            .execute(&http_spec, &req, Some(&mut resp), Arc::new(DummyOutbound))
            .await
            .expect("http script must not be blocked by busy bg pool");
        assert!(done.body_modified);
        assert_eq!(resp.body, br#"{"ok":true}"#);
    }

    #[test]
    fn parses_status_line_strings_and_status_code_field() {
        assert_eq!(parse_status_code(&json!(200)), Some(200));
        assert_eq!(parse_status_code(&json!("404")), Some(404));
        assert_eq!(parse_status_code(&json!("HTTP/1.1 404 Not Found")), Some(404));
        assert_eq!(parse_status_code(&json!("HTTP/2 204")), Some(204));
        assert_eq!(parse_status_code(&json!("invalid")), None);
        assert_eq!(parse_status_code(&json!(99)), None);
    }

    #[tokio::test]
    async fn empty_binary_request_passes_undefined_body_and_runtime_warnings_dedup() {
        struct DummyOutbound;
        #[async_trait::async_trait]
        impl Outbound for DummyOutbound {
            fn tag(&self) -> &str { "dummy" }
            fn kind(&self) -> &'static str { "reject" }
            async fn connect_tcp(&self, _: &oryn_config::TargetAddr) -> io::Result<oryn_outbound::BoxStream> {
                Err(io::Error::other("unused"))
            }
            async fn bind_udp(&self, _: &oryn_config::TargetAddr) -> io::Result<Box<dyn oryn_outbound::PacketConn>> {
                Err(io::Error::other("unused"))
            }
        }
        let host = Arc::new(ScriptHost::new(None));
        let spec = ScriptRule {
            enabled: true,
            event: None,
            cron: None,
            name: "req_proto".into(),
            kind: "http-request".into(),
            condition: oryn_http_inspect::Condition::Always,
            source: "test".into(),
            code: r#"if ($request.body) { throw new Error("empty GET had truthy body"); } $done({});"#.into(),
            argument: Value::Null,
            env: Arc::new(BTreeMap::new()),
            requires_body: true,
            binary: true,
            full_headers: false,
            timeout: 2,
            max_size: oryn_http_inspect::MAX_BODY,
            dialect: oryn_module::ModuleFormat::Loon,
        };
        let req = Message {
            url: "https://spclient.wg.spotify.com/color-lyrics/v2/track/abc".into(),
            method: "GET".into(),
            status: None,
            headers: vec![],
            body: vec![],
        };
        host.execute(&spec, &req, None, Arc::new(DummyOutbound))
            .await
            .expect("empty binary GET request must keep $request.body falsy");

        host.record_runtime_warning("script foo: timeout".into());
        host.record_runtime_warning("script foo: timeout".into());
        assert_eq!(host.runtime_warning_count(), 1);
        assert_eq!(host.runtime_warnings(), vec!["script foo: timeout"]);
        host.clear_runtime_warnings();
        assert_eq!(host.runtime_warning_count(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn script_http_fetch_supports_h2_grpc_trailers_and_gzip_decompression() {
        use bytes::Bytes;
        use http::{Request, Response, Version};
        use http_body_util::{BodyExt, Full};
        use hyper::{body::Incoming, service::service_fn};
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use std::convert::Infallible;

        struct LoopbackOutbound(std::net::SocketAddr);
        #[async_trait::async_trait]
        impl Outbound for LoopbackOutbound {
            fn tag(&self) -> &str { "loopback" }
            fn kind(&self) -> &'static str { "direct" }
            async fn connect_tcp(&self, _: &oryn_config::TargetAddr) -> io::Result<oryn_outbound::BoxStream> {
                Ok(Box::new(tokio::net::TcpStream::connect(self.0).await?))
            }
            async fn bind_udp(&self, _: &oryn_config::TargetAddr) -> io::Result<Box<dyn oryn_outbound::PacketConn>> {
                Err(io::Error::other("unused"))
            }
        }

        // 1. HTTPS HTTP/2 gRPC 服务端：验证 ALPN h2、te: trailers、无重复 Host/Content-Length，以及 trailers 合并。
        let mut ca = oryn_mitm::CertificateAuthority::generate("Oryn Test CA").unwrap();
        let server_cfg = ca.server_config("grpc.fixture.test", true).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
        let h2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h2_addr = h2_listener.local_addr().unwrap();
        let h2_task = tokio::spawn(async move {
            let (socket, _) = h2_listener.accept().await.unwrap();
            let tls = acceptor.accept(socket).await.unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            let service = service_fn(|req: Request<Incoming>| async move {
                assert_eq!(req.version(), Version::HTTP_2);
                assert_eq!(req.headers().get("te").and_then(|v| v.to_str().ok()), Some("trailers"));
                assert!(req.headers().get("host").is_none());
                assert!(req.headers().get("x-surge-policy").is_none());
                let body = req.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(body, Bytes::from_static(&[0, 0, 0, 0, 2, 0x08, 0x01]));
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                trailers.insert("grpc-message", http::HeaderValue::from_static("ok"));
                let resp_body = Full::new(Bytes::from_static(&[0, 0, 0, 0, 1, 0x7f]))
                    .map_err(|e: Infallible| -> io::Error { match e {} })
                    .with_trailers(std::future::ready(Some(Ok(trailers))));
                Ok::<_, Infallible>(
                    Response::builder()
                        .header("content-type", "application/grpc")
                        .body(resp_body)
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), service)
                .await;
        });

        let fallback: Arc<dyn Outbound> = Arc::new(LoopbackOutbound(h2_addr));
        let grpc_resp = script_http_fetch(ScriptHttpParams {
            method: "POST",
            url: "https://grpc.fixture.test/bilibili.app.viewunite.v1.View/View",
            headers: &[
                ("Host".into(), "grpc.fixture.test".into()),
                ("Content-Length".into(), "999".into()),
                ("Content-Type".into(), "application/grpc".into()),
                ("X-Surge-Policy".into(), "HK".into()),
            ],
            body: &[0, 0, 0, 0, 2, 0x08, 0x01],
            policy: None,
            max_redirects: 4,
            max_body: 1024 * 1024,
            timeout: Duration::from_secs(5),
            skip_verify: true,
            fallback_outbound: &fallback,
            routing: None,
            dns: None,
        })
        .await
        .unwrap();
        assert_eq!(grpc_resp.status, 200);
        assert_eq!(grpc_resp.body, vec![0, 0, 0, 0, 1, 0x7f]);
        assert!(grpc_resp.headers.iter().any(|(k, v)| k == "grpc-status" && v == "0"));
        assert!(grpc_resp.headers.iter().any(|(k, v)| k == "grpc-message" && v == "ok"));
        let _ = h2_task.await;

        // 2. HTTP/1.1 gzip 压缩响应：自动解压正文并移除 Content-Encoding。
        let h1_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h1_addr = h1_listener.local_addr().unwrap();
        let h1_task = tokio::spawn(async move {
            let (socket, _) = h1_listener.accept().await.unwrap();
            let service = service_fn(|req: Request<Incoming>| async move {
                assert_eq!(req.headers().get_all("host").iter().count(), 1);
                let ae = req.headers().get("accept-encoding").and_then(|v| v.to_str().ok()).unwrap_or("");
                assert!(!ae.contains("zstd"), "unsupported zstd must be stripped: {ae}");
                // 预压缩 {"ok":true} 的合法 gzip 帧
                let gz: Vec<u8> = vec![
                    31, 139, 8, 0, 20, 241, 15, 107, 2, 255, 171, 86, 202, 207, 86, 178, 42, 41,
                    42, 77, 173, 5, 0, 144, 95, 212, 167, 11, 0, 0, 0,
                ];
                Ok::<_, Infallible>(
                    Response::builder()
                        .header("content-type", "application/json")
                        .header("content-encoding", "gzip")
                        .body(Full::new(Bytes::from(gz)))
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(socket), service)
                .await;
        });

        let fallback_h1: Arc<dyn Outbound> = Arc::new(LoopbackOutbound(h1_addr));
        let json_resp = script_http_fetch(ScriptHttpParams {
            method: "GET",
            url: "http://api.fixture.test/weather",
            headers: &[
                ("Host".into(), "old.example".into()),
                ("Accept-Encoding".into(), "gzip, deflate, br, zstd".into()),
            ],
            body: &[],
            policy: None,
            max_redirects: 4,
            max_body: 1024 * 1024,
            timeout: Duration::from_secs(5),
            skip_verify: false,
            fallback_outbound: &fallback_h1,
            routing: None,
            dns: None,
        })
        .await
        .unwrap();
        assert_eq!(json_resp.status, 200);
        assert_eq!(json_resp.body, br#"{"ok":true}"#);
        assert!(!json_resp.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-encoding")));
        let _ = h1_task.await;
    }
}
