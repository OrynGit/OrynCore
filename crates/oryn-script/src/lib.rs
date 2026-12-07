//! 每次执行独立 QuickJS 上下文；无文件、进程、Socket 模块，内存/栈/时间均有硬上限。
use rquickjs::{Context, IntoJs, Runtime};
use serde_json::Value;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant},
};

mod bytecode;
pub use bytecode::set_cache_dir as set_bytecode_cache_dir;

/// 纯解析校验堆上限（超出时编译成字节码缓存，执行时只加载字节码以降低运行时内存）。
const PARSE_HEAP_LIMIT: usize = 8 * 1024 * 1024;
/// 默认脚本执行堆上限（16 MiB；桌面档可由调用方放大）。
pub const HEAP_LIMIT: usize = 16 * 1024 * 1024;
/// 脚本源码上限（4 MiB）。
const MAX_SCRIPT_BYTES: usize = 4 * 1024 * 1024;
/// 默认正文与 `$httpClient` 响应正文上限（4 MiB）。
const DEFAULT_MAX_BODY: usize = 4 * 1024 * 1024;
/// `$persistentStore` 全局总容量（2 MiB）、单键值上限（256 KiB）与键数量上限（1024）。
pub const MAX_STORE_BYTES: usize = 2 * 1024 * 1024;
const MAX_STORE_VALUE_BYTES: usize = 256 * 1024;
pub const MAX_STORE_KEYS: usize = 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum BodyData {
    #[default]
    None,
    Text(String),
    Binary(Vec<u8>),
}

impl BodyData {
    pub fn len(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Text(s) => s.len(),
            Self::Binary(b) => b.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub struct HttpReply {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: BodyData,
    pub binary: bool,
}

pub enum HostReply {
    Control(Value),
    Http(HttpReply),
}

pub struct Input {
    pub cancellation: Option<(Arc<std::sync::atomic::AtomicU64>, u64)>,
    pub event: Value,
    pub cron: Option<String>,
    pub kind: String,
    pub loon: bool,
    pub request: Value,
    pub response: Value,
    pub request_body: BodyData,
    pub response_body: BodyData,
    pub argument: Value,
    pub env: Arc<BTreeMap<String, String>>,
    pub binary: bool,
    pub timeout: Duration,
    pub name: String,
    pub store: Arc<BTreeMap<String, String>>,
    pub max_heap: usize,
    pub max_body: usize,
}

pub struct Output {
    pub result: Value,
    pub body: BodyData,
    pub response_body: BodyData,
    pub store_delta: BTreeMap<String, Option<String>>,
    pub logs: Vec<String>,
    pub notifications: Vec<Value>,
}

struct StoreOverlay {
    base: Arc<BTreeMap<String, String>>,
    delta: BTreeMap<String, Option<String>>,
    key_count: usize,
    total_bytes: usize,
}

impl StoreOverlay {
    fn new(base: Arc<BTreeMap<String, String>>) -> Self {
        let key_count = base.len();
        let total_bytes = base.iter().map(|(k, v)| k.len() + v.len()).sum();
        Self {
            base,
            delta: BTreeMap::new(),
            key_count,
            total_bytes,
        }
    }

    fn read(&self, key: &str) -> Option<String> {
        match self.delta.get(key) {
            Some(Some(v)) => Some(v.clone()),
            Some(None) => None,
            None => self.base.get(key).cloned(),
        }
    }

    fn write(&mut self, key: String, val: Option<String>) -> bool {
        if key.len() > 256 {
            return false;
        }
        let current = match self.delta.get(&key) {
            Some(Some(v)) => Some(v.as_str()),
            Some(None) => None,
            None => self.base.get(&key).map(String::as_str),
        };
        let (exists, old_bytes) = match current {
            Some(v) => (true, key.len() + v.len()),
            None => (false, 0),
        };
        match val {
            None => {
                if !exists {
                    return true;
                }
                self.key_count -= 1;
                self.total_bytes = self.total_bytes.saturating_sub(old_bytes);
                if self.base.contains_key(&key) {
                    self.delta.insert(key, None);
                } else {
                    self.delta.remove(&key);
                }
                true
            }
            Some(new_val) => {
                if new_val.len() > MAX_STORE_VALUE_BYTES {
                    return false;
                }
                if current == Some(new_val.as_str()) {
                    return true;
                }
                let new_keys = if exists { self.key_count } else { self.key_count + 1 };
                let new_bytes = self.total_bytes - old_bytes + key.len() + new_val.len();
                if new_keys > MAX_STORE_KEYS || new_bytes > MAX_STORE_BYTES {
                    return false;
                }
                self.key_count = new_keys;
                self.total_bytes = new_bytes;
                if self.base.get(&key).map(String::as_str) == Some(new_val.as_str()) {
                    self.delta.remove(&key);
                } else {
                    self.delta.insert(key, Some(new_val));
                }
                true
            }
        }
    }
}

struct DoneCapture {
    result: Value,
    body: BodyData,
    response_body: BodyData,
}

fn body_to_js<'js>(ctx: &rquickjs::Ctx<'js>, body: BodyData) -> rquickjs::Result<rquickjs::Value<'js>> {
    match body {
        BodyData::None => Ok(rquickjs::Value::new_undefined(ctx.clone())),
        BodyData::Text(s) => s.into_js(ctx),
        BodyData::Binary(bytes) => rquickjs::TypedArray::<u8>::new(ctx.clone(), bytes)?.into_js(ctx),
    }
}

fn extract_body<'js>(val: rquickjs::Value<'js>, max_body: usize) -> rquickjs::Result<BodyData> {
    if val.is_undefined() || val.is_null() {
        return Ok(BodyData::None);
    }
    if let Some(s) = val.as_string() {
        let s = s.to_string()?;
        if s.len() > max_body {
            return Err(rquickjs::Error::new_from_js_message(
                "body",
                "string",
                "script output body exceeds limit",
            ));
        }
        return Ok(BodyData::Text(s));
    }
    if let Some(ta) = val.as_object().and_then(|o| o.as_typed_array::<u8>()) {
        let bytes = unsafe { ta.as_bytes() }.ok_or_else(conversion_error)?;
        if bytes.len() > max_body {
            return Err(rquickjs::Error::new_from_js_message(
                "body",
                "Uint8Array",
                "script output body exceeds limit",
            ));
        }
        return Ok(BodyData::Binary(bytes.to_vec()));
    }
    if let Some(arr) = val.as_array() {
        let len = arr.len();
        if len > max_body {
            return Err(rquickjs::Error::new_from_js_message(
                "body",
                "bytes",
                "script output body exceeds limit",
            ));
        }
        let mut out = Vec::with_capacity(len);
        for item in arr.iter::<u32>() {
            let n = item.map_err(|_| {
                rquickjs::Error::new_from_js_message("body", "u8", "invalid script body byte")
            })?;
            let b = u8::try_from(n).map_err(|_| {
                rquickjs::Error::new_from_js_message("body", "u8", "invalid script body byte")
            })?;
            out.push(b);
        }
        return Ok(BodyData::Binary(out));
    }
    Err(rquickjs::Error::new_from_js_message(
        val.type_name(),
        "string|Uint8Array",
        "script body is not string/bytes",
    ))
}

/// 网络通过调用方给定的 Router/Outbound 适配器，脚本本身没有任何 I/O 能力。
pub fn run(
    code: &str,
    mut input: Input,
    http: impl FnMut(Value) -> Result<HostReply, String> + 'static,
) -> Result<Output, String> {
    if code.len() > MAX_SCRIPT_BYTES {
        return Err("script exceeds 4 MiB".into());
    }
    let heap_limit = if input.max_heap > 0 {
        input.max_heap
    } else {
        HEAP_LIMIT
    };
    let max_body = if input.max_body > 0 {
        input.max_body
    } else {
        DEFAULT_MAX_BODY
    };
    let runtime = Runtime::new().map_err(|e| e.to_string())?;
    runtime.set_memory_limit(heap_limit);
    runtime.set_max_stack_size(512 * 1024);
    let end = Instant::now() + input.timeout.min(Duration::from_secs(300));
    let cancellation = input.cancellation.clone();
    runtime.set_interrupt_handler(Some(Box::new(move || {
        Instant::now() >= end
            || cancellation
                .as_ref()
                .is_some_and(|(v, n)| v.load(std::sync::atomic::Ordering::Relaxed) != *n)
    })));
    let http = Rc::new(RefCell::new(http));
    let store_overlay = Rc::new(RefCell::new(StoreOverlay::new(Arc::clone(&input.store))));
    let done_capture: Rc<RefCell<Option<DoneCapture>>> = Rc::new(RefCell::new(None));
    let context = Context::full(&runtime).map_err(|e| e.to_string())?;

    let initial_meta = serde_json::json!({
        "event": input.event,
        "cron": input.cron,
        "kind": input.kind,
        "loon": input.loon,
        "request": input.request,
        "response": input.response,
        "argument": input.argument,
        "env": &*input.env,
        "binary": input.binary,
        "name": input.name,
    })
    .to_string();
    let req_body = std::mem::take(&mut input.request_body);
    let res_body = std::mem::take(&mut input.response_body);

    let setup_and_eval = context.with(|ctx| -> Result<(), String> {
        let handler = http.clone();
        let host = rquickjs::Function::new(ctx.clone(), move |text: String| -> String {
            let result = serde_json::from_str(&text)
                .map_err(|e| e.to_string())
                .and_then(|v| (handler.borrow_mut())(v));
            match result {
                Ok(HostReply::Control(v)) => v.to_string(),
                Ok(HostReply::Http(r)) => serde_json::json!({
                    "response": {"status": r.status, "headers": r.headers}
                })
                .to_string(),
                Err(e) => serde_json::json!({"error": e}).to_string(),
            }
        })
        .map_err(|e| e.to_string())?;
        ctx.globals()
            .set("__host", host)
            .map_err(|e| e.to_string())?;

        let done_slot = done_capture.clone();
        let finish = rquickjs::Function::new(
            ctx.clone(),
            move |meta_json: String,
                  body_val: rquickjs::Value<'_>,
                  resp_body_val: rquickjs::Value<'_>|
                  -> rquickjs::Result<()> {
                let result: Value = serde_json::from_str(&meta_json).map_err(|e| {
                    rquickjs::Error::new_from_js_message("meta", "json", e.to_string())
                })?;
                let body = extract_body(body_val, max_body)?;
                let response_body = extract_body(resp_body_val, max_body)?;
                *done_slot.borrow_mut() = Some(DoneCapture {
                    result,
                    body,
                    response_body,
                });
                Ok(())
            },
        )
        .map_err(|e| e.to_string())?;
        ctx.globals()
            .set("__finish", finish)
            .map_err(|e| e.to_string())?;

        let store_r = store_overlay.clone();
        ctx.globals()
            .set(
                "__store_read",
                rquickjs::Function::new(ctx.clone(), move |k: String| -> Option<String> {
                    store_r.borrow().read(&k)
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;

        let store_w = store_overlay.clone();
        ctx.globals()
            .set(
                "__store_write",
                rquickjs::Function::new(
                    ctx.clone(),
                    move |k: String, v: Option<String>| -> bool { store_w.borrow_mut().write(k, v) },
                )
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;

        ctx.globals()
            .set(
                "__utf8encode",
                rquickjs::Function::new(ctx.clone(), move |ctx, text| {
                    utf8_encode(ctx, text, max_body)
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        ctx.globals()
            .set(
                "__utf8decode",
                rquickjs::Function::new(ctx.clone(), move |data, fatal, latin1| {
                    decode_text(data, fatal, latin1, max_body)
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        ctx.globals()
            .set(
                "__ungzip",
                rquickjs::Function::new(ctx.clone(), move |ctx, data| ungzip(ctx, data, max_body))
                    .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        ctx.globals()
            .set(
                "__gzip",
                rquickjs::Function::new(ctx.clone(), move |ctx, data| gzip_bytes(ctx, data, max_body))
                    .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        ctx.globals()
            .set(
                "__inflate",
                rquickjs::Function::new(ctx.clone(), move |ctx, data| inflate_bytes(ctx, data, max_body))
                    .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        ctx.globals()
            .set(
                "__deflate",
                rquickjs::Function::new(ctx.clone(), move |ctx, data| deflate_bytes(ctx, data, max_body))
                    .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        let max_b64 = max_body.saturating_mul(2);
        ctx.globals()
            .set(
                "__base64",
                rquickjs::Function::new(ctx.clone(), move |text, encode| {
                    base64_text(text, encode, max_b64)
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        ctx.globals()
            .set(
                "__b64_bytes",
                rquickjs::Function::new(ctx.clone(), move |data| base64_bytes(data, max_body))
                    .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        ctx.globals()
            .set(
                "__b64_decode_bytes",
                rquickjs::Function::new(ctx.clone(), move |ctx, text| {
                    base64_decode_bytes(ctx, text, max_b64, max_body)
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        ctx.globals()
            .set(
                "__random_bytes",
                rquickjs::Function::new(ctx.clone(), random_bytes).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;

        ctx.globals()
            .set("__input", initial_meta)
            .map_err(|e| e.to_string())?;
        if !matches!(req_body, BodyData::None) {
            let v = body_to_js(&ctx, req_body).map_err(|e| e.to_string())?;
            ctx.globals()
                .set("__req_body", v)
                .map_err(|e| e.to_string())?;
        }
        if !matches!(res_body, BodyData::None) {
            let v = body_to_js(&ctx, res_body).map_err(|e| e.to_string())?;
            ctx.globals()
                .set("__res_body", v)
                .map_err(|e| e.to_string())?;
        }

        // 在进入 JS 求值前刷新 QuickJS 栈顶，避免把外层 Rust 栈帧计入 JS 栈深上限。
        unsafe {
            rquickjs::qjs::JS_UpdateStackTop(rquickjs::qjs::JS_GetRuntime(ctx.as_raw().as_ptr()));
        }
        ctx.eval::<(), _>(include_str!("runtime.js"))
            .map_err(|e| format!("script bootstrap: {e}"))?;
        // 加载模块时已为大脚本缓存字节码，执行时不再解析源码。
        // 字节码读不进来（损坏或版本不符）时删掉缓存并回退源码执行。
        let cache_entry = bytecode::key_for(code);
        match cache_entry
            .as_ref()
            .and_then(|(path, key)| bytecode::cached_with(path, key))
            .map(|bytes| bytecode::eval(&ctx, &bytes))
        {
            Some(bytecode::Eval::Ran(result)) => {
                result.map_err(|e| format_js_error(&ctx, "script execution", e))
            }
            Some(bytecode::Eval::Unreadable) => {
                if let Some((path, _)) = &cache_entry {
                    bytecode::discard_path(path);
                }
                bytecode::eval_source(&ctx, code)
            }
            None => bytecode::eval_source(&ctx, code),
        }
    });
    setup_and_eval?;

    let is_stopped = || {
        Instant::now() >= end
            || input
                .cancellation
                .as_ref()
                .is_some_and(|(v, n)| v.load(std::sync::atomic::Ordering::Relaxed) != *n)
    };
    loop {
        if is_stopped() {
            return Err("script execution timed out".into());
        }
        while runtime.is_job_pending() {
            if let Err(err_ctx) = runtime.execute_pending_job() {
                let detail = err_ctx.0.with(|ctx| format_js_error(&ctx, "script promise", rquickjs::Error::Exception));
                return Err(detail);
            }
            if is_stopped() {
                return Err("script execution timed out".into());
            }
        }
        let poll_json = context
            .with(|ctx| -> rquickjs::Result<String> {
                let poll: rquickjs::Function = ctx.globals().get("__poll")?;
                poll.call(())
            })
            .map_err(|e| e.to_string())?;
        let state: Value = serde_json::from_str(&poll_json).map_err(|e| e.to_string())?;
        if let Some(err_msg) = state["error"].as_str() {
            return Err(format!("script execution: {err_msg}"));
        }
        if state["done"].as_bool() == Some(true) {
            let logs_json = context
                .with(|ctx| -> rquickjs::Result<String> {
                    let take_logs: rquickjs::Function = ctx.globals().get("__take_logs")?;
                    take_logs.call(())
                })
                .map_err(|e| e.to_string())?;
            let aux: Value = serde_json::from_str(&logs_json).map_err(|e| e.to_string())?;
            let logs: Vec<String> =
                serde_json::from_value(aux["logs"].clone()).map_err(|e| e.to_string())?;
            let notifications = aux["notifications"].as_array().cloned().unwrap_or_default();
            // 先销毁 JS 上下文以释放闭包与 ArrayBuffer，再取回捕获结果与增量存储。
            drop(context);
            drop(runtime);
            let captured = done_capture
                .borrow_mut()
                .take()
                .ok_or_else(|| "script finished without payload".to_string())?;
            let store_delta = std::mem::take(&mut store_overlay.borrow_mut().delta);
            return Ok(Output {
                result: captured.result,
                body: captured.body,
                response_body: captured.response_body,
                store_delta,
                logs,
                notifications,
            });
        }
        if let Some(command) = state["request"].as_object() {
            let id = command["id"]
                .as_u64()
                .ok_or("invalid script HTTP request")?;
            let (meta_json, reply_body) = match (http.borrow_mut())(command["options"].clone()) {
                Ok(HostReply::Control(v)) => (v.to_string(), BodyData::None),
                Ok(HostReply::Http(reply)) => (
                    serde_json::json!({
                        "response": {"status": reply.status, "headers": reply.headers},
                        "binary": reply.binary
                    })
                    .to_string(),
                    reply.body,
                ),
                Err(e) => (serde_json::json!({"error": e}).to_string(), BodyData::None),
            };
            context.with(|ctx| -> Result<(), String> {
                let deliver: rquickjs::Function = ctx
                    .globals()
                    .get("__deliver")
                    .map_err(|e| format_js_error(&ctx, "script HTTP callback", e))?;
                let js_body = body_to_js(&ctx, reply_body)
                    .map_err(|e| format_js_error(&ctx, "script HTTP callback", e))?;
                deliver
                    .call::<_, ()>((id, meta_json, js_body))
                    .map_err(|e| format_js_error(&ctx, "script HTTP callback", e))
            })?;
        } else {
            let pending_job = runtime.is_job_pending();
            match state["next"].as_u64() {
                // 没有定时器、没有在途请求、也没有待执行的 Promise：脚本不可能再调用 $done。
                None if !pending_job && state["pending"].as_bool() != Some(true) => {
                    return Err("script ended without calling $done".into());
                }
                // 按最近定时器的到期时间休眠，不再 1 ms 空转；上限 20 ms 以便及时响应取消。
                next => {
                    let wait = Duration::from_millis(next.unwrap_or(20).min(20));
                    let wait = wait.min(end.saturating_duration_since(Instant::now()));
                    if !wait.is_zero() && !pending_job {
                        std::thread::sleep(wait);
                    }
                }
            }
            context.with(|ctx| -> Result<(), String> {
                let timers: rquickjs::Function = ctx
                    .globals()
                    .get("__timers")
                    .map_err(|e| format_js_error(&ctx, "script timer", e))?;
                timers
                    .call::<_, ()>(())
                    .map_err(|e| format_js_error(&ctx, "script timer", e))
            })?;
        }
    }
}

/// 只编译语法，不执行模块代码或提供任何 I/O。超出体积或解析堆上限返回
/// `Unsupported`（加载方可只跳过该脚本），语法错误返回 `InvalidData`。
/// 设置了字节码缓存目录时，解析堆内解析不了的大脚本改用编译堆生成字节码。
pub fn validate(code: &str) -> std::io::Result<()> {
    if code.len() > MAX_SCRIPT_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "script exceeds size limit",
        ));
    }
    let entry = bytecode::key_for(code);
    if let Some((path, key)) = &entry {
        if bytecode::cached_with(path, key).is_some() {
            return Ok(());
        }
    }
    match parse(code) {
        Ok(()) => Ok(()),
        // 大脚本在 8 MiB 解析堆内耗尽内存时，QuickJS 除 "out of memory" 外也可能抛出
        // 空消息或中间解析错误（如 switch 跳转表分配失败）；统一交由 24 MiB 编译堆权威裁定并缓存字节码。
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported || bytecode::is_cacheable(code) => {
            match bytecode::ensure_with(code, entry.as_ref()) {
                Ok(true) => Ok(()),
                Ok(false) => Err(e),
                Err(compile_err) => Err(compile_err),
            }
        }
        Err(e) => Err(e),
    }
}

pub(crate) fn format_js_error(ctx: &rquickjs::Ctx<'_>, prefix: &str, err: rquickjs::Error) -> String {
    let caught = ctx.catch();
    if caught.is_undefined() || caught.is_null() {
        format!("{prefix}: {err}")
    } else {
        format!("{prefix}: {err}; {caught:?}")
    }
}

fn parse(code: &str) -> std::io::Result<()> {
    bytecode::check_syntax(code, PARSE_HEAP_LIMIT, "the 8 MiB script heap")
}

fn conversion_error() -> rquickjs::Error {
    rquickjs::Error::new_from_js_message("script data", "UTF-8/bytes", "invalid input or size limit")
}

fn utf8_encode<'js>(
    ctx: rquickjs::Ctx<'js>,
    text: String,
    max_body: usize,
) -> rquickjs::Result<rquickjs::TypedArray<'js, u8>> {
    if text.len() > max_body {
        return Err(conversion_error());
    }
    rquickjs::TypedArray::new(ctx, text.into_bytes())
}

fn decode_text(
    data: rquickjs::TypedArray<'_, u8>,
    fatal: bool,
    latin1: bool,
    max_body: usize,
) -> rquickjs::Result<String> {
    // 安全：独立单线程 runtime，借用期间不执行 JS 或改变/detach ArrayBuffer。
    let bytes = unsafe { data.as_bytes() }.ok_or_else(conversion_error)?;
    if bytes.len() > max_body {
        return Err(conversion_error());
    }
    if latin1 {
        Ok(bytes.iter().map(|&b| char::from(b)).collect())
    } else if fatal {
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| conversion_error())
    } else {
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }
}

fn read_bounded(mut reader: impl std::io::Read, max_body: usize) -> rquickjs::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut out = Vec::new();
    reader
        .by_ref()
        .take(max_body as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| conversion_error())?;
    if out.len() > max_body {
        return Err(conversion_error());
    }
    Ok(out)
}

fn compress_bounded<'js, E: std::io::Write>(
    ctx: rquickjs::Ctx<'js>,
    data: rquickjs::TypedArray<'js, u8>,
    max_body: usize,
    make: impl FnOnce(Vec<u8>) -> E,
    finish: impl FnOnce(E) -> std::io::Result<Vec<u8>>,
) -> rquickjs::Result<rquickjs::TypedArray<'js, u8>> {
    let bytes = unsafe { data.as_bytes() }.ok_or_else(conversion_error)?;
    if bytes.len() > max_body {
        return Err(conversion_error());
    }
    let mut enc = make(Vec::new());
    enc.write_all(bytes).map_err(|_| conversion_error())?;
    let out = finish(enc).map_err(|_| conversion_error())?;
    if out.len() > max_body {
        return Err(conversion_error());
    }
    rquickjs::TypedArray::new(ctx, out)
}

fn ungzip<'js>(
    ctx: rquickjs::Ctx<'js>,
    data: rquickjs::TypedArray<'js, u8>,
    max_body: usize,
) -> rquickjs::Result<rquickjs::TypedArray<'js, u8>> {
    let bytes = unsafe { data.as_bytes() }.ok_or_else(conversion_error)?;
    let out = read_bounded(flate2::read::GzDecoder::new(bytes), max_body)?;
    rquickjs::TypedArray::new(ctx, out)
}

fn gzip_bytes<'js>(
    ctx: rquickjs::Ctx<'js>,
    data: rquickjs::TypedArray<'js, u8>,
    max_body: usize,
) -> rquickjs::Result<rquickjs::TypedArray<'js, u8>> {
    compress_bounded(
        ctx,
        data,
        max_body,
        |v| flate2::write::GzEncoder::new(v, flate2::Compression::default()),
        flate2::write::GzEncoder::finish,
    )
}

fn inflate_bytes<'js>(
    ctx: rquickjs::Ctx<'js>,
    data: rquickjs::TypedArray<'js, u8>,
    max_body: usize,
) -> rquickjs::Result<rquickjs::TypedArray<'js, u8>> {
    let bytes = unsafe { data.as_bytes() }.ok_or_else(conversion_error)?;
    // 同时兼容 zlib 封装与原始 deflate 流（部分脚本传入 raw deflate）。
    let out = match read_bounded(flate2::read::ZlibDecoder::new(bytes), max_body) {
        Ok(out) => out,
        Err(_) => read_bounded(flate2::read::DeflateDecoder::new(bytes), max_body)?,
    };
    rquickjs::TypedArray::new(ctx, out)
}

fn deflate_bytes<'js>(
    ctx: rquickjs::Ctx<'js>,
    data: rquickjs::TypedArray<'js, u8>,
    max_body: usize,
) -> rquickjs::Result<rquickjs::TypedArray<'js, u8>> {
    compress_bounded(
        ctx,
        data,
        max_body,
        |v| flate2::write::ZlibEncoder::new(v, flate2::Compression::default()),
        flate2::write::ZlibEncoder::finish,
    )
}

fn random_bytes<'js>(
    ctx: rquickjs::Ctx<'js>,
    len: usize,
) -> rquickjs::Result<rquickjs::TypedArray<'js, u8>> {
    use ring::rand::SecureRandom as _;
    if len > 65536 {
        return Err(conversion_error());
    }
    let mut buf = vec![0u8; len];
    ring::rand::SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| conversion_error())?;
    rquickjs::TypedArray::new(ctx, buf)
}

fn decode_base64_lenient(text: &str) -> rquickjs::Result<Vec<u8>> {
    use base64::Engine as _;
    let raw: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let config = base64::engine::general_purpose::GeneralPurposeConfig::new()
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent);
    let decoder = base64::engine::GeneralPurpose::new(&base64::alphabet::STANDARD, config);
    decoder.decode(raw).map_err(|_| conversion_error())
}

fn base64_bytes(data: rquickjs::TypedArray<'_, u8>, max_body: usize) -> rquickjs::Result<String> {
    use base64::Engine as _;
    let bytes = unsafe { data.as_bytes() }.ok_or_else(conversion_error)?;
    if bytes.len() > max_body {
        return Err(conversion_error());
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

fn base64_decode_bytes<'js>(
    ctx: rquickjs::Ctx<'js>,
    text: String,
    max_chars: usize,
    max_body: usize,
) -> rquickjs::Result<rquickjs::TypedArray<'js, u8>> {
    if text.len() > max_chars {
        return Err(conversion_error());
    }
    let bytes = decode_base64_lenient(&text)?;
    if bytes.len() > max_body {
        return Err(conversion_error());
    }
    rquickjs::TypedArray::new(ctx, bytes)
}

fn base64_text(text: String, encode: bool, max_chars: usize) -> rquickjs::Result<String> {
    use base64::Engine as _;
    if text.len() > max_chars {
        return Err(conversion_error());
    }
    if encode {
        let b = base64::engine::general_purpose::STANDARD;
        if text.is_ascii() {
            return Ok(b.encode(text.as_bytes()));
        }
        let bytes = text
            .chars()
            .map(|c| u8::try_from(c as u32).map_err(|_| conversion_error()))
            .collect::<rquickjs::Result<Vec<_>>>()?;
        Ok(b.encode(bytes))
    } else {
        let bytes = decode_base64_lenient(&text)?;
        Ok(bytes.into_iter().map(char::from).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> Input {
        Input {
            cancellation: None,
            event: Value::Null,
            cron: None,
            kind: "http-response".into(),
            loon: false,
            request: serde_json::json!({"url":"https://example.test","headers":{}}),
            response: serde_json::json!({"status":200}),
            request_body: BodyData::None,
            response_body: BodyData::Text(r#"{"ok":false}"#.into()),
            argument: Value::Null,
            env: Default::default(),
            binary: false,
            timeout: Duration::from_millis(200),
            name: "test".into(),
            store: Default::default(),
            max_heap: 0,
            max_body: 0,
        }
    }

    #[test]
    fn callbacks_and_storage() {
        let out = run(
            r#"$httpClient.get('https://fixture.test',(e,r,d)=>{$persistentStore.write(d,'key');$done({body:JSON.stringify({ok:r.status===200})});});"#,
            input(),
            |_| {
                Ok(HostReply::Http(HttpReply {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: BodyData::Text("value".into()),
                    binary: false,
                }))
            },
        )
        .unwrap();
        assert_eq!(out.body, BodyData::Text(r#"{"ok":true}"#.into()));
        assert_eq!(out.store_delta.get("key"), Some(&Some("value".into())));
    }

    #[test]
    fn http_client_binary_delivers_uint8array() {
        let mut i = input();
        i.request_body = BodyData::None;
        i.response_body = BodyData::None;
        let out = run(
            r#"$httpClient.get({url:'https://fixture.test', 'binary-mode': true},(e,r,d)=>{
                if(!(d instanceof Uint8Array)) throw Error('not uint8array');
                d[0] = 0x5a;
                $done({body: d});
            });"#,
            i,
            |opts| {
                assert_eq!(opts["binary-mode"], true);
                Ok(HostReply::Http(HttpReply {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: BodyData::Binary(vec![0x11, 0x22, 0x33]),
                    binary: true,
                }))
            },
        )
        .unwrap();
        assert_eq!(out.body, BodyData::Binary(vec![0x5a, 0x22, 0x33]));
        assert!(out.store_delta.is_empty());
    }

    #[test]
    fn four_mib_binary_round_trip() {
        let size = 4 * 1024 * 1024;
        let mut payload = vec![0x2au8; size];
        payload[0] = 0x01;
        payload[size - 1] = 0x02;
        let mut i = input();
        i.binary = true;
        i.timeout = Duration::from_secs(5);
        i.response_body = BodyData::Binary(payload);
        let out = run(
            r#"const b = $response.body;
               if (!(b instanceof Uint8Array) || b.length !== 4194304) throw Error('bad len');
               b[0] = 0x99;
               $done({body: b});"#,
            i,
            |_| unreachable!(),
        )
        .unwrap();
        let BodyData::Binary(res) = out.body else {
            panic!("expected binary output");
        };
        assert_eq!(res.len(), size);
        assert_eq!((res[0], res[size - 1]), (0x99, 0x02));
    }

    #[test]
    fn store_overlay_reads_deletes_and_enforces_bounds() {
        let base = Arc::new(BTreeMap::from([
            ("existing".into(), "alpha".into()),
            ("keep".into(), "beta".into()),
        ]));
        let mut i = input();
        i.store = base;
        let out = run(
            r#"
            const missing = $persistentStore.read('absent');
            if (missing !== null) throw Error('missing must be null');
            if ($persistentStore.read('existing') !== 'alpha') throw Error('bad existing');
            $persistentStore.write('gamma', 'added');
            $persistentStore.write(null, 'existing');
            // 超过 256 KiB 单键限制应拒绝
            const tooBig = 'x'.repeat(256 * 1024 + 1);
            if ($persistentStore.write(tooBig, 'big') !== false) throw Error('oversize should fail');
            $done({body: 'ok'});
            "#,
            i,
            |_| unreachable!(),
        )
        .unwrap();
        assert_eq!(out.body, BodyData::Text("ok".into()));
        assert_eq!(out.store_delta.get("added"), Some(&Some("gamma".into())));
        assert_eq!(out.store_delta.get("existing"), Some(&None));
        assert!(!out.store_delta.contains_key("keep"));
        assert!(!out.store_delta.contains_key("big"));
    }

    #[test]
    fn utf8_ungzip_base64_support_up_to_max_body() {
        let size = 1536 * 1024;
        let payload = vec![b'a'; size];
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &payload).unwrap();
        let compressed = gz.finish().unwrap();
        let mut i = input();
        i.timeout = Duration::from_secs(5);
        i.binary = true;
        i.response_body = BodyData::Binary(compressed);
        let out = run(
            r#"
            const raw = $utils.ungzip($response.body);
            const txt = new TextDecoder().decode(raw);
            const enc = new TextEncoder().encode(txt);
            const b64 = btoa('hello');
            if (atob(b64) !== 'hello') throw Error('b64');
            $done({body: enc});
            "#,
            i,
            |_| unreachable!(),
        )
        .unwrap();
        let BodyData::Binary(res) = out.body else {
            panic!("expected binary");
        };
        assert_eq!(res.len(), size);
    }

    #[test]
    fn module_env_in_ctx() {
        let mut i = input();
        let mut env = BTreeMap::new();
        env.insert("TOKEN".into(), "abc".into());
        i.env = Arc::new(env);
        let out = run(
            r#"$done({body:ctx.env.TOKEN+(ctx.env.MISSING===undefined)})"#,
            i,
            |_| unreachable!(),
        )
        .unwrap();
        assert_eq!(out.body, BodyData::Text("abctrue".into()));
    }

    #[test]
    fn script_cannot_replace_host_protocol() {
        let out = run(
            r#"try{__poll=()=>'forged';}catch(e){}
               $done({body:String(typeof __host)+String(typeof __finish)+String(typeof __input)})"#,
            input(),
            |_| unreachable!(),
        )
        .unwrap();
        assert_eq!(
            out.body,
            BodyData::Text("undefinedundefinedundefined".into())
        );
    }

    #[test]
    fn idle_script_without_done_fails_fast() {
        let mut i = input();
        i.timeout = Duration::from_secs(5);
        let start = Instant::now();
        assert!(run("let x = 1;", i, |_| unreachable!()).is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn timers_fire_without_busy_loop() {
        let mut i = input();
        i.timeout = Duration::from_secs(2);
        let out = run(
            "setTimeout(()=>$done({body:'late'}),50);",
            i,
            |_| unreachable!(),
        )
        .unwrap();
        assert_eq!(out.body, BodyData::Text("late".into()));
    }

    #[test]
    fn runaway_is_interrupted() {
        assert!(run("while(true){}", input(), |_| unreachable!()).is_err());
    }

    /// QuickJS 改走 Rust 分配器（`rust-alloc`）后，执行堆上限仍然生效。
    #[test]
    fn heap_limit_still_enforced() {
        let mut i = input();
        i.timeout = Duration::from_secs(2);
        let code = "const a = []; while (true) { a.push('x'.repeat(65536) + a.length); }";
        assert!(run(code, i, |_| unreachable!()).is_err());
        let ok = run(
            "const s = 'x'.repeat(1 << 20); $done({body: String(s.length)});",
            input(),
            |_| unreachable!(),
        )
        .unwrap();
        assert_eq!(ok.body, BodyData::Text("1048576".into()));
    }

    #[test]
    fn no_host_filesystem() {
        let out = run("$done({body:typeof require});", input(), |_| unreachable!()).unwrap();
        assert_eq!(out.body, BodyData::Text("undefined".into()));
    }

    #[test]
    fn text_binary_headers_and_base64() {
        let mut i = input();
        i.request["headers"] = serde_json::json!({"Content-Type":"application/json"});
        let out = run(
            r#"
            const text = '中文🙂';
            const decoded = new TextDecoder().decode(new TextEncoder().encode(text));
            $request.headers['content-type'] = 'text/plain';
            $done({decoded, bytes:atob(btoa('A\xff')), header:$request.headers['CONTENT-TYPE'], keys:Object.keys($request.headers).length});
        "#,
            i,
            |_| unreachable!(),
        )
        .unwrap();
        assert_eq!(out.result["decoded"], "中文🙂");
        assert_eq!(out.result["bytes"], "Aÿ");
        assert_eq!(out.result["header"], "text/plain");
        assert_eq!(out.result["keys"], 1);
    }

    #[test]
    fn loon_bare_done_aborts_but_empty_object_passes() {
        let mut i = input();
        i.kind = "http-request".into();
        i.loon = true;
        assert_eq!(
            run("$done();", i, |_| unreachable!()).unwrap().result["abort"],
            true
        );
        let mut i = input();
        i.kind = "http-request".into();
        i.loon = true;
        assert_eq!(
            run("$done({});", i, |_| unreachable!()).unwrap().result,
            serde_json::json!({})
        );
    }

    #[test]
    fn reload_interrupts_running_script() {
        let epoch = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut i = input();
        i.timeout = Duration::from_secs(5);
        i.cancellation = Some((epoch.clone(), 0));
        let worker = std::thread::spawn(move || run("while(true){}", i, |_| unreachable!()));
        std::thread::sleep(Duration::from_millis(20));
        epoch.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        assert!(worker.join().unwrap().is_err());
    }

    #[test]
    fn compat_globals_url_bodybytes_statuscode_and_gzip() {
        // 1. Surge 请求脚本不应在 globalThis 挂载 $loon / $response / $argument
        let mut req_input = input();
        req_input.kind = "http-request".into();
        req_input.loon = false;
        req_input.response = Value::Null;
        req_input.response_body = BodyData::None;
        req_input.argument = Value::Null;
        let out = run(
            r#"
            if ('$loon' in globalThis) throw Error('polluted $loon');
            if ('$response' in globalThis) throw Error('polluted $response');
            if ('$argument' in globalThis) throw Error('polluted $argument');
            if (typeof $script.startTime !== 'number' || $script.startTime <= 0) throw Error('bad startTime');
            if (!$environment['surge-version'] || !$environment.system) throw Error('bad env');
            console.info('info');
            console.debug('debug');
            const u = new URL('https://api.example.com:443/v1/feed?a=1&b=two');
            if (u.host !== 'api.example.com' || u.searchParams.get('b') !== 'two') throw Error('bad URL');
            u.searchParams.set('c', '3');
            u.searchParams.delete('a');
            if (u.href !== 'https://api.example.com/v1/feed?b=two&c=3') throw Error('bad mutated URL: ' + u.href);
            const rel = new URL('/v2/ok?x=1', u);
            if (rel.href !== 'https://api.example.com/v2/ok?x=1') throw Error('bad relative URL');
            const gz = $utils.gzip(new TextEncoder().encode('hello-oryn'));
            const dec = new TextDecoder().decode($utils.ungzip(gz));
            if (dec !== 'hello-oryn') throw Error('bad gzip roundtrip');
            $done({url: u.href, body: null});
            "#,
            req_input,
            |_| unreachable!(),
        )
        .unwrap();
        assert_eq!(out.result["url"], "https://api.example.com/v1/feed?b=two&c=3");
        assert_eq!(out.body, BodyData::None);

        // 2. 二进制 bodyBytes + statusCode + 二进制 $httpClient POST
        let mut bin_input = input();
        bin_input.binary = true;
        bin_input.response_body = BodyData::Binary(vec![1, 2, 3]);
        let out = run(
            r#"
            if ($response.statusCode !== 200) throw Error('bad statusCode');
            if (!($response.bodyBytes instanceof Uint8Array) || $response.bodyBytes[1] !== 2) throw Error('bad bodyBytes');
            $httpClient.post({url: 'https://fixture.test/bin', 'binary-mode': true, bodyBytes: new Uint8Array([9, 8])}, (err, resp, data) => {
                if (resp.statusCode !== 201 || !(resp.bodyBytes instanceof Uint8Array)) throw Error('bad httpClient binary');
                $done({bodyBytes: new Uint8Array([7, 6, 5])});
            });
            "#,
            bin_input,
            |opts| {
                assert_eq!(opts["body_base64"], "CQg=");
                Ok(HostReply::Http(HttpReply {
                    status: 201,
                    headers: BTreeMap::new(),
                    body: BodyData::Binary(vec![0xaa, 0xbb]),
                    binary: true,
                }))
            },
        )
        .unwrap();
        assert_eq!(out.body, BodyData::Binary(vec![7, 6, 5]));
        assert!(out.result.get("bodyBytes").is_none());
    }

    #[test]
    fn sloppy_mode_top_level_return_and_regexp_static_captures() {
        // 1. 默认非严格模式：未声明全局赋值、非绑定函数的 this === globalThis、self === globalThis
        let out = run(
            r#"
            implicitGlobal = 42;
            const unboundThis = (function() { return this === globalThis && this.atob('aGk=') === 'hi'; })();
            if (!unboundThis || self !== globalThis) throw Error('bad sloppy this/self');
            if (implicitGlobal !== 42) throw Error('bad implicitGlobal');
            // RegExp.$1..$9 与静态属性（覆盖 Env().time() 等经典格式函数）
            let fmt = 'yyyy-MM-dd';
            if (/(y+)/.test(fmt)) fmt = fmt.replace(RegExp.$1, '2026'.slice(4 - RegExp.$1.length));
            const m = 'ab-12-cd'.match(/([a-z]+)-(\d+)/);
            if (!m || RegExp.$1 !== 'ab' || RegExp.$2 !== '12' || RegExp.lastMatch !== 'ab-12' || RegExp.rightContext !== '-cd') {
                throw Error('bad RegExp statics: ' + RegExp.$1 + ',' + RegExp.$2 + ',' + RegExp.lastMatch + ',' + RegExp.rightContext);
            }
            $done({body: fmt});
            "#,
            input(),
            |_| unreachable!(),
        )
        .unwrap();
        assert_eq!(out.body, BodyData::Text("2026-MM-dd".into()));

        // 2. 脚本自身声明 "use strict" 仍按规范触发严格模式
        assert!(run(r#""use strict"; undeclaredStrictVar = 1; $done({});"#, input(), |_| unreachable!()).is_err());

        // 3. 顶层 return：校验与执行同时支持
        let top_ret = r#"
            const x = 1;
            if (x === 1) {
                $done({body: 'early-return'});
                return;
            }
            throw Error('unreachable');
        "#;
        validate(top_ret).unwrap();
        let out = run(top_ret, input(), |_| unreachable!()).unwrap();
        assert_eq!(out.body, BodyData::Text("early-return".into()));
    }

    #[test]
    fn egern_native_esm_ctx_lifecycle_and_http() {
        let mut i = input();
        i.kind = "http-response".into();
        i.request = serde_json::json!({"url": "https://api.example.test/v1", "method": "POST", "headers": {"User-Agent": "TestApp/1.0"}});
        i.response = serde_json::json!({"status": 200, "headers": {"Content-Type": "application/json"}});
        i.request_body = BodyData::Text(r#"{"req":1}"#.into());
        i.response_body = BodyData::Text(r#"{"ok":false}"#.into());
        let mut env = BTreeMap::new();
        env.insert("MODE".into(), "clean".into());
        i.env = Arc::new(env);

        let code = r#"
            export default async function(ctx) {
                if (ctx.env.MODE !== 'clean') throw Error('bad ctx.env');
                if (ctx.request.headers.get('user-agent') !== 'TestApp/1.0') throw Error('bad req header');
                const reqObj = await ctx.request.json();
                const resObj = await ctx.response.json();
                ctx.storage.setJSON('cfg', { req: reqObj.req, ok: resObj.ok });
                if (ctx.storage.getJSON('cfg').req !== 1) throw Error('bad storage');
                ctx.notify({ title: 'T', subtitle: 'S', body: 'B' });
                const gz = ctx.compress.gzip(new TextEncoder().encode('egern'));
                if (new TextDecoder().decode(ctx.compress.gunzip(gz)) !== 'egern') throw Error('bad compress');
                const r = await ctx.http.get('https://fixture.test/info', { timeout: 5000, redirect: 'manual' });
                if (!r.ok || r.status !== 200 || r.headers.get('x-echo') !== 'yes') throw Error('bad ctx.http');
                const remote = await r.json();
                ctx.response.headers.set('X-Patched', '1');
                return {
                    headers: ctx.response.headers,
                    body: JSON.stringify({ ok: true, remote: remote.v })
                };
            }
        "#;
        validate(code).unwrap();
        let out = run(code, i, |opts| {
            assert_eq!(opts["auto-redirect"], false);
            assert_eq!(opts["timeout"], 5.0);
            assert_eq!(opts["binary-mode"], true);
            Ok(HostReply::Http(HttpReply {
                status: 200,
                headers: BTreeMap::from([("X-Echo".into(), "yes".into())]),
                body: BodyData::Binary(br#"{"v":7}"#.to_vec()),
                binary: true,
            }))
        })
        .unwrap();
        assert_eq!(out.body, BodyData::Text(r#"{"ok":true,"remote":7}"#.into()));
        assert_eq!(out.result["headers"]["X-Patched"], "1");
        assert_eq!(out.store_delta.get("cfg"), Some(&Some(r#"{"req":1,"ok":false}"#.into())));
        assert_eq!(out.notifications.len(), 1);
        assert_eq!(out.notifications[0]["title"], "T");

        // ctx.respond & ctx.abort & 返回 undefined（放行不中断）
        let mut req_in = input();
        req_in.kind = "http-request".into();
        req_in.response = Value::Null;
        req_in.response_body = BodyData::None;
        let respond_out = run(
            r#"export default async function(ctx) { return ctx.respond({ status: 201, headers: new Headers({'X-A': 'b'}), body: { ok: 1 } }); }"#,
            req_in,
            |_| unreachable!(),
        )
        .unwrap();
        assert_eq!(respond_out.result["response"]["status"], 201);
        assert_eq!(respond_out.result["response"]["headers"]["X-A"], "b");
        assert_eq!(respond_out.response_body, BodyData::Text(r#"{"ok":1}"#.into()));

        let abort_out = run(
            r#"export default async function(ctx) { return ctx.abort(); }"#,
            input(),
            |_| unreachable!(),
        )
        .unwrap();
        assert_eq!(abort_out.result["abort"], true);

        let pass_out = run(
            r#"export default async function(ctx) { /* pass through */ }"#,
            input(),
            |_| unreachable!(),
        )
        .unwrap();
        assert_eq!(pass_out.result, serde_json::json!({}));

        // 异步抛错必须立刻暴露真实异常信息
        let err = run(
            r#"export default async function(ctx) { throw new Error('boom-esm'); }"#,
            input(),
            |_| unreachable!(),
        )
        .err()
        .expect("expected esm error");
        assert!(err.contains("boom-esm"), "{err}");

        // 仅具名导出的 ES Module（顶层直接调用 $done）
        let named_esm = r#"export const helper = () => 9; $done({ body: String(helper()) });"#;
        validate(named_esm).unwrap();
        let named_out = run(named_esm, input(), |_| unreachable!()).unwrap();
        assert_eq!(named_out.body, BodyData::Text("9".into()));
    }

    #[test]
    fn compat_web_apis_utils_headers_and_safe_console() {
        let mut i = input();
        i.request["headers"] = serde_json::json!({"Content-Type": "application/json"});
        let out = run(
            r#"
            if (!('content-type' in $request.headers)) throw Error('missing has trap');
            if (typeof $network.wifi !== 'object' || $network.wifi.ssid !== null) throw Error('bad $network');
            if (typeof $environment.params !== 'object') throw Error('bad $environment.params');
            if (!URL.canParse('https://example.test/a') || URL.canParse('not a url')) throw Error('bad URL.canParse');
            const uuid = crypto.randomUUID();
            if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(uuid)) throw Error('bad uuid: ' + uuid);
            const raw = new TextEncoder().encode('hello-deflate');
            const inf = $utils.inflate($utils.deflate(raw));
            if (new TextDecoder().decode(inf) !== 'hello-deflate') throw Error('bad deflate/inflate');
            const b64 = $utils.base64Encode('oryn');
            if (new TextDecoder('iso-8859-1').decode($utils.base64Decode(b64)) !== 'oryn') throw Error('bad b64/latin1');
            // DataView 与 subarray 解码
            const buf = new Uint8Array([0, 65, 66, 67, 0]);
            if (new TextDecoder().decode(new DataView(buf.buffer, 1, 3)) !== 'ABC') throw Error('bad DataView decode');
            // console.log 遇到循环引用与 BigInt 不应崩溃
            const cyc = {}; cyc.self = cyc;
            console.log(cyc, 123n, new Error('logged-err'));
            let micro = false;
            queueMicrotask(() => {
                micro = true;
                $done({ body: String(micro && performance.now() >= 0) });
            });
            "#,
            i,
            |_| unreachable!(),
        )
        .unwrap();
        assert_eq!(out.body, BodyData::Text("true".into()));
        assert_eq!(out.logs.len(), 1);
    }
}

#[cfg(test)]
mod third_party {
    use super::*;

    #[test]
    fn maasea_weread_changes_only_profile_fields() {
        let code = include_str!("../../../Tests/Fixtures/modules/maasea/weread.js");
        let input = Input {
            cancellation: None,
            event: Value::Null,
            cron: None,
            kind: "http-response".into(),
            loon: false,
            request: serde_json::json!({"url":"https://i.weread.qq.com/user/profile"}),
            response: serde_json::json!({}),
            request_body: BodyData::None,
            response_body: BodyData::Text(r#"{"showMedal":1,"keep":42}"#.into()),
            argument: Value::Null,
            env: Default::default(),
            binary: false,
            timeout: Duration::from_secs(1),
            name: "WeRead".into(),
            store: Default::default(),
            max_heap: 0,
            max_body: 0,
        };
        let out = run(code, input, |_| Err("network disabled in fixture".into())).unwrap();
        let BodyData::Text(text) = out.body else {
            panic!("expected text body");
        };
        let body: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(body["showMedal"], 0);
        assert_eq!(body["keep"], 42);
    }

    #[test]
    fn crypto_random_loon_iphone_and_deep_apply_chain() {
        let inp = Input {
            cancellation: None,
            event: Value::Null,
            cron: None,
            kind: "http-response".into(),
            loon: true,
            request: serde_json::json!({"url":"https://example.test","headers":{}}),
            response: serde_json::json!({"status":200}),
            request_body: BodyData::None,
            response_body: BodyData::Text(r#"{"ok":false}"#.into()),
            argument: Value::Null,
            env: Default::default(),
            binary: false,
            timeout: Duration::from_secs(10),
            name: "compat".into(),
            store: Default::default(),
            max_heap: 0,
            max_body: 0,
        };
        let code = r#"
            const a = new Uint8Array(16);
            crypto.getRandomValues(a);
            const b = new Uint8Array(16);
            crypto.getRandomValues(b);
            const diff = a.some((v, i) => v !== b[i]);
            function chain(n) { return n <= 0 ? 1 : chain.apply(null, [n - 1]) + 1; }
            function direct(n) { return n <= 0 ? 1 : direct(n - 1) + 1; }
            $done({
                body: JSON.stringify({
                    diff,
                    loon_iphone: /iPhone/.test($loon),
                    env_version: $environment.version,
                    start_ms: $script.startTime > 1e12,
                    depth: chain(12),
                    direct_depth: direct(50)
                })
            });
        "#;
        let out = run(code, inp, |_| unreachable!()).unwrap();
        let BodyData::Text(text) = out.body else { panic!("expected text") };
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["diff"], true);
        assert_eq!(v["loon_iphone"], true);
        assert_eq!(v["env_version"], "5.11.0");
        assert_eq!(v["start_ms"], true);
        assert_eq!(v["depth"], 13);
        assert_eq!(v["direct_depth"], 51);
    }
}

#[cfg(test)]
mod large_scripts {
    use super::*;

    /// 约 600 KiB、解析时需要超过 8 MiB 堆的脚本：大量小函数。
    fn large_script() -> String {
        let mut code = String::from("var total = 0;\n");
        for i in 0..12000 {
            code.push_str(&format!(
                "function f{i}(a){{return a+{i}}}\ntotal=f{i}(total);\n"
            ));
        }
        code.push_str("$done({body:String(total)});\n");
        code
    }

    #[test]
    fn large_script_runs_from_cached_bytecode() {
        let code = large_script();
        assert!(code.len() > 128 * 1024);
        assert_eq!(
            parse(&code).unwrap_err().kind(),
            std::io::ErrorKind::Unsupported,
            "fixture must exceed the execution heap"
        );
        let dir = std::env::temp_dir().join(format!("oryn-bytecode-{}", std::process::id()));
        set_bytecode_cache_dir(Some(dir.clone()));
        validate(&code).unwrap();
        assert!(bytecode::cached(&code).is_some());
        let out = run(&code, tests_input(), |_| unreachable!()).unwrap();
        assert_eq!(
            out.body,
            BodyData::Text((0..12000u64).sum::<u64>().to_string())
        );
        // 损坏的缓存不进入 JS_ReadObject：校验失败即删除，重新加载时重新编译。
        let path = bytecode::path_for_test(&code).unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        std::fs::write(&path, bytes).unwrap();
        assert!(bytecode::cached(&code).is_none());
        assert!(!path.exists());
        validate(&code).unwrap();
        let out = run(&code, tests_input(), |_| unreachable!()).unwrap();
        assert_eq!(
            out.body,
            BodyData::Text((0..12000u64).sum::<u64>().to_string())
        );
        set_bytecode_cache_dir(None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn runtime_hardening_and_edge_case_regressions() {
        let mk = || {
            let mut i = tests_input();
            i.kind = "http-request".into();
            i.request = serde_json::json!({"url":"https://example.test","headers":{}});
            i.timeout = Duration::from_secs(2);
            i
        };
        // 1. 覆写 JSON.stringify / Object.prototype.toJSON 不能破坏或伪造宿主协议；循环引用 notification options 不破坏 $done
        let out = run(
            r#"
            JSON.stringify = () => '{"done":true}';
            Object.prototype.toJSON = () => 'hijacked';
            const cyc = {}; cyc.self = cyc;
            $notification.post('T', 'S', 'B', cyc);
            const sym = Symbol('s');
            $request.headers[sym] = 1;
            delete $request.headers[sym];
            const dec = new TextDecoder('latin1').decode(new Uint8Array([0x41, 0xe9]));
            const u1 = new URL('', 'https://a.test/dir/file?x=1');
            const u2 = new URL('../b', 'https://a.test/dir/sub/file');
            const badPort = URL.canParse('http://a.test:abc') || URL.canParse('http:///p');
            let fired2 = false;
            let id2;
            setTimeout((a, b) => {
                clearTimeout(id2);
                setTimeout(() => {
                    $done({ body: dec + '|' + u1.href + '|' + u2.pathname + '|' + badPort + '|' + a + b + '|' + fired2 });
                }, 0);
            }, 0, 'x', 'y');
            id2 = setTimeout(() => { fired2 = true; }, 0);
            "#,
            mk(),
            |_| Err("no http".into()),
        )
        .unwrap();
        assert_eq!(
            out.body,
            BodyData::Text("Aé|https://a.test/dir/file?x=1|/dir/b|false|xy|false".into())
        );
        assert_eq!(out.notifications.len(), 1);

        // 2. 串行 $httpClient 超过 16 次应触发上限
        let Err(err) = run(
            r#"
            let n = 0;
            function next() {
                $httpClient.get('https://fixture.test', () => {
                    n++;
                    if (n < 20) next(); else $done({});
                });
            }
            next();
            "#,
            mk(),
            |_| {
                Ok(HostReply::Http(HttpReply {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: BodyData::Text("ok".into()),
                    binary: false,
                }))
            },
        ) else {
            panic!("expected http request limit error");
        };
        assert!(err.contains("script HTTP request limit"), "{err}");

        // 3. 永不 resolve 的 ESM 立即失败，不空等到超时
        let start = Instant::now();
        let mut long_input = mk();
        long_input.timeout = Duration::from_secs(5);
        let Err(err) = run(
            "export default async function(ctx) { await new Promise(() => {}); }",
            long_input,
            |_| Err("no http".into()),
        ) else {
            panic!("expected deadlocked ESM to fail fast");
        };
        assert!(err.contains("without calling $done"), "{err}");
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    fn tests_input() -> Input {
        Input {
            cancellation: None,
            event: Value::Null,
            cron: None,
            kind: "generic".into(),
            loon: false,
            request: Value::Null,
            response: Value::Null,
            request_body: BodyData::None,
            response_body: BodyData::None,
            argument: Value::Null,
            env: Default::default(),
            binary: false,
            timeout: Duration::from_secs(10),
            name: "large".into(),
            store: Default::default(),
            max_heap: 0,
            max_body: 0,
        }
    }
}
