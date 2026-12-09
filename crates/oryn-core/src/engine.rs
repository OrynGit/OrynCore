//! Engine：对外接口（可跨线程调用）与事件循环线程。
//!
//! 线程模型：
//! - `Engine` 的方法可以在任意线程调用（PacketTunnel 的 packetFlow 回调、IPC 等）。
//! - 真正的数据面只运行在一个专用线程上：Tokio current_thread runtime + LocalSet，
//!   lwIP 也只在这个线程上被调用。出站接口可跨线程，为以后引入线程池留余地。
//! - 输入经有界通道送入事件循环，满时丢弃（TCP 会重传）。
//! - 输出（写回隧道的包）在事件循环线程上批量回调给调用方。

use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, UNIX_EPOCH};

use log::{error, info};
use oryn_config::{parse_config, ConfigError, Mode, ProviderSource, RuntimeConfig};
use oryn_netstack::{LwipStack, NetStack};
use oryn_router::Network;
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::context::EngineCtx;
use crate::options::{EngineOptions, NetworkOptions};
use crate::stats::Stats;
use crate::{geo, health, logging, providers, tcp_flow, udp};

/// 输入通道容量（以批为单位）。
pub const INPUT_QUEUE: usize = 256;
pub const INPUT_MAX_BATCH_PACKETS: usize = 256;
pub const INPUT_MAX_PACKET_BYTES: usize = 64 * 1024;
pub const INPUT_MAX_BATCH_BYTES: usize = 1024 * 1024;
pub const INPUT_QUEUE_BYTES: usize = 4 * 1024 * 1024;
/// 控制命令的等待上限。
const COMMAND_TIMEOUT: Duration = Duration::from_secs(3);
/// `dns_cache` 命令一次最多返回的缓存记录数。
const DNS_CACHE_LIST_LIMIT: usize = 512;

/// 写回隧道的输出回调，在事件循环线程上调用。
pub type OutputSink = Box<dyn Fn(&[Vec<u8>]) + Send>;

#[derive(Debug)]
pub enum EngineError {
    Config(ConfigError),
    /// 已在运行，或另一个 Engine 占用了协议栈。
    Busy(String),
    NotRunning,
    QueueFull,
    Internal(String),
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EngineError::Config(e) => write!(f, "{e}"),
            EngineError::Busy(s) => write!(f, "{s}"),
            EngineError::NotRunning => f.write_str("engine is not running"),
            EngineError::QueueFull => f.write_str("input queue is full"),
            EngineError::Internal(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for EngineError {}

enum CommandReply {
    Json(String),
    Value(Value),
}

impl CommandReply {
    fn into_json(self) -> String {
        match self {
            CommandReply::Json(s) => s,
            CommandReply::Value(v) => v.to_string(),
        }
    }

    fn into_value(self) -> Value {
        match self {
            CommandReply::Value(v) => v,
            CommandReply::Json(s) => serde_json::from_str(&s)
                .unwrap_or_else(|e| json!({ "error": format!("command serialize failed: {e}") })),
        }
    }
}

enum Msg {
    Packets(Vec<Vec<u8>>, usize),
    Command(Value, std_mpsc::SyncSender<CommandReply>),
}

type ThreadReturn = Option<RuntimeConfig>;

struct Running {
    stop: tokio::sync::watch::Sender<bool>,
    direct: bool,
    tx: mpsc::Sender<Msg>,
    queued_bytes: Arc<AtomicUsize>,
    thread: Option<JoinHandle<ThreadReturn>>,
}

/// 可跨线程共享的轻量句柄，用于输入包与执行命令，不会被 start/stop 阻塞。
#[derive(Clone)]
pub struct EngineHandle {
    direct: bool,
    tx: mpsc::Sender<Msg>,
    queued_bytes: Arc<AtomicUsize>,
}

impl EngineHandle {
    /// 输入一批来自隧道的 IP 包；队列满时丢弃并返回 `QueueFull`。
    pub fn input(&self, packets: Vec<Vec<u8>>) -> Result<(), EngineError> {
        if self.direct { return Err(EngineError::Busy("direct packet I/O is active".into())); }
        if packets.len() > INPUT_MAX_BATCH_PACKETS {
            return Err(EngineError::QueueFull);
        }
        let bytes = packets.iter().try_fold(0usize, |sum, packet| {
            if packet.len() > INPUT_MAX_PACKET_BYTES {
                return None;
            }
            sum.checked_add(packet.len())
        });
        let Some(bytes) = bytes.filter(|n| *n <= INPUT_MAX_BATCH_BYTES) else {
            return Err(EngineError::QueueFull);
        };
        let mut current = self.queued_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(bytes) else {
                return Err(EngineError::QueueFull);
            };
            if next > INPUT_QUEUE_BYTES {
                return Err(EngineError::QueueFull);
            }
            match self.queued_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
        match self.tx.try_send(Msg::Packets(packets, bytes)) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.queued_bytes.fetch_sub(bytes, Ordering::AcqRel);
                Err(EngineError::QueueFull)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.queued_bytes.fetch_sub(bytes, Ordering::AcqRel);
                Err(EngineError::NotRunning)
            }
        }
    }

    /// 执行一条需要事件循环的控制命令，返回原始回复（支持直出 JSON 字符串）。
    fn command_reply(&self, req: Value) -> CommandReply {
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        if self.tx.try_send(Msg::Command(req, reply_tx)).is_err() {
            return CommandReply::Value(json!({ "error": "engine is busy" }));
        }
        reply_rx
            .recv_timeout(COMMAND_TIMEOUT)
            .unwrap_or_else(|_| CommandReply::Value(json!({ "error": "command timed out" })))
    }

    /// 执行一条需要事件循环的控制命令。
    #[cfg(test)]
    fn command(&self, req: Value) -> Value {
        self.command_reply(req).into_value()
    }
}

pub struct Engine {
    /// 启动前持有已编译配置；`start` 时直接移交给事件循环线程（`stop` 时若未重载则交回），
    /// 避免运行期在 `Engine` 外壳中永久滞留一份死拷贝。
    config: Option<RuntimeConfig>,
    /// 初始配置原文（`Arc<str>` 零拷贝共享）；若运行期发生重载后 `stop` 再重启，用它恢复初始配置。
    source: crate::proxy_providers::ConfigSource,
    fake_ip_range: oryn_config::IpCidr,
    pending_downloads: usize,
    warnings: Vec<String>,
    options: EngineOptions,
    output: Option<OutputSink>,
    running: Option<Running>,
    stats: Arc<Stats>,
}

impl Engine {
    /// `config` 为类 mihomo 的 YAML 配置；`options` 为 JSON 运行参数（可为空）。
    pub fn new(config: &[u8], options: &[u8]) -> Result<Engine, EngineError> {
        logging::init();
        let text = std::str::from_utf8(config)
            .map_err(|_| EngineError::Config(ConfigError("config is not UTF-8".into())))?;
        let options =
            EngineOptions::parse(options).map_err(|e| EngineError::Config(ConfigError(e)))?;
        // 代理集合从数据目录的缓存展开；缺少缓存的在启动时下载后重新编译
        let config = crate::proxy_providers::compile(
            text,
            options.inspection_config.as_deref(),
            options.data_dir.as_deref(),
        )
        .map_err(EngineError::Config)?;
        options.virtual_interface.compile(config.dns.fake_ip_range, options.dns_address)
            .map_err(|e| EngineError::Config(ConfigError(e)))?;
        let fake_ip_range = config.dns.fake_ip_range;
        let pending_downloads =
            crate::proxy_providers::missing_count(&config, options.data_dir.as_deref());
        let warnings = config.warnings.clone();
        let source = crate::proxy_providers::ConfigSource {
            text: Arc::from(text),
            inspection: options.inspection_config.as_deref().map(Arc::from),
        };
        logging::set_level_override(options.log_level.as_deref());
        logging::set_level(&config.log_level);
        Ok(Engine {
            config: Some(config),
            source,
            fake_ip_range,
            pending_downloads,
            warnings,
            options,
            output: None,
            running: None,
            stats: Arc::new(Stats::default()),
        })
    }

    /// 启动前可查询的不可变接口计划，不依赖事件循环。
    pub fn virtual_interface_plan(&self) -> crate::virtual_interface::VirtualInterfacePlan {
        self.options
            .virtual_interface
            .compile(self.fake_ip_range, self.options.dns_address)
            .expect("validated interface plan")
    }

    /// 启动前可查询：`start` 就绪前要先下载的代理集合个数，供平台层提示「正在下载」。
    pub fn pending_proxy_provider_downloads(&self) -> usize {
        self.config.as_ref().map_or(self.pending_downloads, |cfg| {
            crate::proxy_providers::missing_count(cfg, self.options.data_dir.as_deref())
        })
    }

    /// 配置中被忽略的内容。
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// 设置输出回调，必须在 `start` 之前调用。
    pub fn set_output(&mut self, sink: OutputSink) {
        self.output = Some(sink);
    }

    pub fn is_running(&self) -> bool {
        self.running
            .as_ref()
            .is_some_and(|r| r.thread.as_ref().is_some_and(|t| !t.is_finished()))
    }

    pub fn start(&mut self) -> Result<(), EngineError> {
        self.start_with_utun_fd(None)
    }

    /// 启动并由 Rust 直接收发 utun 描述符上的 IP 包（平台层唯一使用的入口）。
    pub fn start_utun(&mut self, utun_fd: RawFd) -> Result<(), EngineError> {
        self.start_with_utun_fd(Some(utun_fd))
    }

    /// 不带 utun 启动（macOS 系统代理模式）：只运行本地 HTTP / SOCKS5 入站与控制命令，
    /// 没有包输入也不需要输出回调，见 docs/plan-macos.md。
    pub fn start_proxy_only(&mut self) -> Result<(), EngineError> {
        self.start_inner(None, true)
    }

    /// 回调式输入输出（`start`）仅供 Rust 集成测试；`Some(fd)` 时直接收发 utun。
    pub fn start_with_utun_fd(&mut self, utun_fd: Option<RawFd>) -> Result<(), EngineError> {
        let direct = utun_fd.is_some();
        self.start_inner(utun_fd, direct)
    }

    /// `direct` 为真时包 I/O 不经过回调（utun 或无包输入），拒绝 `input_packets`。
    fn start_inner(&mut self, utun_fd: Option<RawFd>, direct: bool) -> Result<(), EngineError> {
        if self.running.is_some() {
            return Err(EngineError::Busy("engine is already running".into()));
        }
        // 在调用返回前复制，避免原 FD 被调用方关闭后线程再按号码查找。
        let utun_fd = utun_fd
            .map(|fd| {
                if fd < 0 {
                    return Err(EngineError::Internal("invalid utun fd".into()));
                }
                unsafe { BorrowedFd::borrow_raw(fd) }
                    .try_clone_to_owned()
                    .map_err(|e| EngineError::Internal(format!("duplicate utun fd: {e}")))
            })
            .transpose()?;
        // 直接模式由 Rust 自己写 utun，不需要输出回调；回调式输出只留给 Rust 集成测试。
        let sink = match self.output.take() {
            Some(sink) => sink,
            None if direct => Box::new(|_: &[Vec<u8>]| {}),
            None => {
                return Err(EngineError::Internal(
                    "packet output callback is not set".into(),
                ))
            }
        };
        let (tx, rx) = mpsc::channel(INPUT_QUEUE);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let thread_queue = queued_bytes.clone();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let (ready_tx, ready_rx) = std_mpsc::sync_channel(1);
        let config = match self.config.take() {
            Some(cfg) => cfg,
            None => crate::proxy_providers::compile(
                &self.source.text,
                self.source.inspection.as_deref(),
                self.options.data_dir.as_deref(),
            )
            .map_err(EngineError::Config)?,
        };
        let source = self.source.clone();
        let options = self.options.clone();
        let stats = self.stats.clone();
        let thread = match std::thread::Builder::new()
            .name("oryn-core".into())
            .spawn(move || {
                run_thread(
                    config,
                    source,
                    options,
                    sink,
                    rx,
                    stats,
                    thread_queue,
                    ready_tx,
                    utun_fd,
                    stop_rx,
                )
            }) {
            Ok(thread) => thread,
            Err(e) => {
                return Err(EngineError::Internal(format!(
                    "failed to spawn thread: {e}"
                )));
            }
        };
        match ready_rx.recv() {
            Ok(Ok(())) => {
                self.running = Some(Running {
                    stop: stop_tx,
                    direct,
                    tx,
                    queued_bytes,
                    thread: Some(thread),
                });
                info!("Oryn Core {} ({}) started", crate::VERSION, crate::BUILD_VERSION);
                Ok(())
            }
            Ok(Err(e)) => {
                if let Ok(Some(cfg)) = thread.join() {
                    self.config = Some(cfg);
                }
                Err(e)
            }
            Err(_) => {
                if let Ok(Some(cfg)) = thread.join() {
                    self.config = Some(cfg);
                }
                Err(EngineError::Internal(
                    "event loop thread failed to start".into(),
                ))
            }
        }
    }

    pub fn handle(&self) -> Option<EngineHandle> {
        self.running.as_ref().map(|r| EngineHandle {
            tx: r.tx.clone(),
            queued_bytes: r.queued_bytes.clone(),
            direct: r.direct,
        })
    }

    /// 输入一批来自隧道的 IP 包。
    pub fn input(&self, packets: Vec<Vec<u8>>) -> Result<(), EngineError> {
        self.handle().ok_or(EngineError::NotRunning)?.input(packets)
    }

    /// 执行一条控制命令（JSON），返回 JSON。
    pub fn command(&self, request: &[u8]) -> Value {
        let req: Value = match serde_json::from_slice(request) {
            Ok(v) => v,
            Err(e) => return json!({ "error": format!("invalid command JSON: {e}") }),
        };
        if req.get("cmd").and_then(Value::as_str) == Some("virtual_interface_plan") {
            return json!(self.virtual_interface_plan());
        }
        run_command_value(self.handle().as_ref(), req)
    }

    pub fn stop(&mut self) {
        if let Some(mut r) = self.running.take() {
            // 独立停止信号不受数据队列满载或遗留句柄影响。
            let _ = r.stop.send(true);
            drop(r.tx);
            if let Some(t) = r.thread.take() {
                if let Ok(Some(cfg)) = t.join() {
                    self.config = Some(cfg);
                }
            }
            info!("Oryn Core stopped");
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
    }
}

/// 执行控制命令。`logs`、`version` 不需要事件循环，Engine 未运行时也可用。
pub fn run_command(handle: Option<&EngineHandle>, request: &[u8]) -> Value {
    let req: Value = match serde_json::from_slice(request) {
        Ok(v) => v,
        Err(e) => return json!({ "error": format!("invalid command JSON: {e}") }),
    };
    run_command_value(handle, req)
}

/// 执行控制命令并直接返回序列化 JSON 字符串（供 FFI 避免热路径构造 `serde_json::Value` 树）。
pub fn run_command_json(handle: Option<&EngineHandle>, request: &[u8]) -> String {
    let req: Value = match serde_json::from_slice(request) {
        Ok(v) => v,
        Err(e) => return json!({ "error": format!("invalid command JSON: {e}") }).to_string(),
    };
    run_command_reply(handle, req).into_json()
}

fn run_command_value(handle: Option<&EngineHandle>, req: Value) -> Value {
    run_command_reply(handle, req).into_value()
}

fn run_command_reply(handle: Option<&EngineHandle>, req: Value) -> CommandReply {
    match req.get("cmd").and_then(Value::as_str) {
        Some("version") => {
            return CommandReply::Value(json!({
                "version": crate::VERSION,
                "build_version": crate::BUILD_VERSION,
            }))
        }
        Some("logs") => {
            let limit = req.get("limit").and_then(Value::as_u64).unwrap_or(200) as usize;
            return CommandReply::Value(json!({ "logs": logging::recent(limit) }));
        }
        _ => {}
    }
    match handle {
        Some(h) => h.command_reply(req),
        None => CommandReply::Value(json!({ "error": "engine is not running" })),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_thread(
    config: RuntimeConfig,
    source: crate::proxy_providers::ConfigSource,
    options: EngineOptions,
    sink: OutputSink,
    rx: mpsc::Receiver<Msg>,
    stats: Arc<Stats>,
    queued_bytes: Arc<AtomicUsize>,
    ready: std_mpsc::SyncSender<Result<(), EngineError>>,
    utun_fd: Option<OwnedFd>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> ThreadReturn {
    install_panic_log();
    crate::perf::load_markers(options.data_dir.as_deref());
    let rt = match tokio::runtime::Builder::new_current_thread()
        // iOS 上 pthread 子线程默认仅 512 KiB 栈，为 spawn_blocking 预留 1 MiB 虚拟栈
        // 并限制最大阻塞线程数为 4（防并发脚本/写盘爆出数十个 1 MiB 线程栈）。
        .thread_stack_size(1024 * 1024)
        .max_blocking_threads(4)
        .thread_keep_alive(Duration::from_secs(3))
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            error!("failed to create runtime: {e}");
            let _ = ready.send(Err(EngineError::Internal(format!(
                "failed to create runtime: {e}"
            ))));
            return Some(config);
        }
    };
    let local = tokio::task::LocalSet::new();
    let returned = local.block_on(&rt, async move {
        let mut stack = match LwipStack::new(options.mtu) {
            Ok(s) => s,
            Err(e) => {
                error!("failed to create the TCP/IP stack: {e}");
                let _ = ready.send(Err(EngineError::Busy(e.to_string())));
                return Ok(Some(config));
            }
        };
        if let Err(e) = stack.set_loopback(crate::virtual_interface::TUNNEL_V4, options.virtual_interface.loopback_addresses.clone()) {
            let _ = ready.send(Err(EngineError::Internal(e.into())));
            return Ok(Some(config));
        }
        let utun = match utun_fd {
            Some(fd) => match crate::utun_threads::UtunIo::from_fd(fd.as_raw_fd(), options.mtu) {
                Ok(io) => Some(io),
                Err(e) => {
                    let _ = ready.send(Err(EngineError::Internal(format!(
                        "failed to attach utun fd: {e}"
                    ))));
                    return Ok(Some(config));
                }
            },
            None => None,
        };
        let mut bootstrap = config;
        // 原始配置由 bootstrap 的 base_config 保留；只暂存启动时禁用的部分，
        // 避免 ctx 构造期间再持有一整份节点和规则。
        let modules = std::mem::take(&mut bootstrap.modules);
        let mitm_enabled = std::mem::replace(&mut bootstrap.mitm.enabled, false);
        info!(
            "starting: mode {}, {} outbounds, {} rules, {} rule providers, {} modules, mtu {}, {} DNS servers, log level {}",
            // 界面选择的模式优先，与 EngineCtx 实际生效的模式一致
            options.mode().unwrap_or(bootstrap.mode).as_str(),
            bootstrap.outbounds.len(),
            bootstrap.rules.len(),
            bootstrap.providers.len(),
            modules.len(),
            options.mtu,
            bootstrap.dns.nameserver.len(),
            log::max_level()
        );
        let ctx = EngineCtx::new(stack, bootstrap, options, stats);
        ctx.local_ipv6.refresh(&ctx);
        #[cfg(any(test, feature = "perf-debug"))]
        if crate::perf::ingest_selftest_enabled() {
            tokio::task::spawn_local(crate::ingest_selftest::run(ctx.clone()));
        }
        *ctx.config_source.borrow_mut() = Some(source);
        // 固定最初的 base，下载期间后台 reload 不能改变失败回退的配置。
        let bootstrap_state = ctx.state();
        // 缺少缓存的代理集合先下载，避免引用它们的策略组在首次启动时为空
        let recompiled = if crate::proxy_providers::fetch_missing(&ctx).await {
            let src = ctx.config_source.borrow();
            match src.as_ref().map(|s| {
                crate::proxy_providers::compile(&s.text, s.inspection.as_deref(), ctx.data_dir())
            }) {
                Some(Ok(c)) => Some(c),
                Some(Err(e)) => {
                    error!("recompiling after downloading proxy providers failed: {e}");
                    None
                }
                None => None,
            }
        } else {
            None
        };
        let original = recompiled.unwrap_or_else(|| {
            let mut original = (*bootstrap_state.base_config).clone();
            original.modules = modules;
            original.mitm.enabled = mitm_enabled;
            original
        });
        drop(bootstrap_state);
        // 启动只用模块的磁盘缓存，联网更新放到就绪之后，避免隧道长时间停在「连接中」。
        let modules = original.modules.clone();
        let (prepared, deferred) = crate::modules::prepare_for_startup(&ctx, original).await;
        ctx.apply_prepared(prepared);
        crate::local_proxy::restart(&ctx);
        crate::scripts::event(&ctx.state(), "engine-started");
        let _ = ready.send(Ok(()));
        if deferred {
            crate::modules::refresh_deferred(&ctx, modules);
        }
        let shutdown_scripts = ctx.script_host.clone();
        #[cfg(feature = "mimalloc")]
        tokio::task::spawn_local(crate::alloc::trim_loop());
        let ctx_ref = Rc::clone(&ctx);
        let initial_gen = ctx_ref.config_generation.get();
        let initial_rev = ctx_ref.resource_revision.get();
        event_loop(ctx, rx, sink, queued_bytes, utun, stop).await;
        shutdown_scripts.cancel();
        // 仅当运行期未发生 reload / 资源改写时直接归还已编译配置；否则返回 None，
        // 重启时按初始 `Engine.source` 重编译以保证语义与未释放副本完全一致。
        let unchanged = ctx_ref.config_generation.get() == initial_gen
            && ctx_ref.resource_revision.get() == initial_rev;
        let final_cfg = unchanged.then(|| Arc::clone(&ctx_ref.state().base_config));
        drop(ctx_ref);
        Err(final_cfg)
    });
    // 先结束所有 Flow 任务（关闭各自的 pcb），再释放协议栈与 runtime
    drop(local);
    drop(rt);
    match returned {
        Ok(early) => early,
        Err(Some(cfg_arc)) => Some(Arc::try_unwrap(cfg_arc).unwrap_or_else(|a| (*a).clone())),
        Err(None) => None,
    }
}

fn install_panic_log() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            error!("panic: {info}");
            previous(info);
        }));
    });
}

async fn event_loop(
    ctx: Rc<EngineCtx>,
    mut rx: mpsc::Receiver<Msg>,
    sink: OutputSink,
    queued_bytes: Arc<AtomicUsize>,
    mut utun: Option<crate::utun_threads::UtunIo>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    crate::perf::mark_loop_thread();
    let notify = ctx.stack.notifier();

    // 仅在 UtunThreads 驱动且非 ingest_selftest 模式下开启零拷贝 TX（pbuf_ref 单 iovec）。
    let zc_tx = utun.as_ref().is_some_and(|io| io.supports_zero_copy_tx())
        && !crate::perf::ingest_selftest_enabled();
    if zc_tx {
        ctx.stack.enable_zero_copy_tx(
            true,
            crate::utun_threads::af_v4_be_u32(),
            crate::utun_threads::af_v6_be_u32(),
        );
    }

    // lwIP 按需定时器：无挂起定时器时 timer_armed = false，事件循环无限期深睡（0 Hz）。
    let timer = tokio::time::sleep(Duration::from_secs(3600));
    tokio::pin!(timer);
    let mut timer_armed = false;
    let mut timer_deadline_long = false;
    if let Some(d) = ctx.stack.next_timer_sleep() {
        timer.as_mut().reset(tokio::time::Instant::now() + d);
        timer_armed = true;
        timer_deadline_long = d > Duration::from_millis(300);
    }

    // 空闲内存裁剪（单次触发）：突发流量结束后连续 20 秒无包则自动归还空闲 slab 与缓冲池，
    // 回收完毕后解除定时器，静默待机期间保持 0 Hz。
    const IDLE_TRIM_DELAY: Duration = Duration::from_secs(20);
    let idle_trim = tokio::time::sleep(IDLE_TRIM_DELAY);
    tokio::pin!(idle_trim);
    let mut idle_trim_armed = false;
    let mut traffic_since_arm = false;

    let utun_enabled = utun.is_some();
    loop {
        if *stop.borrow() {
            break;
        }
        ctx.stack.set_in_loop(false);
        let mut had_traffic = false;
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            msg = rx.recv() => {
                ctx.stack.set_in_loop(true);
                crate::perf::add(&crate::perf::LOOP.loop_msg, 1);
                match msg {
                    Some(Msg::Packets(batch, bytes)) => {
                        had_traffic = !batch.is_empty();
                        queued_bytes.fetch_sub(bytes, Ordering::AcqRel);
                        for p in &batch {
                            ctx.stack.input_packet(p);
                        }
                        if ctx.stack.has_pending_dispatch() {
                            dispatch(&ctx);
                        }
                        // 让本轮已就绪的本地转发任务先消费 RecvBuffer 并更新 rcv_wnd，再刷延迟 ACK。
                        tokio::task::yield_now().await;
                        if ctx.stack.has_pending_acks() {
                            ctx.stack.flush_acks();
                        }
                        if ctx.stack.has_pending_dispatch() {
                            dispatch(&ctx);
                        }
                    }
                    Some(Msg::Command(req, reply)) => {
                        let is_pressure = req["cmd"] == "pressure";
                        dispatch_command_reply(&ctx, req, reply);
                        if is_pressure {
                            trim_utun_for_pressure(utun.as_mut(), ctx.admission.pressure(), &ctx.stack);
                        }
                    }
                    None => break,
                }
            }
            _ = &mut timer, if timer_armed => {
                ctx.stack.set_in_loop(true);
                crate::perf::add(&crate::perf::LOOP.loop_timer, 1);
                match ctx.stack.poll_timers_opt() {
                    Some(next) => {
                        timer.as_mut().reset(tokio::time::Instant::now() + next);
                        timer_deadline_long = next > Duration::from_millis(300);
                    }
                    None => {
                        timer_armed = false;
                        timer_deadline_long = false;
                    }
                }
                if ctx.stack.has_pending_dispatch() {
                    dispatch(&ctx);
                }
            }
            _ = &mut idle_trim, if idle_trim_armed => {
                ctx.stack.set_in_loop(true);
                if traffic_since_arm {
                    traffic_since_arm = false;
                    idle_trim.as_mut().reset(tokio::time::Instant::now() + IDLE_TRIM_DELAY);
                } else {
                    ctx.stack.trim_memory(1, 32);
                    crate::offload::trim_pool(2);
                    if let Some(io) = utun.as_mut() {
                        io.trim_pools(32, 16, &ctx.stack);
                    }
                    crate::alloc::trim();
                    idle_trim_armed = false;
                }
            }
            _ = notify.notified() => {
                ctx.stack.set_in_loop(true);
                ctx.stack.clear_wake_pending();
                crate::perf::add(&crate::perf::LOOP.loop_notify, 1);
                if ctx.stack.has_pending_dispatch() {
                    let t = crate::perf::debug_enabled().then(std::time::Instant::now);
                    dispatch(&ctx);
                    if let Some(t) = t {
                        crate::perf::add(&crate::perf::LOOP.dispatch_ns, crate::perf::since(t));
                    }
                }
            }
            result = async {
                match utun.as_mut() {
                    Some(io) => Some(io.next(&ctx.stack).await),
                    None => std::future::pending().await,
                }
            }, if utun_enabled => {
                ctx.stack.set_in_loop(true);
                match result {
                    Some(Ok(n)) if n > 0 => {
                        had_traffic = true;
                        crate::perf::add(&crate::perf::LOOP.loop_utun, 1);
                        let timing = crate::perf::debug_enabled();
                        let t0 = timing.then(std::time::Instant::now);
                        if let Some(io) = utun.as_ref() {
                            io.for_each_received(|packet| ctx.stack.input_packet(packet));
                        }
                        if let Some(t0) = t0 {
                            crate::perf::add(&crate::perf::LOOP.input_ns, crate::perf::since(t0));
                        }
                        if ctx.stack.has_pending_dispatch() {
                            let td = timing.then(std::time::Instant::now);
                            dispatch(&ctx);
                            if let Some(td) = td {
                                crate::perf::add(&crate::perf::LOOP.dispatch_ns, crate::perf::since(td));
                            }
                        }
                        // 先让出一次执行权使本地转发任务（CopyBuf）消费 RecvBuffer 并更新窗口 / 写出下行段，
                        // 再刷挂起的延迟 ACK：把数据 ACK 与窗口更新二合一，同时合并下行回写，彻底消除双 ACK 风暴。
                        tokio::task::yield_now().await;
                        if ctx.stack.has_pending_acks() {
                            ctx.stack.flush_acks();
                        }
                        if ctx.stack.has_pending_dispatch() {
                            dispatch(&ctx);
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        log::error!("utun I/O failed: {e}");
                        break;
                    }
                    None => break,
                }
            }
        }
        crate::perf::add(&crate::perf::LOOP.loop_iters, 1);
        if zc_tx {
            let frames = ctx.stack.take_output_frames();
            if !frames.is_empty() {
                had_traffic = true;
                if let Some(io) = utun.as_mut() {
                    let t = crate::perf::debug_enabled().then(std::time::Instant::now);
                    let enqueued = io.enqueue_frames(frames, &ctx.stack);
                    if let Some(t) = t {
                        crate::perf::add(&crate::perf::LOOP.enqueue_ns, crate::perf::since(t));
                    }
                    if let Err(e) = enqueued {
                        log::error!("utun write failed: {e}");
                        break;
                    }
                } else {
                    ctx.stack.recycle_tx_batch(frames);
                }
            } else {
                ctx.stack.recycle_tx_batch(frames);
            }
        } else {
            let raw_out = ctx.stack.take_output();
            #[cfg(any(test, feature = "perf-debug"))]
            let out = if crate::perf::ingest_selftest_enabled() {
                crate::ingest_selftest::capture(raw_out)
            } else {
                raw_out
            };
            #[cfg(not(any(test, feature = "perf-debug")))]
            let out = raw_out;
            if !out.is_empty() {
                had_traffic = true;
                if let Some(io) = utun.as_mut() {
                    let t = crate::perf::debug_enabled().then(std::time::Instant::now);
                    let enqueued = io.enqueue(out, &ctx.stack);
                    if let Some(t) = t {
                        crate::perf::add(&crate::perf::LOOP.enqueue_ns, crate::perf::since(t));
                    }
                    if let Err(e) = enqueued {
                        log::error!("utun write failed: {e}");
                        break;
                    }
                } else {
                    sink(&out);
                    ctx.stack.recycle_output_batch(out);
                }
            } else {
                ctx.stack.recycle_output_batch(out);
            }
        }
        if had_traffic {
            if !idle_trim_armed {
                idle_trim.as_mut().reset(tokio::time::Instant::now() + IDLE_TRIM_DELAY);
                idle_trim_armed = true;
                traffic_since_arm = false;
            } else {
                traffic_since_arm = true;
            }
        }
        // 仅在定时器未挂起或当前只挂着长周期（>300ms）定时器时重新查询 lwIP 睡眠间隔，
        // 稳态活跃期（250ms 定时器已挂起）零系统调用，空闲转活跃立即恢复唤醒。
        if !timer_armed || timer_deadline_long {
            if let Some(next) = ctx.stack.next_timer_sleep() {
                let target = tokio::time::Instant::now() + next;
                if !timer_armed || target < timer.as_ref().deadline() {
                    timer.as_mut().reset(target);
                    timer_armed = true;
                    timer_deadline_long = next > Duration::from_millis(300);
                }
            }
        }
    }
    // 停机前刷盘 Smart 学习状态、Fake-IP 租约与脚本持久存储，确保防抖写盘不丢数据。
    for outbound in &ctx.state().routing.outbounds {
        if let Some(group) = outbound.as_group() {
            group.smart_save();
        }
    }
    ctx.dns.persist();
    ctx.script_host.flush_store();
    if zc_tx {
        ctx.stack.enable_zero_copy_tx(false, 0, 0);
        let leftover = ctx.stack.take_output_frames();
        ctx.stack.recycle_tx_batch(leftover);
    }
    // 显式先于 ctx（LwipStack）销毁 utun，确保读写线程已完全 join 且残留 pbuf 均安全释放。
    drop(utun);
}

fn trim_utun_for_pressure(
    utun: Option<&mut crate::utun_threads::UtunIo>,
    level: crate::admission::PressureLevel,
    stack: &LwipStack,
) {
    let Some(io) = utun else { return };
    match level {
        crate::admission::PressureLevel::Normal => {}
        crate::admission::PressureLevel::Elevated => io.trim_pools(128, 64, stack),
        crate::admission::PressureLevel::Critical => io.trim_pools(32, 16, stack),
    }
}

fn dispatch(ctx: &Rc<EngineCtx>) {
    while let Some(stream) = ctx.stack.poll_tcp() {
        if let Some(operation) = tcp_flow::admit(ctx.clone(), stream) {
            tokio::task::spawn_local(operation);
        }
    }
    while let Some(dg) = ctx.stack.poll_udp() {
        udp::handle_datagram(ctx, dg);
    }
}

fn unix(t: Option<std::time::SystemTime>) -> Value {
    t.and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(Value::Null, |d| json!(d.as_secs_f64()))
}

fn qtype_name(qtype: u16) -> String {
    match qtype {
        1 => "A".into(),
        5 => "CNAME".into(),
        28 => "AAAA".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        n => n.to_string(),
    }
}

fn dns_cache_json(dns: &oryn_dns::DnsEngine, limit: usize) -> Value {
    let upstreams: Vec<Value> = dns
        .upstream_status()
        .into_iter()
        .map(|u| {
            json!({
                "kind": u.kind,
                "group": u.group,
                "server": u.server,
                "queries": u.queries,
                "failures": u.failures,
                "latency_ms": u.latency_ms,
                "last_error": u.last_error,
            })
        })
        .collect();
    let entries: Vec<Value> = dns
        .cache_snapshot(limit)
        .into_iter()
        .map(|r| {
            json!({
                "domain": r.domain,
                "qtype": qtype_name(r.qtype),
                "ips": r.ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "kind": r.source.kind,
                "group": r.source.group,
                "server": r.source.server,
                "ttl": r.ttl,
                "remaining": r.remaining,
                "expires_at": r.expires_at,
                "fake_ips": r.fake_ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({
        "upstreams": upstreams,
        "entries": entries,
        "fake_ip_answers": dns.fake_ip_answers(),
        "fake_ip_leases": dns.fake_ip_len(),
    })
}

fn str_arg<'a>(req: &'a Value, key: &str) -> Option<&'a str> {
    req.get(key).and_then(Value::as_str)
}

fn pcb_json((active, time_wait, listen): (u32, u32, u32)) -> Value {
    json!({"active": active, "time_wait": time_wait, "listen": listen})
}

fn lwip_mem_json((used, mapped, peak_used, peak_mapped): (u64, u64, u64, u64)) -> Value {
    json!({"used": used, "mapped": mapped, "peak_used": peak_used, "peak_mapped": peak_mapped})
}

fn parse_pressure(req: &Value) -> Result<crate::admission::PressureLevel, &'static str> {
    let Some(level) = req.get("level").and_then(Value::as_str) else {
        return Err("pressure requires level");
    };
    match level {
        "normal" => Ok(crate::admission::PressureLevel::Normal),
        "elevated" => Ok(crate::admission::PressureLevel::Elevated),
        "critical" => Ok(crate::admission::PressureLevel::Critical),
        _ => Err("invalid pressure level"),
    }
}

// 令牌属于真实 blocking 工作，而不是可取消的本地 waiter。
static RELOAD_COMPILE: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(1)));

const MAX_RELOAD_CONFIG_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RELOAD_INSPECTION_BYTES: u64 = 16 * 1024 * 1024;

fn read_capped_utf8(path: &str, max_bytes: u64, label: &str) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("cannot read {label}: {e}"))?;
    if meta.len() > max_bytes {
        return Err(format!("{label} exceeds size limit"));
    }
    std::fs::read_to_string(path).map_err(|e| format!("cannot read {label}: {e}"))
}

enum ReloadInput {
    Inline(String),
    Path(String),
}

impl ReloadInput {
    fn load(self, max_bytes: u64, label: &str) -> Result<String, String> {
        match self {
            ReloadInput::Inline(s) => Ok(s),
            ReloadInput::Path(p) => read_capped_utf8(&p, max_bytes, label),
        }
    }
}

fn parse_reload_inputs(req: &Value) -> Result<(ReloadInput, Option<ReloadInput>), String> {
    let config = if let Some(text) = req.get("config").and_then(Value::as_str) {
        ReloadInput::Inline(text.to_owned())
    } else if let Some(path) = req.get("config_path").and_then(Value::as_str) {
        ReloadInput::Path(path.to_owned())
    } else {
        return Err("reload requires config (YAML text) or config_path".into());
    };
    let overlay = req
        .get("inspection_config")
        .and_then(Value::as_str)
        .map(|text| ReloadInput::Inline(text.to_owned()))
        .or_else(|| {
            req.get("inspection_config_path")
                .and_then(Value::as_str)
                .map(|path| ReloadInput::Path(path.to_owned()))
        });
    Ok((config, overlay))
}

#[derive(serde::Serialize)]
struct ConnectionsReply {
    connections: Vec<crate::stats::ConnView>,
}

#[derive(serde::Serialize)]
struct MemberReply {
    name: String,
    #[serde(rename = "type")]
    kind: &'static str,
    delay: Option<u32>,
    tested: bool,
    udp_delay: Option<u32>,
    udp_tested: bool,
    checked_at: Option<u64>,
    udp_checked_at: Option<u64>,
}

#[derive(serde::Serialize)]
struct GroupReply {
    name: String,
    #[serde(rename = "type")]
    kind: &'static str,
    now: Option<String>,
    test_url: String,
    members: Vec<MemberReply>,
}

#[derive(serde::Serialize)]
struct GroupsReply {
    groups: Vec<GroupReply>,
}

fn build_connections_reply(ctx: &Rc<EngineCtx>, req: &Value) -> ConnectionsReply {
    let state = ctx.state();
    let with_history = req.get("history").and_then(Value::as_bool).unwrap_or(false);
    let mut connections = if let Some(id) = req.get("id").and_then(Value::as_u64) {
        ctx.conns
            .snapshot_one(id, with_history)
            .into_iter()
            .collect()
    } else {
        let limit = req.get("limit").and_then(Value::as_u64).unwrap_or(500) as usize;
        ctx.conns.snapshot(limit, with_history)
    };
    if !connections.is_empty() {
        let servers: std::collections::HashMap<&str, Option<&oryn_config::TargetAddr>> = state
            .config
            .outbounds
            .iter()
            .map(|o| (o.name.as_str(), o.kind.server_addr()))
            .collect();
        for connection in &mut connections {
            connection.server = servers
                .get(connection.outbound.as_str())
                .copied()
                .flatten()
                .map(ToString::to_string);
        }
    }
    ConnectionsReply { connections }
}

fn build_groups_reply(ctx: &Rc<EngineCtx>) -> GroupsReply {
    let state = ctx.state();
    let groups: Vec<GroupReply> = state
        .routing
        .outbounds
        .iter()
        .filter_map(|o| o.as_group().map(|g| g.status()))
        .map(|g| GroupReply {
            name: g.name,
            kind: g.kind,
            now: g.now,
            test_url: g.test_url,
            members: g
                .members
                .into_iter()
                .map(|m| MemberReply {
                    name: m.name,
                    kind: m.kind,
                    delay: m.delay_ms,
                    tested: m.tested,
                    udp_delay: m.udp_delay_ms,
                    udp_tested: m.udp_tested,
                    checked_at: m.checked_at_ms,
                    udp_checked_at: m.udp_checked_at_ms,
                })
                .collect(),
        })
        .collect();
    GroupsReply { groups }
}

#[cfg(test)]
fn dispatch_command(ctx: &Rc<EngineCtx>, req: Value, reply: std_mpsc::SyncSender<Value>) {
    let (tx, rx) = std_mpsc::sync_channel(1);
    dispatch_command_reply(ctx, req, tx);
    if let Ok(r) = rx.try_recv() {
        let _ = reply.send(r.into_value());
    } else {
        std::thread::spawn(move || {
            if let Ok(r) = rx.recv() {
                let _ = reply.send(r.into_value());
            }
        });
    }
}

fn dispatch_command_reply(ctx: &Rc<EngineCtx>, req: Value, reply: std_mpsc::SyncSender<CommandReply>) {
    match req.get("cmd").and_then(Value::as_str) {
        Some("connections") => {
            let out = serde_json::to_string(&build_connections_reply(ctx, &req))
                .map(CommandReply::Json)
                .unwrap_or_else(|e| CommandReply::Value(json!({ "error": e.to_string() })));
            let _ = reply.send(out);
            return;
        }
        Some("groups") => {
            let out = serde_json::to_string(&build_groups_reply(ctx))
                .map(CommandReply::Json)
                .unwrap_or_else(|e| CommandReply::Value(json!({ "error": e.to_string() })));
            let _ = reply.send(out);
            return;
        }
        _ => {}
    }
    if !ctx.desktop_reload_compile() || req["cmd"] != "reload" {
        let _ = reply.send(CommandReply::Value(handle_command(ctx, &req)));
        return;
    }
    let (config_input, overlay_input) = match parse_reload_inputs(&req) {
        Ok(v) => v,
        Err(msg) => {
            let _ = reply.send(CommandReply::Value(json!({"error": msg})));
            return;
        }
    };
    let permit = if ctx.reload_compiling.get() {
        None
    } else {
        RELOAD_COMPILE.clone().try_acquire_owned().ok()
    };
    let Some(permit) = permit else {
        let _ = reply.send(CommandReply::Value(json!({"error": "engine is busy"})));
        return;
    };
    struct ReloadCompileGuard(Rc<EngineCtx>);
    impl Drop for ReloadCompileGuard {
        fn drop(&mut self) {
            self.0.reload_compiling.set(false);
        }
    }
    ctx.reload_compiling.set(true);
    let compile_guard = ReloadCompileGuard(ctx.clone());
    let revisions = (ctx.selection_revision.get(), ctx.mode_revision.get());
    let path = ctx.data_dir().map(std::path::Path::to_owned);
    let work = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        #[cfg(test)]
        compile_offload_tests::barrier();
        let text = match config_input.load(MAX_RELOAD_CONFIG_BYTES, "config_path") {
            Ok(t) => t,
            Err(e) => return Err(ConfigError(e)),
        };
        let overlay = match overlay_input {
            Some(inp) => match inp.load(MAX_RELOAD_INSPECTION_BYTES, "inspection_config_path") {
                Ok(s) => Some(s),
                Err(e) => return Err(ConfigError(e)),
            },
            None => None,
        };
        let compiled = crate::proxy_providers::compile(&text, overlay.as_deref(), path.as_deref())?;
        Ok((text, overlay, compiled))
    });
    let c = ctx.clone();
    tokio::task::spawn_local(async move {
        let compile_guard = compile_guard;
        let mut req = req;
        let result = match work.await {
            Ok(Ok((text, overlay, config))) => {
                if c.selection_revision.get() != revisions.0 { req.as_object_mut().unwrap().remove("selections"); }
                if c.mode_revision.get() != revisions.1 { req.as_object_mut().unwrap().remove("mode"); }
                finish_reload(&c, &req, text, overlay, Ok(config))
            }
            Ok(Err(e)) => finish_reload(&c, &req, String::new(), None, Err(e)),
            Err(e) => json!({"error": format!("configuration compile failed: {e}")}),
        };
        let _ = reply.send(CommandReply::Value(result));
        // 有维护事件时保留本地单飞槽，等待有效 prepare 完成后合并一次补偿。
        if c.reload_provider_dirty.get() || c.reload_modules_dirty.get() {
            while c.pending_reload.borrow().as_ref().is_some_and(|p| !p.is_finished()) {
                let notified = c.pending_reload_done.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if !c.pending_reload.borrow().as_ref().is_some_and(|p| !p.is_finished()) {
                    break;
                }
                tokio::select! {
                    _ = notified => {}
                    _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                }
            }
        }
        drop(compile_guard);
        let providers = c.reload_provider_dirty.replace(false);
        let modules = c.reload_modules_dirty.replace(false);
        if providers && c.config_source.borrow().is_some() {
            crate::proxy_providers::schedule_reload(&c);
        } else if modules {
            crate::modules::refresh(&c, c.state());
        }
    });
}

fn handle_command(ctx: &Rc<EngineCtx>, req: &Value) -> Value {
    if ctx.reload_compiling.get()
        && matches!(
            req["cmd"].as_str(),
            Some("apply_settings" | "patch_config" | "update_proxy_provider")
        )
    {
        return json!({"error": "engine is busy"});
    }
    if req["cmd"]
        .as_str()
        .is_some_and(|cmd| cmd.starts_with("selftest_"))
    {
        return crate::selftest::command(ctx, req);
    }
    if req["cmd"]
        .as_str()
        .is_some_and(|cmd| cmd.starts_with("iperf_") || cmd.starts_with("network_test_"))
    {
        return if req["cmd"]
            .as_str()
            .is_some_and(|cmd| cmd.starts_with("iperf_"))
        {
            crate::iperf::command(ctx, req)
        } else {
            crate::network_test::command(ctx, req)
        };
    }
    use std::sync::atomic::Ordering::Relaxed;
    let state = ctx.state();

    match str_arg(req, "cmd").unwrap_or("") {
        #[cfg(feature = "inspection")]
        "script_status" => {
            let results = state
                .scripts
                .results
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            json!({"scripts":state.http_plan.scripts.iter().map(|s|json!({"name":s.name,"kind":s.kind,"result":results.get(&s.name).cloned()})).collect::<Vec<_>>() })
        }
        #[cfg(not(feature = "inspection"))]
        "script_status" => json!({"scripts": []}),
        "events" => json!({ "events": crate::events::drain() }),
        #[cfg(feature = "inspection")]
        "script_notifications" => {
            json!({"notifications":state.scripts.notifications.lock().unwrap_or_else(|e| e.into_inner()).drain(..).collect::<Vec<_>>()})
        }
        #[cfg(not(feature = "inspection"))]
        "script_notifications" => json!({"notifications": []}),
        #[cfg(feature = "inspection")]
        "run_script" => {
            let Some(name) = str_arg(req, "name") else {
                return json!({"error":"run_script needs name"});
            };
            let Some(spec) = state
                .http_plan
                .scripts
                .iter()
                .find(|s| s.name == name && matches!(s.kind.as_str(), "generic" | "event" | "cron"))
                .cloned()
            else {
                return json!({"error":"unknown manual script"});
            };
            let st = state.clone();
            state.spawn(async move { crate::scripts::auxiliary(st, spec).await });
            json!({"ok":true,"pending":true})
        }
        #[cfg(not(feature = "inspection"))]
        "run_script" => json!({"error": "scripts are not compiled in"}),
        "module_status" => {
            json!({"modules":state.config.modules.iter().map(|m|json!({"url":m.url,"enabled":m.enabled,"metadata":m.inline.as_ref().map(|i|&i.meta),"arguments":m.inline.as_ref().map(|i|&i.arguments)})).collect::<Vec<_>>() })
        }
        "pressure" => {
            let level = match parse_pressure(req) {
                Ok(level) => level,
                Err(error) => return json!({"error": error}),
            };
            ctx.admission.set_pressure(level);
            // 内存承压时主动回收 lwIP 空闲 slab、输出包回收池与 Offload 块池。
            match level {
                crate::admission::PressureLevel::Normal => {}
                crate::admission::PressureLevel::Elevated => {
                    ctx.stack.trim_memory(1, 128);
                    crate::offload::trim_pool(8);
                }
                crate::admission::PressureLevel::Critical => {
                    ctx.stack.trim_memory(0, 32);
                    crate::offload::trim_pool(0);
                }
            }
            // 宿主可同时报告扩展进程还能再用多少内存（字节），用于内存闸
            if let Some(bytes) = req.get("available").and_then(Value::as_u64) {
                if let Some((live, _)) = crate::alloc::heap_usage() {
                    ctx.admission.observe_heap(live as u64, ctx.conns.count(Network::Tcp));
                }
                ctx.admission.report_available(bytes);
            }
            let wg = wireguard_pressure(ctx.admission.wireguard_pressure());
            oryn_outbound::wireguard_resources::set_pressure(wg);
            json!({"ok": true, "pressure": level.as_str(), "establishing_limit": ctx.admission.establishing_limit(), "wireguard_pressure": wg.as_str()})
        }
        "admission_tune" => {
            let num = |key: &str| req.get(key).and_then(Value::as_u64);
            ctx.admission.tune(&crate::admission::Tune {
                active_soft: num("active_soft").map(|v| v as usize),
                establishing_soft: num("establishing_soft").map(|v| v as usize),
                queue_cap: num("queue_cap").map(|v| v as usize),
                queue_timeout_ms: num("queue_timeout_ms"),
                mem_reserve: num("mem_reserve"),
                mem_cost: num("mem_cost"),
            });
            json!({"ok": true, "tuning": ctx.admission.tuning()})
        }
        "stats" => json!({
            "upload": ctx.stats.upload.load(Relaxed),
            "download": ctx.stats.download.load(Relaxed),
            "tcp_total": ctx.stats.tcp_total.load(Relaxed),
            "udp_total": ctx.stats.udp_total.load(Relaxed),
            "dns_queries": ctx.stats.dns_queries.load(Relaxed),
            "tcp_active": ctx.conns.count(Network::Tcp),
            "pressure": ctx.admission.pressure().as_str(),
            "establishing_limit": ctx.admission.establishing_limit(),
            "admission": {
                "active_in_use": ctx.admission.active_in_use(),
                "establishing_in_use": ctx.admission.establishing_in_use(),
                "rejected_active": ctx.admission.counters.rejected_active.load(Relaxed),
                "rejected_establishing": ctx.admission.counters.rejected_establishing.load(Relaxed),
                "rejected_pressure": ctx.admission.counters.rejected_pressure.load(Relaxed),
                "rejected_memory": ctx.admission.counters.rejected_memory.load(Relaxed),
                "rejected_queue_full": ctx.admission.counters.rejected_queue_full.load(Relaxed),
                "rejected_queue_memory": ctx.admission.counters.rejected_queue_memory.load(Relaxed),
                "queued_total": ctx.admission.counters.queued_total.load(Relaxed),
                "queue_timeouts": ctx.admission.counters.queue_timeouts.load(Relaxed),
                "queue_len": ctx.admission.waiting(),
                "peak_queue": ctx.admission.counters.peak_queue.load(Relaxed),
                "max_wait_ms": ctx.admission.counters.max_wait_ms.load(Relaxed),
                "tuning": ctx.admission.tuning(),
                "peak_active": ctx.admission.counters.peak_active.load(Relaxed),
                "peak_establishing": ctx.admission.counters.peak_establishing.load(Relaxed),
            },
            "wireguard_buffers": {
                "used": oryn_outbound::wireguard_resources::buffer_usage().0,
                "budget": oryn_outbound::wireguard_resources::buffer_usage().1,
                "pressure": oryn_outbound::wireguard_resources::pressure().as_str(),
                "workers": oryn_outbound::wireguard_resources::workers_started(),
            },
            "udp_active": ctx.conns.count(Network::Udp),
            "udp_sessions": ctx.udp.count(),
            "dns_cache": ctx.dns.cache_len(),
            "dns_mapping": ctx.dns.mapping_len(),
            "listeners": ctx.stack.listener_count(),
            "lwip_pcb": pcb_json(ctx.stack.pcb_counts()),
            "lwip_mem": lwip_mem_json(ctx.stack.lwip_mem_stats()),
            "utun_buffer_full_drops": oryn_netstack::utun::BUFFER_FULL_DROPS.load(Relaxed),
            "output_dropped": ctx.stack.output_dropped(),
            "mode": state.router().mode().as_str(),
            "warnings": state.config.warnings.len() + state.scripts.runtime_warning_count(),
            "config_generation": ctx.config_generation.get(),
            "resource_revision": ctx.resource_revision.get(),
            "loop_perf": crate::perf::snapshot_with_detail(
                req.get("detail").and_then(Value::as_bool).unwrap_or(false)
                    || crate::perf::debug_enabled()
            ),
            "heap_live": crate::alloc::heap_usage().map(|(live, _)| live),
            "heap_peak": crate::alloc::heap_usage().map(|(_, peak)| peak),
        }),
        "connections" => serde_json::to_value(build_connections_reply(ctx, req))
            .unwrap_or_else(|e| json!({ "error": e.to_string() })),
        "clear_connection_history" => {
            ctx.conns.clear_history();
            json!({ "ok": true })
        }
        "close_connection" => {
            let Some(id) = req.get("id").and_then(Value::as_u64) else {
                return json!({ "error": "close_connection requires id" });
            };
            json!({ "ok": ctx.conns.close_one(id), "id": id })
        }
        "close_all_connections" => {
            let closed = ctx.conns.close_all();
            json!({ "ok": true, "closed": closed })
        }
        "tailscale_status" | "tailscale_login" | "tailscale_logout" => {
            let cmd = str_arg(req, "cmd").unwrap_or_default();
            let Some(proxy) = str_arg(req, "proxy") else {
                return json!({"error": format!("{cmd} requires proxy")});
            };
            let Some(ts) = state
                .routing
                .outbounds
                .iter()
                .find(|o| o.tag() == proxy)
                .and_then(|o| o.as_tailscale())
            else {
                return json!({"error":"unknown Tailscale proxy"});
            };
            let result = match cmd {
                "tailscale_login" => ts.login(req.get("force").and_then(Value::as_bool).unwrap_or(false)),
                "tailscale_logout" => ts.logout(),
                _ => Ok(()),
            };
            match result {
                Ok(()) => ts.status(),
                Err(e) => json!({"error": e.to_string()}),
            }
        }
        "smart_explain" => {
            let (Some(group), Some(host)) = (str_arg(req, "group"), str_arg(req, "target")) else {
                return json!({"error":"smart_explain requires group and target"});
            };
            let target = oryn_config::TargetAddr::from_host(host, 443);
            let network = if str_arg(req, "network") == Some("udp") {
                oryn_router::Network::Udp
            } else {
                oryn_router::Network::Tcp
            };
            state
                .routing
                .outbounds
                .iter()
                .find(|o| o.tag() == group)
                .and_then(|o| o.as_group())
                .and_then(|g| g.smart_explain(&target, network))
                .unwrap_or_else(|| json!({"error":"unknown Smart group"}))
        }
        "smart_usage" => {
            let Some(group) = str_arg(req, "group") else {
                return json!({"error":"smart_usage requires group"});
            };
            state
                .routing
                .outbounds
                .iter()
                .find(|o| o.tag() == group)
                .and_then(|o| o.as_group())
                .and_then(|g| g.smart_usage())
                .map(|mut v| {
                    v["group"] = group.into();
                    v
                })
                .unwrap_or_else(|| json!({"error":"unknown Smart group"}))
        }
        "groups" => serde_json::to_value(build_groups_reply(ctx))
            .unwrap_or_else(|e| json!({ "error": e.to_string() })),
        "select" => {
            let (Some(group), Some(name)) = (str_arg(req, "group"), str_arg(req, "name")) else {
                return json!({ "error": "select requires group and name" });
            };
            let Some(g) = state.routing.outbounds.iter().find(|o| o.tag() == group) else {
                return json!({ "error": format!("unknown group `{group}`") });
            };
            match g.as_group() {
                Some(g) if g.select(name) => {
                    ctx.selection_revision.set(ctx.selection_revision.get().wrapping_add(1));
                    ctx.selections
                        .borrow_mut()
                        .insert(group.to_string(), name.to_string());
                    let closed = if ctx.close_on_policy_switch.get() {
                        ctx.conns.close_through(group)
                    } else {
                        0
                    };
                    info!("group `{group}` selected `{name}`, closed {closed} connections");
                    json!({ "ok": true, "closed": closed })
                }
                Some(_) => json!({ "error": format!("`{name}` cannot be selected in `{group}`") }),
                None => json!({ "error": format!("`{group}` is not a group") }),
            }
        }
        "test_group" => {
            let Some(group) = str_arg(req, "group") else {
                return json!({ "error": "test_group requires group" });
            };
            let Some(g) = state
                .routing
                .outbounds
                .iter()
                .find(|o| o.tag() == group && o.as_group().is_some())
                .cloned()
            else {
                return json!({ "error": format!("unknown group `{group}`") });
            };
            let st = state.clone();
            // 可选 member：只测该成员（长按节点）
            let only = str_arg(req, "member").map(str::to_string);
            // 可选 timeout_ms：App 设置的手动测试超时，覆盖该组的健康检查超时
            let timeout = req
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .map(health::clamp_manual_timeout);
            if req.get("udp").and_then(Value::as_bool).unwrap_or(false) {
                let address = ctx.udp_test_address().to_string();
                if health::parse_udp_test(&address).is_none() {
                    return json!({ "error": format!("invalid UDP test address `{address}`") });
                }
                state.spawn(async move {
                    health::test_group_udp(&st, &g, &address, only.as_deref(), timeout).await
                });
            } else {
                state.spawn(async move {
                    health::test_group_member(&st, &g, only.as_deref(), timeout).await
                });
            }
            json!({ "ok": true })
        }
        "probe_proxy" => {
            // 首页「代理」一段：测试地址按分流规则选出口测一次，结果用 proxy_probe 取
            let timeout = health::clamp_manual_timeout(
                req.get("timeout_ms").and_then(Value::as_u64).unwrap_or(5000),
            );
            // 可选 url：App 里刚改的测试地址，不必等重连
            let url = str_arg(req, "url")
                .map(str::trim)
                .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
                .unwrap_or_else(|| ctx.proxy_test_url())
                .to_string();
            if let Some(generation) = health::begin_proxy_probe() {
                let routing = state.routing.clone();
                let dns = ctx.dns.clone();
                state.spawn(async move {
                    health::run_proxy_probe(routing, dns, url, timeout, generation).await
                });
            }
            json!({ "ok": true })
        }
        "proxy_probe" => health::proxy_probe_status(),
        "close_group_connections" => {
            let Some(group) = str_arg(req, "group") else {
                return json!({ "error": "close_group_connections requires group" });
            };
            let closed = ctx.conns.close_through(group);
            info!("closed {closed} connections through `{group}`");
            json!({ "ok": true, "closed": closed })
        }
        "set_mode" => match str_arg(req, "mode").and_then(Mode::parse) {
            Some(mode) => {
                ctx.mode_revision.set(ctx.mode_revision.get().wrapping_add(1));
                ctx.set_mode(mode);
                info!("mode set to {}", mode.as_str());
                json!({ "ok": true })
            }
            None => json!({ "error": "set_mode requires mode: rule / global / direct" }),
        },
        "providers" => {
            let list: Vec<Value> = state
                .config
                .providers
                .iter()
                .zip(state.rule_sets.slots())
                .map(|(p, slot)| {
                    let info = slot.info();
                    let (kind, url) = match &p.source {
                        ProviderSource::Http { url, .. } => ("http", Some(url.clone())),
                        ProviderSource::File { .. } => ("file", None),
                        ProviderSource::Inline { .. } => ("inline", None),
                    };
                    json!({
                        "name": p.name,
                        "type": kind,
                        "behavior": format!("{:?}", p.behavior).to_ascii_lowercase(),
                        "url": url,
                        "count": info.count,
                        "loaded": slot.get().is_some(),
                        "updated_at": unix(info.updated),
                        "error": info.error,
                        "updating": slot.is_updating(),
                    })
                })
                .collect();
            let mut list = list;
            list.extend(crate::proxy_providers::status_json(ctx, &state));
            json!({
                "providers": list,
                "geoip": geo::status_json(ctx, &state, geo::Kind::Country),
                "asn": geo::status_json(ctx, &state, geo::Kind::Asn),
            })
        }
        "update_database" => {
            let kind = match str_arg(req, "name") {
                Some("geoip") => geo::Kind::Country,
                Some("asn") => geo::Kind::Asn,
                _ => return json!({ "error": "unknown database" }),
            };
            geo::request(ctx, &state, kind);
            json!({ "ok": true })
        }
        "update_providers" => {
            let only = str_arg(req, "name").map(str::to_string);
            for (i, p) in state.config.providers.iter().enumerate() {
                let wanted = only.as_deref().is_none_or(|n| n == p.name);
                if !wanted {
                    continue;
                }
                match &p.source {
                    ProviderSource::Http { .. } => {
                        let (c, s) = (ctx.clone(), state.clone());
                        state.spawn(async move {
                            let _ = providers::download(&c, &s, i).await;
                        });
                    }
                    ProviderSource::File { .. } => {
                        if let Err(e) = providers::reload_file(ctx, &state, i) {
                            log::warn!("rule provider `{}` reload failed: {e}", p.name);
                        }
                    }
                    ProviderSource::Inline { .. } => {}
                }
            }
            let mut reload_file_proxy = false;
            for (i, p) in state.config.proxy_providers.iter().enumerate() {
                let wanted = only.as_deref().is_none_or(|n| n == p.name);
                if !wanted {
                    continue;
                }
                match &p.source {
                    oryn_config::ProxyProviderSource::Http { .. } => {
                        let (c, s) = (ctx.clone(), state.clone());
                        state.spawn(async move {
                            let loaded = s.config.proxy_providers.get(i).is_some_and(|p| p.loaded);
                            if let Ok(changed) = crate::proxy_providers::download(&c, &s, i).await {
                                if changed || !loaded {
                                    crate::proxy_providers::schedule_reload(&c);
                                }
                            }
                        });
                    }
                    oryn_config::ProxyProviderSource::File { .. } => {
                        ctx.proxy_provider_overrides.borrow_mut().remove(&p.name);
                        reload_file_proxy = true;
                    }
                    oryn_config::ProxyProviderSource::Inline => {}
                }
            }
            if reload_file_proxy {
                crate::proxy_providers::schedule_reload(ctx);
            }
            if only.as_deref().is_none_or(|n| n == "geoip") {
                geo::request(ctx, &state, geo::Kind::Country);
            }
            if only.as_deref().is_none_or(|n| n == "asn") {
                geo::request(ctx, &state, geo::Kind::Asn);
            }
            json!({ "ok": true })
        }
        "update_rule_provider" => {
            let Some(name) = str_arg(req, "name").map(str::to_string) else {
                return json!({ "error": "update_rule_provider requires name" });
            };
            let Some(i) = state.config.providers.iter().position(|p| p.name == name) else {
                return json!({ "error": format!("unknown rule provider `{name}`") });
            };
            let content_val = req.get("content").filter(|v| !v.is_null());
            let payload_val = req.get("payload").filter(|v| !v.is_null());
            if content_val.is_some() && payload_val.is_some() {
                return json!({ "error": "update_rule_provider accepts either content or payload, not both" });
            }
            let persist = req.get("persist").and_then(Value::as_bool).unwrap_or(false);
            if let Some(val) = content_val {
                let Some(text) = val.as_str() else {
                    return json!({ "error": "content must be a string" });
                };
                return match providers::apply_content(ctx, &state, i, text, persist) {
                    Ok(count) => json!({
                        "ok": true,
                        "name": name,
                        "count": count,
                        "resource_revision": ctx.resource_revision.get(),
                    }),
                    Err(e) => json!({ "error": e }),
                };
            }
            if let Some(val) = payload_val {
                let Ok(items) = serde_json::from_value::<Vec<String>>(val.clone()) else {
                    return json!({ "error": "payload must be an array of strings" });
                };
                return match providers::apply_payload(ctx, &state, i, &items, persist) {
                    Ok(count) => json!({
                        "ok": true,
                        "name": name,
                        "count": count,
                        "resource_revision": ctx.resource_revision.get(),
                    }),
                    Err(e) => json!({ "error": e }),
                };
            }
            match &state.config.providers[i].source {
                ProviderSource::File { .. } => match providers::reload_file(ctx, &state, i) {
                    Ok(count) => json!({
                        "ok": true,
                        "name": name,
                        "count": count,
                        "resource_revision": ctx.resource_revision.get(),
                    }),
                    Err(e) => json!({ "error": e }),
                },
                ProviderSource::Http { .. } => {
                    let updating = state.rule_sets.slot(i).is_some_and(|s| s.is_updating());
                    if !updating {
                        let (c, s) = (ctx.clone(), state.clone());
                        state.spawn(async move {
                            let _ = providers::download(&c, &s, i).await;
                        });
                    }
                    json!({ "ok": true, "name": name, "scheduled": true })
                }
                ProviderSource::Inline { .. } => {
                    json!({ "error": "inline rule provider requires content or payload" })
                }
            }
        }
        "update_proxy_provider" => {
            let Some(name) = str_arg(req, "name").map(str::to_string) else {
                return json!({ "error": "update_proxy_provider requires name" });
            };
            let Some(i) = state
                .config
                .proxy_providers
                .iter()
                .position(|p| p.name == name)
            else {
                return json!({ "error": format!("unknown proxy provider `{name}`") });
            };
            if let Some(val) = req.get("content").filter(|v| !v.is_null()) {
                let Some(text) = val.as_str() else {
                    return json!({ "error": "content must be a string" });
                };
                let persist = req.get("persist").and_then(Value::as_bool).unwrap_or(false);
                drop(state);
                return match crate::proxy_providers::apply_content(ctx, &name, text, persist) {
                    Ok(count) => json!({
                        "ok": true,
                        "name": name,
                        "count": count,
                        "resource_revision": ctx.resource_revision.get(),
                    }),
                    Err(e) => json!({ "error": e }),
                };
            }
            let source = state.config.proxy_providers[i].source.clone();
            match source {
                oryn_config::ProxyProviderSource::File { .. } => {
                    drop(state);
                    match crate::proxy_providers::reload_file(ctx, &name) {
                        Ok(count) => json!({
                            "ok": true,
                            "name": name,
                            "count": count,
                            "resource_revision": ctx.resource_revision.get(),
                        }),
                        Err(e) => json!({ "error": e }),
                    }
                }
                oryn_config::ProxyProviderSource::Http { .. } => {
                    let updating = ctx
                        .proxy_provider_status
                        .borrow()
                        .get(&name)
                        .is_some_and(|s| s.updating);
                    if !updating {
                        let (c, s) = (ctx.clone(), state.clone());
                        state.spawn(async move {
                            let loaded = s.config.proxy_providers.get(i).is_some_and(|p| p.loaded);
                            if let Ok(changed) = crate::proxy_providers::download(&c, &s, i).await {
                                if changed || !loaded {
                                    crate::proxy_providers::schedule_reload(&c);
                                }
                            }
                        });
                    }
                    json!({ "ok": true, "name": name, "scheduled": true })
                }
                oryn_config::ProxyProviderSource::Inline => {
                    json!({ "error": "inline proxy provider requires content" })
                }
            }
        }
        "patch_config" => {
            let patch_yaml = match req.get("patch") {
                Some(Value::String(s)) => s.clone(),
                Some(v @ Value::Object(_)) => match serde_json::to_string(v) {
                    Ok(s) => s,
                    Err(e) => return json!({ "error": format!("invalid patch object: {e}") }),
                },
                _ => return json!({ "error": "patch_config requires patch (YAML string or object)" }),
            };
            let replace = match req.get("mode").and_then(Value::as_str) {
                None | Some("merge") => false,
                Some("replace") => true,
                Some(other) => {
                    return json!({
                        "error": format!("invalid patch mode `{other}`: expected merge or replace")
                    })
                }
            };
            let Some(source) = ctx.config_source.borrow().clone() else {
                return json!({ "error": "configuration source is unavailable for patch_config" });
            };
            let (merged, summary) =
                match oryn_config::merge_config_patch(&source.text, &patch_yaml, !replace) {
                    Ok(res) => res,
                    Err(e) => return json!({ "error": e.to_string() }),
                };
            let mut config = match crate::proxy_providers::compile_with_overrides(
                &merged,
                source.inspection.as_deref(),
                ctx.data_dir(),
                &ctx.proxy_provider_overrides.borrow(),
            ) {
                Ok(c) => c,
                Err(e) => return json!({ "error": e.to_string() }),
            };
            if let Err(err) = ctx.validate_virtual_interface(&config) {
                return json!({ "error": err, "requires_reconnect": true });
            }
            *ctx.config_source.borrow_mut() = Some(crate::proxy_providers::ConfigSource {
                text: Arc::from(merged),
                inspection: source.inspection,
            });
            logging::set_level(&config.log_level);
            let warnings = config.warnings.clone();
            let carry = crate::proxy_providers::carry_prepared_modules(
                &state.base_config.modules,
                &mut config.modules,
            );
            drop(state);
            if carry {
                ctx.apply_partial(config);
                crate::scripts::event(&ctx.state(), "profile-reloaded");
            } else {
                let c = ctx.clone();
                ctx.replace_pending_reload(async move {
                    let prepared = crate::modules::prepare_for_apply(&c, config).await;
                    c.apply_prepared_partial(prepared);
                    crate::scripts::event(&c.state(), "profile-reloaded");
                });
            }
            json!({
                "ok": true,
                "sections": summary.touched_sections,
                "warnings": warnings,
                "resource_revision": ctx.resource_revision.get(),
            })
        }
        "warnings" => {
            let mut list = state.config.warnings.clone();
            list.extend(state.scripts.runtime_warnings());
            json!({ "warnings": list })
        }
        "clear_dns_cache" => {
            ctx.dns.clear_cache();
            json!({ "ok": true })
        }
        "dns_cache" => {
            let limit = req
                .get("limit")
                .and_then(Value::as_u64)
                .map_or(DNS_CACHE_LIST_LIMIT, |n| {
                    (n as usize).min(DNS_CACHE_LIST_LIMIT)
                });
            dns_cache_json(&ctx.dns, limit)
        }
        "apply_settings" => {
            if let Some(value) = req.get("real_ip_domains") {
                let values = match serde_json::from_value::<Vec<String>>(value.clone()) {
                    Ok(values) => values,
                    Err(_) => return json!({ "error": "real_ip_domains must be a list of hostnames" }),
                };
                if let Err(error) = ctx.dns.set_real_ip_domains(&values) {
                    return json!({ "error": error });
                }
            }
            if let Some(prefer) = req.get("proxy_prefer_ipv6").and_then(Value::as_bool) {
                ctx.dns.set_proxy_prefer_ipv6(prefer);
            }
            let ipv6_support = req.get("ipv6_support").and_then(Value::as_bool);
            let prefer_ipv6 = req.get("prefer_ipv6").and_then(Value::as_bool);
            if ipv6_support.is_some() || prefer_ipv6.is_some() {
                let support = ipv6_support.unwrap_or_else(|| ctx.dns.target_ipv6_supported());
                let prefer = prefer_ipv6.unwrap_or_else(|| ctx.dns.target_prefer_ipv6());
                ctx.dns.set_target_ipv6(support, prefer);
                ctx.state().router().set_ipv6_support(support);
            }
            if let Some(value) = req.get("maxmind") {
                let options: crate::options::MaxMindOptions =
                    match serde_json::from_value(value.clone()) {
                        Ok(options) => options,
                        Err(error) => {
                            return json!({ "error": format!("invalid MaxMind settings: {error}") })
                        }
                    };
                if let Err(error) = options.validate() {
                    return json!({ "error": error });
                }
                if ctx.maxmind.borrow().as_ref() != Some(&options) {
                    *ctx.maxmind.borrow_mut() = Some(options);
                    ctx.apply_partial((*state.base_config).clone());
                }
            }
            if let Some(value) = req
                .get("close_connections_on_policy_switch")
                .and_then(Value::as_bool)
            {
                ctx.close_on_policy_switch.set(value);
            }
            if let Some(value) = req.get("log_level") {
                logging::set_level_override(value.as_str());
            }
            if let Some(value) = req.get("block_quic").and_then(Value::as_str) {
                if let Err(error) = ctx.set_block_quic(value) {
                    return json!({ "error": error });
                }
            }
            if let Some(value) = req.get("local_proxy") {
                match serde_json::from_value(value.clone()) {
                    Ok(options) => ctx.set_local_proxy(options),
                    Err(error) => {
                        return json!({ "error": format!("invalid local proxy settings: {error}") })
                    }
                }
            }
            json!({ "ok": true })
        }
        "network_changed" => {
            if let Some(net) = req.get("network") {
                if let Ok(n) = serde_json::from_value::<NetworkOptions>(net.clone()) {
                    n.apply_interface();
                    ctx.dns.set_network(n.to_info());
                }
            }
            ctx.dns.reset();
            ctx.local_ipv6.network_changed(ctx);
            // path_changed 为 false 表示只有无线制式变化，接口与地址不变：保留 UDP 会话与出站连接
            let path_changed = req
                .get("path_changed")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if path_changed {
                ctx.udp.clear();
                ctx.public_ip_refresh.notify_one();
                let next_epoch = ctx.network_epoch.borrow().wrapping_add(1);
                let _ = ctx.network_epoch.send(next_epoch);
                for session in &ctx.state().sessions {
                    session.on_network_changed();
                }
            }
            crate::scripts::event(&ctx.state(), "network-changed");
            if path_changed {
                info!("network changed: cleared DNS cache and UDP sessions");
            } else {
                info!("network changed (radio only): cleared DNS cache");
            }
            json!({ "ok": true })
        }
        "sleep" => {
            let _ = ctx.asleep.send(true);
            ctx.iperf.cancel("tunnel sleeping");
            ctx.network_test.cancel("tunnel sleeping");
            ctx.selftest.cancel("tunnel sleeping");
            ctx.dns.on_sleep();
            for outbound in &ctx.state().routing.outbounds {
                if let Some(group) = outbound.as_group() {
                    group.smart_save();
                }
            }
            ctx.script_host.flush_store();
            for session in &ctx.state().sessions {
                session.on_sleep();
            }
            // 休眠前归还突发期空闲 slab 与块池，降低后台挂起态常驻脏页。
            ctx.stack.trim_memory(1, 32);
            crate::offload::trim_pool(2);
            crate::alloc::trim();
            json!({ "ok": true })
        }
        "wake" => {
            let _ = ctx.asleep.send(false);
            for session in &ctx.state().sessions {
                session.on_wake();
            }
            json!({ "ok": true })
        }
        "virtual_interface_stats" => {
            let (reflected, dropped) = ctx.stack.loopback_counts();
            json!({ "reflected": reflected, "dropped": dropped, "output_dropped": ctx.stack.output_dropped(), "ipv6_rejected": ctx.stack.ipv6_rejected() })
        }
        "reload" => {
            let (config_input, overlay_input) = match parse_reload_inputs(req) {
                Ok(v) => v,
                Err(msg) => return json!({ "error": msg }),
            };
            drop(state);
            let text = match config_input.load(MAX_RELOAD_CONFIG_BYTES, "config_path") {
                Ok(t) => t,
                Err(e) => return json!({ "error": e }),
            };
            let overlay = match overlay_input {
                Some(inp) => match inp.load(MAX_RELOAD_INSPECTION_BYTES, "inspection_config_path") {
                    Ok(s) => Some(s),
                    Err(e) => return json!({ "error": e }),
                },
                None => None,
            };
            let compiled = crate::proxy_providers::compile(&text, overlay.as_deref(), ctx.data_dir());
            finish_reload(ctx, req, text, overlay, compiled)
        }
        other => json!({ "error": format!("unknown command `{other}`") }),
    }
}

fn finish_reload(
    ctx: &Rc<EngineCtx>,
    req: &Value,
    text: String,
    overlay: Option<String>,
    result: Result<RuntimeConfig, ConfigError>,
) -> Value {
    match result {
                Ok(config) => {
                    if let Err(error) = ctx.validate_virtual_interface(&config) {
                        return json!({ "error": error, "requires_reconnect": true });
                    }
                    *ctx.config_source.borrow_mut() = Some(crate::proxy_providers::ConfigSource {
                        text: Arc::from(text),
                        inspection: overlay.map(Arc::from),
                    });
                    ctx.proxy_provider_overrides.borrow_mut().clear();
                    // 切换到另一个配置时，由调用方一并传入该配置保存的选择与模式
                    if let Some(sel) = req.get("selections").and_then(Value::as_object) {
                        *ctx.selections.borrow_mut() = sel
                            .iter()
                            .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                            .collect();
                    }
                    if let Some(mode) = req.get("mode") {
                        ctx.mode_override.set(mode.as_str().and_then(Mode::parse));
                    }
                    logging::set_level(&config.log_level);
                    let warnings = config.warnings.clone();
                    ctx.module_retry_attempt.set(0);
                    *ctx.module_retry_specs.borrow_mut() = None;
                    let c = ctx.clone();
                    ctx.replace_pending_reload(async move {
                        let prepared = crate::modules::prepare_for_apply(&c, config).await;
                        c.apply_prepared(prepared);
                        crate::scripts::event(&c.state(), "profile-reloaded");
                    });
                    info!("configuration reload scheduled");
                    json!({ "ok": true, "warnings": warnings })
                }
                Err(e) => {
                    error!("configuration reload failed: {e}");
                    json!({ "error": e.to_string() })
                }
    }
}

pub(crate) fn apply_inspection_overlay(
    config: &mut RuntimeConfig,
    text: &str,
) -> Result<(), ConfigError> {
    let overlay = parse_config(text)?;
    // 本机设置没有「跳过源站证书校验」这一项，保留配置文件里显式写的值，免得它被 overlay 静默清掉
    let skip_verify = config.mitm.skip_server_cert_verify;
    config.mitm = overlay.mitm;
    config.mitm.skip_server_cert_verify = skip_verify;
    config.modules.extend(overlay.modules);
    Ok(())
}

#[cfg(test)]
#[path = "compile_offload_tests.rs"]
mod compile_offload_tests;

// 用 utun 帧格式测试，只在 utun 平台运行。
#[cfg(all(test, not(any(target_os = "android", target_os = "linux"))))]
mod utun_tests {
    include!("utun_direct_measurement.rs");
    use super::*;
    use oryn_netstack::packet::{build_tcp, parse_tcp, TCP_FLAG_SYN};
    use oryn_netstack::utun::{decode_frame, encode_frame, IpVersion};
    use std::os::unix::net::UnixDatagram;

    /// lwIP 是进程内单例，这里的测试必须串行。
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn proxy_only_engine_serves_local_socks_without_packet_io() {
        use std::io::{Read, Write};
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let options = format!(r#"{{"local_proxy":{{"enabled":true,"http_port":0,"socks_port":{port}}}}}"#);
        let mut engine = Engine::new(b"rules:\n  - MATCH,REJECT\n", options.as_bytes()).unwrap();
        engine.start_proxy_only().unwrap();
        let handle = engine.handle().unwrap();
        assert!(handle.input(Vec::new()).is_err());
        let mut socks = None;
        for _ in 0..50 {
            if let Ok(s) = std::net::TcpStream::connect(("127.0.0.1", port)) {
                socks = Some(s);
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut socks = socks.expect("local SOCKS5 listener");
        socks.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        socks.write_all(&[5, 1, 0]).unwrap();
        let mut reply = [0; 2];
        socks.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [5, 0]);
        assert!(engine.command(br#"{"cmd":"stats"}"#).get("error").is_none());
        engine.stop();
    }

    /// 上行处理路径自测（`ingest_selftest.rs`）：Core 自己扮演 TCP 客户端对合成端点上传。耗时约 10 秒，手动跑：
    /// `cargo test --release -p oryn-core --lib ingest_selftest_reports_throughput -- --ignored --nocapture`
    #[test]
    #[ignore = "manual dev measurement, about 10 seconds"]
    fn ingest_selftest_reports_throughput() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("oryn-ingest-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("oryn-ingest-selftest"), b"").unwrap();
        let result_path = std::env::temp_dir().join("oryn-ingest-selftest.json");
        let _ = std::fs::remove_file(&result_path);
        let (local, _peer) = UnixDatagram::pair().unwrap();
        let options = format!(r#"{{"data_dir":"{}"}}"#, dir.display());
        let mut engine = Engine::new(b"rules:\n  - MATCH,REJECT\n", options.as_bytes()).unwrap();
        engine.start_with_utun_fd(Some(local.as_raw_fd())).unwrap();
        let mut text = None;
        for _ in 0..200 {
            std::thread::sleep(Duration::from_millis(100));
            if let Ok(t) = std::fs::read_to_string(&result_path) {
                text = Some(t);
                break;
            }
        }
        engine.stop();
        let _ = std::fs::remove_dir_all(&dir);
        let text = text.expect("self-test result");
        println!("{text}");
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(value.get("error").is_none(), "{text}");
        assert!(value["bytes_acked"].as_u64().unwrap() > 0, "{text}");
    }

    #[test]
    fn self_loopback_address_bypasses_rules_to_localhost() {
        use std::io::Read;
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (local, peer) = UnixDatagram::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        // 规则全部 REJECT：自回环地址仍须直连本机，而不是匹配规则。
        let mut engine = Engine::new(b"rules:\n  - MATCH,REJECT\n", b"{}").unwrap();
        engine.start_with_utun_fd(Some(local.as_raw_fd())).unwrap();
        let send = |packet: Vec<u8>| {
            let mut frame = Vec::new();
            encode_frame(IpVersion::V4, &packet, &mut frame).unwrap();
            peer.send(&frame).unwrap();
        };
        let src = "198.18.0.1:40001".parse().unwrap();
        let dst = std::net::SocketAddr::from((crate::virtual_interface::SELF_V4, port));
        send(build_tcp(src, dst, 1, 0, TCP_FLAG_SYN, 65535, &[]).unwrap());
        let mut bytes = [0; 2048];
        let n = peer.recv(&mut bytes).unwrap();
        let synack = parse_tcp(decode_frame(&bytes[..n]).unwrap().1).unwrap();
        assert_eq!(synack.flags & 0x04, 0);
        send(build_tcp(src, dst, 2, synack.seq.wrapping_add(1), 0x18, 65535, b"ping").unwrap());
        listener.set_nonblocking(false).unwrap();
        let (mut accepted, _) = listener.accept().unwrap();
        accepted.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut got = [0; 4];
        accepted.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");
        engine.stop();
    }

    #[test]
    fn utun_engine_syn_rejects_double_input_and_stops_with_backpressure() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (local, peer) = UnixDatagram::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        peer.set_write_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let mut engine = Engine::new(b"rules:\n  - MATCH,REJECT\n", b"{}").unwrap();
        engine.set_output(Box::new(|_| panic!("FD backend called packetFlow")));
        engine.start_with_utun_fd(Some(local.as_raw_fd())).unwrap();
        let handle = engine.handle().unwrap();
        assert!(handle.input(Vec::new()).is_err());
        let packet = build_tcp(
            "198.18.0.10:40000".parse().unwrap(),
            "203.0.113.7:443".parse().unwrap(),
            1,
            0,
            TCP_FLAG_SYN,
            65535,
            &[],
        )
        .unwrap();
        let mut frame = Vec::new();
        encode_frame(IpVersion::V4, &packet, &mut frame).unwrap();
        peer.send(&frame).unwrap();
        let mut bytes = [0; 2048];
        let n = peer.recv(&mut bytes).unwrap();
        let (_, ip) = decode_frame(&bytes[..n]).unwrap();
        let synack = parse_tcp(ip).unwrap();
        assert_eq!(synack.ack, 2);
        let ack = build_tcp(synack.dst, synack.src, 2, synack.seq.wrapping_add(1), 0x10, 65535, &[]).unwrap();
        let mut ack_frame = Vec::new();
        encode_frame(IpVersion::V4, &ack, &mut ack_frame).unwrap();
        peer.send(&ack_frame).unwrap();
        let n = peer.recv(&mut bytes).unwrap();
        let (_, ip) = decode_frame(&bytes[..n]).unwrap();
        assert_ne!(parse_tcp(ip).unwrap().flags & 0x04, 0); // 经真实 Flow/Router/REJECT 返回 RST。

        // 对端停止读取，重复 SYN 产生回包；仍应处理控制和独立停止。
        for _ in 0..512 {
            if peer.send(&frame).is_err() {
                break;
            }
        }
        assert!(engine.command(br#"{"cmd":"stats"}"#).get("error").is_none());
        let start = std::time::Instant::now();
        engine.stop();
        assert!(start.elapsed() < Duration::from_secs(2));
        // 保留 handle 和原 FD，stop 不能等待它们被析构，也不能关闭原 FD。
        assert!(local.peer_addr().is_ok());
        assert!(handle.input(Vec::new()).is_err());
    }

    #[test]
    fn startup_custom_range_reload_and_restart() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let config = "mode: direct\ngeo-auto-update: false\ngeox-url: {asn: ''}\ndns:\n  public-ip-url: ''\n  fake-ip-range: 10.8.0.0/20\nrules: ['MATCH,REJECT']\n";
        let mut engine = Engine::new(config.as_bytes(), br#"{"local_proxy":{"enabled":false}}"#).unwrap();
        for _ in 0..2 {
            engine.start_proxy_only().unwrap();
            assert!(engine.is_running());
            assert!(matches!(engine.start_proxy_only(), Err(EngineError::Busy(_))));
            assert_eq!(engine.command(br#"{"cmd":"stats"}"#)["mode"], "direct");
            let reload = json!({"cmd":"reload", "config":config.replace("mode: direct", "mode: global")});
            assert!(engine.command(&serde_json::to_vec(&reload).unwrap())["error"].is_null());
            for _ in 0..100 {
                if engine.command(br#"{"cmd":"stats"}"#)["mode"] == "global" { break; }
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(engine.command(br#"{"cmd":"stats"}"#)["mode"], "global");
            engine.stop();
            assert!(!engine.is_running());
            assert!(engine.warnings().is_empty());
        }
    }

    #[test]
    fn real_ip_domains_options_and_command_contract() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let config = b"rules: ['MATCH,REJECT']";
        assert!(Engine::new(config, br#"{"real_ip_domains":["https://invalid"]}"#).is_err());
        let opts = br#"{"local_proxy":{"enabled":false},"real_ip_domains":["Example.COM."]}"#;
        let mut engine = Engine::new(config, opts).unwrap();
        assert_eq!(engine.options.real_ip_domains, ["example.com"]);
        engine.set_output(Box::new(|_| {}));
        engine.start().unwrap();
        for req in [
            br#"{"cmd":"apply_settings","real_ip_domains":null}"#.as_slice(),
            br#"{"cmd":"apply_settings","real_ip_domains":["a","A"]}"#.as_slice(),
        ] {
            assert!(engine.command(req)["error"].is_string());
        }
        assert_eq!(engine.command(br#"{"cmd":"apply_settings","real_ip_domains":["*.example","?chaoxing"]}"#)["ok"], true);
        assert_eq!(engine.command(br#"{"cmd":"apply_settings","real_ip_domains":[]}"#)["ok"], true);
        engine.stop();
    }

    #[test]
    fn vif_engine_reflects_without_routing_and_keeps_active_plan() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let config = b"rules: ['MATCH,REJECT']\n";
        let opts = br#"{"local_proxy":{"enabled":false},"virtual_interface":{"loopbackAddresses":["10.7.0.1"]}}"#;
        let mut engine = Engine::new(config, opts).unwrap();
        let plan = engine.command(br#"{"cmd":"virtual_interface_plan"}"#);
        assert!(plan["required"].as_array().unwrap().contains(&json!("10.7.0.1/32")));
        let (local, peer) = UnixDatagram::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        engine.start_utun(local.as_raw_fd()).unwrap();
        let packet = build_tcp("198.18.0.1:50000".parse().unwrap(), "10.7.0.1:8080".parse().unwrap(), 42, 0, 2, 65535, b"").unwrap();
        let mut frame = Vec::new(); encode_frame(IpVersion::V4, &packet, &mut frame).unwrap();
        peer.send(&frame).unwrap();
        let mut bytes = [0;2048]; let n = peer.recv(&mut bytes).unwrap();
        let (_, ip) = decode_frame(&bytes[..n]).unwrap();
        let reflected = parse_tcp(ip).unwrap();
        assert_eq!(reflected.src.to_string(), "10.7.0.1:50000");
        assert_eq!(reflected.dst.to_string(), "198.18.0.1:8080");
        assert_eq!((reflected.seq, reflected.flags), (42,2));
        assert_eq!(engine.command(br#"{"cmd":"stats"}"#)["tcp_total"], 0);
        assert_eq!(engine.command(br#"{"cmd":"virtual_interface_stats"}"#)["reflected"], 1);
        let reload = json!({"cmd":"reload", "config":"dns:\n  fake-ip-range: 10.8.0.0/20\nrules: ['MATCH,DIRECT']\n", "mode":"global"});
        let reply = engine.command(reload.to_string().as_bytes());
        assert_eq!(reply["requires_reconnect"], true, "{reply}");
        assert_eq!(engine.command(br#"{"cmd":"stats"}"#)["mode"], "rule");
        assert_eq!(engine.command(br#"{"cmd":"virtual_interface_plan"}"#), plan);
        assert_eq!(engine.command(br#"{"cmd":"apply_settings","ipv6_support":false}"#)["ok"], true);
        assert_eq!(engine.command(br#"{"cmd":"apply_settings","block_quic":"always"}"#)["ok"], true);
        assert!(engine.command(br#"{"cmd":"apply_settings","block_quic":"sometimes"}"#)["error"].is_string());
        peer.send(&frame).unwrap(); assert!(peer.recv(&mut bytes).unwrap() > 0);
        // 普通目标仍由 lwIP 恢复 Flow，REJECT 规则在握手后返回 RST。
        let ordinary = build_tcp("198.18.0.1:50001".parse().unwrap(), "203.0.113.1:443".parse().unwrap(), 1,0,2,65535,b"").unwrap();
        encode_frame(IpVersion::V4, &ordinary, &mut frame).unwrap(); peer.send(&frame).unwrap();
        let n = peer.recv(&mut bytes).unwrap(); let (_, ip) = decode_frame(&bytes[..n]).unwrap();
        let synack = parse_tcp(ip).unwrap(); assert_eq!(synack.flags & 0x12, 0x12);
        let ack = build_tcp(synack.dst, synack.src, 2, synack.seq.wrapping_add(1), 16,65535,b"").unwrap();
        encode_frame(IpVersion::V4, &ack, &mut frame).unwrap(); peer.send(&frame).unwrap();
        let n = peer.recv(&mut bytes).unwrap(); let (_, ip) = decode_frame(&bytes[..n]).unwrap();
        assert_ne!(parse_tcp(ip).unwrap().flags & 4, 0);
        engine.stop();
        // 测试回调入口经过同一 Netstack，不能另走一套反射逻辑。
        let (tx, rx) = std::sync::mpsc::sync_channel(4);
        let mut engine = Engine::new(config, opts).unwrap();
        engine.set_output(Box::new(move |batch| { for p in batch { let _ = tx.try_send(p.clone()); } }));
        engine.start().unwrap(); engine.input(vec![packet]).unwrap();
        let reflected = parse_tcp(&rx.recv_timeout(Duration::from_secs(2)).unwrap()).unwrap();
        assert_eq!(reflected.src.to_string(), "10.7.0.1:50000");
        engine.stop();
    }

    /// 回归：读空 utun 后必须登记读就绪唤醒。空闲一段时间后送入的 SYN，
    /// 应在远小于 lwIP 定时器间隔（最长约 1 秒）的时间内得到回应。
    #[test]
    fn utun_engine_wakes_promptly_after_idle() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (local, peer) = UnixDatagram::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut engine = Engine::new(b"rules:\n  - MATCH,REJECT\n", b"{}").unwrap();
        engine.start_with_utun_fd(Some(local.as_raw_fd())).unwrap();
        let mut bytes = [0; 2048];
        let mut worst = Duration::ZERO;
        for i in 0..6u16 {
            // 让事件循环空闲下来，lwIP 定时器进入较长的睡眠
            std::thread::sleep(Duration::from_millis(400));
            let packet = build_tcp(
                format!("198.18.0.10:{}", 41000 + i).parse().unwrap(),
                "203.0.113.7:443".parse().unwrap(),
                1,
                0,
                TCP_FLAG_SYN,
                65535,
                &[],
            )
            .unwrap();
            let mut frame = Vec::new();
            encode_frame(IpVersion::V4, &packet, &mut frame).unwrap();
            let start = std::time::Instant::now();
            peer.send(&frame).unwrap();
            let n = peer.recv(&mut bytes).unwrap();
            worst = worst.max(start.elapsed());
            let (_, ip) = decode_frame(&bytes[..n]).unwrap();
            assert_eq!(parse_tcp(ip).unwrap().ack, 2);
        }
        engine.stop();
        assert!(worst < Duration::from_millis(100), "worst SYN-ACK latency {worst:?}");
    }

    #[test]
    fn pressure_critical_trims_lwip_slabs_and_reports_lwip_mem() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (local, peer) = UnixDatagram::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut engine = Engine::new(b"rules:\n  - MATCH,REJECT\n", b"{}").unwrap();
        engine.start_with_utun_fd(Some(local.as_raw_fd())).unwrap();
        // 触发一次 SYN-ACK 使 lwIP 分配至少一个 slab
        let syn = build_tcp(
            "198.18.0.10:42000".parse().unwrap(),
            "203.0.113.8:443".parse().unwrap(),
            1,
            0,
            TCP_FLAG_SYN,
            65535,
            &[],
        )
        .unwrap();
        let mut frame = Vec::new();
        encode_frame(IpVersion::V4, &syn, &mut frame).unwrap();
        peer.send(&frame).unwrap();
        let mut buf = [0u8; 2048];
        let _ = peer.recv(&mut buf).unwrap();
        let before = engine.command(br#"{"cmd":"stats"}"#);
        let mapped_before = before["lwip_mem"]["mapped"].as_u64().unwrap();
        assert!(mapped_before > 0, "expected lwIP slab mapped after SYN-ACK");
        // 丢弃半开连接并下发 critical 压力指令：空 slab 必须立刻 munmap
        let rst = build_tcp(
            "198.18.0.10:42000".parse().unwrap(),
            "203.0.113.8:443".parse().unwrap(),
            2,
            0,
            oryn_netstack::packet::TCP_FLAG_RST,
            0,
            &[],
        )
        .unwrap();
        encode_frame(IpVersion::V4, &rst, &mut frame).unwrap();
        peer.send(&frame).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let resp = engine.command(br#"{"cmd":"pressure","level":"critical"}"#);
        assert_eq!(resp["ok"], true);
        let after = engine.command(br#"{"cmd":"stats"}"#);
        assert_eq!(after["lwip_mem"]["used"].as_u64().unwrap(), 0);
        assert_eq!(after["lwip_mem"]["mapped"].as_u64().unwrap(), 0);
        engine.stop();
    }

    #[test]
    fn apply_settings_updates_single_ipv6_fields() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&rt, async {
            let config = oryn_config::parse_config("rules: ['MATCH,DIRECT']").unwrap();
            let ctx = EngineCtx::new(
                LwipStack::new(1500).unwrap(),
                config,
                EngineOptions {
                    ipv6_support: true,
                    prefer_ipv6: false,
                    ..Default::default()
                },
                Arc::new(Stats::default()),
            );
            assert!(ctx.dns.target_ipv6_supported());
            assert!(!ctx.dns.target_prefer_ipv6());

            // 仅传 ipv6_support 时必须生效，且保留 prefer_ipv6。
            let r = handle_command(&ctx, &json!({"cmd":"apply_settings","ipv6_support":false}));
            assert_eq!(r["ok"], true);
            assert!(!ctx.dns.target_ipv6_supported());
            assert!(!ctx.dns.target_prefer_ipv6());

            // 仅传 prefer_ipv6 时保留 ipv6_support。
            let r = handle_command(&ctx, &json!({"cmd":"apply_settings","prefer_ipv6":true}));
            assert_eq!(r["ok"], true);
            assert!(!ctx.dns.target_ipv6_supported());
            assert!(ctx.dns.target_prefer_ipv6());

            // 再单独打开 ipv6_support，prefer_ipv6 保持为 true。
            let r = handle_command(&ctx, &json!({"cmd":"apply_settings","ipv6_support":true}));
            assert_eq!(r["ok"], true);
            assert!(ctx.dns.target_ipv6_supported());
            assert!(ctx.dns.target_prefer_ipv6());
        });
    }

    #[test]
    fn tailscale_control_commands_contract() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&rt, async {
            let config = oryn_config::parse_config(
                "proxies:\n  - {name: TSOff, type: tailscale}\n  - {name: TSOn, type: tailscale, oryn-tailscale-enabled: true, hostname: lab}\nrules: ['MATCH,DIRECT']",
            )
            .unwrap();
            let ctx = EngineCtx::new(
                LwipStack::new(1500).unwrap(),
                config,
                EngineOptions::default(),
                Arc::new(Stats::default()),
            );
            assert!(handle_command(&ctx, &json!({"cmd":"tailscale_status"}))
                .get("error")
                .is_some());
            assert!(
                handle_command(&ctx, &json!({"cmd":"tailscale_status","proxy":"DIRECT"}))
                    .get("error")
                    .is_some()
            );
            let off = handle_command(&ctx, &json!({"cmd":"tailscale_status","proxy":"TSOff"}));
            assert_eq!(off["enabled"], false);
            assert_eq!(off["state"], "disabled");
            assert!(
                handle_command(&ctx, &json!({"cmd":"tailscale_login","proxy":"TSOff"}))
                    .get("error")
                    .is_some()
            );
            assert!(
                handle_command(&ctx, &json!({"cmd":"tailscale_logout","proxy":"TSOff"}))
                    .get("error")
                    .is_some()
            );
            let on = handle_command(&ctx, &json!({"cmd":"tailscale_status","proxy":"TSOn"}));
            assert_eq!(on["enabled"], true);
            assert_eq!(on["state"], "idle");
            assert_eq!(on["node"]["hostname"], "lab");
        });
    }

    #[test]
    fn version_command_includes_build_version() {
        let reply = run_command(None, br#"{"cmd":"version"}"#);
        assert_eq!(reply["version"], crate::VERSION);
        assert_eq!(reply["build_version"], crate::BUILD_VERSION);
        assert!(!crate::BUILD_VERSION.is_empty());
        assert!(crate::BUILD_VERSION.contains('-'));
    }
}

/// Core 的压力等级换成 WG 出站的等级（两者含义一致，分别定义以免 oryn-wireguard 依赖 Core）。
fn wireguard_pressure(level: crate::admission::PressureLevel) -> oryn_outbound::wireguard_resources::Pressure {
    use crate::admission::PressureLevel as P;
    use oryn_outbound::wireguard_resources::Pressure as W;
    match level {
        P::Normal => W::Normal,
        P::Elevated => W::Elevated,
        P::Critical => W::Critical,
    }
}
