//! 模块与依赖资源在配置发布前加载。失败保留已验证的磁盘缓存，数据面不下载源码。
use crate::context::EngineCtx;
use oryn_config::RuntimeConfig;
use oryn_http::{fetch, Connector, Options, Request};
use oryn_module::{ModuleFormat, MAX_MODULE_BYTES};
use oryn_outbound::{resolve, BoxStream, PickMeta};
use oryn_router::{DomainSource, FlowContext, Network};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    rc::Rc,
    sync::Arc,
    time::{Duration, SystemTime},
};

/// 模块与脚本资源下载使用的 User-Agent。部分模块站点（如 kelee.one 的 Cloudflare 规则）
/// 只放行 Surge / Loon / Clash 系客户端，`Oryn/x.y.z` 与空 UA 会得到 403；
/// 前缀沿用 Surge，末尾保留 Oryn 标识。主 App 侧 `OrynConstants.moduleUserAgent` 必须与之一致。
pub const MODULE_USER_AGENT: &str = concat!("Surge iOS/3000 Oryn/", env!("CARGO_PKG_VERSION"));
#[cfg(test)]
#[path = "modules_corpus_tests.rs"]
mod corpus_tests;
#[cfg(test)]
#[path = "modules_generation_tests.rs"]
mod generation_tests;

#[cfg(test)]
const MAX_RESOURCES: usize = 16 * 1024 * 1024;
const MAX_SNAPSHOT: usize = 24 * 1024 * 1024;
const MAX_DISK_CACHE: u64 = 128 * 1024 * 1024;

#[derive(serde::Serialize, serde::Deserialize)]
struct ValidatedModule {
    ir: oryn_module::ModuleIR,
    resources: std::collections::BTreeMap<String, String>,
}
fn snapshot_key(spec: &oryn_config::ModuleSpec) -> String {
    let key = serde_json::to_vec(&(&spec.url, spec.format, &spec.arguments)).unwrap();
    format!("{:x}", Sha256::digest(key))
}
/// 零分配估算已解析模块 IR 的文本体积，避免每个模块反复序列化为 JSON 字节向量。
fn ir_bytes(ir: &oryn_module::ModuleIR) -> usize {
    let opt = |s: &Option<String>| s.as_ref().map_or(0, String::len);
    let slice_len = |xs: &[String]| xs.iter().map(String::len).sum::<usize>();
    opt(&ir.meta.name)
        + opt(&ir.meta.description)
        + opt(&ir.meta.author)
        + opt(&ir.meta.homepage)
        + opt(&ir.meta.icon)
        + opt(&ir.meta.system)
        + opt(&ir.meta.system_version)
        + opt(&ir.meta.core_requirement)
        + opt(&ir.meta.module_type)
        + opt(&ir.meta.arguments_desc)
        + ir.meta
            .raw
            .iter()
            .map(|(k, v)| k.len() + v.len())
            .sum::<usize>()
        + ir.arguments
            .iter()
            .map(|a| {
                a.name.len()
                    + a.kind.len()
                    + opt(&a.default)
                    + slice_len(&a.options)
                    + opt(&a.typed)
                    + opt(&a.tag)
                    + opt(&a.desc)
                    + a.raw.len()
                    + a.source.name.len()
            })
            .sum::<usize>()
        + slice_len(&ir.general)
        + slice_len(&ir.rules)
        + slice_len(&ir.hosts)
        + ir.rewrites
            .iter()
            .map(|r| r.section.len() + r.text.len() + r.source.name.len())
            .sum::<usize>()
        + ir.scripts
            .iter()
            .map(|s| {
                s.text.len()
                    + s.source.name.len()
                    + s.env.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>()
            })
            .sum::<usize>()
        + slice_len(&ir.mitm)
        + ir.raw_sections
            .iter()
            .map(|(k, v)| k.len() + slice_len(v))
            .sum::<usize>()
        + slice_len(&ir.warnings)
}
fn module_size(spec: &oryn_config::ModuleSpec) -> usize {
    spec.resources.values().map(|v| v.len()).sum::<usize>()
        + spec.inline.as_deref().map_or(0, ir_bytes)
}
fn resource_digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
fn incremental_module_size(
    spec: &oryn_config::ModuleSpec,
    shared: &HashMap<[u8; 32], Arc<[u8]>>,
) -> usize {
    let mut seen_local = HashSet::new();
    let mut unique_res = 0usize;
    for bytes in spec.resources.values() {
        let digest = resource_digest(bytes);
        if !shared.contains_key(&digest) && seen_local.insert(digest) {
            unique_res += bytes.len();
        }
    }
    unique_res + spec.inline.as_deref().map_or(0, ir_bytes)
}
fn deduplicate_resources(
    spec: &mut oryn_config::ModuleSpec,
    shared: &mut HashMap<[u8; 32], Arc<[u8]>>,
) {
    if spec.resources.is_empty() {
        return;
    }
    let resources = Arc::make_mut(&mut spec.resources);
    for bytes in resources.values_mut() {
        let digest = resource_digest(bytes);
        if let Some(existing) = shared.get(&digest) {
            *bytes = Arc::clone(existing);
        } else {
            shared.insert(digest, Arc::clone(bytes));
        }
    }
}
fn validate_with(
    spec: &oryn_config::ModuleSpec,
    max_resources: usize,
    inspect_limits: oryn_http_inspect::InspectLimits,
) -> Result<oryn_http_inspect::Plan, String> {
    let ir = spec.inline.as_ref().ok_or("module has no valid source")?;
    if module_size(spec) > max_resources {
        return Err(format!(
            "module resource total exceeds {} MiB",
            max_resources / (1024 * 1024)
        ));
    }
    oryn_http_inspect::compile_module_with_limits(
        ir,
        &spec.arguments.iter().cloned().collect(),
        &spec.resources,
        &spec.policy_map,
        inspect_limits,
    )
    .map_err(|e| e.to_string())
}
#[cfg(test)]
fn validate(spec: &oryn_config::ModuleSpec) -> Result<oryn_http_inspect::Plan, String> {
    validate_with(spec, MAX_RESOURCES, Default::default())
}
fn save_validated_with(
    dir: &Path,
    spec: &oryn_config::ModuleSpec,
    max_resources: usize,
    inspect_limits: oryn_http_inspect::InspectLimits,
) -> Result<(), String> {
    use base64::Engine as _;
    validate_with(spec, max_resources, inspect_limits)?;
    let record = ValidatedModule {
        ir: (**spec.inline.as_ref().unwrap()).clone(),
        resources: spec
            .resources
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    base64::engine::general_purpose::STANDARD.encode(v),
                )
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
    if bytes.len() > MAX_SNAPSHOT {
        return Err("validated module exceeds cache limit".into());
    }
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let file = dir.join(snapshot_key(spec));
    let tmp = file.with_extension("tmp");
    std::fs::write(&tmp, bytes)
        .and_then(|_| std::fs::rename(&tmp, &file))
        .map_err(|e| e.to_string())?;
    trim_cache(dir, &file)?;
    Ok(())
}
#[cfg(test)]
fn save_validated(dir: &Path, spec: &oryn_config::ModuleSpec) -> Result<(), String> {
    save_validated_with(dir, spec, MAX_RESOURCES, Default::default())
}
fn restore_validated_with(
    dir: &Path,
    spec: &mut oryn_config::ModuleSpec,
    max_resources: usize,
    inspect_limits: oryn_http_inspect::InspectLimits,
) -> Result<(), String> {
    use base64::Engine as _;
    let bytes = read_bounded(&dir.join(snapshot_key(spec)), MAX_SNAPSHOT)?;
    let record: ValidatedModule = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let mut restored = spec.clone();
    restored.inline = Some(Arc::new(record.ir));
    restored.resources = Default::default();
    for (key, data) in record.resources {
        std::sync::Arc::make_mut(&mut restored.resources).insert(
            key,
            base64::engine::general_purpose::STANDARD
                .decode(data)
                .map_err(|e| e.to_string())?
                .into(),
        );
        if module_size(&restored) > max_resources {
            return Err("module cache exceeds resource limit".into());
        }
    }
    validate_with(&restored, max_resources, inspect_limits)?;
    *spec = restored;
    Ok(())
}
#[cfg(test)]
fn restore_validated(dir: &Path, spec: &mut oryn_config::ModuleSpec) -> Result<(), String> {
    restore_validated_with(dir, spec, MAX_RESOURCES, Default::default())
}
/// 只清理专属下载/已验证缓存目录，绝不删除用户导入的模块文件。
fn trim_cache(dir: &Path, keep: &Path) -> Result<(), String> {
    let mut files = std::fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .filter_map(|e| {
            let m = e.metadata().ok()?;
            m.is_file().then(|| {
                (
                    e.path(),
                    m.len(),
                    m.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                )
            })
        })
        .collect::<Vec<_>>();
    let mut total = files.iter().map(|v| v.1).sum::<u64>();
    files.sort_by_key(|v| v.2);
    for (path, n, _) in files {
        if total <= MAX_DISK_CACHE {
            break;
        }
        if path != keep {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.to_string()),
            }
            total = total.saturating_sub(n);
        }
    }
    Ok(())
}

/// 仅当前 prepare→apply 拥有；不进入 RuntimeConfig，也不跨线程缓存。
pub(crate) struct PreparedConfig {
    pub(crate) config: RuntimeConfig,
    pub(crate) plans: Vec<(usize, oryn_http_inspect::Plan)>,
    /// 在线准备时有远程模块或其依赖资源下载失败：保存离线禁用前的轻量模块规格，供有界退避重试。
    pub(crate) retry_modules: Option<Vec<oryn_config::ModuleSpec>>,
    /// 离线准备时有远程资源过期或尚无缓存，需要联网补一次。
    pub(crate) deferred: bool,
}

/// 单个模块内并发拉取外部资源的最大路数（控制移动扩展并发连接与内存峰值）。
const MAX_CONCURRENT_RESOURCE_FETCHES: usize = 4;
/// 远程模块或依赖资源短暂下载失败时的退避重试间隔（秒），最多 3 次。
const MODULE_RETRY_BACKOFF_SECS: [u64; 3] = [15, 45, 120];

fn lightweight_retry_specs(modules: &[oryn_config::ModuleSpec]) -> Vec<oryn_config::ModuleSpec> {
    modules
        .iter()
        .map(|m| {
            let mut copy = m.clone();
            if copy.url.is_some() {
                copy.inline = None;
                copy.resources = Default::default();
            }
            copy
        })
        .collect()
}

#[cfg(test)]
pub async fn prepare(ctx: &Rc<EngineCtx>, config: RuntimeConfig) -> RuntimeConfig {
    prepare_inner(ctx, config, false).await.config
}

pub(crate) async fn prepare_for_apply(ctx: &Rc<EngineCtx>, config: RuntimeConfig) -> PreparedConfig {
    prepare_inner_with(ctx, config, ctx.desktop_reload_compile(), &Fetch::online()).await
}

/// 启动用：只读磁盘缓存（过期也用），不联网，避免隧道在「连接中」停留到所有模块下载完。
/// 返回值为真表示有资源过期或缺失，启动后应调用 [`refresh_deferred`] 联网补齐。
pub(crate) async fn prepare_for_startup(ctx: &Rc<EngineCtx>, config: RuntimeConfig) -> (PreparedConfig, bool) {
    let mode = Fetch { offline: true, deferred: std::cell::Cell::new(false) };
    let prepared = prepare_inner_with(ctx, config, ctx.desktop_reload_compile(), &mode).await;
    let deferred = prepared.deferred;
    (prepared, deferred)
}

/// 启动后在后台联网准备模块并发布。`modules` 是离线准备之前的模块列表：
/// 离线时没有缓存的模块已被禁用，不能拿已发布的 base_config 去刷新。
/// 期间若有完整配置重载（`config_generation` 递增）则放弃；若仅发生了代理集合等
/// 局部更新（`PartialUpdate`），则把最新准备好的模块合并到当前 `base_config` 上发布。
pub(crate) fn refresh_deferred(ctx: &Rc<EngineCtx>, modules: Vec<oryn_config::ModuleSpec>) {
    if ctx.reload_compiling.get()
        || ctx.pending_reload.borrow().as_ref().is_some_and(|t| !t.is_finished())
    {
        return;
    }
    let state = ctx.state();
    let generation = ctx.config_generation.get();
    let c = ctx.clone();
    *ctx.pending_reload.borrow_mut() = Some(tokio::task::spawn_local(async move {
        let mut base = state.base_config.clone();
        base.modules = modules;
        let prepared = prepare_for_apply(&c, base).await;
        if c.config_generation.get() != generation {
            return;
        }
        if Rc::ptr_eq(&state, &c.state()) {
            c.apply_prepared(prepared);
        } else {
            let PreparedConfig {
                config: ready_cfg,
                plans,
                retry_modules,
                deferred,
            } = prepared;
            let mut merged = c.state().base_config.clone();
            merged.modules = ready_cfg.modules;
            merged.warnings.extend(ready_cfg.warnings);
            c.apply_prepared_partial(PreparedConfig {
                config: merged,
                plans,
                retry_modules,
                deferred,
            });
        }
        log::info!("modules refreshed after startup");
    }));
}

/// 资源获取方式。离线时过期缓存直接使用，没有缓存则返回 [`DEFERRED`]。
pub(crate) struct Fetch {
    offline: bool,
    deferred: std::cell::Cell<bool>,
}
impl Fetch {
    fn online() -> Self {
        Self { offline: false, deferred: std::cell::Cell::new(false) }
    }
}
const DEFERRED: &str = "not cached yet; downloading after startup";

#[cfg(test)]
async fn prepare_inner(ctx: &Rc<EngineCtx>, config: RuntimeConfig, retain: bool) -> PreparedConfig {
    prepare_inner_with(ctx, config, retain, &Fetch::online()).await
}

async fn prepare_inner_with(
    ctx: &Rc<EngineCtx>,
    mut config: RuntimeConfig,
    retain: bool,
    mode: &Fetch,
) -> PreparedConfig {
    let mut plans = Vec::new();
    let retry_specs = (!mode.offline).then(|| lightweight_retry_specs(&config.modules));
    let mut needs_retry = false;
    #[cfg(test)]
    let _lifecycle_probe = crate::reload_lifecycle_tests::PrepareProbe::new(&config);
    let limits = ctx.resource_limits();
    let max_resources = limits.max_module_resources;
    let inspect_limits = limits.inspect_limits();
    let mut shared_resources: HashMap<[u8; 32], Arc<[u8]>> = HashMap::new();
    let mut total = 0;
    let previous = ctx.state();
    let snapshots = ctx.data_dir().map(|d| d.join("modules/.validated"));
    // 执行堆内解析不了的大脚本在校验时编译为字节码，执行时直接读取。
    oryn_script::set_bytecode_cache_dir(ctx.data_dir().map(|d| d.join("modules/.bytecode")));
    for (index, spec) in config
        .modules
        .iter_mut()
        .enumerate()
        .filter(|(_, m)| m.enabled)
        .take(limits.max_modules)
    {
        // inline/缓存资源可能全程同步完成；入口让出也覆盖资源超限的 continue。
        tokio::task::yield_now().await;
        let mut candidate = spec.clone();
        let result =
            load_candidate(ctx, &mut candidate, mode, max_resources, inspect_limits).await;
        match result {
            Ok((plan, missing_resources)) => {
                // Extension 保持原瞬时生命周期，save_validated 再验证前先释放。
                let mut plan = if retain { Some(plan) } else { drop(plan); None };
                if missing_resources > 0 && !mode.offline {
                    needs_retry = true;
                    // 若本次更新有部分外部脚本/资源下载失败，优先保留本地已有的更完整已验证快照，
                    // 且绝不把缺资源的残缺版本写入 `.validated` 缓存污染后续启动。
                    let mut fallback = spec.clone();
                    let restored_complete = snapshots.as_ref().is_some_and(|dir| {
                        spec.url.is_some()
                            && restore_validated_with(dir, &mut fallback, max_resources, inspect_limits)
                                .is_ok()
                            && fallback.resources.len() > candidate.resources.len()
                    });
                    if restored_complete {
                        candidate = fallback;
                        plan = None;
                        config.warnings.push(format!(
                            "module {}: {missing_resources} resource(s) unavailable; previous complete module retained (retry scheduled)",
                            spec.url.as_deref().unwrap_or("inline")
                        ));
                    } else if let Some(old) = previous.config.modules.iter().find(|old| {
                        old.url.is_some()
                            && snapshot_key(old) == snapshot_key(spec)
                            && old.resources.len() > candidate.resources.len()
                            && validate_with(old, max_resources, inspect_limits).is_ok()
                    }) {
                        candidate.inline = old.inline.clone();
                        candidate.resources = old.resources.clone();
                        plan = None;
                        config.warnings.push(format!(
                            "module {}: {missing_resources} resource(s) unavailable; previous complete module retained (retry scheduled)",
                            spec.url.as_deref().unwrap_or("inline")
                        ));
                    }
                }
                let delta = incremental_module_size(&candidate, &shared_resources);
                if total + delta > max_resources {
                    spec.enabled = false;
                    spec.resources = Default::default();
                    spec.inline = None;
                    config.warnings.push(format!(
                        "module resource total exceeds {} MiB; module disabled",
                        max_resources / (1024 * 1024)
                    ));
                    continue;
                }
                // 离线启动读的就是缓存，且缺资源的不完整构建不写入 `.validated` 缓存。
                if spec.url.is_some() && !mode.offline && missing_resources == 0 {
                    if let Some(dir) = &snapshots {
                        if let Err(e) =
                            save_validated_with(dir, &candidate, max_resources, inspect_limits)
                        {
                            config.warnings.push(format!("module validated cache: {e}"));
                        }
                    }
                }
                *spec = candidate;
                if let Some(plan) = plan {
                    plans.push((index, plan));
                }
            }
            Err(e) => {
                if e != DEFERRED && spec.url.is_some() && !mode.offline {
                    needs_retry = true;
                }
                let restored = snapshots.as_ref().is_some_and(|dir| {
                    spec.url.is_some()
                        && restore_validated_with(dir, spec, max_resources, inspect_limits).is_ok()
                });
                if !restored {
                    let old = previous.config.modules.iter().find(|old| {
                        old.url.is_some()
                            && snapshot_key(old) == snapshot_key(spec)
                            && validate_with(old, max_resources, inspect_limits).is_ok()
                    });
                    if let Some(old) = old {
                        spec.inline = old.inline.clone();
                        spec.resources = old.resources.clone();
                    } else {
                        spec.enabled = false;
                    }
                }
                // 离线启动时尚无缓存：随后联网补齐，不当作失败告警。
                if e != DEFERRED {
                    config.warnings.push(format!(
                        "module {} update rejected: {e}; {}",
                        spec.url.as_deref().unwrap_or("inline"),
                        if spec.enabled {
                            "previous validated module retained"
                        } else {
                            "module disabled"
                        }
                    ));
                }
            }
        }
        if spec.enabled {
            let delta = incremental_module_size(spec, &shared_resources);
            if total + delta > max_resources {
                spec.enabled = false;
                config.warnings.push(format!(
                    "module resource total exceeds {} MiB; module disabled",
                    max_resources / (1024 * 1024)
                ));
            } else {
                deduplicate_resources(spec, &mut shared_resources);
                total += delta;
            }
        }
        if !spec.enabled {
            spec.resources = Default::default();
            spec.inline = None;
        }
    }
    PreparedConfig {
        config,
        plans,
        retry_modules: if needs_retry { retry_specs } else { None },
        deferred: mode.deferred.get(),
    }
}
async fn load_candidate(
    ctx: &Rc<EngineCtx>,
    spec: &mut oryn_config::ModuleSpec,
    mode: &Fetch,
    max_resources: usize,
    inspect_limits: oryn_http_inspect::InspectLimits,
) -> Result<(oryn_http_inspect::Plan, usize), String> {
    if let Some(source) = &spec.url {
        let bytes = resource(ctx, source, spec.update_interval, MAX_MODULE_BYTES, mode).await?;
        let text = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
        let format = spec.format.unwrap_or_else(|| {
            // 扩展名比内容判断可靠：只有 [Rule] 的 Loon 插件从内容上看不出方言。
            let path = source.split(['?', '#']).next().unwrap_or(source).to_ascii_lowercase();
            if path.ends_with(".sgmodule") {
                ModuleFormat::Surge
            } else if path.ends_with(".plugin") || path.ends_with(".lpx") || path.ends_with(".plx")
            {
                ModuleFormat::Loon
            } else if path.ends_with(".yaml") || path.ends_with(".yml") {
                ModuleFormat::Egern
            } else {
                oryn_module::detect_format(text)
            }
        });
        let bound =
            oryn_module::bind(text, format, &spec.arguments).map_err(|e| e.to_string())?;
        for w in &bound.warnings {
            log::warn!("module {source}: {w}");
        }
        let text = bound.text;
        spec.inline = Some(Arc::new(
            oryn_module::parse_named(&text, Some(format), source).map_err(|e| e.to_string())?,
        ));
    }
    let ir = spec.inline.as_ref().ok_or("module source unavailable")?;
    let refs = resource_references(ir);
    spec.resources = Default::default();
    let mut resolved_refs = Vec::with_capacity(refs.len());
    let source_base = spec.url.as_deref().unwrap_or("");
    for path in refs {
        let url = if path.starts_with("https://") {
            path.clone()
        } else if source_base.starts_with("https://") {
            url::Url::parse(source_base)
                .and_then(|u| u.join(&path))
                .map_err(|e| e.to_string())?
                .to_string()
        } else {
            Path::new(source_base)
                .parent()
                .unwrap_or(Path::new(""))
                .join(&path)
                .to_string_lossy()
                .into_owned()
        };
        resolved_refs.push((path, url));
    }
    let mut missing_resources = 0usize;
    if !mode.offline && resolved_refs.len() > 1 {
        let data_dir = ctx.data_dir().map(Path::to_path_buf);
        let routing = ctx.state().routing.clone();
        let dns = ctx.dns.clone();
        let interval = spec.update_interval;
        let mut iter = resolved_refs.into_iter();
        let mut set = tokio::task::JoinSet::new();
        let spawn_one = |set: &mut tokio::task::JoinSet<_>, path: String, url: String| {
            let data_dir = data_dir.clone();
            let routing = routing.clone();
            let dns = dns.clone();
            set.spawn(async move {
                let (res, _) = fetch_resource_with(
                    data_dir,
                    routing,
                    dns,
                    url,
                    interval,
                    MAX_MODULE_BYTES,
                    false,
                )
                .await;
                (path, res)
            });
        };
        for _ in 0..MAX_CONCURRENT_RESOURCE_FETCHES {
            if let Some((path, url)) = iter.next() {
                spawn_one(&mut set, path, url);
            }
        }
        while let Some(joined) = set.join_next().await {
            if let Some((path, url)) = iter.next() {
                spawn_one(&mut set, path, url);
            }
            let (path, res) = match joined {
                Ok(pair) => pair,
                Err(e) => {
                    missing_resources += 1;
                    log::warn!("module {}: resource task failed: {e}", spec.url.as_deref().unwrap_or("inline"));
                    continue;
                }
            };
            match res {
                Ok(data) => {
                    std::sync::Arc::make_mut(&mut spec.resources).insert(path, data.into());
                    if module_size(spec) > max_resources {
                        set.abort_all();
                        return Err(format!(
                            "module resource total exceeds {} MiB",
                            max_resources / (1024 * 1024)
                        ));
                    }
                }
                Err(e) => {
                    missing_resources += 1;
                    log::warn!(
                        "module {}: resource {path} unavailable: {e}",
                        spec.url.as_deref().unwrap_or("inline")
                    );
                }
            }
        }
    } else {
        for (path, url) in resolved_refs {
            // 单个资源取不到只让引用它的那一行在编译时被跳过（带告警），模块其余部分照常生效。
            let data = match resource(ctx, &url, spec.update_interval, MAX_MODULE_BYTES, mode).await
            {
                Ok(data) => data,
                // 离线时缺资源：整个模块改用已验证快照，而不是带缺口启用
                Err(e) if e == DEFERRED => return Err(e),
                Err(e) => {
                    missing_resources += 1;
                    log::warn!(
                        "module {}: resource {path} unavailable: {e}",
                        spec.url.as_deref().unwrap_or("inline")
                    );
                    continue;
                }
            };
            std::sync::Arc::make_mut(&mut spec.resources).insert(path, data.into());
            if module_size(spec) > max_resources {
                return Err(format!(
                    "module resource total exceeds {} MiB",
                    max_resources / (1024 * 1024)
                ));
            }
        }
    }
    let plan = validate_with(spec, max_resources, inspect_limits)?;
    Ok((plan, missing_resources))
}
/// `key=` 之后的值：以 `"` 或 `'` 开头时取到配对引号（可含逗号），否则取到逗号或空白。
fn option_value<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    // 兼容 `script-path=url` 与 `script-path = url`（等号前后允许空白），同时避免 `xdata=` 误匹配 `data=`。
    let name = key.trim_end_matches('=');
    let mut from = 0;
    while let Some(i) = s[from..].find(name) {
        let at = from + i;
        let after_name = at + name.len();
        from = after_name;
        if at > 0 && !s[..at].ends_with([',', ' ', '\t', '"', '\'']) {
            continue;
        }
        let after_ws = s[after_name..].trim_start_matches([' ', '\t']);
        let Some(rest) = after_ws.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        let value = match rest.chars().next() {
            Some(q @ ('"' | '\'')) => rest[1..].split_once(q).map(|(v, _)| v),
            _ => rest.split([',', ' ', '\t', '"', '\'']).next(),
        };
        return value.map(str::trim).filter(|v| !v.is_empty());
    }
    None
}
fn resource_references(m: &oryn_module::ModuleIR) -> Vec<String> {
    let mut out = std::collections::BTreeSet::new();
    let calls =
        regex::Regex::new(r#"(?:jq_file|script)\(\s*(?:"([^"]+)"|'([^']+)')"#).unwrap();
    // mock_file 的第一个参数是类型，第二个才是文件；两个参数的引号可以不同。
    let mocks = regex::Regex::new(
        r#"mock_file\(\s*(?:"[^"]*"|'[^']*')\s*,\s*(?:"([^"]+)"|'([^']+)')"#,
    )
    .unwrap();
    for r in &m.rewrites {
        let s = r.text.as_str();
        for c in calls.captures_iter(s).chain(mocks.captures_iter(s)) {
            if let Some(v) = c.get(1).or_else(|| c.get(2)) {
                out.insert(v.as_str().to_owned());
            }
        }
        for key in ["script-path=", "data-path=", "jq-path="] {
            if let Some(path) = option_value(s, key) {
                out.insert(path.into());
            }
        }
        // `[Map Local]` 省略 `data-type` 时默认按 `file` 加载 `data=` 指向的资源。
        let data_type = option_value(s, "data-type=");
        let file_data = if r.section == "map local" {
            data_type.is_none_or(|t| t.eq_ignore_ascii_case("file"))
        } else {
            data_type.is_some_and(|t| t.eq_ignore_ascii_case("file"))
        };
        if file_data {
            if let Some(path) = option_value(s, "data=") {
                out.insert(path.into());
            }
        }
    }
    for sc in &m.scripts {
        let s = sc.text.as_str();
        for c in calls.captures_iter(s).chain(mocks.captures_iter(s)) {
            if let Some(v) = c.get(1).or_else(|| c.get(2)) {
                out.insert(v.as_str().to_owned());
            }
        }
        for key in ["script-path=", "data-path=", "jq-path="] {
            if let Some(path) = option_value(s, key) {
                out.insert(path.into());
            }
        }
    }
    out.into_iter().take(128).collect()
}
async fn resource(
    ctx: &Rc<EngineCtx>,
    source: &str,
    interval: u64,
    max: usize,
    mode: &Fetch,
) -> Result<Vec<u8>, String> {
    let data_dir = ctx.data_dir().map(Path::to_path_buf);
    let routing = ctx.state().routing.clone();
    let dns = ctx.dns.clone();
    let (res, deferred) = fetch_resource_with(
        data_dir,
        routing,
        dns,
        source.to_owned(),
        interval,
        max,
        mode.offline,
    )
    .await;
    if deferred {
        mode.deferred.set(true);
    }
    res
}

async fn fetch_resource_with(
    data_dir: Option<std::path::PathBuf>,
    routing: Arc<oryn_dns::Routing>,
    dns: Arc<oryn_dns::DnsEngine>,
    source: String,
    interval: u64,
    max: usize,
    offline: bool,
) -> (Result<Vec<u8>, String>, bool) {
    let Some(base_dir) = data_dir else {
        return (Err("module cache directory unavailable".into()), false);
    };
    let dir = base_dir.join("modules");
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return (Err(e.to_string()), false);
    }
    let remote = source.starts_with("https://");
    #[cfg(test)]
    let remote = remote || crate::reload_lifecycle_tests::local_resource(&source);
    if !remote {
        if source.contains("://") {
            return (Err("module resources require HTTPS".into()), false);
        }
        let root = match dir.canonicalize() {
            Ok(p) => p,
            Err(e) => return (Err(e.to_string()), false),
        };
        let p = match root.join(&source).canonicalize() {
            Ok(p) => p,
            Err(e) => return (Err(e.to_string()), false),
        };
        if !p.starts_with(root) {
            return (Err("module file escapes resource directory".into()), false);
        }
        return (read_bounded(&p, max), false);
    }
    let dir = dir.join(".downloads");
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return (Err(e.to_string()), false);
    }
    let digest = format!("{:x}", Sha256::digest(source.as_bytes()));
    let file = dir.join(digest);
    let cached = read_bounded(&file, max).ok();
    let fresh = std::fs::metadata(&file)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|d| d.as_secs() < interval);
    if fresh {
        if let Some(data) = cached {
            return (Ok(data), false);
        }
    }
    if offline {
        return (cached.ok_or_else(|| DEFERRED.into()), true);
    }
    if let Err(e) = url::Url::parse(&source) {
        return (Err(e.to_string()), false);
    }
    let connector = ModuleConnector { routing, dns };
    let options = Options {
        max_body: max,
        timeout: Duration::from_secs(20),
        max_redirects: 8,
        ..Default::default()
    };
    let request = Request {
        method: "GET",
        url: &source,
        headers: &[("User-Agent", MODULE_USER_AGENT)],
        body: &[],
    };
    let out = match fetch(&connector, request, &options).await {
        Ok(r) if r.is_success() => {
            let tmp = file.with_extension("tmp");
            if let Err(e) = std::fs::write(&tmp, &r.body).and_then(|_| std::fs::rename(tmp, &file))
            {
                Err(e.to_string())
            } else if let Err(e) = trim_cache(&dir, &file) {
                Err(e)
            } else {
                Ok(r.body)
            }
        }
        Ok(r) => cached.ok_or_else(|| format!("resource HTTP status {}", r.status)),
        Err(e) => cached.ok_or_else(|| e.to_string()),
    };
    (out, false)
}

/// 模块与依赖资源下载连接器：每一跳（含 GitHub Releases 等跨主机重定向）按当前规则路由，
/// 命中 IP 规则前先解析域名，被拒绝时附带命中的规则与出站链便于定位。
struct ModuleConnector {
    routing: Arc<oryn_dns::Routing>,
    dns: Arc<oryn_dns::DnsEngine>,
}

#[async_trait::async_trait]
impl Connector for ModuleConnector {
    async fn connect(&self, host: &str, port: u16) -> std::io::Result<BoxStream> {
        let target = oryn_config::TargetAddr::from_host(host, port);
        let mut flow = FlowContext::new(
            0,
            Network::Tcp,
            "127.0.0.1:0".parse().unwrap(),
            std::net::SocketAddr::from(([0, 0, 0, 0], port)),
        );
        flow.set_domain(host.into(), DomainSource::Sniffed);
        if self.routing.router.needs_ip_resolution(&flow) {
            if let Ok(Ok(ips)) = tokio::time::timeout(
                Duration::from_secs(5),
                self.dns.resolve_direct_target(host),
            )
            .await
            {
                if let Some(ip) = ips.first() {
                    flow.destination.set_ip(*ip);
                }
            }
        }
        let route = self.routing.router.route(&flow);
        let rule_text = self.routing.router.rule_text(route.rule);
        let out = resolve(
            &self.routing.outbounds[route.outbound],
            &PickMeta {
                source: None,
                target: &target,
                network: Network::Tcp,
            },
        )
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                format!("module resource route rejected ({host}:{port}, {rule_text})"),
            )
        })?;
        if out.leaf.is_reject() {
            let chain = out.chain.join(" → ");
            log::warn!("module resource {host}:{port} rejected by rule ({rule_text} → {chain})");
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                format!("rejected by rule ({rule_text} → {chain})"),
            ));
        }
        out.leaf.connect_tcp(&target).await
    }
}
fn read_bounded(p: &Path, max: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(p)
        .map_err(|e| e.to_string())?
        .take((max + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > max {
        return Err("resource exceeds size limit".into());
    }
    Ok(bytes)
}

/// 定时更新使用 Weak 引用；旧 flow 仍持有配置时，由执行路径检查代际。
/// 若上次在线拉取有远程模块或依赖资源失败，优先按退避窗口（15s / 45s / 120s，最多 3 次）自动重试。
pub fn schedule(ctx: &Rc<EngineCtx>, state: &Rc<crate::context::RuntimeState>) {
    let attempt = ctx.module_retry_attempt.get() as usize;
    if attempt < MODULE_RETRY_BACKOFF_SECS.len() {
        if let Some(retry_specs) = ctx.module_retry_specs.borrow().clone() {
            let delay = MODULE_RETRY_BACKOFF_SECS[attempt];
            let weak = Rc::downgrade(ctx);
            let state_weak = Rc::downgrade(state);
            state.spawn(async move {
                tokio::time::sleep(Duration::from_secs(delay)).await;
                let (Some(ctx), Some(state)) = (weak.upgrade(), state_weak.upgrade()) else {
                    return;
                };
                if !Rc::ptr_eq(&state, &ctx.state()) {
                    return;
                }
                ctx.module_retry_attempt
                    .set(ctx.module_retry_attempt.get().saturating_add(1));
                log::info!(
                    "retrying failed/incomplete module download (attempt {}/{})",
                    ctx.module_retry_attempt.get(),
                    MODULE_RETRY_BACKOFF_SECS.len()
                );
                refresh_deferred(&ctx, retry_specs);
            });
            return;
        }
    }
    let Some(interval) = state
        .config
        .modules
        .iter()
        .filter(|s| s.enabled && s.url.as_ref().is_some_and(|u| u.starts_with("https://")))
        .map(|s| s.update_interval)
        .min()
    else {
        return;
    };
    let weak = Rc::downgrade(ctx);
    let state_weak = Rc::downgrade(state);
    state.spawn(async move {
        tokio::time::sleep(Duration::from_secs(interval.max(60))).await;
        let (Some(ctx), Some(state)) = (weak.upgrade(), state_weak.upgrade()) else {
            return;
        };
        refresh(&ctx, state);
    });
}

// timer 唤醒后的执行路径；与等待时间分开，便于定向验证代际切换。
pub(crate) fn refresh(ctx: &Rc<EngineCtx>, state: Rc<crate::context::RuntimeState>) {
    if !Rc::ptr_eq(&state, &ctx.state()) {
        return;
    }
    if ctx.reload_compiling.get() {
        ctx.reload_modules_dirty.set(true);
        return;
    }
    if ctx
        .pending_reload
        .borrow()
        .as_ref()
        .is_some_and(|t| !t.is_finished())
    {
        return;
    }
    let base = state.base_config.clone();
    let generation = ctx.config_generation.get();
    let c = ctx.clone();
    *ctx.pending_reload.borrow_mut() = Some(tokio::task::spawn_local(async move {
        let prepared = prepare_for_apply(&c, base).await;
        // prepare 的下载 await 期间若有完整重载，不能用旧 base_config 覆盖。
        if c.config_generation.get() != generation {
            return;
        }
        if Rc::ptr_eq(&state, &c.state()) {
            c.apply_prepared(prepared);
        } else {
            let PreparedConfig {
                config: ready_cfg,
                plans,
                retry_modules,
                deferred,
            } = prepared;
            let mut merged = c.state().base_config.clone();
            merged.modules = ready_cfg.modules;
            merged.warnings.extend(ready_cfg.warnings);
            c.apply_prepared_partial(PreparedConfig {
                config: merged,
                plans,
                retry_modules,
                deferred,
            });
        }
    }));
}

fn runtime_language() -> String {
    let raw = std::env::var("LC_ALL")
        .or_else(|_| std::env::var("LANG"))
        .unwrap_or_default();
    let tag = raw.split('.').next().unwrap_or("").trim();
    if tag.is_empty() || tag.eq_ignore_ascii_case("C") || tag.eq_ignore_ascii_case("POSIX") {
        return "en".into();
    }
    let normalized = tag.replace('_', "-");
    match normalized.to_ascii_lowercase().as_str() {
        "zh-cn" | "zh-sg" | "zh-hans" => "zh-Hans".into(),
        "zh-tw" | "zh-hk" | "zh-mo" | "zh-hant" => "zh-Hant".into(),
        _ => normalized,
    }
}

/// 模块的 `#!system` / `#!system_version` / `#!requirement` 是否满足；不满足时给出原因，
/// 满足但含未知 `#!requirement` 变量时返回降级告警。
pub fn allowed(
    ir: &oryn_module::ModuleIR,
    system_version: &str,
) -> Result<Vec<String>, String> {
    if let Some(s) = ir.meta.system.as_deref().filter(|s| !s.is_empty()) {
        if !s.split(',').any(|v| {
            let v = v.trim().to_ascii_lowercase();
            matches!(v.as_str(), "ios" | "ipados")
                || (cfg!(target_os = "macos") && matches!(v.as_str(), "mac" | "macos"))
        }) {
            return Err(format!("requires system {s}"));
        }
    }
    let version = |s: &str| {
        let p = s
            .split('.')
            .map(|s| s.parse::<u32>().unwrap_or(0))
            .take(3)
            .collect::<Vec<_>>();
        (
            p.first().copied().unwrap_or(0),
            p.get(1).copied().unwrap_or(0),
            p.get(2).copied().unwrap_or(0),
        )
    };
    if let Some(s) = ir.meta.system_version.as_deref().filter(|s| !s.is_empty()) {
        if version(system_version) < version(s) {
            return Err(format!("requires system version {s} or later"));
        }
    }
    let env = std::collections::BTreeMap::from([
        ("SYSTEM".into(), "iOS".into()),
        ("SYSTEM_VERSION".into(), system_version.into()),
        // 兼容 Surge 5（`CORE_VERSION>=20/22`）与 Surge 6（`CORE_VERSION>=6008000/6012000`）模块语法。
        ("CORE_VERSION".into(), "6020000".into()),
        ("DEVICE_MODEL".into(), "iPhone".into()),
        ("LANGUAGE".into(), runtime_language()),
    ]);
    match ir.meta.core_requirement.as_deref() {
        None => Ok(Vec::new()),
        Some(r) => match oryn_module::requirements::evaluate(r, &env) {
            Ok(true) => Ok(Vec::new()),
            Ok(false) => Err(format!("requirement `{r}` not satisfied")),
            Err(e) if e.0.starts_with("unknown requirement variable") => Ok(vec![format!(
                "requirement `{r}` references unknown variable ({e}); allowing module"
            )]),
            Err(e) => Err(format!("requirement `{r}` invalid: {e}")),
        },
    }
}

#[cfg(test)]
mod reference_tests {
    #[test]
    fn option_values_handle_quotes() {
        use super::option_value;
        assert_eq!(option_value("a=1, data='f,1.json', x", "data="), Some("f,1.json"));
        assert_eq!(option_value("script-path=\"https://a/b,c.js\", tag=x", "script-path="), Some("https://a/b,c.js"));
        assert_eq!(option_value("xdata=1,data=f.txt", "data="), Some("f.txt"));
        assert_eq!(option_value("script-path=a.js", "data-path="), None);
        assert_eq!(option_value("script-path = https://a.test/x.js, tag=t", "script-path="), Some("https://a.test/x.js"));
        assert_eq!(
            option_value(r#"response.json.jq("jq-path=https://a.test/f.jq")"#, "jq-path="),
            Some("https://a.test/f.jq")
        );
    }

    #[test]
    fn resource_references_extracts_jq_path_and_implicit_map_local_file() {
        let ir = oryn_module::parse(
            "[Rewrite]\nresponse if ${url} ~= /a/ then response.json.jq(\"jq-path=https://a.test/a.jq\")\n[Map Local]\n^https://b\\.test/ data=\"https://b.test/mock.json\"\n",
            Some(oryn_module::ModuleFormat::Loon),
        )
        .unwrap();
        let refs = super::resource_references(&ir);
        assert!(refs.iter().any(|r| r == "https://a.test/a.jq"), "{refs:?}");
        assert!(refs.iter().any(|r| r == "https://b.test/mock.json"), "{refs:?}");

        let egern = oryn_module::parse(
            "name: EgernMapLocal\nmap_locals:\n  - match: ^https://c\\.test/$\n    to: https://c.test/home.html\n    status_code: 200\n",
            Some(oryn_module::ModuleFormat::Egern),
        )
        .unwrap();
        let egern_refs = super::resource_references(&egern);
        assert!(
            egern_refs.iter().any(|r| r == "https://c.test/home.html"),
            "{egern_refs:?}"
        );
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validated_bundle_survives_bad_update_and_restart() {
        let dir = std::env::temp_dir().join(format!("oryn-module-cache-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut spec = oryn_config::parse_config("modules:\n  - url: fixture.sgmodule\n")
            .unwrap()
            .modules
            .remove(0);
        spec.inline = Some(Arc::new(oryn_module::parse("[Script]\nfixture = type=http-response, pattern=^https://fixture.test, script-path=script.js, requires-body=true", Some(ModuleFormat::Surge)).unwrap()));
        std::sync::Arc::make_mut(&mut spec.resources)
            .insert("script.js".into(), b"$done({body:'ok'});".as_slice().into());
        save_validated(&dir, &spec).unwrap();
        let mut bad = spec.clone();
        std::sync::Arc::make_mut(&mut bad.resources)
            .insert("script.js".into(), b"function {".as_slice().into());
        assert!(save_validated(&dir, &bad).is_err());
        bad.inline = None;
        bad.resources = Default::default();
        restore_validated(&dir, &mut bad).unwrap();
        assert_eq!(bad.inline, spec.inline);
        assert_eq!(bad.resources, spec.resources);
        bad.arguments.push(("changed".into(), "true".into()));
        assert!(restore_validated(&dir, &mut bad).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn requirement_supports_device_model_language_and_warns_on_unknown() {
        let ir = oryn_module::parse("#!requirement = DEVICE_MODEL = iPhone && LANGUAGE != xx\n", Some(ModuleFormat::Surge)).unwrap();
        assert_eq!(allowed(&ir, "17.0").unwrap(), Vec::<String>::new());

        let unknown = oryn_module::parse("#!requirement = FUTURE_CAP >= 1\n", Some(ModuleFormat::Surge)).unwrap();
        let warnings = allowed(&unknown, "17.0").unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("FUTURE_CAP"));

        // Surge 6 CORE_VERSION>=6008000 / 6012000 需求应放行
        let surge6 = oryn_module::parse("#!requirement = CORE_VERSION>=6012000\n", Some(ModuleFormat::Surge)).unwrap();
        assert_eq!(allowed(&surge6, "17.0").unwrap(), Vec::<String>::new());
    }

    #[test]
    fn partial_resource_failure_preserves_complete_cache_and_marks_retry() {
        let _lock = crate::udp::performance_survey::STACK_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!("oryn-module-partial-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let validated_dir = dir.join("modules/.validated");
        std::fs::create_dir_all(&validated_dir).unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
                let mut config = oryn_config::parse_config(
                    "rules: ['MATCH,REJECT']\nmodules:\n  - url: https://127.0.0.1:1/mod.sgmodule\n",
                )
                .unwrap();
                let mut complete = config.modules[0].clone();
                complete.inline = Some(Arc::new(
                    oryn_module::parse(
                        "[Script]\ns1 = type=http-response, pattern=^https://a\\.test/, script-path=https://127.0.0.1:1/a.js, requires-body=1\n\
                         s2 = type=http-response, pattern=^https://b\\.test/, script-path=https://127.0.0.1:1/b.js, requires-body=1\n",
                        Some(ModuleFormat::Surge),
                    )
                    .unwrap(),
                ));
                {
                    let res = Arc::make_mut(&mut complete.resources);
                    res.insert("https://127.0.0.1:1/a.js".into(), b"$done({});".as_slice().into());
                    res.insert("https://127.0.0.1:1/b.js".into(), b"$done({});".as_slice().into());
                }
                save_validated(&validated_dir, &complete).unwrap();

                // 把模块正文和其中一个资源写入新鲜下载缓存，但第二个资源故意缺失（走 REJECT 立即失败）
                let dl = dir.join("modules/.downloads");
                std::fs::create_dir_all(&dl).unwrap();
                let write_dl = |url: &str, body: &[u8]| {
                    let digest = format!("{:x}", Sha256::digest(url.as_bytes()));
                    std::fs::write(dl.join(digest), body).unwrap();
                };
                write_dl(
                    "https://127.0.0.1:1/mod.sgmodule",
                    b"[Script]\ns1 = type=http-response, pattern=^https://a\\.test/, script-path=https://127.0.0.1:1/a.js, requires-body=1\n\
                      s2 = type=http-response, pattern=^https://b\\.test/, script-path=https://127.0.0.1:1/b.js, requires-body=1\n",
                );
                write_dl("https://127.0.0.1:1/a.js", b"$done({});");

                let opts = crate::options::EngineOptions {
                    data_dir: Some(dir.clone()),
                    ..Default::default()
                };
                config.dns.public_ip_url = None;
                config.geoip.auto_update = false;
                config.geoip.asn_url = None;
                let ctx = EngineCtx::new(
                    oryn_netstack::LwipStack::new(1500).unwrap(),
                    config.clone(),
                    opts,
                    Arc::new(crate::stats::Stats::default()),
                );

                let prepared = prepare_for_apply(&ctx, config).await;
                assert!(
                    prepared.retry_modules.is_some(),
                    "missing resource must schedule bounded retry"
                );
                // 之前完整的 2 个资源版本必须被保留，不被缺资源的 1 资源残缺构建覆盖
                assert_eq!(prepared.config.modules[0].resources.len(), 2);
                let mut restored = prepared.config.modules[0].clone();
                restored.inline = None;
                restored.resources = Default::default();
                restore_validated(&validated_dir, &mut restored).unwrap();
                assert_eq!(restored.resources.len(), 2);
            }));
        let _ = std::fs::remove_dir_all(dir);
    }
}
