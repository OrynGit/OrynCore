//! Oryn Core：把 Netstack、DNS、Router、Outbound 组装成一个 Engine。
//!
//! 数据路径：`packet → Netstack → Flow → 嗅探 → Router → 策略组 → Outbound → relay`。

pub mod alloc;
#[cfg(all(test, feature = "inspection"))]
mod hot_reload_tests;
#[cfg(test)]
mod reload_lifecycle_tests;
mod cache_compare;
#[cfg(test)]
mod connection_servers_tests;
mod admission;
mod android_package;
mod context;
mod download;
mod engine;
mod events;
mod geo;
mod health;
#[cfg(feature = "inspection")]
mod http;
#[cfg(not(feature = "inspection"))]
mod http {
    pub fn body_budget_pages(bytes: usize) -> usize {
        (bytes / 4096).max(1)
    }
}
#[cfg(any(test, feature = "perf-debug"))]
mod ingest_selftest;
mod iperf;
mod local_ipv6;
mod local_proxy;
pub mod logging;
#[cfg(feature = "inspection")]
mod modules;
#[cfg(not(feature = "inspection"))]
mod modules {
    use std::rc::Rc;

    use oryn_config::{ModuleSpec, RuntimeConfig};

    use crate::context::{EngineCtx, RuntimeState};

    pub(crate) struct PreparedConfig {
        config: RuntimeConfig,
    }

    impl PreparedConfig {
        pub(crate) fn into_parts(self) -> RuntimeConfig {
            self.config
        }
    }

    pub(crate) async fn prepare_for_apply(
        _ctx: &Rc<EngineCtx>,
        config: RuntimeConfig,
    ) -> PreparedConfig {
        PreparedConfig { config }
    }

    pub(crate) async fn prepare_for_startup(
        _ctx: &Rc<EngineCtx>,
        config: RuntimeConfig,
    ) -> (PreparedConfig, bool) {
        (PreparedConfig { config }, false)
    }

    pub(crate) fn refresh_deferred(_ctx: &Rc<EngineCtx>, _modules: Vec<ModuleSpec>) {}

    pub(crate) fn refresh(_ctx: &Rc<EngineCtx>, _state: Rc<RuntimeState>) {}

    pub(crate) fn schedule(_ctx: &Rc<EngineCtx>, _state: &Rc<RuntimeState>) {}
}
mod offload;
mod network_test;
mod options;
mod perf;
mod providers;
mod proxy_providers;
mod public_ip;
mod relay;
#[cfg(feature = "inspection")]
mod scripts;
#[cfg(not(feature = "inspection"))]
mod scripts {
    use std::path::Path;
    use std::rc::Rc;
    use std::sync::Arc;

    pub struct ScriptHost;

    impl ScriptHost {
        pub fn new(_dir: Option<&Path>) -> Self {
            Self
        }

        pub fn new_with_pools(
            _dir: Option<&Path>,
            _http_workers: usize,
            _bg_workers: usize,
            _max_heap: usize,
            _bg_max_heap: usize,
            _max_body: usize,
            _max_scripts: usize,
        ) -> Self {
            Self
        }

        pub fn set_network(
            &self,
            _routing: Arc<oryn_dns::Routing>,
            _dns: Arc<oryn_dns::DnsEngine>,
        ) {
        }

        pub fn clear_runtime_warnings(&self) {}

        pub fn runtime_warnings(&self) -> Vec<String> {
            Vec::new()
        }

        pub fn runtime_warning_count(&self) -> usize {
            0
        }

        pub fn cancel(&self) {}

        pub fn flush_store(&self) {}
    }

    pub fn event(_state: &Rc<crate::context::RuntimeState>, _kind: &str) {}

    pub fn schedule(_state: &Rc<crate::context::RuntimeState>) {}
}
mod selftest;
mod sniff;
#[cfg(any(test, feature = "perf-debug"))]
mod synthetic;
mod stats;
mod tcp_flow;
mod utun_runtime;
#[cfg_attr(not(target_vendor = "apple"), allow(dead_code))]
mod utun_threads;
mod udp;
pub mod virtual_interface;

pub use engine::{
    run_command, run_command_json, Engine, EngineError, EngineHandle, OutputSink,
    INPUT_MAX_BATCH_BYTES, INPUT_MAX_BATCH_PACKETS, INPUT_MAX_PACKET_BYTES,
};
pub use options::{EngineOptions, NetworkOptions, ResourceProfile};

#[cfg(test)]
mod resource_profile_tests;

/// Core 版本号。
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Core 编译版本号（格式为 `YYYYMMDD-<git短哈希>[-dirty]`）。
pub const BUILD_VERSION: &str = env!("ORYN_BUILD_VERSION");

/// Core 编译版本号（含结尾 `\0`，供 C ABI 零分配返回）。
pub const BUILD_VERSION_BYTES: &[u8] = concat!(env!("ORYN_BUILD_VERSION"), "\0").as_bytes();
