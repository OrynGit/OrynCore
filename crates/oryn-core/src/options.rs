//! 创建 Engine 时由 PacketTunnel 传入的运行参数（JSON）。与配置文件无关的内容都在这里。

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use oryn_config::Mode;
use oryn_dns::{NetworkInfo, NetworkKind};
use serde::Deserialize;

/// 创建时固定的资源政策；桌面额度只能由 macOS 宿主或 Linux 桌面核心 `oryn` 显式选择。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceProfile {
    #[serde(rename = "constrained")]
    Constrained,
    #[cfg(any(target_os = "ios", target_os = "android"))]
    #[serde(rename = "mobile_plus")]
    MobilePlus,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[serde(rename = "desktop_high")]
    DesktopHigh,
}

// The default is intentionally platform-specific: iOS uses MobilePlus while macOS
// must remain constrained unless the host explicitly selects desktop_high.
#[allow(clippy::derivable_impls)]
impl Default for ResourceProfile {
    fn default() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::Constrained
        }
        #[cfg(any(target_os = "ios", target_os = "android"))]
        {
            Self::MobilePlus
        }
        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "android")))]
        {
            Self::Constrained
        }
    }
}

#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(feature = "inspection"), allow(dead_code))]
pub(crate) struct ResourceLimits {
    pub active: Option<usize>,
    pub establishing: usize,
    /// establishing 的初始软上限（不超过 `establishing`，可由 `admission_tune` 调整）。
    pub establishing_soft: usize,
    pub dns: usize,
    pub http_connections: Option<usize>,
    pub http_transactions: Option<usize>,
    pub http_upstream_establish: usize,
    pub udp_sessions: usize,
    /// HTTP 并发正文缓冲总预算（字节，按 4 KiB 页计费）。
    pub http_body_budget: usize,
    /// 单个 HTTP 正文上限（字节）。
    pub http_max_body: usize,
    /// 单个 QuickJS HTTP 脚本运行时堆上限（字节）。
    pub script_heap_limit: usize,
    /// 单个 QuickJS 后台（cron/event）脚本运行时堆上限（字节）。
    pub script_bg_heap_limit: usize,
    /// HTTP（http-request/http-response）脚本并发 worker 数。
    pub script_http_workers: usize,
    /// 后台（cron/event）脚本并发 worker 数，与 HTTP 池隔离避免慢 `$httpClient` 阻塞前台请求。
    pub script_bg_workers: usize,
    /// 允许启用的模块上限。
    pub max_modules: usize,
    /// 编译后允许启用的脚本规则上限。
    pub max_scripts: usize,
    /// 已启用模块资源去重后的总大小上限（字节）。
    pub max_module_resources: usize,
    /// 全部 WG / Tailscale 出站隧道内 TCP 缓冲的合计上限（Oryn_dev/docs/oryncore/plans/plan-wg-worker-and-global-budget.md）。
    pub wg_buffer_budget: usize,
    /// WG 引擎工作线程数。
    pub wg_workers: usize,
    /// 单个 Mieru 节点同时活跃的会话上限（官方实现无上限；每会话净内存 ~0.1 MB，
    /// 档位只按引擎准入额度对齐，见 issue #5）。
    pub mieru_sessions: usize,
}

impl ResourceLimits {
    #[cfg(feature = "inspection")]
    pub(crate) fn inspect_limits(self) -> oryn_http_inspect::InspectLimits {
        oryn_http_inspect::InspectLimits {
            max_body: self.http_max_body,
            ..oryn_http_inspect::InspectLimits::default()
        }
    }
}

impl ResourceProfile {
    pub(crate) fn limits(self) -> ResourceLimits {
        let (active, establishing, http, udp_sessions) = match self {
            // Constrained 是 macOS/Linux 桌面的默认档：浏览器一次页面加载就有几十条并发
            // 握手，establishing=8 会让后续握手集体排队（issue #7）。实测每连接净内存
            // ~0.1–0.2 MB（#5 取证），active 64→256 的最坏内存增量 ~40 MB，桌面可承受。
            Self::Constrained => (Some(256), 32, Some(128), 1024),
            #[cfg(any(target_os = "ios", target_os = "android"))]
            Self::MobilePlus => (Some(640), 128, Some(512), 1024),
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            Self::DesktopHigh => (None, 128, None, 4096),
        };
        ResourceLimits {
            active,
            establishing,
            establishing_soft: match self {
                #[cfg(any(target_os = "ios", target_os = "android"))]
                Self::MobilePlus => 64,
                _ => establishing,
            },
            dns: 8,
            http_connections: http,
            http_transactions: http,
            http_upstream_establish: match self {
                #[cfg(any(target_os = "ios", target_os = "android"))]
                Self::MobilePlus => 32,
                _ => establishing,
            },
            udp_sessions,
            http_body_budget: match self {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::DesktopHigh => 24 << 20,
                _ => 6 << 20,
            },
            http_max_body: match self {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::DesktopHigh => 8 << 20,
                _ => 4 << 20,
            },
            script_heap_limit: match self {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::DesktopHigh => 32 << 20,
                _ => 16 << 20,
            },
            script_bg_heap_limit: match self {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::DesktopHigh => 16 << 20,
                _ => 8 << 20,
            },
            script_http_workers: match self {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::DesktopHigh => 4,
                _ => 1,
            },
            script_bg_workers: match self {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::DesktopHigh => 2,
                _ => 1,
            },
            max_modules: match self {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::DesktopHigh => 256,
                _ => 128,
            },
            max_scripts: match self {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::DesktopHigh => 512,
                _ => 256,
            },
            max_module_resources: match self {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::DesktopHigh => 64 << 20,
                _ => 16 << 20,
            },
            wg_buffer_budget: match self {
                Self::Constrained => 4 << 20,
                #[cfg(any(target_os = "ios", target_os = "android"))]
                Self::MobilePlus => 6 << 20,
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::DesktopHigh => 64 << 20,
            },
            wg_workers: match self {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::DesktopHigh => {
                    std::thread::available_parallelism().map_or(1, |n| (n.get() / 2).clamp(1, 4))
                }
                _ => 1,
            },
            // Constrained 与引擎 active=Some(64) 对齐：会话提到 64 以上才不会被引擎准入挡住。
            mieru_sessions: match self {
                Self::Constrained => 64,
                #[cfg(any(target_os = "ios", target_os = "android"))]
                Self::MobilePlus => 256,
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::DesktopHigh => 512,
            },
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct EngineOptions {
    pub resource_profile: ResourceProfile,
    /// 规则集、GEOIP 数据库等的缓存目录；为空时不缓存到磁盘。
    pub data_dir: Option<PathBuf>,
    pub inspection_config: Option<String>,
    pub maxmind: Option<MaxMindOptions>,
    pub system_version: String,
    /// 隧道内 DNS 服务器地址（与 NEDNSSettings 一致）。
    pub dns_address: Ipv4Addr,
    pub mtu: u16,
    /// select 策略组的已保存选择。
    pub selections: HashMap<String, String>,
    /// 界面上选择的模式，覆盖配置文件中的 `mode`。
    pub mode: Option<String>,
    pub network: NetworkOptions,
    /// 本机设置覆盖策略组健康检查的代理测试地址。
    pub proxy_test_url: Option<String>,
    /// 由 App 保存的直连 / UDP 测试地址，供后续诊断命令使用。
    pub direct_test_url: Option<String>,
    pub udp_test_url: Option<String>,
    pub close_connections_on_policy_switch: bool,
    /// QUIC 全局策略：`default`、`always` 或 `never`。
    pub block_quic: String,
    /// 本机应用目标的 IPv6 设置，不控制代理节点连接。
    pub ipv6_support: bool,
    pub prefer_ipv6: bool,
    /// 所有节点域名的本地解析偏好，与应用目标设置独立。
    pub proxy_prefer_ipv6: bool,
    pub real_ip_domains: Vec<String>,
    pub local_proxy: LocalProxyOptions,
    pub virtual_interface: crate::virtual_interface::VirtualInterfaceOptions,
    /// App 开启诊断日志时指定的级别，覆盖配置文件里的 `log-level`。
    pub log_level: Option<String>,
    /// 桌面核心 `tun.dns-hijack`（mihomo 写法，如 `any:53`）：命中的流量交给内置 DNS。
    /// App 宿主不传。
    pub dns_hijack: Vec<String>,
    #[serde(skip)]
    pub(crate) dns_hijack_compiled: Vec<oryn_config::desktop::DnsHijack>,
}

impl Default for EngineOptions {
    fn default() -> Self {
        EngineOptions {
            resource_profile: ResourceProfile::default(),
            data_dir: None,
            inspection_config: None,
            maxmind: None,
            system_version: "16.0".into(),
            dns_address: Ipv4Addr::new(198, 18, 0, 2),
            mtu: 1500,
            selections: HashMap::new(),
            mode: None,
            network: NetworkOptions::default(),
            proxy_test_url: None,
            direct_test_url: None,
            udp_test_url: None,
            close_connections_on_policy_switch: true,
            block_quic: "default".into(),
            ipv6_support: true,
            prefer_ipv6: false,
            proxy_prefer_ipv6: false,
            real_ip_domains: Vec::new(),
            local_proxy: LocalProxyOptions::default(),
            virtual_interface: Default::default(),
            log_level: None,
            dns_hijack: Vec::new(),
            dns_hijack_compiled: Vec::new(),
        }
    }
}

impl EngineOptions {
    pub fn parse(json: &[u8]) -> Result<EngineOptions, String> {
        if json.iter().all(u8::is_ascii_whitespace) {
            return Ok(EngineOptions::default());
        }
        let mut options: Self =
            serde_json::from_slice(json).map_err(|e| format!("invalid engine options: {e}"))?;
        if let Some(maxmind) = &options.maxmind {
            maxmind.validate()?;
        }
        options.real_ip_domains = oryn_dns::normalize_real_ip_domains(&options.real_ip_domains)?;
        if options.dns_hijack.len() > 256 {
            return Err("invalid engine options: more than 256 dns_hijack entries".into());
        }
        options.dns_hijack_compiled = options
            .dns_hijack
            .iter()
            .map(|h| oryn_config::desktop::parse_dns_hijack(h))
            .collect::<Result<_, _>>()?;
        Ok(options)
    }

    pub fn dns_hijack(&self) -> &[oryn_config::desktop::DnsHijack] {
        &self.dns_hijack_compiled
    }

    pub fn mode(&self) -> Option<Mode> {
        self.mode.as_deref().and_then(Mode::parse)
    }
}

/// App 的全局数据库设置，覆盖订阅，统一每周更新。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MaxMindOptions {
    pub geoip_db_url: String,
    pub asn_db_url: String,
}

impl MaxMindOptions {
    pub fn validate(&self) -> Result<(), String> {
        for value in [&self.geoip_db_url, &self.asn_db_url] {
            if value.len() > 4096 || value.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err("invalid MaxMind database URL".into());
            }
            let parsed = url::Url::parse(value).map_err(|_| "invalid MaxMind database URL")?;
            if !matches!(parsed.scheme(), "http" | "https")
                || parsed.host_str().is_none()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.fragment().is_some()
                || parsed.port() == Some(0)
            {
                return Err("invalid MaxMind database URL".into());
            }
            oryn_http::Url::parse(value).map_err(|_| "invalid MaxMind database URL")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct LocalProxyOptions {
    pub enabled: bool,
    pub http_port: u16,
    pub socks_port: u16,
    pub allow_external: bool,
}

impl Default for LocalProxyOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            http_port: 3080,
            socks_port: 3090,
            allow_external: false,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct NetworkOptions {
    /// `wifi` / `cellular` / `wired` / `other`
    pub kind: Option<String>,
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    /// 蜂窝无线制式，如 `LTE`、`NR`。
    pub radio: Option<String>,
    /// 物理网络是否支持 IPv6；旧版 App 不传时为未知。
    pub ipv6: Option<bool>,
    /// 出站套接字绑定的物理接口名（macOS TUN 模式，如 `en0`）；不传时不绑定。
    pub interface: Option<String>,
}

impl NetworkOptions {
    /// 应用出站绑定接口。只有平台层传了接口名才改动，iOS 与系统代理模式保持不绑定。
    pub fn apply_interface(&self) {
        if let Some(name) = &self.interface {
            let index = oryn_udp::iface::set_bound_interface(Some(name));
            if index == 0 {
                log::warn!("outbound interface {name} not found; sockets are not bound");
            } else {
                log::info!("outbound sockets bound to {name} (index {index})");
            }
        }
    }

    pub fn to_info(&self) -> NetworkInfo {
        let kind = match self.kind.as_deref().map(str::to_ascii_lowercase).as_deref() {
            Some("wifi") => NetworkKind::Wifi,
            Some("cellular") => NetworkKind::Cellular,
            Some("wired") => NetworkKind::Wired,
            Some("other") => NetworkKind::Other,
            _ => NetworkKind::Unknown,
        };
        NetworkInfo {
            kind,
            ssid: self.ssid.clone().filter(|s| !s.is_empty()),
            bssid: self
                .bssid
                .clone()
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase()),
            radio: self.radio.clone().filter(|s| !s.is_empty()),
            ipv6: self.ipv6,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_options() {
        let o = EngineOptions::parse(b"").unwrap();
        assert_eq!(o.mtu, 1500);
        let o = EngineOptions::parse(
            br#"{"data_dir":"/tmp/x","selections":{"Proxy":"Tokyo"},"mode":"global","network":{"kind":"cellular","radio":"NR","ipv6":false}}"#,
        )
        .unwrap();
        assert_eq!(o.selections["Proxy"], "Tokyo");
        assert_eq!(o.mode(), Some(Mode::Global));
        let info = o.network.to_info();
        assert_eq!(
            (info.kind, info.radio.as_deref()),
            (NetworkKind::Cellular, Some("NR"))
        );
        assert_eq!(info.ipv6, Some(false));
        assert!(EngineOptions::parse(b"{bad").is_err());
        let o = EngineOptions::parse(br#"{"dns_hijack":["any:53","tcp://1.1.1.1:5353"]}"#).unwrap();
        assert_eq!(o.dns_hijack().len(), 2);
        assert!(EngineOptions::parse(br#"{"dns_hijack":["quic://any:53"]}"#).is_err());
    }
}
