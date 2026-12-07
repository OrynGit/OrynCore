//! 桌面独立核心 `oryn` 的平台宿主层。
//!
//! 负责 TUN 创建、地址 / 路由设置与还原、默认接口监测；只被 `oryn-cli` 依赖，数据面 crate
//! 不依赖它。Packet 的读写仍在 `oryn-netstack` / `oryn-core` 的包 I/O 后端里。
//! 方案见 Oryn_dev/docs/oryncore/plans/plan-desktop-tun-bare-core.md。
//!
//! 已实现 Linux（第 2 期）与 macOS（第 3 期）；其他平台返回「不支持」。

use std::io;

use oryn_config::desktop::DesktopSettings;

pub mod nlmsg;
pub mod pfroute;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod posix {
    use std::ffi::{CStr, CString};
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread::JoinHandle;

    use oryn_config::IpCidr;

    pub(crate) fn if_index(name: &str) -> io::Result<u32> {
        let c = CString::new(name).map_err(|_| io::Error::other("invalid interface name"))?;
        // SAFETY: c 是有效 C 字符串。
        match unsafe { libc::if_nametoindex(c.as_ptr()) } {
            0 => Err(io::Error::last_os_error()),
            i => Ok(i),
        }
    }

    pub(crate) fn if_name(index: u32) -> String {
        let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
        // SAFETY: 缓冲区长度为 IF_NAMESIZE。
        if unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) }.is_null() {
            return format!("#{index}");
        }
        // SAFETY: 成功时写入以 NUL 结尾的名字。
        unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    }

    pub(crate) fn list<'a>(items: impl Iterator<Item = &'a IpCidr>) -> String {
        items.map(ToString::to_string).collect::<Vec<_>>().join(", ")
    }

    pub(crate) fn apply_default(
        exclude: Option<u32>,
        current: u32,
        detect: fn(Option<u32>) -> io::Result<Option<u32>>,
    ) -> u32 {
        match detect(exclude) {
            Ok(Some(index)) if index != current => {
                oryn_udp::iface::set_bound_interface_index(index);
                log::info!(
                    "default interface: {} (index {index}); direct sockets are bound to it",
                    if_name(index)
                );
                index
            }
            Ok(Some(_)) => current,
            Ok(None) => {
                if current != 0 {
                    log::warn!(
                        "no default route found; keeping outbound sockets bound to {}",
                        if_name(current)
                    );
                } else {
                    log::warn!("no default route found; outbound sockets are not bound");
                }
                current
            }
            Err(e) => {
                log::warn!("failed to read the routing table: {e}");
                current
            }
        }
    }

    /// 监测默认路由接口并把直连套接字绑到它。Drop 时停止监测线程。
    pub struct InterfaceMonitor {
        pub(crate) stop: Arc<AtomicBool>,
        pub(crate) thread: Option<JoinHandle<()>>,
    }

    impl Drop for InterfaceMonitor {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::{default_interface, Tunnel};
#[cfg(target_os = "macos")]
pub use macos::{default_interface, Tunnel};
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use posix::InterfaceMonitor;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod unsupported {
    use super::*;
    use oryn_config::desktop::TunSettings;

    /// 非 Linux 平台尚无 TUN 实现。
    pub struct Tunnel(());

    impl Tunnel {
        pub fn open(_: &TunSettings, _: Option<u32>, _: &std::path::Path) -> io::Result<Tunnel> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TUN mode is not supported on this platform yet (Linux and macOS only)",
            ))
        }
        pub fn raw_fd(&self) -> std::os::fd::RawFd {
            -1
        }
        pub fn name(&self) -> &str {
            ""
        }
        pub fn index(&self) -> u32 {
            0
        }
    }

    pub struct InterfaceMonitor(());

    impl InterfaceMonitor {
        pub fn start(_: Option<u32>) -> io::Result<InterfaceMonitor> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "auto-detect-interface is not supported on this platform yet (Linux and macOS only)",
            ))
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub use unsupported::{InterfaceMonitor, Tunnel};

/// 出站防回环的宿主侧状态：路由标记与接口绑定。Drop 时停止接口监测。
pub struct OutboundGuard {
    _monitor: Option<InterfaceMonitor>,
}

/// 按宿主设置配置直连套接字：`routing-mark` → `SO_MARK`，`interface-name` 固定绑定，
/// 否则 `tun.auto-detect-interface` 时监测默认接口。`tun_index` 为隧道自身的接口序号。
pub fn protect_outbound(settings: &DesktopSettings, tun_index: Option<u32>) -> io::Result<OutboundGuard> {
    if let Some(mark) = settings.effective_routing_mark() {
        if cfg!(target_os = "linux") {
            oryn_udp::iface::set_routing_mark(mark);
            log::info!("outbound sockets use routing mark {mark}");
        } else if settings.routing_mark.is_some() {
            log::warn!("routing-mark is only supported on Linux and was ignored");
        }
    }
    if let Some(name) = &settings.interface_name {
        let index = oryn_udp::iface::set_bound_interface(Some(name));
        if index == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("interface-name: interface {name} not found"),
            ));
        }
        log::info!("outbound sockets bound to {name} (index {index})");
        return Ok(OutboundGuard { _monitor: None });
    }
    // macOS 没有策略路由，auto-route 时直连套接字必须绑物理接口才不会回到 utun
    let auto_detect = settings
        .tun
        .as_ref()
        .is_some_and(|t| t.auto_detect_interface || (cfg!(target_os = "macos") && t.auto_route));
    let monitor = if auto_detect { Some(InterfaceMonitor::start(tun_index)?) } else { None };
    Ok(OutboundGuard { _monitor: monitor })
}
