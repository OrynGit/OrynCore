//! 事件循环分段计时（诊断用）：`stats` 的 `loop_perf` 字段。
//!
//! 计数器按写入线程（读线程 / 写线程 / 事件循环线程 / 共享）分入独立的 128 字节对齐结构，
//! 消除 Apple Silicon 上跨核伪共享。高频计时与 Mach PC 采样仅在显式诊断模式开启。

use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering::Relaxed};
use std::time::Instant;

/// 开发标记文件（放在 Core 数据目录里，由 App 的自动测试按需写入 / 清除；普通设备上不存在）。
/// - `oryn-perf-debug`：打开重量级诊断（PC 采样线程、心跳文件、逐批计时）。
/// - `oryn-no-offload`：关闭大流量出站卸载（做受控 A/B 对比用）。
/// - `oryn-offload-up`：所有连接上行字节也触发卸载（实验）。
static DEBUG: AtomicBool = AtomicBool::new(false);
static INGEST_SELFTEST: AtomicBool = AtomicBool::new(false);
static NO_OFFLOAD: AtomicBool = AtomicBool::new(false);
static OFFLOAD_UP: AtomicBool = AtomicBool::new(false);

/// Engine 启动时读取一次标记文件。
pub fn load_markers(dir: Option<&std::path::Path>) {
    let has = |name: &str| dir.is_some_and(|d| d.join(name).exists());
    DEBUG.store(has("oryn-perf-debug"), Relaxed);
    NO_OFFLOAD.store(has("oryn-no-offload"), Relaxed);
    INGEST_SELFTEST.store(has("oryn-ingest-selftest"), Relaxed);
    OFFLOAD_UP.store(has("oryn-offload-up"), Relaxed);
}

#[inline]
pub fn debug_enabled() -> bool {
    DEBUG.load(Relaxed)
}

/// `oryn-offload-up`：对包括 DIRECT 在内的全部出站开启上行卸载（实验用）。
#[inline]
pub fn offload_up_enabled() -> bool {
    OFFLOAD_UP.load(Relaxed)
}

/// `oryn-ingest-selftest`：隧道启动后在扩展里自己扮演 TCP 客户端上传，测处理路径吞吐（见 `ingest_selftest.rs`）。
#[inline]
pub fn ingest_selftest_enabled() -> bool {
    #[cfg(any(test, feature = "perf-debug"))]
    {
        INGEST_SELFTEST.load(Relaxed)
    }
    #[cfg(not(any(test, feature = "perf-debug")))]
    {
        false
    }
}

#[inline]
pub fn offload_enabled() -> bool {
    !NO_OFFLOAD.load(Relaxed)
}

/// 仅由 `oryn-utun-rx` 读线程写入的计数器（独立 128 B 缓存行）。
#[repr(align(128))]
pub struct ReaderCounters {
    pub rx_ns: AtomicU64,
    pub rx_pkts: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub rx_calls: AtomicU64,
    pub rx_mode: AtomicU64,
    pub reader_cpu_ns: AtomicU64,
    pub kq_sum: AtomicU64,
    pub kq_n: AtomicU64,
    pub kq_max: AtomicU64,
}

impl ReaderCounters {
    const fn new() -> Self {
        Self {
            rx_ns: AtomicU64::new(0),
            rx_pkts: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            rx_calls: AtomicU64::new(0),
            rx_mode: AtomicU64::new(0),
            reader_cpu_ns: AtomicU64::new(0),
            kq_sum: AtomicU64::new(0),
            kq_n: AtomicU64::new(0),
            kq_max: AtomicU64::new(0),
        }
    }
}

/// 仅由 `oryn-utun-tx` 写线程写入的计数器（独立 128 B 缓存行）。
#[repr(align(128))]
pub struct WriterCounters {
    pub tx_ns: AtomicU64,
    pub tx_pkts: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub tx_calls: AtomicU64,
    pub tx_mode: AtomicU64,
    pub tx_wouldblock: AtomicU64,
    pub writer_cpu_ns: AtomicU64,
    pub tq_sum: AtomicU64,
    pub tq_n: AtomicU64,
    pub tq_max: AtomicU64,
}

impl WriterCounters {
    const fn new() -> Self {
        Self {
            tx_ns: AtomicU64::new(0),
            tx_pkts: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            tx_calls: AtomicU64::new(0),
            tx_mode: AtomicU64::new(0),
            tx_wouldblock: AtomicU64::new(0),
            writer_cpu_ns: AtomicU64::new(0),
            tq_sum: AtomicU64::new(0),
            tq_n: AtomicU64::new(0),
            tq_max: AtomicU64::new(0),
        }
    }
}

/// 仅由 `oryn-core` 事件循环线程写入的计数器（独立 128 B 缓存行）。
#[repr(align(128))]
pub struct LoopCounters {
    pub utun_polls: AtomicU64,
    pub input_ns: AtomicU64,
    pub dispatch_ns: AtomicU64,
    pub enqueue_ns: AtomicU64,
    pub loop_iters: AtomicU64,
    pub loop_utun: AtomicU64,
    pub loop_notify: AtomicU64,
    pub loop_timer: AtomicU64,
    pub loop_msg: AtomicU64,
    pub tx_queue_drops: AtomicU64,
    pub offloaded: AtomicU64,
    pub uq_sum: AtomicU64,
    pub uq_n: AtomicU64,
    pub uq_max: AtomicU64,
    pub synth_udp_pkts: AtomicU64,
    pub synth_udp_bytes: AtomicU64,
}

impl LoopCounters {
    const fn new() -> Self {
        Self {
            utun_polls: AtomicU64::new(0),
            input_ns: AtomicU64::new(0),
            dispatch_ns: AtomicU64::new(0),
            enqueue_ns: AtomicU64::new(0),
            loop_iters: AtomicU64::new(0),
            loop_utun: AtomicU64::new(0),
            loop_notify: AtomicU64::new(0),
            loop_timer: AtomicU64::new(0),
            loop_msg: AtomicU64::new(0),
            tx_queue_drops: AtomicU64::new(0),
            offloaded: AtomicU64::new(0),
            uq_sum: AtomicU64::new(0),
            uq_n: AtomicU64::new(0),
            uq_max: AtomicU64::new(0),
            synth_udp_pkts: AtomicU64::new(0),
            synth_udp_bytes: AtomicU64::new(0),
        }
    }
}

/// 低频共享错误与描述符状态（与热计数器隔离在不同缓存行）。
#[repr(align(128))]
pub struct SharedCounters {
    pub io_errors: AtomicU64,
    pub last_errno: AtomicU64,
    /// 供 `stats`（detail 模式）查询系统 utun MTU 的描述符（提供方 fd 在 Engine 存活期间有效）。
    pub utun_fd: AtomicI32,
}

impl SharedCounters {
    const fn new() -> Self {
        Self {
            io_errors: AtomicU64::new(0),
            last_errno: AtomicU64::new(0),
            utun_fd: AtomicI32::new(-1),
        }
    }
}

pub static READER: ReaderCounters = ReaderCounters::new();
pub static WRITER: WriterCounters = WriterCounters::new();
pub static LOOP: LoopCounters = LoopCounters::new();
pub static SHARED: SharedCounters = SharedCounters::new();

#[inline]
pub fn add(counter: &AtomicU64, value: u64) {
    counter.fetch_add(value, Relaxed);
}

#[inline]
pub fn since(start: Instant) -> u64 {
    start.elapsed().as_nanos() as u64
}

pub(crate) fn thread_cpu_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: 传入有效的 timespec 指针。
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    if rc != 0 {
        return 0;
    }
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// 整个进程累计的 CPU 时间（用户 + 内核），含全部线程；用来看扩展一共占了几个核。
fn process_cpu_ns() -> u64 {
    // SAFETY: 传入有效的 rusage 指针。
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } != 0 {
        return 0;
    }
    let ns = |t: libc::timeval| t.tv_sec as u64 * 1_000_000_000 + t.tv_usec as u64 * 1_000;
    ns(usage.ru_utime) + ns(usage.ru_stime)
}

/// 读取事件循环性能快照。
/// `detail == false` 时跳过高开销系统调用（`socket`/`ioctl`/`getifaddrs`/`getrusage`），
/// 避免常态 `stats` 轮询触发额外内核开销；显式传 `"detail": true` 或开启 `oryn-perf-debug` 时返回完整诊断。
pub fn snapshot_with_detail(detail: bool) -> serde_json::Value {
    let include_cpu = detail || cfg!(feature = "perf-debug");
    let thread_cpu = if include_cpu { thread_cpu_ns() } else { 0 };
    let proc_cpu = if detail { process_cpu_ns() } else { 0 };
    let utun = if detail {
        utun_mtu(SHARED.utun_fd.load(Relaxed))
    } else {
        serde_json::Value::Null
    };
    let prof = if detail { profile() } else { serde_json::Value::Null };
    serde_json::json!({
        "thread_cpu_ns": thread_cpu,
        "proc_cpu_ns": proc_cpu,
        "profile": prof,
        "utun": utun,
        "rx_ns": READER.rx_ns.load(Relaxed),
        "rx_pkts": READER.rx_pkts.load(Relaxed),
        "rx_bytes": READER.rx_bytes.load(Relaxed),
        "tx_ns": WRITER.tx_ns.load(Relaxed),
        "tx_pkts": WRITER.tx_pkts.load(Relaxed),
        "tx_bytes": WRITER.tx_bytes.load(Relaxed),
        "tx_wouldblock": WRITER.tx_wouldblock.load(Relaxed),
        "utun_polls": LOOP.utun_polls.load(Relaxed),
        "input_ns": LOOP.input_ns.load(Relaxed),
        "dispatch_ns": LOOP.dispatch_ns.load(Relaxed),
        "enqueue_ns": LOOP.enqueue_ns.load(Relaxed),
        "loop_iters": LOOP.loop_iters.load(Relaxed),
        "loop_utun": LOOP.loop_utun.load(Relaxed),
        "loop_notify": LOOP.loop_notify.load(Relaxed),
        "loop_timer": LOOP.loop_timer.load(Relaxed),
        "loop_msg": LOOP.loop_msg.load(Relaxed),
        "rx_calls": READER.rx_calls.load(Relaxed),
        "tx_calls": WRITER.tx_calls.load(Relaxed),
        "rx_mode": READER.rx_mode.load(Relaxed),
        "tx_mode": WRITER.tx_mode.load(Relaxed),
        "tx_queue_drops": LOOP.tx_queue_drops.load(Relaxed),
        "offloaded_flows": LOOP.offloaded.load(Relaxed),
        "queue_depth": {
            "kernel_ctl_pkts": {
                "sum": READER.kq_sum.load(Relaxed),
                "n": READER.kq_n.load(Relaxed),
                "max": READER.kq_max.load(Relaxed),
            },
            "reader_to_loop_pkts": {
                "sum": LOOP.uq_sum.load(Relaxed),
                "n": LOOP.uq_n.load(Relaxed),
                "max": LOOP.uq_max.load(Relaxed),
            },
            "loop_to_writer_pkts": {
                "sum": WRITER.tq_sum.load(Relaxed),
                "n": WRITER.tq_n.load(Relaxed),
                "max": WRITER.tq_max.load(Relaxed),
            },
        },
        "synth_udp_pkts": LOOP.synth_udp_pkts.load(Relaxed),
        "synth_udp_bytes": LOOP.synth_udp_bytes.load(Relaxed),
        "io_errors": SHARED.io_errors.load(Relaxed),
        "last_errno": SHARED.last_errno.load(Relaxed),
        "reader_cpu_ns": READER.reader_cpu_ns.load(Relaxed),
        "writer_cpu_ns": WRITER.writer_cpu_ns.load(Relaxed),
    })
}

/// 兼容保留的快照入口（默认仅在 `debug_enabled()` 时执行重型系统调用）。
#[allow(dead_code)]
pub fn snapshot() -> serde_json::Value {
    snapshot_with_detail(debug_enabled())
}

/// utun 接口名与系统实际 MTU（Darwin：UTUN_OPT_IFNAME + SIOCGIFMTU）。诊断 `NEPacketTunnelNetworkSettings.mtu` 是否生效。
#[cfg(target_vendor = "apple")]
pub fn utun_mtu(fd: std::os::fd::RawFd) -> serde_json::Value {
    if fd < 0 {
        return serde_json::Value::Null;
    }
    let mut name = [0u8; 32];
    let mut len = name.len() as libc::socklen_t;
    // SYSPROTO_CONTROL = 2, UTUN_OPT_IFNAME = 2
    let rc = unsafe { libc::getsockopt(fd, 2, 2, name.as_mut_ptr().cast(), &mut len) };
    if rc != 0 {
        return serde_json::Value::Null;
    }
    #[repr(C)]
    struct IfReq {
        name: [u8; 16],
        mtu: i32,
        pad: [u8; 12],
    }
    let mut req = IfReq { name: [0; 16], mtu: 0, pad: [0; 12] };
    let n = name.iter().position(|b| *b == 0).unwrap_or(15).min(15);
    req.name[..n].copy_from_slice(&name[..n]);
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock < 0 {
        return serde_json::Value::Null;
    }
    // SIOCGIFMTU = _IOWR('i', 51, struct ifreq)
    let rc = unsafe { libc::ioctl(sock, 0xc020_6933, &mut req as *mut IfReq) };
    let current = if rc == 0 { req.mtu } else { -1 };
    unsafe { libc::close(sock) };
    let buffers = {
        let get = |option: libc::c_int| -> i64 {
            let mut value: libc::c_int = 0;
            let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    option,
                    (&mut value as *mut libc::c_int).cast(),
                    &mut len,
                )
            };
            if rc == 0 { value as i64 } else { -1 }
        };
        serde_json::json!({ "rcvbuf": get(libc::SO_RCVBUF), "sndbuf": get(libc::SO_SNDBUF) })
    };
    let ifname = String::from_utf8_lossy(&name[..n]).into_owned();
    serde_json::json!({ "name": ifname, "mtu": current, "buf": buffers, "ifstats": interface_stats(&ifname) })
}

#[cfg(not(target_vendor = "apple"))]
pub fn utun_mtu(_fd: std::os::fd::RawFd) -> serde_json::Value {
    serde_json::Value::Null
}

// ---- 事件循环线程 PC 采样（Apple 平台，仅 `perf-debug` 特性编入）----
//
// 仅开发/性能排查构建启用：Release 默认不编入，消除 256 KiB 静态 `.bss` 脏页与 Mach 私有线程暂停 API。

#[cfg(all(feature = "perf-debug", target_vendor = "apple", target_arch = "aarch64"))]
mod sampler {
    use super::*;
    use std::sync::atomic::AtomicU32;

    const SLOTS: usize = 8192;
    static NAME_KEYS: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
    static NAME_COUNTS: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
    static MAIN_BASE: AtomicU64 = AtomicU64::new(0);
    static KEYS: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
    static COUNTS: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
    pub static LOOP_PORT: AtomicU32 = AtomicU32::new(0);
    static STARTED: AtomicBool = AtomicBool::new(false);
    static SAMPLES: AtomicU64 = AtomicU64::new(0);
    static MISSES: AtomicU64 = AtomicU64::new(0);

    extern "C" {
        fn pthread_mach_thread_np(thread: libc::pthread_t) -> u32;
        fn thread_suspend(thread: u32) -> i32;
        fn thread_resume(thread: u32) -> i32;
        fn thread_get_state(thread: u32, flavor: i32, state: *mut u32, count: *mut u32) -> i32;
    }

    pub fn mark_loop_thread() {
        if !debug_enabled() {
            return;
        }
        // SAFETY: 取当前线程的 mach 端口。
        LOOP_PORT.store(unsafe { pthread_mach_thread_np(libc::pthread_self()) }, Relaxed);
        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        if unsafe { libc::dladdr(mark_loop_thread as *const () as *const libc::c_void, &mut info) } != 0 {
            MAIN_BASE.store(info.dli_fbase as u64, Relaxed);
        }
        if STARTED.swap(true, Relaxed) {
            return;
        }
        let _ = std::thread::Builder::new().name("oryn-sampler".into()).spawn(|| loop {
            std::thread::sleep(std::time::Duration::from_millis(2));
            let port = LOOP_PORT.load(Relaxed);
            if port == 0 {
                continue;
            }
            // ARM_THREAD_STATE64 = 6；x0..x28, fp, lr, sp, pc, cpsr, flags
            let mut state = [0u64; 34];
            let mut count = 68u32;
            let pc = unsafe {
                if thread_suspend(port) != 0 {
                    continue;
                }
                let rc = thread_get_state(port, 6, state.as_mut_ptr().cast(), &mut count);
                thread_resume(port);
                if rc != 0 { 0 } else { state[32] }
            };
            if pc == 0 {
                continue;
            }
            SAMPLES.fetch_add(1, Relaxed);
            let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
            let found = unsafe { libc::dladdr(pc as *const libc::c_void, &mut info) } != 0;
            let main = MAIN_BASE.load(Relaxed);
            if found && info.dli_fbase as u64 != main {
                let key = if info.dli_sname.is_null() {
                    (info.dli_fbase as u64) | (1 << 63)
                } else {
                    info.dli_sname as u64
                };
                record_in(&NAME_KEYS, &NAME_COUNTS, key);
            } else {
                record_in(&KEYS, &COUNTS, pc);
            }
        });
    }

    fn record_in(keys: &[AtomicU64; SLOTS], counts: &[AtomicU64; SLOTS], pc: u64) {
        let mut i = (pc.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 51) as usize % SLOTS;
        for _ in 0..64 {
            let key = keys[i].load(Relaxed);
            if key == pc {
                counts[i].fetch_add(1, Relaxed);
                return;
            }
            if key == 0
                && (keys[i].compare_exchange(0, pc, Relaxed, Relaxed).is_ok() || keys[i].load(Relaxed) == pc)
            {
                counts[i].fetch_add(1, Relaxed);
                return;
            }
            i = (i + 1) % SLOTS;
        }
        MISSES.fetch_add(1, Relaxed);
    }

    pub fn profile() -> serde_json::Value {
        if !debug_enabled() {
            return serde_json::Value::Null;
        }
        let mut top: Vec<(u64, u64)> = (0..SLOTS)
            .filter_map(|i| {
                let k = KEYS[i].load(Relaxed);
                (k != 0).then(|| (k, COUNTS[i].load(Relaxed)))
            })
            .collect();
        top.sort_by_key(|entry| std::cmp::Reverse(entry.1));
        top.truncate(400);
        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        let base = if unsafe { libc::dladdr(profile as *const () as *const libc::c_void, &mut info) } != 0 {
            info.dli_fbase as u64
        } else {
            0
        };
        let mut named: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        for i in 0..SLOTS {
            let k = NAME_KEYS[i].load(Relaxed);
            if k == 0 {
                continue;
            }
            let name = if k >> 63 == 1 {
                format!("image@{:#x}", k & !(1 << 63))
            } else {
                // SAFETY: dladdr 返回的符号名指向镜像里的 C 字符串，镜像不会卸载。
                unsafe { std::ffi::CStr::from_ptr(k as *const libc::c_char) }.to_string_lossy().into_owned()
            };
            *named.entry(name).or_default() += NAME_COUNTS[i].load(Relaxed);
        }
        serde_json::json!({
            "base": base, "samples": SAMPLES.load(Relaxed), "misses": MISSES.load(Relaxed),
            "top": top.into_iter().map(|(pc, n)| [pc, n]).collect::<Vec<_>>(),
            "other": named,
        })
    }
}

#[cfg(all(feature = "perf-debug", target_vendor = "apple", target_arch = "aarch64"))]
pub fn mark_loop_thread() {
    sampler::mark_loop_thread();
}
#[cfg(all(feature = "perf-debug", target_vendor = "apple", target_arch = "aarch64"))]
pub fn profile() -> serde_json::Value {
    sampler::profile()
}
#[cfg(not(all(feature = "perf-debug", target_vendor = "apple", target_arch = "aarch64")))]
pub fn mark_loop_thread() {}
#[cfg(not(all(feature = "perf-debug", target_vendor = "apple", target_arch = "aarch64")))]
pub fn profile() -> serde_json::Value {
    serde_json::Value::Null
}

/// utun 接口在内核里的统计（`getifaddrs` 的 AF_LINK `if_data`）：收发包数与字节、错误、输入队列丢包。
#[cfg(target_vendor = "apple")]
fn interface_stats(name: &str) -> serde_json::Value {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs 返回的链表由 freeifaddrs 释放。
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return serde_json::Value::Null;
    }
    let mut result = serde_json::Value::Null;
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: 链表节点在 freeifaddrs 之前有效。
        let entry = unsafe { &*cursor };
        let matches_name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }.to_str().is_ok_and(|n| n == name);
        let is_link = !entry.ifa_addr.is_null() && unsafe { (*entry.ifa_addr).sa_family } as i32 == libc::AF_LINK;
        if matches_name && is_link && !entry.ifa_data.is_null() {
            // SAFETY: AF_LINK 条目的 ifa_data 指向 struct if_data。
            let data = unsafe { &*(entry.ifa_data as *const libc::if_data) };
            result = serde_json::json!({
                "ipackets": data.ifi_ipackets, "ierrors": data.ifi_ierrors,
                "opackets": data.ifi_opackets, "oerrors": data.ifi_oerrors,
                "ibytes": data.ifi_ibytes, "obytes": data.ifi_obytes,
                "iqdrops": data.ifi_iqdrops, "noproto": data.ifi_noproto, "collisions": data.ifi_collisions,
            });
            break;
        }
        cursor = entry.ifa_next;
    }
    // SAFETY: 释放 getifaddrs 分配的链表。
    unsafe { libc::freeifaddrs(head) };
    result
}

/// 记录一次队列深度采样（总和 / 次数 / 最大值），`stats.loop_perf.queue_depth` 输出。
#[inline]
pub fn sample_depth(sum: &AtomicU64, n: &AtomicU64, max: &AtomicU64, depth: u64) {
    sum.fetch_add(depth, Relaxed);
    n.fetch_add(1, Relaxed);
    max.fetch_max(depth, Relaxed);
}
