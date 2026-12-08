//! utun 读写线程：把每包 `recvmsg` / `sendmsg` 系统调用移出 lwIP 所在的事件循环线程。
//!
//! - 读线程 `poll` 等待可读，一次唤醒读到读空（Darwin 上先尝试批量 `recvmsg_x`，不支持则退回
//!   单包 `recvmsg`），按批交给事件循环；
//! - 写线程接收事件循环交来的 `TxFrame`（TCP 零拷贝 `pbuf_ref` 单 `iovec` 或独占 IP 包），
//!   批量发送（`sendmsg_x`），发送完毕经 `tx.done` 归还事件循环单线程释放；
//! - lwIP、Router、relay 仍只在事件循环线程，写线程仅以只读方式读取已 `pbuf_ref` 的帧，
//!   严禁在写线程释放 `pbuf`。
//!
//! 所有队列有界：读队列满时读线程停止读取（内核 utun 缓冲满后丢包，TCP 自行退避）；
//! 写队列满时丢弃新包并立刻归还给事件循环回收。

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering::{Acquire, Relaxed, Release}};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use oryn_netstack::utun::decode_frame;
use oryn_netstack::{LwipStack, TxFrame};
use tokio::sync::Notify;

use crate::perf;

/// 一次批量读取的最大包数（读线程常驻 32 帧工作集）。
const RX_BATCH: usize = 32;
/// 一次批量发送的最大包数（仅用线程栈上常驻数组，不增加常驻堆内存）。
const TX_BATCH: usize = 128;
/// 读写线程栈大小（128 KiB，覆盖 11.3 KiB 常驻 iov/msghdr_x 与系统调用余量）。
const UTUN_THREAD_STACK_SIZE: usize = 128 * 1024;
/// 读队列最多积压的包数；满了读线程暂停读取。
const RX_QUEUE_MAX: usize = 512;
/// 回收池里最多保留的读缓冲数。
const RX_POOL_MAX: usize = 512;
/// 写队列上限，与原 `UtunRuntime` 一致。
const TX_QUEUE_MAX_PKTS: usize = 4096;
const TX_QUEUE_MAX_BYTES: usize = 4 * 1024 * 1024;
/// 写线程发送完毕、等待事件循环回收的 `Owned` 缓冲上限（`Pbuf` 必须全量回传，不受此上限截断）。
const TX_DONE_OWNED_MAX: usize = 256;
/// `done` 队列积累超过这么多零拷贝 `pbuf` 时主动提示事件循环尽快回收，避免压迫 lwIP slab 上限。
const TX_DONE_PBUF_NOTIFY: usize = 256;
/// 队列排空后若 `done` 仍有少量未回收 `pbuf`，等待一个极短静音窗口再通知事件循环回收：
/// 突发期 `enqueue_frames` 在微秒级到达并免费换出 `done`（零唤醒竞争），真正转入空闲后 2 ms 内归零并进入无限休眠。
const TX_DONE_IDLE_FLUSH_WAIT: Duration = Duration::from_millis(2);
const AF_HEADER_LEN: usize = 4;
/// utun 套接字收发缓冲目标大小。
const SOCKET_BUFFER: libc::c_int = 8 * 1024 * 1024;

/// 静态地址族帧头，避免 `Owned` 包每次发送分配 `Vec`。
static AF_V4_HDR: [u8; AF_HEADER_LEN] = (libc::AF_INET as u32).to_be_bytes();
static AF_V6_HDR: [u8; AF_HEADER_LEN] = (libc::AF_INET6 as u32).to_be_bytes();

/// 供 `LwipStack::enable_zero_copy_tx` 使用的大端 AF 常量（按本机字节序打包，C 侧直接 `memcpy` 4 字节）。
pub(crate) fn af_v4_be_u32() -> u32 {
    u32::from_ne_bytes(AF_V4_HDR)
}

pub(crate) fn af_v6_be_u32() -> u32 {
    u32::from_ne_bytes(AF_V6_HDR)
}

/// Darwin 的 `struct msghdr_x`（`recvmsg_x` / `sendmsg_x` 使用的批量消息头）。
#[repr(C)]
struct MsgHdrX {
    msg_name: *mut libc::c_void,
    msg_namelen: libc::socklen_t,
    msg_iov: *mut libc::iovec,
    msg_iovlen: libc::c_int,
    msg_control: *mut libc::c_void,
    msg_controllen: libc::socklen_t,
    msg_flags: libc::c_int,
    msg_datalen: usize,
}

type BatchFn = unsafe extern "C" fn(libc::c_int, *mut MsgHdrX, libc::c_uint, libc::c_int) -> isize;

/// 运行时查找 Darwin 的批量收发函数（不在公开头文件里，只能 dlsym）；找不到就走单包路径。
fn lookup_batch(name: &str) -> Option<BatchFn> {
    #[cfg(target_vendor = "apple")]
    {
        let symbol = std::ffi::CString::new(name).ok()?;
        // SAFETY: dlsym 只读取符号地址；函数签名与 XNU `bsd/sys/socket_private.h` 声明一致。
        let address = unsafe { libc::dlsym(libc::RTLD_DEFAULT, symbol.as_ptr()) };
        if address.is_null() {
            return None;
        }
        // SAFETY: 地址来自上面的符号，签名见上。
        Some(unsafe { std::mem::transmute::<*mut libc::c_void, BatchFn>(address) })
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        let _ = name;
        None
    }
}

/// 批量调用被内核拒绝（协议不支持）时返回 true，调用方永久退回单包路径。
fn batch_unsupported(errno: i32) -> bool {
    matches!(
        errno,
        // ENOTSUP 与 EOPNOTSUPP 同值，列一个即可
        libc::ENOTSUP | libc::ENOSYS | libc::EINVAL | libc::ENOTSOCK
    )
}

/// 描述符本身失效、必须结束数据面的错误；其余错误（缓冲不足、瞬时失败等）只计数并继续。
pub(crate) fn fatal_errno(code: i32) -> bool {
    matches!(
        code,
        libc::EBADF | libc::ENOTCONN | libc::ENXIO | libc::ENODEV | libc::ENOTSOCK
    )
}

pub(crate) fn note_error(code: i32) {
    perf::add(&perf::SHARED.io_errors, 1);
    perf::SHARED.last_errno.store(code as u64, Relaxed);
}

struct RxQueue {
    frames: Vec<Vec<u8>>,
    /// 合并进同一把锁，使读线程与事件循环每批均只需加锁一次。
    pool: Vec<Vec<u8>>,
    /// 读线程是否因队列满正挂在 `rx.space` 上等待，避免每批空发 `__psynch_cvsignal`。
    reader_waiting: bool,
}

struct TxQueue {
    packets: VecDeque<TxFrame>,
    bytes: usize,
    /// 已发送待事件循环在单线程归还/释放（`pbuf_free` 或 `recycled`）的帧。
    done: Vec<TxFrame>,
    /// 写线程正在等待新包。
    idle: bool,
}

/// 读侧通道独占 128 B 缓存行，与写侧锁、状态彻底隔离避免 Apple Silicon 伪共享。
#[repr(align(128))]
struct RxChannel {
    queue: Mutex<RxQueue>,
    ready: Notify,
    space: Condvar,
}

/// 写侧通道独占 128 B 缓存行。
#[repr(align(128))]
struct TxChannel {
    queue: Mutex<TxQueue>,
    ready: Condvar,
    done_pending: AtomicBool,
}

struct Shared {
    fd: OwnedFd,
    wake_read: OwnedFd,
    wake_write: OwnedFd,
    stop: AtomicBool,
    frame_cap: usize,
    error: Mutex<Option<io::Error>>,
    rx: RxChannel,
    tx: TxChannel,
}

impl Shared {
    fn fail(&self, error: io::Error) {
        let mut slot = self.error.lock().unwrap();
        if slot.is_none() {
            *slot = Some(error);
        }
        drop(slot);
        self.rx.ready.notify_one();
    }

    #[inline]
    fn stopped(&self) -> bool {
        self.stop.load(Relaxed)
    }
}

pub struct UtunThreads {
    shared: Arc<Shared>,
    /// 事件循环当前正在处理的一批帧（含 4 字节 address-family 头）。
    current: Vec<Vec<u8>>,
    /// 从 `tx.done` O(1) 换出待回收帧的复用容器，避免每次 `enqueue` 分配。
    tx_recycle: Vec<TxFrame>,
    threads: Vec<JoinHandle<()>>,
}

impl UtunThreads {
    /// 复制 `fd`（调用方保留原描述符）并启动读写线程。`mtu` 用于确定读缓冲大小。
    pub fn from_fd(fd: RawFd, mtu: u16) -> io::Result<Self> {
        // SAFETY: dup 的结果由本对象独占。
        let dup = unsafe { libc::dup(fd) };
        if dup < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(dup) };
        let mut pipe = [0 as libc::c_int; 2];
        if unsafe { libc::pipe(pipe.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let (wake_read, wake_write) =
            unsafe { (OwnedFd::from_raw_fd(pipe[0]), OwnedFd::from_raw_fd(pipe[1])) };
        perf::SHARED.utun_fd.store(owned.as_raw_fd(), Relaxed);
        // 调大内核 utun 控制套接字收发缓冲，防止多流高吞吐时静默丢包。
        for option in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
            let size: libc::c_int = SOCKET_BUFFER;
            unsafe {
                libc::setsockopt(
                    owned.as_raw_fd(),
                    libc::SOL_SOCKET,
                    option,
                    (&size as *const libc::c_int).cast(),
                    std::mem::size_of_val(&size) as libc::socklen_t,
                )
            };
        }
        let shared = Arc::new(Shared {
            fd: owned,
            wake_read,
            wake_write,
            stop: AtomicBool::new(false),
            frame_cap: (mtu as usize + 64).clamp(2048, 65_535 + 64),
            error: Mutex::new(None),
            rx: RxChannel {
                queue: Mutex::new(RxQueue {
                    frames: Vec::new(),
                    pool: Vec::new(),
                    reader_waiting: false,
                }),
                ready: Notify::new(),
                space: Condvar::new(),
            },
            tx: TxChannel {
                queue: Mutex::new(TxQueue {
                    packets: VecDeque::new(),
                    bytes: 0,
                    done: Vec::new(),
                    idle: false,
                }),
                ready: Condvar::new(),
                done_pending: AtomicBool::new(false),
            },
        });
        let mut me = Self {
            shared,
            current: Vec::new(),
            tx_recycle: Vec::new(),
            threads: Vec::new(),
        };
        #[cfg(feature = "perf-debug")]
        if perf::debug_enabled() {
            let shared = me.shared.clone();
            me.threads.push(
                std::thread::Builder::new()
                    .name("oryn-utun-beat".into())
                    .stack_size(UTUN_THREAD_STACK_SIZE)
                    .spawn(move || heartbeat(shared))
                    .map_err(|e| io::Error::other(format!("failed to spawn heartbeat: {e}")))?,
            );
        }
        for (name, run) in [
            ("oryn-utun-rx", reader as fn(Arc<Shared>)),
            ("oryn-utun-tx", writer as fn(Arc<Shared>)),
        ] {
            let shared = me.shared.clone();
            me.threads.push(
                std::thread::Builder::new()
                    .name(name.into())
                    .stack_size(UTUN_THREAD_STACK_SIZE)
                    .spawn(move || run(shared))
                    .map_err(|e| io::Error::other(format!("failed to spawn {name}: {e}")))?,
            );
        }
        Ok(me)
    }

    /// 回收写线程已发完并放入 `tx.done` 的所有帧（含零拷贝 `pbuf_free`）；必须在事件循环线程调用。
    fn drain_tx_done_inner(shared: &Shared, tx_recycle: &mut Vec<TxFrame>, stack: &LwipStack) {
        {
            let mut queue = shared.tx.queue.lock().unwrap();
            if queue.done.is_empty() {
                return;
            }
            std::mem::swap(tx_recycle, &mut queue.done);
        }
        for frame in tx_recycle.drain(..) {
            stack.recycle_tx_frame(frame);
        }
    }

    pub fn drain_tx_done(&mut self, stack: &LwipStack) {
        Self::drain_tx_done_inner(&self.shared, &mut self.tx_recycle, stack);
    }

    /// 等待读线程交来一批包，返回包数。期间自动回收写线程归还的零拷贝 `pbuf`。
    pub async fn next(&mut self, stack: &LwipStack) -> io::Result<usize> {
        loop {
            if self.shared.tx.done_pending.swap(false, Acquire) {
                Self::drain_tx_done_inner(&self.shared, &mut self.tx_recycle, stack);
            }
            let notified = self.shared.rx.ready.notified();
            tokio::pin!(notified);
            {
                let mut queue = self.shared.rx.queue.lock().unwrap();
                // 上一批已处理完：在同一次加锁中把缓冲还给读线程复用
                if !self.current.is_empty() {
                    let room = RX_POOL_MAX.saturating_sub(queue.pool.len());
                    for mut frame in self.current.drain(..).take(room) {
                        frame.clear();
                        queue.pool.push(frame);
                    }
                    self.current.clear();
                }
                if !queue.frames.is_empty() {
                    if perf::debug_enabled() {
                        perf::sample_depth(
                            &perf::LOOP.uq_sum,
                            &perf::LOOP.uq_n,
                            &perf::LOOP.uq_max,
                            queue.frames.len() as u64,
                        );
                    }
                    std::mem::swap(&mut self.current, &mut queue.frames);
                    let wake_reader = queue.reader_waiting;
                    queue.reader_waiting = false;
                    drop(queue);
                    if wake_reader {
                        self.shared.rx.space.notify_one();
                    }
                    return Ok(self.current.len());
                }
                // 持锁期间注册 waiter，避免与读线程 0 → 非空边沿触发或写线程回收通知丢失唤醒。
                notified.as_mut().enable();
            }
            if self.shared.tx.done_pending.swap(false, Acquire) {
                Self::drain_tx_done_inner(&self.shared, &mut self.tx_recycle, stack);
                continue;
            }
            if let Some(error) = self.shared.error.lock().unwrap().take() {
                return Err(error);
            }
            notified.await;
        }
    }

    /// 最近一次 `next` 读到的包（IP 包，不含 address-family 头）。
    pub fn for_each_received(&self, mut f: impl FnMut(&[u8])) {
        for frame in &self.current {
            f(&frame[AF_HEADER_LEN..]);
        }
    }

    /// 把零拷贝/独占输出帧批次交给写线程，并同步回收已发送帧。
    pub fn enqueue_frames(&mut self, mut frames: Vec<TxFrame>, stack: &LwipStack) -> io::Result<()> {
        let mut invalid = false;
        let mut drops = 0u64;
        let wake = {
            let mut queue = self.shared.tx.queue.lock().unwrap();
            if !queue.done.is_empty() {
                std::mem::swap(&mut self.tx_recycle, &mut queue.done);
            }
            self.shared.tx.done_pending.store(false, Relaxed);
            for frame in frames.drain(..) {
                if !frame.is_valid_ip() {
                    invalid = true;
                    self.tx_recycle.push(frame);
                    continue;
                }
                let ip_len = frame.ip_len();
                if queue.packets.len() >= TX_QUEUE_MAX_PKTS
                    || queue.bytes.saturating_add(ip_len) > TX_QUEUE_MAX_BYTES
                {
                    drops += 1;
                    self.tx_recycle.push(frame);
                    continue; // 有界丢弃，不阻塞或终止事件循环。
                }
                queue.bytes += ip_len;
                queue.packets.push_back(frame);
            }
            queue.idle
        };
        if wake {
            self.shared.tx.ready.notify_one();
        }
        if drops > 0 {
            perf::add(&perf::LOOP.tx_queue_drops, drops);
        }
        for frame in self.tx_recycle.drain(..) {
            stack.recycle_tx_frame(frame);
        }
        stack.recycle_tx_batch(frames);
        if invalid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Core produced an invalid IP packet",
            ));
        }
        Ok(())
    }

    /// 兼容旧的非零拷贝输出批次（`ingest_selftest` 期间使用）。
    pub fn enqueue(&mut self, mut packets: Vec<Vec<u8>>, stack: &LwipStack) -> io::Result<()> {
        let frames: Vec<TxFrame> = packets.drain(..).map(TxFrame::Owned).collect();
        stack.recycle_output_batch(packets);
        self.enqueue_frames(frames, stack)
    }

    /// 内存承压或空闲时收缩读写回收池：所有待释放 `pbuf` 均在事件循环线程安全回收。
    pub fn trim_pools(&mut self, max_rx_pool: usize, max_tx_done: usize, stack: &LwipStack) {
        {
            let mut rx = self.shared.rx.queue.lock().unwrap();
            if rx.pool.len() > max_rx_pool {
                rx.pool.truncate(max_rx_pool);
                rx.pool.shrink_to(max_rx_pool);
            }
        }
        self.drain_tx_done(stack);
        {
            let mut tx = self.shared.tx.queue.lock().unwrap();
            if tx.done.is_empty() && tx.done.capacity() > max_tx_done.max(16) {
                tx.done.shrink_to(max_tx_done.max(16));
            }
        }
        if self.tx_recycle.capacity() > max_tx_done.max(32) {
            self.tx_recycle.shrink_to(max_tx_done.max(32));
        }
    }
}

impl Drop for UtunThreads {
    fn drop(&mut self) {
        perf::SHARED.utun_fd.store(-1, Relaxed);
        self.shared.stop.store(true, Relaxed);
        // 叫醒 poll 中的读 / 写线程以及等待条件变量的线程
        let byte = 1u8;
        unsafe {
            libc::write(
                self.shared.wake_write.as_raw_fd(),
                (&byte as *const u8).cast(),
                1,
            )
        };
        {
            let _guard = self.shared.rx.queue.lock().unwrap();
            self.shared.rx.space.notify_all();
        }
        {
            let _guard = self.shared.tx.queue.lock().unwrap();
            self.shared.tx.ready.notify_all();
        }
        // 必须先 join 全部工作线程，确认没有任何线程再访问 pbuf，再在事件循环线程释放残留 pbuf。
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        for frame in self.tx_recycle.drain(..) {
            LwipStack::release_tx_frame_on_loop_thread(frame);
        }
        if let Ok(mut tx) = self.shared.tx.queue.lock() {
            for frame in tx.packets.drain(..) {
                LwipStack::release_tx_frame_on_loop_thread(frame);
            }
            for frame in tx.done.drain(..) {
                LwipStack::release_tx_frame_on_loop_thread(frame);
            }
            tx.bytes = 0;
        }
    }
}

/// 在 `fd` 上等待事件，同时监听停止管道。返回 false 表示应当退出。
fn wait_fd(shared: &Shared, events: libc::c_short, timeout_ms: libc::c_int) -> io::Result<bool> {
    let mut fds = [
        libc::pollfd {
            fd: shared.fd.as_raw_fd(),
            events,
            revents: 0,
        },
        libc::pollfd {
            fd: shared.wake_read.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    loop {
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) };
        if rc >= 0 {
            return Ok(!shared.stopped());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[inline]
fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// 读到 `bufs[..n]`（每个缓冲预留 `frame_cap` 容量），返回收到的帧数，0 表示暂无数据。
/// `iov` 与 `hdrs` 由读线程常驻复用，避免每批 2.3 KiB `mem::zeroed()`。
fn read_frames(
    fd: RawFd,
    bufs: &mut [Vec<u8>],
    cap: usize,
    batch_fn: &mut Option<BatchFn>,
    iov: &mut [libc::iovec; RX_BATCH],
    hdrs: &mut [MsgHdrX; RX_BATCH],
    timing: bool,
) -> io::Result<usize> {
    let want = bufs.len();
    if let Some(call) = *batch_fn {
        for i in 0..want {
            iov[i] = libc::iovec {
                iov_base: bufs[i].as_mut_ptr().cast(),
                iov_len: cap,
            };
            hdrs[i].msg_iov = &mut iov[i];
            hdrs[i].msg_iovlen = 1;
            hdrs[i].msg_flags = 0;
            hdrs[i].msg_datalen = 0;
        }
        let start = timing.then(Instant::now);
        let n = unsafe {
            call(
                fd,
                hdrs.as_mut_ptr(),
                want as libc::c_uint,
                libc::MSG_DONTWAIT,
            )
        };
        if let Some(start) = start {
            perf::add(&perf::READER.rx_ns, perf::since(start));
        }
        perf::add(&perf::READER.rx_calls, 1);
        if n >= 0 {
            let n = n as usize;
            for i in 0..n {
                let len = if hdrs[i].msg_flags & libc::MSG_TRUNC != 0 {
                    0
                } else {
                    hdrs[i].msg_datalen.min(cap)
                };
                // SAFETY: 内核已写入前 `len` 字节，容量为 `cap`。
                unsafe { bufs[i].set_len(len) };
            }
            return Ok(n);
        }
        let code = errno();
        if code == libc::EAGAIN || code == libc::EINTR {
            return Ok(0);
        }
        if batch_unsupported(code) && code != libc::EINVAL {
            perf::READER.rx_mode.store(1, Relaxed);
            *batch_fn = None; // 退回单包路径，本次不丢数据
        } else if fatal_errno(code) {
            return Err(io::Error::from_raw_os_error(code));
        } else {
            note_error(code);
            if code == libc::EINVAL {
                perf::READER.rx_mode.store(1, Relaxed);
                *batch_fn = None;
            }
            return Ok(0);
        }
    } else {
        perf::READER.rx_mode.store(1, Relaxed);
    }
    let mut count = 0;
    while count < want {
        let buf = &mut bufs[count];
        let mut single_iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: cap,
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut single_iov;
        msg.msg_iovlen = 1;
        let start = timing.then(Instant::now);
        let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
        if let Some(start) = start {
            perf::add(&perf::READER.rx_ns, perf::since(start));
        }
        perf::add(&perf::READER.rx_calls, 1);
        if n < 0 {
            let code = errno();
            if code == libc::EAGAIN {
                break;
            }
            if code == libc::EINTR {
                continue;
            }
            if fatal_errno(code) {
                return Err(io::Error::from_raw_os_error(code));
            }
            note_error(code);
            break;
        }
        let len = if msg.msg_flags & libc::MSG_TRUNC != 0 {
            0
        } else {
            n as usize
        };
        unsafe { buf.set_len(len) };
        count += 1;
    }
    Ok(count)
}

fn reader(shared: Arc<Shared>) {
    let fd = shared.fd.as_raw_fd();
    let cap = shared.frame_cap;
    let mut batch_fn = lookup_batch("recvmsg_x");
    perf::READER
        .rx_mode
        .store(if batch_fn.is_some() { 2 } else { 1 }, Relaxed);
    let mut bufs: Vec<Vec<u8>> = (0..RX_BATCH).map(|_| Vec::with_capacity(cap)).collect();
    let mut valid: Vec<Vec<u8>> = Vec::with_capacity(RX_BATCH);
    // 常驻栈上一次清零，消除每批 2.3 KiB 清零开销。
    let mut iov: [libc::iovec; RX_BATCH] = unsafe { std::mem::zeroed() };
    let mut hdrs: [MsgHdrX; RX_BATCH] = unsafe { std::mem::zeroed() };
    let mut last_errors = 0u64;
    let mut batch_count = 0u64;
    let sample_cpu = cfg!(feature = "perf-debug") || perf::debug_enabled();
    'outer: loop {
        match wait_fd(&shared, libc::POLLIN, -1) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => {
                shared.fail(e);
                break;
            }
        }
        let timing = perf::debug_enabled();
        loop {
            if shared.stopped() {
                break 'outer;
            }
            if timing {
                // 内核 utun 控制套接字接收缓冲里等着我们取走的包数（SO_NUMRCVPKT = 0x1112）
                let mut pending: libc::c_int = 0;
                let mut len = std::mem::size_of_val(&pending) as libc::socklen_t;
                if unsafe {
                    libc::getsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        0x1112,
                        (&mut pending as *mut libc::c_int).cast(),
                        &mut len,
                    )
                } == 0
                {
                    perf::sample_depth(
                        &perf::READER.kq_sum,
                        &perf::READER.kq_n,
                        &perf::READER.kq_max,
                        pending.max(0) as u64,
                    );
                }
            }
            let received = match read_frames(
                fd,
                &mut bufs,
                cap,
                &mut batch_fn,
                &mut iov,
                &mut hdrs,
                timing,
            ) {
                Ok(n) => n,
                Err(e) => {
                    shared.fail(e);
                    break 'outer;
                }
            };
            if received == 0 {
                if perf::SHARED.io_errors.load(Relaxed) != last_errors {
                    last_errors = perf::SHARED.io_errors.load(Relaxed);
                    std::thread::sleep(Duration::from_millis(1)); // 持续出错时不空转
                }
                break;
            }
            let mut batch_pkts = 0u64;
            let mut batch_bytes = 0u64;
            for buf in bufs.iter_mut().take(received) {
                let ok = !buf.is_empty() && decode_frame(buf).is_ok();
                if ok {
                    batch_pkts += 1;
                    batch_bytes += (buf.len() - AF_HEADER_LEN) as u64;
                    valid.push(std::mem::take(buf));
                } else {
                    buf.clear();
                }
            }
            if batch_pkts > 0 {
                perf::add(&perf::READER.rx_pkts, batch_pkts);
                perf::add(&perf::READER.rx_bytes, batch_bytes);
            }
            let mut need_wait = false;
            if !valid.is_empty() {
                let was_empty = {
                    let mut queue = shared.rx.queue.lock().unwrap();
                    let was_empty = queue.frames.is_empty();
                    queue.frames.append(&mut valid);
                    // 在同一次加锁中从回收池补齐交出去的缓冲，减少锁切换
                    for buf in bufs.iter_mut().take(received) {
                        if buf.capacity() == 0 {
                            if let Some(recycled) = queue.pool.pop() {
                                *buf = recycled;
                            }
                        }
                    }
                    need_wait = queue.frames.len() >= RX_QUEUE_MAX;
                    was_empty
                };
                // 仅在 0 → 非空边沿唤醒事件循环
                if was_empty {
                    shared.rx.ready.notify_one();
                }
                // 池不够时在锁外补分配
                for buf in bufs.iter_mut().take(received) {
                    if buf.capacity() == 0 {
                        *buf = Vec::with_capacity(cap);
                    }
                }
            }
            batch_count += 1;
            if sample_cpu && batch_count & 255 == 0 {
                perf::READER.reader_cpu_ns.store(perf::thread_cpu_ns(), Relaxed);
            }
            if need_wait {
                let mut queue = shared.rx.queue.lock().unwrap();
                while queue.frames.len() >= RX_QUEUE_MAX && !shared.stopped() {
                    queue.reader_waiting = true;
                    queue = shared
                        .rx
                        .space
                        .wait_timeout(queue, Duration::from_millis(20))
                        .unwrap()
                        .0;
                }
                queue.reader_waiting = false;
            }
            // `recvmsg_x(MSG_DONTWAIT)` 与回退 `recvmsg` 返回 `< RX_BATCH` 说明内核队列已空，回 `poll`。
            if received < RX_BATCH {
                break;
            }
        }
    }
    if sample_cpu {
        perf::READER.reader_cpu_ns.store(perf::thread_cpu_ns(), Relaxed);
    }
}

enum Sent {
    All,
    Dropped,
}

fn writer(shared: Arc<Shared>) {
    let fd = shared.fd.as_raw_fd();
    let mut batch_fn = lookup_batch("sendmsg_x");
    perf::WRITER
        .tx_mode
        .store(if batch_fn.is_some() { 2 } else { 1 }, Relaxed);
    let mut batch: Vec<TxFrame> = Vec::with_capacity(TX_BATCH);
    // 常驻栈上一次清零，消除每批 11.3 KiB 清零开销。
    let mut iov: [libc::iovec; TX_BATCH * 2] = unsafe { std::mem::zeroed() };
    let mut hdrs: [MsgHdrX; TX_BATCH] = unsafe { std::mem::zeroed() };
    let mut batch_count = 0u64;
    let sample_cpu = cfg!(feature = "perf-debug") || perf::debug_enabled();
    loop {
        let notify_done_after_lock = {
            let mut queue = shared.tx.queue.lock().unwrap();
            let mut pbuf_returned = false;
            // 在同一次加锁中把上一批已发帧还进 `done`；`Pbuf` 必须全量回传事件循环释放。
            if !batch.is_empty() {
                for frame in batch.drain(..) {
                    match frame {
                        TxFrame::Pbuf { .. } => {
                            queue.done.push(frame);
                            pbuf_returned = true;
                        }
                        TxFrame::Owned(pkt) => {
                            if queue.done.len() < TX_DONE_OWNED_MAX {
                                queue.done.push(TxFrame::Owned(pkt));
                            }
                        }
                    }
                }
            }
            if queue.packets.is_empty() && !shared.stopped() {
                while queue.packets.is_empty() && !shared.stopped() {
                    queue.idle = true;
                    if !queue.done.is_empty() && !shared.tx.done_pending.load(Relaxed) {
                        let (g, res) = shared
                            .tx
                            .ready
                            .wait_timeout(queue, TX_DONE_IDLE_FLUSH_WAIT)
                            .unwrap();
                        queue = g;
                        if res.timed_out()
                            && queue.packets.is_empty()
                            && !queue.done.is_empty()
                            && !shared.stopped()
                            && !shared.tx.done_pending.swap(true, Release)
                        {
                            // 释放锁后再唤醒事件循环，避免事件循环立刻在 tx.queue.lock() 上自旋竞争。
                            drop(queue);
                            shared.rx.ready.notify_one();
                            queue = shared.tx.queue.lock().unwrap();
                        }
                    } else {
                        queue = shared.tx.ready.wait(queue).unwrap();
                    }
                }
            }
            queue.idle = false;
            if shared.stopped() {
                break;
            }
            let notify_done = pbuf_returned
                && queue.done.len() >= TX_DONE_PBUF_NOTIFY
                && !shared.tx.done_pending.swap(true, Release);
            if perf::debug_enabled() {
                perf::sample_depth(
                    &perf::WRITER.tq_sum,
                    &perf::WRITER.tq_n,
                    &perf::WRITER.tq_max,
                    queue.packets.len() as u64,
                );
            }
            let take = queue.packets.len().min(TX_BATCH);
            for _ in 0..take {
                let frame = queue.packets.pop_front().unwrap();
                queue.bytes -= frame.ip_len();
                batch.push(frame);
            }
            notify_done
        };
        if notify_done_after_lock {
            shared.rx.ready.notify_one();
        }
        let timing = perf::debug_enabled();
        if let Err(e) = send_batch(&shared, fd, &batch, &mut batch_fn, &mut iov, &mut hdrs, timing) {
            // 错误退出前必须把 batch 内的帧（尤其是 Pbuf）放回 tx.done，由事件循环 Drop 统一释放。
            if !batch.is_empty() {
                let mut queue = shared.tx.queue.lock().unwrap();
                queue.done.append(&mut batch);
            }
            shared.fail(e);
            break;
        }
        batch_count += 1;
        if sample_cpu && batch_count & 255 == 0 {
            perf::WRITER.writer_cpu_ns.store(perf::thread_cpu_ns(), Relaxed);
        }
    }
    // 防御性兜底：退出前归还任何残留帧到 `tx.done`，绝不在写线程丢弃 `TxFrame::Pbuf`。
    if !batch.is_empty() {
        let mut queue = shared.tx.queue.lock().unwrap();
        queue.done.append(&mut batch);
    }
    if sample_cpu {
        perf::WRITER.writer_cpu_ns.store(perf::thread_cpu_ns(), Relaxed);
    }
}

/// 诊断心跳：每 250 ms 把计数与队列长度写到临时目录，仅 `perf-debug` 特性下编入。
#[cfg(feature = "perf-debug")]
fn heartbeat(shared: Arc<Shared>) {
    let path = std::env::temp_dir().join("oryn-perf-heartbeat.json");
    let mut seq = 0u64;
    while !shared.stopped() {
        let _ = wait_fd_timeout(&shared, 250);
        seq += 1;
        let rx_len = shared
            .rx
            .queue
            .try_lock()
            .map(|q| q.frames.len() as i64)
            .unwrap_or(-1);
        let (tx_len, tx_idle) = shared
            .tx
            .queue
            .try_lock()
            .map(|q| (q.packets.len() as i64, q.idle))
            .unwrap_or((-1, false));
        let mut value = perf::snapshot_with_detail(true);
        value["seq"] = seq.into();
        value["rx_queue"] = rx_len.into();
        value["tx_queue"] = tx_len.into();
        value["tx_idle"] = tx_idle.into();
        value["error"] = shared
            .error
            .try_lock()
            .map(|e| e.as_ref().map(|e| e.to_string()))
            .unwrap_or(None)
            .into();
        let _ = std::fs::write(&path, value.to_string());
    }
}

/// 只睡眠，被停止管道叫醒时提前返回。
#[cfg(feature = "perf-debug")]
fn wait_fd_timeout(shared: &Shared, ms: libc::c_int) -> io::Result<()> {
    let mut fds = [libc::pollfd {
        fd: shared.wake_read.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }];
    unsafe { libc::poll(fds.as_mut_ptr(), 1, ms) };
    Ok(())
}

#[inline]
fn af_header_ptr(packet: &[u8]) -> *mut libc::c_void {
    let hdr = if packet[0] >> 4 == 6 {
        &AF_V6_HDR
    } else {
        &AF_V4_HDR
    };
    hdr.as_ptr().cast_mut().cast()
}

/// 发送整批；内核缓冲满（`EAGAIN`）时等待可写，`ENOBUFS` 丢弃该包（TCP 会重传）。
/// 零拷贝 `TxFrame::Pbuf` 仅用单个 `iovec`，独占 `TxFrame::Owned` 用 2 个 `iovec`。
fn send_batch(
    shared: &Shared,
    fd: RawFd,
    batch: &[TxFrame],
    batch_fn: &mut Option<BatchFn>,
    iov: &mut [libc::iovec; TX_BATCH * 2],
    hdrs: &mut [MsgHdrX; TX_BATCH],
    timing: bool,
) -> io::Result<()> {
    let mut index = 0;
    while index < batch.len() {
        if shared.stopped() {
            return Ok(());
        }
        if let Some(call) = *batch_fn {
            let count = (batch.len() - index).min(TX_BATCH);
            let mut iov_idx = 0usize;
            for i in 0..count {
                match &batch[index + i] {
                    TxFrame::Pbuf { data, len, .. } => {
                        iov[iov_idx] = libc::iovec {
                            iov_base: (*data).cast_mut().cast(),
                            iov_len: *len,
                        };
                        hdrs[i].msg_iov = &mut iov[iov_idx];
                        hdrs[i].msg_iovlen = 1;
                        hdrs[i].msg_flags = 0;
                        hdrs[i].msg_datalen = *len;
                        iov_idx += 1;
                    }
                    TxFrame::Owned(packet) => {
                        iov[iov_idx] = libc::iovec {
                            iov_base: af_header_ptr(packet),
                            iov_len: AF_HEADER_LEN,
                        };
                        iov[iov_idx + 1] = libc::iovec {
                            iov_base: packet.as_ptr().cast_mut().cast(),
                            iov_len: packet.len(),
                        };
                        hdrs[i].msg_iov = &mut iov[iov_idx];
                        hdrs[i].msg_iovlen = 2;
                        hdrs[i].msg_flags = 0;
                        hdrs[i].msg_datalen = AF_HEADER_LEN + packet.len();
                        iov_idx += 2;
                    }
                }
            }
            let start = timing.then(Instant::now);
            let n = unsafe {
                call(
                    fd,
                    hdrs.as_mut_ptr(),
                    count as libc::c_uint,
                    libc::MSG_DONTWAIT,
                )
            };
            if let Some(start) = start {
                perf::add(&perf::WRITER.tx_ns, perf::since(start));
            }
            perf::add(&perf::WRITER.tx_calls, 1);
            if n > 0 {
                let sent = n as usize;
                let mut sent_bytes = 0u64;
                for frame in &batch[index..index + sent] {
                    sent_bytes += frame.ip_len() as u64;
                }
                perf::add(&perf::WRITER.tx_pkts, sent as u64);
                perf::add(&perf::WRITER.tx_bytes, sent_bytes);
                index += sent;
                continue;
            }
            let code = if n == 0 { libc::EAGAIN } else { errno() };
            match code {
                libc::EINTR => continue,
                libc::EAGAIN => {
                    perf::add(&perf::WRITER.tx_wouldblock, 1);
                    if !wait_fd(shared, libc::POLLOUT, 100)? {
                        return Ok(());
                    }
                    continue;
                }
                libc::ENOBUFS => {
                    oryn_netstack::utun::BUFFER_FULL_DROPS.fetch_add(1, Relaxed);
                    index += 1; // 丢弃队首，继续
                    continue;
                }
                c if batch_unsupported(c) => {
                    perf::WRITER.tx_mode.store(1, Relaxed);
                    *batch_fn = None;
                    note_error(c);
                    continue;
                }
                c if fatal_errno(c) => return Err(io::Error::from_raw_os_error(c)),
                c => {
                    note_error(c);
                    index += 1; // 丢弃队首，继续
                    continue;
                }
            }
        }
        match send_one(shared, fd, &batch[index], timing)? {
            Sent::All => {
                perf::add(&perf::WRITER.tx_pkts, 1);
                perf::add(&perf::WRITER.tx_bytes, batch[index].ip_len() as u64);
            }
            Sent::Dropped => {}
        }
        index += 1;
    }
    Ok(())
}

fn send_one(shared: &Shared, fd: RawFd, frame: &TxFrame, timing: bool) -> io::Result<Sent> {
    let mut iov = [
        libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        },
        libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        },
    ];
    let iovlen = match frame {
        TxFrame::Pbuf { data, len, .. } => {
            iov[0] = libc::iovec {
                iov_base: (*data).cast_mut().cast(),
                iov_len: *len,
            };
            1
        }
        TxFrame::Owned(packet) => {
            iov[0] = libc::iovec {
                iov_base: af_header_ptr(packet),
                iov_len: AF_HEADER_LEN,
            };
            iov[1] = libc::iovec {
                iov_base: packet.as_ptr().cast_mut().cast(),
                iov_len: packet.len(),
            };
            2
        }
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = iov.as_mut_ptr();
    msg.msg_iovlen = iovlen;
    loop {
        let start = timing.then(Instant::now);
        let n = unsafe { libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT) };
        if let Some(start) = start {
            perf::add(&perf::WRITER.tx_ns, perf::since(start));
        }
        perf::add(&perf::WRITER.tx_calls, 1);
        if n >= 0 {
            return Ok(Sent::All);
        }
        match errno() {
            libc::EINTR => continue,
            libc::EAGAIN => {
                perf::add(&perf::WRITER.tx_wouldblock, 1);
                if !wait_fd(shared, libc::POLLOUT, 100)? {
                    return Ok(Sent::Dropped);
                }
            }
            libc::ENOBUFS => {
                oryn_netstack::utun::BUFFER_FULL_DROPS.fetch_add(1, Relaxed);
                return Ok(Sent::Dropped);
            }
            c if fatal_errno(c) => return Err(io::Error::from_raw_os_error(c)),
            c => {
                note_error(c);
                return Ok(Sent::Dropped);
            }
        }
    }
}

/// 事件循环使用的 utun 驱动：Apple 平台用读写线程，其余平台（Android）与回退路径用事件循环内 `poll` 读写。
pub enum UtunIo {
    Threads(UtunThreads),
    Poll(crate::utun_runtime::UtunRuntime),
}

impl UtunIo {
    pub fn from_fd(fd: RawFd, mtu: u16) -> io::Result<Self> {
        #[cfg(target_vendor = "apple")]
        {
            if std::env::var_os("ORYN_UTUN_POLL").is_none() {
                return Ok(Self::Threads(UtunThreads::from_fd(fd, mtu)?));
            }
        }
        let _ = mtu;
        Ok(Self::Poll(crate::utun_runtime::UtunRuntime::from_fd(fd)?))
    }

    #[inline]
    pub fn supports_zero_copy_tx(&self) -> bool {
        matches!(self, Self::Threads(_))
    }

    pub async fn next(&mut self, stack: &LwipStack) -> io::Result<usize> {
        match self {
            Self::Threads(io) => io.next(stack).await,
            Self::Poll(io) => io.next(stack).await,
        }
    }

    pub fn for_each_received(&self, mut f: impl FnMut(&[u8])) {
        match self {
            Self::Threads(io) => io.for_each_received(f),
            Self::Poll(io) => io.received().iter().for_each(|p| f(p)),
        }
    }

    pub fn enqueue(&mut self, packets: Vec<Vec<u8>>, stack: &LwipStack) -> io::Result<()> {
        match self {
            Self::Threads(io) => io.enqueue(packets, stack),
            Self::Poll(io) => io.enqueue(packets, stack),
        }
    }

    pub fn enqueue_frames(&mut self, frames: Vec<TxFrame>, stack: &LwipStack) -> io::Result<()> {
        match self {
            Self::Threads(io) => io.enqueue_frames(frames, stack),
            Self::Poll(_) => {
                stack.recycle_tx_batch(frames);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "zero-copy TX is only supported with UtunThreads",
                ))
            }
        }
    }

    pub fn trim_pools(&mut self, max_rx_pool: usize, max_tx_done: usize, stack: &LwipStack) {
        if let Self::Threads(io) = self {
            io.trim_pools(max_rx_pool, max_tx_done, stack);
        }
    }
}
