//! 基于 lwIP pcb 的 TCP 流，实现 `AsyncRead + AsyncBufRead + AsyncWrite`。
//!
//! 生命周期：lwIP 回调通过 `tcp_arg` 持有 [`ConnState`] 的一份强引用。
//! - lwIP 释放 pcb 时（`err` 回调）释放这份引用；
//! - Rust 侧最后一个句柄（[`LwipTcpStream`] 或拆分后的 [`LwipReadHalf`] / [`LwipWriteHalf`]）Drop 时，
//!   先解除回调再关闭 pcb，同样释放这份引用。
//!
//! 所有 lwIP 调用都在不持有 `RefCell` 借用的情况下进行，避免回调重入时冲突。

use std::cell::{Cell, RefCell};
use std::ffi::c_void;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};

use crate::lwip::{self, err_t, pbuf, tcp_pcb, ERR_CLSD, ERR_MEM, ERR_OK};
use crate::stack::StackShared;

/// 与 lwipopts.h 的 TCP_SND_BUF 一致（1 MiB 支撑 20+ Gbps 下行 BDP）。
const SND_BUF: usize = 1024 * 1024;
/// 所有正在发送的连接共享的在途数据预算，以及单连接下限。
///
/// 768 KiB 总预算（≤ ~192 包）在 0.25 ms RTT 下释放 25.17 Gbps 理论下行 BDP，
/// 同时避免 4–8 流高并发突发超过内核单次缓冲上限导致 ENOBUFS 丢包与 RTO。
const SEND_BUDGET: usize = 768 * 1024;
const SEND_MIN: usize = 32 * 1024;
/// 新连接的初始接收窗口（与握手里不带缩放的 65535 一致）。
///
/// lwIP 的接收窗口是「窗口 + 已缓冲」守恒的：消费多少放行多少，窗口自己不会变大，所以初始值就是上限。
/// 这里做接收窗口的“慢启动”（见 `ack_consumed`）：relay 读完后缓冲不超过窗口一半时额外多放行，直到 `RCV_WND_MAX`；
/// 对端慢、缓冲一直排不空的连接保持小窗口，避免很多慢连接各自缓冲 1 MiB。
const INITIAL_RCV_WND: u32 = 65535;
const RCV_WND_MAX: u32 = 1020 * 1024;

fn send_cap(senders: u32) -> usize {
    (SEND_BUDGET / senders.max(1) as usize).clamp(SEND_MIN, SND_BUF)
}

struct ConnState {
    /// Rust 侧仍存活的句柄数（未拆分时为 1，拆分为读写两半后为 2）；归零时关闭 pcb。
    open_halves: Cell<u8>,
    /// 是否已计入 `StackShared::senders`（有未确认数据）。
    sending: Cell<bool>,
    /// 延迟刷出模式下是否存在尚未调用 `oryn_tcp_flush` 的待发数据。
    unsent_dirty: Cell<bool>,
    /// 最近一个 `on_poll` 周期（1 秒）内是否收到过应用侧数据；空闲后自动释放空的接收缓冲。
    recv_touched: Cell<bool>,
    /// 是否已挂载 `tcp_poll` 回调：仅在有待释放的 `RecvBuffer` 或遇到 `ERR_MEM` 时挂载，
    /// 静默长连接卸载 `on_poll` 后 lwIP 即可完全停掉 250ms TCP 定时器（0 唤醒省电）。
    poll_armed: Cell<bool>,
    /// 写路径是否因 `ERR_MEM` 等待 `on_poll` 重试唤醒。
    mem_wait: Cell<bool>,
    /// 当前放行的接收窗口总量（窗口 + 已缓冲），从 `INITIAL_RCV_WND` 起按需增长。
    rcv_window: Cell<u32>,
    pcb: Cell<*mut tcp_pcb>,
    recv: RefCell<RecvBuffer>,
    eof: Cell<bool>,
    error: Cell<Option<err_t>>,
    read_waker: RefCell<Option<Waker>>,
    write_waker: RefCell<Option<Waker>>,
    tx_shutdown: Cell<bool>,
    /// 读半端先于写半端释放时是否仍残留未消费的接收字节。
    unconsumed_rx: Cell<bool>,
    stack: Weak<StackShared>,
}

/// 可复用的接收缓冲。旧路径为每个 lwIP pbuf 分配临时 `Vec`，再复制进
/// `VecDeque`；现在由连接持有存储，保留 lwIP 的 TCP 背压，同时消除每包分配。
struct RecvBuffer {
    data: Vec<u8>,
    offset: usize,
}

impl RecvBuffer {
    fn new() -> Self {
        Self {
            data: Vec::new(),
            offset: 0,
        }
    }

    fn available(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }

    fn compact_for(&mut self, additional: usize) {
        if self.offset == 0 {
            return;
        }
        let spare = self.data.capacity().saturating_sub(self.data.len());
        if spare < additional && self.offset >= self.data.len() / 2 {
            let remaining = self.available();
            self.data.copy_within(self.offset.., 0);
            self.data.truncate(remaining);
            self.offset = 0;
        }
    }

    unsafe fn append_pbuf(&mut self, p: *const pbuf, len: usize) -> usize {
        self.compact_for(len);
        self.data.reserve(len);
        let old_len = self.data.len();
        let dst = self.data.spare_capacity_mut().as_mut_ptr() as *mut c_void;
        let copied = lwip::oryn_pbuf_copy_all(p, dst) as usize;
        debug_assert_eq!(copied, len);
        self.data.set_len(old_len + copied);
        copied
    }

    fn read_into(&mut self, buf: &mut ReadBuf<'_>) -> usize {
        let n = self.available().min(buf.remaining());
        if n == 0 {
            return 0;
        }
        buf.put_slice(&self.data[self.offset..self.offset + n]);
        self.offset += n;
        if self.offset == self.data.len() {
            self.data.clear();
            self.offset = 0;
        }
        n
    }
}

/// `AsyncBufRead` 正在被消费的接收块：通过与 `ConnState::recv` O(1) 交换缓冲，
/// 避免额外整块拷贝，也不在 `.await` 期间持有 `RefCell` 借用。
struct ReadActive {
    data: Vec<u8>,
    offset: usize,
}

impl ReadActive {
    fn new() -> Self {
        Self {
            data: Vec::new(),
            offset: 0,
        }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }

    fn poll_fill_buf<'a>(
        &'a mut self,
        state: &ConnState,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<&'a [u8]>> {
        if self.offset < self.data.len() {
            return Poll::Ready(Ok(&self.data[self.offset..]));
        }
        self.data.clear();
        self.offset = 0;
        {
            let mut recv = state.recv.borrow_mut();
            if recv.available() > 0 {
                std::mem::swap(&mut self.data, &mut recv.data);
                self.offset = recv.offset;
                recv.offset = 0;
            }
        }
        if self.offset < self.data.len() {
            return Poll::Ready(Ok(&self.data[self.offset..]));
        }
        if state.eof.get() {
            return Poll::Ready(Ok(&[]));
        }
        if state.error.get().is_some() || state.pcb.get().is_null() {
            return Poll::Ready(Err(state.io_error()));
        }
        *state.read_waker.borrow_mut() = Some(cx.waker().clone());
        Poll::Pending
    }

    fn consume(&mut self, state: &ConnState, amt: usize) {
        let n = amt.min(self.remaining());
        if n == 0 {
            return;
        }
        self.offset += n;
        if self.offset == self.data.len() {
            self.data.clear();
            self.offset = 0;
            let mut recv = state.recv.borrow_mut();
            if recv.available() == 0 {
                // 无积压时把容量更大的单份缓冲交回 RecvBuffer 复用并释放多余缓冲；
                // 连接空闲 1 秒后 on_poll 会进一步释放 RecvBuffer，使空闲连接不长期占内存。
                if self.data.capacity() > recv.data.capacity() {
                    std::mem::swap(&mut self.data, &mut recv.data);
                }
                if self.data.capacity() > 0 {
                    self.data = Vec::new();
                }
            }
        }
        state.ack_consumed(n, self.remaining());
    }

    fn poll_read(
        &mut self,
        state: &ConnState,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.remaining() > 0 {
            let n = self.remaining().min(buf.remaining());
            buf.put_slice(&self.data[self.offset..self.offset + n]);
            self.consume(state, n);
            return Poll::Ready(Ok(()));
        }
        let n = state.recv.borrow_mut().read_into(buf);
        if n > 0 {
            state.ack_consumed(n, 0);
            return Poll::Ready(Ok(()));
        }
        if state.eof.get() {
            return Poll::Ready(Ok(()));
        }
        if state.error.get().is_some() || state.pcb.get().is_null() {
            return Poll::Ready(Err(state.io_error()));
        }
        *state.read_waker.borrow_mut() = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl ConnState {
    /// 进入 / 离开“有未确认数据”状态时维护全局计数。
    fn set_sending(&self, on: bool) {
        if self.sending.replace(on) == on {
            return;
        }
        if let Some(s) = self.stack.upgrade() {
            let n = s.senders.get();
            s.senders.set(if on { n + 1 } else { n.saturating_sub(1) });
        }
    }

    fn wake_read(&self) {
        if let Some(w) = self.read_waker.borrow_mut().take() {
            w.wake();
        }
    }

    fn wake_write(&self) {
        if let Some(w) = self.write_waker.borrow_mut().take() {
            w.wake();
        }
    }

    fn arm_poll(&self, pcb: *mut tcp_pcb) {
        if !pcb.is_null() && !self.poll_armed.replace(true) {
            unsafe { lwip::tcp_poll(pcb, Some(on_poll), lwip::TCP_POLL_INTERVAL) };
        }
    }

    fn disarm_poll(&self, pcb: *mut tcp_pcb) {
        if !pcb.is_null() && self.poll_armed.replace(false) {
            unsafe { lwip::tcp_poll(pcb, None, 0) };
        }
    }

    /// 解除 lwIP 回调并释放 lwIP 持有的引用，返回 pcb（可能为空）。
    fn detach(&self) -> *mut tcp_pcb {
        self.set_sending(false);
        self.unsent_dirty.set(false);
        self.poll_armed.set(false);
        self.mem_wait.set(false);
        let pcb = self.pcb.replace(std::ptr::null_mut());
        if !pcb.is_null() {
            unsafe {
                lwip::tcp_arg(pcb, std::ptr::null_mut());
                lwip::tcp_recv(pcb, None);
                lwip::tcp_sent(pcb, None);
                lwip::tcp_err(pcb, None);
                lwip::tcp_poll(pcb, None, 0);
                drop(Rc::from_raw(self as *const ConnState));
            }
        }
        pcb
    }

    /// 释放一个 Rust 侧句柄；最后一个句柄离开时关闭 pcb。
    fn release_half(&self, active_unconsumed: bool) {
        if active_unconsumed {
            self.unconsumed_rx.set(true);
        }
        let prev = self.open_halves.get();
        if prev <= 1 {
            self.open_halves.set(0);
            let dirty = self.unsent_dirty.replace(false);
            let has_unconsumed_rx = self.unconsumed_rx.get() || self.recv.borrow().available() > 0;
            let pcb = self.detach();
            if !pcb.is_null() {
                unsafe {
                    if dirty {
                        lwip::oryn_tcp_flush(pcb);
                    }
                    if lwip::oryn_tcp_close(pcb, has_unconsumed_rx as std::ffi::c_int) != ERR_OK {
                        lwip::tcp_abort(pcb);
                    }
                }
            }
        } else {
            self.open_halves.set(prev - 1);
        }
    }

    fn io_error(&self) -> io::Error {
        match self.error.get() {
            Some(lwip::ERR_RST) => io::ErrorKind::ConnectionReset.into(),
            Some(lwip::ERR_ABRT) => io::ErrorKind::ConnectionAborted.into(),
            Some(e) => io::Error::other(format!("lwIP error {e}")),
            None => io::ErrorKind::NotConnected.into(),
        }
    }

    fn ack_received(&self, mut n: usize) {
        let pcb = self.pcb.get();
        if pcb.is_null() {
            return;
        }
        while n > 0 {
            let chunk = n.min(u16::MAX as usize);
            unsafe { lwip::tcp_recved(pcb, chunk as u16) };
            n -= chunk;
        }
    }

    fn ack_consumed(&self, amt: usize, active_remaining: usize) {
        if amt == 0 {
            return;
        }
        let window = self.rcv_window.get();
        // 消费者跟得上（读完后缓冲不超过窗口一半）才增长；稳定传输时新数据一直在来，缓冲很难读空
        let buffered = active_remaining + self.recv.borrow().available();
        let keeping_up = buffered <= window as usize / 2;
        let extra = if keeping_up {
            (RCV_WND_MAX - window).min(amt as u32)
        } else {
            0
        };
        self.rcv_window.set(window + extra);
        self.ack_received(amt + extra as usize);
    }

    fn poll_write(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        defer_flush: bool,
    ) -> Poll<io::Result<usize>> {
        let pcb = self.pcb.get();
        if pcb.is_null() || self.error.get().is_some() {
            return Poll::Ready(Err(self.io_error()));
        }
        if self.tx_shutdown.get() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let space = unsafe { lwip::oryn_tcp_sndbuf(pcb) } as usize;
        let inflight = SND_BUF.saturating_sub(space);
        let senders = self.stack.upgrade().map_or(1, |s| s.senders.get());
        let allowed = send_cap(senders).saturating_sub(inflight).min(space);
        if allowed == 0 {
            if self.unsent_dirty.replace(false) {
                unsafe { lwip::oryn_tcp_flush(pcb) };
            }
            *self.write_waker.borrow_mut() = Some(cx.waker().clone());
            return Poll::Pending;
        }
        // 分段写入超过 u16::MAX 的切片（例如 64 KiB = 65536）：
        // 中间块带 TCP_WRITE_FLAG_MORE，避免旧路径拆成 65535 + 1 产生 1 字节残包。
        let total = buf.len().min(allowed);
        let mut written = 0usize;
        let mut hit_mem = false;
        while written < total {
            let rem = total - written;
            let chunk = rem.min(u16::MAX as usize);
            let mut flags = lwip::TCP_WRITE_FLAG_COPY;
            if defer_flush || written + chunk < total {
                flags |= lwip::TCP_WRITE_FLAG_MORE;
            }
            let err = unsafe {
                lwip::tcp_write(
                    pcb,
                    buf.as_ptr().add(written) as *const c_void,
                    chunk as u16,
                    flags,
                )
            };
            if err == ERR_MEM {
                hit_mem = true;
                break;
            }
            if err != ERR_OK {
                if written > 0 {
                    break;
                }
                return Poll::Ready(Err(io::Error::other(format!("tcp_write failed: {err}"))));
            }
            written += chunk;
        }
        if written == 0 {
            // 内存或队列已满：按需挂载 on_poll 等待 sent / poll 回调唤醒
            self.mem_wait.set(true);
            self.arm_poll(pcb);
            *self.write_waker.borrow_mut() = Some(cx.waker().clone());
            self.unsent_dirty.set(false);
            unsafe { lwip::oryn_tcp_flush(pcb) };
            return Poll::Pending;
        }
        if hit_mem {
            self.mem_wait.set(true);
            self.arm_poll(pcb);
        } else {
            self.mem_wait.set(false);
        }
        self.set_sending(true);
        if !defer_flush || hit_mem || written == allowed {
            self.unsent_dirty.set(false);
            if defer_flush {
                unsafe { lwip::oryn_tcp_flush(pcb) };
            } else {
                unsafe { lwip::tcp_output(pcb) };
            }
        } else {
            self.unsent_dirty.set(true);
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush_output(&self) -> Poll<io::Result<()>> {
        if self.unsent_dirty.replace(false) {
            let pcb = self.pcb.get();
            if !pcb.is_null() {
                unsafe { lwip::oryn_tcp_flush(pcb) };
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown_tx(&self) -> Poll<io::Result<()>> {
        let pcb = self.pcb.get();
        if !pcb.is_null() && !self.tx_shutdown.replace(true) {
            if self.unsent_dirty.replace(false) {
                unsafe { lwip::oryn_tcp_flush(pcb) };
            }
            unsafe { lwip::tcp_shutdown(pcb, 0, 1) };
        }
        Poll::Ready(Ok(()))
    }
}

pub struct LwipTcpStream {
    state: Rc<ConnState>,
    active: ReadActive,
    /// 应用原本要连接的地址（即 Flow 的目的地址）。
    local: SocketAddr,
    /// 应用的源地址。
    remote: SocketAddr,
}

/// 拆分后的只读半端（无锁、零额外堆分配，支持零拷贝 `AsyncBufRead`）。
pub struct LwipReadHalf {
    state: Rc<ConnState>,
    active: ReadActive,
}

/// 拆分后的只写半端（无锁、零额外堆分配，可选延迟合并刷出）。
pub struct LwipWriteHalf {
    state: Rc<ConnState>,
    defer_flush: bool,
}

impl LwipTcpStream {
    /// 在 accept 回调中接管新连接。
    pub(crate) unsafe fn attach(pcb: *mut tcp_pcb, stack: Weak<StackShared>) -> Self {
        let (local, remote) = endpoints(pcb);
        let state = Rc::new(ConnState {
            open_halves: Cell::new(1),
            sending: Cell::new(false),
            unsent_dirty: Cell::new(false),
            recv_touched: Cell::new(false),
            poll_armed: Cell::new(false),
            mem_wait: Cell::new(false),
            rcv_window: Cell::new(INITIAL_RCV_WND),
            pcb: Cell::new(pcb),
            recv: RefCell::new(RecvBuffer::new()),
            eof: Cell::new(false),
            error: Cell::new(None),
            read_waker: RefCell::new(None),
            write_waker: RefCell::new(None),
            tx_shutdown: Cell::new(false),
            unconsumed_rx: Cell::new(false),
            stack,
        });
        let arg = Rc::into_raw(state.clone()) as *mut c_void;
        lwip::tcp_arg(pcb, arg);
        lwip::tcp_recv(pcb, Some(on_recv));
        lwip::tcp_sent(pcb, Some(on_sent));
        lwip::tcp_err(pcb, Some(on_err));
        lwip::oryn_tcp_nagle_disable(pcb);
        lwip::oryn_tcp_init_rcv_wnd(pcb, INITIAL_RCV_WND);
        LwipTcpStream {
            state,
            active: ReadActive::new(),
            local,
            remote,
        }
    }

    /// Flow 的目的地址。
    pub fn destination(&self) -> SocketAddr {
        self.local
    }

    /// Flow 的源地址。
    pub fn source(&self) -> SocketAddr {
        self.remote
    }

    /// 零锁拆分为独立的读写两半，避免 `tokio::io::split` 的 `Arc<BiLock>` 分配与原子竞争。
    pub fn split(mut self) -> (LwipReadHalf, LwipWriteHalf) {
        // 先置为 3，构造两个半端后 self 在函数末尾 Drop 减为 2。
        self.state.open_halves.set(3);
        let active = std::mem::replace(&mut self.active, ReadActive::new());
        let read = LwipReadHalf {
            state: self.state.clone(),
            active,
        };
        let write = LwipWriteHalf {
            state: self.state.clone(),
            defer_flush: false,
        };
        (read, write)
    }

    /// 发送 RST 立即终止连接（用于 REJECT）。
    pub fn abort(self) {
        let pcb = self.state.detach();
        if !pcb.is_null() {
            unsafe { lwip::tcp_abort(pcb) };
        }
    }
}

impl LwipWriteHalf {
    /// 允许把相邻多次 `poll_write` 合并进 lwIP `unsent` 尾部（减少跨块半包与 `tcp_output` 次数）。
    /// 调用方必须保证在等待下一批数据前调用 `poll_flush`（如 `relay` 的 `CopyBuf`）。
    pub fn set_deferred_flush(&mut self, enabled: bool) {
        self.defer_flush = enabled;
    }
}

impl Drop for LwipTcpStream {
    fn drop(&mut self) {
        self.state.release_half(self.active.remaining() > 0);
    }
}

impl Drop for LwipReadHalf {
    fn drop(&mut self) {
        self.state.release_half(self.active.remaining() > 0);
    }
}

impl Drop for LwipWriteHalf {
    fn drop(&mut self) {
        self.state.release_half(false);
    }
}

impl AsyncRead for LwipTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.active.poll_read(&this.state, cx, buf)
    }
}

impl AsyncBufRead for LwipTcpStream {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        this.active.poll_fill_buf(&this.state, cx)
    }

    fn consume(self: Pin<&mut Self>, amt: usize) {
        let this = self.get_mut();
        this.active.consume(&this.state, amt);
    }
}

impl AsyncWrite for LwipTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.state.poll_write(cx, buf, false)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.state.poll_flush_output()
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.state.poll_shutdown_tx()
    }
}

impl AsyncRead for LwipReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.active.poll_read(&this.state, cx, buf)
    }
}

impl AsyncBufRead for LwipReadHalf {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        this.active.poll_fill_buf(&this.state, cx)
    }

    fn consume(self: Pin<&mut Self>, amt: usize) {
        let this = self.get_mut();
        this.active.consume(&this.state, amt);
    }
}

impl AsyncWrite for LwipWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.state.poll_write(cx, buf, self.defer_flush)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.state.poll_flush_output()
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.state.poll_shutdown_tx()
    }
}

unsafe fn endpoints(pcb: *mut tcp_pcb) -> (SocketAddr, SocketAddr) {
    let mut la = [0u8; 16];
    let mut ra = [0u8; 16];
    let (mut lp, mut rp) = (0u16, 0u16);
    let family = lwip::oryn_tcp_endpoints(pcb, la.as_mut_ptr(), &mut lp, ra.as_mut_ptr(), &mut rp);
    let ip = |a: [u8; 16]| -> IpAddr {
        if family == 6 {
            IpAddr::V6(Ipv6Addr::from(a))
        } else {
            IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3]))
        }
    };
    (SocketAddr::new(ip(la), lp), SocketAddr::new(ip(ra), rp))
}

unsafe fn state<'a>(arg: *mut c_void) -> Option<&'a ConnState> {
    (arg as *const ConnState).as_ref()
}

unsafe extern "C" fn on_recv(
    arg: *mut c_void,
    pcb: *mut tcp_pcb,
    p: *mut pbuf,
    _err: err_t,
) -> err_t {
    let Some(st) = state(arg) else {
        // 已解除绑定：丢弃数据
        if !p.is_null() {
            lwip::tcp_recved(pcb, lwip::oryn_pbuf_tot_len(p));
            lwip::pbuf_free(p);
        }
        return ERR_OK;
    };
    if p.is_null() {
        st.eof.set(true);
        st.wake_read();
        return ERR_OK;
    }
    st.recv_touched.set(true);
    let len = lwip::oryn_pbuf_tot_len(p) as usize;
    let copied = st.recv.borrow_mut().append_pbuf(p, len);
    lwip::pbuf_free(p);
    if copied != len {
        st.error.set(Some(ERR_MEM));
    }
    // 分配了接收缓冲后按需挂接 on_poll，以便连接转为空闲 1 秒后释放堆容量并自行撤除回调
    st.arm_poll(pcb);
    st.wake_read();
    ERR_OK
}

unsafe extern "C" fn on_sent(arg: *mut c_void, pcb: *mut tcp_pcb, _len: u16) -> err_t {
    if let Some(st) = state(arg) {
        if lwip::oryn_tcp_sndbuf(pcb) as usize >= SND_BUF {
            st.set_sending(false); // 全部确认
        }
        st.wake_write();
    }
    ERR_OK
}

unsafe extern "C" fn on_poll(arg: *mut c_void, pcb: *mut tcp_pcb) -> err_t {
    if let Some(st) = state(arg) {
        // 连续 1 秒无入站数据且缓冲已排空时释放堆容量，避免长连接空闲后滞留数百 KiB 内存。
        let mut can_disarm = !st.mem_wait.get();
        if !st.recv_touched.replace(false) {
            if let Ok(mut recv) = st.recv.try_borrow_mut() {
                if recv.available() == 0 {
                    if recv.data.capacity() > 0 {
                        recv.data = Vec::new();
                    }
                } else {
                    can_disarm = false;
                }
            } else {
                can_disarm = false;
            }
        } else {
            can_disarm = false;
        }
        if can_disarm {
            st.disarm_poll(pcb);
        }
        st.wake_write();
    }
    ERR_OK
}

/// lwIP 已释放 pcb（RST、超时、正常关闭等）。
unsafe extern "C" fn on_err(arg: *mut c_void, err: err_t) {
    if arg.is_null() {
        return;
    }
    let st = Rc::from_raw(arg as *const ConnState);
    st.set_sending(false);
    st.unsent_dirty.set(false);
    st.pcb.set(std::ptr::null_mut());
    if err == ERR_CLSD {
        st.eof.set(true);
    } else {
        st.error.set(Some(err));
    }
    st.wake_read();
    st.wake_write();
    // st 在这里被 drop，释放 lwIP 持有的引用
}
