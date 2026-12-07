//! lwIP 用户态协议栈。进程内同一时刻只允许一个实例，且只能在创建它的线程上使用。

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use log::{debug, warn};
use tokio::sync::Notify;

use crate::lwip::{self, err_t, tcp_pcb, ERR_ABRT, ERR_OK, ERR_VAL};
use crate::packet::{self, Parsed};
use crate::tcp::LwipTcpStream;
use crate::{NetStack, UdpDatagram};

static IN_USE: AtomicBool = AtomicBool::new(false);

/// 监听端口数上限，须不大于 lwipopts.h 的 MEMP_NUM_TCP_PCB_LISTEN。
const MAX_LISTENERS: usize = 120;
/// 待取走的新连接上限。
const MAX_PENDING_ACCEPT: usize = 256;
/// 待写回隧道的包数上限。
const MAX_OUTPUT_PACKETS: usize = 4096;
const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// 仅复用不超过虚拟接口 MTU（iOS 上限 4064 + 余量）的包；不把拥塞/大包高水位变成常驻内存。
/// 池最多保留 512 个（≈ 2 MiB）：4 KiB 的包每个都走 malloc/free 时，真机采样里 madvise 占事件循环线程约 10%。
const MAX_RECYCLED_PACKETS: usize = 512;
const MAX_RECYCLED_CAPACITY: usize = 4160;
const MAX_RECYCLED_BATCH: usize = 512;
/// 待处理的 UDP 数据报上限。
const MAX_PENDING_UDP: usize = 1024;
const MAX_PENDING_UDP_BYTES: usize = 1024 * 1024;
/// 定时器最长休眠。
const MAX_TIMER_SLEEP: Duration = Duration::from_millis(1000);

pub(crate) struct StackShared {
    output: RefCell<Vec<Vec<u8>>>,
    recycled: RefCell<Vec<Vec<u8>>>,
    output_bytes: Cell<usize>,
    output_dropped: Cell<u64>,
    accepted: RefCell<VecDeque<LwipTcpStream>>,
    udp_in: RefCell<VecDeque<UdpDatagram>>,
    udp_in_bytes: Cell<usize>,
    listeners: RefCell<HashMap<u16, Listener>>,
    tick: Cell<u64>,
    notify: Rc<Notify>,
    /// `notify` 上是否已合并过一次待消费唤醒，避免每包重复调用原子 `notify_one()`。
    wake_pending: Cell<bool>,
    /// 事件循环当前正在同步处理一批事件且随后会主动 `dispatch + take_output`，期间无需再发 `notify_one()`。
    in_loop: Cell<bool>,
    /// 当前有未确认数据的连接数，用来在连接之间分配发送窗口（见 tcp.rs `send_cap`）。
    pub(crate) senders: Cell<u32>,
}

struct Listener {
    pcb: *mut tcp_pcb,
    last_used: u64,
}

impl StackShared {
    pub(crate) fn wake(&self) {
        if !self.in_loop.get() && !self.wake_pending.replace(true) {
            self.notify.notify_one();
        }
    }

    fn output_full(&self, len: usize) -> bool {
        self.output.borrow().len() >= MAX_OUTPUT_PACKETS
            || self.output_bytes.get().saturating_add(len) > MAX_OUTPUT_BYTES
    }

    /// 把 lwIP 输出的 pbuf 链直接拷进回收的 Vec（只拷一次）。
    ///
    /// # Safety
    /// `p` 必须是有效的 pbuf 链。
    unsafe fn copy_output_pbuf(&self, p: *const lwip::pbuf) {
        let len = lwip::oryn_pbuf_tot_len(p) as usize;
        // 满队列不再先分配、复制然后丢弃。
        if len == 0 || self.output_full(len) {
            self.output_dropped.set(self.output_dropped.get() + 1);
            return;
        }
        let mut packet = self.recycled.borrow_mut().pop().unwrap_or_default();
        packet.clear();
        packet.reserve(len);
        let copied = lwip::oryn_pbuf_copy_all(p, packet.as_mut_ptr().cast()) as usize;
        packet.set_len(copied);
        self.push_output(packet);
    }

    fn push_output(&self, pkt: Vec<u8>) {
        let mut out = self.output.borrow_mut();
        if out.len() >= MAX_OUTPUT_PACKETS
            || self.output_bytes.get().saturating_add(pkt.len()) > MAX_OUTPUT_BYTES
        {
            self.output_dropped.set(self.output_dropped.get() + 1);
            return;
        }
        self.output_bytes
            .set(self.output_bytes.get().saturating_add(pkt.len()));
        out.push(pkt);
        drop(out);
        self.wake();
    }
}

pub struct LwipStack {
    shared: Rc<StackShared>,
    /// 交给 C 侧的上下文指针（持有一份强引用，Drop 时释放）。
    ctx: *const StackShared,
    loopback: crate::loopback::Loopback,
    loopback_reflected: Cell<u64>,
    loopback_dropped: Cell<u64>,
    /// 本机没有 IPv6 时在握手前拒绝全局 IPv6（见 `packet::gate_global_ipv6`）。
    reject_global_ipv6: Cell<bool>,
    ipv6_rejected: Cell<u64>,
}

impl LwipStack {
    pub fn new(mtu: u16) -> io::Result<Self> {
        if IN_USE.swap(true, Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another netstack instance is already running",
            ));
        }
        let shared = Rc::new(StackShared {
            output: RefCell::new(Vec::new()),
            recycled: RefCell::new(Vec::new()),
            output_bytes: Cell::new(0),
            output_dropped: Cell::new(0),
            accepted: RefCell::new(VecDeque::new()),
            udp_in: RefCell::new(VecDeque::new()),
            udp_in_bytes: Cell::new(0),
            listeners: RefCell::new(HashMap::new()),
            tick: Cell::new(0),
            notify: Rc::new(Notify::new()),
            wake_pending: Cell::new(false),
            in_loop: Cell::new(false),
            senders: Cell::new(0),
        });
        let ctx = Rc::into_raw(shared.clone());
        unsafe { lwip::oryn_lwip_setup(mtu, Some(on_output), ctx as *mut c_void) };
        Ok(LwipStack {
            shared,
            ctx,
            loopback: Default::default(),
            loopback_reflected: Cell::new(0),
            loopback_dropped: Cell::new(0),
            reject_global_ipv6: Cell::new(false),
            ipv6_rejected: Cell::new(0),
        })
    }

    pub fn set_loopback(&mut self, source: Ipv4Addr, aliases: Vec<Ipv4Addr>) -> Result<(), &'static str> {
        self.loopback = crate::loopback::Loopback::new(source, aliases)?;
        Ok(())
    }

    pub fn loopback_counts(&self) -> (u64, u64) { (self.loopback_reflected.get(), self.loopback_dropped.get()) }

    /// 本机没有 IPv6 时打开：发往全局 IPv6 的新连接在握手前被拒绝。
    pub fn set_reject_global_ipv6(&self, on: bool) {
        self.reject_global_ipv6.set(on);
    }

    pub fn ipv6_rejected(&self) -> u64 {
        self.ipv6_rejected.get()
    }

    /// 有输出或新连接时被唤醒。
    pub fn notifier(&self) -> Rc<Notify> {
        self.shared.notify.clone()
    }

    /// 标记事件循环正在同步排空收发，期间省去冗余的 `Notify::notify_one()` 与伪唤醒。
    pub fn set_in_loop(&self, active: bool) {
        self.shared.in_loop.set(active);
    }

    /// 消费完 `notifier().notified()` 后复位合并标记。
    pub fn clear_wake_pending(&self) {
        self.shared.wake_pending.set(false);
    }

    /// 是否有待分发的新建 TCP 连接或入站 UDP 数据报。
    pub fn has_pending_dispatch(&self) -> bool {
        !self.shared.accepted.borrow().is_empty() || !self.shared.udp_in.borrow().is_empty()
    }

    /// 交付/丢弃完成后归还独占包；大包不入池，池最多保留 128 KiB 容量。
    pub fn recycle_output_packet(&self, mut packet: Vec<u8>) {
        if packet.capacity() == 0 || packet.capacity() > MAX_RECYCLED_CAPACITY {
            return;
        }
        let mut recycled = self.shared.recycled.borrow_mut();
        if recycled.len() < MAX_RECYCLED_PACKETS {
            packet.clear();
            recycled.push(packet);
        }
    }

    /// 回收已消费批次；保留小批次容器，丢弃拥塞期间增长的容器。
    pub fn recycle_output_batch(&self, mut packets: Vec<Vec<u8>>) {
        for packet in packets.drain(..) {
            self.recycle_output_packet(packet);
        }
        if packets.capacity() <= MAX_RECYCLED_BATCH {
            let mut output = self.shared.output.borrow_mut();
            if output.is_empty() && output.capacity() < packets.capacity() {
                *output = packets;
            }
        }
    }

    pub fn output_dropped(&self) -> u64 {
        self.shared.output_dropped.get()
    }

    /// lwIP 的 TCP pcb 数量：(active, time-wait, listen)。诊断用，遍历链表。
    pub fn pcb_counts(&self) -> (u32, u32, u32) {
        let mut out = [0u32; 3];
        unsafe { lwip::oryn_lwip_pcb_counts(out.as_mut_ptr()) };
        (out[0], out[1], out[2])
    }

    /// 释放 lwIP 空闲 slab 并将输出包回收池裁剪到 `max_recycled` 以内，用于内存压力或空闲回收。
    pub fn trim_memory(&self, keep_slabs_per_class: i32, max_recycled: usize) {
        unsafe { lwip::oryn_lwip_mem_trim(keep_slabs_per_class) };
        let mut recycled = self.shared.recycled.borrow_mut();
        if recycled.len() > max_recycled {
            recycled.truncate(max_recycled);
            recycled.shrink_to(max_recycled.max(16));
        }
    }

    /// lwIP 堆用量统计：(used, mapped, peak_used, peak_mapped)。
    pub fn lwip_mem_stats(&self) -> (u64, u64, u64, u64) {
        let mut out = [0u64; 4];
        unsafe { lwip::oryn_lwip_mem_stats(out.as_mut_ptr()) };
        (out[0], out[1], out[2], out[3])
    }

    /// 每批输入处理完后调用：把挂着的延迟确认立即发出去（见 shim 里的说明）。
    pub fn flush_acks(&self) {
        unsafe { lwip::oryn_lwip_flush_acks() };
    }

    pub fn listener_count(&self) -> usize {
        self.shared.listeners.borrow().len()
    }

    fn ensure_listener(&self, port: u16) {
        let tick = self.shared.tick.get() + 1;
        self.shared.tick.set(tick);
        let mut listeners = self.shared.listeners.borrow_mut();
        if let Some(l) = listeners.get_mut(&port) {
            l.last_used = tick;
            return;
        }
        if listeners.len() >= MAX_LISTENERS {
            // 淘汰最久未用的监听；已建立的连接不受影响
            if let Some((&old, _)) = listeners.iter().min_by_key(|(_, l)| l.last_used) {
                let l = listeners.remove(&old).unwrap();
                unsafe {
                    lwip::tcp_arg(l.pcb, std::ptr::null_mut());
                    lwip::tcp_close(l.pcb);
                }
            }
        }
        let pcb = unsafe { lwip::oryn_tcp_listen(port, self.ctx as *mut c_void, Some(on_accept)) };
        if pcb.is_null() {
            warn!("failed to listen on port {port}");
            return;
        }
        listeners.insert(
            port,
            Listener {
                pcb,
                last_used: tick,
            },
        );
    }
}

impl NetStack for LwipStack {
    type TcpStream = LwipTcpStream;

    fn input_packet(&self, pkt: &[u8]) {
        if self.reject_global_ipv6.get() {
            if let packet::Ipv6Gate::Reply(reply) = packet::gate_global_ipv6(pkt) {
                self.ipv6_rejected
                    .set(self.ipv6_rejected.get().saturating_add(1));
                self.shared.push_output(reply);
                return;
            }
        }
        match self.loopback.reflect(pkt) {
            crate::loopback::Reflection::Pass => {},
            crate::loopback::Reflection::Drop => {
                self.loopback_dropped.set(self.loopback_dropped.get().saturating_add(1));
                return;
            },
            crate::loopback::Reflection::Packet(packet) => {
                self.loopback_reflected.set(self.loopback_reflected.get().saturating_add(1));
                self.shared.push_output(packet);
                return;
            },
        }
        match packet::parse(pkt) {
            Parsed::Udp { src, dst, payload } => {
                if packet::is_non_unicast(dst.ip()) {
                    return;
                }
                let mut q = self.shared.udp_in.borrow_mut();
                if q.len() < MAX_PENDING_UDP
                    && self.shared.udp_in_bytes.get().saturating_add(payload.len())
                        <= MAX_PENDING_UDP_BYTES
                {
                    self.shared
                        .udp_in_bytes
                        .set(self.shared.udp_in_bytes.get() + payload.len());
                    q.push_back(UdpDatagram {
                        src,
                        dst,
                        payload: payload.to_vec(),
                    });
                }
                return;
            }
            Parsed::Tcp {
                dst_port,
                syn,
                hdr_len,
                ip_len,
            } => {
                if syn {
                    self.ensure_listener(dst_port);
                }
                let err = if hdr_len >= 40 {
                    unsafe { lwip::oryn_lwip_input_tcp(pkt.as_ptr(), ip_len, hdr_len) }
                } else {
                    unsafe { lwip::oryn_lwip_input(pkt.as_ptr(), pkt.len()) }
                };
                if err != ERR_OK {
                    debug!("lwIP input failed: {err}");
                }
                return;
            }
            Parsed::Other => {}
            Parsed::Invalid => return,
        }
        let err = unsafe { lwip::oryn_lwip_input(pkt.as_ptr(), pkt.len()) };
        if err != ERR_OK {
            debug!("lwIP input failed: {err}");
        }
    }

    fn poll_tcp(&self) -> Option<LwipTcpStream> {
        self.shared.accepted.borrow_mut().pop_front()
    }

    fn poll_udp(&self) -> Option<UdpDatagram> {
        let dg = self.shared.udp_in.borrow_mut().pop_front();
        if let Some(ref dg) = dg {
            self.shared.udp_in_bytes.set(
                self.shared
                    .udp_in_bytes
                    .get()
                    .saturating_sub(dg.payload.len()),
            );
        }
        dg
    }

    fn send_udp(&self, src: SocketAddr, dst: SocketAddr, payload: &[u8]) {
        let est_len = 48 + payload.len();
        if self.shared.output_full(est_len) {
            self.shared
                .output_dropped
                .set(self.shared.output_dropped.get() + 1);
            return;
        }
        let mut pkt = self.shared.recycled.borrow_mut().pop().unwrap_or_default();
        if packet::build_udp_into(src, dst, payload, &mut pkt) {
            self.shared.push_output(pkt);
        } else {
            self.recycle_output_packet(pkt);
        }
    }

    fn take_output(&self) -> Vec<Vec<u8>> {
        self.shared.output_bytes.set(0);
        std::mem::take(&mut *self.shared.output.borrow_mut())
    }

    fn poll_timers(&self) -> Duration {
        unsafe { lwip::oryn_lwip_check_timeouts() };
        let ms = unsafe { lwip::oryn_lwip_sleeptime() };
        Duration::from_millis(ms as u64).clamp(Duration::from_millis(10), MAX_TIMER_SLEEP)
    }
}

impl Drop for LwipStack {
    fn drop(&mut self) {
        // 待取走的连接先释放（会关闭各自的 pcb），再清理 lwIP 内剩余的一切
        self.shared.accepted.borrow_mut().clear();
        self.shared.listeners.borrow_mut().clear();
        unsafe {
            lwip::oryn_lwip_reset();
            drop(Rc::from_raw(self.ctx));
        }
        IN_USE.store(false, Ordering::SeqCst);
    }
}

unsafe extern "C" fn on_output(ctx: *mut c_void, p: *const lwip::pbuf) {
    if ctx.is_null() || p.is_null() {
        return;
    }
    let shared = &*(ctx as *const StackShared);
    shared.copy_output_pbuf(p);
}

unsafe extern "C" fn on_accept(arg: *mut c_void, newpcb: *mut tcp_pcb, err: err_t) -> err_t {
    if arg.is_null() || newpcb.is_null() || err != ERR_OK {
        return ERR_VAL;
    }
    let shared = &*(arg as *const StackShared);
    if shared.accepted.borrow().len() >= MAX_PENDING_ACCEPT {
        lwip::tcp_abort(newpcb);
        return ERR_ABRT;
    }
    // 从裸指针恢复一份 Rc，供连接回调唤醒事件循环
    Rc::increment_strong_count(arg as *const StackShared);
    let shared_rc = Rc::from_raw(arg as *const StackShared);
    let stream = LwipTcpStream::attach(newpcb, Rc::downgrade(&shared_rc));
    shared.accepted.borrow_mut().push_back(stream);
    shared.wake();
    ERR_OK
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{
        build_tcp, parse_tcp, TCP_FLAG_ACK, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN,
    };
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};
    use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};

    static STACK_TEST_LOCK: Mutex<()> = Mutex::new(());

    /// 参考实现：lwIP 标准 `lwip_standard_chksum` 语义（本机字节序折叠和，不取反）。
    fn ref_lwip_chksum(data: &[u8]) -> u16 {
        let mut acc: u32 = 0;
        let mut i = 0;
        while i + 1 < data.len() {
            let word = u16::from_ne_bytes([data[i], data[i + 1]]);
            acc += word as u32;
            i += 2;
        }
        if i < data.len() {
            let tail = if cfg!(target_endian = "little") {
                data[i] as u32
            } else {
                (data[i] as u32) << 8
            };
            acc += tail;
        }
        while (acc >> 16) != 0 {
            acc = (acc & 0xFFFF) + (acc >> 16);
        }
        acc as u16
    }

    #[test]
    fn lwip_chksum_and_chksum_copy_match_scalar_reference() {
        let mut src_backing = vec![0u8; 4300];
        let mut dst_backing = vec![0xAAu8; 4300];
        for (i, b) in src_backing.iter_mut().enumerate() {
            *b = ((i as u32).wrapping_mul(251).wrapping_add(37)) as u8;
        }
        let mut lengths: Vec<usize> = (0..=260).collect();
        lengths.extend([511, 512, 513, 1459, 1460, 1461, 4023, 4024, 4096, 4200]);

        for &len in &lengths {
            let offsets: &[usize] = if len <= 130 { &[0, 1, 2, 3, 7, 15] } else { &[0, 1, 3] };
            for &src_off in offsets {
                let src = &src_backing[src_off..src_off + len];
                let expected = ref_lwip_chksum(src);
                let got = unsafe {
                    lwip::oryn_lwip_chksum(src.as_ptr().cast(), len as std::ffi::c_int)
                };
                assert_eq!(got, expected, "oryn_lwip_chksum mismatch len={len} off={src_off}");

                let dst_off = (src_off + 3) % 16;
                let dst = &mut dst_backing[dst_off..dst_off + len];
                dst.fill(0x55);
                let got_copy = unsafe {
                    lwip::oryn_lwip_chksum_copy(
                        dst.as_mut_ptr().cast(),
                        src.as_ptr().cast(),
                        len as u16,
                    )
                };
                assert_eq!(got_copy, expected, "chksum_copy mismatch len={len} off={src_off}");
                assert_eq!(dst, src, "chksum_copy bytes mismatch len={len} off={src_off}");
            }
        }
        // 全 0xFF 压力测试（检测 64 位/NEON 累加器进位折叠边界）
        let ones = vec![0xFFu8; 4200];
        let mut out = vec![0u8; 4200];
        let exp = ref_lwip_chksum(&ones);
        assert_eq!(unsafe { lwip::oryn_lwip_chksum(ones.as_ptr().cast(), 4200) }, exp);
        assert_eq!(
            unsafe { lwip::oryn_lwip_chksum_copy(out.as_mut_ptr().cast(), ones.as_ptr().cast(), 4200) },
            exp
        );
        assert_eq!(out, ones);
    }

    #[test]
    fn lwip_slab_allocator_classes_cap_and_trim() {
        let _guard = STACK_TEST_LOCK.lock().unwrap();
        let stack = LwipStack::new(4064).unwrap();
        stack.trim_memory(0, 0);

        // 覆盖全部 6 档 slab（128..4224）+ 大块回退路径（8192）
        let sizes = [1usize, 64, 128, 200, 256, 400, 512, 900, 1024, 1500, 1600, 4064, 4224, 8192];
        let mut ptrs = Vec::new();
        for &sz in &sizes {
            let p = unsafe { lwip::oryn_lwip_mem_malloc(sz) };
            assert!(!p.is_null(), "alloc size={sz} failed");
            assert_eq!(p as usize % 8, 0, "alloc size={sz} misaligned");
            unsafe { std::ptr::write_bytes(p as *mut u8, 0xA5, sz) };
            ptrs.push(p);
        }
        let (used, mapped, _, _) = stack.lwip_mem_stats();
        assert!(used > 0 && mapped >= used);
        for p in ptrs.drain(..) {
            unsafe { lwip::oryn_lwip_mem_free(p) };
        }
        // trim(0) 必须把全部空 slab 归还 OS
        stack.trim_memory(0, 0);
        let (used, mapped, _, _) = stack.lwip_mem_stats();
        assert_eq!(used, 0);
        assert_eq!(mapped, 0, "all empty slabs should be unmapped");

        // 触达 4 MiB 硬上限后返回 NULL，不崩溃；释放后跨档复用也能正常分配
        let mut big_ptrs = Vec::new();
        loop {
            let p = unsafe { lwip::oryn_lwip_mem_malloc(4000) };
            if p.is_null() {
                break;
            }
            big_ptrs.push(p);
            assert!(big_ptrs.len() < 2048, "4 MiB cap should bound allocations");
        }
        assert!(!big_ptrs.is_empty());
        let (_, mapped_peak, _, _) = stack.lwip_mem_stats();
        assert!(mapped_peak <= 4 * 1024 * 1024);
        for p in big_ptrs.drain(..) {
            unsafe { lwip::oryn_lwip_mem_free(p) };
        }
        // 全部归还后立即换小档分配：必须触发跨档空 slab 回收而成功
        let mut small_ptrs = Vec::new();
        for _ in 0..1024 {
            let p = unsafe { lwip::oryn_lwip_mem_malloc(100) };
            assert!(!p.is_null(), "cross-class reclamation should free empty 4224 slabs");
            small_ptrs.push(p);
        }
        for p in small_ptrs {
            unsafe { lwip::oryn_lwip_mem_free(p) };
        }
        stack.trim_memory(0, 0);
        assert_eq!(stack.lwip_mem_stats().1, 0);
    }

    fn handshake(
        stack: &LwipStack,
        client: SocketAddr,
        server: SocketAddr,
        client_isn: u32,
    ) -> (LwipTcpStream, u32, u32) {
        let syn = build_tcp(client, server, client_isn, 0, TCP_FLAG_SYN, 65535, &[]).unwrap();
        stack.input_packet(&syn);
        let outs = stack.take_output();
        let syn_ack = outs
            .iter()
            .filter_map(|p| parse_tcp(p))
            .find(|s| s.flags & (TCP_FLAG_SYN | TCP_FLAG_ACK) == (TCP_FLAG_SYN | TCP_FLAG_ACK))
            .expect("missing SYN-ACK");
        let seq = client_isn.wrapping_add(1);
        let ack = syn_ack.seq.wrapping_add(1);
        let fin_ack = build_tcp(client, server, seq, ack, TCP_FLAG_ACK, 65535, &[]).unwrap();
        stack.input_packet(&fin_ack);
        let stream = stack.poll_tcp().expect("connection accepted");
        let _ = stack.take_output();
        (stream, seq, ack)
    }

    #[test]
    fn tcp_init_rcv_wnd_zero_copy_ooo_and_multi_chunk_write() {
        let _guard = STACK_TEST_LOCK.lock().unwrap();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let stack = LwipStack::new(4064).unwrap();
        let client: SocketAddr = "198.18.0.2:41000".parse().unwrap();
        let server: SocketAddr = "198.18.0.9:8080".parse().unwrap();

        // 1. 回归测试：oryn_tcp_init_rcv_wnd 必须同步 rcv_ann_right_edge，首个 ACK 窗口不超过 65535
        let (mut stream, mut c_seq, mut c_ack) = handshake(&stack, client, server, 1000);
        let first = vec![0x11u8; 4000];
        let pkt = build_tcp(
            client,
            server,
            c_seq,
            c_ack,
            TCP_FLAG_ACK | TCP_FLAG_PSH,
            65535,
            &first,
        )
        .unwrap();
        stack.input_packet(&pkt);
        stack.flush_acks();
        c_seq = c_seq.wrapping_add(first.len() as u32);
        let acks = stack.take_output();
        let ack_seg = acks
            .iter()
            .filter_map(|p| parse_tcp(p))
            .find(|s| s.flags & TCP_FLAG_ACK != 0)
            .expect("expected ACK for first segment");
        assert_eq!(ack_seg.ack, c_seq);
        // 未读走 4000 字节时通告窗口应约等于 65535 - 4000（绝不是旧 bug 的 512 KiB）
        assert!(
            ack_seg.window <= 65535 - 4000 + 64,
            "initial advertised window too large: {}",
            ack_seg.window
        );
        let mut got = vec![0u8; 4000];
        let mut rb = ReadBuf::new(&mut got);
        assert!(matches!(
            Pin::new(&mut stream).poll_read(&mut cx, &mut rb),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rb.filled(), first.as_slice());
        let _ = stack.take_output();

        // 2. 零拷贝输入：倒序乱序段（触发 tcp_seg_copy 脱离栈上 custom pbuf）+ 重叠重传
        let seg_len = 1400usize;
        let count = 8usize;
        let mut expected_ooo = Vec::with_capacity(seg_len * count);
        for i in 0..count {
            expected_ooo.extend(std::iter::repeat_n(
                (i as u8).wrapping_mul(19).wrapping_add(3),
                seg_len,
            ));
        }
        for i in (0..count).rev() {
            let s = c_seq.wrapping_add((i * seg_len) as u32);
            let slice = &expected_ooo[i * seg_len..(i + 1) * seg_len];
            let p = build_tcp(
                client,
                server,
                s,
                c_ack,
                TCP_FLAG_ACK | TCP_FLAG_PSH,
                65535,
                slice,
            )
            .unwrap();
            stack.input_packet(&p);
        }
        // 重叠重传第 0 段，确认零拷贝路径不崩溃也不重复交付
        let dup = build_tcp(
            client,
            server,
            c_seq,
            c_ack,
            TCP_FLAG_ACK | TCP_FLAG_PSH,
            65535,
            &expected_ooo[..seg_len],
        )
        .unwrap();
        stack.input_packet(&dup);
        stack.flush_acks();
        c_seq = c_seq.wrapping_add(expected_ooo.len() as u32);
        let _ = stack.take_output();

        // 3. 拆分零锁读写半端：AsyncBufRead 零拷贝部分消费 + 64 KiB 多块写零 1 字节残包
        let (mut r_half, mut w_half) = stream.split();
        let mut got_ooo = Vec::with_capacity(expected_ooo.len());
        while got_ooo.len() < expected_ooo.len() {
            let take = {
                let Poll::Ready(Ok(slice)) = Pin::new(&mut r_half).poll_fill_buf(&mut cx) else {
                    panic!("expected buffered data");
                };
                assert!(!slice.is_empty());
                let take = slice.len().min(777); // 刻意部分消费
                got_ooo.extend_from_slice(&slice[..take]);
                take
            };
            Pin::new(&mut r_half).consume(take);
        }
        assert_eq!(got_ooo, expected_ooo);
        let _ = stack.take_output();

        // 标准写（非延迟）：一次写 65536 字节（> u16::MAX），边回 ACK 边收完（受 TCP 慢启动 cwnd 限制），确认没有任何 1 字节残包
        let payload_64k: Vec<u8> = (0..65536).map(|i| (i & 0xFF) as u8).collect();
        let Poll::Ready(Ok(n)) = Pin::new(&mut w_half).poll_write(&mut cx, &payload_64k) else {
            panic!("expected ready write");
        };
        assert_eq!(n, 65536);
        let mut received_tx = Vec::new();
        while received_tx.len() < payload_64k.len() {
            let tx_pkts = stack.take_output();
            assert!(!tx_pkts.is_empty(), "stalled at {} bytes", received_tx.len());
            for p in &tx_pkts {
                let seg = parse_tcp(p).unwrap();
                if !seg.payload.is_empty() {
                    assert!(seg.payload.len() > 1, "unexpected 1-byte runt packet");
                    received_tx.extend_from_slice(&seg.payload);
                    c_ack = seg.seq.wrapping_add(seg.payload.len() as u32);
                }
            }
            let ack = build_tcp(client, server, c_seq, c_ack, TCP_FLAG_ACK, 65535, &[]).unwrap();
            stack.input_packet(&ack);
        }
        assert_eq!(received_tx, payload_64k);

        // 延迟合并写（relay 模式）：连续两块 64 KiB 仅在 flush 后刷出，跨 64 KiB 边界合并成满 MSS 段且尾包带 PSH
        w_half.set_deferred_flush(true);
        assert!(matches!(
            Pin::new(&mut w_half).poll_write(&mut cx, &payload_64k),
            Poll::Ready(Ok(65536))
        ));
        assert!(
            stack.take_output().is_empty(),
            "deferred write should hold unsent until flush"
        );
        assert!(matches!(
            Pin::new(&mut w_half).poll_write(&mut cx, &payload_64k),
            Poll::Ready(Ok(65536))
        ));
        assert!(matches!(
            Pin::new(&mut w_half).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        let mut data_segs = Vec::new();
        let mut coalesced_bytes = Vec::new();
        while coalesced_bytes.len() < 131072 {
            let pkts = stack.take_output();
            assert!(!pkts.is_empty(), "stalled coalesced at {} bytes", coalesced_bytes.len());
            for p in &pkts {
                let seg = parse_tcp(p).unwrap();
                if !seg.payload.is_empty() {
                    c_ack = seg.seq.wrapping_add(seg.payload.len() as u32);
                    coalesced_bytes.extend_from_slice(&seg.payload);
                    data_segs.push(seg);
                }
            }
            let ack = build_tcp(client, server, c_seq, c_ack, TCP_FLAG_ACK, 65535, &[]).unwrap();
            stack.input_packet(&ack);
        }
        assert!(!data_segs.is_empty());
        // 无 MSS 选项握手默认 MSS=536（65536 % 536 = 144）；除最后一个段外，所有段都应当是满 MSS，
        // 证明跨 64 KiB 边界已无缝合并进 unsent 尾段。
        let mss = data_segs[0].payload.len();
        assert_eq!(mss, 536);
        for seg in &data_segs[..data_segs.len() - 1] {
            assert_eq!(seg.payload.len(), mss, "intermediate segment should be full MSS");
        }
        assert_ne!(
            data_segs.last().unwrap().flags & TCP_FLAG_PSH,
            0,
            "flush must set PSH on tail segment"
        );
        assert_eq!(coalesced_bytes.len(), 131072);
        assert_eq!(&coalesced_bytes[..65536], payload_64k.as_slice());
        assert_eq!(&coalesced_bytes[65536..], payload_64k.as_slice());

        // 4. 关闭连接并验证 RST 与内存回收
        let rst =
            build_tcp(client, server, c_seq, c_ack, TCP_FLAG_RST | TCP_FLAG_ACK, 0, &[]).unwrap();
        stack.input_packet(&rst);
        drop(r_half);
        drop(w_half);
        let _ = stack.take_output();
        stack.trim_memory(0, 0);
        assert_eq!(stack.lwip_mem_stats().1, 0, "slabs should unmap after closing");
    }

    #[test]
    fn short_connection_close_sends_fin_and_delivers_buffered_response() {
        let _guard = STACK_TEST_LOCK.lock().unwrap();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let stack = LwipStack::new(1500).unwrap();
        let client: SocketAddr = "198.18.0.2:41200".parse().unwrap();
        let server: SocketAddr = "198.18.0.9:80".parse().unwrap();

        let (mut stream, mut c_seq, mut c_ack) = handshake(&stack, client, server, 5000);
        // 发送极短请求（远小于 512 KiB 的 TCP_WND_MAX），验证关闭连接不会误发 RST 清空响应。
        let req = b"GET / HTTP/1.1\r\n\r\n";
        let req_pkt = build_tcp(
            client,
            server,
            c_seq,
            c_ack,
            TCP_FLAG_ACK | TCP_FLAG_PSH,
            65535,
            req,
        )
        .unwrap();
        stack.input_packet(&req_pkt);
        stack.flush_acks();
        c_seq = c_seq.wrapping_add(req.len() as u32);
        let mut req_buf = [0u8; 64];
        let mut rb = ReadBuf::new(&mut req_buf);
        assert!(matches!(
            Pin::new(&mut stream).poll_read(&mut cx, &mut rb),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rb.filled(), req);
        let _ = stack.take_output();

        // 写入跨多段响应（20 KiB > 初始 cwnd）并立即关闭句柄，对端尚未发 FIN。
        let response: Vec<u8> = (0..20_000).map(|i| (i * 31 % 251) as u8).collect();
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, &response),
            Poll::Ready(Ok(20_000))
        ));
        drop(stream);

        let mut received = Vec::new();
        let mut saw_fin = false;
        for _ in 0..64 {
            let pkts = stack.take_output();
            assert!(!pkts.is_empty() || saw_fin, "stalled at {} bytes", received.len());
            for p in &pkts {
                let seg = parse_tcp(p).unwrap();
                assert_eq!(seg.flags & crate::packet::TCP_FLAG_RST, 0, "unexpected RST on clean close");
                if !seg.payload.is_empty() {
                    received.extend_from_slice(&seg.payload);
                    c_ack = seg.seq.wrapping_add(seg.payload.len() as u32);
                }
                if seg.flags & crate::packet::TCP_FLAG_FIN != 0 {
                    saw_fin = true;
                    c_ack = c_ack.wrapping_add(1);
                }
            }
            let ack = build_tcp(client, server, c_seq, c_ack, TCP_FLAG_ACK, 65535, &[]).unwrap();
            stack.input_packet(&ack);
            if saw_fin {
                break;
            }
        }
        assert!(saw_fin, "expected FIN after response");
        assert_eq!(received, response);
    }
}
