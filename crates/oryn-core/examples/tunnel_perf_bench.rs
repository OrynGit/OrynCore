//! iOS 隧道数据路径通用性能与内存基准（Apple Silicon / Darwin Release）。
//!
//! 覆盖：
//! 1. Netstack (lwIP) 纯 RX / TX / Echo / OOO / UDP 栈内吞吐与分配；
//! 2. 完整 Engine + UtunThreads（UnixDatagram 模拟 utun FD）+ LwipStack + relay + Offload
//!    在合成端点（198.18.0.4）与真实回环 TCP（198.18.0.3 → 127.0.0.1）上的单流/多流上下行；
//! 3. 完整 Engine UDP 转发与回包吞吐；
//! 4. 完整 Engine 内存生命周期（空闲 → 大流突发 → 并发连接 → pressure 回收 → 关闭）的
//!    OS phys_footprint 与 Rust 堆 live / peak。
//!
//! 用法：
//!   cargo run --release --no-default-features -p oryn-core --example tunnel_perf_bench -- [suite]
//!   suite 可选：all (默认), netstack, engine, udp, memory, ingest, profile

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use oryn_core::Engine;
use oryn_netstack::packet::{
    build_tcp, build_udp, parse_tcp, TCP_FLAG_ACK, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN,
};
use oryn_netstack::utun::{decode_frame, encode_frame, IpVersion};
use oryn_netstack::{LwipStack, LwipTcpStream, NetStack};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

struct BenchAlloc;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn record_add(n: usize) {
    let live = LIVE.fetch_add(n, Relaxed) + n;
    PEAK.fetch_max(live, Relaxed);
}

unsafe impl GlobalAlloc for BenchAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Relaxed);
        let p = System.alloc(layout);
        if !p.is_null() {
            record_add(layout.size());
        }
        p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Relaxed);
        let p = System.alloc_zeroed(layout);
        if !p.is_null() {
            record_add(layout.size());
        }
        p
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
        LIVE.fetch_sub(layout.size(), Relaxed);
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        ALLOC_BYTES.fetch_add(new_size, Relaxed);
        let p = System.realloc(ptr, layout, new_size);
        if !p.is_null() {
            record_add(new_size);
            LIVE.fetch_sub(layout.size(), Relaxed);
        }
        p
    }
}

#[global_allocator]
static GLOBAL: BenchAlloc = BenchAlloc;

#[cfg(target_vendor = "apple")]
fn phys_footprint() -> u64 {
    #[repr(C)]
    struct TaskVmInfo {
        virtual_size: u64,
        region_count: i32,
        page_size: i32,
        resident_size: u64,
        resident_size_peak: u64,
        device: u64,
        device_peak: u64,
        internal: u64,
        internal_peak: u64,
        external: u64,
        external_peak: u64,
        reusable: u64,
        reusable_peak: u64,
        purgeable_volatile_pmap: u64,
        purgeable_volatile_resident: u64,
        purgeable_volatile_virtual: u64,
        compressed: u64,
        compressed_peak: u64,
        compressed_lifetime: u64,
        phys_footprint: u64,
        _rest: [u64; 32],
    }
    extern "C" {
        fn mach_task_self() -> u32;
        fn task_info(target: u32, flavor: u32, info: *mut i32, count: *mut u32) -> i32;
    }
    const TASK_VM_INFO: u32 = 22;
    let mut info: TaskVmInfo = unsafe { std::mem::zeroed() };
    let mut count = (std::mem::size_of::<TaskVmInfo>() / 4) as u32;
    let kr = unsafe {
        task_info(
            mach_task_self(),
            TASK_VM_INFO,
            (&mut info as *mut TaskVmInfo).cast(),
            &mut count,
        )
    };
    if kr == 0 {
        info.phys_footprint
    } else {
        0
    }
}

#[cfg(not(target_vendor = "apple"))]
fn phys_footprint() -> u64 {
    0
}

fn process_cpu_s() -> f64 {
    let mut u: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut u) } != 0 {
        return 0.0;
    }
    (u.ru_utime.tv_sec + u.ru_stime.tv_sec) as f64
        + (u.ru_utime.tv_usec + u.ru_stime.tv_usec) as f64 / 1e6
}

fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn reset_peak() {
    PEAK.store(LIVE.load(Relaxed), Relaxed);
}

fn read_stream(stream: &mut LwipTcpStream, out: &mut [u8]) -> usize {
    let mut buf = ReadBuf::new(out);
    let mut cx = Context::from_waker(Waker::noop());
    match Pin::new(stream).poll_read(&mut cx, &mut buf) {
        Poll::Ready(Ok(())) => buf.filled().len(),
        Poll::Pending => 0,
        Poll::Ready(Err(e)) => panic!("read error: {e}"),
    }
}

fn write_stream(stream: &mut LwipTcpStream, data: &[u8]) -> usize {
    let mut cx = Context::from_waker(Waker::noop());
    match Pin::new(stream).poll_write(&mut cx, data) {
        Poll::Ready(Ok(n)) => n,
        Poll::Pending => 0,
        Poll::Ready(Err(e)) => panic!("write error: {e}"),
    }
}

struct MockPeer {
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
}

impl MockPeer {
    fn connect(stack: &LwipStack, v6: bool, port: u16) -> (Self, LwipTcpStream) {
        let mut p = Self {
            src: if v6 {
                SocketAddr::new("fd00::1".parse().unwrap(), port)
            } else {
                SocketAddr::new("198.18.0.1".parse().unwrap(), port)
            },
            dst: if v6 {
                SocketAddr::new("2001:db8::1".parse().unwrap(), 443)
            } else {
                SocketAddr::new("203.0.113.1".parse().unwrap(), 443)
            },
            seq: 1000,
            ack: 0,
        };
        // SYN with MSS=4024 and Window Scale=4 so lwIP uses full window & MSS
        let syn = build_syn_with_opts(p.src, p.dst, p.seq);
        stack.input_packet(&syn);
        let out = stack.take_output();
        let synack = out.iter().find_map(|b| parse_tcp(b)).expect("SYN-ACK");
        assert_eq!(synack.flags & (TCP_FLAG_SYN | TCP_FLAG_ACK), TCP_FLAG_SYN | TCP_FLAG_ACK);
        stack.recycle_output_batch(out);
        p.seq = p.seq.wrapping_add(1);
        p.ack = synack.seq.wrapping_add(1);
        stack.input_packet(&p.pkt(TCP_FLAG_ACK, &[]));
        let out = stack.take_output();
        stack.recycle_output_batch(out);
        (p, stack.poll_tcp().expect("accepted"))
    }

    fn pkt(&self, flags: u8, payload: &[u8]) -> Vec<u8> {
        build_tcp(self.src, self.dst, self.seq, self.ack, flags, 65535, payload).unwrap()
    }
}

/// 构造带 MSS=4024 与 WSCALE=4 选项的 SYN 包（IPv4/IPv6 通用）。
fn build_syn_with_opts(src: SocketAddr, dst: SocketAddr, seq: u32) -> Vec<u8> {
    // TCP options: MSS(4024) [2,4,0x0f,0xb8] + NOP [1] + WScale(4) [3,3,4] = 8 bytes -> header 28 bytes (off=7)
    let opts: [u8; 8] = [2, 4, 0x0f, 0xb8, 1, 3, 3, 4];
    let mut tcp = Vec::with_capacity(28);
    tcp.extend_from_slice(&src.port().to_be_bytes());
    tcp.extend_from_slice(&dst.port().to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&0u32.to_be_bytes());
    tcp.push(7 << 4);
    tcp.push(TCP_FLAG_SYN);
    tcp.extend_from_slice(&65535u16.to_be_bytes());
    tcp.extend_from_slice(&[0, 0, 0, 0]);
    tcp.extend_from_slice(&opts);
    let seg_len = tcp.len();
    fn sum_bytes(mut sum: u32, data: &[u8]) -> u32 {
        let mut c = data.chunks_exact(2);
        for pair in &mut c {
            sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
        }
        if let [b] = c.remainder() {
            sum += (*b as u32) << 8;
        }
        sum
    }
    fn cksum(mut s: u32) -> u16 {
        while s >> 16 != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        !(s as u16)
    }
    match (src.ip(), dst.ip()) {
        (std::net::IpAddr::V4(s), std::net::IpAddr::V4(d)) => {
            let total = 20 + seg_len;
            let mut out = Vec::with_capacity(total);
            out.extend_from_slice(&[0x45, 0]);
            out.extend_from_slice(&(total as u16).to_be_bytes());
            out.extend_from_slice(&[0, 1, 0x40, 0, 64, 6, 0, 0]);
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
            let h = cksum(sum_bytes(0, &out[..20]));
            out[10..12].copy_from_slice(&h.to_be_bytes());
            let pseudo = sum_bytes(sum_bytes(0, &s.octets()), &d.octets()) + seg_len as u32 + 6;
            let c = cksum(sum_bytes(pseudo, &tcp));
            tcp[16..18].copy_from_slice(&c.to_be_bytes());
            out.extend_from_slice(&tcp);
            out
        }
        (std::net::IpAddr::V6(s), std::net::IpAddr::V6(d)) => {
            let mut out = Vec::with_capacity(40 + seg_len);
            out.extend_from_slice(&[0x60, 0, 0, 0]);
            out.extend_from_slice(&(seg_len as u16).to_be_bytes());
            out.extend_from_slice(&[6, 64]);
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
            let pseudo = sum_bytes(sum_bytes(0, &s.octets()), &d.octets()) + seg_len as u32 + 6;
            let c = cksum(sum_bytes(pseudo, &tcp));
            tcp[16..18].copy_from_slice(&c.to_be_bytes());
            out.extend_from_slice(&tcp);
            out
        }
        _ => unreachable!(),
    }
}

fn bench_netstack() {
    println!("\n=== 1. NETSTACK (lwIP) BENCHMARKS ===");
    // 1A: Pure TX (Download path inside lwIP: write -> tcp_write -> chksum -> tcp_output -> copy_output_pbuf -> ACK)
    for (mtu, flows, chunk) in [
        (4064u16, 1usize, 65536usize),
        (4064, 8, 65536),
        (1500, 1, 65536),
        (1500, 8, 65536),
    ] {
        for v6 in [false, true] {
            let stack = LwipStack::new(mtu).unwrap();
            let mut peers: Vec<(MockPeer, LwipTcpStream)> =
                (0..flows).map(|i| MockPeer::connect(&stack, v6, 41000 + i as u16)).collect();
            let src_buf = vec![0xA5u8; chunk];
            // Pre-build a reusable ACK template per peer; update ackno/chksum outside or use fast ack
            // Warm up cwnd so lwIP opens full congestion window
            for _ in 0..32 {
                for (p, s) in &mut peers {
                    let n = write_stream(s, &src_buf);
                    if n > 0 {
                        let out = stack.take_output();
                        for pkt in &out {
                            if let Some(seg) = parse_tcp(pkt) {
                                if !seg.payload.is_empty() {
                                    let end = seg.seq.wrapping_add(seg.payload.len() as u32);
                                    if end.wrapping_sub(p.ack) as i32 > 0 {
                                        p.ack = end;
                                    }
                                }
                            }
                        }
                        stack.recycle_output_batch(out);
                        stack.input_packet(&p.pkt(TCP_FLAG_ACK, &[]));
                    }
                }
            }
            // Pre-generate ACK sequence for measured rounds? No: instead measure write+output+ack where
            // ACK packet updates only seq/ackno (CHECKSUM_CHECK_TCP=0 in lwipopts.h, so header update is 4 bytes!).
            let mut ack_pkts: Vec<Vec<u8>> = peers.iter().map(|(p, _)| p.pkt(TCP_FLAG_ACK, &[])).collect();
            let tcp_off = if v6 { 40usize } else { 20usize };
            let target_bytes: u64 = 256 * 1024 * 1024; // 256 MiB
            let a0 = ALLOCS.load(Relaxed);
            let b0 = ALLOC_BYTES.load(Relaxed);
            let mut total_written: u64 = 0;
            let mut total_pkts: u64 = 0;
            let t0 = Instant::now();
            while total_written < target_bytes {
                for (_, s) in &mut peers {
                    loop {
                        let n = write_stream(s, &src_buf);
                        if n == 0 {
                            break;
                        }
                        total_written += n as u64;
                    }
                }
                let out = stack.take_output();
                total_pkts += out.len() as u64;
                for pkt in &out {
                    if pkt.len() > tcp_off + 20 {
                        let seg = &pkt[tcp_off..];
                        let dport = u16::from_be_bytes([seg[2], seg[3]]);
                        let idx = dport.wrapping_sub(41000) as usize;
                        if idx < flows {
                            let off = ((seg[12] >> 4) as usize) * 4;
                            let plen = seg.len().saturating_sub(off);
                            if plen > 0 {
                                let seq = u32::from_be_bytes([seg[4], seg[5], seg[6], seg[7]]);
                                let end = seq.wrapping_add(plen as u32);
                                if end.wrapping_sub(peers[idx].0.ack) as i32 > 0 {
                                    peers[idx].0.ack = end;
                                }
                            }
                        }
                    }
                }
                stack.recycle_output_batch(out);
                for (idx, (p, _)) in peers.iter().enumerate() {
                    let ack_pkt = &mut ack_pkts[idx];
                    ack_pkt[tcp_off + 8..tcp_off + 12].copy_from_slice(&p.ack.to_be_bytes());
                    stack.input_packet(ack_pkt);
                }
            }
            let dt = t0.elapsed().as_secs_f64();
            let gbps = (total_written as f64 * 8.0) / dt / 1e9;
            let allocs = ALLOCS.load(Relaxed) - a0;
            let alloc_b = ALLOC_BYTES.load(Relaxed) - b0;
            println!(
                "  lwip_tx   IPv{} mtu={mtu:4} flows={flows} | {gbps:6.2} Gbps | pkts={total_pkts:7} avg_pkt={:4.0}B | rust_allocs={allocs:6} ({alloc_b} B)",
                if v6 { 6 } else { 4 },
                total_written as f64 / total_pkts.max(1) as f64
            );
        }
    }

    // 1B: Pure RX (Upload path inside lwIP: input_packet -> ip_input -> tcp_input -> on_recv -> poll_read)
    for (mtu, flows, seg_len) in [
        (4064u16, 1usize, 4000usize),
        (4064, 8, 4000),
        (1500, 1, 1440),
        (1500, 8, 1440),
    ] {
        for v6 in [false, true] {
            let stack = LwipStack::new(mtu).unwrap();
            let mut peers: Vec<(MockPeer, LwipTcpStream)> =
                (0..flows).map(|i| MockPeer::connect(&stack, v6, 42000 + i as u16)).collect();
            let payload = vec![0x5Au8; seg_len];
            let mut rx_pkts: Vec<Vec<u8>> = peers
                .iter()
                .map(|(p, _)| p.pkt(TCP_FLAG_ACK | TCP_FLAG_PSH, &payload))
                .collect();
            let tcp_off = if v6 { 40usize } else { 20usize };
            let mut read_buf = vec![0u8; 65536];
            // Warm up receive window to full 512 KiB
            for _ in 0..160 {
                for (idx, (p, s)) in peers.iter_mut().enumerate() {
                    rx_pkts[idx][tcp_off + 4..tcp_off + 8].copy_from_slice(&p.seq.to_be_bytes());
                    stack.input_packet(&rx_pkts[idx]);
                    p.seq = p.seq.wrapping_add(seg_len as u32);
                    let _ = read_stream(s, &mut read_buf);
                }
                stack.flush_acks();
                let out = stack.take_output();
                stack.recycle_output_batch(out);
            }
            let target_bytes: u64 = 512 * 1024 * 1024;
            let a0 = ALLOCS.load(Relaxed);
            let b0 = ALLOC_BYTES.load(Relaxed);
            let mut total_read: u64 = 0;
            let mut total_acks: u64 = 0;
            let t0 = Instant::now();
            while total_read < target_bytes {
                // Feed batches of 16 segments per peer (mirrors utun batching)
                for (idx, (p, _)) in peers.iter_mut().enumerate() {
                    let pkt = &mut rx_pkts[idx];
                    for _ in 0..16 {
                        pkt[tcp_off + 4..tcp_off + 8].copy_from_slice(&p.seq.to_be_bytes());
                        stack.input_packet(pkt);
                        p.seq = p.seq.wrapping_add(seg_len as u32);
                    }
                }
                stack.flush_acks();
                for (_, s) in &mut peers {
                    loop {
                        let n = read_stream(s, &mut read_buf);
                        if n == 0 {
                            break;
                        }
                        total_read += n as u64;
                    }
                }
                let out = stack.take_output();
                total_acks += out.len() as u64;
                stack.recycle_output_batch(out);
            }
            let dt = t0.elapsed().as_secs_f64();
            let gbps = (total_read as f64 * 8.0) / dt / 1e9;
            let allocs = ALLOCS.load(Relaxed) - a0;
            let alloc_b = ALLOC_BYTES.load(Relaxed) - b0;
            println!(
                "  lwip_rx   IPv{} mtu={mtu:4} flows={flows} | {gbps:6.2} Gbps | acks={total_acks:7} | rust_allocs={allocs:6} ({alloc_b} B)",
                if v6 { 6 } else { 4 }
            );
        }
    }

    // 1C: Out-of-order RX correctness + throughput
    {
        let stack = LwipStack::new(4064).unwrap();
        let (mut p, mut s) = MockPeer::connect(&stack, false, 43000);
        let seg = 1200usize;
        let mut expected = Vec::new();
        let mut got = Vec::new();
        let mut scratch = vec![0u8; 65536];
        for batch in 0..200u32 {
            // Send 4 segments in reverse order (3, 2, 1, 0) to heavily exercise OOSEQ!
            let base = p.seq;
            let mut segs = Vec::new();
            for k in 0..4u32 {
                let data: Vec<u8> = (0..seg)
                    .map(|j| ((batch * 4 + k) as usize + j) as u8)
                    .collect();
                expected.extend_from_slice(&data);
                let mut tmp = p.pkt(TCP_FLAG_ACK | TCP_FLAG_PSH, &data);
                let seq = base.wrapping_add(k * seg as u32);
                tmp[24..28].copy_from_slice(&seq.to_be_bytes());
                segs.push(tmp);
            }
            p.seq = base.wrapping_add(4 * seg as u32);
            for k in (0..4).rev() {
                stack.input_packet(&segs[k]);
            }
            stack.flush_acks();
            loop {
                let n = read_stream(&mut s, &mut scratch);
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&scratch[..n]);
            }
            let out = stack.take_output();
            stack.recycle_output_batch(out);
        }
        assert_eq!(got, expected, "OOO data mismatch!");
        println!("  lwip_ooo  verified {} bytes out-of-order OK", got.len());
    }

    // 1D: UDP send_udp throughput & allocation churn
    for v6 in [false, true] {
        for payload_len in [64usize, 1200] {
            let stack = LwipStack::new(4064).unwrap();
            let (src, dst): (SocketAddr, SocketAddr) = if v6 {
                ("[2001:db8::1]:443".parse().unwrap(), "[fd00::1]:50000".parse().unwrap())
            } else {
                ("203.0.113.1:443".parse().unwrap(), "198.18.0.1:50000".parse().unwrap())
            };
            let payload = vec![0x3Cu8; payload_len];
            // Warm up pool
            for _ in 0..64 {
                stack.send_udp(src, dst, &payload);
            }
            let out = stack.take_output();
            stack.recycle_output_batch(out);

            let count = 200_000usize;
            let a0 = ALLOCS.load(Relaxed);
            let b0 = ALLOC_BYTES.load(Relaxed);
            let t0 = Instant::now();
            for i in 0..count {
                stack.send_udp(src, dst, &payload);
                if i % 64 == 63 {
                    let out = stack.take_output();
                    stack.recycle_output_batch(out);
                }
            }
            let out = stack.take_output();
            stack.recycle_output_batch(out);
            let dt = t0.elapsed().as_secs_f64();
            let mpps = count as f64 / dt / 1e6;
            let gbps = (count * payload_len) as f64 * 8.0 / dt / 1e9;
            let allocs = ALLOCS.load(Relaxed) - a0;
            let alloc_b = ALLOC_BYTES.load(Relaxed) - b0;
            println!(
                "  udp_tx    IPv{} len={payload_len:4} | {mpps:5.2} Mpps ({gbps:6.2} Gbps) | rust_allocs={allocs:7} ({alloc_b} B)",
                if v6 { 6 } else { 4 }
            );
        }
    }
}

fn setup_dgram_pair() -> (UnixDatagram, UnixDatagram) {
    let (a, b) = UnixDatagram::pair().unwrap();
    for s in [&a, &b] {
        for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
            let mut sz: libc::c_int = 4 * 1024 * 1024;
            while sz >= 256 * 1024 {
                let rc = unsafe {
                    libc::setsockopt(
                        s.as_raw_fd(),
                        libc::SOL_SOCKET,
                        opt,
                        (&sz as *const libc::c_int).cast(),
                        std::mem::size_of_val(&sz) as libc::socklen_t,
                    )
                };
                if rc == 0 {
                    break;
                }
                sz /= 2;
            }
        }
    }
    a.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    b.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    (a, b)
}

/// 驱动完整 Engine + UtunThreads（UnixDatagram）对目标地址进行单流/多流上行或下行压测。
fn run_engine_case(
    label: &str,
    dst: SocketAddr,
    mtu: u16,
    flows: usize,
    download: bool,
    secs: f64,
    no_offload: bool,
) {
    let dir = std::env::temp_dir().join(format!("oryn-bench-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    if no_offload {
        std::fs::write(dir.join("oryn-no-offload"), b"").unwrap();
    }

    let (local, peer) = setup_dgram_pair();
    let config = b"geo-auto-update: false\ngeox-url: {asn: ''}\ndns:\n  public-ip-url: ''\nrules: ['MATCH,DIRECT']\n";
    let opts = format!(
        r#"{{"data_dir":"{}","mtu":{mtu},"local_proxy":{{"enabled":false}}}}"#,
        dir.display()
    );
    let mut engine = Engine::new(config, opts.as_bytes()).unwrap();
    engine.start_utun(local.as_raw_fd()).unwrap();

    // Establish `flows` TCP connections across the UnixDatagram tunnel
    // (src, seq, rcv_nxt, snd_una, peer_wnd_bytes)
    let mut state: Vec<(SocketAddr, u32, u32, u32, u32)> = (0..flows)
        .map(|i| {
            (
                SocketAddr::from(([198, 18, 0, 10], 45000 + i as u16)),
                1000u32,
                0u32,
                1001u32,
                65535u32,
            )
        })
        .collect();
    let mut frame_buf = Vec::with_capacity(mtu as usize + 64);
    for (src, seq, _, _, _) in &state {
        let syn = build_syn_with_opts(*src, dst, *seq);
        encode_frame(IpVersion::V4, &syn, &mut frame_buf).unwrap();
        peer.send(&frame_buf).unwrap();
    }
    let mut raw = vec![0u8; 65540];
    let mut established = 0;
    while established < flows {
        let n = peer.recv(&mut raw).unwrap();
        let (_, ip) = decode_frame(&raw[..n]).unwrap();
        if let Some(seg) = parse_tcp(ip) {
            if seg.flags & (TCP_FLAG_SYN | TCP_FLAG_ACK) == (TCP_FLAG_SYN | TCP_FLAG_ACK) {
                if let Some(st) = state.iter_mut().find(|s| s.0 == seg.dst && s.2 == 0) {
                    st.1 = st.1.wrapping_add(1);
                    st.2 = seg.seq.wrapping_add(1);
                    st.3 = st.1;
                    st.4 = u32::from(seg.window).max(16384);
                    let ack = build_tcp(st.0, dst, st.1, st.2, TCP_FLAG_ACK, 65535, &[]).unwrap();
                    encode_frame(IpVersion::V4, &ack, &mut frame_buf).unwrap();
                    peer.send(&frame_buf).unwrap();
                    // Send command byte 'D' (download) or 'U' (upload)
                    let cmd = if download { b"D" } else { b"U" };
                    let p = build_tcp(st.0, dst, st.1, st.2, TCP_FLAG_ACK | TCP_FLAG_PSH, 65535, cmd).unwrap();
                    st.1 = st.1.wrapping_add(1);
                    st.3 = st.1;
                    encode_frame(IpVersion::V4, &p, &mut frame_buf).unwrap();
                    peer.send(&frame_buf).unwrap();
                    established += 1;
                }
            }
        }
    }

    // Set peer non-blocking for fast pipelined driver
    peer.set_nonblocking(true).unwrap();
    let payload_len = (mtu as usize).saturating_sub(40).min(4000);
    let payload = vec![0x5Au8; payload_len];
    // Pre-build templates per flow (AF header + IPv4 + TCP)
    let mut tx_templates: Vec<Vec<u8>> = state
        .iter()
        .map(|st| {
            let p = build_tcp(st.0, dst, st.1, st.2, TCP_FLAG_ACK | TCP_FLAG_PSH, 65535, &payload).unwrap();
            let mut f = Vec::new();
            encode_frame(IpVersion::V4, &p, &mut f).unwrap();
            f
        })
        .collect();
    let mut ack_templates: Vec<Vec<u8>> = state
        .iter()
        .map(|st| {
            let p = build_tcp(st.0, dst, st.1, st.2, TCP_FLAG_ACK, 65535, &[]).unwrap();
            let mut f = Vec::new();
            encode_frame(IpVersion::V4, &p, &mut f).unwrap();
            f
        })
        .collect();

    // Warmup 0.5s so Offload promotes and windows open
    let warm_end = Instant::now() + Duration::from_millis(500);
    let run_end = warm_end + Duration::from_secs_f64(secs);
    let mut measured = false;
    let mut bytes_moved: u64 = 0;
    let mut start_t = Instant::now();
    let mut start_cpu = 0.0;
    let mut start_stats = serde_json::Value::Null;
    let mut pending_acks = vec![0usize; flows];

    let mut pfd = libc::pollfd {
        fd: peer.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };

    loop {
        let now = Instant::now();
        if !measured && now >= warm_end {
            measured = true;
            bytes_moved = 0;
            start_t = now;
            start_cpu = process_cpu_s();
            start_stats = engine.command(br#"{"cmd":"stats"}"#);
        }
        if now >= run_end {
            break;
        }
        // Drain incoming frames from tunnel
        let mut got_any = false;
        for _ in 0..256 {
            match peer.recv(&mut raw) {
                Ok(n) if n >= 44 => {
                    got_any = true;
                    let ip = &raw[4..n];
                    let ihl = ((ip[0] & 0x0f) as usize) * 4;
                    if ip.len() < ihl + 20 || ip[9] != 6 {
                        continue;
                    }
                    let seg = &ip[ihl..];
                    let dport = u16::from_be_bytes([seg[2], seg[3]]);
                    let idx = dport.wrapping_sub(45000) as usize;
                    if idx >= flows {
                        continue;
                    }
                    let seq = u32::from_be_bytes([seg[4], seg[5], seg[6], seg[7]]);
                    let ack = u32::from_be_bytes([seg[8], seg[9], seg[10], seg[11]]);
                    let off = ((seg[12] >> 4) as usize) * 4;
                    let wnd = (u16::from_be_bytes([seg[14], seg[15]]) as u32) << 4;
                    let data_len = seg.len().saturating_sub(off);
                    if download {
                        if data_len > 0 {
                            let end = seq.wrapping_add(data_len as u32);
                            if end.wrapping_sub(state[idx].2) as i32 > 0 {
                                let delta = end.wrapping_sub(state[idx].2) as u64;
                                state[idx].2 = end;
                                if measured {
                                    bytes_moved += delta;
                                }
                                pending_acks[idx] += 1;
                            }
                        }
                    } else {
                        state[idx].4 = wnd;
                        if ack.wrapping_sub(state[idx].3) as i32 > 0 {
                            let delta = ack.wrapping_sub(state[idx].3) as u64;
                            state[idx].3 = ack;
                            if measured {
                                bytes_moved += delta;
                            }
                        }
                    }
                }
                Ok(_) => {
                    got_any = true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("peer recv: {e}"),
            }
        }
        if download {
            for idx in 0..flows {
                if pending_acks[idx] > 0 {
                    pending_acks[idx] = 0;
                    let f = &mut ack_templates[idx];
                    // AF(4) + IPv4(20) + TCP ackno at +8 = offset 32..36
                    f[32..36].copy_from_slice(&state[idx].2.to_be_bytes());
                    let _ = peer.send(f);
                }
            }
            if !got_any {
                unsafe { libc::poll(&mut pfd, 1, 1) };
            }
        } else {
            let mut sent_any = false;
            for idx in 0..flows {
                let mut burst = 0;
                // Limit first 256 KiB before window opens so baseline's rcv_ann_right_edge bug doesn't drop initial burst.
                let acked_so_far = state[idx].3.wrapping_sub(1002);
                let ramp = if acked_so_far < 256 * 1024 {
                    48 * 1024
                } else {
                    256 * 1024
                };
                let max_inflight = state[idx].4.min(ramp);
                while state[idx].1.wrapping_sub(state[idx].3) + (payload_len as u32) <= max_inflight
                    && burst < 32
                {
                    let f = &mut tx_templates[idx];
                    // AF(4) + IPv4(20) + TCP seq at +4 = offset 28..32
                    f[28..32].copy_from_slice(&state[idx].1.to_be_bytes());
                    match peer.send(f) {
                        Ok(_) => {
                            state[idx].1 = state[idx].1.wrapping_add(payload_len as u32);
                            sent_any = true;
                            burst += 1;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => break,
                        Err(e) => panic!("peer send: {e}"),
                    }
                }
            }
            if !got_any && !sent_any {
                unsafe { libc::poll(&mut pfd, 1, 1) };
            }
        }
    }

    let dt = start_t.elapsed().as_secs_f64();
    let dcpu = process_cpu_s() - start_cpu;
    let end_stats = engine.command(br#"{"cmd":"stats"}"#);
    // Close flows
    for st in &state {
        let rst = build_tcp(st.0, dst, st.1, st.2, TCP_FLAG_RST | TCP_FLAG_ACK, 0, &[]).unwrap();
        encode_frame(IpVersion::V4, &rst, &mut frame_buf).unwrap();
        let _ = peer.send(&frame_buf);
    }
    engine.stop();
    let _ = std::fs::remove_dir_all(&dir);

    let gbps = bytes_moved as f64 * 8.0 / dt / 1e9;
    let lp0 = &start_stats["loop_perf"];
    let lp1 = &end_stats["loop_perf"];
    let delta = |k: &str| lp1[k].as_u64().unwrap_or(0).saturating_sub(lp0[k].as_u64().unwrap_or(0));
    let loop_cpu_pct = delta("thread_cpu_ns") as f64 / 1e9 / dt * 100.0;
    let rdr_pct = delta("reader_cpu_ns") as f64 / 1e9 / dt * 100.0;
    let wtr_pct = delta("writer_cpu_ns") as f64 / 1e9 / dt * 100.0;
    let iters = delta("loop_iters");
    let utun_w = delta("loop_utun");
    let notify_w = delta("loop_notify");
    let rx_pkts = delta("rx_pkts");
    let rx_calls = delta("rx_calls");
    let tx_pkts = delta("tx_pkts");
    let tx_calls = delta("tx_calls");
    let cpu_per_gib = dcpu / (bytes_moved as f64 / (1024.0 * 1024.0 * 1024.0)).max(1e-9);
    println!(
        "  {label:22} | {gbps:6.2} Gbps | cpu/GiB={cpu_per_gib:5.3}s | loop={loop_cpu_pct:5.1}% rdr={rdr_pct:4.1}% wtr={wtr_pct:4.1}% | iters={iters:6} (utun={utun_w:6} ntfy={notify_w:6}) | rx={:.1}/call tx={:.1}/call | fp={:.1}M",
        rx_pkts as f64 / rx_calls.max(1) as f64,
        tx_pkts as f64 / tx_calls.max(1) as f64,
        mib(phys_footprint()),
    );
}

fn spawn_loopback_server() -> (u16, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let s2 = stop.clone();
    std::thread::spawn(move || {
        while !s2.load(Relaxed) {
            match listener.accept() {
                Ok((mut conn, _)) => {
                    let _ = conn.set_nodelay(true);
                    let _ = conn.set_nonblocking(false);
                    let s3 = s2.clone();
                    std::thread::spawn(move || {
                        let mut cmd = [0u8; 1];
                        if conn.read_exact(&mut cmd).is_err() {
                            return;
                        }
                        let mut buf = vec![0x77u8; 256 * 1024];
                        if cmd[0] == b'D' {
                            while !s3.load(Relaxed) {
                                if conn.write_all(&buf).is_err() {
                                    break;
                                }
                            }
                        } else {
                            while !s3.load(Relaxed) {
                                match conn.read(&mut buf) {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) => {}
                                }
                            }
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });
    (port, stop)
}

fn bench_engine() {
    println!("\n=== 2. FULL ENGINE + UTUN_THREADS BENCHMARKS ===");
    let synth = SocketAddr::from((oryn_core::virtual_interface::SYNTHETIC_V4, 5201));
    run_engine_case("synth-down-x1-4064", synth, 4064, 1, true, 2.5, false);
    run_engine_case("synth-down-x4-4064", synth, 4064, 4, true, 2.5, false);
    run_engine_case("synth-up-x1-4064", synth, 4064, 1, false, 2.5, false);
    run_engine_case("synth-up-x4-4064", synth, 4064, 4, false, 2.5, false);
    run_engine_case("synth-down-x1-1500", synth, 1500, 1, true, 2.5, false);
    run_engine_case("synth-up-x1-1500", synth, 1500, 1, false, 2.5, false);

    let (port, stop) = spawn_loopback_server();
    let self_dst = SocketAddr::from((oryn_core::virtual_interface::SELF_V4, port));
    run_engine_case("loop-down-x1-4064", self_dst, 4064, 1, true, 2.5, false);
    run_engine_case("loop-down-x4-4064", self_dst, 4064, 4, true, 2.5, false);
    run_engine_case("loop-up-x1-4064", self_dst, 4064, 1, false, 2.5, false);
    run_engine_case("loop-up-x4-4064", self_dst, 4064, 4, false, 2.5, false);
    stop.store(true, Relaxed);
}

fn bench_ingest() {
    println!("\n=== 3. IN-PROCESS INGEST SELFTEST (8 flows upload, lwIP + relay ceiling) ===");
    let dir = std::env::temp_dir().join(format!("oryn-ingest-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("oryn-ingest-selftest"), b"").unwrap();
    let result_path = std::env::temp_dir().join("oryn-ingest-selftest.json");
    let _ = std::fs::remove_file(&result_path);
    let (local, _peer) = setup_dgram_pair();
    let opts = format!(r#"{{"data_dir":"{}","mtu":4064,"local_proxy":{{"enabled":false}}}}"#, dir.display());
    let mut engine = Engine::new(b"rules:\n  - MATCH,REJECT\n", opts.as_bytes()).unwrap();
    engine.start_utun(local.as_raw_fd()).unwrap();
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
    let _ = std::fs::remove_file(&result_path);
    if let Some(t) = text {
        println!("  ingest_selftest: {t}");
    } else {
        println!("  ingest_selftest: timed out");
    }
}

fn bench_udp_engine() {
    println!("\n=== 4. FULL ENGINE UDP ECHO BENCHMARK ===");
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dst = server.local_addr().unwrap();
    server.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let s2 = stop.clone();
    let srv_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while !s2.load(Relaxed) {
            if let Ok((n, from)) = server.recv_from(&mut buf) {
                let _ = server.send_to(&buf[..n], from);
            }
        }
    });

    let (local, peer) = setup_dgram_pair();
    let config = b"geo-auto-update: false\ngeox-url: {asn: ''}\ndns:\n  public-ip-url: ''\nrules: ['MATCH,DIRECT']\n";
    let mut engine = Engine::new(config, br#"{"mtu":4064,"local_proxy":{"enabled":false}}"#).unwrap();
    engine.start_utun(local.as_raw_fd()).unwrap();

    let src: SocketAddr = "198.18.0.10:51000".parse().unwrap();
    let payload = vec![0x42u8; 1200];
    let pkt = build_udp(src, dst, &payload).unwrap();
    let mut frame = Vec::new();
    encode_frame(IpVersion::V4, &pkt, &mut frame).unwrap();
    let mut raw = [0u8; 4096];

    // Warmup
    for _ in 0..100 {
        peer.send(&frame).unwrap();
        let _ = peer.recv(&mut raw).unwrap();
    }

    let rounds = 20_000usize;
    let a0 = ALLOCS.load(Relaxed);
    let t0 = Instant::now();
    // Window of 16 datagrams in flight
    let mut sent = 0;
    let mut recvd = 0;
    peer.set_nonblocking(true).unwrap();
    let mut pfd = libc::pollfd {
        fd: peer.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    while recvd < rounds {
        while sent < rounds && sent - recvd < 16 {
            match peer.send(&frame) {
                Ok(_) => sent += 1,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("{e}"),
            }
        }
        let mut got = false;
        while recvd < rounds {
            match peer.recv(&mut raw) {
                Ok(_) => {
                    recvd += 1;
                    got = true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("{e}"),
            }
        }
        if !got && sent - recvd >= 16 {
            unsafe { libc::poll(&mut pfd, 1, 1) };
        }
    }
    let dt = t0.elapsed().as_secs_f64();
    let allocs = ALLOCS.load(Relaxed) - a0;
    engine.stop();
    stop.store(true, Relaxed);
    let _ = srv_thread.join();
    println!(
        "  udp_echo  1200B x{rounds} | {:.1} kpps ({:.2} Gbps duplex) | rust_allocs={allocs} ({:.1}/pkt)",
        rounds as f64 / dt / 1e3,
        (rounds * 1200 * 2) as f64 * 8.0 / dt / 1e9,
        allocs as f64 / rounds as f64
    );
}

fn bench_memory() {
    println!("\n=== 5. MEMORY FOOTPRINT LIFECYCLE ===");
    let snapshot = |stage: &str| {
        println!(
            "  {stage:24} | phys_footprint={:5.2} MiB | rust_live={:5.2} MiB | rust_peak={:5.2} MiB",
            mib(phys_footprint()),
            mib(LIVE.load(Relaxed) as u64),
            mib(PEAK.load(Relaxed) as u64),
        );
    };
    reset_peak();
    snapshot("before_engine");

    let (local, peer) = setup_dgram_pair();
    let config = b"geo-auto-update: false\ngeox-url: {asn: ''}\ndns:\n  public-ip-url: ''\nrules: ['MATCH,DIRECT']\n";
    let mut engine = Engine::new(config, br#"{"mtu":4064,"local_proxy":{"enabled":false}}"#).unwrap();
    engine.start_utun(local.as_raw_fd()).unwrap();
    let _ = engine.command(br#"{"cmd":"stats"}"#);
    snapshot("after_start_idle");

    // Burst 8 download + 8 upload streams against synthetic endpoint (triggers pools, lwIP heap, RecvBuffer growth, Offload)
    let dst = SocketAddr::from((oryn_core::virtual_interface::SYNTHETIC_V4, 5201));
    let mut frame_buf = Vec::with_capacity(4160);
    let mut raw = vec![0u8; 65540];
    let mut conns: Vec<(SocketAddr, u32, u32)> = Vec::new();
    for i in 0..8u16 {
        let src = SocketAddr::from(([198, 18, 0, 20], 46000 + i));
        let syn = build_syn_with_opts(src, dst, 1000);
        encode_frame(IpVersion::V4, &syn, &mut frame_buf).unwrap();
        peer.send(&frame_buf).unwrap();
        loop {
            let n = peer.recv(&mut raw).unwrap();
            let (_, ip) = decode_frame(&raw[..n]).unwrap();
            if let Some(seg) = parse_tcp(ip) {
                if seg.dst == src && seg.flags & (TCP_FLAG_SYN | TCP_FLAG_ACK) == (TCP_FLAG_SYN | TCP_FLAG_ACK) {
                    let seq = 1001;
                    let ack = seg.seq.wrapping_add(1);
                    let a = build_tcp(src, dst, seq, ack, TCP_FLAG_ACK, 65535, &[]).unwrap();
                    encode_frame(IpVersion::V4, &a, &mut frame_buf).unwrap();
                    peer.send(&frame_buf).unwrap();
                    let cmd = if i < 4 { b"D" } else { b"U" };
                    let p = build_tcp(src, dst, seq, ack, TCP_FLAG_ACK | TCP_FLAG_PSH, 65535, cmd).unwrap();
                    encode_frame(IpVersion::V4, &p, &mut frame_buf).unwrap();
                    peer.send(&frame_buf).unwrap();
                    conns.push((src, seq + 1, ack));
                    break;
                }
            }
        }
    }
    peer.set_nonblocking(true).unwrap();
    let payload = vec![0x5Au8; 4000];
    let end_burst = Instant::now() + Duration::from_millis(800);
    while Instant::now() < end_burst {
        for (i, c) in conns.iter_mut().enumerate() {
            if i >= 4 {
                let p = build_tcp(c.0, dst, c.1, c.2, TCP_FLAG_ACK | TCP_FLAG_PSH, 65535, &payload).unwrap();
                encode_frame(IpVersion::V4, &p, &mut frame_buf).unwrap();
                if peer.send(&frame_buf).is_ok() {
                    c.1 = c.1.wrapping_add(4000);
                }
            }
        }
        while let Ok(n) = peer.recv(&mut raw) {
            if n > 44 {
                if let Ok((_, ip)) = decode_frame(&raw[..n]) {
                    if let Some(seg) = parse_tcp(ip) {
                        if let Some(c) = conns.iter_mut().find(|x| x.0 == seg.dst) {
                            if !seg.payload.is_empty() {
                                let end = seg.seq.wrapping_add(seg.payload.len() as u32);
                                if end.wrapping_sub(c.2) as i32 > 0 {
                                    c.2 = end;
                                    let a = build_tcp(c.0, dst, c.1, c.2, TCP_FLAG_ACK, 65535, &[]).unwrap();
                                    encode_frame(IpVersion::V4, &a, &mut frame_buf).unwrap();
                                    let _ = peer.send(&frame_buf);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    snapshot("during_8_stream_burst");

    // Close those 8 streams
    for c in conns.drain(..) {
        let rst = build_tcp(c.0, dst, c.1, c.2, TCP_FLAG_RST | TCP_FLAG_ACK, 0, &[]).unwrap();
        encode_frame(IpVersion::V4, &rst, &mut frame_buf).unwrap();
        let _ = peer.send(&frame_buf);
    }
    std::thread::sleep(Duration::from_millis(150));
    while peer.recv(&mut raw).is_ok() {}
    snapshot("after_burst_idle");

    // Trigger elevated / critical memory pressure
    let _ = engine.command(br#"{"cmd":"pressure","level":"critical","available":8388608}"#);
    std::thread::sleep(Duration::from_millis(50));
    snapshot("after_pressure_critical");

    // Open 100 idle connections (simulated keep-alive browsing)
    peer.set_nonblocking(false).unwrap();
    let _ = engine.command(br#"{"cmd":"pressure","level":"normal","available":41943040}"#);
    for i in 0..100u16 {
        let src = SocketAddr::from(([198, 18, 0, 21], 47000 + i));
        let syn = build_syn_with_opts(src, dst, 1000);
        encode_frame(IpVersion::V4, &syn, &mut frame_buf).unwrap();
        peer.send(&frame_buf).unwrap();
        loop {
            let n = peer.recv(&mut raw).unwrap();
            let (_, ip) = decode_frame(&raw[..n]).unwrap();
            if let Some(seg) = parse_tcp(ip) {
                if seg.dst == src && seg.flags & (TCP_FLAG_SYN | TCP_FLAG_ACK) == (TCP_FLAG_SYN | TCP_FLAG_ACK) {
                    let a = build_tcp(src, dst, 1001, seg.seq.wrapping_add(1), TCP_FLAG_ACK, 65535, &[]).unwrap();
                    encode_frame(IpVersion::V4, &a, &mut frame_buf).unwrap();
                    peer.send(&frame_buf).unwrap();
                    conns.push((src, 1001, seg.seq.wrapping_add(1)));
                    break;
                }
            }
        }
    }
    std::thread::sleep(Duration::from_millis(100));
    snapshot("100_idle_connections");

    for c in conns.drain(..) {
        let rst = build_tcp(c.0, dst, c.1, c.2, TCP_FLAG_RST | TCP_FLAG_ACK, 0, &[]).unwrap();
        encode_frame(IpVersion::V4, &rst, &mut frame_buf).unwrap();
        let _ = peer.send(&frame_buf);
    }
    std::thread::sleep(Duration::from_millis(150));
    snapshot("after_100_closed");

    engine.stop();
    snapshot("after_engine_stop");
}

fn main() {
    let suite = std::env::args().nth(1).unwrap_or_else(|| "all".into());
    println!("Oryn Tunnel Performance & Memory Benchmark (suite={suite})");
    match suite.as_str() {
        "netstack" => bench_netstack(),
        "engine" => bench_engine(),
        "ingest" => bench_ingest(),
        "udp" => bench_udp_engine(),
        "memory" => bench_memory(),
        "all" => {
            bench_netstack();
            bench_engine();
            bench_udp_engine();
            bench_memory();
        }
        other => panic!("unknown suite: {other}"),
    }
}
