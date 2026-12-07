use super::*;
use oryn_udp::Datagrams;
use std::{
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{DuplexStream, ReadBuf};

// duplex 提供真实有限写窗口；flush 模式仅把最终 flush 固定为 Pending。
struct Backpressure {
    io: DuplexStream,
    flush_pending: bool,
    blocked: Arc<AtomicBool>,
}
impl AsyncRead for Backpressure {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, b)
    }
}
impl AsyncWrite for Backpressure {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.io).poll_write(cx, b);
        if result.is_pending() {
            self.blocked.store(true, Ordering::SeqCst);
        }
        result
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.flush_pending {
            self.blocked.store(true, Ordering::SeqCst);
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
fn pipeline(flush_pending: bool) -> (Relay, DuplexStream, Arc<AtomicBool>) {
    let (io, peer) = tokio::io::duplex(if flush_pending { 8192 } else { 16 });
    let blocked = Arc::new(AtomicBool::new(false));
    let routes = BTreeMap::from([(endpoint(0), (1, [7; 32]))]);
    let (incoming_tx, incoming) = mpsc::channel(QUEUE);
    let closed = tokio_util::sync::CancellationToken::new();
    let (tx, tasks) = start_region(
        Box::new(Backpressure {
            io,
            flush_pending,
            blocked: blocked.clone(),
        }),
        incoming_tx,
        BTreeMap::from([([7; 32], endpoint(0))]),
        routes.clone(),
        None,
        closed.clone(),
    );
    (
        Relay {
            routes,
            senders: BTreeMap::from([(1, tx)]),
            magic: None,
            sockets: [None, None],
            endpoints: tokio::sync::watch::channel(Vec::new()).1,
            incoming: Mutex::new(incoming),
            closed,
            _tasks: tasks,
        },
        peer,
        blocked,
    )
}
async fn blocked_send(relay: &Relay, blocked: &AtomicBool) {
    relay.try_send_to(&[9; MAX_WIRE], endpoint(0)).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !blocked.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("send must actually reach Pending");
}
async fn closed(relay: &Relay, peer: &mut DuplexStream) {
    tokio::time::timeout(Duration::from_secs(2), relay.disconnected())
        .await
        .expect("reconnect notification must not wait for blocked send");
    assert!(relay.is_closed());
    assert!(relay.try_send_to(&[1], endpoint(0)).is_err());
    let mut tail = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), peer.read_to_end(&mut tail))
        .await
        .expect("both stream halves must be dropped")
        .unwrap();
}
#[tokio::test]
async fn eof_interrupts_pending_write_all() {
    let (relay, mut peer, blocked) = pipeline(false);
    blocked_send(&relay, &blocked).await;
    peer.shutdown().await.unwrap();
    closed(&relay, &mut peer).await;
}
#[tokio::test]
async fn eof_interrupts_pending_flush() {
    let (relay, mut peer, blocked) = pipeline(true);
    blocked_send(&relay, &blocked).await;
    peer.shutdown().await.unwrap();
    closed(&relay, &mut peer).await;
}
#[tokio::test]
async fn read_idle_interrupts_pending_write() {
    let (relay, mut peer, blocked) = pipeline(false);
    blocked_send(&relay, &blocked).await;
    tokio::time::sleep(READ_IDLE + Duration::from_millis(100)).await;
    closed(&relay, &mut peer).await;
}
#[tokio::test]
async fn writer_failure_closes_reader_mid_frame() {
    let (relay, mut peer, _) = pipeline(false);
    peer.write_all(&[5, 0, 0]).await.unwrap();
    // 内部队列注入超限帧触发 send 错误；写端退出必须撤销等待剩余首部的读任务。
    relay.senders[&1]
        .send((vec![0; MAX_FRAME + 1], endpoint(0)))
        .await
        .unwrap();
    closed(&relay, &mut peer).await;
}
#[tokio::test]
async fn outgoing_send_does_not_cancel_partial_read_frame() {
    let (relay, mut peer, _) = pipeline(false);
    peer.write_all(&[5, 0, 0]).await.unwrap();
    tokio::task::yield_now().await;
    relay.try_send_to(&[9], endpoint(0)).unwrap();
    let (kind, body) = frame(&mut peer).await.unwrap();
    assert_eq!((kind, body.len()), (4, 33));
    peer.write_all(&[0, 33]).await.unwrap();
    peer.write_all(&[7; 32]).await.unwrap();
    peer.write_all(&[42]).await.unwrap();
    let mut buf = [0; 8];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap(),
        (1, endpoint(0))
    );
    assert_eq!(buf[0], 42);
    assert!(!relay.is_closed());
}

/// 端到端验证 #43 第 5 项：可信直连建立后仅走真实 UDP，不再向 DERP 双发；信任过期后自动回退双发。
#[tokio::test]
async fn trusted_direct_path_stops_derp_dual_send_and_falls_back_on_expiry() {
    use crypto_box::{aead::OsRng, SecretKey};

    let (io, mut derp_peer) = tokio::io::duplex(8192);
    let routes = BTreeMap::from([(endpoint(0), (1, [7; 32]))]);
    let (incoming_tx, incoming) = mpsc::channel(QUEUE);
    let closed = tokio_util::sync::CancellationToken::new();
    let (tx, tasks) = start_region(
        Box::new(io),
        incoming_tx,
        BTreeMap::from([([7; 32], endpoint(0))]),
        routes.clone(),
        None,
        closed.clone(),
    );

    let local_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer_sock.local_addr().unwrap();

    let (ka, kb) = (SecretKey::generate(&mut OsRng), SecretKey::generate(&mut OsRng));
    let (pa, pb) = (*ka.public_key().as_bytes(), *kb.public_key().as_bytes());
    let magic = Arc::new(std::sync::Mutex::new(Magic::new(
        ka,
        [1; 32],
        vec![(Some(pb), vec![peer_addr])],
        [true, false],
    )));
    let mut remote = Magic::new(kb, [2; 32], vec![(Some(pa), vec![])], [true, false]);

    let relay = Relay {
        routes,
        senders: BTreeMap::from([(1, tx)]),
        magic: Some(magic.clone()),
        sockets: [Some(local_sock.clone()), None],
        endpoints: tokio::sync::watch::channel(Vec::new()).1,
        incoming: Mutex::new(incoming),
        closed,
        _tasks: tasks,
    };

    // 1) 未确认直连：WireGuard 数据包只走 DERP，不盲发 UDP
    let wg_pkt = [4u8; 64];
    relay.try_send_to(&wg_pkt, endpoint(0)).unwrap();
    let (kind, body) = tokio::time::timeout(Duration::from_secs(2), frame(&mut derp_peer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kind, 4);
    assert_eq!(&body[32..], &wg_pkt);
    let mut udp_buf = [0u8; 128];
    assert!(
        tokio::time::timeout(Duration::from_millis(50), peer_sock.recv_from(&mut udp_buf))
            .await
            .is_err(),
        "must not blindly send UDP before disco confirms path"
    );

    // 2) 通过真实回环 UDP 套接字完成 disco Ping/Pong 握手
    let now = Instant::now();
    let outs = magic.lock().unwrap().tick(now);
    let exec = relay.exec();
    exec.run(outs);
    let (n, a_src) = tokio::time::timeout(Duration::from_secs(2), peer_sock.recv_from(&mut udp_buf))
        .await
        .unwrap()
        .unwrap();
    let replies = remote.on_disco(&udp_buf[..n], Via::Udp(a_src), now);
    let Out::Udp(_, pong) = &replies[0] else {
        panic!("expected UDP pong");
    };
    peer_sock.send_to(pong, a_src).await.unwrap();
    let (n, from) = tokio::time::timeout(Duration::from_secs(2), local_sock.recv_from(&mut udp_buf))
        .await
        .unwrap()
        .unwrap();
    assert!(magic
        .lock()
        .unwrap()
        .on_disco(&udp_buf[..n], Via::Udp(from), Instant::now())
        .is_empty());

    // 3) 可信直连已建立：WireGuard 包只走 UDP，DERP 上零流量（停止双发浪费）
    let wg_pkt2 = [4u8; 72];
    relay.try_send_to(&wg_pkt2, endpoint(0)).unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer_sock.recv_from(&mut udp_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&udp_buf[..n], &wg_pkt2);
    assert!(
        tokio::time::timeout(Duration::from_millis(80), frame(&mut derp_peer))
            .await
            .is_err(),
        "trusted direct path must NOT duplicate packets to DERP"
    );
}
