//! TCP 双向转发：带计数、半关闭与空闲超时。

use std::cell::Cell;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};

use oryn_netstack::LwipTcpStream;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};

use crate::offload::Offload;
use crate::stats::{ConnGuard, Stats};

/// 通用转发路径每个方向的初始缓冲区大小。连接数多时这是主要内存开销之一，保持较小。
const BUF_SIZE: usize = 4 * 1024;
/// 批量传输时缓冲按需翻倍直到这个上限（一次读就把缓冲填满才算批量）；普通连接不会增长。
const BUF_MAX: usize = 64 * 1024;
/// 单次 `Future::poll` 最多搬运的字节数，防止两条内存端流长时间独占单线程事件循环。
const MAX_BYTES_PER_POLL: usize = 512 * 1024;
/// 双向都在活动时的空闲超时。
const IDLE_TIMEOUT: Duration = Duration::from_secs(600);
/// 一个方向已结束（半关闭）后，另一方向的空闲超时。
const HALF_CLOSED_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
enum Dir {
    Up,
    Down,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    App,
    Remote,
}

struct CopyError {
    side: Side,
    what: &'static str,
    err: io::Error,
}

impl CopyError {
    fn new((side, what): (Side, &'static str), err: io::Error) -> Self {
        Self { side, what, err }
    }

    /// 本机应用主动 RST 或系统后台冻结清理 socket（如 Android Hans / Cached App Freezer）
    /// 导致的连接重置或断管属于客户端正常终止，不计入代理故障。
    fn is_abnormal(&self) -> bool {
        match self.side {
            Side::Remote => true,
            Side::App => !matches!(
                self.err.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ),
        }
    }
}

fn read_side(dir: Dir) -> (Side, &'static str) {
    match dir {
        Dir::Up => (Side::App, "read from app"),
        Dir::Down => (Side::Remote, "read from remote"),
    }
}

fn write_side(dir: Dir) -> (Side, &'static str) {
    match dir {
        Dir::Up => (Side::Remote, "write to remote"),
        Dir::Down => (Side::App, "write to app"),
    }
}

/// 转发结束的原因，供调用方写入日志。
pub struct RelayEnd {
    pub reason: String,
    /// 从开始转发到收到远端第一个字节的时间；远端一直没发数据时为 None。
    pub first_down: Option<Duration>,
    /// 因远端故障、意外错误或无响应超时而结束（正常关闭、本机应用侧重置与半关闭回收为 false）。
    pub abnormal: bool,
}

/// 4→64 KiB 自适应读缓冲：初始分配 4 KiB，每次恰好填满后翻倍至 64 KiB，供 `DynamicBufReader` 与 `OffloadReadHalf` 共用。
pub(crate) struct AdaptiveReadBuf {
    buf: Vec<u8>,
    pos: usize,
    len: usize,
    grow: bool,
}

impl AdaptiveReadBuf {
    pub(crate) fn new() -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
            len: 0,
            grow: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.buf.capacity()
    }

    pub(crate) fn release(&mut self) {
        if self.buf.capacity() > 0 {
            self.buf = Vec::new();
        }
        self.pos = 0;
        self.len = 0;
        self.grow = false;
    }

    pub(crate) fn has_buffered(&self) -> bool {
        self.pos < self.len
    }

    pub(crate) fn buffered(&self) -> &[u8] {
        &self.buf[self.pos..self.len]
    }

    pub(crate) fn prepare_fill(&mut self) -> &mut [u8] {
        self.pos = 0;
        self.len = 0;
        if self.buf.is_empty() {
            self.buf = vec![0u8; BUF_SIZE];
        } else if self.grow {
            self.grow = false;
            let next = (self.buf.len() * 2).min(BUF_MAX);
            self.buf.resize(next, 0);
        }
        &mut self.buf
    }

    pub(crate) fn finish_fill(&mut self, n: usize) {
        self.len = n;
        if n == self.buf.len() && self.buf.len() < BUF_MAX {
            self.grow = true;
        }
    }

    pub(crate) fn consume(&mut self, amt: usize) {
        self.pos = (self.pos + amt).min(self.len);
        if self.pos >= self.len {
            self.pos = 0;
            self.len = 0;
        }
    }
}

/// 把任意 `AsyncRead` 包装为 4→64 KiB 自适应 `AsyncBufRead`，供不支持零拷贝缓冲读的流复用同一套 `CopyBuf`。
struct DynamicBufReader<R> {
    inner: R,
    buf: AdaptiveReadBuf,
}

impl<R> DynamicBufReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            buf: AdaptiveReadBuf::new(),
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for DynamicBufReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let slice = ready!(self.as_mut().poll_fill_buf(cx))?;
        let n = slice.len().min(buf.remaining());
        buf.put_slice(&slice[..n]);
        self.consume(n);
        Poll::Ready(Ok(()))
    }
}

impl<R: AsyncRead + Unpin> AsyncBufRead for DynamicBufReader<R> {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        if this.buf.has_buffered() {
            return Poll::Ready(Ok(this.buf.buffered()));
        }
        let mut rb = ReadBuf::new(this.buf.prepare_fill());
        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
        let n = rb.filled().len();
        this.buf.finish_fill(n);
        Poll::Ready(Ok(this.buf.buffered()))
    }

    fn consume(self: Pin<&mut Self>, amt: usize) {
        self.get_mut().buf.consume(amt);
    }
}

/// 通用双向转发（用于普通 `AsyncRead + AsyncWrite` 流）。
#[allow(dead_code)]
pub async fn relay<L, R>(local: L, remote: R, conn: &ConnGuard, stats: &Stats) -> RelayEnd
where
    L: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + AsyncWrite + Unpin,
{
    let (lr, lw) = tokio::io::split(local);
    let (rr, rw) = tokio::io::split(remote);
    relay_buf_halves(DynamicBufReader::new(lr), lw, DynamicBufReader::new(rr), rw, conn, stats).await
}

/// 本地 HTTP / SOCKS5 入站专用高速转发（`TcpStream` ↔ `Offload`）：
/// - 本地 `TcpStream::split()` 与 `Offload::split()` 均零 `BiLock` 锁竞争；
/// - 大流量走 Darwin 16 KiB `lo0` MTU 与自适应 64 KiB 缓冲 + 工作线程卸载，支持 20+ Gbps 双向。
pub async fn relay_tcp(
    local: &mut tokio::net::TcpStream,
    remote: Offload,
    conn: &ConnGuard,
    stats: &Stats,
) -> RelayEnd {
    let (lr, lw) = local.split();
    let (rr, rw) = remote.split();
    relay_buf_halves(DynamicBufReader::new(lr), lw, rr, rw, conn, stats).await
}

/// 隧道生产路径专用转发（`LwipTcpStream` ↔ `Offload`）：
/// - 无 `tokio::io::split` 的 `Arc<BiLock>` 分配与原子操作；
/// - 上行直接从 `LwipReadHalf` 零拷贝写往出站，省去上行缓冲与整块拷贝；
/// - 下行卸载后直接从 `OffloadReadHalf` 零拷贝写往 `LwipWriteHalf`，并合并相邻块的 `tcp_output`。
pub async fn relay_tunnel(
    local: LwipTcpStream,
    remote: Offload,
    conn: &ConnGuard,
    stats: &Stats,
) -> RelayEnd {
    let (lr, mut lw) = local.split();
    lw.set_deferred_flush(true);
    let (rr, rw) = remote.split();
    relay_buf_halves(lr, lw, rr, rw, conn, stats).await
}

/// 隧道端为 `LwipTcpStream`、对端为任意 `AsyncRead + AsyncWrite`（如合成测速端点）的转发。
#[cfg(any(test, feature = "perf-debug"))]
pub async fn relay_lwip<R>(
    local: LwipTcpStream,
    remote: R,
    conn: &ConnGuard,
    stats: &Stats,
) -> RelayEnd
where
    R: AsyncRead + AsyncWrite + Unpin,
{
    let (lr, mut lw) = local.split();
    lw.set_deferred_flush(true);
    let (rr, rw) = tokio::io::split(remote);
    relay_buf_halves(lr, lw, DynamicBufReader::new(rr), rw, conn, stats).await
}

async fn relay_buf_halves<LR, LW, RR, RW>(
    lr: LR,
    lw: LW,
    rr: RR,
    rw: RW,
    conn: &ConnGuard,
    stats: &Stats,
) -> RelayEnd
where
    LR: AsyncBufRead + Unpin,
    LW: AsyncWrite + Unpin,
    RR: AsyncBufRead + Unpin,
    RW: AsyncWrite + Unpin,
{
    relay_buf_halves_with_timeouts(
        lr,
        lw,
        rr,
        rw,
        conn,
        stats,
        IDLE_TIMEOUT,
        HALF_CLOSED_TIMEOUT,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn relay_buf_halves_with_timeouts<LR, LW, RR, RW>(
    lr: LR,
    lw: LW,
    rr: RR,
    rw: RW,
    conn: &ConnGuard,
    stats: &Stats,
    idle_timeout: Duration,
    half_closed_timeout: Duration,
) -> RelayEnd
where
    LR: AsyncBufRead + Unpin,
    LW: AsyncWrite + Unpin,
    RR: AsyncBufRead + Unpin,
    RW: AsyncWrite + Unpin,
{
    let started = Instant::now();
    let activity = Cell::new(false);
    let first_down = Cell::new(None);

    let up = CopyBuf::new(lr, rw, Dir::Up, conn, stats, &activity, &first_down);
    let down = CopyBuf::new(rr, lw, Dir::Down, conn, stats, &activity, &first_down);
    let cancelled = conn.cancelled();
    // 单次 sleep_until 到完整空闲期限再检脏位：静默长连接从 60 次/10 分钟降至 1 次/10 分钟（降 60× 唤醒）。
    let idle_sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(up, down, cancelled, idle_sleep);

    let mut up_done = false;
    let mut down_done = false;
    loop {
        tokio::select! {
            r = &mut up, if !up_done => {
                up_done = true;
                activity.set(false);
                idle_sleep.as_mut().reset(tokio::time::Instant::now() + half_closed_timeout);
                if let Err(e) = r {
                    return RelayEnd {
                        first_down: first_down.get().map(|t| t.duration_since(started)),
                        reason: format!("upload (app to remote) failed: {}: {}", e.what, e.err),
                        abnormal: e.is_abnormal(),
                    };
                }
            }
            r = &mut down, if !down_done => {
                down_done = true;
                activity.set(false);
                idle_sleep.as_mut().reset(tokio::time::Instant::now() + half_closed_timeout);
                if let Err(e) = r {
                    return RelayEnd {
                        first_down: first_down.get().map(|t| t.duration_since(started)),
                        reason: format!("download (remote to app) failed: {}: {}", e.what, e.err),
                        abnormal: e.is_abnormal(),
                    };
                }
            }
            _ = &mut cancelled => {
                return RelayEnd {
                    first_down: first_down.get().map(|t| t.duration_since(started)),
                    reason: "closed by policy switch".to_string(),
                    abnormal: false,
                };
            }
            _ = &mut idle_sleep => {
                // 数据面仅置位布尔标记，整段空闲窗口到期才检查一次，零热路径时钟读取与零 10s 周期唤醒。
                if activity.replace(false) {
                    let next = if up_done || down_done { half_closed_timeout } else { idle_timeout };
                    idle_sleep.as_mut().reset(tokio::time::Instant::now() + next);
                } else {
                    let (which, abnormal) = if up_done {
                        // 应用已半关闭后远端未响应视为异常；已有下行数据则属正常回收。
                        ("upload finished, download idle", first_down.get().is_none())
                    } else if down_done {
                        // 远端已正常 FIN，客户端停在 CLOSE_WAIT（如连接池或后台冻结）属正常回收。
                        ("download finished, upload idle", false)
                    } else {
                        // 双向静默超时：已有下行数据属长连接正常回收，从未收到响应属异常。
                        ("both directions idle", first_down.get().is_none())
                    };
                    return RelayEnd {
                        first_down: first_down.get().map(|t| t.duration_since(started)),
                        reason: format!("idle timeout: {which}"),
                        abnormal,
                    };
                }
            }
        }
        if up_done && down_done {
            return RelayEnd {
                first_down: first_down.get().map(|t| t.duration_since(started)),
                reason: "closed by both sides".into(),
                abnormal: false,
            };
        }
    }
}

/// 单向零拷贝搬运 Future：直接从 `AsyncBufRead` 借切片写入 `AsyncWrite`，
/// 写出后不立刻 flush，读侧未就绪（要等待）之前才 flush，同时支持部分写即时 `consume`。
struct CopyBuf<'a, Rd, Wr> {
    r: Rd,
    w: Wr,
    dir: Dir,
    conn: &'a ConnGuard,
    stats: &'a Stats,
    activity: &'a Cell<bool>,
    first_down: &'a Cell<Option<Instant>>,
    unflushed: bool,
    shutting_down: bool,
}

impl<'a, Rd, Wr> CopyBuf<'a, Rd, Wr> {
    fn new(
        r: Rd,
        w: Wr,
        dir: Dir,
        conn: &'a ConnGuard,
        stats: &'a Stats,
        activity: &'a Cell<bool>,
        first_down: &'a Cell<Option<Instant>>,
    ) -> Self {
        Self {
            r,
            w,
            dir,
            conn,
            stats,
            activity,
            first_down,
            unflushed: false,
            shutting_down: false,
        }
    }

    fn record(&self, n: usize) {
        self.activity.set(true);
        match self.dir {
            Dir::Up => {
                self.conn.add_up(n as u64);
                self.stats.add_up(n as u64);
            }
            Dir::Down => {
                self.conn.add_down(n as u64);
                self.stats.add_down(n as u64);
            }
        }
    }
}

impl<Rd, Wr> Future for CopyBuf<'_, Rd, Wr>
where
    Rd: AsyncBufRead + Unpin,
    Wr: AsyncWrite + Unpin,
{
    type Output = Result<(), CopyError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut poll_bytes = 0usize;

        loop {
            if this.shutting_down {
                if this.unflushed {
                    match Pin::new(&mut this.w).poll_flush(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(())) => this.unflushed = false,
                        Poll::Ready(Err(e)) => {
                            return Poll::Ready(Err(CopyError::new(write_side(this.dir), e)));
                        }
                    }
                }
                let _ = ready!(Pin::new(&mut this.w).poll_shutdown(cx));
                return Poll::Ready(Ok(()));
            }

            let buf = match Pin::new(&mut this.r).poll_fill_buf(cx) {
                Poll::Pending => {
                    if this.unflushed {
                        match Pin::new(&mut this.w).poll_flush(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Ok(())) => this.unflushed = false,
                            Poll::Ready(Err(e)) => {
                                return Poll::Ready(Err(CopyError::new(write_side(this.dir), e)));
                            }
                        }
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(CopyError::new(read_side(this.dir), e)));
                }
                Poll::Ready(Ok([])) => {
                    this.shutting_down = true;
                    continue;
                }
                Poll::Ready(Ok(buf)) => buf,
            };

            if matches!(this.dir, Dir::Down) && this.first_down.get().is_none() {
                this.first_down.set(Some(Instant::now()));
            }

            let buf_len = buf.len();
            let mut written = 0usize;
            let mut write_err: Option<io::Error> = None;
            while written < buf_len {
                match Pin::new(&mut this.w).poll_write(cx, &buf[written..]) {
                    Poll::Pending => break,
                    Poll::Ready(Ok(0)) => {
                        write_err = Some(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero byte into writer",
                        ));
                        break;
                    }
                    Poll::Ready(Ok(n)) => {
                        written += n;
                        this.unflushed = true;
                    }
                    Poll::Ready(Err(e)) => {
                        write_err = Some(e);
                        break;
                    }
                }
            }

            if written > 0 {
                Pin::new(&mut this.r).consume(written);
                this.record(written);
                poll_bytes += written;
            }

            if let Some(e) = write_err {
                return Poll::Ready(Err(CopyError::new(write_side(this.dir), e)));
            }

            if written == 0 {
                if this.unflushed {
                    match Pin::new(&mut this.w).poll_flush(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(())) => this.unflushed = false,
                        Poll::Ready(Err(e)) => {
                            return Poll::Ready(Err(CopyError::new(write_side(this.dir), e)));
                        }
                    }
                }
                return Poll::Pending;
            }

            if written < buf_len {
                // `poll_write` 已返回 Pending 并注册了写侧 waker。
                return Poll::Pending;
            }

            if poll_bytes >= MAX_BYTES_PER_POLL {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn one_small_request_flushes_buffered_outbound() {
        use crate::stats::ConnRegistry;
        use oryn_router::{FlowContext, Network};
        use std::rc::Rc;
        let (mut app, local) = tokio::io::duplex(1024);
        let (remote, mut peer) = tokio::io::duplex(1024);
        let remote = tokio::io::BufStream::new(remote);
        let registry = Rc::new(ConnRegistry::default());
        let flow = FlowContext::new(
            1,
            Network::Tcp,
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
        );
        let guard = registry.register(&flow, vec!["P".into()], "MATCH".into());
        let stats = Stats::default();
        let io = async {
            app.write_all(b"ping").await.unwrap();
            let mut data = [0; 4];
            peer.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ping");
            peer.write_all(b"pong").await.unwrap();
            app.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"pong");
            app.shutdown().await.unwrap();
            peer.shutdown().await.unwrap();
        };
        let (end, _) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(relay(local, remote, &guard, &stats), io)
        })
        .await
        .unwrap();
        assert_eq!(stats.upload.load(std::sync::atomic::Ordering::Relaxed), 4);
        assert!(!end.abnormal, "{}", end.reason);
    }

    #[tokio::test]
    async fn remote_failure_is_reported_with_its_side() {
        use crate::stats::ConnRegistry;
        use oryn_router::{FlowContext, Network};
        use std::rc::Rc;
        let (mut app, local) = tokio::io::duplex(1024);
        let (remote, peer) = tokio::io::duplex(1024);
        drop(peer); // 出站对端消失：向它写入必然失败
        let registry = Rc::new(ConnRegistry::default());
        let flow = FlowContext::new(
            1,
            Network::Tcp,
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
        );
        let guard = registry.register(&flow, vec!["P".into()], "MATCH".into());
        let stats = Stats::default();
        app.write_all(b"ping").await.unwrap();
        let end =
            tokio::time::timeout(Duration::from_secs(1), relay(local, remote, &guard, &stats))
                .await
                .unwrap();
        assert!(end.abnormal);
        assert!(end.reason.contains("write to remote"), "{}", end.reason);
    }

    struct ErrStream {
        read_err: Option<io::ErrorKind>,
        write_err: Option<io::ErrorKind>,
    }

    impl AsyncRead for ErrStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if let Some(kind) = self.read_err.take() {
                Poll::Ready(Err(kind.into()))
            } else {
                Poll::Pending
            }
        }
    }

    impl AsyncWrite for ErrStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if let Some(kind) = self.write_err.take() {
                Poll::Ready(Err(kind.into()))
            } else {
                Poll::Ready(Ok(buf.len()))
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn test_guard() -> (std::rc::Rc<crate::stats::ConnRegistry>, ConnGuard, Stats) {
        use crate::stats::ConnRegistry;
        use oryn_router::{FlowContext, Network};
        let registry = std::rc::Rc::new(ConnRegistry::default());
        let flow = FlowContext::new(
            1,
            Network::Tcp,
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
        );
        let guard = registry.register(&flow, vec!["P".into()], "MATCH".into());
        (registry, guard, Stats::default())
    }

    #[tokio::test]
    async fn app_side_reset_on_read_is_not_abnormal() {
        let (_registry, guard, stats) = test_guard();
        let local = ErrStream {
            read_err: Some(io::ErrorKind::ConnectionReset),
            write_err: None,
        };
        let (remote, _peer) = tokio::io::duplex(1024);
        let end = relay(local, remote, &guard, &stats).await;
        assert!(!end.abnormal, "{}", end.reason);
        assert!(end.reason.contains("read from app"), "{}", end.reason);
    }

    #[tokio::test]
    async fn app_side_reset_on_write_is_not_abnormal() {
        let (_registry, guard, stats) = test_guard();
        let local = ErrStream {
            read_err: None,
            write_err: Some(io::ErrorKind::ConnectionReset),
        };
        let (remote, mut peer) = tokio::io::duplex(1024);
        peer.write_all(b"reply").await.unwrap();
        let end = relay(local, remote, &guard, &stats).await;
        assert!(!end.abnormal, "{}", end.reason);
        assert!(end.reason.contains("write to app"), "{}", end.reason);
    }

    #[tokio::test]
    async fn remote_read_reset_remains_abnormal() {
        let (_registry, guard, stats) = test_guard();
        let (_app, local) = tokio::io::duplex(1024);
        let remote = ErrStream {
            read_err: Some(io::ErrorKind::ConnectionReset),
            write_err: None,
        };
        let end = relay(local, remote, &guard, &stats).await;
        assert!(end.abnormal, "{}", end.reason);
        assert!(end.reason.contains("read from remote"), "{}", end.reason);
    }

    #[tokio::test]
    async fn half_closed_download_finished_upload_idle_is_not_abnormal() {
        let (_registry, guard, stats) = test_guard();
        let (_app, local) = tokio::io::duplex(1024);
        let (remote, mut peer) = tokio::io::duplex(1024);
        peer.write_all(b"pong").await.unwrap();
        peer.shutdown().await.unwrap();
        let (lr, lw) = tokio::io::split(local);
        let (rr, rw) = tokio::io::split(remote);
        let end = relay_buf_halves_with_timeouts(
            DynamicBufReader::new(lr),
            lw,
            DynamicBufReader::new(rr),
            rw,
            &guard,
            &stats,
            Duration::from_secs(1),
            Duration::from_millis(20),
        )
        .await;
        assert!(!end.abnormal, "{}", end.reason);
        assert!(
            end.reason.contains("download finished, upload idle"),
            "{}",
            end.reason
        );
    }

    #[tokio::test]
    async fn half_closed_upload_finished_without_reply_is_abnormal() {
        let (_registry, guard, stats) = test_guard();
        let (mut app, local) = tokio::io::duplex(1024);
        let (remote, _peer) = tokio::io::duplex(1024);
        app.write_all(b"ping").await.unwrap();
        app.shutdown().await.unwrap();
        let (lr, lw) = tokio::io::split(local);
        let (rr, rw) = tokio::io::split(remote);
        let end = relay_buf_halves_with_timeouts(
            DynamicBufReader::new(lr),
            lw,
            DynamicBufReader::new(rr),
            rw,
            &guard,
            &stats,
            Duration::from_secs(1),
            Duration::from_millis(20),
        )
        .await;
        assert!(end.abnormal, "{}", end.reason);
        assert!(
            end.reason.contains("upload finished, download idle"),
            "{}",
            end.reason
        );
    }
}
