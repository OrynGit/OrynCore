//! 大流量连接的出站 I/O 卸载。
//!
//! lwIP、Router 与全部连接任务都在一个事件循环线程上。真机采样：自回环下行时该线程 25–45% 的 CPU 花在出站 socket 的
//! `read` / `write` 里（回环一跳里内核还会替对端做 TCP 处理）；换成加密的代理协议，加解密也在同一个线程上。
//!
//! `Offload` 包住出站流。连接前期原样在事件循环线程上读写（小请求没有额外的线程切换延迟）；**从出站流读出**
//! （下行）的字节数超过 [`PROMOTE_BYTES`] 后把出站流整体交给两个工作线程：工作线程负责 socket 读写与协议加解密，事件循环线程只在
//! 有界的字节队列和 lwIP 之间搬运数据。出站流是 `Send` 的（`BoxStream`），其 I/O 注册仍属于创建它的运行时，
//! 工作线程轮询它时就绪事件仍由事件循环线程的 reactor 派发、再唤醒工作线程。
//!
//! 只按下行字节数触发：真机自回环上行（本机→出站）本来受 App 发送端往 utun 灌包的内核路径限制（1–8 流都在
//! 8–10 Gbps），卸载多出的一次拷贝与线程切换反而让上行降到 4.7–8.8 Gbps；上行为主的连接保持在事件循环线程。
//! 以后若上行出站协议的加密成为瓶颈，可以再加一个按上行字节数的阈值。
//!
//! 队列有界（每方向 [`QUEUE_CAP`]），满了对端自然被反压；块缓冲取自有上限的全局池。

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use oryn_outbound::BoxStream;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{watch, Notify};

use crate::relay::AdaptiveReadBuf;

/// 从出站流读出的累计字节超过这么多后卸载。
pub const PROMOTE_BYTES: u64 = 512 * 1024;
/// 单块大小。
const CHUNK: usize = 64 * 1024;
/// 每方向最多排队的字节数（4 × 64 KiB = 256 KiB，防止 25 µs 抖动打空高速下行管线）。
const QUEUE_CAP: usize = 256 * 1024;
/// 每条卸载连接内部复用的块数上限（与单向队列容量对齐，消除稳态传输下全局 `POOL` 锁争用）。
const LOCAL_FREE_MAX: usize = 4;
/// 全局块缓冲池最多保留的块数（≈ 2 MiB）。
const POOL_MAX: usize = 32;
const WORKER_THREADS: usize = 2;

static POOL: OnceLock<Mutex<Vec<Vec<u8>>>> = OnceLock::new();

fn workers() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(WORKER_THREADS)
            .max_blocking_threads(2)
            .thread_keep_alive(std::time::Duration::from_secs(3))
            .thread_name("oryn-offload")
            .thread_stack_size(512 * 1024)
            .enable_all()
            .build()
            .expect("failed to create the offload runtime")
    })
}

/// 在 `oryn-offload` 运行时上执行出站建链，使底层出站套接字直接注册到工作线程 reactor：
/// 大流升级卸载后，`kevent` 与加解密完全脱离 `oryn-core` 事件循环线程。
/// 外层 future 被取消（如策略切换或建链超时）时立即 abort 工作线程任务。
pub async fn connect_on_workers<F, T>(fut: F) -> io::Result<T>
where
    F: std::future::Future<Output = io::Result<T>> + Send + 'static,
    T: Send + 'static,
{
    if !crate::perf::offload_enabled() {
        return fut.await;
    }
    struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);
    impl<T> Drop for AbortOnDrop<T> {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let mut handle = AbortOnDrop(workers().spawn(fut));
    match (&mut handle.0).await {
        Ok(res) => res,
        Err(e) => Err(io::Error::other(format!("offload connect task failed: {e}"))),
    }
}

fn pool() -> &'static Mutex<Vec<Vec<u8>>> {
    POOL.get_or_init(|| Mutex::new(Vec::new()))
}

fn take_chunk() -> Vec<u8> {
    let mut chunk = pool().lock().unwrap().pop().unwrap_or_default();
    chunk.clear();
    chunk.reserve(CHUNK);
    chunk
}

fn give_chunk(mut chunk: Vec<u8>) {
    if chunk.capacity() < CHUNK || chunk.capacity() > 2 * CHUNK {
        return;
    }
    chunk.clear();
    let mut pool = pool().lock().unwrap();
    if pool.len() < POOL_MAX {
        pool.push(chunk);
    }
}

/// 内存承压时收缩全局块池，最多保留 `max_chunks` 个 64 KiB 块。
pub fn trim_pool(max_chunks: usize) {
    if let Some(p) = POOL.get() {
        let mut p = p.lock().unwrap();
        if p.len() > max_chunks {
            p.truncate(max_chunks);
            p.shrink_to(max_chunks);
        }
    }
}

type ChunkSlice = (Vec<u8>, usize);

#[derive(Default)]
struct State {
    /// 事件循环 → 出站。
    to_remote: VecDeque<Vec<u8>>,
    to_remote_bytes: usize,
    /// 出站 → 事件循环；第二项是队首块已读走的偏移。
    from_remote: VecDeque<(Vec<u8>, usize)>,
    from_remote_bytes: usize,
    /// 本连接私有的空闲块回收栈：与读写队列共用同一把锁，稳态流式传输零全局 `POOL` 锁竞争。
    free_chunks: Vec<Vec<u8>>,
    /// 事件循环侧关闭了写方向（`poll_shutdown`）。
    local_shutdown: bool,
    /// 事件循环侧整个丢弃了。
    local_dropped: bool,
    remote_eof: bool,
    /// 工作线程是否正挂在对应 `Notify` 上等待，避免每次读写都空发 `notify_one()`。
    reader_waiting: bool,
    writer_waiting: bool,
    error: Option<(io::ErrorKind, String)>,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

impl State {
    #[inline]
    fn return_chunk(&mut self, mut chunk: Vec<u8>) -> Option<Vec<u8>> {
        if chunk.capacity() < CHUNK || chunk.capacity() > 2 * CHUNK {
            return None;
        }
        chunk.clear();
        if self.free_chunks.len() < LOCAL_FREE_MAX {
            self.free_chunks.push(chunk);
            None
        } else {
            Some(chunk)
        }
    }

    #[inline]
    fn borrow_chunk(&mut self) -> Option<Vec<u8>> {
        let mut chunk = self.free_chunks.pop()?;
        chunk.clear();
        Some(chunk)
    }
}

struct Shared {
    state: Mutex<State>,
    /// 唤醒写任务：有新数据或关闭。
    writer: Notify,
    /// 唤醒读任务：队列腾出了空间或关闭。
    reader: Notify,
    /// 事件循环侧丢弃或出错时的取消信号：立刻打断工作线程里阻塞中的 `read_buf`/`write_all`。
    cancel: watch::Sender<bool>,
}

impl Shared {
    fn fail(&self, error: &io::Error) {
        let mut state = self.state.lock().unwrap();
        if state.error.is_none() {
            state.error = Some((error.kind(), error.to_string()));
        }
        state.reader_waiting = false;
        state.writer_waiting = false;
        let wakers = (state.read_waker.take(), state.write_waker.take());
        drop(state);
        let _ = self.cancel.send(true);
        self.reader.notify_one();
        self.writer.notify_one();
        wake_all(wakers);
    }
}

fn wake_all(wakers: (Option<Waker>, Option<Waker>)) {
    if let Some(w) = wakers.0 {
        w.wake();
    }
    if let Some(w) = wakers.1 {
        w.wake();
    }
}

/// 事件循环线程一侧的管道端，实现 `AsyncRead + AsyncWrite`。
pub struct PipeEnd {
    shared: Arc<Shared>,
}

impl PipeEnd {
    /// 零拷贝取走队首整块数据，并在同一次加锁中归还上一块已消费的块供工作线程直接复用。
    fn poll_take_chunk(
        &mut self,
        cx: &mut Context<'_>,
        recycle: Option<Vec<u8>>,
    ) -> Poll<io::Result<Option<ChunkSlice>>> {
        let mut state = self.shared.state.lock().unwrap();
        let overflow = recycle.and_then(|c| state.return_chunk(c));
        if let Some((chunk, offset)) = state.from_remote.pop_front() {
            let n = chunk.len() - offset;
            state.from_remote_bytes -= n;
            let wake_reader = if state.reader_waiting && state.from_remote_bytes < QUEUE_CAP {
                state.reader_waiting = false;
                true
            } else {
                false
            };
            drop(state);
            if let Some(chunk) = overflow {
                give_chunk(chunk);
            }
            if wake_reader {
                self.shared.reader.notify_one();
            }
            return Poll::Ready(Ok(Some((chunk, offset))));
        }
        if let Some((kind, message)) = &state.error {
            let err = io::Error::new(*kind, message.clone());
            drop(state);
            if let Some(chunk) = overflow {
                give_chunk(chunk);
            }
            return Poll::Ready(Err(err));
        }
        if state.remote_eof {
            drop(state);
            if let Some(chunk) = overflow {
                give_chunk(chunk);
            }
            return Poll::Ready(Ok(None));
        }
        state.read_waker = Some(cx.waker().clone());
        drop(state);
        if let Some(chunk) = overflow {
            give_chunk(chunk);
        }
        Poll::Pending
    }

    fn poll_read_inner(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut state = self.shared.state.lock().unwrap();
        if let Some((chunk, offset)) = state.from_remote.front_mut() {
            let n = (chunk.len() - *offset).min(buf.remaining());
            buf.put_slice(&chunk[*offset..*offset + n]);
            *offset += n;
            let finished = *offset == chunk.len();
            let overflow = if finished {
                state
                    .from_remote
                    .pop_front()
                    .and_then(|(c, _)| state.return_chunk(c))
            } else {
                None
            };
            state.from_remote_bytes -= n;
            let wake_reader = if state.reader_waiting && state.from_remote_bytes < QUEUE_CAP {
                state.reader_waiting = false;
                true
            } else {
                false
            };
            drop(state);
            if let Some(chunk) = overflow {
                give_chunk(chunk);
            }
            if wake_reader {
                self.shared.reader.notify_one();
            }
            return Poll::Ready(Ok(()));
        }
        if let Some((kind, message)) = &state.error {
            return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
        }
        if state.remote_eof {
            return Poll::Ready(Ok(()));
        }
        state.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_write_inner(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let reused = {
            let mut state = self.shared.state.lock().unwrap();
            if let Some((kind, message)) = &state.error {
                return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
            }
            if state.local_shutdown {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if state.to_remote_bytes >= QUEUE_CAP {
                state.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            state.borrow_chunk()
        };
        let n = data.len().min(CHUNK);
        let mut chunk = reused.unwrap_or_else(take_chunk);
        chunk.extend_from_slice(&data[..n]);
        let wake_writer = {
            let mut state = self.shared.state.lock().unwrap();
            state.to_remote_bytes += n;
            state.to_remote.push_back(chunk);
            if state.writer_waiting {
                state.writer_waiting = false;
                true
            } else {
                false
            }
        };
        if wake_writer {
            self.shared.writer.notify_one();
        }
        Poll::Ready(Ok(n))
    }

    fn shutdown_inner(&mut self) {
        let mut state = self.shared.state.lock().unwrap();
        if !state.local_shutdown {
            state.local_shutdown = true;
            state.writer_waiting = false;
            drop(state);
            self.shared.writer.notify_one();
        }
    }
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        let mut state = self.shared.state.lock().unwrap();
        state.local_dropped = true;
        state.reader_waiting = false;
        state.writer_waiting = false;
        // 丢弃没读走/没写完的数据，连同流私有回收块一并还给全局池
        let mut leftover: Vec<Vec<u8>> = state.from_remote.drain(..).map(|(c, _)| c).collect();
        state.from_remote_bytes = 0;
        leftover.extend(state.to_remote.drain(..));
        state.to_remote_bytes = 0;
        leftover.append(&mut state.free_chunks);
        drop(state);
        for chunk in leftover {
            give_chunk(chunk);
        }
        let _ = self.shared.cancel.send(true);
        self.shared.writer.notify_one();
        self.shared.reader.notify_one();
    }
}

/// 工作线程：把写队列里的块依次写到出站流（队列空时 flush）。
async fn writer_task<W: AsyncWrite + Unpin>(shared: Arc<Shared>, mut remote: W) {
    let mut cancel = shared.cancel.subscribe();
    // 卸载前事件循环线程可能已经写进出站流内部缓冲但没 flush，先刷出去
    let mut need_flush = true;
    let mut finished_chunk: Option<Vec<u8>> = None;
    loop {
        let notified = shared.writer.notified();
        tokio::pin!(notified);
        let (chunk, closing, do_flush, overflow) = {
            let mut state = shared.state.lock().unwrap();
            let overflow = finished_chunk.take().and_then(|c| state.return_chunk(c));
            if state.local_dropped || state.error.is_some() {
                drop(state);
                if let Some(c) = overflow {
                    give_chunk(c);
                }
                return;
            }
            match state.to_remote.pop_front() {
                Some(chunk) => {
                    state.to_remote_bytes -= chunk.len();
                    state.writer_waiting = false;
                    let wake = state.write_waker.take();
                    drop(state);
                    if let Some(w) = wake {
                        w.wake();
                    }
                    (Some(chunk), false, false, overflow)
                }
                None if state.local_shutdown => (None, true, false, overflow),
                None if need_flush => (None, false, true, overflow),
                None => {
                    // 持锁期间注册 waiter，避免与 poll_write_inner 丢失唤醒。
                    notified.as_mut().enable();
                    state.writer_waiting = true;
                    (None, false, false, overflow)
                }
            }
        };
        if let Some(c) = overflow {
            give_chunk(c);
        }
        if let Some(chunk) = chunk {
            let res = tokio::select! {
                biased;
                _ = cancel.wait_for(|&c| c) => {
                    give_chunk(chunk);
                    return;
                }
                res = remote.write_all(&chunk) => res,
            };
            if let Err(e) = res {
                give_chunk(chunk);
                shared.fail(&e);
                return;
            }
            finished_chunk = Some(chunk);
            need_flush = true;
        } else if closing {
            if need_flush {
                let res = tokio::select! {
                    biased;
                    _ = cancel.wait_for(|&c| c) => return,
                    res = remote.flush() => res,
                };
                if let Err(e) = res {
                    shared.fail(&e);
                    return;
                }
            }
            tokio::select! {
                biased;
                _ = cancel.wait_for(|&c| c) => {}
                _ = remote.shutdown() => {}
            }
            return;
        } else if do_flush {
            let res = tokio::select! {
                biased;
                _ = cancel.wait_for(|&c| c) => return,
                res = remote.flush() => res,
            };
            if let Err(e) = res {
                shared.fail(&e);
                return;
            }
            need_flush = false;
        } else {
            tokio::select! {
                biased;
                _ = cancel.wait_for(|&c| c) => return,
                _ = notified => {}
            }
        }
    }
}

/// 工作线程：从出站流读块放进读队列。
async fn reader_task<R: AsyncRead + Unpin>(shared: Arc<Shared>, mut remote: R) {
    let mut cancel = shared.cancel.subscribe();
    loop {
        // 等队列有空位，并在同一次加锁中优先复用流私有回收块。
        let reused = loop {
            let notified = shared.reader.notified();
            tokio::pin!(notified);
            let (stop, has_room, chunk) = {
                let mut state = shared.state.lock().unwrap();
                if state.local_dropped || state.error.is_some() {
                    (true, false, None)
                } else if state.from_remote_bytes < QUEUE_CAP {
                    state.reader_waiting = false;
                    (false, true, state.borrow_chunk())
                } else {
                    // 持锁期间注册 waiter，避免与 poll_take_chunk / poll_read_inner 丢失唤醒。
                    notified.as_mut().enable();
                    state.reader_waiting = true;
                    (false, false, None)
                }
            };
            if stop {
                return;
            }
            if has_room {
                break chunk;
            }
            tokio::select! {
                biased;
                _ = cancel.wait_for(|&c| c) => return,
                _ = notified => {}
            }
        };
        let mut chunk = reused.unwrap_or_else(take_chunk);
        let result = tokio::select! {
            biased;
            _ = cancel.wait_for(|&c| c) => {
                give_chunk(chunk);
                return;
            }
            res = remote.read_buf(&mut chunk) => res,
        };
        match result {
            Ok(0) => {
                let mut state = shared.state.lock().unwrap();
                state.remote_eof = true;
                let wake = state.read_waker.take();
                drop(state);
                give_chunk(chunk);
                if let Some(w) = wake {
                    w.wake();
                }
                return;
            }
            Ok(n) => {
                let mut state = shared.state.lock().unwrap();
                if state.local_dropped {
                    drop(state);
                    give_chunk(chunk);
                    return;
                }
                state.from_remote_bytes += n;
                state.from_remote.push_back((chunk, 0));
                let wake = state.read_waker.take();
                drop(state);
                if let Some(w) = wake {
                    w.wake();
                }
            }
            Err(e) => {
                give_chunk(chunk);
                shared.fail(&e);
                return;
            }
        }
    }
}

fn spawn_pipe(remote: BoxStream) -> PipeEnd {
    let (cancel, _) = watch::channel(false);
    let shared = Arc::new(Shared {
        state: Mutex::new(State::default()),
        writer: Notify::new(),
        reader: Notify::new(),
        cancel,
    });
    let (read_half, write_half) = tokio::io::split(remote);
    let rt = workers();
    rt.spawn(reader_task(shared.clone(), read_half));
    rt.spawn(writer_task(shared.clone(), write_half));
    PipeEnd { shared }
}

enum Mode {
    /// 仍在事件循环线程上直接读写。
    Direct(Option<BoxStream>),
    Pipe(PipeEnd),
}

struct OffloadInner {
    mode: Mode,
    /// 从出站流读出的累计字节（下行）。
    moved: u64,
    /// 写进出站流的累计字节（上行）；加密代理出站自动参与触发，DIRECT 仅在实验标记下参与。
    moved_up: u64,
    allow_up: bool,
    threshold: u64,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

impl OffloadInner {
    /// 刚完成一次读或写（处在干净的边界上）时检查是否该卸载。
    fn maybe_promote(&mut self) {
        let up = (self.allow_up || crate::perf::offload_up_enabled()) && self.moved_up >= self.threshold;
        if (self.moved < self.threshold && !up) || !crate::perf::offload_enabled() {
            return;
        }
        let Mode::Direct(stream) = &mut self.mode else { return };
        let Some(stream) = stream.take() else { return };
        self.mode = Mode::Pipe(spawn_pipe(stream));
        crate::perf::add(&crate::perf::LOOP.offloaded, 1);
        // 另一个方向可能正挂在原来的流上等就绪；以后它们的事件不再唤醒事件循环线程的任务，这里主动唤醒让它们改为轮询管道。
        wake_all((self.read_waker.take(), self.write_waker.take()));
    }

    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match &mut self.mode {
            Mode::Direct(Some(stream)) => {
                let before = buf.filled().len();
                let result = Pin::new(stream.as_mut()).poll_read(cx, buf);
                match &result {
                    Poll::Pending => self.read_waker = Some(cx.waker().clone()),
                    Poll::Ready(Ok(())) => {
                        self.moved += (buf.filled().len() - before) as u64;
                        self.read_waker = None;
                        self.maybe_promote();
                    }
                    Poll::Ready(Err(_)) => self.read_waker = None,
                }
                result
            }
            Mode::Direct(None) => Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
            Mode::Pipe(pipe) => pipe.poll_read_inner(cx, buf),
        }
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        match &mut self.mode {
            Mode::Direct(Some(stream)) => {
                let result = Pin::new(stream.as_mut()).poll_write(cx, data);
                match &result {
                    Poll::Pending => self.write_waker = Some(cx.waker().clone()),
                    Poll::Ready(Ok(n)) => {
                        self.moved_up += *n as u64;
                        self.write_waker = None;
                        self.maybe_promote();
                    }
                    Poll::Ready(Err(_)) => self.write_waker = None,
                }
                result
            }
            Mode::Direct(None) => Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
            Mode::Pipe(pipe) => pipe.poll_write_inner(cx, data),
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.mode {
            Mode::Direct(Some(stream)) => {
                let result = Pin::new(stream.as_mut()).poll_flush(cx);
                self.write_waker = result.is_pending().then(|| cx.waker().clone());
                result
            }
            Mode::Direct(None) => Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
            // 工作线程在队列排空时自己 flush
            Mode::Pipe(_) => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.mode {
            Mode::Direct(Some(stream)) => {
                let result = Pin::new(stream.as_mut()).poll_shutdown(cx);
                self.write_waker = result.is_pending().then(|| cx.waker().clone());
                result
            }
            Mode::Direct(None) => Poll::Ready(Ok(())),
            Mode::Pipe(pipe) => {
                pipe.shutdown_inner();
                Poll::Ready(Ok(()))
            }
        }
    }
}

/// 出站流包装：前期直连，超过阈值后卸载到工作线程。
pub struct Offload {
    inner: OffloadInner,
}

/// 单线程事件循环专用的只读半端：
/// - 直连阶段使用 4→64 KiB 自适应读缓冲；
/// - 卸载到 `Pipe` 后立即释放直连缓冲，直接把工作线程交付的 64 KiB 块零拷贝借给 `relay`。
pub struct OffloadReadHalf {
    inner: Rc<RefCell<OffloadInner>>,
    active_pipe: Option<(Vec<u8>, usize)>,
    pending_recycle: Option<Vec<u8>>,
    direct: AdaptiveReadBuf,
}

/// 单线程事件循环专用的只写半端（无 `BiLock`）。
pub struct OffloadWriteHalf {
    inner: Rc<RefCell<OffloadInner>>,
}

impl Offload {
    pub fn new(remote: BoxStream) -> Self {
        Self::new_with_up(remote, false)
    }

    pub fn new_with_up(remote: BoxStream, allow_up: bool) -> Self {
        Self {
            inner: OffloadInner {
                mode: Mode::Direct(Some(remote)),
                moved: 0,
                moved_up: 0,
                allow_up,
                threshold: PROMOTE_BYTES,
                read_waker: None,
                write_waker: None,
            },
        }
    }

    #[cfg(test)]
    pub fn with_threshold(remote: BoxStream, threshold: u64) -> Self {
        Self {
            inner: OffloadInner {
                mode: Mode::Direct(Some(remote)),
                moved: 0,
                moved_up: 0,
                allow_up: false,
                threshold,
                read_waker: None,
                write_waker: None,
            },
        }
    }

    /// 在事件循环单线程上拆分为零锁读写两半；读半端支持零拷贝 `AsyncBufRead`。
    pub fn split(self) -> (OffloadReadHalf, OffloadWriteHalf) {
        let inner = Rc::new(RefCell::new(self.inner));
        (
            OffloadReadHalf {
                inner: inner.clone(),
                active_pipe: None,
                pending_recycle: None,
                direct: AdaptiveReadBuf::new(),
            },
            OffloadWriteHalf { inner },
        )
    }
}

impl Drop for OffloadReadHalf {
    fn drop(&mut self) {
        if let Some((chunk, _)) = self.active_pipe.take() {
            give_chunk(chunk);
        }
        if let Some(chunk) = self.pending_recycle.take() {
            give_chunk(chunk);
        }
    }
}

impl AsyncRead for Offload {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_read(cx, buf)
    }
}

impl AsyncWrite for Offload {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        self.inner.poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_shutdown(cx)
    }
}

impl AsyncRead for OffloadReadHalf {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let slice = match self.as_mut().poll_fill_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(s)) => s,
        };
        let n = slice.len().min(buf.remaining());
        buf.put_slice(&slice[..n]);
        self.consume(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncBufRead for OffloadReadHalf {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        if this
            .active_pipe
            .as_ref()
            .is_some_and(|(chunk, off)| *off < chunk.len())
        {
            let (chunk, off) = this.active_pipe.as_ref().unwrap();
            return Poll::Ready(Ok(&chunk[*off..]));
        }
        if let Some((chunk, _)) = this.active_pipe.take() {
            if let Some(old) = this.pending_recycle.replace(chunk) {
                give_chunk(old);
            }
        }
        if this.direct.has_buffered() {
            return Poll::Ready(Ok(this.direct.buffered()));
        }

        enum Filled {
            Pipe,
            Direct,
            Eof,
        }
        let filled = {
            let mut inner = this.inner.borrow_mut();
            match &mut inner.mode {
                Mode::Pipe(pipe) => {
                    this.direct.release();
                    match pipe.poll_take_chunk(cx, this.pending_recycle.take()) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(None)) => Filled::Eof,
                        Poll::Ready(Ok(Some((chunk, off)))) => {
                            this.active_pipe = Some((chunk, off));
                            Filled::Pipe
                        }
                    }
                }
                Mode::Direct(Some(stream)) => {
                    let mut rb = ReadBuf::new(this.direct.prepare_fill());
                    match Pin::new(stream.as_mut()).poll_read(cx, &mut rb) {
                        Poll::Pending => {
                            inner.read_waker = Some(cx.waker().clone());
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => {
                            inner.read_waker = None;
                            return Poll::Ready(Err(e));
                        }
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            inner.read_waker = None;
                            if n == 0 {
                                Filled::Eof
                            } else {
                                inner.moved += n as u64;
                                this.direct.finish_fill(n);
                                inner.maybe_promote();
                                Filled::Direct
                            }
                        }
                    }
                }
                Mode::Direct(None) => {
                    return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
                }
            }
        };
        match filled {
            Filled::Eof => Poll::Ready(Ok(&[])),
            Filled::Direct => Poll::Ready(Ok(this.direct.buffered())),
            Filled::Pipe => {
                let (chunk, off) = this.active_pipe.as_ref().unwrap();
                Poll::Ready(Ok(&chunk[*off..]))
            }
        }
    }

    fn consume(self: Pin<&mut Self>, amt: usize) {
        let this = self.get_mut();
        if let Some((chunk, off)) = &mut this.active_pipe {
            *off = (*off + amt).min(chunk.len());
            if *off >= chunk.len() {
                if let Some((chunk, _)) = this.active_pipe.take() {
                    if let Some(old) = this.pending_recycle.replace(chunk) {
                        give_chunk(old);
                    }
                }
            }
        } else {
            this.direct.consume(amt);
        }
    }
}

impl AsyncWrite for OffloadWriteHalf {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        self.inner.borrow_mut().poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.borrow_mut().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.borrow_mut().poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
    }

    /// 两个方向同时传大量数据，卸载发生在传输中途；校验内容与顺序，并检查半关闭。
    #[tokio::test(flavor = "current_thread")]
    async fn promotes_midstream_and_preserves_data_both_ways() {
        let (near, mut far) = tokio::io::duplex(32 * 1024);
        let mut offload = Offload::with_threshold(Box::new(near), 256 * 1024);
        let up = pattern(4 * 1024 * 1024 + 123, 7);
        let down = pattern(3 * 1024 * 1024 + 77, 9);
        let (up_len, down_len) = (up.len(), down.len());

        let peer = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(&mut far);
            let write_down = async {
                w.write_all(&down).await.unwrap();
                w.shutdown().await.unwrap();
            };
            let read_up = async {
                let mut got = Vec::new();
                r.read_to_end(&mut got).await.unwrap();
                got
            };
            let ((), got) = tokio::join!(write_down, read_up);
            got
        });

        let (mut r, mut w) = tokio::io::split(&mut offload);
        let send = async {
            w.write_all(&up).await.unwrap();
            w.shutdown().await.unwrap();
        };
        let recv = async {
            let mut got = Vec::new();
            r.read_to_end(&mut got).await.unwrap();
            got
        };
        let ((), received) = tokio::join!(send, recv);
        let peer_got = peer.await.unwrap();

        assert_eq!(received.len(), down_len);
        assert!(received == pattern(down_len, 9), "download corrupted");
        assert_eq!(peer_got.len(), up_len);
        assert!(peer_got == pattern(up_len, 7), "upload corrupted");
        assert!(matches!(offload.inner.mode, Mode::Pipe(_)), "should have been promoted");
    }

    /// 拆分后的零拷贝 `AsyncBufRead` 路径在中途卸载并释放直连缓冲，数据双向完整。
    #[tokio::test(flavor = "current_thread")]
    async fn split_bufread_promotes_and_releases_direct_buf() {
        let (near, mut far) = tokio::io::duplex(32 * 1024);
        let offload = Offload::with_threshold(Box::new(near), 128 * 1024);
        let (mut r, mut w) = offload.split();
        let up = pattern(1024 * 1024 + 37, 3);
        let down = pattern(2 * 1024 * 1024 + 91, 5);
        let (up_len, down_len) = (up.len(), down.len());

        let peer = tokio::spawn(async move {
            let (mut pr, mut pw) = tokio::io::split(&mut far);
            let write_down = async {
                pw.write_all(&down).await.unwrap();
                pw.shutdown().await.unwrap();
            };
            let read_up = async {
                let mut got = Vec::new();
                pr.read_to_end(&mut got).await.unwrap();
                got
            };
            let ((), got) = tokio::join!(write_down, read_up);
            got
        });

        let send = async {
            w.write_all(&up).await.unwrap();
            w.shutdown().await.unwrap();
        };
        let recv = async {
            let mut got = Vec::new();
            loop {
                let slice = r.fill_buf().await.unwrap();
                if slice.is_empty() {
                    break;
                }
                // 刻意做非整块部分消费，验证偏移与块归还逻辑
                let take = slice.len().min(4099);
                got.extend_from_slice(&slice[..take]);
                r.consume(take);
            }
            got
        };
        let ((), received) = tokio::join!(send, recv);
        let peer_got = peer.await.unwrap();

        assert_eq!(received.len(), down_len);
        assert!(received == pattern(down_len, 5), "split download corrupted");
        assert_eq!(peer_got.len(), up_len);
        assert!(peer_got == pattern(up_len, 3), "split upload corrupted");
        assert!(matches!(r.inner.borrow().mode, Mode::Pipe(_)));
        assert_eq!(r.direct.capacity(), 0, "direct_buf should be freed after promotion");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn below_threshold_stays_direct() {
        let (near, mut far) = tokio::io::duplex(4096);
        let mut offload = Offload::new(Box::new(near));
        offload.write_all(b"ping").await.unwrap();
        offload.flush().await.unwrap();
        let mut buf = [0u8; 4];
        far.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        assert!(matches!(offload.inner.mode, Mode::Direct(_)));
    }

    /// 出站流出错要传到事件循环线程一侧，丢弃管道要关闭出站流。
    #[tokio::test(flavor = "current_thread")]
    async fn errors_propagate_and_drop_closes_remote() {
        let (near, mut far) = tokio::io::duplex(1024);
        let mut offload = Offload::with_threshold(Box::new(near), 1);
        // 下行读到数据即卸载；之后对端关闭 → 事件循环侧读到 EOF
        far.write_all(&[2u8; 16]).await.unwrap();
        let mut got = [0u8; 16];
        offload.read_exact(&mut got).await.unwrap();
        assert_eq!(got, [2u8; 16]);
        assert!(matches!(offload.inner.mode, Mode::Pipe(_)));
        offload.write_all(&[1u8; 16]).await.unwrap();
        let mut buf = [0u8; 16];
        far.read_exact(&mut buf).await.unwrap();
        far.shutdown().await.unwrap();
        let mut tail = Vec::new();
        offload.read_to_end(&mut tail).await.unwrap();
        assert!(tail.is_empty());
        drop(offload);
        // 事件循环侧丢弃后工作线程释放出站流，对端写会失败
        let mut closed = false;
        for _ in 0..200 {
            if far.write_all(&[0u8; 64]).await.is_err() {
                closed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(closed, "remote should be closed after the pipe is dropped");
    }

    /// 回归测试：对端保持静默（未发 EOF）时丢弃已卸载的 PipeEnd，必须立刻取消工作线程并关闭出站流，不泄漏任务与缓冲块。
    #[tokio::test(flavor = "current_thread")]
    async fn drop_cancels_blocked_reader_and_closes_remote() {
        let (near, mut far) = tokio::io::duplex(1024);
        let mut offload = Offload::with_threshold(Box::new(near), 1);
        far.write_all(&[9u8; 16]).await.unwrap();
        let mut got = [0u8; 16];
        offload.read_exact(&mut got).await.unwrap();
        assert!(matches!(offload.inner.mode, Mode::Pipe(_)));
        // 让 reader_task 进入阻塞的 remote.read_buf().await，然后直接丢弃 offload。
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        drop(offload);
        let mut closed = false;
        for _ in 0..100 {
            if far.write_all(&[0u8; 64]).await.is_err() {
                closed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(closed, "blocked reader_task must exit immediately on PipeEnd drop");
    }
}
