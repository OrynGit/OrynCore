//! 实际健康检查入口的有界生产、跨组进展及取消回归；不访问网络。
use super::*;
use oryn_outbound::{BoxStream, GroupOutbound, PacketConn};
use std::cell::Cell;
use std::io;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Mutex,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

thread_local! {
    static PEAK: Cell<usize> = const { Cell::new(0) };
    static WINDOW: Cell<usize> = const { Cell::new(PROBE_TASK_LIMIT) };
}
/// 共用全局 `PROBE_LIMIT` 的调度/引用探测测试串行执行，避免多线程并行断言名额时互相干扰。
static PROBE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
pub(super) fn window() -> usize {
    WINDOW.with(Cell::get)
}
pub(super) fn observe(len: usize) {
    PEAK.with(|p| p.set(p.get().max(len)));
}

struct Control {
    started: AtomicUsize,
    gate: Semaphore,
}
struct Controlled {
    name: String,
    control: Arc<Control>,
    outcome: u8,
}
impl Controlled {
    async fn enter(&self) -> io::Result<()> {
        self.control.started.fetch_add(1, Ordering::SeqCst);
        self.control.gate.acquire().await.unwrap().forget();
        match self.outcome {
            1 => Err(io::Error::other("controlled failure")),
            2 => std::future::pending().await,
            _ => Ok(()),
        }
    }
}
struct Packet(Mutex<Vec<u8>>);
#[async_trait::async_trait]
impl PacketConn for Packet {
    async fn send_to(&self, data: &[u8], _: &TargetAddr) -> io::Result<()> {
        *self.0.lock().unwrap() = data.to_vec();
        Ok(())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, TargetAddr)> {
        let data = self.0.lock().unwrap();
        buf[..data.len()].copy_from_slice(&data);
        Ok((data.len(), TargetAddr::from_host("127.0.0.1", 53)))
    }
}
#[async_trait::async_trait]
impl Outbound for Controlled {
    fn tag(&self) -> &str {
        &self.name
    }
    fn kind(&self) -> &'static str {
        "controlled"
    }
    async fn connect_tcp(&self, _: &TargetAddr) -> io::Result<BoxStream> {
        self.enter().await?;
        let (client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            for _ in 0..2 {
                let mut header = Vec::new();
                loop {
                    let Ok(b) = server.read_u8().await else {
                        return;
                    };
                    header.push(b);
                    if header.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                if server
                    .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });
        Ok(Box::new(client))
    }
    async fn bind_udp(&self, _: &TargetAddr) -> io::Result<Box<dyn PacketConn>> {
        self.enter().await?;
        Ok(Box::new(Packet(Mutex::new(Vec::new()))))
    }
}
fn group(
    state: &RuntimeState,
    control: &Arc<Control>,
    prefix: &str,
    count: usize,
    mixed: bool,
) -> Arc<dyn Outbound> {
    let members = (0..count)
        .map(|i| {
            Arc::new(Controlled {
                name: format!("{prefix}-{i}"),
                control: control.clone(),
                outcome: if mixed { (i % 3) as u8 } else { 0 },
            }) as Arc<dyn Outbound>
        })
        .collect();
    Arc::new(GroupOutbound::new(
        prefix.into(),
        oryn_config::GroupKind::UrlTest { tolerance_ms: 0 },
        members,
        oryn_config::HealthSpec {
            url: "http://probe.invalid/".into(),
            timeout_ms: 100,
            ..Default::default()
        },
        false,
        state.health.clone(),
        None,
    ))
}
async fn run(state: Rc<RuntimeState>, group: Arc<dyn Outbound>, udp: bool) {
    if udp {
        test_group_udp(&state, &group, "example.invalid@127.0.0.1", None, None).await
    } else {
        test_group(&state, &group).await
    }
}
async fn until(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while !condition() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("condition did not become true");
}
fn control() -> Arc<Control> {
    Arc::new(Control {
        started: AtomicUsize::new(0),
        gate: Semaphore::new(0),
    })
}

#[tokio::test(flavor = "current_thread")]
async fn bounded_health_scheduling() {
    let _guard = PROBE_TEST_LOCK.lock().await;
    tokio::task::LocalSet::new()
        .run_until(async {
            let config = oryn_config::parse_config("rules: ['MATCH,REJECT']").unwrap();
            let ctx = crate::context::EngineCtx::new(
                oryn_netstack::LwipStack::new(1500).unwrap(),
                config,
                Default::default(),
                Arc::new(crate::stats::Stats::default()),
            );
            let state = ctx.state();
            for udp in [false, true] {
                // 仅测试扩大生产窗口，重现旧版全部 spawn 后才等待的结构。
                for (window, expected) in [(usize::MAX, 1000), (PROBE_TASK_LIMIT, 6)] {
                    WINDOW.with(|w| w.set(window));
                    PEAK.with(|p| p.set(0));
                    let a = control();
                    let parent = tokio::task::spawn_local(run(
                        state.clone(),
                        group(&state, &a, "large", 1000, false),
                        udp,
                    ));
                    until(|| a.started.load(Ordering::SeqCst) == 6).await;
                    let peak = PEAK.with(Cell::get);
                    eprintln!(
                        "udp={udp} window={window} members=1000 unreaped_task_peak={peak} active=6"
                    );
                    parent.abort();
                    let _ = parent.await;
                    until(|| PROBE_LIMIT.available_permits() == 6).await;
                    assert_eq!(peak, expected);
                }

                // 取消持有名额及尚未启动的 A 子任务后，B 可立即复用预算。
                let a = control();
                let b = control();
                let parent = tokio::task::spawn_local(run(
                    state.clone(),
                    group(&state, &a, "cancel", 1000, false),
                    udp,
                ));
                until(|| a.started.load(Ordering::SeqCst) == 6).await;
                let other = tokio::task::spawn_local(run(
                    state.clone(),
                    group(&state, &b, "other", 3, true),
                    !udp,
                ));
                parent.abort();
                let _ = parent.await;
                until(|| b.started.load(Ordering::SeqCst) == 3).await;
                b.gate.add_permits(3);
                let get = |name: &str| {
                    if !udp {
                        state.health.get_udp(name)
                    } else {
                        state.health.get(name)
                    }
                };
                until(|| get("other-0").is_some() && get("other-1").is_some()).await;
                assert!(
                    get("other-2").is_none(),
                    "completed results must not wait for timeout member"
                );
                other.await.unwrap();
                assert!(get("other-0").unwrap().alive());
                assert!(!get("other-1").unwrap().alive());
                assert!(!get("other-2").unwrap().alive());
                until(|| PROBE_LIMIT.available_permits() == 6).await;

                // 等待全局名额超过 timeout，拿到名额后仍能成功。
                let held = PROBE_LIMIT.acquire_many(6).await.unwrap();
                let waiting = control();
                let name = if udp { "queued-udp" } else { "queued-tcp" };
                let queued = tokio::task::spawn_local(run(
                    state.clone(),
                    group(&state, &waiting, name, 1, false),
                    udp,
                ));
                tokio::time::sleep(Duration::from_millis(150)).await;
                assert!(!queued.is_finished());
                assert_eq!(waiting.started.load(Ordering::SeqCst), 0);
                waiting.gate.add_permits(1);
                drop(held);
                queued.await.unwrap();
                let tag = format!("{name}-0");
                let result = if udp {
                    state.health.get_udp(&tag)
                } else {
                    state.health.get(&tag)
                };
                assert!(result.unwrap().alive());

                // 非严格轮询：小组无需等待大组全部结束，两个传输共用同一预算。
                let a = control();
                let b = control();
                let parent = tokio::task::spawn_local(run(
                    state.clone(),
                    group(&state, &a, "fair", 1000, false),
                    udp,
                ));
                until(|| a.started.load(Ordering::SeqCst) == 6).await;
                let other = tokio::task::spawn_local(run(
                    state.clone(),
                    group(&state, &b, "small", 1, false),
                    !udp,
                ));
                tokio::task::yield_now().await;
                assert_eq!(b.started.load(Ordering::SeqCst), 0);
                a.gate.add_permits(6);
                until(|| b.started.load(Ordering::SeqCst) == 1).await;
                assert!(a.started.load(Ordering::SeqCst) < 1000);
                b.gate.add_permits(1);
                other.await.unwrap();
                assert!(!parent.is_finished());
                parent.abort();
                let _ = parent.await;
                until(|| PROBE_LIMIT.available_permits() == 6).await;
            }
        })
        .await;
}

struct TimedMock {
    name: String,
    delay: Option<Duration>,
    hits: Arc<AtomicUsize>,
}

impl TimedMock {
    fn pair(name: &str, delay: Option<Duration>) -> (Arc<dyn Outbound>, Arc<AtomicUsize>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let out = Arc::new(Self {
            name: name.into(),
            delay,
            hits: hits.clone(),
        }) as Arc<dyn Outbound>;
        (out, hits)
    }

    async fn wait(&self) -> io::Result<()> {
        self.hits.fetch_add(1, Ordering::SeqCst);
        let Some(delay) = self.delay else {
            return Err(io::Error::other("mock failure"));
        };
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl Outbound for TimedMock {
    fn tag(&self) -> &str {
        &self.name
    }
    fn kind(&self) -> &'static str {
        "timed-mock"
    }
    async fn connect_tcp(&self, _: &TargetAddr) -> io::Result<BoxStream> {
        self.hits.fetch_add(1, Ordering::SeqCst);
        let Some(delay) = self.delay else {
            return Err(io::Error::other("mock failure"));
        };
        let (client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            for _ in 0..2 {
                let mut header = Vec::new();
                loop {
                    let Ok(b) = server.read_u8().await else {
                        return;
                    };
                    header.push(b);
                    if header.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                if server
                    .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });
        Ok(Box::new(client))
    }
    async fn bind_udp(&self, _: &TargetAddr) -> io::Result<Box<dyn PacketConn>> {
        self.wait().await?;
        Ok(Box::new(Packet(Mutex::new(Vec::new()))))
    }
}

fn test_spec() -> oryn_config::HealthSpec {
    oryn_config::HealthSpec {
        url: "http://probe.invalid/".into(),
        timeout_ms: 1000,
        ..Default::default()
    }
}

fn make_group(
    state: &RuntimeState,
    name: &str,
    kind: oryn_config::GroupKind,
    members: Vec<Arc<dyn Outbound>>,
    disable_udp: bool,
) -> Arc<dyn Outbound> {
    Arc::new(GroupOutbound::new(
        name.into(),
        kind,
        members,
        test_spec(),
        disable_udp,
        state.health.clone(),
        None,
    ))
}

#[tokio::test(flavor = "current_thread")]
async fn referenced_smart_probes_most_used_or_min_when_unused() {
    let _guard = PROBE_TEST_LOCK.lock().await;
    tokio::task::LocalSet::new()
        .run_until(async {
            let config = oryn_config::parse_config("rules: ['MATCH,REJECT']").unwrap();
            let ctx = crate::context::EngineCtx::new(
                oryn_netstack::LwipStack::new(1500).unwrap(),
                config,
                Default::default(),
                Arc::new(crate::stats::Stats::default()),
            );
            let state = ctx.state();

            // 1. 已使用的 Smart 组：只测使用频率最高的成员（即使另一个更快），且不污染 Smart 使用量。
            let (slow, slow_hits) = TimedMock::pair("slow", Some(Duration::from_millis(80)));
            let (fast, fast_hits) = TimedMock::pair("fast", Some(Duration::from_millis(5)));
            let smart_used = make_group(
                &state,
                "SmartUsed",
                oryn_config::GroupKind::Smart,
                vec![slow, fast],
                false,
            );
            // 首次按配置顺序选中 slow 并建立一次真实连接，令 slow 成为最高使用频率成员。
            let warm_target = TargetAddr::from_host("example.com", 443);
            let plan = smart_used
                .as_group()
                .unwrap()
                .pick(&PickMeta {
                    source: None,
                    target: &warm_target,
                    network: Network::Tcp,
                })
                .unwrap();
            assert!(plan.connect_tcp(&warm_target).await.is_ok());
            assert_eq!(
                smart_used
                    .as_group()
                    .unwrap()
                    .smart_most_used_member()
                    .map(|m| m.tag().to_string())
                    .as_deref(),
                Some("slow")
            );
            let before_attempts = smart_used.as_group().unwrap().smart_usage().unwrap()["nodes"]
                [0]["attempts"]
                .as_f64()
                .unwrap();
            slow_hits.store(0, Ordering::SeqCst);
            fast_hits.store(0, Ordering::SeqCst);

            let outer_used = make_group(
                &state,
                "OuterUsed",
                oryn_config::GroupKind::Select,
                vec![smart_used.clone()],
                false,
            );
            test_group(&state, &outer_used).await;
            assert_eq!(slow_hits.load(Ordering::SeqCst), 1);
            assert_eq!(fast_hits.load(Ordering::SeqCst), 0);
            let tcp_delay = state.health.get("SmartUsed").unwrap().delay_ms.unwrap();
            assert!(tcp_delay >= 60, "expected slow delay, got {tcp_delay}ms");

            test_group_udp(&state, &outer_used, "example.invalid@127.0.0.1", None, None).await;
            assert_eq!(slow_hits.load(Ordering::SeqCst), 2);
            assert_eq!(fast_hits.load(Ordering::SeqCst), 0);
            let udp_delay = state.health.get_udp("SmartUsed").unwrap().delay_ms.unwrap();
            assert!(udp_delay >= 60, "expected slow udp delay, got {udp_delay}ms");

            let after_attempts = smart_used.as_group().unwrap().smart_usage().unwrap()["nodes"]
                [0]["attempts"]
                .as_f64()
                .unwrap();
            assert!(
                after_attempts <= before_attempts + 1e-6,
                "health probe must not add Smart usage ({before_attempts} -> {after_attempts})"
            );

            // 2. 未使用的 Smart 组：全部测试并显示最低延迟，且不标记为已使用。
            let (fail, fail_hits) = TimedMock::pair("fail", None);
            let (slow2, slow2_hits) = TimedMock::pair("slow2", Some(Duration::from_millis(120)));
            let (fast2, fast2_hits) = TimedMock::pair("fast2", Some(Duration::from_millis(5)));
            let smart_unused = make_group(
                &state,
                "SmartUnused",
                oryn_config::GroupKind::Smart,
                vec![fail, slow2, fast2],
                false,
            );
            let outer_unused = make_group(
                &state,
                "OuterUnused",
                oryn_config::GroupKind::Select,
                vec![smart_unused.clone()],
                false,
            );
            test_group(&state, &outer_unused).await;
            assert_eq!(fail_hits.load(Ordering::SeqCst), 1);
            assert_eq!(slow2_hits.load(Ordering::SeqCst), 1);
            assert_eq!(fast2_hits.load(Ordering::SeqCst), 1);
            let min_tcp = state.health.get("SmartUnused").unwrap().delay_ms.unwrap();
            assert!(min_tcp < 80, "expected min delay from fast2, got {min_tcp}ms");
            assert!(smart_unused
                .as_group()
                .unwrap()
                .smart_most_used_member()
                .is_none());

            test_group_udp(&state, &outer_unused, "example.invalid@127.0.0.1", None, None).await;
            assert_eq!(fail_hits.load(Ordering::SeqCst), 2);
            assert_eq!(slow2_hits.load(Ordering::SeqCst), 2);
            assert_eq!(fast2_hits.load(Ordering::SeqCst), 2);
            let min_udp = state.health.get_udp("SmartUnused").unwrap().delay_ms.unwrap();
            assert!(min_udp < 80, "expected min udp delay from fast2, got {min_udp}ms");

            // 3. 未使用的 Smart 组全部失败时记录为失败（delay_ms = None）。
            let (f1, f1_hits) = TimedMock::pair("f1", None);
            let (f2, f2_hits) = TimedMock::pair("f2", None);
            let smart_fail = make_group(
                &state,
                "SmartFail",
                oryn_config::GroupKind::Smart,
                vec![f1, f2],
                false,
            );
            let outer_fail = make_group(
                &state,
                "OuterFail",
                oryn_config::GroupKind::Select,
                vec![smart_fail],
                false,
            );
            test_group(&state, &outer_fail).await;
            assert_eq!(f1_hits.load(Ordering::SeqCst), 1);
            assert_eq!(f2_hits.load(Ordering::SeqCst), 1);
            assert_eq!(state.health.get("SmartFail").unwrap().delay_ms, None);

            // 4. 间接嵌套（Select -> Select -> Smart）与 disable_udp 均正确处理。
            let (u_node, u_hits) = TimedMock::pair("u-node", Some(Duration::from_millis(5)));
            let smart_no_udp = make_group(
                &state,
                "SmartNoUdp",
                oryn_config::GroupKind::Smart,
                vec![u_node],
                true,
            );
            let mid = make_group(
                &state,
                "MidSelect",
                oryn_config::GroupKind::Select,
                vec![smart_no_udp],
                false,
            );
            let top = make_group(
                &state,
                "TopSelect",
                oryn_config::GroupKind::Select,
                vec![mid],
                false,
            );
            test_group(&state, &top).await;
            assert_eq!(u_hits.load(Ordering::SeqCst), 1);
            assert!(state.health.get("MidSelect").unwrap().alive());
            test_group_udp(&state, &top, "example.invalid@127.0.0.1", None, None).await;
            assert_eq!(u_hits.load(Ordering::SeqCst), 1, "disable_udp Smart must not probe UDP");
            assert_eq!(state.health.get_udp("MidSelect").unwrap().delay_ms, None);

            // 5. 并发超过 PROBE_LIMIT(6) 个未使用 Smart 组不发生信号量死锁。
            let many_smarts: Vec<_> = (0..8)
                .map(|i| {
                    let leaves = (0..4)
                        .map(|j| TimedMock::pair(&format!("m-{i}-{j}"), Some(Duration::from_millis(5))).0)
                        .collect();
                    make_group(
                        &state,
                        &format!("SmartBulk-{i}"),
                        oryn_config::GroupKind::Smart,
                        leaves,
                        false,
                    )
                })
                .collect();
            let outer_bulk = make_group(
                &state,
                "OuterBulk",
                oryn_config::GroupKind::Select,
                many_smarts,
                false,
            );
            tokio::time::timeout(Duration::from_secs(5), test_group(&state, &outer_bulk))
                .await
                .expect("concurrent unused Smart groups must not deadlock");
            for i in 0..8 {
                assert!(state.health.get(&format!("SmartBulk-{i}")).unwrap().alive());
            }
            assert_eq!(PROBE_LIMIT.available_permits(), 6);
        })
        .await;
}
