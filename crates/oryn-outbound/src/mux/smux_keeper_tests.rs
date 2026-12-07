//! S5：受控慢写下，已打开流 Drop 的 FIN 等待任务必须有数量上限；未发出 SYN 就取消的 open 不应产生虚假 FIN。
use super::*;

async fn blocked_with(
    any: bool,
    extra_streams: usize,
) -> (Session, BoxStream, Vec<BoxStream>, tokio::io::DuplexStream) {
    // 先打开全部流（duplex 容量足够容纳全部初始设置、填充与 SYN 帧），再用大帧填满承载和写队列制造背压。
    let (carrier, peer) = tokio::io::duplex(64 * 1024);
    let session = Session::new_mode(Box::new(carrier), any);
    let healthy = session.open().await.unwrap();
    let mut extras = Vec::with_capacity(extra_streams);
    for _ in 0..extra_streams {
        extras.push(session.open().await.unwrap());
    }
    // 推入超过 duplex 容量的帧并让写驱动消费它们、卡在 write_all 上，然后把命令通道填满。
    for _ in 0..4 {
        session
            .tx
            .send(Command::Frame(2, 1, Bytes::from(vec![b'x'; 32 * 1024])))
            .await
            .unwrap();
    }
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    while session
        .tx
        .try_send(Command::Frame(2, 1, Bytes::from_static(b"x")))
        .is_ok()
    {}
    (session, healthy, extras, peer)
}

#[tokio::test]
async fn cancelled_opens_do_not_spawn_keepers_or_kill_session() {
    for any in [false, true] {
        let (session, _healthy, _extras, _peer) = blocked_with(any, 0).await;
        for _ in 0..MAX_FIN_KEEPERS * 2 {
            let mut open = Box::pin(session.open());
            assert!(futures_util::poll!(&mut open).is_pending());
            drop(open);
        }
        assert_eq!(session.fin_keepers.available_permits(), MAX_FIN_KEEPERS);
        assert_eq!(session.streams.lock().unwrap().len(), 1);
        assert!(!session.closed());
    }
}

#[tokio::test]
async fn dropped_streams_have_a_hard_keeper_limit() {
    for any in [false, true] {
        let (session, mut healthy, mut extras, _peer) =
            blocked_with(any, MAX_FIN_KEEPERS + 1).await;
        for _ in 0..MAX_FIN_KEEPERS {
            drop(extras.pop().unwrap());
            // 满队列 Drop 未耗尽预算前不能杀共享会话；healthy 仍在注册表中。
            assert!(session.streams.lock().unwrap().contains_key(&1));
        }
        assert_eq!(session.fin_keepers.available_permits(), 0);
        drop(extras.pop().unwrap());
        assert!(
            session.streams.lock().unwrap().is_empty(),
            "33rd pending FIN must fail closed, not spawn another unaccounted waiter"
        );
        assert!(healthy.write_all(b"still alive?").await.is_err());
    }
}

#[tokio::test]
async fn completed_keepers_release_slots_and_preserve_shared_session() {
    for any in [false, true] {
        let (session, mut healthy, extras, mut peer) = blocked_with(any, MAX_FIN_KEEPERS).await;
        drop(extras);
        assert_eq!(session.fin_keepers.available_permits(), 0);
        let drain = tokio::spawn(async move {
            let mut buf = [0; 4096];
            while peer.read(&mut buf).await.unwrap() != 0 {}
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while session.fin_keepers.available_permits() != MAX_FIN_KEEPERS {
                tokio::task::yield_now().await;
            }
            healthy.write_all(b"healthy").await.unwrap();
            healthy.flush().await.unwrap();
            // 反复开 / drop，不因已经完成的等待者占用旧名额而误关会话。
            for _ in 0..128 {
                drop(session.open().await.unwrap());
                healthy.flush().await.unwrap();
            }
        })
        .await
        .unwrap();
        assert!(!session.closed());
        drain.abort();
    }
}

#[test]
fn runtime_cancellation_releases_keeper_slots() {
    for polled in [false, true] {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (session, healthy, peer) = runtime.block_on(async {
            let (session, healthy, extras, peer) = blocked_with(false, MAX_FIN_KEEPERS).await;
            drop(extras);
            if polled {
                tokio::task::yield_now().await;
            }
            assert_eq!(session.fin_keepers.available_permits(), 0);
            (session, healthy, peer)
        });
        // 包括首次 poll 前取消；任务真正析构后才归还名额。
        drop(runtime);
        assert_eq!(session.fin_keepers.available_permits(), MAX_FIN_KEEPERS);
        drop((session, healthy, peer));
    }
}
