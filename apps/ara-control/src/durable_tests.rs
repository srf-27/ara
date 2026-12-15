//! Real TLS exporter over memory records, no listening sockets. The default tests
//! use a fault-injected row; only the ignored Linux lab uses a live PostgreSQL store.
use super::*;
use crate::floor::memory::{Memory, Step::*};
use tokio::sync::oneshot;

fn members(version: u64) -> SignedSnapshot {
    snapshot(version, &[CLIENT, SERVER])
}

fn repository(initial: Option<u64>) -> Arc<Memory> {
    Arc::new(Memory::new(scope().authority, NETWORK, initial))
}

async fn load(
    store: &Arc<Memory>,
    signed: &SignedSnapshot,
) -> Result<Arc<ControlTrust>, ErrorCode> {
    ControlTrust::from_floor(scope(), store.clone(), signed, 1)
        .await
        .map(Arc::new)
}

fn binding() -> (SessionBinding, SessionBind) {
    let mut client = rustls::Connection::Client(
        rustls::ClientConnection::new(
            Arc::new(client_config(&key(CLIENT), agreement(SERVER).remote_cert).unwrap()),
            "peer.ara".try_into().unwrap(),
        )
        .unwrap(),
    );
    let mut server = rustls::Connection::Server(
        rustls::ServerConnection::new(Arc::new(
            server_config(&key(SERVER), agreement(CLIENT).remote_cert).unwrap(),
        ))
        .unwrap(),
    );
    fn pump(from: &mut rustls::Connection, to: &mut rustls::Connection) {
        let mut buf = Vec::new();
        from.write_tls(&mut buf).unwrap();
        let mut wire = buf.as_slice();
        while !wire.is_empty() {
            assert_ne!(to.read_tls(&mut wire).unwrap(), 0);
            to.process_new_packets().unwrap();
        }
    }
    for _ in 0..8 {
        pump(&mut client, &mut server);
        pump(&mut server, &mut client);
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    let message = key(CLIENT).bind(&client, context()).unwrap().message();
    (key(SERVER).bind(&server, context()).unwrap(), message)
}

async fn connection(trust: Arc<ControlTrust>) -> Connection {
    let (binding, message) = binding();
    let peer = trust.confirm(&context(), binding, message).await.unwrap();
    Connection {
        address: "127.0.0.1:1".parse().unwrap(),
        peer: Arc::new(peer),
        trust,
        registration: Some(Arc::new(|_| Ok(()))),
    }
}

#[tokio::test]
async fn pins_missing_rows_and_wrong_modes_never_fallback() {
    let first = members(1);
    let missing = repository(None);
    assert_eq!(
        load(&missing, &first).await.err(),
        Some(ErrorCode::NotFound)
    );
    assert_eq!(missing.floor(), None);
    let db = repository(Some(0));
    let mut other = scope();
    other.authority = key(9).peer_id();
    assert_eq!(
        ControlTrust::from_floor(other, db.clone(), &first, 1)
            .await
            .err(),
        Some(ErrorCode::Unauthenticated)
    );
    other = scope();
    other.network_id = [8; 16];
    assert_eq!(
        ControlTrust::from_floor(other, db.clone(), &first, 1)
            .await
            .err(),
        Some(ErrorCode::Forbidden)
    );
    let live = load(&db, &first).await.unwrap();
    let mut forged = members(2);
    forged.signature = first.signature.clone();
    assert_eq!(
        live.install_durable(&forged).await,
        Err(ErrorCode::Unauthenticated)
    );
    assert_eq!(live.install(&members(2)), Err(ErrorCode::Forbidden));
    assert_eq!(
        trust().install_durable(&members(2)).await,
        Err(ErrorCode::Forbidden)
    );
    assert_eq!(live.authorize(&context()).await, Ok(()));
    assert_eq!(db.floor(), Some(Floor::Committed(1)));
    assert_eq!(load(&db, &first).await.err(), Some(ErrorCode::Rollback));
}

#[tokio::test]
async fn failed_before_stage_latches_only_this_instance_until_exact_or_higher() {
    for script in [vec![FailBefore], vec![Pass, FailBefore]] {
        let db = repository(Some(0));
        let live = load(&db, &members(1)).await.unwrap();
        let revoke = snapshot(3, &[SERVER]);
        db.script(script);
        assert_eq!(live.install_durable(&revoke).await, Err(ErrorCode::Busy));
        assert_eq!(db.floor(), Some(Floor::Committed(1)));
        assert_eq!(live.authorize(&context()).await, Err(ErrorCode::Rollback));
        for invalid in [members(2), members(3)] {
            assert_eq!(
                live.install_durable(&invalid).await,
                Err(ErrorCode::Rollback)
            );
        }
        live.install_durable(&revoke).await.unwrap();
        assert_eq!(live.authorize(&context()).await, Err(ErrorCode::Forbidden));
    }
}

#[tokio::test]
async fn another_writers_pending_and_commit_deny_handshake_keepalive_and_registration() {
    let db = repository(Some(0));
    let live = load(&db, &members(1)).await.unwrap();
    let conn = connection(live.clone()).await;
    let id = key(CLIENT).peer_id();
    assert_eq!(conn.registration(id).await, Ok(()));
    let (in_flight, message) = binding();
    db.script([FailBefore]);
    assert_eq!(conn.current().await, Err(ErrorCode::Busy));
    let revoke = snapshot(3, &[SERVER]);
    // Inspect, Stage, then fail before Commit in another instance.
    db.script([Pass, Pass, FailBefore]);
    assert_eq!(load(&db, &revoke).await.err(), Some(ErrorCode::Busy));
    assert_eq!(db.floor(), Some(Floor::Pending(3)));
    assert_eq!(
        live.confirm(&context(), in_flight, message).await.err(),
        Some(ErrorCode::Rollback)
    );
    for invalid in [members(2), members(3)] {
        assert_eq!(load(&db, &invalid).await.err(), Some(ErrorCode::Rollback));
    }
    assert_eq!(conn.current().await, Err(ErrorCode::Rollback));
    assert_eq!(conn.registration(id).await, Err(ErrorCode::Rollback));
    let recovered = load(&db, &revoke).await.unwrap();
    assert_eq!(db.floor(), Some(Floor::Committed(3)));
    assert_eq!(live.authorize(&context()).await, Err(ErrorCode::Rollback));
    assert_eq!(conn.current().await, Err(ErrorCode::Rollback));
    assert_eq!(conn.registration(id).await, Err(ErrorCode::Rollback));
    assert_eq!(
        recovered.authorize(&context()).await,
        Err(ErrorCode::Forbidden)
    );
    assert_eq!(load(&db, &revoke).await.err(), Some(ErrorCode::Rollback));
}

#[tokio::test]
async fn lost_commit_or_readback_cannot_republish_equal_version() {
    for script in [
        vec![Pass, Pass, LoseReply],
        vec![Pass, Pass, Pass, FailBefore],
    ] {
        let db = repository(Some(0));
        let live = load(&db, &members(1)).await.unwrap();
        let v2 = members(2);
        db.script(script);
        assert_eq!(live.install_durable(&v2).await, Err(ErrorCode::Busy));
        assert_eq!(db.floor(), Some(Floor::Committed(2)));
        assert_eq!(live.authorize(&context()).await, Err(ErrorCode::Rollback));
        assert_eq!(live.install_durable(&v2).await, Err(ErrorCode::Rollback));
        assert_eq!(load(&db, &v2).await.err(), Some(ErrorCode::Rollback));
        live.install_durable(&members(u64::MAX)).await.unwrap();
        assert_eq!(live.authorize(&context()).await, Ok(()));
        assert_eq!(db.floor(), Some(Floor::Committed(u64::MAX)));
    }
}

#[tokio::test]
async fn delayed_older_stage_or_readback_cannot_publish_over_newer_revoke() {
    for count in [1, 3] {
        let db = repository(Some(0));
        let live = load(&db, &members(1)).await.unwrap();
        let (started, entered) = oneshot::channel();
        let (resume, held) = oneshot::channel();
        db.script((0..count).map(|_| Pass).chain([Hold(started, held)]));
        let writer = live.clone();
        let delayed = tokio::spawn(async move { writer.install_durable(&members(2)).await });
        timeout(Duration::from_secs(3), entered)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(live.authorize(&context()).await, Err(ErrorCode::Rollback));
        live.install_durable(&snapshot(3, &[])).await.unwrap();
        resume.send(()).unwrap();
        assert_eq!(delayed.await.unwrap(), Err(ErrorCode::Rollback));
        assert_eq!(live.authorize(&context()).await, Err(ErrorCode::Forbidden));
        assert_eq!(db.floor(), Some(Floor::Committed(3)));
    }
}

#[tokio::test]
async fn stale_outer_http_inspect_is_not_a_ticket_for_the_later_handler() {
    use axum::body::Body;
    use tower::ServiceExt;

    for register in [false, true] {
        let db = repository(Some(0));
        let live = load(&db, &members(1)).await.unwrap();
        let conn = connection(live).await;
        let mut req = if register {
            Request::post("/v1/devices")
                .header("content-type", "application/json")
                .body(Body::from(registration(CLIENT)))
                .unwrap()
        } else {
            Request::get("/v1/directory").body(Body::empty()).unwrap()
        };
        req.extensions_mut().insert(ConnectInfo(conn));
        let app = build_router(state()).layer(middleware::from_fn(require_live_connection));
        let (started, entered) = oneshot::channel();
        let (resume, held) = oneshot::channel();
        db.script([Hold(started, held)]);
        let dispatched = tokio::spawn(app.oneshot(req));
        timeout(Duration::from_secs(3), entered)
            .await
            .unwrap()
            .unwrap();
        // Outer Inspect already sampled v1. Both handlers must check again after extraction.
        load(&db, &snapshot(2, &[])).await.unwrap();
        resume.send(()).unwrap();
        assert_eq!(dispatched.await.unwrap().unwrap().status(), 409);
    }
}

#[tokio::test]
async fn expiry_is_checked_after_a_delayed_inspect() {
    let db = repository(Some(0));
    let mut live = load(&db, &members(1)).await.unwrap();
    let time = Arc::new(AtomicU64::new(system_clock()()));
    let clock = time.clone();
    Arc::get_mut(&mut live).unwrap().clock = Arc::new(move || clock.load(Ordering::SeqCst));
    let (started, entered) = oneshot::channel();
    let (resume, held) = oneshot::channel();
    db.script([Hold(started, held)]);
    let check = tokio::spawn(async move { live.authorize(&context()).await });
    timeout(Duration::from_secs(3), entered)
        .await
        .unwrap()
        .unwrap();
    time.store(u64::MAX, Ordering::SeqCst);
    resume.send(()).unwrap();
    assert_eq!(check.await.unwrap(), Err(ErrorCode::Expired));
}

#[tokio::test]
async fn cancelling_after_stage_keeps_both_latches_closed_and_allows_exact_retry() {
    let db = repository(Some(0));
    let live = load(&db, &members(1)).await.unwrap();
    let (started, entered) = oneshot::channel();
    let (_resume, held) = oneshot::channel();
    db.script([Pass, Hold(started, held)]);
    let revoke = snapshot(2, &[SERVER]);
    let candidate = revoke.clone();
    let writer = live.clone();
    let task = tokio::spawn(async move { writer.install_durable(&candidate).await });
    timeout(Duration::from_secs(3), entered)
        .await
        .unwrap()
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(db.floor(), Some(Floor::Pending(2)));
    assert_eq!(live.authorize(&context()).await, Err(ErrorCode::Rollback));
    assert_eq!(
        load(&db, &members(2)).await.err(),
        Some(ErrorCode::Rollback)
    );
    live.install_durable(&revoke).await.unwrap();
    assert_eq!(live.authorize(&context()).await, Err(ErrorCode::Forbidden));
}

#[tokio::test]
async fn invalid_read_limits_fail_before_install_or_io() {
    let db = repository(Some(0));
    for limit in [0, Semaphore::MAX_PERMITS + 1] {
        assert_eq!(
            ControlTrust::from_floor(scope(), db.clone(), &members(1), limit)
                .await
                .err(),
            Some(ErrorCode::Busy)
        );
    }
    assert_eq!(db.inspections(), 0);
    assert_eq!(db.floor(), Some(Floor::Committed(0)));
}

async fn hold_read(
    live: &Arc<ControlTrust>,
    db: &Memory,
) -> (
    tokio::task::JoinHandle<Result<(), ErrorCode>>,
    oneshot::Sender<()>,
) {
    let (started, entered) = oneshot::channel();
    let (resume, held) = oneshot::channel();
    db.script([Hold(started, held)]);
    let reader = live.clone();
    let task = tokio::spawn(async move { reader.authorize(&context()).await });
    timeout(Duration::from_secs(3), entered)
        .await
        .unwrap()
        .unwrap();
    (task, resume)
}

#[tokio::test]
async fn shared_admission_rejects_before_inspect_and_releases_on_drop_or_error() {
    use axum::body::Body;
    use tower::ServiceExt;

    let db = repository(Some(0));
    let live = Arc::new(
        ControlTrust::from_floor(scope(), db.clone(), &members(1), 2)
            .await
            .unwrap(),
    );
    let conn = connection(live.clone()).await;
    let before = db.inspections();
    let (first, _held) = hold_read(&live, &db).await;
    let (second, release) = hold_read(&live, &db).await;
    timeout(Duration::from_secs(3), async {
        let (session, message) = binding();
        assert_eq!(
            live.confirm(&context(), session, message).await.err(),
            Some(ErrorCode::Busy)
        );
        assert_eq!(conn.current().await, Err(ErrorCode::Busy));
        assert_eq!(
            conn.registration(context().client).await,
            Err(ErrorCode::Busy)
        );
        let mut req = Request::get("/healthz").body(Body::empty()).unwrap();
        req.extensions_mut().insert(ConnectInfo(conn.clone()));
        let app = build_router(state()).layer(middleware::from_fn(require_live_connection));
        assert_eq!(app.oneshot(req).await.unwrap().status(), 429);
    })
    .await
    .unwrap();
    assert_eq!(db.inspections(), before + 2);

    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    db.script([FailBefore]);
    assert_eq!(conn.current().await, Err(ErrorCode::Busy));
    assert_eq!(conn.current().await, Ok(context().client));
    assert_eq!(db.inspections(), before + 4);
    release.send(()).unwrap();
    assert_eq!(second.await.unwrap(), Ok(()));
}

#[tokio::test]
async fn saturated_read_does_not_gate_revoke_or_an_independent_instance() {
    let db = repository(Some(0));
    let live = load(&db, &members(1)).await.unwrap();
    let (reader, release) = hold_read(&live, &db).await;
    let independent = load(&repository(Some(0)), &members(1)).await.unwrap();
    assert_eq!(independent.authorize(&context()).await, Ok(()));
    timeout(
        Duration::from_secs(3),
        live.install_durable(&snapshot(2, &[])),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(db.floor(), Some(Floor::Committed(2)));
    release.send(()).unwrap();
    assert_eq!(reader.await.unwrap(), Err(ErrorCode::Rollback));
    assert_eq!(live.authorize(&context()).await, Err(ErrorCode::Forbidden));
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires an approved disposable Linux PostgreSQL lab on a private Unix socket"]
async fn optional_live_control_bridge() {
    crate::floor::with_unix_floor(check_pg_bridge).await;
}

#[cfg_attr(
    not(target_os = "linux"),
    expect(
        dead_code,
        reason = "type-check the Linux lab assertions on other targets"
    )
)]
async fn check_pg_bridge(left: PgStore, right: PgStore) {
    use std::task::Poll;

    let id = context().client;
    let live = Arc::new(
        ControlTrust::load_durable(scope(), left.clone(), &members(1))
            .await
            .unwrap(),
    );
    let conn = connection(live.clone()).await;
    assert_eq!(conn.registration(id).await, Ok(()));
    {
        // Hold the only connection. A second authorization must fail on its first poll.
        let _held = left.pool().acquire().await.unwrap();
        let mut first = std::pin::pin!(conn.current());
        std::future::poll_fn(|cx| {
            assert!(first.as_mut().poll(cx).is_pending());
            assert_eq!(
                std::pin::pin!(conn.current()).as_mut().poll(cx),
                Poll::Ready(Err(ErrorCode::Busy))
            );
            Poll::Ready(())
        })
        .await;
    }
    assert_eq!(conn.current().await, Ok(id));

    let (session, message) = binding();
    let revoke = snapshot(2, &[SERVER]);
    assert_eq!(
        right
            .control_floor(scope().authority, NETWORK, Operation::Stage(&revoke))
            .await,
        Ok(Floor::Pending(2))
    );
    assert_eq!(
        live.confirm(&context(), session, message).await.err(),
        Some(ErrorCode::Rollback)
    );
    assert_eq!(conn.current().await, Err(ErrorCode::Rollback));
    assert_eq!(conn.registration(id).await, Err(ErrorCode::Rollback));
    assert_eq!(
        ControlTrust::load_durable(scope(), right.clone(), &members(2))
            .await
            .err(),
        Some(ErrorCode::Rollback)
    );
    let recovered = ControlTrust::load_durable(scope(), right.clone(), &revoke)
        .await
        .unwrap();
    assert_eq!(
        left.control_floor(scope().authority, NETWORK, Operation::Inspect)
            .await,
        Ok(Floor::Committed(2))
    );
    assert_eq!(conn.current().await, Err(ErrorCode::Rollback));
    assert_eq!(
        recovered.authorize(&context()).await,
        Err(ErrorCode::Forbidden)
    );
    recovered.install_durable(&members(3)).await.unwrap();
    assert_eq!(recovered.authorize(&context()).await, Ok(()));
    assert_eq!(conn.current().await, Err(ErrorCode::Rollback));
    assert_eq!(conn.registration(id).await, Err(ErrorCode::Rollback));
}
