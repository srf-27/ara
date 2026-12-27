//! Headless live benchmark driver exercising the real `ControlBridge`, `PeerMesh`,
//! `BoundQuinnSession`, `AraBbr`, `RelayMuxUdpSocket`, and `StreamHeader::BulkStream` / `Control`.
//! Starts measurement timers strictly AFTER room join, mTLS 1.3 handshake, and `SESSION_BIND`.

use std::{
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use ara_client::{
    control_client::{ControlBridge, ControlEndpoint},
    daemon::{PeerMesh, open_daemon_service, run_control_sync_loop, run_mesh_accept_loop},
    daemon_transfer::{
        DaemonTransferCoordinator, MAX_BULK_STREAM_BYTES, PersistentControlProbe,
        ping_bound_session,
    },
    ipc::{C7Backend, FileGrantPurpose, FileGrantStore, grants::current_user_id_hash},
};
use ara_proto::{
    ErrorCode, PeerId, SessionId,
    file::Offer,
    file_v2::{MAX_LANES, MIN_LANES},
    ipc::TransferState,
    mux::StreamHeader,
};
use ara_transfer::{
    LanePreference, MultistreamConfig, MultistreamSender, MultistreamSource,
    budget::{BudgetConfig, DeviceTransferBudget},
    prehash_file_and_chunks,
    storage::{TransferTaskKey, file_identity},
};
use bytes::Bytes;
use clap::{Args, ValueEnum};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum BenchMode {
    Rtt,
    MemStream,
    Bidir,
    S6Loaded,
    Failover,
    File,
}

#[derive(Args)]
pub struct BenchArgs {
    #[arg(long)]
    pub control_url: String,
    #[arg(long)]
    pub authority_peer_id: Option<String>,
    #[arg(long, conflicts_with = "auth_key_stdin")]
    pub auth_key: Option<String>,
    #[arg(long)]
    pub auth_key_stdin: bool,
    #[arg(long)]
    pub state_dir: PathBuf,
    #[arg(long, default_value = "ara-bench")]
    pub display_name: String,
    #[arg(long, default_value_t = 0)]
    pub listen_port: u16,
    #[arg(long)]
    pub relay_addr: Option<SocketAddr>,
    #[arg(long)]
    pub public_addr: Option<SocketAddr>,
    #[arg(long)]
    pub force_relay: bool,
    #[arg(long)]
    pub require_direct: bool,
    #[arg(long)]
    pub blackhole: bool,
    #[arg(long)]
    pub room_code: Option<String>,
    #[arg(long)]
    pub create_room: Option<String>,
    /// Run as benchmark responder; when `--dest-dir` is set, auto-grants `allow_files` and auto-accepts incoming offers.
    #[arg(long)]
    pub serve: bool,
    #[arg(long)]
    pub peer: Option<String>,
    #[arg(long, value_enum, default_value = "mem-stream")]
    pub mode: BenchMode,
    #[arg(long, default_value_t = 32 * 1024 * 1024)]
    pub bytes: u64,
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub duration_secs: u64,
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=4))]
    pub streams: u32,
    #[arg(long)]
    pub source: Option<PathBuf>,
    /// Destination directory for `--serve` (auto-grants `allow_files` and auto-accepts offers into this directory).
    #[arg(long)]
    pub dest_dir: Option<PathBuf>,
    #[arg(long, default_value_t = MIN_LANES, value_parser = clap::value_parser!(u8).range(MIN_LANES as i64..=MAX_LANES as i64))]
    pub lanes: u8,
    #[arg(long)]
    pub ready_file: Option<PathBuf>,
    #[arg(long)]
    pub rate_mbps: Option<f64>,
    #[arg(long)]
    pub json: bool,
}

fn write_ready_file(path: &std::path::Path, content: &str) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid --ready-file name"))?;
    ara_client::ipc::atomic_write_verified(parent, fname, content.as_bytes())
        .map_err(|e| io::Error::other(format!("write ready file failed: {e:?}")))
}

fn split_bytes_exact(total: u64, streams: u32) -> Vec<u64> {
    let n = u64::from(streams.max(1));
    let base = total / n;
    let rem = total % n;
    (0..n).map(|i| base + u64::from(i < rem)).collect()
}

fn percentile_ms(samples: &mut [f64], p: f64) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    let idx = ((samples.len() - 1) as f64 * p).round() as usize;
    Some(samples[idx.min(samples.len() - 1)])
}

pub fn run(args: BenchArgs) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(run_async(args))
}

async fn wait_for_peer(
    mesh: &PeerMesh,
    target_filter: Option<PeerId>,
    require_direct: bool,
    wait: Duration,
) -> io::Result<(
    PeerId,
    Arc<ara_transport::BoundQuinnSession>,
    ara_proto::ipc::PathKind,
)> {
    let deadline = Instant::now() + wait;
    loop {
        if let Some(pid) = target_filter
            && let Some((sess, pk)) = mesh.session_and_path(&pid)
            && (!require_direct || pk == ara_proto::ipc::PathKind::Direct)
        {
            return Ok((pid, sess, pk));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                if require_direct {
                    "timed out waiting for Direct peer session"
                } else {
                    "timed out waiting for peer session"
                },
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn run_async(args: BenchArgs) -> io::Result<()> {
    let authority_pin = args
        .authority_peer_id
        .as_deref()
        .map(|h| ara_client::control_client::parse_hex_fixed::<32>(h).map(PeerId))
        .transpose()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("bad authority id: {e}"),
            )
        })?;

    let raw_key = if args.auth_key_stdin {
        use std::io::Read;
        let max = ara_proto::passkey::MAX_PASSKEY_INPUT_BYTES;
        let mut s = String::new();
        io::stdin()
            .lock()
            .take((max + 1) as u64)
            .read_to_string(&mut s)?;
        if s.len() > max {
            zeroize::Zeroize::zeroize(&mut s);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stdin auth key exceeds 16 KiB",
            ));
        }
        Some(s)
    } else if let Some(k) = args.auth_key {
        eprintln!(
            "warning: --auth-key exposes the passkey in process arguments; prefer --auth-key-stdin"
        );
        Some(k)
    } else if let Some(k) = std::env::var("ARA_AUTH_KEY")
        .ok()
        .filter(|v| !v.trim().is_empty())
    {
        eprintln!(
            "warning: ARA_AUTH_KEY exposes the passkey in environment variables; prefer --auth-key-stdin"
        );
        Some(k)
    } else {
        None
    };
    let passkey_tok = match raw_key {
        Some(mut raw) => {
            let parsed = ara_proto::passkey::parse_passkey_input(&raw)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e));
            zeroize::Zeroize::zeroize(&mut raw);
            Some(parsed?)
        }
        None => None,
    };

    let endpoint = ControlEndpoint::parse(&args.control_url)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let (control, initial_room) = ControlBridge::connect_with_passkey(
        &args.state_dir,
        endpoint,
        &args.display_name,
        authority_pin,
        passkey_tok.as_ref(),
    )
    .await
    .map_err(|e| io::Error::other(format!("control connect failed: {e:?}")))?;
    let control = Arc::new(control);
    let (service, _principal) =
        open_daemon_service(&args.state_dir).map_err(|e| io::Error::other(e.to_string()))?;
    let mesh = PeerMesh::bind_for_control_with_opts(
        &control,
        args.listen_port,
        args.relay_addr,
        args.public_addr,
        false,
    )?;
    mesh.set_force_relay(args.force_relay);

    if let Some(joined) = initial_room {
        control
            .install_room(&joined)
            .map_err(|e| io::Error::other(format!("install initial room failed: {e:?}")))?;
    } else if let Some(name) = args.create_room.as_deref() {
        let ep = control.begin_room_op();
        let joined = control
            .create_room(ep, name)
            .await
            .map_err(|e| io::Error::other(format!("create_room failed: {e:?}")))?;
        control
            .install_room(&joined)
            .map_err(|e| io::Error::other(format!("install room failed: {e:?}")))?;
        if let Some(rf) = args.ready_file.as_deref()
            && let Some(code) = joined.room_code.as_deref()
        {
            write_ready_file(
                rf,
                &format!(
                    "peer_id={}\nroom_code={code}\n",
                    hex::encode(control.self_peer_id().0)
                ),
            )?;
        }
    } else if let Some(code) = args.room_code.as_deref() {
        let ep = control.begin_room_op();
        let joined = control
            .join_room(ep, code)
            .await
            .map_err(|e| io::Error::other(format!("join_room failed: {e:?}")))?;
        control
            .install_room(&joined)
            .map_err(|e| io::Error::other(format!("install room failed: {e:?}")))?;
    }

    let (xfer_tx, xfer_rx) = tokio::sync::mpsc::channel(64);
    {
        let mut svc = service.lock().await;
        svc.backend_mut().attach_transfer_events(xfer_tx);
    }
    let mut coord = DaemonTransferCoordinator::new(
        service.clone(),
        control.clone(),
        mesh.clone(),
        args.state_dir.join("transfers"),
    );
    if let Some(c_mut) = Arc::get_mut(&mut coord) {
        c_mut.set_allow_bulk_stream(args.serve);
    }
    coord.attach_to_mesh();
    let xfer_task = tokio::spawn(coord.run_event_loop(xfer_rx));

    let accept_task = tokio::spawn(run_mesh_accept_loop(mesh.clone(), control.clone()));
    let sync_task = tokio::spawn(run_control_sync_loop(
        service.clone(),
        control.clone(),
        mesh.clone(),
    ));

    if args.serve {
        if args.dest_dir.is_some() {
            eprintln!(
                "warning: bench --serve --dest-dir automatically grants allow_files and accepts incoming offers"
            );
        }
        // When --dest-dir is set on room owner, auto-grant allow_files and accept incoming offers.
        let auto_accept_task = args.dest_dir.clone().map(|dest_dir| {
            let svc_c = service.clone();
            let ctrl_c = control.clone();
            tokio::spawn(async move {
                let _ = std::fs::create_dir_all(&dest_dir);
                let mut granted = std::collections::HashSet::<PeerId>::new();
                let mut accepted = std::collections::HashSet::<u64>::new();
                let mut grants = FileGrantStore::default();
                let user_hash = current_user_id_hash().unwrap_or([0u8; 32]);
                let sess_id = SessionId([0xBEu8; 16]);
                loop {
                    if let Some(ctx) = ctrl_c.active_room_mesh_context() {
                        for peer in ctx.peers {
                            if granted.insert(peer) {
                                let _ = ctrl_c.set_file_grant(PeerId([0; 32]), true, 3600).await;
                                let _ = ctrl_c.set_file_grant(peer, true, 3600).await;
                            }
                        }
                    }
                    let pending: Vec<(u64, String)> = {
                        let mut svc = svc_c.lock().await;
                        svc.backend_mut()
                            .snapshot()
                            .transfers
                            .into_iter()
                            .filter(|t| {
                                t.incoming
                                    && t.state == TransferState::Offered as i32
                                    && !accepted.contains(&t.transfer_id)
                            })
                            .map(|t| (t.transfer_id, t.display_name))
                            .collect()
                    };
                    for (tid, raw_name) in pending {
                        let safe = ara_transfer::sanitize_display_name(&raw_name)
                            .unwrap_or_else(|_| "received.bin".to_owned());
                        let dest_path = dest_dir.join(format!("{tid}-{safe}"));
                        if let Ok(issued) = grants.issue(
                            user_hash,
                            sess_id,
                            FileGrantPurpose::ReceiveDestination,
                            dest_path,
                            Duration::from_secs(120),
                            Instant::now(),
                        ) && let Ok(redeemed) = grants.consume(
                            &issued.token,
                            user_hash,
                            sess_id,
                            FileGrantPurpose::ReceiveDestination,
                            Instant::now(),
                        ) {
                            let mut svc = svc_c.lock().await;
                            if svc.backend_mut().accept_file(tid, redeemed).is_ok() {
                                accepted.insert(tid);
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
        });
        if let Some(rf) = args.ready_file.as_deref()
            && !rf.exists()
        {
            write_ready_file(
                rf,
                &format!("peer_id={}\n", hex::encode(control.self_peer_id().0)),
            )?;
        }
        let _ = tokio::signal::ctrl_c().await;
        if let Some(t) = auto_accept_task {
            t.abort();
        }
        xfer_task.abort();
        sync_task.abort();
        accept_task.abort();
        mesh.shutdown();
        return Ok(());
    }

    let target_peer = match args.peer.as_deref() {
        Some(hex_str) => {
            let raw = ara_client::control_client::parse_hex_fixed::<32>(hex_str).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("bad --peer: {e}"))
            })?;
            Some(PeerId(raw))
        }
        None => control
            .active_room_mesh_context()
            .and_then(|c| c.peers.first().copied()),
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    let resolved_peer = loop {
        if let Some(pid) = target_peer {
            break pid;
        }
        if let Some(pid) = control
            .active_room_mesh_context()
            .and_then(|c| c.peers.first().copied())
        {
            break pid;
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "no peer joined room",
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    let (_pid, session, path_kind) = wait_for_peer(
        &mesh,
        Some(resolved_peer),
        args.require_direct,
        Duration::from_secs(20),
    )
    .await?;
    let before = session.stats_snapshot();
    let result_json = match args.mode {
        BenchMode::Rtt => {
            let mut samples = Vec::new();
            for _ in 0..20 {
                let t0 = Instant::now();
                let _ = ping_bound_session(&session, Duration::from_secs(3))
                    .await
                    .map_err(|e| io::Error::other(format!("ping failed: {e:?}")))?;
                samples.push(t0.elapsed().as_secs_f64() * 1000.0);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let p50 = percentile_ms(&mut samples, 0.50)
                .ok_or_else(|| io::Error::other("rtt produced zero samples"))?;
            let p95 = percentile_ms(&mut samples, 0.95)
                .ok_or_else(|| io::Error::other("rtt produced zero samples"))?;
            let p99 = percentile_ms(&mut samples, 0.99)
                .ok_or_else(|| io::Error::other("rtt produced zero samples"))?;
            let after = session.stats_snapshot();
            serde_json::json!({
                "mode": "rtt",
                "path": format!("{path_kind:?}"),
                "rtt_p50_ms": p50,
                "rtt_p95_ms": p95,
                "rtt_p99_ms": p99,
                "samples": samples.len(),
                "wire_tx_bytes": after.udp_tx_bytes.saturating_sub(before.udp_tx_bytes),
                "wire_rx_bytes": after.udp_rx_bytes.saturating_sub(before.udp_rx_bytes),
                "lost_packets": after.lost_packets.saturating_sub(before.lost_packets),
            })
        }
        BenchMode::MemStream => {
            static TX_BUF: [u8; 64 * 1024] = [0x5Au8; 64 * 1024];
            let shares = split_bytes_exact(args.bytes, args.streams);
            let t0 = Instant::now();
            let mut futs = Vec::new();
            for per_stream in shares {
                let sess = session.clone();
                futs.push(tokio::spawn(async move {
                    let stream = sess
                        .open_stream_with_priority(0)
                        .await
                        .map_err(|e| io::Error::other(format!("open_stream: {e:?}")))?;
                    let (mut rx, mut tx) = stream.into_inner();
                    tx.write_all(&[StreamHeader::BulkStream.encode(), 0x01])
                        .await
                        .map_err(|e| io::Error::other(format!("write header: {e}")))?;
                    let mut rem = per_stream;
                    while rem > 0 {
                        let n = rem.min(TX_BUF.len() as u64) as usize;
                        tx.write_all(&TX_BUF[..n]).await.map_err(|e| {
                            io::Error::other(format!("write body (rem={rem}): {e}"))
                        })?;
                        rem -= n as u64;
                    }
                    tx.flush()
                        .await
                        .map_err(|e| io::Error::other(format!("flush: {e}")))?;
                    let _ = tx.shutdown().await;
                    let mut ack = [0u8; 8];
                    rx.read_exact(&mut ack)
                        .await
                        .map_err(|e| io::Error::other(format!("read ack: {e}")))?;
                    Ok::<u64, io::Error>(u64::from_be_bytes(ack))
                }));
            }
            let mut total = 0u64;
            for f in futs {
                total += f.await.map_err(io::Error::other)?.map_err(|e| {
                    io::Error::other(format!(
                        "mem-stream err: {e} (close_reason={:?})",
                        session.close_reason()
                    ))
                })?;
            }
            if total != args.bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "mem-stream byte mismatch: acked {total}, expected {}",
                        args.bytes
                    ),
                ));
            }
            let secs = t0.elapsed().as_secs_f64().max(1e-6);
            let after = session.stats_snapshot();
            serde_json::json!({
                "mode": "mem-stream",
                "path": format!("{path_kind:?}"),
                "streams": args.streams,
                "bytes": total,
                "elapsed_secs": secs,
                "mbps": (total as f64 * 8.0) / (secs * 1_000_000.0),
                "wire_tx_bytes": after.udp_tx_bytes.saturating_sub(before.udp_tx_bytes),
                "wire_rx_bytes": after.udp_rx_bytes.saturating_sub(before.udp_rx_bytes),
                "lost_packets": after.lost_packets.saturating_sub(before.lost_packets),
            })
        }
        BenchMode::Bidir => {
            static TX_BUF: [u8; 64 * 1024] = [0x3Cu8; 64 * 1024];
            let shares = split_bytes_exact(args.bytes, args.streams);
            let t0 = Instant::now();
            let mut futs = Vec::new();
            for per_stream in shares {
                let sess = session.clone();
                futs.push(tokio::spawn(async move {
                    let stream = sess
                        .open_stream_with_priority(0)
                        .await
                        .map_err(|e| io::Error::other(format!("open_stream: {e:?}")))?;
                    let (mut rx, mut tx) = stream.into_inner();
                    tx.write_all(&[StreamHeader::BulkStream.encode(), 0x02])
                        .await
                        .map_err(|e| io::Error::other(format!("write header: {e}")))?;
                    tx.write_all(&per_stream.to_be_bytes())
                        .await
                        .map_err(|e| io::Error::other(format!("write len: {e}")))?;
                    let tx_task = async {
                        let mut rem = per_stream;
                        while rem > 0 {
                            let n = rem.min(TX_BUF.len() as u64) as usize;
                            tx.write_all(&TX_BUF[..n]).await.map_err(|e| {
                                io::Error::other(format!("bidir tx (rem={rem}): {e}"))
                            })?;
                            rem -= n as u64;
                        }
                        tx.flush()
                            .await
                            .map_err(|e| io::Error::other(format!("bidir flush: {e}")))?;
                        let _ = tx.shutdown().await;
                        Ok::<(), io::Error>(())
                    };
                    let rx_task = async {
                        let mut buf = vec![0u8; 64 * 1024];
                        let mut got = 0u64;
                        loop {
                            let n = rx.read(&mut buf).await.map_err(|e| {
                                io::Error::other(format!("bidir rx (got={got}): {e}"))
                            })?;
                            if n == 0 {
                                break;
                            }
                            got += n as u64;
                        }
                        Ok::<u64, io::Error>(got)
                    };
                    let (tx_res, rx_res) = tokio::join!(tx_task, rx_task);
                    tx_res?;
                    let got_plus_ack = rx_res?;
                    let expected = per_stream.saturating_add(8);
                    if got_plus_ack != expected {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!("bidir short read: got {got_plus_ack}, expected {expected}"),
                        ));
                    }
                    Ok::<u64, io::Error>(per_stream.saturating_add(got_plus_ack.saturating_sub(8)))
                }));
            }
            let mut total = 0u64;
            for f in futs {
                total += f.await.map_err(io::Error::other)?.map_err(|e| {
                    io::Error::other(format!(
                        "bidir err: {e} (close_reason={:?})",
                        session.close_reason()
                    ))
                })?;
            }
            let expected_total = args.bytes.saturating_mul(2);
            if total != expected_total {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("bidir byte mismatch: got {total}, expected {expected_total}"),
                ));
            }
            let secs = t0.elapsed().as_secs_f64().max(1e-6);
            let after = session.stats_snapshot();
            serde_json::json!({
                "mode": "bidir",
                "path": format!("{path_kind:?}"),
                "streams": args.streams,
                "bytes_total": total,
                "elapsed_secs": secs,
                "aggregate_mbps": (total as f64 * 8.0) / (secs * 1_000_000.0),
                "wire_tx_bytes": after.udp_tx_bytes.saturating_sub(before.udp_tx_bytes),
                "wire_rx_bytes": after.udp_rx_bytes.saturating_sub(before.udp_rx_bytes),
                "lost_packets": after.lost_packets.saturating_sub(before.lost_packets),
            })
        }
        BenchMode::S6Loaded => {
            // Measure idle RTT first, then probe persistent priority-200 control stream while bulk saturates.
            let mut probe_stream = PersistentControlProbe::open(&session)
                .await
                .map_err(|e| io::Error::other(format!("open control probe stream err: {e:?}")))?;
            let mut idle_samples = Vec::new();
            for _ in 0..10 {
                let rtt_ms = probe_stream
                    .probe(Duration::from_secs(3))
                    .await
                    .map_err(|e| io::Error::other(format!("idle ping err: {e:?}")))?;
                idle_samples.push(rtt_ms);
            }
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop_c = stop.clone();
            let sess_bulk = session.clone();
            let rate_mbps = args.rate_mbps.filter(|r| r.is_finite() && *r > 0.0);
            let bulk = tokio::spawn(async move {
                static TX_BUF: [u8; 64 * 1024] = [0x77u8; 64 * 1024];
                let slice_len = if rate_mbps.is_some() {
                    16 * 1024
                } else {
                    TX_BUF.len()
                };
                let mut sent = 0u64;
                let t_start = Instant::now();
                while !stop_c.load(std::sync::atomic::Ordering::Relaxed) {
                    let start = sent;
                    let stream = sess_bulk
                        .open_stream_with_priority(0)
                        .await
                        .map_err(|e| io::Error::other(format!("s6 bulk open_stream: {e:?}")))?;
                    let (mut rx, mut tx) = stream.into_inner();
                    tx.write_all(&[StreamHeader::BulkStream.encode(), 0x01])
                        .await
                        .map_err(|e| io::Error::other(format!("s6 bulk header: {e}")))?;
                    while sent - start < MAX_BULK_STREAM_BYTES
                        && !stop_c.load(std::sync::atomic::Ordering::Relaxed)
                    {
                        tx.write_all(&TX_BUF[..slice_len]).await?;
                        sent += slice_len as u64;
                        if let Some(mbps) = rate_mbps {
                            let target_secs = (sent as f64 * 8.0) / (mbps * 1_000_000.0);
                            let elapsed = t_start.elapsed().as_secs_f64();
                            if target_secs > elapsed {
                                tokio::time::sleep(Duration::from_secs_f64(target_secs - elapsed))
                                    .await;
                            }
                        }
                    }
                    tx.flush()
                        .await
                        .map_err(|e| io::Error::other(format!("s6 bulk flush: {e}")))?;
                    tx.shutdown().await?;
                    let mut ack = [0u8; 8];
                    rx.read_exact(&mut ack)
                        .await
                        .map_err(|e| io::Error::other(format!("s6 bulk ack read: {e}")))?;
                    if u64::from_be_bytes(ack) != sent - start {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "s6 bulk byte mismatch",
                        ));
                    }
                }
                Ok::<u64, io::Error>(sent)
            });
            tokio::time::sleep(Duration::from_millis(250)).await;
            let mut loaded_samples = Vec::new();
            let mut indexed_samples = Vec::new();
            let mut failed_pings = 0u64;
            let mut sample_idx = 0usize;
            let probe_start = Instant::now();
            let end = probe_start + Duration::from_secs(args.duration_secs);
            while Instant::now() < end {
                match probe_stream.probe(Duration::from_secs(3)).await {
                    Ok(rtt_ms) => {
                        loaded_samples.push(rtt_ms);
                        indexed_samples.push((sample_idx, rtt_ms));
                    }
                    Err(_) => {
                        failed_pings = failed_pings.saturating_add(1);
                    }
                }
                sample_idx += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let elapsed_secs = probe_start.elapsed().as_secs_f64().max(1e-6);
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            let sent = bulk.await.map_err(io::Error::other)??;
            indexed_samples.sort_by(|a, b| b.1.total_cmp(&a.1));
            let top5_samples: Vec<_> = indexed_samples
                .into_iter()
                .take(5)
                .map(|(i, ms)| serde_json::json!({"idx": i, "rtt_ms": ms}))
                .collect();
            let idle_p50 = percentile_ms(&mut idle_samples, 0.50)
                .ok_or_else(|| io::Error::other("s6-loaded produced zero idle RTT samples"))?;
            let loaded_p50 = percentile_ms(&mut loaded_samples, 0.50)
                .ok_or_else(|| io::Error::other("s6-loaded produced zero loaded RTT samples"))?;
            let loaded_p95 = percentile_ms(&mut loaded_samples, 0.95)
                .ok_or_else(|| io::Error::other("s6-loaded produced zero loaded RTT samples"))?;
            let loaded_p99 = percentile_ms(&mut loaded_samples, 0.99)
                .ok_or_else(|| io::Error::other("s6-loaded produced zero loaded RTT samples"))?;
            let after = session.stats_snapshot();
            serde_json::json!({
                "mode": "s6-loaded",
                "path": format!("{path_kind:?}"),
                "rate_cap_mbps": rate_mbps,
                "elapsed_secs": elapsed_secs,
                "probe_attempts": sample_idx,
                "samples": loaded_samples.len(),
                "failed_pings": failed_pings,
                "idle_p50_ms": idle_p50,
                "loaded_p50_ms": loaded_p50,
                "loaded_p95_ms": loaded_p95,
                "loaded_p99_ms": loaded_p99,
                "inflation_p95_ms": (loaded_p95 - idle_p50).max(0.0),
                "top5_samples": top5_samples,
                "bulk_bytes_sent": sent,
                "bulk_bytes_acked": sent,
                "wire_tx_bytes": after.udp_tx_bytes.saturating_sub(before.udp_tx_bytes),
                "wire_rx_bytes": after.udp_rx_bytes.saturating_sub(before.udp_rx_bytes),
                "lost_packets": after.lost_packets.saturating_sub(before.lost_packets),
            })
        }
        BenchMode::Failover => {
            if args.blackhole {
                let direct_deadline = Instant::now() + Duration::from_secs(20);
                loop {
                    if matches!(
                        mesh.session_and_path(&resolved_peer),
                        Some((_, ara_proto::ipc::PathKind::Direct))
                    ) {
                        break;
                    }
                    if Instant::now() >= direct_deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "blackhole failover requires initial Direct path",
                        ));
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                if let Some(rf) = args.ready_file.as_deref() {
                    write_ready_file(rf, "READY_DIRECT\n")?;
                }
                eprintln!("READY_DIRECT");
                let mut last_ok_inst = Instant::now();
                let mut outage_start: Option<Instant> = None;
                let wait_deadline = Instant::now() + Duration::from_secs(30);
                let recover_ms = loop {
                    if let Some(t0) = outage_start {
                        if t0.elapsed() > Duration::from_secs(20) {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "timed out recovering on UdpRelay after blackhole",
                            ));
                        }
                        if let Some((s2, ara_proto::ipc::PathKind::UdpRelay)) =
                            mesh.session_and_path(&resolved_peer)
                            && ping_bound_session(&s2, Duration::from_secs(2))
                                .await
                                .is_ok()
                        {
                            break t0.elapsed().as_secs_f64() * 1000.0;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    } else {
                        if Instant::now() >= wait_deadline {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "no blackhole outage detected within 30s",
                            ));
                        }
                        if let Some((s_cur, ara_proto::ipc::PathKind::Direct)) =
                            mesh.session_and_path(&resolved_peer)
                            && ping_bound_session(&s_cur, Duration::from_millis(400))
                                .await
                                .is_ok()
                        {
                            last_ok_inst = Instant::now();
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        } else {
                            outage_start = Some(last_ok_inst);
                        }
                    }
                };
                serde_json::json!({
                    "mode": "failover",
                    "blackhole": true,
                    "initial_path": "Direct",
                    "recovered_path": "UdpRelay",
                    "recover_ms": recover_ms,
                })
            } else {
                // Close active session and measure recovery time to re-establish a live bound session.
                let t0 = Instant::now();
                session.close(ErrorCode::Expired);
                let (_pid2, _sess2, new_path) =
                    wait_for_peer(&mesh, Some(resolved_peer), false, Duration::from_secs(10))
                        .await?;
                let recover_ms = t0.elapsed().as_secs_f64() * 1000.0;
                serde_json::json!({
                    "mode": "failover",
                    "failover_type": "session_close_reconnect",
                    "initial_path": format!("{path_kind:?}"),
                    "recovered_path": format!("{new_path:?}"),
                    "recover_ms": recover_ms,
                })
            }
        }
        BenchMode::File => {
            let src_path = args.source.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--source required for --mode file",
                )
            })?;
            let ctx = control
                .active_room_mesh_context()
                .ok_or_else(|| io::Error::other("no active room context"))?;
            // Wait up to 10s for room owner's auto-grant snapshot to propagate.
            let acl_deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let allowed = ctx
                    .verifier
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .authorize_file(
                        session.peer(),
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0),
                    )
                    .is_ok();
                if allowed {
                    break;
                }
                if Instant::now() >= acl_deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "timed out waiting for allow_files snapshot",
                    ));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let display_name = src_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("bench.bin")
                .to_owned();
            let t0 = Instant::now();
            let (source_id, size, sha256, chunk_hashes) = tokio::task::spawn_blocking({
                let p = src_path.clone();
                move || {
                    let mut f = std::fs::File::open(&p)
                        .map_err(|e| io::Error::other(format!("open source: {e}")))?;
                    let id = file_identity(&f)?;
                    let (sz, dg, ch) = prehash_file_and_chunks(&mut f)
                        .map_err(|e| io::Error::other(format!("prehash: {e:?}")))?;
                    Ok::<_, io::Error>((id, sz, dg, ch))
                }
            })
            .await
            .map_err(io::Error::other)??;
            let transfer_id = (std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(1)
                & 0x7fff_ffff_ffff_ffff)
                .max(1);
            let task_key = TransferTaskKey {
                network_id: ctx.network_id,
                sender: control.self_peer_id(),
                receiver: resolved_peer,
                transfer_id,
            };
            let budget = DeviceTransferBudget::new(BudgetConfig::default());
            let sender = MultistreamSender::new(
                budget,
                MultistreamConfig {
                    lanes: LanePreference {
                        requested: args.lanes,
                        require_exact: false,
                    },
                    ..Default::default()
                },
            )
            .with_expected_source_identity(source_id)
            .with_precomputed_chunk_hashes(chunk_hashes);
            let verifier_c = ctx.verifier.clone();
            let sess_auth = session.clone();
            let stats = sender
                .send_attempt(
                    &session,
                    MultistreamSource {
                        task_key,
                        attempt: 1,
                        offer: Offer {
                            display_name,
                            size,
                            sha256: Bytes::copy_from_slice(&sha256),
                        },
                        source_path: src_path,
                        allow_receipt_shortcut: false,
                        lane_pref: LanePreference {
                            requested: args.lanes,
                            require_exact: false,
                        },
                    },
                    move || {
                        verifier_c
                            .read()
                            .map_err(|_| ErrorCode::Forbidden)?
                            .authorize_file(
                                sess_auth.peer(),
                                std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0),
                            )
                    },
                    None,
                )
                .await
                .map_err(|e| io::Error::other(format!("file send failed: {e:?}")))?;
            let secs = t0.elapsed().as_secs_f64().max(1e-6);
            let after = session.stats_snapshot();
            serde_json::json!({
                "mode": "file",
                "path": format!("{path_kind:?}"),
                "lanes": args.lanes,
                "transfer_id": transfer_id,
                "bytes": stats.transferred,
                "reused": stats.reused,
                "elapsed_secs": secs,
                "mbps": (stats.transferred as f64 * 8.0) / (secs * 1_000_000.0),
                "sha256": hex::encode(sha256),
                "wire_tx_bytes": after.udp_tx_bytes.saturating_sub(before.udp_tx_bytes),
                "wire_rx_bytes": after.udp_rx_bytes.saturating_sub(before.udp_rx_bytes),
                "lost_packets": after.lost_packets.saturating_sub(before.lost_packets),
            })
        }
    };

    if args.json {
        println!("{}", serde_json::to_string(&result_json)?);
    } else {
        println!("{}", serde_json::to_string_pretty(&result_json)?);
    }
    xfer_task.abort();
    sync_task.abort();
    accept_task.abort();
    mesh.shutdown();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_bytes_exact_and_empty_percentile() {
        let parts = split_bytes_exact(1_048_579, 4);
        assert_eq!(parts, vec![262_145, 262_145, 262_145, 262_144]);
        assert_eq!(parts.iter().sum::<u64>(), 1_048_579);
        assert_eq!(percentile_ms(&mut [], 0.95), None);
    }
}
