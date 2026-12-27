use clap::{Args, Parser, Subcommand};
use ipnet::Ipv4Net;
use std::{io, net::SocketAddr, num::NonZeroU32, path::PathBuf, process::ExitCode};

#[cfg(any(target_os = "linux", windows))]
mod bench_cli;
#[cfg(any(target_os = "linux", windows))]
mod file_cli;
#[cfg(target_os = "linux")]
mod snapshot_service;
#[cfg(windows)]
mod snapshot_service_windows;

#[derive(Parser)]
#[command(version, about = "Ara client tools")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Read one C7 snapshot from the shared local daemon (or an explicitly pinned PID).
    #[cfg(target_os = "linux")]
    Snapshot {
        #[arg(long, value_parser = clap::value_parser!(i32).range(1..))]
        daemon_pid: Option<i32>,
        #[arg(long)]
        socket_path: Option<PathBuf>,
    },
    /// Read one C7 snapshot from the shared local Windows daemon (or an explicitly pinned PID).
    #[cfg(windows)]
    Snapshot {
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        daemon_pid: Option<u32>,
        #[arg(long)]
        pipe_name: Option<String>,
    },
    /// Serve only the real idle state to the trusted native parent over Linux C7.
    #[cfg(target_os = "linux")]
    SnapshotServe {
        #[arg(long, value_parser = clap::value_parser!(i32).range(3..))]
        supervisor_fd: i32,
    },
    /// Serve only the real idle state to the trusted native parent over Windows C7.
    #[cfg(windows)]
    SnapshotServe {
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        parent_pid: u32,
    },
    /// Inspect a private Linux TUN without changing the host network.
    Tun {
        #[command(subcommand)]
        command: TunCommand,
    },
    /// Run the per-user production C7 daemon (v1 + v2) with persisted stores.
    #[cfg(any(target_os = "linux", windows))]
    Daemon(DaemonArgs),
    /// Tailscale-style one-step connect: redeem passkey or join/create room.
    #[cfg(any(target_os = "linux", windows))]
    Up(UpArgs),
    /// Show live daemon status, room, virtual IPs, peers, and network path info.
    #[cfg(any(target_os = "linux", windows))]
    Status(StatusArgs),
    /// Limit selected executables to the active virtual network. Omit paths to disable.
    #[cfg(any(target_os = "linux", windows))]
    AppRoutes {
        #[command(flatten)]
        attach: DaemonAttachArgs,
        paths: Vec<String>,
    },
    /// List queued, active, and completed file transfers from the running daemon.
    #[cfg(any(target_os = "linux", windows))]
    Transfers(TransfersArgs),
    /// Measure real end-to-end RTT to a peer over the live QUIC mesh.
    #[cfg(any(target_os = "linux", windows))]
    Ping(PingArgs),
    /// Check control HTTPS, observed IP, reflexive UDP endpoint, and local LAN IPs.
    #[cfg(any(target_os = "linux", windows))]
    Netcheck(NetcheckArgs),
    /// Send a file to a peer through the running local daemon.
    #[cfg(any(target_os = "linux", windows))]
    Send(SendArgs),
    /// Headless C6 v2 multi-stream persistent file transfer over authenticated QUIC.
    #[cfg(any(target_os = "linux", windows))]
    File {
        #[command(subcommand)]
        command: Box<file_cli::FileCommand>,
    },
    /// Check or apply signed GitHub Releases self-updates for `ara-client`.
    #[cfg(any(target_os = "linux", windows))]
    Update {
        #[command(subcommand)]
        command: UpdateCommand,
    },
    /// Run headless live performance benchmarks over `PeerMesh` (`mem-stream`, `bidir`, `s6-loaded`, `rtt`, `failover`).
    #[cfg(any(target_os = "linux", windows))]
    Bench(bench_cli::BenchArgs),
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Args)]
struct DaemonAttachArgs {
    #[cfg(target_os = "linux")]
    #[arg(long, value_parser = clap::value_parser!(i32).range(1..))]
    daemon_pid: Option<i32>,
    #[cfg(target_os = "linux")]
    #[arg(long)]
    socket_path: Option<PathBuf>,
    #[cfg(windows)]
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    daemon_pid: Option<u32>,
    #[cfg(windows)]
    #[arg(long)]
    pipe_name: Option<String>,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Args)]
struct StatusArgs {
    #[command(flatten)]
    attach: DaemonAttachArgs,
    /// Reveal the plaintext room code (redacted by default).
    #[arg(long, conflicts_with = "redacted")]
    reveal: bool,
    /// Redact room name/code, truncate peer IDs, and omit IP/relay addresses for sharing.
    #[arg(long)]
    redacted: bool,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Args)]
struct TransfersArgs {
    /// Optional transfer ID filter.
    #[arg(long)]
    id: Option<u64>,
    #[command(flatten)]
    attach: DaemonAttachArgs,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Args)]
struct UpArgs {
    /// Single-line passkey string (`arakey1_...` or `arakey-auth-...`) or read from `ARA_AUTH_KEY`.
    #[arg(long, conflicts_with = "auth_key_stdin")]
    auth_key: Option<String>,
    /// Read single-line passkey (`arakey1_...`) from stdin without touching argv/env.
    #[arg(long)]
    auth_key_stdin: bool,
    #[arg(long)]
    control_url: Option<String>,
    #[arg(long)]
    authority_peer_id: Option<String>,
    #[arg(long)]
    room_code: Option<String>,
    #[arg(long, conflicts_with = "room_code")]
    create_room: Option<String>,
    #[arg(long)]
    state_dir: Option<PathBuf>,
    #[arg(long, default_value = "ara-client")]
    display_name: String,
    #[arg(long, default_value_t = 0)]
    listen_port: u16,
    #[arg(long)]
    relay_addr: Option<SocketAddr>,
    /// Optional paired `ara-tcp-bridge --paired` fallback endpoint.
    #[arg(long)]
    tcp_bridge_addr: Option<SocketAddr>,
    #[arg(long)]
    public_addr: Option<SocketAddr>,
    #[arg(long)]
    enable_tun: bool,
    #[arg(long)]
    force_relay: bool,
    /// Force fallback over the paired TCP 443 bridge instead of Direct/UDP relay.
    #[arg(long)]
    force_tcp_relay: bool,
    #[cfg(target_os = "linux")]
    #[arg(long, value_parser = clap::value_parser!(i32).range(1..))]
    daemon_pid: Option<i32>,
    #[cfg(target_os = "linux")]
    #[arg(long)]
    socket_path: Option<PathBuf>,
    #[cfg(windows)]
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    daemon_pid: Option<u32>,
    #[cfg(windows)]
    #[arg(long)]
    pipe_name: Option<String>,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Args)]
struct PingArgs {
    /// Target peer hex ID prefix or assigned virtual IP.
    target: String,
    #[command(flatten)]
    attach: DaemonAttachArgs,
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u32).range(1..=100))]
    count: u32,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Args)]
struct NetcheckArgs {
    #[arg(long)]
    control_url: Option<String>,
    #[arg(long)]
    authority_peer_id: Option<String>,
    #[arg(long)]
    relay_addr: Option<SocketAddr>,
    /// Redact observed, reflexive, LAN, relay, and local addresses for sharing.
    #[arg(long)]
    redacted: bool,
    #[cfg(target_os = "linux")]
    #[arg(long, value_parser = clap::value_parser!(i32).range(1..))]
    daemon_pid: Option<i32>,
    #[cfg(target_os = "linux")]
    #[arg(long)]
    socket_path: Option<PathBuf>,
    #[cfg(windows)]
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    daemon_pid: Option<u32>,
    #[cfg(windows)]
    #[arg(long)]
    pipe_name: Option<String>,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Args)]
struct SendArgs {
    /// Target peer hex ID prefix or assigned virtual IP.
    peer: String,
    /// Local file path to send.
    file: PathBuf,
    /// Wait until the transfer reaches a terminal state (exit 0 only on Complete).
    #[arg(long)]
    wait: bool,
    /// Maximum seconds to wait when `--wait` is set.
    #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=86_400))]
    timeout_secs: u64,
    #[command(flatten)]
    attach: DaemonAttachArgs,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Subcommand)]
enum UpdateCommand {
    Check {
        #[arg(long)]
        public_key_hex: Option<String>,
    },
    Apply {
        #[arg(long)]
        public_key_hex: Option<String>,
    },
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Args)]
struct DaemonArgs {
    #[arg(long)]
    state_dir: PathBuf,
    #[cfg(target_os = "linux")]
    #[arg(long)]
    socket_path: Option<PathBuf>,
    #[cfg(windows)]
    #[arg(long)]
    pipe_name: Option<String>,
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    allowed_client_pid: Option<u32>,
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    parent_pid: Option<u32>,
    #[arg(long)]
    signal_ready: bool,
    #[arg(long)]
    control_url: Option<String>,
    #[arg(long)]
    authority_peer_id: Option<String>,
    #[arg(long, default_value = "ara-client")]
    display_name: String,
    #[arg(long, default_value_t = 0)]
    listen_port: u16,
    /// Single-line passkey string (`arakey1_...` or `arakey-auth-...`) or read from `ARA_AUTH_KEY`.
    #[arg(long, conflicts_with = "auth_key_stdin")]
    auth_key: Option<String>,
    /// Read single-line passkey (`arakey1_...`) from stdin without touching argv/env.
    #[arg(long)]
    auth_key_stdin: bool,
    #[arg(long)]
    relay_addr: Option<SocketAddr>,
    /// Optional paired `ara-tcp-bridge --paired` fallback endpoint.
    #[arg(long)]
    tcp_bridge_addr: Option<SocketAddr>,
    #[arg(long)]
    public_addr: Option<SocketAddr>,
    #[arg(long)]
    enable_tun: bool,
    #[arg(long)]
    force_relay: bool,
    /// Force fallback over the paired TCP 443 bridge instead of Direct/UDP relay.
    #[arg(long)]
    force_tcp_relay: bool,
    #[arg(long)]
    auto_update: bool,
    #[arg(long, default_value_t = 3600)]
    update_check_interval_secs: u64,
}

#[derive(Subcommand)]
enum TunCommand {
    Observe(Observe),
}

#[derive(Args)]
struct Observe {
    #[arg(long)]
    address: Ipv4Net,
    #[arg(long, default_value = "1")]
    packets: NonZeroU32,
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=3600))]
    timeout_secs: u64,
    #[arg(long)]
    repair_lab_route: bool,
}

fn observe(args: Observe) -> io::Result<()> {
    if args.address.prefix_len() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a /0 TUN address is not allowed",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        use ara_client::native_tun::Event;
        use ara_platform::linux_route::LAB_ROUTE;
        use std::{io::Write, time::Duration};
        let mut out = io::stdout().lock();
        let result = ara_client::native_tun::observe(
            args.address,
            args.packets.get(),
            Duration::from_secs(args.timeout_secs),
            args.repair_lab_route,
            |event| {
                match event {
                    Event::Ready(generation) => {
                        writeln!(out, "tun_ready generation={}", generation.0)?
                    }
                    Event::LabRouteRestored(generation) => writeln!(
                        out,
                        "tun_route_restored generation={} route={LAB_ROUTE}",
                        generation.0
                    )?,
                }
                out.flush()
            },
        )?;
        writeln!(
            out,
            "packets={} bytes={} generation={}",
            result.packets, result.bytes, result.generation.0
        )?;
        out.flush()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "tun observe requires an isolated Linux network namespace",
        ))
    }
}

#[cfg(any(target_os = "linux", windows))]
fn parse_authority_arg(raw: Option<&str>) -> io::Result<Option<ara_proto::PeerId>> {
    raw.map(|hex_id| {
        ara_client::control_client::parse_hex_fixed::<32>(hex_id)
            .map(ara_proto::PeerId)
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid --authority-peer-id: {e}"),
                )
            })
    })
    .transpose()
}

#[cfg(target_os = "linux")]
fn snapshot(daemon_pid: Option<i32>, socket_path: Option<PathBuf>) -> io::Result<()> {
    snapshot_with_pid(daemon_pid, socket_path)
}

#[cfg(windows)]
fn snapshot(daemon_pid: Option<u32>, pipe_name: Option<String>) -> io::Result<()> {
    snapshot_with_pid(daemon_pid, pipe_name)
}

#[cfg(any(target_os = "linux", windows))]
fn snapshot_with_pid(
    #[cfg(target_os = "linux")] daemon_pid: Option<i32>,
    #[cfg(windows)] daemon_pid: Option<u32>,
    #[cfg(target_os = "linux")] socket_path: Option<PathBuf>,
    #[cfg(windows)] pipe_name: Option<String>,
) -> io::Result<()> {
    use std::io::Write;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    #[cfg(target_os = "linux")]
    let report = runtime.block_on(async {
        match (daemon_pid, socket_path) {
            (Some(pid), Some(p)) => {
                ara_client::ipc::SnapshotClient::pin_on_socket(pid, p)?
                    .snapshot()
                    .await
            }
            (Some(pid), None) => ara_client::ipc::get_snapshot(pid).await,
            (None, p) => {
                let mut stream = ara_client::ipc::connect_default_daemon_stream(p.as_deref())
                    .await?
                    .2;
                match c7_v1_call(
                    &mut stream,
                    fresh_cli_req_id()?,
                    ara_proto::ipc::Command::GetSnapshot(()),
                )
                .await?
                {
                    ara_proto::ipc::Body::Snapshot(s) => Ok(s),
                    other => Err(io::Error::other(format!("unexpected snapshot: {other:?}"))),
                }
            }
        }
    })?;
    #[cfg(windows)]
    let report = runtime.block_on(async {
        match (daemon_pid, pipe_name) {
            (Some(pid), Some(name)) => {
                ara_client::ipc::SnapshotClient::pin_on_pipe(pid, name)?
                    .snapshot()
                    .await
            }
            (Some(pid), None) => ara_client::ipc::get_snapshot(pid).await,
            (None, name) => {
                let mut stream = ara_client::ipc::connect_default_daemon_stream(name.as_deref())
                    .await?
                    .2;
                match c7_v1_call(
                    &mut stream,
                    fresh_cli_req_id()?,
                    ara_proto::ipc::Command::GetSnapshot(()),
                )
                .await?
                {
                    ara_proto::ipc::Body::Snapshot(s) => Ok(s),
                    other => Err(io::Error::other(format!("unexpected snapshot: {other:?}"))),
                }
            }
        }
    })?;
    writeln!(
        io::stdout().lock(),
        "sequence={} peers={} transfers={} tx_bytes_per_sec={} game_p99_ms={}",
        report.sequence,
        report.peers.len(),
        report.transfers.len(),
        report.tx_bytes_per_sec,
        report.game_p99_ms,
    )
}

#[cfg(any(target_os = "linux", windows))]
async fn connect_attach(
    attach: &DaemonAttachArgs,
) -> io::Result<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + use<>> {
    #[cfg(target_os = "linux")]
    let stream = match attach.daemon_pid {
        Some(pid) => {
            ara_client::ipc::connect_daemon_stream(attach.socket_path.as_deref(), pid)
                .await?
                .1
        }
        None => {
            ara_client::ipc::connect_default_daemon_stream(attach.socket_path.as_deref())
                .await?
                .2
        }
    };
    #[cfg(windows)]
    let stream = match attach.daemon_pid {
        Some(pid) => {
            ara_client::ipc::connect_daemon_stream(attach.pipe_name.as_deref(), pid)
                .await?
                .1
        }
        None => {
            ara_client::ipc::connect_default_daemon_stream(attach.pipe_name.as_deref())
                .await?
                .2
        }
    };
    Ok(stream)
}

#[cfg(any(target_os = "linux", windows))]
async fn c7_v1_call<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    req_id: u64,
    cmd: ara_proto::ipc::Command,
) -> io::Result<ara_proto::ipc::Body> {
    let frame = ara_client::ipc::encode_c7_request(req_id, cmd)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    ara_client::ipc::write_c7_frame(stream, &frame, ara_proto::ipc::MAX_REQUEST_LEN).await?;
    let (id, body) = ara_client::ipc::read_c7_response(stream).await?;
    if id != req_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mismatched C7 v1 response id",
        ));
    }
    Ok(body)
}

#[cfg(any(target_os = "linux", windows))]
async fn c7_v2_call<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    req_id: u64,
    cmd: ara_proto::ipc::v2::CommandV2,
) -> io::Result<ara_proto::ipc::v2::BodyV2> {
    let frame = ara_client::ipc::encode_c7_v2_request(req_id, cmd)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    ara_client::ipc::write_c7_frame(stream, &frame, ara_proto::ipc::MAX_REQUEST_LEN).await?;
    let (id, body) = ara_client::ipc::read_c7_v2_response(stream).await?;
    if id != req_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mismatched C7 v2 response id",
        ));
    }
    Ok(body)
}

#[cfg(any(target_os = "linux", windows))]
fn resolve_peer_id(
    target: &str,
    snap: &ara_proto::ipc::Snapshot,
    ident: &ara_proto::ipc::v2::IdentityInfo,
) -> io::Result<[u8; 32]> {
    let t = target.trim().to_ascii_lowercase();
    if t.is_empty() || t.chars().any(char::is_whitespace) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid peer selector: {target:?}"),
        ));
    }
    for pm in &ident.peer_meta {
        if let Some(vip) = pm.virtual_ip.as_deref()
            && vip.eq_ignore_ascii_case(&t)
            && let Ok(arr) = <[u8; 32]>::try_from(pm.peer_id.as_ref())
        {
            return Ok(arr);
        }
    }
    let mut matches: Vec<[u8; 32]> = Vec::new();
    for p in &snap.peers {
        let Ok(arr) = <[u8; 32]>::try_from(p.peer_id.as_ref()) else {
            continue;
        };
        let hex_id = hex::encode(arr);
        if hex_id == t {
            return Ok(arr);
        }
        if hex_id.starts_with(&t) && !matches.contains(&arr) {
            matches.push(arr);
        }
    }
    match matches.as_slice() {
        [] => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("peer not found: {target}"),
        )),
        [only] => Ok(*only),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "ambiguous peer prefix {target:?} matched {} peers",
                matches.len()
            ),
        )),
    }
}

#[cfg(any(target_os = "linux", windows))]
fn read_auth_key_input(
    auth_key: Option<String>,
    auth_key_stdin: bool,
) -> io::Result<Option<String>> {
    let argv_auth_key = auth_key.is_some();
    let env_auth_key = if !auth_key_stdin && !argv_auth_key {
        std::env::var("ARA_AUTH_KEY")
            .ok()
            .filter(|v| !v.trim().is_empty())
    } else {
        None
    };
    if auth_key_stdin {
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
        return Ok(Some(s));
    }
    if let Some(k) = auth_key.or_else(|| env_auth_key.clone()) {
        if argv_auth_key {
            eprintln!(
                "warning: --auth-key exposes the passkey in process arguments; prefer --auth-key-stdin"
            );
        } else if env_auth_key.is_some() {
            eprintln!(
                "warning: ARA_AUTH_KEY exposes the passkey in environment variables; prefer --auth-key-stdin"
            );
        }
        return Ok(Some(k));
    }
    Ok(None)
}

#[cfg(any(target_os = "linux", windows))]
fn parse_auth_key_token(
    raw: Option<String>,
    url: Option<&str>,
    pin: Option<&str>,
) -> io::Result<Option<ara_proto::passkey::PasskeyToken>> {
    raw.map(|value| {
        let value = zeroize::Zeroizing::new(value);
        ara_client::control_client::parse_enrollment_input(&value,url,pin)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput,
                format!("invalid passkey ({err}); arakey-auth- requires --control-url and --authority-peer-id")))
    }).transpose()
}

#[cfg(any(target_os = "linux", windows))]
fn run_up(args: UpArgs) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    let auth_key = parse_auth_key_token(
        read_auth_key_input(args.auth_key, args.auth_key_stdin)?,
        args.control_url.as_deref(),
        args.authority_peer_id.as_deref(),
    )?;
    let try_shared_attach = args.daemon_pid.is_none()
        && args.control_url.is_none()
        && args.state_dir.is_none()
        && (args.room_code.is_some() || args.create_room.is_some());
    if args.daemon_pid.is_some() || try_shared_attach {
        let attach = DaemonAttachArgs {
            daemon_pid: args.daemon_pid,
            #[cfg(target_os = "linux")]
            socket_path: args.socket_path.clone(),
            #[cfg(windows)]
            pipe_name: args.pipe_name.clone(),
        };
        let attach_res = runtime.block_on(async {
            let mut stream = connect_attach(&attach).await?;
            let mut req_id = fresh_cli_req_id()?;
            if let Some(token) = auth_key.as_ref() {
                let key = token.encode_token().map_err(io::Error::other)?;
                let body = c7_v2_call(
                    &mut stream,
                    req_id,
                    ara_proto::ipc::v2::CommandV2::RedeemPasskey(key),
                )
                .await?;
                req_id += 1;
                if let ara_proto::ipc::v2::BodyV2::Error(code) = body {
                    return Err(io::Error::other(format!("RedeemPasskey failed: {code}")));
                }
            }
            if let Some(name) = args.create_room.clone() {
                let body = c7_v1_call(
                    &mut stream,
                    req_id,
                    ara_proto::ipc::Command::CreateRoom(name),
                )
                .await?;
                match body {
                    ara_proto::ipc::Body::RoomCode(code) => println!("room_code={code}"),
                    ara_proto::ipc::Body::Error(code) => {
                        return Err(io::Error::other(format!("CreateRoom failed: {code}")));
                    }
                    _ => {}
                }
            } else if let Some(code) = args.room_code.clone() {
                let body = c7_v1_call(&mut stream, req_id, ara_proto::ipc::Command::JoinRoom(code))
                    .await?;
                if let ara_proto::ipc::Body::Error(code) = body {
                    return Err(io::Error::other(format!("JoinRoom failed: {code}")));
                }
            }
            println!("connected");
            Ok(())
        });
        match attach_res {
            Ok(()) => {
                return Ok(());
            }
            Err(e) if try_shared_attach && e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e);
            }
        }
    }
    let state_dir = args.state_dir.unwrap_or_else(|| {
        #[cfg(windows)]
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local).join("Ara").join("state");
        }
        #[cfg(unix)]
        {
            if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
                return PathBuf::from(xdg).join("ara");
            }
            if let Some(home) = std::env::var_os("HOME") {
                return PathBuf::from(home).join(".local").join("state").join("ara");
            }
        }
        std::env::temp_dir().join("ara-client-state")
    });
    let authority_peer_id = parse_authority_arg(args.authority_peer_id.as_deref())?;
    ara_client::daemon::run(ara_client::daemon::DaemonConfig {
        state_dir,
        #[cfg(target_os = "linux")]
        ipc_endpoint: args.socket_path.map_or(
            ara_client::daemon::IpcEndpoint::DefaultUser,
            ara_client::daemon::IpcEndpoint::UnixSocket,
        ),
        #[cfg(windows)]
        ipc_endpoint: args.pipe_name.map_or(
            ara_client::daemon::IpcEndpoint::DefaultUser,
            ara_client::daemon::IpcEndpoint::NamedPipe,
        ),
        allowed_client_pid: None,
        parent_pid: None,
        signal_ready: false,
        control_url: args.control_url,
        authority_peer_id,
        display_name: args.display_name,
        listen_port: args.listen_port,
        auth_key,
        relay_addr: args.relay_addr,
        tcp_bridge_addr: args.tcp_bridge_addr,
        public_addr: args.public_addr,
        enable_tun: args.enable_tun,
        force_relay: args.force_relay,
        force_tcp_relay: args.force_tcp_relay,
        initial_create_room: args.create_room,
        initial_join_room_code: args.room_code,
        auto_update: false,
        update_check_interval_secs: 0,
    })
}

#[cfg(any(target_os = "linux", windows))]
fn fresh_cli_req_id() -> io::Result<u64> {
    let mut b = [0u8; 8];
    ara_identity::fill_secure_random(&mut b)
        .map_err(|_| io::Error::other("OS secure random failed"))?;
    // Reserve low byte for sequential calls within one CLI invocation without colliding across processes.
    Ok((u64::from_be_bytes(b) & 0x7fff_ffff_ffff_ff00).max(0x1000))
}

#[cfg(any(target_os = "linux", windows))]
fn format_transfer_json(t: &ara_proto::ipc::TransferStatus, redacted: bool) -> serde_json::Value {
    let mut peer_hex = hex::encode(&t.peer_id);
    if redacted && peer_hex.len() > 8 {
        peer_hex.truncate(8);
    }
    let state = ara_proto::ipc::TransferState::try_from(t.state)
        .unwrap_or(ara_proto::ipc::TransferState::Offered);
    if redacted {
        return serde_json::json!({"transfer_id": t.transfer_id, "peer_id": peer_hex, "incoming":t.incoming, "state": format!("{state:?}")});
    }
    serde_json::json!({
        "transfer_id": t.transfer_id,
        "peer_id": peer_hex,
        "display_name": t.display_name,
        "size": t.size,
        "persisted": t.persisted,
        "bytes_per_sec": t.bytes_per_sec,
        "incoming": t.incoming,
        "state": format!("{state:?}"),
    })
}

#[cfg(any(target_os = "linux", windows))]
fn run_status(args: StatusArgs) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(async move {
        let mut stream = connect_attach(&args.attach).await?;
        let base = fresh_cli_req_id()?;
        let snap = match c7_v1_call(&mut stream, base, ara_proto::ipc::Command::GetSnapshot(())).await?
        {
            ara_proto::ipc::Body::Snapshot(s) => s,
            other => return Err(io::Error::other(format!("unexpected snapshot: {other:?}"))),
        };
        let ident = match c7_v2_call(
            &mut stream,
            base + 1,
            ara_proto::ipc::v2::CommandV2::GetIdentityInfo(()),
        )
        .await?
        {
            ara_proto::ipc::v2::BodyV2::IdentityInfo(i) => i,
            _ => ara_proto::ipc::v2::IdentityInfo::default(),
        };
        let net = match c7_v2_call(
            &mut stream,
            base + 2,
            ara_proto::ipc::v2::CommandV2::GetNetStatus(()),
        )
        .await?
        {
            ara_proto::ipc::v2::BodyV2::NetStatus(n) => Some(n),
            _ => None,
        };
        let peers: Vec<serde_json::Value> = snap
            .peers
            .iter()
            .map(|p| {
                let meta = ident.peer_meta.iter().find(|m| m.peer_id == p.peer_id);
                let mut peer_hex = hex::encode(&p.peer_id);
                if args.redacted && peer_hex.len() > 8 {
                    peer_hex.truncate(8);
                }
                let mut obj = serde_json::json!({
                    "peer_id": peer_hex,
                    "allow_files": meta.is_some_and(|m| m.allow_files),
                    "path": format!("{:?}", ara_proto::ipc::PathKind::try_from(p.path).unwrap_or(ara_proto::ipc::PathKind::Offline)),
                    "rtt_ms": p.rtt_ms,
                });
                if !args.redacted {
                    obj["virtual_ip"] =
                        serde_json::json!(meta.and_then(|m| m.virtual_ip.as_deref()));
                }
                obj
            })
            .collect();
        let transfers: Vec<serde_json::Value> = snap
            .transfers
            .iter()
            .map(|t| format_transfer_json(t, args.redacted))
            .collect();
        let mut local_hex = hex::encode(&ident.local_peer_id);
        if args.redacted && local_hex.len() > 8 {
            local_hex.truncate(8);
        }
        let room_code = if args.reveal {
            ident.room_code
        } else {
            ident.room_code.map(|_| "[redacted]".to_owned())
        };
        let room_name = if args.redacted {
            snap.room_name.map(|_| "[redacted]".to_owned())
        } else {
            snap.room_name
        };
        let net_json = net.map(|n| {
            let mut obj = serde_json::json!({
                "tun_active": n.tun_active,
                "tun_status": n.tun_status,
                "relay_connected": n.relay_connected,
                "relay_configured":n.relay_configured,
                "relay_probe_ok":n.relay_probe_ok,
                "relay_lease_active":n.relay_lease_active,
                "active_path":n.active_path_summary,
            });
            if !args.redacted {
                obj["relay_addr"] = serde_json::json!(n.relay_addr);
                obj["public_addr"] = serde_json::json!(n.public_addr);
                obj["local_addrs"] = serde_json::json!(n.local_addrs);
            }
            obj
        });
        let mut out = serde_json::json!({
            "local_peer_id": local_hex,
            "room_name": room_name,
            "room_code": room_code,
            "peers": peers,
            "transfers": snap.transfers.len(),
            "transfer_list": transfers,
            "net": net_json,
        });
        if !args.redacted {
            out["local_virtual_ip"] = serde_json::json!(ident.local_virtual_ip);
        }
        println!("{}", serde_json::to_string_pretty(&out)?);
        Ok(())
    })
}

#[cfg(any(target_os = "linux", windows))]
fn run_transfers(args: TransfersArgs) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(async move {
        let mut stream = connect_attach(&args.attach).await?;
        let snap = match c7_v1_call(
            &mut stream,
            fresh_cli_req_id()?,
            ara_proto::ipc::Command::GetSnapshot(()),
        )
        .await?
        {
            ara_proto::ipc::Body::Snapshot(s) => s,
            other => return Err(io::Error::other(format!("unexpected snapshot: {other:?}"))),
        };
        let list: Vec<serde_json::Value> = snap
            .transfers
            .iter()
            .filter(|t| args.id.is_none_or(|id| t.transfer_id == id))
            .map(|t| format_transfer_json(t, false))
            .collect();
        if let Some(id) = args.id
            && list.is_empty()
        {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("transfer not found: {id}"),
            ));
        }
        println!("{}", serde_json::to_string_pretty(&list)?);
        Ok(())
    })
}

#[cfg(any(target_os = "linux", windows))]
fn run_ping(args: PingArgs) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(async move {
        let mut stream = connect_attach(&args.attach).await?;
        let base = fresh_cli_req_id()?;
        let snap =
            match c7_v1_call(&mut stream, base, ara_proto::ipc::Command::GetSnapshot(())).await? {
                ara_proto::ipc::Body::Snapshot(s) => s,
                other => return Err(io::Error::other(format!("unexpected snapshot: {other:?}"))),
            };
        let ident = match c7_v2_call(
            &mut stream,
            base + 1,
            ara_proto::ipc::v2::CommandV2::GetIdentityInfo(()),
        )
        .await?
        {
            ara_proto::ipc::v2::BodyV2::IdentityInfo(i) => i,
            _ => ara_proto::ipc::v2::IdentityInfo::default(),
        };
        let target = resolve_peer_id(&args.target, &snap, &ident)?;
        for seq in 1..=args.count {
            let body = c7_v2_call(
                &mut stream,
                base + 1 + u64::from(seq),
                ara_proto::ipc::v2::CommandV2::PingPeer(bytes::Bytes::copy_from_slice(&target)),
            )
            .await?;
            match body {
                ara_proto::ipc::v2::BodyV2::PingResult(r) => {
                    let path = ara_proto::ipc::PathKind::try_from(r.path)
                        .unwrap_or(ara_proto::ipc::PathKind::Offline);
                    println!(
                        "pong seq={seq} peer={} path={path:?} rtt_ms={}",
                        &hex::encode(target)[..8],
                        r.rtt_ms
                    );
                }
                ara_proto::ipc::v2::BodyV2::Error(code) => {
                    return Err(io::Error::other(format!("ping failed: code={code}")));
                }
                other => {
                    return Err(io::Error::other(format!(
                        "unexpected ping reply: {other:?}"
                    )));
                }
            }
        }
        Ok(())
    })
}

#[cfg(any(target_os = "linux", windows))]
fn run_netcheck(args: NetcheckArgs) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    let pin = parse_authority_arg(args.authority_peer_id.as_deref())?;
    runtime.block_on(async move {
        let mut report = serde_json::json!({});
        if !args.redacted {
            report["lan_ips"] = serde_json::json!(
                ara_client::relay_socket::discover_local_lan_ips()
                    .into_iter()
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>()
            );
        }
        if let Some(url) = args.control_url.as_deref() {
            let ep = ara_client::control_client::ControlEndpoint::parse(url)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let nc = ara_client::control_client::ControlBridge::netcheck_control(&ep, pin)
                .await
                .map_err(|e| io::Error::other(format!("control netcheck failed: {e}")))?;
            let mut ctl = serde_json::json!({
                "region": nc.region,
                "authority_peer_id": if args.redacted && nc.authority_peer_id.len() > 8 {
                    nc.authority_peer_id[..8].to_owned()
                } else {
                    nc.authority_peer_id
                },
                "public_https": nc.public_https,
            });
            if !args.redacted {
                ctl["observed_ip"] = serde_json::json!(nc.observed_ip);
                ctl["relay_udp_endpoint"] = serde_json::json!(nc.relay_udp_endpoint);
            }
            report["control"] = ctl;
        }
        if let Some(relay_addr) = args.relay_addr {
            let udp = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
            let mut req = [0u8; 40];
            req[..8].copy_from_slice(b"ARACTRL1");
            req[8] = 0x03;
            req[9..17].copy_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
            udp.send_to(&req, relay_addr).await?;
            let mut buf = [0u8; 128];
            let res =
                tokio::time::timeout(std::time::Duration::from_secs(2), udp.recv_from(&mut buf))
                    .await;
            if let Ok(Ok((36, _))) = res
                && &buf[..8] == b"ARACTRL1"
                && buf[8] == 0x83
            {
                let ip = match buf[17] {
                    4 => std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                        <[u8; 4]>::try_from(&buf[18..22]).unwrap(),
                    )),
                    _ => std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                        <[u8; 16]>::try_from(&buf[18..34]).unwrap(),
                    )),
                };
                let port = u16::from_be_bytes(buf[34..36].try_into().unwrap());
                if args.redacted {
                    report["relay_reflexive"] = serde_json::json!("[redacted]");
                } else {
                    report["relay_reflexive"] = serde_json::json!(format!("{ip}:{port}"));
                }
            }
        }
        let attach = DaemonAttachArgs {
            daemon_pid: args.daemon_pid,
            #[cfg(target_os = "linux")]
            socket_path: args.socket_path,
            #[cfg(windows)]
            pipe_name: args.pipe_name,
        };
        match connect_attach(&attach).await {
            Ok(mut stream) => {
                if let ara_proto::ipc::v2::BodyV2::NetStatus(n) = c7_v2_call(
                    &mut stream,
                    fresh_cli_req_id()?,
                    ara_proto::ipc::v2::CommandV2::GetNetStatus(()),
                )
                .await?
                {
                    let mut d = serde_json::json!({
                            "tun_active": n.tun_active,
                            "tun_status": n.tun_status,
                            "relay_connected": n.relay_connected,
                    "relay_configured":n.relay_configured,
                    "relay_probe_ok":n.relay_probe_ok,
                    "relay_lease_active":n.relay_lease_active,
                    "active_path":n.active_path_summary,
                        });
                    if !args.redacted {
                        d["relay_addr"] = serde_json::json!(n.relay_addr);
                        d["public_addr"] = serde_json::json!(n.public_addr);
                        d["local_addrs"] = serde_json::json!(n.local_addrs);
                    }
                    report["daemon"] = d;
                }
            }
            Err(e) if args.daemon_pid.is_none() && e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        println!("{}", serde_json::to_string_pretty(&report)?);
        Ok(())
    })
}

#[cfg(any(target_os = "linux", windows))]
fn run_send(args: SendArgs) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    let abs = std::fs::canonicalize(&args.file)?;
    runtime.block_on(async move {
        let mut stream = connect_attach(&args.attach).await?;
        let base = fresh_cli_req_id()?;
        let snap =
            match c7_v1_call(&mut stream, base, ara_proto::ipc::Command::GetSnapshot(())).await? {
                ara_proto::ipc::Body::Snapshot(s) => s,
                other => return Err(io::Error::other(format!("unexpected snapshot: {other:?}"))),
            };
        let ident = match c7_v2_call(
            &mut stream,
            base + 1,
            ara_proto::ipc::v2::CommandV2::GetIdentityInfo(()),
        )
        .await?
        {
            ara_proto::ipc::v2::BodyV2::IdentityInfo(i) => i,
            _ => ara_proto::ipc::v2::IdentityInfo::default(),
        };
        let target = resolve_peer_id(&args.peer, &snap, &ident)?;
        let token = match c7_v2_call(
            &mut stream,
            base + 2,
            ara_proto::ipc::v2::CommandV2::IssueFileGrant(ara_proto::ipc::v2::IssueFileGrant {
                purpose: ara_proto::ipc::v2::GrantPurpose::SendSource as i32,
                path: abs.to_string_lossy().into_owned(),
            }),
        )
        .await?
        {
            ara_proto::ipc::v2::BodyV2::FileGrant(t) => t,
            other => {
                return Err(io::Error::other(format!(
                    "IssueFileGrant failed: {other:?}"
                )));
            }
        };
        let tid = match c7_v1_call(
            &mut stream,
            base + 3,
            ara_proto::ipc::Command::SendFile(ara_proto::ipc::SendFile {
                peer_id: bytes::Bytes::copy_from_slice(&target),
                source_grant: token,
            }),
        )
        .await?
        {
            ara_proto::ipc::Body::TransferId(tid) => tid,
            other => return Err(io::Error::other(format!("SendFile failed: {other:?}"))),
        };
        if !args.wait {
            println!("transfer_id={tid} state=Queued");
            return Ok(());
        }
        let deadline =
            tokio::time::Instant::now() + std::time::Duration::from_secs(args.timeout_secs);
        let mut req_id = base + 4;
        loop {
            let snap = match c7_v1_call(
                &mut stream,
                req_id,
                ara_proto::ipc::Command::GetSnapshot(()),
            )
            .await?
            {
                ara_proto::ipc::Body::Snapshot(s) => s,
                other => return Err(io::Error::other(format!("unexpected snapshot: {other:?}"))),
            };
            req_id += 1;
            let Some(t) = snap.transfers.iter().find(|t| t.transfer_id == tid) else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("transfer {tid} disappeared before completion"),
                ));
            };
            match ara_proto::ipc::TransferState::try_from(t.state) {
                Ok(ara_proto::ipc::TransferState::Complete) => {
                    println!("transfer_id={tid} state=Complete persisted={}", t.persisted);
                    return Ok(());
                }
                Ok(
                    state @ (ara_proto::ipc::TransferState::Expired
                    | ara_proto::ipc::TransferState::Declined),
                ) => {
                    return Err(io::Error::other(format!(
                        "transfer_id={tid} state={state:?}"
                    )));
                }
                Ok(ara_proto::ipc::TransferState::Failed) => {
                    return Err(io::Error::other(format!("transfer_id={tid} state=Failed")));
                }
                Ok(ara_proto::ipc::TransferState::Cancelled) => {
                    return Err(io::Error::other(format!(
                        "transfer_id={tid} state=Cancelled"
                    )));
                }
                _ => {}
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("timed out waiting for transfer {tid}"),
                ));
            }
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }
    })
}

#[cfg(any(target_os = "linux", windows))]
fn run_update(command: UpdateCommand) -> io::Result<()> {
    use ara_proto::version::{Component, SemVer};
    use ara_update::{
        ApplyOutcome, UpdateCheckResult, UpdateConfig, check_and_apply, check_update,
        resolve_pinned_public_key,
    };
    let current_version = SemVer::parse(env!("CARGO_PKG_VERSION"))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    match command {
        UpdateCommand::Check { public_key_hex } => {
            let public_key = resolve_pinned_public_key(public_key_hex.as_deref())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let cfg =
                UpdateConfig::for_production(Component::Client, current_version, public_key, None);
            let res = runtime
                .block_on(check_update(&cfg))
                .map_err(|e| io::Error::other(e.to_string()))?;
            let payload = match res {
                UpdateCheckResult::UpToDate { current, latest } => serde_json::json!({
                    "status": "up_to_date",
                    "component": "client",
                    "current": current.to_string(),
                    "latest": latest.to_string(),
                }),
                UpdateCheckResult::UpdateAvailable {
                    current,
                    latest,
                    manifest,
                    ..
                } => serde_json::json!({
                    "status": "update_available",
                    "component": "client",
                    "current": current.to_string(),
                    "latest": latest.to_string(),
                    "notes": manifest.notes,
                }),
                UpdateCheckResult::Incompatible {
                    current,
                    latest,
                    reason,
                } => serde_json::json!({
                    "status": "incompatible",
                    "component": "client",
                    "current": current.to_string(),
                    "latest": latest.to_string(),
                    "reason": reason,
                }),
            };
            println!("{payload}");
            Ok(())
        }
        UpdateCommand::Apply { public_key_hex } => {
            let public_key = resolve_pinned_public_key(public_key_hex.as_deref())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let cfg =
                UpdateConfig::for_production(Component::Client, current_version, public_key, None);
            let exe = std::env::current_exe()?;
            let res = runtime
                .block_on(check_and_apply(&cfg, &exe))
                .map_err(|e| io::Error::other(e.to_string()))?;
            match res {
                ApplyOutcome::UpToDate { current, latest } => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "up_to_date",
                            "component": "client",
                            "current": current.to_string(),
                            "latest": latest.to_string(),
                        })
                    );
                    Ok(())
                }
                ApplyOutcome::Incompatible {
                    current,
                    latest,
                    reason,
                } => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("update {current} -> {latest} incompatible: {reason}"),
                )),
                ApplyOutcome::Updated {
                    from,
                    to,
                    backup_path,
                } => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "updated",
                            "component": "client",
                            "from": from.to_string(),
                            "to": to.to_string(),
                            "backup_path": backup_path.display().to_string(),
                        })
                    );
                    Ok(())
                }
            }
        }
    }
}

fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();
    let result = match Cli::parse().command {
        #[cfg(target_os = "linux")]
        Command::Snapshot {
            daemon_pid,
            socket_path,
        } => snapshot(daemon_pid, socket_path),
        #[cfg(windows)]
        Command::Snapshot {
            daemon_pid,
            pipe_name,
        } => snapshot(daemon_pid, pipe_name),
        #[cfg(target_os = "linux")]
        Command::SnapshotServe { supervisor_fd } => snapshot_service::run(supervisor_fd),
        #[cfg(windows)]
        Command::SnapshotServe { parent_pid } => snapshot_service_windows::run(parent_pid),
        Command::Tun {
            command: TunCommand::Observe(args),
        } => observe(args),
        #[cfg(any(target_os = "linux", windows))]
        Command::Daemon(args) => read_auth_key_input(args.auth_key, args.auth_key_stdin)
            .and_then(|raw| {
                parse_auth_key_token(
                    raw,
                    args.control_url.as_deref(),
                    args.authority_peer_id.as_deref(),
                )
            })
            .and_then(|auth_key| {
                parse_authority_arg(args.authority_peer_id.as_deref()).and_then(
                    |authority_peer_id| {
                        ara_client::daemon::run(ara_client::daemon::DaemonConfig {
                            state_dir: args.state_dir,
                            #[cfg(target_os = "linux")]
                            ipc_endpoint: args.socket_path.map_or(
                                ara_client::daemon::IpcEndpoint::DefaultUser,
                                ara_client::daemon::IpcEndpoint::UnixSocket,
                            ),
                            #[cfg(windows)]
                            ipc_endpoint: args.pipe_name.map_or(
                                ara_client::daemon::IpcEndpoint::DefaultUser,
                                ara_client::daemon::IpcEndpoint::NamedPipe,
                            ),
                            allowed_client_pid: args.allowed_client_pid,
                            parent_pid: args.parent_pid,
                            signal_ready: args.signal_ready,
                            control_url: args.control_url,
                            authority_peer_id,
                            display_name: args.display_name,
                            listen_port: args.listen_port,
                            auth_key,
                            relay_addr: args.relay_addr,
                            tcp_bridge_addr: args.tcp_bridge_addr,
                            public_addr: args.public_addr,
                            enable_tun: args.enable_tun,
                            force_relay: args.force_relay,
                            force_tcp_relay: args.force_tcp_relay,
                            initial_create_room: None,
                            initial_join_room_code: None,
                            auto_update: args.auto_update,
                            update_check_interval_secs: args.update_check_interval_secs,
                        })
                    },
                )
            }),
        #[cfg(any(target_os = "linux", windows))]
        Command::Up(args) => run_up(args),
        #[cfg(any(target_os = "linux", windows))]
        Command::Status(args) => run_status(args),
        #[cfg(any(target_os = "linux", windows))]
        Command::AppRoutes { attach, paths } => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .and_then(|runtime| {
                runtime.block_on(async move {
                    use ara_proto::ipc::v2::{BodyV2, CommandV2, SetAppRoutes};
                    let enabled = !paths.is_empty();
                    let mut stream = connect_attach(&attach).await?;
                    match c7_v2_call(
                        &mut stream,
                        fresh_cli_req_id()?,
                        CommandV2::SetAppRoutes(SetAppRoutes {
                            enabled,
                            app_paths: paths,
                        }),
                    )
                    .await?
                    {
                        BodyV2::AppRouteStatus(s) if s.active == enabled => {
                            println!("{}", s.detail);
                            Ok(())
                        }
                        BodyV2::AppRouteStatus(s) => Err(io::Error::other(s.detail)),
                        BodyV2::Error(e) => {
                            Err(io::Error::other(format!("app routing failed: {e}")))
                        }
                        _ => Err(io::Error::other("unexpected app routing reply")),
                    }
                })
            }),
        #[cfg(any(target_os = "linux", windows))]
        Command::Transfers(args) => run_transfers(args),
        #[cfg(any(target_os = "linux", windows))]
        Command::Ping(args) => run_ping(args),
        #[cfg(any(target_os = "linux", windows))]
        Command::Netcheck(args) => run_netcheck(args),
        #[cfg(any(target_os = "linux", windows))]
        Command::Send(args) => run_send(args),
        #[cfg(any(target_os = "linux", windows))]
        Command::File { command } => file_cli::run(*command),
        #[cfg(any(target_os = "linux", windows))]
        Command::Update { command } => run_update(command),
        #[cfg(any(target_os = "linux", windows))]
        Command::Bench(args) => bench_cli::run(args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ara-client: {:?}: {e}", e.kind());
            ExitCode::FAILURE
        }
    }
}

#[cfg(all(test, any(target_os = "linux", windows)))]
mod tests {
    use super::*;
    use ara_proto::ipc::{
        PeerStatus, Snapshot,
        v2::{IdentityInfo, PeerMeta},
    };
    use bytes::Bytes;

    #[test]
    fn resolve_peer_id_validates_blank_exact_prefix_and_ambiguity() {
        let p1 = [0xaa; 32];
        let mut p2 = [0xaa; 32];
        p2[31] = 0xab;
        let snap = Snapshot {
            peers: vec![
                PeerStatus {
                    peer_id: Bytes::copy_from_slice(&p1),
                    ..Default::default()
                },
                PeerStatus {
                    peer_id: Bytes::copy_from_slice(&p2),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let ident = IdentityInfo {
            peer_meta: vec![PeerMeta {
                peer_id: Bytes::copy_from_slice(&p1),
                virtual_ip: Some("100.64.0.10".to_owned()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(
            resolve_peer_id("", &snap, &ident).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            resolve_peer_id("  \t ", &snap, &ident).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(resolve_peer_id("100.64.0.10", &snap, &ident).unwrap(), p1);
        assert_eq!(
            resolve_peer_id(&hex::encode(p2), &snap, &ident).unwrap(),
            p2
        );
        assert_eq!(
            resolve_peer_id(&hex::encode(p2)[..63], &snap, &ident)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        let p3_hex = format!("{}ab", &hex::encode(p1)[..62]);
        assert_eq!(resolve_peer_id(&p3_hex, &snap, &ident).unwrap(), p2);
        assert_eq!(
            resolve_peer_id("deadbeef", &snap, &ident)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn auth_key_cli_accepts_inline_and_stdin_and_rejects_file_flags() {
        for sub in [
            vec!["ara-client", "up", "--auth-key-file", "k.key"],
            vec!["ara-client", "up", "--delete-auth-key-file"],
            vec![
                "ara-client",
                "daemon",
                "--state-dir",
                "s",
                "--auth-key-file",
                "k.key",
            ],
            vec![
                "ara-client",
                "daemon",
                "--state-dir",
                "s",
                "--delete-auth-key-file",
            ],
            vec![
                "ara-client",
                "bench",
                "--control-url",
                "http://127.0.0.1:8080",
                "--state-dir",
                "s",
                "--auth-key-file",
                "k.key",
            ],
            vec![
                "ara-client",
                "up",
                "--auth-key",
                "arakey1_abc",
                "--auth-key-stdin",
            ],
        ] {
            assert!(
                Cli::try_parse_from(&sub).is_err(),
                "expected error: {sub:?}"
            );
        }
        assert!(Cli::try_parse_from(["ara-client", "up", "--auth-key", "arakey1_abc"]).is_ok());
        assert!(Cli::try_parse_from(["ara-client", "up", "--auth-key-stdin"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "ara-client",
                "daemon",
                "--state-dir",
                "s",
                "--auth-key-stdin"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "ara-client",
                "bench",
                "--control-url",
                "http://127.0.0.1:8080",
                "--state-dir",
                "s",
                "--auth-key-stdin"
            ])
            .is_ok()
        );
    }
}
