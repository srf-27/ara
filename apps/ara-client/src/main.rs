use clap::{Args, Parser, Subcommand};
use ipnet::Ipv4Net;
use std::{io, net::SocketAddr, num::NonZeroU32, path::PathBuf, process::ExitCode};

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
    /// Read one C7 snapshot from an already running trusted daemon.
    #[cfg(target_os = "linux")]
    Snapshot {
        #[arg(long, value_parser = clap::value_parser!(i32).range(1..))]
        daemon_pid: i32,
        #[arg(long)]
        socket_path: Option<PathBuf>,
    },
    /// Read one C7 snapshot from an already running trusted Windows daemon.
    #[cfg(windows)]
    Snapshot {
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        daemon_pid: u32,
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
    Status(DaemonAttachArgs),
    /// Measure real end-to-end RTT to a peer over the live QUIC mesh.
    #[cfg(any(target_os = "linux", windows))]
    Ping(PingArgs),
    /// Check control HTTPS, observed IP, reflexive UDP endpoint, and local LAN IPs.
    #[cfg(any(target_os = "linux", windows))]
    Netcheck(NetcheckArgs),
    /// Send a file to a peer through the running local daemon.
    #[cfg(any(target_os = "linux", windows))]
    Send(SendArgs),
    /// Create, list, revoke, or inspect Tailscale-style passkeys (`arakey1_...` / `.arakey`).
    #[cfg(any(target_os = "linux", windows))]
    Passkey {
        #[command(subcommand)]
        command: PasskeyCommand,
    },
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
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Args)]
struct DaemonAttachArgs {
    #[cfg(target_os = "linux")]
    #[arg(long, value_parser = clap::value_parser!(i32).range(1..))]
    daemon_pid: i32,
    #[cfg(target_os = "linux")]
    #[arg(long)]
    socket_path: Option<PathBuf>,
    #[cfg(windows)]
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    daemon_pid: u32,
    #[cfg(windows)]
    #[arg(long)]
    pipe_name: Option<String>,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Args)]
struct UpArgs {
    /// Passkey string (`arakey1_...`) or read from `ARA_AUTH_KEY`.
    #[arg(long)]
    auth_key: Option<String>,
    /// Path to a `.arakey` file or text file containing `arakey1_...`.
    #[arg(long)]
    auth_key_file: Option<PathBuf>,
    /// Delete `--auth-key-file` immediately after reading.
    #[arg(long)]
    delete_auth_key_file: bool,
    #[arg(long)]
    control_url: Option<String>,
    #[arg(long)]
    authority_peer_id: Option<String>,
    #[arg(long)]
    room_code: Option<String>,
    #[arg(long)]
    create_room: Option<String>,
    #[arg(long)]
    state_dir: Option<PathBuf>,
    #[arg(long, default_value = "ara-client")]
    display_name: String,
    #[arg(long, default_value_t = 0)]
    listen_port: u16,
    #[arg(long)]
    relay_addr: Option<SocketAddr>,
    #[arg(long)]
    public_addr: Option<SocketAddr>,
    #[arg(long)]
    enable_tun: bool,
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
    #[command(flatten)]
    attach: DaemonAttachArgs,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Subcommand)]
enum PasskeyCommand {
    /// Create a room passkey on the active room (owner-only).
    Create {
        #[command(flatten)]
        attach: DaemonAttachArgs,
        #[arg(long, default_value = "")]
        label: String,
        #[arg(long, conflicts_with = "permanent")]
        ttl_secs: Option<u64>,
        #[arg(long)]
        permanent: bool,
        #[arg(long, conflicts_with_all = ["once", "unlimited"])]
        max_uses: Option<u32>,
        #[arg(long, conflicts_with = "unlimited")]
        once: bool,
        #[arg(long)]
        unlimited: bool,
        /// Write the `.arakey` JSON document to a file instead of printing only the token.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// List passkeys for the active room (owner-only).
    List {
        #[command(flatten)]
        attach: DaemonAttachArgs,
    },
    /// Revoke a room passkey by 16-hex key_id (owner-only).
    Revoke {
        key_id: String,
        #[command(flatten)]
        attach: DaemonAttachArgs,
    },
    /// Offline inspection of an `arakey1_...` token or `.arakey` file (never prints secret).
    Inspect { input: String },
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
    #[arg(long)]
    auth_key_file: Option<PathBuf>,
    #[arg(long)]
    delete_auth_key_file: bool,
    #[arg(long)]
    relay_addr: Option<SocketAddr>,
    #[arg(long)]
    public_addr: Option<SocketAddr>,
    #[arg(long)]
    enable_tun: bool,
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
fn snapshot(daemon_pid: i32, socket_path: Option<PathBuf>) -> io::Result<()> {
    snapshot_with_pid(daemon_pid, socket_path)
}

#[cfg(windows)]
fn snapshot(daemon_pid: u32, pipe_name: Option<String>) -> io::Result<()> {
    snapshot_with_pid(daemon_pid, pipe_name)
}

#[cfg(any(target_os = "linux", windows))]
fn snapshot_with_pid(
    #[cfg(target_os = "linux")] daemon_pid: i32,
    #[cfg(windows)] daemon_pid: u32,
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
        match socket_path {
            Some(p) => {
                ara_client::ipc::SnapshotClient::pin_on_socket(daemon_pid, p)?
                    .snapshot()
                    .await
            }
            None => ara_client::ipc::get_snapshot(daemon_pid).await,
        }
    })?;
    #[cfg(windows)]
    let report = runtime.block_on(async {
        match pipe_name {
            Some(name) => {
                ara_client::ipc::SnapshotClient::pin_on_pipe(daemon_pid, name)?
                    .snapshot()
                    .await
            }
            None => ara_client::ipc::get_snapshot(daemon_pid).await,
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
    let (_d, stream) =
        ara_client::ipc::connect_daemon_stream(attach.socket_path.as_deref(), attach.daemon_pid)
            .await?;
    #[cfg(windows)]
    let (_d, stream) =
        ara_client::ipc::connect_daemon_stream(attach.pipe_name.as_deref(), attach.daemon_pid)
            .await?;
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
    for pm in &ident.peer_meta {
        if let Some(vip) = pm.virtual_ip.as_deref()
            && vip == t
            && let Ok(arr) = <[u8; 32]>::try_from(pm.peer_id.as_ref())
        {
            return Ok(arr);
        }
    }
    for p in &snap.peers {
        let hex_id = hex::encode(&p.peer_id);
        if hex_id.starts_with(&t)
            && let Ok(arr) = <[u8; 32]>::try_from(p.peer_id.as_ref())
        {
            return Ok(arr);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("peer not found: {target}"),
    ))
}

#[cfg(any(target_os = "linux", windows))]
fn read_text_bounded(path: &std::path::Path, max: usize) -> io::Result<String> {
    use std::io::Read;
    let mut s = String::new();
    std::fs::File::open(path)?
        .take((max + 1) as u64)
        .read_to_string(&mut s)?;
    if s.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds size limit",
        ));
    }
    Ok(s)
}

#[cfg(any(target_os = "linux", windows))]
fn run_up(args: UpArgs) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    let raw_key = match (
        args.auth_key.or_else(|| {
            std::env::var("ARA_AUTH_KEY")
                .ok()
                .filter(|v| !v.trim().is_empty())
        }),
        &args.auth_key_file,
    ) {
        (Some(k), _) => Some(k.clone()),
        (None, Some(p)) => {
            let text = read_text_bounded(p, ara_proto::passkey::MAX_PASSKEY_INPUT_BYTES)?;
            if args.delete_auth_key_file {
                let _ = std::fs::remove_file(p);
            }
            Some(text)
        }
        (None, None) => None,
    };
    if let Some(pid) = args.daemon_pid {
        let attach = DaemonAttachArgs {
            daemon_pid: pid,
            #[cfg(target_os = "linux")]
            socket_path: args.socket_path,
            #[cfg(windows)]
            pipe_name: args.pipe_name,
        };
        return runtime.block_on(async move {
            let mut stream = connect_attach(&attach).await?;
            let mut req_id = 1u64;
            if let Some(key) = raw_key {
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
            if let Some(name) = args.create_room {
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
            } else if let Some(code) = args.room_code {
                let body = c7_v1_call(&mut stream, req_id, ara_proto::ipc::Command::JoinRoom(code))
                    .await?;
                if let ara_proto::ipc::Body::Error(code) = body {
                    return Err(io::Error::other(format!("JoinRoom failed: {code}")));
                }
            }
            println!("connected");
            Ok(())
        });
    }
    let state_dir = args
        .state_dir
        .unwrap_or_else(|| std::env::temp_dir().join("ara-client-state"));
    let mut temp_key_path = None;
    let auth_key_file = if let Some(key) = raw_key {
        let dir = &state_dir;
        std::fs::create_dir_all(dir)?;
        let p = dir.join("cli-auth-key.tmp");
        std::fs::write(&p, key.as_bytes())?;
        temp_key_path = Some(p.clone());
        Some(p)
    } else {
        None
    };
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
        auth_key_file,
        delete_auth_key_file: temp_key_path.is_some() || args.delete_auth_key_file,
        relay_addr: args.relay_addr,
        public_addr: args.public_addr,
        enable_tun: args.enable_tun,
        auto_update: false,
        update_check_interval_secs: 0,
    })
}

#[cfg(any(target_os = "linux", windows))]
fn run_status(attach: DaemonAttachArgs) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(async move {
        let mut stream = connect_attach(&attach).await?;
        let snap = match c7_v1_call(&mut stream, 1, ara_proto::ipc::Command::GetSnapshot(())).await?
        {
            ara_proto::ipc::Body::Snapshot(s) => s,
            other => return Err(io::Error::other(format!("unexpected snapshot: {other:?}"))),
        };
        let ident = match c7_v2_call(
            &mut stream,
            2,
            ara_proto::ipc::v2::CommandV2::GetIdentityInfo(()),
        )
        .await?
        {
            ara_proto::ipc::v2::BodyV2::IdentityInfo(i) => i,
            _ => ara_proto::ipc::v2::IdentityInfo::default(),
        };
        let net = match c7_v2_call(
            &mut stream,
            3,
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
                serde_json::json!({
                    "peer_id": hex::encode(&p.peer_id),
                    "virtual_ip": meta.and_then(|m| m.virtual_ip.as_deref()),
                    "allow_files": meta.is_some_and(|m| m.allow_files),
                    "path": format!("{:?}", ara_proto::ipc::PathKind::try_from(p.path).unwrap_or(ara_proto::ipc::PathKind::Offline)),
                    "rtt_ms": p.rtt_ms,
                })
            })
            .collect();
        let out = serde_json::json!({
            "local_peer_id": hex::encode(&ident.local_peer_id),
            "local_virtual_ip": ident.local_virtual_ip,
            "room_name": snap.room_name,
            "room_code": ident.room_code,
            "peers": peers,
            "transfers": snap.transfers.len(),
            "net": net.map(|n| serde_json::json!({
                "tun_active": n.tun_active,
                "tun_status": n.tun_status,
                "relay_connected": n.relay_connected,
                "relay_addr": n.relay_addr,
                "public_addr": n.public_addr,
                "local_addrs": n.local_addrs,
            })),
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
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
        let snap =
            match c7_v1_call(&mut stream, 1, ara_proto::ipc::Command::GetSnapshot(())).await? {
                ara_proto::ipc::Body::Snapshot(s) => s,
                other => return Err(io::Error::other(format!("unexpected snapshot: {other:?}"))),
            };
        let ident = match c7_v2_call(
            &mut stream,
            2,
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
                2 + u64::from(seq),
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
        let mut report = serde_json::json!({
            "lan_ips": ara_client::relay_socket::discover_local_lan_ips()
                .into_iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>(),
        });
        if let Some(url) = args.control_url.as_deref() {
            let ep = ara_client::control_client::ControlEndpoint::parse(url)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let nc = ara_client::control_client::ControlBridge::netcheck_control(&ep, pin)
                .await
                .map_err(|e| io::Error::other(format!("control netcheck failed: {e}")))?;
            report["control"] = serde_json::json!({
                "region": nc.region,
                "authority_peer_id": nc.authority_peer_id,
                "observed_ip": nc.observed_ip,
                "public_https": nc.public_https,
                "relay_udp_endpoint": nc.relay_udp_endpoint,
            });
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
                report["relay_reflexive"] = serde_json::json!(format!("{ip}:{port}"));
            }
        }
        if let Some(pid) = args.daemon_pid {
            let attach = DaemonAttachArgs {
                daemon_pid: pid,
                #[cfg(target_os = "linux")]
                socket_path: args.socket_path,
                #[cfg(windows)]
                pipe_name: args.pipe_name,
            };
            let mut stream = connect_attach(&attach).await?;
            if let ara_proto::ipc::v2::BodyV2::NetStatus(n) = c7_v2_call(
                &mut stream,
                1,
                ara_proto::ipc::v2::CommandV2::GetNetStatus(()),
            )
            .await?
            {
                report["daemon"] = serde_json::json!({
                    "tun_active": n.tun_active,
                    "tun_status": n.tun_status,
                    "relay_connected": n.relay_connected,
                    "relay_addr": n.relay_addr,
                    "public_addr": n.public_addr,
                    "local_addrs": n.local_addrs,
                });
            }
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
        let snap =
            match c7_v1_call(&mut stream, 1, ara_proto::ipc::Command::GetSnapshot(())).await? {
                ara_proto::ipc::Body::Snapshot(s) => s,
                other => return Err(io::Error::other(format!("unexpected snapshot: {other:?}"))),
            };
        let ident = match c7_v2_call(
            &mut stream,
            2,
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
            3,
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
        match c7_v1_call(
            &mut stream,
            4,
            ara_proto::ipc::Command::SendFile(ara_proto::ipc::SendFile {
                peer_id: bytes::Bytes::copy_from_slice(&target),
                source_grant: token,
            }),
        )
        .await?
        {
            ara_proto::ipc::Body::TransferId(tid) => {
                println!("transfer_id={tid}");
                Ok(())
            }
            other => Err(io::Error::other(format!("SendFile failed: {other:?}"))),
        }
    })
}

#[cfg(any(target_os = "linux", windows))]
fn run_passkey(command: PasskeyCommand) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    match command {
        PasskeyCommand::Inspect { input } => {
            let p = PathBuf::from(&input);
            let raw = if p.is_file() {
                read_text_bounded(&p, ara_proto::passkey::MAX_PASSKEY_INPUT_BYTES)?
            } else {
                input
            };
            let tok = ara_proto::passkey::parse_passkey_input(&raw)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e}")))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "kind": format!("{:?}", tok.kind),
                    "key_id": tok.key_id_hex(),
                    "control_url": tok.control_url,
                    "authority_peer_id": hex::encode(tok.authority_peer_id.0),
                    "label": tok.label,
                    "expires_at_unix_secs": tok.expires_at_unix_secs,
                    "max_uses": tok.max_uses,
                }))?
            );
            Ok(())
        }
        PasskeyCommand::Create {
            attach,
            label,
            ttl_secs,
            permanent,
            max_uses,
            once,
            unlimited,
            out,
        } => {
            let eff_ttl = if permanent { None } else { ttl_secs };
            let eff_uses = if once {
                Some(1)
            } else if unlimited {
                None
            } else {
                max_uses
            };
            runtime.block_on(async move {
                let mut stream = connect_attach(&attach).await?;
                match c7_v2_call(
                    &mut stream,
                    1,
                    ara_proto::ipc::v2::CommandV2::CreateRoomPasskey(
                        ara_proto::ipc::v2::CreatePasskeyReq {
                            label,
                            ttl_secs: eff_ttl.unwrap_or(0),
                            max_uses: eff_uses.unwrap_or(0),
                        },
                    ),
                )
                .await?
                {
                    ara_proto::ipc::v2::BodyV2::CreatedPasskey(info) => {
                        if let Some(path) = out {
                            std::fs::write(&path, info.file_document.as_bytes())?;
                            println!("key_id={} written={}", info.key_id_hex, path.display());
                        } else {
                            println!("{}", info.token);
                        }
                        Ok(())
                    }
                    ara_proto::ipc::v2::BodyV2::Error(code) => Err(io::Error::other(format!(
                        "CreateRoomPasskey failed: {code}"
                    ))),
                    other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
                }
            })
        }
        PasskeyCommand::List { attach } => runtime.block_on(async move {
            let mut stream = connect_attach(&attach).await?;
            match c7_v2_call(
                &mut stream,
                1,
                ara_proto::ipc::v2::CommandV2::ListRoomPasskeys(()),
            )
            .await?
            {
                ara_proto::ipc::v2::BodyV2::PasskeyList(list) => {
                    let rows: Vec<_> = list
                        .items
                        .into_iter()
                        .map(|p| {
                            serde_json::json!({
                                "key_id": p.key_id_hex,
                                "kind": p.kind,
                                "label": p.label,
                                "use_count": p.use_count,
                                "max_uses": p.max_uses,
                                "expires_at_unix_secs": p.expires_at_unix_secs,
                                "revoked": p.revoked,
                            })
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&rows)?);
                    Ok(())
                }
                ara_proto::ipc::v2::BodyV2::Error(code) => {
                    Err(io::Error::other(format!("ListRoomPasskeys failed: {code}")))
                }
                other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
            }
        }),
        PasskeyCommand::Revoke { key_id, attach } => runtime.block_on(async move {
            let mut stream = connect_attach(&attach).await?;
            match c7_v2_call(
                &mut stream,
                1,
                ara_proto::ipc::v2::CommandV2::RevokeRoomPasskey(key_id),
            )
            .await?
            {
                ara_proto::ipc::v2::BodyV2::Success(()) => {
                    println!("revoked");
                    Ok(())
                }
                ara_proto::ipc::v2::BodyV2::Error(code) => Err(io::Error::other(format!(
                    "RevokeRoomPasskey failed: {code}"
                ))),
                other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
            }
        }),
    }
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
        Command::Daemon(args) => {
            parse_authority_arg(args.authority_peer_id.as_deref()).and_then(|authority_peer_id| {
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
                    auth_key_file: args.auth_key_file,
                    delete_auth_key_file: args.delete_auth_key_file,
                    relay_addr: args.relay_addr,
                    public_addr: args.public_addr,
                    enable_tun: args.enable_tun,
                    auto_update: args.auto_update,
                    update_check_interval_secs: args.update_check_interval_secs,
                })
            })
        }
        #[cfg(any(target_os = "linux", windows))]
        Command::Up(args) => run_up(args),
        #[cfg(any(target_os = "linux", windows))]
        Command::Status(attach) => run_status(attach),
        #[cfg(any(target_os = "linux", windows))]
        Command::Ping(args) => run_ping(args),
        #[cfg(any(target_os = "linux", windows))]
        Command::Netcheck(args) => run_netcheck(args),
        #[cfg(any(target_os = "linux", windows))]
        Command::Send(args) => run_send(args),
        #[cfg(any(target_os = "linux", windows))]
        Command::Passkey { command } => run_passkey(command),
        #[cfg(any(target_os = "linux", windows))]
        Command::File { command } => file_cli::run(*command),
        #[cfg(any(target_os = "linux", windows))]
        Command::Update { command } => run_update(command),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ara-client: {:?}: {e}", e.kind());
            ExitCode::FAILURE
        }
    }
}
