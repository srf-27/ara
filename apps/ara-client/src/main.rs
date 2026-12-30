use clap::{Args, Parser, Subcommand};
use std::{io, net::SocketAddr, path::PathBuf, process::ExitCode};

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
    /// Run the per-user production C7 daemon (v1 + v2) with persisted stores.
    #[cfg(any(target_os = "linux", windows))]
    Daemon(DaemonArgs),
    /// Tailscale-style one-step connect: redeem passkey or join/create room.
    #[cfg(any(target_os = "linux", windows))]
    Up(UpArgs),
    /// Show live daemon status, room, virtual IPs, peers, and network path info.
    #[cfg(any(target_os = "linux", windows))]
    Status(StatusArgs),
    /// Limit selected executables/folders to the active virtual network or exit node.
    #[cfg(any(target_os = "linux", windows))]
    AppRoutes {
        #[command(flatten)]
        attach: DaemonAttachArgs,
        /// Mode: off, lan-only, prefer-exit, strict-exit.
        #[arg(long)]
        mode: Option<String>,
        /// Exit peer hex ID prefix or virtual IP (for prefer-exit / strict-exit).
        #[arg(long)]
        exit_peer: Option<String>,
        /// Route UDP/TCP port 53 through the chosen exit peer.
        #[arg(long)]
        dns_via_exit: bool,
        paths: Vec<String>,
    },
    /// Allow or block network traffic from a room peer (owner only, C7 IPC v3).
    #[cfg(any(target_os = "linux", windows))]
    Acl(AclArgs),
    /// Toggle opt-in room Exit Node forwarding on this daemon (C7 IPC v3).
    #[cfg(any(target_os = "linux", windows))]
    Exit(ExitArgs),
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
    /// Manage room file-receive grants (owner only).
    #[cfg(any(target_os = "linux", windows))]
    FileGrant(FileGrantArgs),
    /// Accept an incoming offered file transfer.
    #[cfg(any(target_os = "linux", windows))]
    Accept(AcceptArgs),
    /// Decline an incoming offered file transfer.
    #[cfg(any(target_os = "linux", windows))]
    Decline(DeclineArgs),
    /// Cancel an active or offered file/folder transfer.
    #[cfg(any(target_os = "linux", windows))]
    Cancel(CancelArgs),
    /// Toggle controlled per-room IPv4 UDP LAN discovery (requires daemon C7 IPC v3).
    #[cfg(any(target_os = "linux", windows))]
    LanDiscovery(LanDiscoveryArgs),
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
    /// Optional overlay CIDR when creating a room (requires `--create-room`).
    #[arg(long, requires = "create_room", conflicts_with = "room_code")]
    subnet: Option<String>,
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
    /// Opt in to acting as a room Exit Node (default off; private/metadata IPs always blocked).
    #[arg(long)]
    allow_exit: bool,
    /// Allowlisted loopback port(s) reachable through the opt-in exit service.
    #[arg(long = "exit-allow-local-port")]
    exit_allow_local_port: Vec<u16>,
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
#[derive(Args)]
struct FileGrantArgs {
    /// Target this device itself.
    #[arg(long = "self", conflicts_with_all = ["peer", "all_current_members"])]
    self_device: bool,
    /// Target one peer by hex ID prefix or assigned virtual IP.
    #[arg(long, conflicts_with_all = ["self_device", "all_current_members"])]
    peer: Option<String>,
    /// Target all currently joined room members (including self).
    #[arg(long, conflicts_with_all = ["self_device", "peer"])]
    all_current_members: bool,
    /// Allow receiving files.
    #[arg(long, conflicts_with = "revoke")]
    allow: bool,
    /// Revoke file receiving permission.
    #[arg(long, conflicts_with = "allow")]
    revoke: bool,
    /// Timed grant duration in seconds (default 3600 when `--allow` is set).
    #[arg(
        long,
        conflicts_with_all = ["membership_lifetime", "revoke"],
        value_parser = clap::value_parser!(u64).range(1..=86_400)
    )]
    ttl_secs: Option<u64>,
    /// Keep the grant valid for the peer's current room membership (no fixed expiry).
    #[arg(long, conflicts_with_all = ["ttl_secs", "revoke"])]
    membership_lifetime: bool,
    #[command(flatten)]
    attach: DaemonAttachArgs,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Args)]
struct AcceptArgs {
    /// Transfer ID reported by `ara-client transfers`.
    transfer_id: u64,
    /// Destination file path (parent directory must exist).
    dest_path: PathBuf,
    /// Wait until the transfer reaches a terminal state (exit 0 only on Complete).
    #[arg(long)]
    wait: bool,
    /// Maximum seconds to wait when `--wait` is set.
    #[arg(long, default_value_t = 180, value_parser = clap::value_parser!(u64).range(1..=86_400))]
    timeout_secs: u64,
    #[command(flatten)]
    attach: DaemonAttachArgs,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Args)]
struct DeclineArgs {
    /// Transfer ID reported by `ara-client transfers`.
    transfer_id: u64,
    #[command(flatten)]
    attach: DaemonAttachArgs,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Args)]
struct CancelArgs {
    /// Transfer or folder ID reported by `ara-client transfers`.
    transfer_id: u64,
    #[command(flatten)]
    attach: DaemonAttachArgs,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Args)]
#[group(required = true, multiple = false)]
struct LanDiscoveryArgs {
    /// Enable controlled IPv4 UDP LAN discovery for the active room.
    #[arg(long, conflicts_with = "disable")]
    enable: bool,
    /// Disable controlled IPv4 UDP LAN discovery for the active room.
    #[arg(long, conflicts_with = "enable")]
    disable: bool,
    /// Extra game UDP broadcast port(s) to relay (OS noise ports remain hard-blocked).
    #[arg(long = "extra-port")]
    extra_port: Vec<u16>,
    /// Allow opt-in mDNS multicast (224.0.0.251:5353).
    #[arg(long)]
    allow_mdns: bool,
    #[command(flatten)]
    attach: DaemonAttachArgs,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Args)]
struct AclArgs {
    /// Target peer hex ID prefix or assigned virtual IP.
    peer: String,
    /// Allow network traffic from this peer.
    #[arg(long, conflicts_with = "deny")]
    allow: bool,
    /// Block network traffic from this peer.
    #[arg(long, conflicts_with = "allow")]
    deny: bool,
    #[command(flatten)]
    attach: DaemonAttachArgs,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Args)]
#[group(required = true, multiple = false)]
struct ExitArgs {
    /// Enable opt-in room Exit Node forwarding on the running daemon.
    #[arg(long, conflicts_with = "disable")]
    enable: bool,
    /// Disable room Exit Node forwarding on the running daemon.
    #[arg(long, conflicts_with = "enable")]
    disable: bool,
    /// Allowlisted loopback port(s) reachable through the exit service.
    #[arg(long = "allow-local-port")]
    allow_local_port: Vec<u16>,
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
    /// Opt in to acting as a room Exit Node (default off; private/metadata IPs always blocked).
    #[arg(long)]
    allow_exit: bool,
    /// Allowlisted loopback port(s) reachable through the exit service.
    #[arg(long = "exit-allow-local-port")]
    exit_allow_local_port: Vec<u16>,
    #[arg(long)]
    auto_update: bool,
    #[arg(long, default_value_t = 3600)]
    update_check_interval_secs: u64,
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
async fn c7_v3_call<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    req_id: u64,
    cmd: ara_proto::ipc::v3::CommandV3,
) -> io::Result<ara_proto::ipc::v3::BodyV3> {
    let frame = ara_client::ipc::encode_c7_v3_request(req_id, cmd)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    ara_client::ipc::write_c7_frame(stream, &frame, ara_proto::ipc::MAX_REQUEST_LEN).await?;
    let (id, body) = ara_client::ipc::read_c7_v3_response(stream).await?;
    if id != req_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mismatched C7 v3 response id",
        ));
    }
    Ok(body)
}

#[cfg(any(target_os = "linux", windows))]
fn metrics_to_json(m: &ara_proto::ipc::v3::MetricsSnapshot, redacted: bool) -> serde_json::Value {
    let peers: Vec<serde_json::Value> = m
        .peers
        .iter()
        .map(|p| {
            let mut hex_id = hex::encode(&p.peer_id);
            if redacted && hex_id.len() > 8 {
                hex_id.truncate(8);
            }
            serde_json::json!({
                "peer_id": hex_id,
                "path_id": p.path_id,
                "path": format!("{:?}", ara_proto::ipc::PathKind::try_from(p.path).unwrap_or(ara_proto::ipc::PathKind::Offline)),
                "current_rtt_ms": p.current_rtt_ms,
                "probe_sample_count": p.probe_sample_count,
                "probe_timeout_count": p.probe_timeout_count,
                "probe_timeout_rate_ppm": p.probe_timeout_rate_ppm,
                "probe_rtt_p50_ms": p.probe_rtt_p50_ms,
                "probe_rtt_p95_ms": p.probe_rtt_p95_ms,
                "probe_rtt_p99_ms": p.probe_rtt_p99_ms,
                "probe_jitter_ms": p.probe_jitter_ms,
                "transport_loss_ppm": p.transport_loss_ppm,
            })
        })
        .collect();
    serde_json::json!({
        "room_epoch": m.room_epoch,
        "window_secs": m.window_secs,
        "node_rtt_distribution": {
            "count": m.node_rtt_count,
            "p50_ms": m.node_rtt_p50_ms,
            "p95_ms": m.node_rtt_p95_ms,
            "p99_ms": m.node_rtt_p99_ms,
        },
        "probe_rtt": {
            "sample_count": m.probe_sample_count,
            "timeout_count": m.probe_timeout_count,
            "timeout_rate_ppm": m.probe_timeout_rate_ppm,
            "p50_ms": m.probe_rtt_p50_ms,
            "p95_ms": m.probe_rtt_p95_ms,
            "p99_ms": m.probe_rtt_p99_ms,
            "jitter_ms": m.probe_jitter_ms,
        },
        "game_latency": {
            "sent_packets": m.game_sent_packets,
            "delivered_packets": m.game_delivered_packets,
            "undelivered_packets": m.game_undelivered_packets,
            "expired_drops": m.game_expired_drops,
            "rtt_p50_ms": m.game_rtt_p50_ms,
            "rtt_p95_ms": m.game_rtt_p95_ms,
            "rtt_p99_ms": m.game_rtt_p99_ms,
            "one_way_p50_ms": m.game_one_way_p50_ms,
            "one_way_p95_ms": m.game_one_way_p95_ms,
            "one_way_p99_ms": m.game_one_way_p99_ms,
            "clock_error_bound_ms": m.game_clock_error_bound_ms,
        },
        "traffic": {
            "app_payload": {
                "tx_bytes": m.app_tx_bytes,
                "rx_bytes": m.app_rx_bytes,
                "tx_bps": m.app_tx_bps,
                "rx_bps": m.app_rx_bps,
            },
            "tunnel": {
                "primary_tx_bytes": m.tunnel_primary_tx_bytes,
                "primary_rx_bytes": m.tunnel_primary_rx_bytes,
                "standby_tx_bytes": m.tunnel_standby_tx_bytes,
                "standby_rx_bytes": m.tunnel_standby_rx_bytes,
                "file_tx_bytes": m.tunnel_file_tx_bytes,
                "file_rx_bytes": m.tunnel_file_rx_bytes,
                "tx_bps": m.tunnel_tx_bps,
                "rx_bps": m.tunnel_rx_bps,
            },
            "wire": {
                "tx_bytes": m.wire_tx_bytes,
                "rx_bytes": m.wire_rx_bytes,
                "tx_bps": m.wire_tx_bps,
                "rx_bps": m.wire_rx_bps,
            },
            "nic": {
                "tx_bytes": m.nic_tx_bytes,
                "rx_bytes": m.nic_rx_bytes,
                "tx_bps": m.nic_tx_bps,
                "rx_bps": m.nic_rx_bps,
            },
        },
        "overhead": {
            "retransmit_bytes": m.retransmit_bytes,
            "redundancy_bytes": m.redundancy_bytes,
            "fragment_overhead_bytes": m.fragment_overhead_bytes,
            "encapsulation_overhead_bytes": m.encapsulation_overhead_bytes,
            "relay_egress_bytes": m.relay_egress_bytes,
        },
        "loss": {
            "transport_sent_packets": m.transport_sent_packets,
            "transport_lost_packets": m.transport_lost_packets,
            "transport_loss_ppm": m.transport_loss_ppm,
            "app_sent_packets": m.app_sent_packets,
            "app_rx_packets": m.app_rx_packets,
            "app_undelivered_packets": m.app_undelivered_packets,
            "app_undelivered_ppm": m.app_undelivered_ppm,
            "tx_local_drop_packets": m.tx_local_drop_packets,
            "rx_reassembly_drop_packets": m.rx_reassembly_drop_packets,
            "rx_tun_write_drop_packets": m.rx_tun_write_drop_packets,
            "expired_drop_packets": m.expired_drop_packets,
        },
        "peers": peers,
    })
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
                if let Some(subnet) = args.subnet.clone() {
                    let ver = c7_v2_call(
                        &mut stream,
                        req_id,
                        ara_proto::ipc::v2::CommandV2::GetVersionInfo(()),
                    )
                    .await?;
                    req_id += 1;
                    let supports_v3 = matches!(
                        ver,
                        ara_proto::ipc::v2::BodyV2::VersionInfo(ref info) if info.ipc_max >= 3
                    );
                    if !supports_v3 {
                        return Err(io::Error::other(
                            "connected daemon does not support --subnet (requires C7 IPC v3)",
                        ));
                    }
                    let body = c7_v3_call(
                        &mut stream,
                        req_id,
                        ara_proto::ipc::v3::CommandV3::CreateRoomV3(
                            ara_proto::ipc::v3::CreateRoomV3 {
                                room_name: name,
                                subnet_cidr: Some(subnet),
                            },
                        ),
                    )
                    .await?;
                    match body {
                        ara_proto::ipc::v3::BodyV3::RoomCode(code) => println!("room_code={code}"),
                        ara_proto::ipc::v3::BodyV3::Error(code) => {
                            return Err(io::Error::other(format!("CreateRoomV3 failed: {code}")));
                        }
                        _ => {}
                    }
                } else {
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
        initial_subnet_cidr: args.subnet,
        initial_join_room_code: args.room_code,
        allow_exit: args.allow_exit,
        exit_allow_local_ports: args.exit_allow_local_port,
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
        let (metrics, ident_v3) = match c7_v2_call(
            &mut stream,
            base + 3,
            ara_proto::ipc::v2::CommandV2::GetVersionInfo(()),
        )
        .await
        {
            Ok(ara_proto::ipc::v2::BodyV2::VersionInfo(info)) if info.ipc_max >= 3 => {
                let m = match c7_v3_call(
                    &mut stream,
                    base + 4,
                    ara_proto::ipc::v3::CommandV3::GetMetricsSnapshot(()),
                )
                .await
                {
                    Ok(ara_proto::ipc::v3::BodyV3::MetricsSnapshot(m)) => Some(*m),
                    _ => None,
                };
                let iv3 = match c7_v3_call(
                    &mut stream,
                    base + 5,
                    ara_proto::ipc::v3::CommandV3::GetIdentityInfoV3(()),
                )
                .await
                {
                    Ok(ara_proto::ipc::v3::BodyV3::IdentityInfoV3(iv)) => Some(iv),
                    _ => None,
                };
                (m, iv3)
            }
            _ => (None, None),
        };
        let peers: Vec<serde_json::Value> = snap
            .peers
            .iter()
            .map(|p| {
                let meta = ident.peer_meta.iter().find(|m| m.peer_id == p.peer_id);
                let meta_v3 = ident_v3
                    .as_ref()
                    .and_then(|iv| iv.peer_meta.iter().find(|m| m.peer_id == p.peer_id));
                let mut peer_hex = hex::encode(&p.peer_id);
                if args.redacted && peer_hex.len() > 8 {
                    peer_hex.truncate(8);
                }
                let mut obj = serde_json::json!({
                    "peer_id": peer_hex,
                    "allow_files": meta_v3.map_or_else(|| meta.is_some_and(|m| m.allow_files), |m| m.allow_files),
                    "network_blocked": meta_v3.is_some_and(|m| m.network_blocked),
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
            "local_allow_files": ident_v3.as_ref().map(|iv| iv.local_allow_files),
            "lan_discovery_enabled": ident_v3.as_ref().map(|iv| iv.lan_discovery_enabled),
            "room_name": room_name,
            "room_code": room_code,
            "peers": peers,
            "transfers": snap.transfers.len(),
            "transfer_list": transfers,
            "net": net_json,
            "metrics": metrics.as_ref().map(|m| metrics_to_json(m, args.redacted)),
        });
        if !args.redacted {
            out["local_virtual_ip"] = serde_json::json!(ident.local_virtual_ip);
            out["subnet_cidr"] =
                serde_json::json!(ident_v3.as_ref().and_then(|iv| iv.subnet_cidr.as_deref()));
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
        let mut req_id = fresh_cli_req_id()?;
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
        let mut list: Vec<serde_json::Value> = snap
            .transfers
            .iter()
            .filter(|t| args.id.is_none_or(|id| t.transfer_id == id))
            .map(|t| format_transfer_json(t, false))
            .collect();
        let ipc_max = match c7_v2_call(
            &mut stream,
            req_id,
            ara_proto::ipc::v2::CommandV2::GetVersionInfo(()),
        )
        .await
        {
            Ok(ara_proto::ipc::v2::BodyV2::VersionInfo(info)) => info.ipc_max,
            _ => 0,
        };
        req_id += 1;
        if ipc_max >= 3
            && let Ok(ara_proto::ipc::v3::BodyV3::FolderList(fl)) = c7_v3_call(
                &mut stream,
                req_id,
                ara_proto::ipc::v3::CommandV3::ListFolders(()),
            )
            .await
        {
            for f in fl.folders {
                if args.id.is_some_and(|id| f.folder_id != id) {
                    continue;
                }
                let state = ara_proto::ipc::TransferState::try_from(f.state)
                    .unwrap_or(ara_proto::ipc::TransferState::Offered);
                list.push(serde_json::json!({
                    "transfer_id": f.folder_id,
                    "folder_id": f.folder_id,
                    "kind": "folder",
                    "peer_id": hex::encode(&f.peer_id),
                    "display_name": f.root_name,
                    "file_count": f.total_files,
                    "completed_files": f.completed_files,
                    "failed_files": f.failed_files,
                    "size": f.total_bytes,
                    "persisted": f.persisted_bytes,
                    "incoming": f.incoming,
                    "state": format!("{state:?}"),
                    "error_code": f.error_code,
                }));
            }
        }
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
    let meta = std::fs::symlink_metadata(&args.file)?;
    if ara_transfer::folder::is_symlink_or_reparse(&meta) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "send target must not be a symlink or reparse point",
        ));
    }
    let folder_plan = if meta.is_dir() {
        let plan = ara_transfer::folder::collect_folder_entries(
            &args.file,
            &ara_transfer::folder::FolderLimits::default(),
        )?;
        if plan.entries.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "folder contains no regular files",
            ));
        }
        Some(plan)
    } else {
        None
    };
    let single_abs = if folder_plan.is_none() {
        Some(std::fs::canonicalize(&args.file)?)
    } else {
        None
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(async move {
        let mut stream = connect_attach(&args.attach).await?;
        let mut req_id = fresh_cli_req_id()?;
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
        let ident = match c7_v2_call(
            &mut stream,
            req_id,
            ara_proto::ipc::v2::CommandV2::GetIdentityInfo(()),
        )
        .await?
        {
            ara_proto::ipc::v2::BodyV2::IdentityInfo(i) => i,
            _ => ara_proto::ipc::v2::IdentityInfo::default(),
        };
        req_id += 1;
        let target = resolve_peer_id(&args.peer, &snap, &ident)?;
        if let Some(plan) = folder_plan {
            let ipc_max = match c7_v2_call(
                &mut stream,
                req_id,
                ara_proto::ipc::v2::CommandV2::GetVersionInfo(()),
            )
            .await
            {
                Ok(ara_proto::ipc::v2::BodyV2::VersionInfo(info)) => info.ipc_max,
                _ => 0,
            };
            req_id += 1;
            if ipc_max < 3 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "folder transfer requires daemon C7 IPC v3",
                ));
            }
            let abs_root = std::fs::canonicalize(&args.file)?;
            let token = match c7_v3_call(
                &mut stream,
                req_id,
                ara_proto::ipc::v3::CommandV3::IssueFolderGrant(
                    ara_proto::ipc::v3::IssueFolderGrant {
                        purpose: ara_proto::ipc::v3::FolderGrantPurpose::SendFolderRoot as i32,
                        path: abs_root.to_string_lossy().into_owned(),
                    },
                ),
            )
            .await?
            {
                ara_proto::ipc::v3::BodyV3::FolderGrant(t) => t,
                other => {
                    return Err(io::Error::other(format!(
                        "IssueFolderGrant failed: {other:?}"
                    )));
                }
            };
            req_id += 1;
            let fid = match c7_v3_call(
                &mut stream,
                req_id,
                ara_proto::ipc::v3::CommandV3::SendFolder(ara_proto::ipc::v3::SendFolder {
                    peer_id: bytes::Bytes::copy_from_slice(&target),
                    source_root_grant: token,
                }),
            )
            .await?
            {
                ara_proto::ipc::v3::BodyV3::FolderId(id) => id,
                other => return Err(io::Error::other(format!("SendFolder failed: {other:?}"))),
            };
            req_id += 1;
            let file_count = plan.entries.len();
            if !args.wait {
                println!("folder_id={fid} transfer_id={fid} files={file_count} state=Queued");
                return Ok(());
            }
            println!("folder_id={fid} transfer_id={fid} files={file_count} state=Waiting");
            return wait_for_folder(&mut stream, &mut req_id, fid, args.timeout_secs).await;
        }
        let abs = std::fs::canonicalize(single_abs.expect("single file path"))?;
        let token = match c7_v2_call(
            &mut stream,
            req_id,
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
        req_id += 1;
        let tid = match c7_v1_call(
            &mut stream,
            req_id,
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
        req_id += 1;
        if !args.wait {
            println!("transfer_id={tid} state=Queued");
        } else {
            wait_for_transfer(&mut stream, &mut req_id, tid, args.timeout_secs).await?;
        }
        Ok(())
    })
}

#[cfg(any(target_os = "linux", windows))]
async fn wait_for_folder<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    req_id: &mut u64,
    fid: u64,
    timeout_secs: u64,
) -> io::Result<()> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        let list = match c7_v3_call(
            stream,
            *req_id,
            ara_proto::ipc::v3::CommandV3::ListFolders(()),
        )
        .await?
        {
            ara_proto::ipc::v3::BodyV3::FolderList(fl) => fl.folders,
            other => {
                return Err(io::Error::other(format!(
                    "unexpected folder list: {other:?}"
                )));
            }
        };
        *req_id += 1;
        let Some(f) = list.into_iter().find(|f| f.folder_id == fid) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("folder {fid} disappeared before completion"),
            ));
        };
        match ara_proto::ipc::TransferState::try_from(f.state) {
            Ok(ara_proto::ipc::TransferState::Complete) => {
                println!(
                    "folder_id={fid} transfer_id={fid} state=Complete files={}/{} persisted={}",
                    f.completed_files, f.total_files, f.persisted_bytes
                );
                return Ok(());
            }
            Ok(
                state @ (ara_proto::ipc::TransferState::Expired
                | ara_proto::ipc::TransferState::Declined
                | ara_proto::ipc::TransferState::Cancelled),
            ) => {
                return Err(io::Error::other(format!(
                    "folder_id={fid} state={state:?} error_code={:?}",
                    f.error_code
                )));
            }
            Ok(ara_proto::ipc::TransferState::Failed) => {
                if f.error_code == Some(ara_proto::ErrorCode::UnsupportedVersion as i32) {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "remote peer does not support folder transfer",
                    ));
                }
                return Err(io::Error::other(format!(
                    "folder_id={fid} state=Failed files={}/{} error_code={:?}",
                    f.completed_files, f.total_files, f.error_code
                )));
            }
            _ => {}
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("timed out waiting for folder {fid}"),
            ));
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
}

#[cfg(any(target_os = "linux", windows))]
async fn wait_for_transfer<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    req_id: &mut u64,
    tid: u64,
    timeout_secs: u64,
) -> io::Result<()> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        let snap =
            match c7_v1_call(stream, *req_id, ara_proto::ipc::Command::GetSnapshot(())).await? {
                ara_proto::ipc::Body::Snapshot(s) => s,
                other => return Err(io::Error::other(format!("unexpected snapshot: {other:?}"))),
            };
        *req_id += 1;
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
}

#[cfg(any(target_os = "linux", windows))]
fn run_file_grant(args: FileGrantArgs) -> io::Result<()> {
    use ara_proto::ipc::{
        v2::{BodyV2, CommandV2, SetPeerFileGrant},
        v3::{BodyV3, CommandV3, FileGrantScope, FileGrantTtlMode, SetPeerFileGrantV3},
    };
    let scope = match (
        args.self_device,
        args.peer.as_deref(),
        args.all_current_members,
    ) {
        (true, None, false) => FileGrantScope::SelfDevice,
        (false, Some(_), false) => FileGrantScope::Peer,
        (false, None, true) => FileGrantScope::AllCurrentMembers,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "specify exactly one of --self, --peer, or --all-current-members",
            ));
        }
    };
    let (allow_files, mode, ttl_secs) = match (args.allow, args.revoke, args.membership_lifetime) {
        (true, false, true) => (true, FileGrantTtlMode::MembershipLifetime, 0),
        (true, false, false) => (true, FileGrantTtlMode::Timed, args.ttl_secs.unwrap_or(3600)),
        (false, true, false) => (false, FileGrantTtlMode::Revoke, 0),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "specify exactly one of --allow or --revoke",
            ));
        }
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(async move {
        let mut stream = connect_attach(&args.attach).await?;
        let base = fresh_cli_req_id()?;
        let mut next_id = base;
        let peer_target = if let Some(sel) = args.peer.as_deref() {
            let snap = match c7_v1_call(
                &mut stream,
                next_id,
                ara_proto::ipc::Command::GetSnapshot(()),
            )
            .await?
            {
                ara_proto::ipc::Body::Snapshot(s) => s,
                other => return Err(io::Error::other(format!("unexpected snapshot: {other:?}"))),
            };
            next_id += 1;
            let ident = match c7_v2_call(&mut stream, next_id, CommandV2::GetIdentityInfo(()))
                .await?
            {
                BodyV2::IdentityInfo(i) => i,
                _ => ara_proto::ipc::v2::IdentityInfo::default(),
            };
            next_id += 1;
            Some(resolve_peer_id(sel, &snap, &ident)?)
        } else {
            None
        };
        let supports_v3 = match c7_v2_call(&mut stream, next_id, CommandV2::GetVersionInfo(())).await?
        {
            BodyV2::VersionInfo(info) => info.ipc_max >= 3,
            BodyV2::Error(code)
                if code == ara_proto::ErrorCode::InvalidFrame as i32
                    || code == ara_proto::ErrorCode::UnsupportedVersion as i32 =>
            {
                false
            }
            other => {
                return Err(io::Error::other(format!(
                    "unexpected GetVersionInfo reply: {other:?}"
                )));
            }
        };
        next_id += 1;
        if supports_v3 {
            let reply = c7_v3_call(
                &mut stream,
                next_id,
                CommandV3::SetPeerFileGrantV3(SetPeerFileGrantV3 {
                    scope: scope as i32,
                    peer_id: peer_target
                        .map(|p| bytes::Bytes::copy_from_slice(&p))
                        .unwrap_or_default(),
                    allow_files,
                    mode: mode as i32,
                    ttl_secs,
                }),
            )
            .await?;
            match reply {
                BodyV3::FileGrantBatchResult(res) => {
                    let succeeded: Vec<String> =
                        res.succeeded.iter().map(hex::encode).collect();
                    let failed: Vec<serde_json::Value> = res
                        .failed
                        .iter()
                        .map(|f| {
                            serde_json::json!({
                                "peer_id": hex::encode(&f.peer_id),
                                "error_code": f.error_code,
                            })
                        })
                        .collect();
                    let out = serde_json::json!({
                        "succeeded": succeeded,
                        "failed": failed,
                    });
                    println!("{}", serde_json::to_string_pretty(&out)?);
                    if !res.failed.is_empty() {
                        return Err(io::Error::other(format!(
                            "file-grant failed for {} peer(s)",
                            res.failed.len()
                        )));
                    }
                    Ok(())
                }
                BodyV3::Error(code) => Err(io::Error::other(format!(
                    "file-grant failed: code={code}"
                ))),
                other => Err(io::Error::other(format!(
                    "unexpected file-grant reply: {other:?}"
                ))),
            }
        } else if matches!(scope, FileGrantScope::AllCurrentMembers)
            || matches!(mode, FileGrantTtlMode::MembershipLifetime)
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "file-grant --all-current-members and --membership-lifetime require daemon C7 IPC v3",
            ))
        } else {
            let target = peer_target.unwrap_or([0u8; 32]);
            match c7_v2_call(
                &mut stream,
                next_id,
                CommandV2::SetPeerFileGrant(SetPeerFileGrant {
                    peer_id: bytes::Bytes::copy_from_slice(&target),
                    allow_files,
                    ttl_secs: if allow_files { ttl_secs } else { 0 },
                }),
            )
            .await?
            {
                BodyV2::Success(()) => {
                    let out = serde_json::json!({
                        "succeeded": [hex::encode(target)],
                        "failed": [],
                    });
                    println!("{}", serde_json::to_string_pretty(&out)?);
                    Ok(())
                }
                BodyV2::Error(code) => Err(io::Error::other(format!(
                    "file-grant failed: code={code}"
                ))),
                other => Err(io::Error::other(format!(
                    "unexpected file-grant reply: {other:?}"
                ))),
            }
        }
    })
}

#[cfg(any(target_os = "linux", windows))]
async fn is_folder_id<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    req_id: &mut u64,
    id: u64,
) -> bool {
    let ipc_max = match c7_v2_call(
        stream,
        *req_id,
        ara_proto::ipc::v2::CommandV2::GetVersionInfo(()),
    )
    .await
    {
        Ok(ara_proto::ipc::v2::BodyV2::VersionInfo(info)) => info.ipc_max,
        _ => 0,
    };
    *req_id += 1;
    if ipc_max < 3 {
        return false;
    }
    let Ok(ara_proto::ipc::v3::BodyV3::FolderList(fl)) = c7_v3_call(
        stream,
        *req_id,
        ara_proto::ipc::v3::CommandV3::ListFolders(()),
    )
    .await
    else {
        *req_id += 1;
        return false;
    };
    *req_id += 1;
    fl.folders.iter().any(|f| f.folder_id == id)
}

#[cfg(any(target_os = "linux", windows))]
fn run_accept(args: AcceptArgs) -> io::Result<()> {
    let abs = if args.dest_path.is_absolute() {
        args.dest_path.clone()
    } else {
        std::env::current_dir()?.join(&args.dest_path)
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(async move {
        let mut stream = connect_attach(&args.attach).await?;
        let mut req_id = fresh_cli_req_id()?;
        if is_folder_id(&mut stream, &mut req_id, args.transfer_id).await {
            let meta = std::fs::symlink_metadata(&abs)?;
            if ara_transfer::folder::is_symlink_or_reparse(&meta) || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "folder destination must be an existing non-symlink directory",
                ));
            }
            let dest_root = std::fs::canonicalize(&abs)?;
            let token = match c7_v3_call(
                &mut stream,
                req_id,
                ara_proto::ipc::v3::CommandV3::IssueFolderGrant(
                    ara_proto::ipc::v3::IssueFolderGrant {
                        purpose: ara_proto::ipc::v3::FolderGrantPurpose::ReceiveFolderRoot as i32,
                        path: dest_root.to_string_lossy().into_owned(),
                    },
                ),
            )
            .await?
            {
                ara_proto::ipc::v3::BodyV3::FolderGrant(t) => t,
                other => {
                    return Err(io::Error::other(format!(
                        "IssueFolderGrant failed: {other:?}"
                    )));
                }
            };
            req_id += 1;
            match c7_v3_call(
                &mut stream,
                req_id,
                ara_proto::ipc::v3::CommandV3::AcceptFolder(ara_proto::ipc::v3::AcceptFolder {
                    folder_id: args.transfer_id,
                    dest_root_grant: token,
                }),
            )
            .await?
            {
                ara_proto::ipc::v3::BodyV3::Success(()) => {}
                other => return Err(io::Error::other(format!("AcceptFolder failed: {other:?}"))),
            }
            req_id += 1;
            if !args.wait {
                println!(
                    "folder_id={} transfer_id={} state=Accepted",
                    args.transfer_id, args.transfer_id
                );
                return Ok(());
            }
            return wait_for_folder(
                &mut stream,
                &mut req_id,
                args.transfer_id,
                args.timeout_secs,
            )
            .await;
        }
        let parent = abs.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination path has no parent directory",
            )
        })?;
        let name = abs.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination path has no file name",
            )
        })?;
        let dest = std::fs::canonicalize(parent)?.join(name);
        let token = match c7_v2_call(
            &mut stream,
            req_id,
            ara_proto::ipc::v2::CommandV2::IssueFileGrant(ara_proto::ipc::v2::IssueFileGrant {
                purpose: ara_proto::ipc::v2::GrantPurpose::ReceiveDestination as i32,
                path: dest.to_string_lossy().into_owned(),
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
        req_id += 1;
        match c7_v1_call(
            &mut stream,
            req_id,
            ara_proto::ipc::Command::AcceptFile(ara_proto::ipc::AcceptFile {
                transfer_id: args.transfer_id,
                destination_grant: token,
            }),
        )
        .await?
        {
            ara_proto::ipc::Body::Success(()) => {}
            other => return Err(io::Error::other(format!("AcceptFile failed: {other:?}"))),
        }
        req_id += 1;
        if !args.wait {
            println!("transfer_id={} state=Accepted", args.transfer_id);
            return Ok(());
        }
        wait_for_transfer(
            &mut stream,
            &mut req_id,
            args.transfer_id,
            args.timeout_secs,
        )
        .await
    })
}

#[cfg(any(target_os = "linux", windows))]
fn run_decline(args: DeclineArgs) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(async move {
        let mut stream = connect_attach(&args.attach).await?;
        let mut req_id = fresh_cli_req_id()?;
        if is_folder_id(&mut stream, &mut req_id, args.transfer_id).await {
            match c7_v3_call(
                &mut stream,
                req_id,
                ara_proto::ipc::v3::CommandV3::DeclineFolder(args.transfer_id),
            )
            .await?
            {
                ara_proto::ipc::v3::BodyV3::Success(()) => {
                    println!(
                        "folder_id={} transfer_id={} state=Declined",
                        args.transfer_id, args.transfer_id
                    );
                    Ok(())
                }
                other => Err(io::Error::other(format!("DeclineFolder failed: {other:?}"))),
            }
        } else {
            match c7_v1_call(
                &mut stream,
                req_id,
                ara_proto::ipc::Command::DeclineFile(args.transfer_id),
            )
            .await?
            {
                ara_proto::ipc::Body::Success(()) => {
                    println!("transfer_id={} state=Declined", args.transfer_id);
                    Ok(())
                }
                other => Err(io::Error::other(format!("DeclineFile failed: {other:?}"))),
            }
        }
    })
}

#[cfg(any(target_os = "linux", windows))]
fn run_cancel(args: CancelArgs) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(async move {
        let mut stream = connect_attach(&args.attach).await?;
        let mut req_id = fresh_cli_req_id()?;
        if is_folder_id(&mut stream, &mut req_id, args.transfer_id).await {
            match c7_v3_call(
                &mut stream,
                req_id,
                ara_proto::ipc::v3::CommandV3::CancelFolder(args.transfer_id),
            )
            .await?
            {
                ara_proto::ipc::v3::BodyV3::Success(()) => {
                    println!(
                        "folder_id={} transfer_id={} state=Cancelled",
                        args.transfer_id, args.transfer_id
                    );
                    Ok(())
                }
                other => Err(io::Error::other(format!("CancelFolder failed: {other:?}"))),
            }
        } else {
            match c7_v1_call(
                &mut stream,
                req_id,
                ara_proto::ipc::Command::CancelTransfer(args.transfer_id),
            )
            .await?
            {
                ara_proto::ipc::Body::Success(()) => {
                    println!("transfer_id={} state=Cancelled", args.transfer_id);
                    Ok(())
                }
                other => Err(io::Error::other(format!(
                    "CancelTransfer failed: {other:?}"
                ))),
            }
        }
    })
}

#[cfg(any(target_os = "linux", windows))]
fn run_lan_discovery(args: LanDiscoveryArgs) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(async move {
        let mut stream = connect_attach(&args.attach).await?;
        let base = fresh_cli_req_id()?;
        let ipc_max = match c7_v2_call(
            &mut stream,
            base,
            ara_proto::ipc::v2::CommandV2::GetVersionInfo(()),
        )
        .await
        {
            Ok(ara_proto::ipc::v2::BodyV2::VersionInfo(info)) => info.ipc_max,
            _ => 0,
        };
        if ipc_max < 3 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "lan-discovery requires daemon C7 IPC v3",
            ));
        }
        let next_id = base
            .checked_add(1)
            .ok_or_else(|| io::Error::other("request id overflow"))?;
        let req_cmd = if !args.extra_port.is_empty() || args.allow_mdns {
            ara_proto::ipc::v3::CommandV3::SetLanDiscoveryV3(
                ara_proto::ipc::v3::SetLanDiscoveryV3 {
                    enabled: args.enable,
                    extra_udp_ports: args.extra_port.into_iter().map(u32::from).collect(),
                    allow_mdns: args.allow_mdns,
                },
            )
        } else {
            ara_proto::ipc::v3::CommandV3::SetLanDiscovery(args.enable)
        };
        match c7_v3_call(&mut stream, next_id, req_cmd).await? {
            ara_proto::ipc::v3::BodyV3::LanDiscovery(actual) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "lan_discovery_enabled": actual,
                    }))?
                );
                Ok(())
            }
            ara_proto::ipc::v3::BodyV3::Error(code) => Err(io::Error::other(format!(
                "lan-discovery failed: code={code}"
            ))),
            other => Err(io::Error::other(format!(
                "unexpected lan-discovery reply: {other:?}"
            ))),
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
                            initial_subnet_cidr: None,
                            initial_join_room_code: None,
                            allow_exit: args.allow_exit,
                            exit_allow_local_ports: args.exit_allow_local_port,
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
        Command::AppRoutes {
            attach,
            mode,
            exit_peer,
            dns_via_exit,
            paths,
        } => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .and_then(|runtime| {
                runtime.block_on(async move {
                    use ara_proto::ipc::v3::{AppRouteModeV3, BodyV3, CommandV3, SetAppRoutePolicyV3};
                    let parsed_mode = match mode.as_deref() {
                        Some("off") => AppRouteModeV3::Off,
                        Some("lan-only") => AppRouteModeV3::LanOnly,
                        Some("prefer-exit") => AppRouteModeV3::PreferExit,
                        Some("strict-exit") => AppRouteModeV3::StrictExit,
                        Some(other) => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!("invalid --mode {other:?} (use off|lan-only|prefer-exit|strict-exit)"),
                            ));
                        }
                        None => {
                            if paths.is_empty() {
                                AppRouteModeV3::Off
                            } else {
                                AppRouteModeV3::LanOnly
                            }
                        }
                    };
                    let mut stream = connect_attach(&attach).await?;
                    let base = fresh_cli_req_id()?;
                    let exit_peer_id = if let Some(sel) = exit_peer.as_deref() {
                        let snap = match c7_v1_call(
                            &mut stream,
                            base,
                            ara_proto::ipc::Command::GetSnapshot(()),
                        )
                        .await?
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
                            other => return Err(io::Error::other(format!("unexpected identity: {other:?}"))),
                        };
                        Some(bytes::Bytes::copy_from_slice(&resolve_peer_id(sel, &snap, &ident)?))
                    } else {
                        None
                    };
                    let ipc_max = match c7_v2_call(
                        &mut stream,
                        base + 2,
                        ara_proto::ipc::v2::CommandV2::GetVersionInfo(()),
                    )
                    .await
                    {
                        Ok(ara_proto::ipc::v2::BodyV2::VersionInfo(info)) => info.ipc_max,
                        _ => 0,
                    };
                    if ipc_max >= 3 {
                        match c7_v3_call(
                            &mut stream,
                            base + 3,
                            CommandV3::SetAppRoutePolicyV3(SetAppRoutePolicyV3 {
                                mode: parsed_mode as i32,
                                app_paths: paths,
                                exit_peer_id,
                                dns_via_exit,
                            }),
                        )
                        .await?
                        {
                            BodyV3::AppRoutePolicyStatusV3(s)
                                if s.active == (parsed_mode != AppRouteModeV3::Off) =>
                            {
                                println!("{}", s.detail);
                                Ok(())
                            }
                            BodyV3::AppRoutePolicyStatusV3(s) => Err(io::Error::other(s.detail)),
                            BodyV3::Error(e) => {
                                Err(io::Error::other(format!("app routing failed: {e}")))
                            }
                            _ => Err(io::Error::other("unexpected app routing reply")),
                        }
                    } else {
                        use ara_proto::ipc::v2::{BodyV2, CommandV2, SetAppRoutes};
                        let enabled = parsed_mode != AppRouteModeV3::Off && !paths.is_empty();
                        match c7_v2_call(
                            &mut stream,
                            base + 3,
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
                    }
                })
            }),
        #[cfg(any(target_os = "linux", windows))]
        Command::Acl(args) => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .and_then(|runtime| {
                if !args.allow && !args.deny {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "specify --allow or --deny",
                    ));
                }
                runtime.block_on(async move {
                    let mut stream = connect_attach(&args.attach).await?;
                    let base = fresh_cli_req_id()?;
                    let snap = match c7_v1_call(
                        &mut stream,
                        base,
                        ara_proto::ipc::Command::GetSnapshot(()),
                    )
                    .await?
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
                        other => return Err(io::Error::other(format!("unexpected identity: {other:?}"))),
                    };
                    let peer_id = resolve_peer_id(&args.peer, &snap, &ident)?;
                    let allow_network = args.allow;
                    match c7_v3_call(
                        &mut stream,
                        base + 2,
                        ara_proto::ipc::v3::CommandV3::SetPeerNetworkAclV3(
                            ara_proto::ipc::v3::SetPeerNetworkAclV3 {
                                peer_id: bytes::Bytes::copy_from_slice(&peer_id),
                                allow_network,
                            },
                        ),
                    )
                    .await?
                    {
                        ara_proto::ipc::v3::BodyV3::Success(()) => {
                            println!(
                                "peer={} allow_network={allow_network}",
                                hex::encode(peer_id)
                            );
                            Ok(())
                        }
                        ara_proto::ipc::v3::BodyV3::Error(code) => {
                            Err(io::Error::other(format!("acl failed: code={code}")))
                        }
                        other => Err(io::Error::other(format!("unexpected acl reply: {other:?}"))),
                    }
                })
            }),
        #[cfg(any(target_os = "linux", windows))]
        Command::Exit(args) => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .and_then(|runtime| {
                runtime.block_on(async move {
                    let mut stream = connect_attach(&args.attach).await?;
                    let base = fresh_cli_req_id()?;
                    match c7_v3_call(
                        &mut stream,
                        base,
                        ara_proto::ipc::v3::CommandV3::SetExitServiceV3(
                            ara_proto::ipc::v3::SetExitServiceV3 {
                                allow_exit: args.enable,
                                allow_local_ports: args
                                    .allow_local_port
                                    .into_iter()
                                    .map(u32::from)
                                    .collect(),
                            },
                        ),
                    )
                    .await?
                    {
                        ara_proto::ipc::v3::BodyV3::Success(()) => {
                            println!("allow_exit={}", args.enable);
                            Ok(())
                        }
                        ara_proto::ipc::v3::BodyV3::Error(code) => {
                            Err(io::Error::other(format!("exit failed: code={code}")))
                        }
                        other => Err(io::Error::other(format!("unexpected exit reply: {other:?}"))),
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
        Command::FileGrant(args) => run_file_grant(args),
        #[cfg(any(target_os = "linux", windows))]
        Command::Accept(args) => run_accept(args),
        #[cfg(any(target_os = "linux", windows))]
        Command::Decline(args) => run_decline(args),
        #[cfg(any(target_os = "linux", windows))]
        Command::Cancel(args) => run_cancel(args),
        #[cfg(any(target_os = "linux", windows))]
        Command::LanDiscovery(args) => run_lan_discovery(args),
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
            .is_err()
        );
    }
}
