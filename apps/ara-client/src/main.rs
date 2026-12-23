use clap::{Args, Parser, Subcommand};
use ipnet::Ipv4Net;
use std::{io, num::NonZeroU32, process::ExitCode};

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
        /// Live PID supplied by your trusted daemon launcher or supervisor.
        #[arg(long, value_parser = clap::value_parser!(i32).range(1..))]
        daemon_pid: i32,
    },
    /// Read one C7 snapshot from an already running trusted Windows daemon.
    #[cfg(windows)]
    Snapshot {
        /// Live PID supplied by your trusted daemon launcher or supervisor.
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        daemon_pid: u32,
    },
    /// Serve only the real idle state to the trusted native parent over Linux C7.
    #[cfg(target_os = "linux")]
    SnapshotServe {
        /// Inherited connected end of a Unix socketpair created by the live parent.
        #[arg(long, value_parser = clap::value_parser!(i32).range(3..))]
        supervisor_fd: i32,
    },
    /// Serve only the real idle state to the trusted native parent over Windows C7.
    #[cfg(windows)]
    SnapshotServe {
        /// Live same-user parent PID supplied by the trusted native desktop launcher.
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
    /// Headless C6 v2 multi-stream persistent file transfer over authenticated QUIC.
    #[cfg(any(target_os = "linux", windows))]
    File {
        #[command(subcommand)]
        command: Box<file_cli::FileCommand>,
    },
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Args)]
struct DaemonArgs {
    /// Private state directory (0700 on Unix) storing persisted C7 revision/range/write journals.
    #[arg(long)]
    state_dir: std::path::PathBuf,
    /// Optional isolated Unix socket path (Linux only; parent directory must be 0700).
    #[cfg(target_os = "linux")]
    #[arg(long)]
    socket_path: Option<std::path::PathBuf>,
    /// Optional isolated Windows named pipe path (must start with `\\.\pipe\ara-`).
    #[cfg(windows)]
    #[arg(long)]
    pipe_name: Option<String>,
    /// Optional single authorized client PID; when omitted, any live same-user process may connect.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    allowed_client_pid: Option<u32>,
    /// Optional trusted parent PID; daemon exits cleanly when that process exits.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    parent_pid: Option<u32>,
    /// Emit a single 0x01 readiness byte to stdout after binding the local IPC endpoint.
    #[arg(long)]
    signal_ready: bool,
    /// Optional loopback `ara-control` URL (`http://127.0.0.1:<port>` or `http://[::1]:<port>`).
    #[arg(long)]
    control_url: Option<String>,
    /// Optional pinned 32-byte Ed25519 control authority public key in hex (requires `--control-url`).
    #[arg(long, requires = "control_url")]
    authority_peer_id: Option<String>,
    /// Display name sent when registering this device with `ara-control`.
    #[arg(long, default_value = "ara-client")]
    display_name: String,
}

#[derive(Subcommand)]
enum TunCommand {
    /// Count packets on a fresh TUN inside an explicitly isolated Linux lab.
    Observe(Observe),
}

#[derive(Args)]
struct Observe {
    /// IPv4 address/prefix assigned to the ephemeral device; /0 is forbidden.
    #[arg(long)]
    address: Ipv4Net,
    /// Stop after this many packets. Payloads are never printed.
    #[arg(long, default_value = "1")]
    packets: NonZeroU32,
    /// End the observation, including any recovery, within this total time.
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=3600))]
    timeout_secs: u64,
    /// Restore only the fixed private route 198.19.0.0/24 in the isolated TUN lab.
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

#[cfg(target_os = "linux")]
fn snapshot(daemon_pid: i32) -> io::Result<()> {
    snapshot_with_pid(daemon_pid)
}

#[cfg(windows)]
fn snapshot(daemon_pid: u32) -> io::Result<()> {
    snapshot_with_pid(daemon_pid)
}

#[cfg(any(target_os = "linux", windows))]
fn snapshot_with_pid(
    #[cfg(target_os = "linux")] daemon_pid: i32,
    #[cfg(windows)] daemon_pid: u32,
) -> io::Result<()> {
    use std::io::Write;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    let report = runtime.block_on(ara_client::ipc::get_snapshot(daemon_pid))?;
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

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        #[cfg(any(target_os = "linux", windows))]
        Command::Snapshot { daemon_pid } => snapshot(daemon_pid),
        #[cfg(target_os = "linux")]
        Command::SnapshotServe { supervisor_fd } => snapshot_service::run(supervisor_fd),
        #[cfg(windows)]
        Command::SnapshotServe { parent_pid } => snapshot_service_windows::run(parent_pid),
        Command::Tun {
            command: TunCommand::Observe(args),
        } => observe(args),
        #[cfg(any(target_os = "linux", windows))]
        Command::Daemon(args) => args
            .authority_peer_id
            .as_deref()
            .map(|hex_id| {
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
            .and_then(|authority_peer_id| {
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
                })
            }),
        #[cfg(any(target_os = "linux", windows))]
        Command::File { command } => file_cli::run(*command),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ara-client: {:?}: {e}", e.kind());
            ExitCode::FAILURE
        }
    }
}
