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
    /// Headless C6 v2 multi-stream persistent file transfer over authenticated QUIC.
    #[cfg(any(target_os = "linux", windows))]
    File {
        #[command(subcommand)]
        command: Box<file_cli::FileCommand>,
    },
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
