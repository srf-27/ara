//! Independent transparent TCP 443 byte bridge process (S4-3).
//!
//! Forwards opaque TCP byte streams to a configured upstream endpoint without
//! terminating end-to-end TLS, enforcing 16-32 KiB buffers and 2-5 s write timeouts.

use ara_relay::tcp_bridge::{
    DEFAULT_BUFFER_BYTES, DEFAULT_MAX_BRIDGES, DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_CONTROL_CONNS,
    DEFAULT_MAX_HANDSHAKES, DEFAULT_MAX_TOMBSTONES, DEFAULT_PAIRED_CONNECTS_PER_SEC_PER_IP,
    PairedTcpBridgeConfig, PairedTcpBridgeServer, TcpBridgeConfig, TcpBridgeServer,
};
use clap::Parser;
use metrics_exporter_prometheus::PrometheusBuilder;
use std::{
    io,
    net::SocketAddr,
    num::NonZeroU32,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "ara-tcp-bridge",
    version,
    about = "Transparent TCP 443 byte bridge without TLS termination"
)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:443")]
    bind: SocketAddr,
    /// Optional unauthenticated Prometheus metrics HTTP listener (prefer loopback + SSH tunnel).
    #[arg(long)]
    metrics_bind: Option<SocketAddr>,
    #[arg(long, conflicts_with_all = ["paired", "ticket_key_file", "control_bind", "max_handshakes", "max_control_conns", "max_bridges"])]
    upstream: Option<SocketAddr>,
    #[arg(long)]
    paired: bool,
    #[arg(long, requires = "paired")]
    ticket_key_file: Option<PathBuf>,
    /// Optional loopback-only authenticated control port for live `boot_id` queries.
    #[arg(long, requires = "paired")]
    control_bind: Option<SocketAddr>,
    #[arg(long, default_value_t = DEFAULT_BUFFER_BYTES)]
    buffer_bytes: usize,
    #[arg(long, default_value_t = 3)]
    write_timeout_secs: u64,
    #[arg(long, default_value_t = 3)]
    connect_timeout_secs: u64,
    #[arg(long, conflicts_with = "paired")]
    max_connections: Option<usize>,
    #[arg(long)]
    connects_per_sec_per_ip: Option<NonZeroU32>,
    #[arg(long, requires = "paired")]
    max_handshakes: Option<usize>,
    #[arg(long, requires = "paired")]
    max_control_conns: Option<usize>,
    #[arg(long, requires = "paired")]
    max_bridges: Option<usize>,
}

fn read_secret_file(path: &Path) -> io::Result<[u8; 32]> {
    ara_relayd::server::read_admin_key_file(path)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(EnvFilter::from_default_env())
        .try_init();
    let args = Args::parse();
    if let Some(metrics_bind) = args.metrics_bind {
        if !metrics_bind.ip().is_loopback() {
            let msg = format!(
                "warning: --metrics-bind {metrics_bind} exposes unauthenticated metrics on a non-loopback address"
            );
            eprintln!("{msg}");
            tracing::warn!(%metrics_bind, "metrics listener is unauthenticated on non-loopback address");
        }
        PrometheusBuilder::new()
            .with_http_listener(metrics_bind)
            .install()?;
        register_bridge_metrics();
    }
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = tx.send(true);
    });
    if args.paired {
        let key_path = args
            .ticket_key_file
            .ok_or("--paired requires --ticket-key-file")?;
        let ticket_secret = read_secret_file(&key_path)?;
        let config = PairedTcpBridgeConfig {
            buffer_bytes: args.buffer_bytes,
            write_timeout: Duration::from_secs(args.write_timeout_secs),
            handshake_timeout: Duration::from_secs(args.connect_timeout_secs),
            max_handshakes: args.max_handshakes.unwrap_or(DEFAULT_MAX_HANDSHAKES),
            max_control_conns: args.max_control_conns.unwrap_or(DEFAULT_MAX_CONTROL_CONNS),
            max_bridges: args.max_bridges.unwrap_or(DEFAULT_MAX_BRIDGES),
            max_tombstones: DEFAULT_MAX_TOMBSTONES,
            connects_per_sec_per_ip: args.connects_per_sec_per_ip.unwrap_or_else(|| {
                NonZeroU32::new(DEFAULT_PAIRED_CONNECTS_PER_SEC_PER_IP).expect("non-zero")
            }),
            ticket_secret,
            boot_id: None,
            control_bind: args.control_bind,
        };
        let server = PairedTcpBridgeServer::bind(args.bind, config).await?;
        println!("addr={}", server.local_addr()?);
        println!("boot_id={}", server.boot_id());
        if let Some(ctrl_addr) = server.control_local_addr()? {
            println!("control_addr={ctrl_addr}");
        }
        server.serve(rx).await?;
        return Ok(());
    }
    let upstream = args
        .upstream
        .ok_or("--upstream is required unless --paired is set")?;
    let config = TcpBridgeConfig {
        upstream,
        buffer_bytes: args.buffer_bytes,
        write_timeout: Duration::from_secs(args.write_timeout_secs),
        connect_timeout: Duration::from_secs(args.connect_timeout_secs),
        max_connections: args.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS),
        connects_per_sec_per_ip: args
            .connects_per_sec_per_ip
            .unwrap_or_else(|| NonZeroU32::new(32).expect("non-zero")),
    };
    let server = TcpBridgeServer::bind(args.bind, config).await?;
    println!("{}", server.local_addr()?);
    server.serve(rx).await?;
    Ok(())
}

fn register_bridge_metrics() {
    metrics::counter!("ara_tcp_bridge_connections_total").increment(0);
    metrics::counter!("ara_tcp_bridge_bytes_total").increment(0);
    metrics::counter!("ara_tcp_bridge_errors_total").increment(0);
}

#[test]
fn idle_metrics_include_zero_counters() {
    let recorder = PrometheusBuilder::new().build_recorder();
    metrics::with_local_recorder(&recorder, register_bridge_metrics);
    let text = recorder.handle().render();
    for field in ["connections", "bytes", "errors"] {
        assert!(
            text.contains(&format!("ara_tcp_bridge_{field}_total 0\n")),
            "{text}"
        );
    }
}
