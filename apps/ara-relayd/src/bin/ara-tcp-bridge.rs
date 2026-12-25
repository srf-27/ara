//! Independent transparent TCP 443 byte bridge process (S4-3).
//!
//! Forwards opaque TCP byte streams to a configured upstream endpoint without
//! terminating end-to-end TLS, enforcing 16-32 KiB buffers and 2-5 s write timeouts.

use ara_relay::tcp_bridge::{
    DEFAULT_BUFFER_BYTES, DEFAULT_MAX_BRIDGES, DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_CONTROL_CONNS,
    DEFAULT_MAX_HANDSHAKES, DEFAULT_MAX_TOMBSTONES, PairedTcpBridgeConfig, PairedTcpBridgeServer,
    TcpBridgeConfig, TcpBridgeServer,
};
use clap::Parser;
use metrics_exporter_prometheus::PrometheusBuilder;
use std::{
    io::{self, Read},
    net::SocketAddr,
    num::NonZeroU32,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(about = "Transparent TCP 443 byte bridge without TLS termination")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:443")]
    bind: SocketAddr,
    #[arg(long)]
    metrics_bind: Option<SocketAddr>,
    #[arg(long, conflicts_with_all = ["paired", "ticket_key_file", "max_handshakes", "max_control_conns", "max_bridges"])]
    upstream: Option<SocketAddr>,
    #[arg(long)]
    paired: bool,
    #[arg(long, requires = "paired")]
    ticket_key_file: Option<PathBuf>,
    #[arg(long, default_value_t = DEFAULT_BUFFER_BYTES)]
    buffer_bytes: usize,
    #[arg(long, default_value_t = 3)]
    write_timeout_secs: u64,
    #[arg(long, default_value_t = 3)]
    connect_timeout_secs: u64,
    #[arg(long, conflicts_with = "paired")]
    max_connections: Option<usize>,
    #[arg(long, conflicts_with = "paired")]
    connects_per_sec_per_ip: Option<NonZeroU32>,
    #[arg(long, requires = "paired")]
    max_handshakes: Option<usize>,
    #[arg(long, requires = "paired")]
    max_control_conns: Option<usize>,
    #[arg(long, requires = "paired")]
    max_bridges: Option<usize>,
}

fn read_secret_file(path: &Path) -> io::Result<[u8; 32]> {
    const MAX_KEY_FILE_BYTES: u64 = 256;
    let file = std::fs::File::open(path)?;
    let mut raw = String::new();
    file.take(MAX_KEY_FILE_BYTES + 1).read_to_string(&mut raw)?;
    if raw.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ticket key file exceeds 256 bytes",
        ));
    }
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ticket key file must contain 64 hex characters",
        ));
    }
    let mut key = [0u8; 32];
    for (i, slot) in key.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid ticket key hex"))?;
    }
    Ok(key)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(EnvFilter::from_default_env())
        .try_init();
    let args = Args::parse();
    if let Some(metrics_bind) = args.metrics_bind {
        PrometheusBuilder::new()
            .with_http_listener(metrics_bind)
            .install()?;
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
            ticket_secret,
            boot_id: None,
        };
        let server = PairedTcpBridgeServer::bind(args.bind, config).await?;
        println!("addr={}", server.local_addr()?);
        println!("boot_id={}", server.boot_id());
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
