//! Independent transparent TCP 443 byte bridge process (S4-3).
//!
//! Forwards opaque TCP byte streams to a configured upstream endpoint without
//! terminating end-to-end TLS, enforcing 16-32 KiB buffers and 2-5 s write timeouts.

use ara_relay::tcp_bridge::{
    DEFAULT_BUFFER_BYTES, DEFAULT_MAX_CONNECTIONS, TcpBridgeConfig, TcpBridgeServer,
};
use clap::Parser;
use std::{net::SocketAddr, num::NonZeroU32, time::Duration};
use tokio::sync::watch;

#[derive(Parser)]
#[command(about = "Transparent TCP 443 byte bridge without TLS termination")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:443")]
    bind: SocketAddr,
    #[arg(long)]
    upstream: SocketAddr,
    #[arg(long, default_value_t = DEFAULT_BUFFER_BYTES)]
    buffer_bytes: usize,
    #[arg(long, default_value_t = 3)]
    write_timeout_secs: u64,
    #[arg(long, default_value_t = 3)]
    connect_timeout_secs: u64,
    #[arg(long, default_value_t = DEFAULT_MAX_CONNECTIONS)]
    max_connections: usize,
    #[arg(long, default_value = "32")]
    connects_per_sec_per_ip: NonZeroU32,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let config = TcpBridgeConfig {
        upstream: args.upstream,
        buffer_bytes: args.buffer_bytes,
        write_timeout: Duration::from_secs(args.write_timeout_secs),
        connect_timeout: Duration::from_secs(args.connect_timeout_secs),
        max_connections: args.max_connections,
        connects_per_sec_per_ip: args.connects_per_sec_per_ip,
    };
    let server = TcpBridgeServer::bind(args.bind, config).await?;
    println!("{}", server.local_addr()?);

    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = tx.send(true);
    });
    server.serve(rx).await?;
    Ok(())
}
