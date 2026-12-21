use ara_relay::{
    MAX_FRAME, Relay, VerifiedRoute,
    allocation::{DEFAULT_MAX_ALLOCATIONS, DEFAULT_MAX_ROUTES},
    region_pair::{RegionId, RegionPeer},
};
use ara_relayd::server::{BoundDynamicRelay, DynamicRelayConfig, read_admin_key_file};
use clap::Parser;
use std::{
    io::{self, Read},
    net::SocketAddr,
    num::NonZeroU32,
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, sync::watch};

#[derive(Parser)]
#[command(about = "Ara UDP relay daemon (static loopback stdin mode or --dynamic mode)")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:0")]
    bind: SocketAddr,
    #[arg(long, default_value = "2000000")]
    bytes_per_second: NonZeroU32,
    #[arg(long)]
    dynamic: bool,
    #[arg(long, default_value = "127.0.0.1:0")]
    control_bind: SocketAddr,
    #[arg(long)]
    admin_key_file: Option<PathBuf>,
    #[arg(long)]
    region: Option<String>,
    #[arg(long = "peer-region")]
    peer_regions: Vec<String>,
    #[arg(long, default_value_t = DEFAULT_MAX_ALLOCATIONS)]
    max_allocations: usize,
    #[arg(long, default_value_t = DEFAULT_MAX_ROUTES)]
    max_routes: usize,
    #[arg(long, default_value = "16")]
    control_ops_per_sec: NonZeroU32,
}

fn key(input: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    if input.len() != 64 || !input.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("route keys must be 32-byte hex".into());
    }
    let mut key = [0; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&input[i * 2..i * 2 + 2], 16).map_err(|_| "invalid route key")?;
    }
    Ok(key)
}

fn read_routes(bind: SocketAddr) -> Result<Vec<VerifiedRoute>, Box<dyn std::error::Error>> {
    const MAX_CONFIG: usize = 256 * 1024;
    let mut config = String::new();
    io::stdin()
        .take(MAX_CONFIG as u64 + 1)
        .read_to_string(&mut config)?;
    if config.len() > MAX_CONFIG {
        return Err("route configuration exceeds 256 KiB".into());
    }
    let mut routes = Vec::new();
    for line in config.lines().filter(|line| !line.trim().is_empty()) {
        let fields: Vec<_> = line.split_ascii_whitespace().take(7).collect();
        let [
            src,
            dst,
            incoming_handle,
            incoming_key,
            outgoing_handle,
            outgoing_key,
        ] = fields.as_slice()
        else {
            return Err("expected source destination inbound-handle inbound-key outbound-handle outbound-key".into());
        };
        let source: SocketAddr = src.parse().map_err(|_| "invalid route source address")?;
        let destination: SocketAddr = dst
            .parse()
            .map_err(|_| "invalid route destination address")?;
        if !source.ip().is_loopback() || !destination.ip().is_loopback() {
            return Err("static relay routes require loopback endpoints".into());
        }
        if source.is_ipv4() != bind.is_ipv4() || destination.is_ipv4() != bind.is_ipv4() {
            return Err("route endpoints must use the listener address family".into());
        }
        routes.push(VerifiedRoute {
            source,
            destination,
            incoming_handle: incoming_handle
                .parse()
                .map_err(|_| "invalid inbound handle")?,
            incoming_key: key(incoming_key)?,
            outgoing_handle: outgoing_handle
                .parse()
                .map_err(|_| "invalid outbound handle")?,
            outgoing_key: key(outgoing_key)?,
        });
        if routes.len() > 1024 {
            return Err("too many relay routes".into());
        }
    }
    Ok(routes)
}

fn parse_peer_region(raw: &str) -> Result<RegionPeer, Box<dyn std::error::Error>> {
    let (region, addr) = raw
        .split_once('=')
        .ok_or("peer-region must have form REGION=IP:PORT")?;
    let region = RegionId::new(region).map_err(|_| "invalid peer region id")?;
    let addr: SocketAddr = addr.parse().map_err(|_| "invalid peer region address")?;
    Ok(RegionPeer { region, addr })
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if args.dynamic {
        let key_path = args
            .admin_key_file
            .ok_or("--dynamic requires --admin-key-file")?;
        let admin_key = read_admin_key_file(&key_path)?;
        let region = args
            .region
            .map(|r| RegionId::new(r).map_err(|_| "invalid --region id"))
            .transpose()?;
        let peer_regions = args
            .peer_regions
            .iter()
            .map(|raw| parse_peer_region(raw))
            .collect::<Result<Vec<_>, _>>()?;
        let server = BoundDynamicRelay::bind(DynamicRelayConfig {
            udp_bind: args.bind,
            control_bind: args.control_bind,
            admin_key,
            max_allocations: args.max_allocations,
            max_routes: args.max_routes,
            global_bytes_per_sec: args.bytes_per_second,
            control_ops_per_sec: args.control_ops_per_sec,
            region,
            peer_regions,
        })
        .await?;
        println!("udp={}", server.udp_addr());
        println!("control={}", server.control_addr());
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = tx.send(true);
        });
        server.serve(rx).await?;
        return Ok(());
    }
    if !args.bind.ip().is_loopback() {
        return Err("non-loopback listener requires a verified allocation provider".into());
    }
    let routes = read_routes(args.bind)?;
    let socket = UdpSocket::bind(args.bind).await?;
    let start = Instant::now();
    let mut relay = Relay::new(routes, args.bytes_per_second, start)?;
    println!("{}", socket.local_addr()?);

    let mut frame = [0; MAX_FRAME + 1];
    let deadline = tokio::time::Instant::from_std(start + Duration::from_secs(60));
    let stop = tokio::signal::ctrl_c();
    tokio::pin!(stop);
    loop {
        let (len, source) = tokio::select! {
            result = &mut stop => return result.map_err(Into::into),
            packet = tokio::time::timeout_at(deadline, socket.recv_from(&mut frame)) => match packet {
                Ok(Ok(packet)) => packet,
                Ok(Err(err)) if cfg!(windows) && matches!(err.raw_os_error(), Some(10040 | 10054)) => continue,
                Ok(Err(err)) => return Err(err.into()),
                Err(_) => return Ok(()),
            },
        };
        let packet = &mut frame[..len];
        if let Ok(destination) = relay.forward(source, packet, Instant::now())
            && let Err(err) = socket.try_send_to(packet, destination)
            && err.kind() != io::ErrorKind::WouldBlock
        {
            tracing::debug!(kind = ?err.kind(), "relay send failed");
        }
    }
}
