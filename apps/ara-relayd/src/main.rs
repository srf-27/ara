use ara_relay::{
    MAX_FRAME, Relay, VerifiedRoute,
    allocation::{DEFAULT_MAX_ALLOCATIONS, DEFAULT_MAX_ROUTES},
    egress::{
        DEFAULT_DEST_QUEUE_BYTES, DEFAULT_DEST_QUEUE_PACKETS, DEFAULT_GLOBAL_PENDING_BYTES,
        DEFAULT_MAX_PACKET_AGE,
    },
    region_pair::{RegionId, RegionPeer},
};
use ara_relayd::server::{
    BoundDynamicRelay, DynamicRelayConfig, EgressBudgets, read_admin_key_file,
};
use clap::Parser;
use metrics_exporter_prometheus::PrometheusBuilder;
use std::{
    io::{self, Read},
    net::SocketAddr,
    num::NonZeroU32,
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, sync::watch};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    version,
    about = "Ara UDP relay daemon (static loopback stdin mode or --dynamic mode)"
)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:0")]
    bind: SocketAddr,
    #[arg(long, default_value = "1000000000")]
    bytes_per_second: NonZeroU32,
    /// Optional unauthenticated Prometheus metrics HTTP listener (prefer loopback + SSH tunnel).
    #[arg(long)]
    metrics_bind: Option<SocketAddr>,
    #[arg(long)]
    dynamic: bool,
    #[arg(long, requires = "dynamic")]
    control_bind: Option<SocketAddr>,
    #[arg(long, requires = "dynamic")]
    admin_key_file: Option<PathBuf>,
    #[arg(long, requires = "dynamic")]
    region: Option<String>,
    #[arg(long = "peer-region", requires = "dynamic")]
    peer_regions: Vec<String>,
    #[arg(long, requires = "dynamic")]
    max_allocations: Option<usize>,
    #[arg(long, requires = "dynamic")]
    max_routes: Option<usize>,
    #[arg(long, requires = "dynamic")]
    control_ops_per_sec: Option<NonZeroU32>,
    #[arg(long, requires = "dynamic")]
    egress_global_bytes: Option<usize>,
    #[arg(long, requires = "dynamic")]
    egress_per_dest_bytes: Option<usize>,
    #[arg(long, requires = "dynamic")]
    egress_per_dest_packets: Option<usize>,
    #[arg(long, requires = "dynamic")]
    egress_max_age_ms: Option<u64>,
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Single-threaded runtime eliminates cross-core wake/steal jitter for the single-actor relay loop.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async_main())
}

async fn async_main() -> Result<(), Box<dyn std::error::Error>> {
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
    }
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
        let egress_budgets = (args.egress_global_bytes.is_some()
            || args.egress_per_dest_bytes.is_some()
            || args.egress_per_dest_packets.is_some()
            || args.egress_max_age_ms.is_some())
        .then_some(EgressBudgets {
            max_global_bytes: args
                .egress_global_bytes
                .unwrap_or(DEFAULT_GLOBAL_PENDING_BYTES),
            max_dest_bytes: args
                .egress_per_dest_bytes
                .unwrap_or(DEFAULT_DEST_QUEUE_BYTES),
            max_dest_packets: args
                .egress_per_dest_packets
                .unwrap_or(DEFAULT_DEST_QUEUE_PACKETS),
            max_packet_age: args
                .egress_max_age_ms
                .map(Duration::from_millis)
                .unwrap_or(DEFAULT_MAX_PACKET_AGE),
        });
        let server = BoundDynamicRelay::bind(DynamicRelayConfig {
            udp_bind: args.bind,
            control_bind: args
                .control_bind
                .unwrap_or_else(|| "127.0.0.1:0".parse().expect("loopback addr")),
            admin_key,
            max_allocations: args.max_allocations.unwrap_or(DEFAULT_MAX_ALLOCATIONS),
            max_routes: args.max_routes.unwrap_or(DEFAULT_MAX_ROUTES),
            global_bytes_per_sec: args.bytes_per_second,
            control_ops_per_sec: args
                .control_ops_per_sec
                .unwrap_or_else(|| NonZeroU32::new(16).expect("non-zero")),
            region,
            peer_regions,
            egress_budgets,
        })
        .await?;
        println!("udp={}", server.udp_addr());
        println!("control={}", server.control_addr());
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
    let (stop_tx, mut stop_rx) = watch::channel(false);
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
        let _ = stop_tx.send(true);
    });
    loop {
        let (len, source) = tokio::select! {
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    return Ok(());
                }
                continue;
            }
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
        metrics::counter!("ara_relay_packets_forwarded_total").increment(1);
    }
}
