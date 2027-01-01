//! Transparent TCP 443 byte bridge (S4-3).
//!
//! Forwards opaque TCP byte streams without terminating end-to-end TLS, with bounded
//! 16-256 KiB per-direction buffers, 2-5 s write timeouts, 60 s idle read timeouts,
//! bounded concurrency, and memory-bounded per-IP connection rate limiting.

use crate::{BoundedIpLimiter, MAX_LIMITER_KEYS};
use ara_identity::{hmac_sha256_128, verify_hmac_sha256_128};
use ara_proto::ErrorCode;
use std::{
    collections::HashMap,
    fmt, io,
    net::SocketAddr,
    num::NonZeroU32,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    time::timeout,
};
use zeroize::Zeroizing;

pub const MIN_BUFFER_BYTES: usize = 16 * 1024;
pub const MAX_BUFFER_BYTES: usize = 256 * 1024;
pub const DEFAULT_BUFFER_BYTES: usize = 128 * 1024;
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub const MIN_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
pub const MAX_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(3);
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const DEFAULT_MAX_CONNECTIONS: usize = 4096;

pub const DEFAULT_MAX_HANDSHAKES: usize = 256;
pub const DEFAULT_MAX_CONTROL_CONNS: usize = 20_000;
pub const DEFAULT_MAX_BRIDGES: usize = 10_000;
pub const DEFAULT_MAX_TOMBSTONES: usize = 65_536;
pub const DEFAULT_PAIRED_CONNECTS_PER_SEC_PER_IP: u32 = 64;
pub const BRIDGE_TICKET_LEN: usize = 1 + 1 + 1 + 8 + 16 + 8 + 16; // 51 B
const TICKET_VERSION: u8 = 1;
const TICKET_DOMAIN: &[u8] = b"Ara-Tcp-Bridge-Ticket-v1\0";
pub const BOOT_ID_REQ_DOMAIN: &[u8] = b"Ara-Tcp-Bridge-BootId-Req-v1\0";
pub const BOOT_ID_RESP_DOMAIN: &[u8] = b"Ara-Tcp-Bridge-BootId-Resp-v1\0";
pub const BOOT_ID_CTRL_VER: u8 = 1;
pub const BOOT_ID_CTRL_NONCE_LEN: usize = 16;
pub const BOOT_ID_REQ_LEN: usize = 1 + BOOT_ID_CTRL_NONCE_LEN + 16; // 33 B
pub const BOOT_ID_RESP_LEN: usize = 1 + BOOT_ID_CTRL_NONCE_LEN + 8 + 16; // 41 B
pub const STATUS_OK: u8 = 0x00;
pub const STATUS_EXPIRED: u8 = 0x01;
pub const STATUS_CAPACITY: u8 = 0x02;
pub const STATUS_CONFLICT: u8 = 0x03;

#[derive(Clone, Copy, Debug)]
pub struct TcpBridgeConfig {
    pub upstream: SocketAddr,
    pub buffer_bytes: usize,
    pub write_timeout: Duration,
    pub connect_timeout: Duration,
    pub max_connections: usize,
    pub connects_per_sec_per_ip: NonZeroU32,
}

impl TcpBridgeConfig {
    pub fn new(upstream: SocketAddr) -> Self {
        Self {
            upstream,
            buffer_bytes: DEFAULT_BUFFER_BYTES,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            connects_per_sec_per_ip: NonZeroU32::new(32).expect("non-zero"),
        }
    }

    pub fn validate(&self) -> Result<(), ErrorCode> {
        if self.upstream.port() == 0
            || !(MIN_BUFFER_BYTES..=MAX_BUFFER_BYTES).contains(&self.buffer_bytes)
            || self.write_timeout < MIN_WRITE_TIMEOUT
            || self.write_timeout > MAX_WRITE_TIMEOUT
            || self.connect_timeout.is_zero()
            || self.connect_timeout > Duration::from_secs(10)
            || self.max_connections == 0
        {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpBridgeStatsSnapshot {
    pub active_connections: usize,
    pub accepted_total: u64,
    pub rejected_rate_limit: u64,
    pub rejected_capacity: u64,
    pub upstream_connect_errors: u64,
    pub write_timeouts: u64,
    pub bytes_client_to_upstream: u64,
    pub bytes_upstream_to_client: u64,
}

#[derive(Default)]
struct TcpBridgeStats {
    active_connections: AtomicUsize,
    accepted_total: AtomicU64,
    rejected_rate_limit: AtomicU64,
    rejected_capacity: AtomicU64,
    upstream_connect_errors: AtomicU64,
    write_timeouts: AtomicU64,
    bytes_client_to_upstream: AtomicU64,
    bytes_upstream_to_client: AtomicU64,
}

impl TcpBridgeStats {
    fn snapshot(&self) -> TcpBridgeStatsSnapshot {
        TcpBridgeStatsSnapshot {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            accepted_total: self.accepted_total.load(Ordering::Relaxed),
            rejected_rate_limit: self.rejected_rate_limit.load(Ordering::Relaxed),
            rejected_capacity: self.rejected_capacity.load(Ordering::Relaxed),
            upstream_connect_errors: self.upstream_connect_errors.load(Ordering::Relaxed),
            write_timeouts: self.write_timeouts.load(Ordering::Relaxed),
            bytes_client_to_upstream: self.bytes_client_to_upstream.load(Ordering::Relaxed),
            bytes_upstream_to_client: self.bytes_upstream_to_client.load(Ordering::Relaxed),
        }
    }
}

/// Handle to inspect live bridge counters from outside the accept loop.
#[derive(Clone)]
pub struct TcpBridgeMetrics {
    stats: Arc<TcpBridgeStats>,
}

impl TcpBridgeMetrics {
    pub fn snapshot(&self) -> TcpBridgeStatsSnapshot {
        self.stats.snapshot()
    }
}

/// Transparent TCP byte bridge serving an already-bound listener.
pub struct TcpBridgeServer {
    listener: TcpListener,
    config: TcpBridgeConfig,
    limiter: BoundedIpLimiter,
    permits: Arc<Semaphore>,
    stats: Arc<TcpBridgeStats>,
}

impl TcpBridgeServer {
    pub async fn bind(bind_addr: SocketAddr, config: TcpBridgeConfig) -> io::Result<Self> {
        config.validate().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TCP bridge configuration",
            )
        })?;
        let listener = TcpListener::bind(bind_addr).await?;
        Ok(Self {
            listener,
            config,
            limiter: BoundedIpLimiter::new(
                config.connects_per_sec_per_ip,
                MAX_LIMITER_KEYS,
                Instant::now(),
            ),
            permits: Arc::new(Semaphore::new(config.max_connections)),
            stats: Arc::new(TcpBridgeStats::default()),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn metrics(&self) -> TcpBridgeMetrics {
        TcpBridgeMetrics {
            stats: Arc::clone(&self.stats),
        }
    }

    /// Run the accept loop until `shutdown` transitions to `true`.
    pub async fn serve(mut self, mut shutdown: watch::Receiver<bool>) -> io::Result<()> {
        loop {
            let accepted = tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                res = self.listener.accept() => res,
            };
            let (client, peer_addr) = match accepted {
                Ok(conn) => conn,
                Err(err) => {
                    tracing::warn!(error = %err, "tcp bridge accept error; backing off");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            metrics::counter!("ara_tcp_bridge_connections_total").increment(1);
            if !self.limiter.check_key(peer_addr.ip(), Instant::now()) {
                metrics::counter!("ara_tcp_bridge_errors_total").increment(1);
                self.stats
                    .rejected_rate_limit
                    .fetch_add(1, Ordering::Relaxed);
                drop(client);
                continue;
            }
            let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() else {
                self.stats.rejected_capacity.fetch_add(1, Ordering::Relaxed);
                drop(client);
                continue;
            };
            self.stats.accepted_total.fetch_add(1, Ordering::Relaxed);
            self.stats
                .active_connections
                .fetch_add(1, Ordering::Relaxed);
            let config = self.config;
            let stats = Arc::clone(&self.stats);
            let mut conn_shutdown = shutdown.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = client.set_nodelay(true);
                let upstream = match timeout(
                    config.connect_timeout,
                    TcpStream::connect(config.upstream),
                )
                .await
                {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(_)) | Err(_) => {
                        metrics::counter!("ara_tcp_bridge_errors_total").increment(1);
                        stats
                            .upstream_connect_errors
                            .fetch_add(1, Ordering::Relaxed);
                        stats.active_connections.fetch_sub(1, Ordering::Relaxed);
                        return;
                    }
                };
                let _ = upstream.set_nodelay(true);

                let relay_fut = bridge_pair(client, upstream, config, &stats);
                tokio::select! {
                    _ = relay_fut => {}
                    _ = async {
                        while !*conn_shutdown.borrow() {
                            if conn_shutdown.changed().await.is_err() {
                                break;
                            }
                        }
                    } => {}
                }
                stats.active_connections.fetch_sub(1, Ordering::Relaxed);
            });
        }
        Ok(())
    }
}

async fn bridge_pair(
    client: TcpStream,
    upstream: TcpStream,
    config: TcpBridgeConfig,
    stats: &TcpBridgeStats,
) {
    let (mut c_read, mut c_write) = client.into_split();
    let (mut u_read, mut u_write) = upstream.into_split();

    let c2u = copy_with_write_timeout(
        &mut c_read,
        &mut u_write,
        config.buffer_bytes,
        config.write_timeout,
        &stats.bytes_client_to_upstream,
        &stats.write_timeouts,
    );
    let u2c = copy_with_write_timeout(
        &mut u_read,
        &mut c_write,
        config.buffer_bytes,
        config.write_timeout,
        &stats.bytes_upstream_to_client,
        &stats.write_timeouts,
    );

    if tokio::try_join!(c2u, u2c).is_err() {
        metrics::counter!("ara_tcp_bridge_errors_total").increment(1);
    }
}

async fn copy_with_write_timeout<R, W>(
    reader: &mut R,
    writer: &mut W,
    max_buf_len: usize,
    write_timeout: Duration,
    byte_counter: &AtomicU64,
    timeout_counter: &AtomicU64,
) -> io::Result<()>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    // Reserve 16 KiB per direction initially; borrow up to max_buf_len (<=32 KiB) only under load.
    let initial = MIN_BUFFER_BYTES.min(max_buf_len);
    let mut buf = vec![0u8; initial];
    loop {
        let n = timeout(DEFAULT_IDLE_TIMEOUT, reader.read(&mut buf))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "tcp bridge idle read timeout")
            })??;
        if n == 0 {
            let _ = timeout(write_timeout, writer.shutdown()).await;
            return Ok(());
        }
        let mut written = 0usize;
        while written < n {
            // Reset the slow-write timer ONLY on positive write progress in this direction.
            match timeout(write_timeout, writer.write(&buf[written..n])).await {
                Ok(Ok(0)) => {
                    return Err(io::Error::from(io::ErrorKind::WriteZero));
                }
                Ok(Ok(w)) => {
                    written += w;
                    byte_counter.fetch_add(w as u64, Ordering::Relaxed);
                    metrics::counter!("ara_tcp_bridge_bytes_total").increment(w as u64);
                }
                Ok(Err(err)) => return Err(err),
                Err(_) => {
                    timeout_counter.fetch_add(1, Ordering::Relaxed);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "tcp bridge write timed out",
                    ));
                }
            }
        }
        if n == buf.len() && buf.len() < max_buf_len {
            let next = (buf.len().saturating_mul(2)).min(max_buf_len);
            buf.resize(next, 0);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BridgePurpose {
    Tr = 1,
    Tb = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TicketKind {
    Control = 0,
    BridgeTr = 1,
    BridgeTb = 2,
}

impl TicketKind {
    fn from_byte(b: u8) -> Result<Self, ErrorCode> {
        match b {
            0 => Ok(Self::Control),
            1 => Ok(Self::BridgeTr),
            2 => Ok(Self::BridgeTb),
            _ => Err(ErrorCode::InvalidFrame),
        }
    }

    pub fn purpose(self) -> Option<BridgePurpose> {
        match self {
            Self::Control => None,
            Self::BridgeTr => Some(BridgePurpose::Tr),
            Self::BridgeTb => Some(BridgePurpose::Tb),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PairRole {
    Control = 0,
    SideA = 1,
    SideB = 2,
}

impl PairRole {
    fn from_byte(b: u8) -> Result<Self, ErrorCode> {
        match b {
            0 => Ok(Self::Control),
            1 => Ok(Self::SideA),
            2 => Ok(Self::SideB),
            _ => Err(ErrorCode::InvalidFrame),
        }
    }
}

/// Authenticated fixed-size ticket bound to a single bridge process `boot_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeTicket {
    pub kind: TicketKind,
    pub role: PairRole,
    pub boot_id: u64,
    pub pair_id: [u8; 16],
    pub expires_at_unix_secs: u64,
    pub mac: [u8; 16],
}

impl BridgeTicket {
    pub fn sign(
        secret: &[u8; 32],
        boot_id: u64,
        kind: TicketKind,
        role: PairRole,
        pair_id: [u8; 16],
        expires_at_unix_secs: u64,
    ) -> Result<Self, ErrorCode> {
        Self::validate_fields(kind, role, boot_id, &pair_id)?;
        let mut prefix = [0u8; BRIDGE_TICKET_LEN - 16];
        prefix[0] = kind as u8;
        prefix[1] = role as u8;
        prefix[2] = TICKET_VERSION;
        prefix[3..11].copy_from_slice(&boot_id.to_be_bytes());
        prefix[11..27].copy_from_slice(&pair_id);
        prefix[27..35].copy_from_slice(&expires_at_unix_secs.to_be_bytes());
        let mac = hmac_sha256_128(secret, &[TICKET_DOMAIN, &prefix]);
        Ok(Self {
            kind,
            role,
            boot_id,
            pair_id,
            expires_at_unix_secs,
            mac,
        })
    }

    pub fn encode(&self) -> [u8; BRIDGE_TICKET_LEN] {
        let mut out = [0u8; BRIDGE_TICKET_LEN];
        out[0] = self.kind as u8;
        out[1] = self.role as u8;
        out[2] = TICKET_VERSION;
        out[3..11].copy_from_slice(&self.boot_id.to_be_bytes());
        out[11..27].copy_from_slice(&self.pair_id);
        out[27..35].copy_from_slice(&self.expires_at_unix_secs.to_be_bytes());
        out[35..51].copy_from_slice(&self.mac);
        out
    }

    pub fn verify(
        secret: &[u8; 32],
        expected_boot_id: u64,
        now_unix_secs: u64,
        wire: &[u8; BRIDGE_TICKET_LEN],
    ) -> Result<Self, ErrorCode> {
        let prefix = &wire[..BRIDGE_TICKET_LEN - 16];
        let mac: [u8; 16] = wire[BRIDGE_TICKET_LEN - 16..].try_into().expect("16 bytes");
        verify_hmac_sha256_128(secret, &[TICKET_DOMAIN, prefix], &mac)?;
        if prefix[2] != TICKET_VERSION {
            return Err(ErrorCode::UnsupportedVersion);
        }
        let kind = TicketKind::from_byte(prefix[0])?;
        let role = PairRole::from_byte(prefix[1])?;
        let boot_id = u64::from_be_bytes(prefix[3..11].try_into().expect("8 bytes"));
        let mut pair_id = [0u8; 16];
        pair_id.copy_from_slice(&prefix[11..27]);
        let expires_at_unix_secs = u64::from_be_bytes(prefix[27..35].try_into().expect("8 bytes"));
        Self::validate_fields(kind, role, boot_id, &pair_id)?;
        if boot_id != expected_boot_id {
            return Err(ErrorCode::Unauthenticated);
        }
        if now_unix_secs >= expires_at_unix_secs {
            return Err(ErrorCode::Expired);
        }
        Ok(Self {
            kind,
            role,
            boot_id,
            pair_id,
            expires_at_unix_secs,
            mac,
        })
    }

    fn validate_fields(
        kind: TicketKind,
        role: PairRole,
        boot_id: u64,
        pair_id: &[u8; 16],
    ) -> Result<(), ErrorCode> {
        if boot_id == 0 || pair_id.iter().all(|&b| b == 0) {
            return Err(ErrorCode::InvalidFrame);
        }
        match (kind, role) {
            (TicketKind::Control, PairRole::Control)
            | (TicketKind::BridgeTr | TicketKind::BridgeTb, PairRole::SideA | PairRole::SideB) => {
                Ok(())
            }
            _ => Err(ErrorCode::InvalidFrame),
        }
    }
}

fn unix_secs_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn random_nonzero_boot_id() -> io::Result<u64> {
    let mut buf = [0u8; 8];
    loop {
        getrandom::fill(&mut buf).map_err(|_| io::Error::other("OS secure random failed"))?;
        let val = u64::from_be_bytes(buf);
        if val != 0 {
            return Ok(val);
        }
    }
}

#[derive(Clone)]
pub struct PairedTcpBridgeConfig {
    pub buffer_bytes: usize,
    pub write_timeout: Duration,
    pub handshake_timeout: Duration,
    pub max_handshakes: usize,
    pub max_control_conns: usize,
    pub max_bridges: usize,
    pub max_tombstones: usize,
    pub connects_per_sec_per_ip: NonZeroU32,
    pub ticket_secret: [u8; 32],
    pub boot_id: Option<u64>,
    pub control_bind: Option<SocketAddr>,
}

impl fmt::Debug for PairedTcpBridgeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairedTcpBridgeConfig")
            .field("buffer_bytes", &self.buffer_bytes)
            .field("write_timeout", &self.write_timeout)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("max_handshakes", &self.max_handshakes)
            .field("max_control_conns", &self.max_control_conns)
            .field("max_bridges", &self.max_bridges)
            .field("max_tombstones", &self.max_tombstones)
            .field("connects_per_sec_per_ip", &self.connects_per_sec_per_ip)
            .field("ticket_secret", &"[redacted]")
            .field("boot_id", &self.boot_id)
            .field("control_bind", &self.control_bind)
            .finish()
    }
}

impl PairedTcpBridgeConfig {
    pub fn new(ticket_secret: [u8; 32]) -> Self {
        Self {
            buffer_bytes: DEFAULT_BUFFER_BYTES,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            handshake_timeout: DEFAULT_CONNECT_TIMEOUT,
            max_handshakes: DEFAULT_MAX_HANDSHAKES,
            max_control_conns: DEFAULT_MAX_CONTROL_CONNS,
            max_bridges: DEFAULT_MAX_BRIDGES,
            max_tombstones: DEFAULT_MAX_TOMBSTONES,
            connects_per_sec_per_ip: NonZeroU32::new(DEFAULT_PAIRED_CONNECTS_PER_SEC_PER_IP)
                .expect("non-zero"),
            ticket_secret,
            boot_id: None,
            control_bind: None,
        }
    }

    pub fn validate(&self) -> Result<(), ErrorCode> {
        if !(MIN_BUFFER_BYTES..=MAX_BUFFER_BYTES).contains(&self.buffer_bytes)
            || self.write_timeout < MIN_WRITE_TIMEOUT
            || self.write_timeout > MAX_WRITE_TIMEOUT
            || self.handshake_timeout < MIN_WRITE_TIMEOUT
            || self.handshake_timeout > MAX_WRITE_TIMEOUT
            || self.max_handshakes == 0
            || self.max_control_conns == 0
            || self.max_bridges == 0
            || self.max_tombstones == 0
            || self.boot_id == Some(0)
        {
            return Err(ErrorCode::InvalidFrame);
        }
        if let Some(addr) = self.control_bind
            && !addr.ip().is_loopback()
        {
            return Err(ErrorCode::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PairedTcpBridgeStatsSnapshot {
    pub active_handshakes: usize,
    pub active_control: usize,
    pub active_bridges: usize,
    pub waiting_pairs: usize,
    pub rejected_handshake_cap: u64,
    pub rejected_control_cap: u64,
    pub rejected_bridge_cap: u64,
    pub rejected_ticket: u64,
    pub rejected_replay_or_conflict: u64,
    pub write_timeouts: u64,
    pub bytes_a_to_b: u64,
    pub bytes_b_to_a: u64,
}

#[derive(Default)]
struct PairedTcpBridgeStats {
    active_handshakes: AtomicUsize,
    active_control: AtomicUsize,
    active_bridges: AtomicUsize,
    waiting_pairs: AtomicUsize,
    rejected_handshake_cap: AtomicU64,
    rejected_control_cap: AtomicU64,
    rejected_bridge_cap: AtomicU64,
    rejected_ticket: AtomicU64,
    rejected_replay_or_conflict: AtomicU64,
    write_timeouts: AtomicU64,
    bytes_a_to_b: AtomicU64,
    bytes_b_to_a: AtomicU64,
}

impl PairedTcpBridgeStats {
    fn snapshot(&self) -> PairedTcpBridgeStatsSnapshot {
        PairedTcpBridgeStatsSnapshot {
            active_handshakes: self.active_handshakes.load(Ordering::Relaxed),
            active_control: self.active_control.load(Ordering::Relaxed),
            active_bridges: self.active_bridges.load(Ordering::Relaxed),
            waiting_pairs: self.waiting_pairs.load(Ordering::Relaxed),
            rejected_handshake_cap: self.rejected_handshake_cap.load(Ordering::Relaxed),
            rejected_control_cap: self.rejected_control_cap.load(Ordering::Relaxed),
            rejected_bridge_cap: self.rejected_bridge_cap.load(Ordering::Relaxed),
            rejected_ticket: self.rejected_ticket.load(Ordering::Relaxed),
            rejected_replay_or_conflict: self.rejected_replay_or_conflict.load(Ordering::Relaxed),
            write_timeouts: self.write_timeouts.load(Ordering::Relaxed),
            bytes_a_to_b: self.bytes_a_to_b.load(Ordering::Relaxed),
            bytes_b_to_a: self.bytes_b_to_a.load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone)]
pub struct PairedTcpBridgeMetrics {
    stats: Arc<PairedTcpBridgeStats>,
}

impl PairedTcpBridgeMetrics {
    pub fn snapshot(&self) -> PairedTcpBridgeStatsSnapshot {
        self.stats.snapshot()
    }
}

struct WaitingSlot {
    role: PairRole,
    purpose: BridgePurpose,
    expires_at: u64,
    stream: TcpStream,
    _waiting_permit: OwnedSemaphorePermit,
}

struct PairingTable {
    waiting: HashMap<[u8; 16], WaitingSlot>,
    // Stores expires_at_unix_secs so expired tombstones are pruned safely without opening replay.
    tombstones: HashMap<[u8; 16], u64>,
    max_waiting: usize,
    max_tombstones: usize,
}

enum PairAction {
    Wait,
    Paired {
        stream_a: TcpStream,
        stream_b: TcpStream,
        bridge_permit: OwnedSemaphorePermit,
    },
    Conflict(TcpStream, Option<WaitingSlot>),
    Capacity(TcpStream, Option<WaitingSlot>),
}

impl PairingTable {
    fn new(max_waiting: usize, max_tombstones: usize) -> Self {
        Self {
            waiting: HashMap::new(),
            tombstones: HashMap::new(),
            max_waiting,
            max_tombstones,
        }
    }

    fn prune(&mut self, now_unix: u64) -> usize {
        self.tombstones.retain(|_, &mut exp| now_unix < exp);
        let before = self.waiting.len();
        self.waiting.retain(|_, slot| now_unix < slot.expires_at);
        before - self.waiting.len()
    }

    fn step(
        &mut self,
        ticket: BridgeTicket,
        purpose: BridgePurpose,
        stream: TcpStream,
        waiting_permits: &Arc<Semaphore>,
        bridge_permits: &Arc<Semaphore>,
        now_unix: u64,
    ) -> (PairAction, usize) {
        self.prune(now_unix);
        if self.tombstones.contains_key(&ticket.pair_id) {
            return (PairAction::Conflict(stream, None), self.waiting.len());
        }
        if let Some(existing) = self.waiting.remove(&ticket.pair_id) {
            if existing.role == ticket.role || existing.purpose != purpose {
                let exp = existing.expires_at.max(ticket.expires_at_unix_secs);
                if self.tombstones.len() < self.max_tombstones {
                    self.tombstones.insert(ticket.pair_id, exp);
                }
                return (
                    PairAction::Conflict(stream, Some(existing)),
                    self.waiting.len(),
                );
            }
            let Ok(bridge_permit) = Arc::clone(bridge_permits).try_acquire_owned() else {
                return (
                    PairAction::Capacity(stream, Some(existing)),
                    self.waiting.len(),
                );
            };
            let exp = existing.expires_at.max(ticket.expires_at_unix_secs);
            if self.tombstones.len() < self.max_tombstones {
                self.tombstones.insert(ticket.pair_id, exp);
            }
            let (stream_a, stream_b) = if existing.role == PairRole::SideA {
                (existing.stream, stream)
            } else {
                (stream, existing.stream)
            };
            return (
                PairAction::Paired {
                    stream_a,
                    stream_b,
                    bridge_permit,
                },
                self.waiting.len(),
            );
        }
        if self.waiting.len() >= self.max_waiting
            || self.waiting.len().saturating_add(self.tombstones.len()) >= self.max_tombstones
        {
            return (PairAction::Capacity(stream, None), self.waiting.len());
        }
        let Ok(waiting_permit) = Arc::clone(waiting_permits).try_acquire_owned() else {
            return (PairAction::Capacity(stream, None), self.waiting.len());
        };
        // Bound unpaired wait lifetime strictly so valid tickets cannot pin waiting slots for long.
        let wait_expires_at = ticket.expires_at_unix_secs.min(now_unix.saturating_add(15));
        self.waiting.insert(
            ticket.pair_id,
            WaitingSlot {
                role: ticket.role,
                purpose,
                expires_at: wait_expires_at,
                stream,
                _waiting_permit: waiting_permit,
            },
        );
        (PairAction::Wait, self.waiting.len())
    }
}

/// Decrements an `AtomicUsize` gauge unconditionally on exit/cancel.
struct GaugeGuard<'a>(&'a AtomicUsize);

impl<'a> GaugeGuard<'a> {
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for GaugeGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Query the live `boot_id` from a paired bridge's loopback-only authenticated control port.
pub async fn query_paired_bridge_boot_id(
    control_addr: SocketAddr,
    ticket_secret: &[u8; 32],
    io_timeout: Duration,
) -> io::Result<u64> {
    if !control_addr.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "paired bridge control address must be loopback",
        ));
    }
    let mut nonce = [0u8; BOOT_ID_CTRL_NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| io::Error::other("OS secure random failed"))?;
    let mut req = [0u8; BOOT_ID_REQ_LEN];
    req[0] = BOOT_ID_CTRL_VER;
    req[1..1 + BOOT_ID_CTRL_NONCE_LEN].copy_from_slice(&nonce);
    let req_mac = hmac_sha256_128(ticket_secret, &[BOOT_ID_REQ_DOMAIN, &req[..17]]);
    req[17..].copy_from_slice(&req_mac);

    let mut stream = timeout(io_timeout, TcpStream::connect(control_addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "bridge control connect timeout"))??;
    let _ = stream.set_nodelay(true);
    timeout(io_timeout, stream.write_all(&req))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "bridge control write timeout"))??;
    let _ = timeout(io_timeout, stream.flush()).await;

    let mut resp = [0u8; BOOT_ID_RESP_LEN];
    timeout(io_timeout, stream.read_exact(&mut resp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "bridge control read timeout"))??;
    verify_hmac_sha256_128(
        ticket_secret,
        &[BOOT_ID_RESP_DOMAIN, &resp[..25]],
        &resp[25..],
    )
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid bridge control MAC"))?;
    if resp[0] != BOOT_ID_CTRL_VER || resp[1..1 + BOOT_ID_CTRL_NONCE_LEN] != nonce {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bridge control response mismatch",
        ));
    }
    let boot_id = u64::from_be_bytes(resp[17..25].try_into().expect("8 bytes"));
    if boot_id == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bridge returned zero boot_id",
        ));
    }
    Ok(boot_id)
}

async fn handle_boot_id_query(
    mut stream: TcpStream,
    secret: Arc<Zeroizing<[u8; 32]>>,
    boot_id: u64,
    io_timeout: Duration,
) {
    let mut req = [0u8; BOOT_ID_REQ_LEN];
    if !matches!(
        timeout(io_timeout, stream.read_exact(&mut req)).await,
        Ok(Ok(_))
    ) {
        return;
    }
    if req[0] != BOOT_ID_CTRL_VER
        || verify_hmac_sha256_128(&**secret, &[BOOT_ID_REQ_DOMAIN, &req[..17]], &req[17..]).is_err()
    {
        return;
    }
    let mut resp = [0u8; BOOT_ID_RESP_LEN];
    resp[0] = BOOT_ID_CTRL_VER;
    resp[1..17].copy_from_slice(&req[1..17]);
    resp[17..25].copy_from_slice(&boot_id.to_be_bytes());
    let mac = hmac_sha256_128(&**secret, &[BOOT_ID_RESP_DOMAIN, &resp[..25]]);
    resp[25..].copy_from_slice(&mac);
    let _ = timeout(io_timeout, stream.write_all(&resp)).await;
    let _ = timeout(io_timeout, stream.flush()).await;
}

/// Ticket-paired transparent TCP 443 bridge with separate handshake, waiting, control, and bridge caps.
pub struct PairedTcpBridgeServer {
    listener: TcpListener,
    control_listener: Option<TcpListener>,
    config: PairedTcpBridgeConfig,
    ticket_secret: Arc<Zeroizing<[u8; 32]>>,
    boot_id: u64,
    limiter: BoundedIpLimiter,
    handshake_permits: Arc<Semaphore>,
    waiting_permits: Arc<Semaphore>,
    control_permits: Arc<Semaphore>,
    bridge_permits: Arc<Semaphore>,
    table: Arc<Mutex<PairingTable>>,
    stats: Arc<PairedTcpBridgeStats>,
}

impl PairedTcpBridgeServer {
    pub async fn bind(bind_addr: SocketAddr, config: PairedTcpBridgeConfig) -> io::Result<Self> {
        config.validate().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid paired TCP bridge configuration",
            )
        })?;
        let boot_id = match config.boot_id {
            Some(id) => id,
            None => random_nonzero_boot_id()?,
        };
        let listener = TcpListener::bind(bind_addr).await?;
        let control_listener = match config.control_bind {
            Some(addr) => Some(TcpListener::bind(addr).await?),
            None => None,
        };
        let max_waiting = config.max_bridges.min(config.max_handshakes);
        let max_handshakes = config.max_handshakes;
        let max_control_conns = config.max_control_conns;
        let max_bridges = config.max_bridges;
        let max_tombstones = config.max_tombstones;
        let connects_per_sec_per_ip = config.connects_per_sec_per_ip;
        let ticket_secret = Arc::new(Zeroizing::new(config.ticket_secret));
        let mut scrubbed_cfg = config;
        scrubbed_cfg.ticket_secret = [0u8; 32];
        Ok(Self {
            listener,
            control_listener,
            config: scrubbed_cfg,
            ticket_secret,
            boot_id,
            limiter: BoundedIpLimiter::new(
                connects_per_sec_per_ip,
                MAX_LIMITER_KEYS,
                Instant::now(),
            ),
            handshake_permits: Arc::new(Semaphore::new(max_handshakes)),
            waiting_permits: Arc::new(Semaphore::new(max_waiting)),
            control_permits: Arc::new(Semaphore::new(max_control_conns)),
            bridge_permits: Arc::new(Semaphore::new(max_bridges)),
            table: Arc::new(Mutex::new(PairingTable::new(max_waiting, max_tombstones))),
            stats: Arc::new(PairedTcpBridgeStats::default()),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn control_local_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.control_listener
            .as_ref()
            .map(TcpListener::local_addr)
            .transpose()
    }

    pub fn boot_id(&self) -> u64 {
        self.boot_id
    }

    pub fn metrics(&self) -> PairedTcpBridgeMetrics {
        PairedTcpBridgeMetrics {
            stats: Arc::clone(&self.stats),
        }
    }

    pub async fn serve(mut self, mut shutdown: watch::Receiver<bool>) -> io::Result<()> {
        let mut sweep = tokio::time::interval(Duration::from_millis(500));
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let accepted = tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                _ = sweep.tick() => {
                    let expired_slots = {
                        let mut guard = self.table.lock().expect("pairing table mutex poisoned");
                        guard.prune(unix_secs_now());
                        guard.waiting.len()
                    };
                    self.stats.waiting_pairs.store(expired_slots, Ordering::Relaxed);
                    continue;
                }
                ctrl = async {
                    match &self.control_listener {
                        Some(l) => l.accept().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let Ok((ctrl_stream, _)) = ctrl {
                        let _ = ctrl_stream.set_nodelay(true);
                        tokio::spawn(handle_boot_id_query(
                            ctrl_stream,
                            Arc::clone(&self.ticket_secret),
                            self.boot_id,
                            self.config.handshake_timeout,
                        ));
                    }
                    continue;
                }
                res = self.listener.accept() => res,
            };
            let (mut stream, peer_addr) = match accepted {
                Ok(pair) => pair,
                Err(err) => {
                    tracing::warn!(error = %err, "paired tcp bridge accept error; backing off");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            metrics::counter!("ara_tcp_bridge_connections_total").increment(1);
            if !self.limiter.check_key(peer_addr.ip(), Instant::now()) {
                metrics::counter!("ara_tcp_bridge_errors_total").increment(1);
                self.stats
                    .rejected_handshake_cap
                    .fetch_add(1, Ordering::Relaxed);
                drop(stream);
                continue;
            }
            let Ok(hs_permit) = Arc::clone(&self.handshake_permits).try_acquire_owned() else {
                self.stats
                    .rejected_handshake_cap
                    .fetch_add(1, Ordering::Relaxed);
                drop(stream);
                continue;
            };
            let _ = stream.set_nodelay(true);
            let config = self.config.clone();
            let ticket_secret = Arc::clone(&self.ticket_secret);
            let boot_id = self.boot_id;
            let waiting_permits = Arc::clone(&self.waiting_permits);
            let control_permits = Arc::clone(&self.control_permits);
            let bridge_permits = Arc::clone(&self.bridge_permits);
            let table = Arc::clone(&self.table);
            let stats = Arc::clone(&self.stats);
            let mut conn_shutdown = shutdown.clone();
            tokio::spawn(async move {
                let mut hs_guard = Some(GaugeGuard::enter(&stats.active_handshakes));
                let mut ticket_buf = [0u8; BRIDGE_TICKET_LEN];
                let read_res =
                    timeout(config.handshake_timeout, stream.read_exact(&mut ticket_buf)).await;
                let Ok(Ok(_)) = read_res else {
                    stats.rejected_ticket.fetch_add(1, Ordering::Relaxed);
                    metrics::counter!("ara_tcp_bridge_errors_total").increment(1);
                    drop(hs_guard.take());
                    drop(hs_permit);
                    return;
                };
                let now_unix = unix_secs_now();
                let ticket =
                    match BridgeTicket::verify(&ticket_secret, boot_id, now_unix, &ticket_buf) {
                        Ok(t) => t,
                        Err(ErrorCode::Expired) => {
                            stats.rejected_ticket.fetch_add(1, Ordering::Relaxed);
                            metrics::counter!("ara_tcp_bridge_errors_total").increment(1);
                            let _ = timeout(
                                Duration::from_millis(250),
                                stream.write_all(&[STATUS_EXPIRED]),
                            )
                            .await;
                            drop(hs_guard.take());
                            drop(hs_permit);
                            return;
                        }
                        Err(_) => {
                            stats.rejected_ticket.fetch_add(1, Ordering::Relaxed);
                            metrics::counter!("ara_tcp_bridge_errors_total").increment(1);
                            drop(hs_guard.take());
                            drop(hs_permit);
                            return;
                        }
                    };
                match ticket.kind.purpose() {
                    None => {
                        let Ok(ctrl_permit) = control_permits.try_acquire_owned() else {
                            stats.rejected_control_cap.fetch_add(1, Ordering::Relaxed);
                            let _ = timeout(
                                Duration::from_millis(250),
                                stream.write_all(&[STATUS_CAPACITY]),
                            )
                            .await;
                            drop(hs_guard.take());
                            drop(hs_permit);
                            return;
                        };
                        // Transition out of handshake slot before serving control traffic.
                        drop(hs_permit);
                        drop(hs_guard.take());
                        let _ctrl_permit = ctrl_permit;
                        let _ctrl_guard = GaugeGuard::enter(&stats.active_control);
                        if timeout(config.handshake_timeout, stream.write_all(&[STATUS_OK]))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        let mut buf = [0u8; 256];
                        loop {
                            let n = tokio::select! {
                                _ = async {
                                    while !*conn_shutdown.borrow() {
                                        if conn_shutdown.changed().await.is_err() {
                                            break;
                                        }
                                    }
                                } => break,
                                r = timeout(config.write_timeout, stream.read(&mut buf)) => match r {
                                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                                    Ok(Ok(n)) => n,
                                },
                            };
                            if timeout(config.write_timeout, stream.write_all(&buf[..n]))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                    Some(purpose) => {
                        // Release the handshake permit immediately once the ticket is verified so
                        // unpaired peers only consume dedicated waiting_permits.
                        drop(hs_permit);
                        let (action, waiting_len) = {
                            let mut guard = table.lock().expect("pairing table mutex poisoned");
                            guard.step(
                                ticket,
                                purpose,
                                stream,
                                &waiting_permits,
                                &bridge_permits,
                                now_unix,
                            )
                        };
                        stats.waiting_pairs.store(waiting_len, Ordering::Relaxed);
                        match action {
                            PairAction::Wait => {
                                drop(hs_guard.take());
                            }
                            PairAction::Conflict(mut rejected, existing) => {
                                stats
                                    .rejected_replay_or_conflict
                                    .fetch_add(1, Ordering::Relaxed);
                                let _ = timeout(
                                    Duration::from_millis(250),
                                    rejected.write_all(&[STATUS_CONFLICT]),
                                )
                                .await;
                                drop(rejected);
                                if let Some(mut slot) = existing {
                                    let _ = timeout(
                                        Duration::from_millis(250),
                                        slot.stream.write_all(&[STATUS_CONFLICT]),
                                    )
                                    .await;
                                    drop(slot);
                                }
                                drop(hs_guard.take());
                            }
                            PairAction::Capacity(mut rejected, existing) => {
                                stats.rejected_bridge_cap.fetch_add(1, Ordering::Relaxed);
                                let _ = timeout(
                                    Duration::from_millis(250),
                                    rejected.write_all(&[STATUS_CAPACITY]),
                                )
                                .await;
                                drop(rejected);
                                if let Some(mut slot) = existing {
                                    let _ = timeout(
                                        Duration::from_millis(250),
                                        slot.stream.write_all(&[STATUS_CAPACITY]),
                                    )
                                    .await;
                                    drop(slot);
                                }
                                drop(hs_guard.take());
                            }
                            PairAction::Paired {
                                mut stream_a,
                                mut stream_b,
                                bridge_permit,
                            } => {
                                drop(hs_guard.take());
                                let _bridge_permit = bridge_permit;
                                let _bridge_guard = GaugeGuard::enter(&stats.active_bridges);
                                let ack = timeout(config.handshake_timeout, async {
                                    tokio::try_join!(
                                        stream_a.write_all(&[STATUS_OK]),
                                        stream_b.write_all(&[STATUS_OK]),
                                    )
                                })
                                .await;
                                if !matches!(ack, Ok(Ok(((), ())))) {
                                    return;
                                }
                                let (mut a_read, mut a_write) = stream_a.into_split();
                                let (mut b_read, mut b_write) = stream_b.into_split();
                                let a2b = copy_with_write_timeout(
                                    &mut a_read,
                                    &mut b_write,
                                    config.buffer_bytes,
                                    config.write_timeout,
                                    &stats.bytes_a_to_b,
                                    &stats.write_timeouts,
                                );
                                let b2a = copy_with_write_timeout(
                                    &mut b_read,
                                    &mut a_write,
                                    config.buffer_bytes,
                                    config.write_timeout,
                                    &stats.bytes_b_to_a,
                                    &stats.write_timeouts,
                                );
                                tokio::select! {
                                    _ = async { if tokio::try_join!(a2b,b2a).is_err(){metrics::counter!("ara_tcp_bridge_errors_total").increment(1);} } => {}
                                    _ = async {
                                        while !*conn_shutdown.borrow() {
                                            if conn_shutdown.changed().await.is_err() {
                                                break;
                                            }
                                        }
                                    } => {}
                                }
                            }
                        }
                    }
                }
            });
        }
        // Release any waiting streams and permits immediately on shutdown.
        let waiting_len = {
            let mut guard = self.table.lock().expect("pairing table mutex poisoned");
            guard.waiting.clear();
            guard.waiting.len()
        };
        self.stats
            .waiting_pairs
            .store(waiting_len, Ordering::Relaxed);
        Ok(())
    }
}
