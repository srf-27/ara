//! Transparent TCP 443 byte bridge (S4-3).
//!
//! Forwards opaque TCP byte streams without terminating end-to-end TLS, with strict
//! 16-32 KiB per-direction buffers, 2-5 s write timeouts, bounded concurrency, and
//! per-IP connection rate limiting.

use ara_proto::ErrorCode;
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    time::timeout,
};

pub const MIN_BUFFER_BYTES: usize = 16 * 1024;
pub const MAX_BUFFER_BYTES: usize = 32 * 1024;
pub const DEFAULT_BUFFER_BYTES: usize = 32 * 1024;

pub const MIN_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
pub const MAX_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(3);
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const DEFAULT_MAX_CONNECTIONS: usize = 4096;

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
    limiter: Arc<DefaultKeyedRateLimiter<IpAddr>>,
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
            limiter: Arc::new(RateLimiter::keyed(Quota::per_second(
                config.connects_per_sec_per_ip,
            ))),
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
    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) -> io::Result<()> {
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
                    tracing::debug!(error = %err, "tcp bridge accept error");
                    continue;
                }
            };
            if self.limiter.check_key(&peer_addr.ip()).is_err() {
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

    let _ = tokio::try_join!(c2u, u2c);
}

async fn copy_with_write_timeout<R, W>(
    reader: &mut R,
    writer: &mut W,
    buf_len: usize,
    write_timeout: Duration,
    byte_counter: &AtomicU64,
    timeout_counter: &AtomicU64,
) -> io::Result<()>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut buf = vec![0u8; buf_len];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            let _ = timeout(write_timeout, writer.shutdown()).await;
            return Ok(());
        }
        match timeout(write_timeout, writer.write_all(&buf[..n])).await {
            Ok(Ok(())) => {
                byte_counter.fetch_add(n as u64, Ordering::Relaxed);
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
}
