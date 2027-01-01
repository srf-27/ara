//! Dynamic authenticated UDP relay server (`ara-relayd --dynamic`).
//!
//! Enforces stateless non-amplifying UDP address verification, HMAC-SHA256 authenticated
//! anti-replay control plane over bounded TCP connections, handle disjointness across local
//! and cross-region route tables, generation-checked egress dequeue (revocation wins over
//! readiness/expiry), and fresh startup randomness so restarts never reuse old state.

use std::{
    fmt,
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroU32,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use ara_identity::{hmac_sha256_128, verify_hmac_sha256_128};
use ara_proto::{ErrorCode, PeerId, RelayHeader};
use ara_relay::{
    MAX_FRAME,
    allocation::{RelayEngine, RelayEngineConfig, RouteInstall, RouteKeyRotation},
    egress::{DEFAULT_BATCH_MAX_ATTEMPTS, DEFAULT_BATCH_MAX_DURATION, EgressScheduler},
    region_pair::{
        InboundPeerRouteInstall, OutboundPeerRouteInstall, RegionBridgeConfig, RegionId,
        RegionPeer, StaticRegionBridge,
    },
};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Semaphore, mpsc, oneshot, watch},
    time::timeout,
};
use zeroize::Zeroize;

pub const UDP_CTRL_MAGIC: &[u8; 8] = b"ARACTRL1";
pub const UDP_CTRL_MAGIC_HANDLE: u64 = u64::from_be_bytes(*UDP_CTRL_MAGIC);
pub const UDP_ALLOC_PROOF_DOMAIN: &[u8] = b"Ara-Relay-Alloc-Proof-v1\0";
pub const UDP_REQ_CHALLENGE: u8 = 0x01;
pub const UDP_REQ_CONFIRM: u8 = 0x02;
pub const UDP_REQ_REFLEXIVE: u8 = 0x03;
pub const UDP_RESP_CHALLENGE: u8 = 0x81;
pub const UDP_RESP_CONFIRM_OK: u8 = 0x82;
pub const UDP_RESP_REFLEXIVE: u8 = 0x83;
pub const UDP_CHALLENGE_REQ_LEN: usize = 8 + 1 + 32; // 41 B
pub const UDP_CHALLENGE_RESP_LEN: usize = 8 + 1 + 8 + 8 + 16; // 41 B (<= req!)
pub const UDP_CONFIRM_REQ_LEN: usize = 8 + 1 + 32 + 8 + 8 + 16; // 73 B
pub const UDP_CONFIRM_RESP_LEN: usize = 8 + 1 + 8 + 8 + 16 + 16; // 57 B (<= 73 B req!)
pub const UDP_REFLEXIVE_REQ_LEN: usize = 8 + 1 + 8 + 23; // 40 B
pub const UDP_REFLEXIVE_RESP_LEN: usize = 8 + 1 + 8 + 1 + 16 + 2; // 36 B (<= req!)

pub const MAX_CONTROL_CONNS: usize = 16;
pub const MAX_CONTROL_FRAME_LEN: usize = 4096;
pub const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(5);
const BRIDGE_GEN_BIT: u64 = 1u64 << 63;

pub const CMD_INSTALL_ROUTE: u8 = 0x01;
pub const CMD_RENEW_ALLOCATION: u8 = 0x02;
pub const CMD_RENEW_ROUTE: u8 = 0x03;
pub const CMD_ROTATE_ROUTE_KEYS: u8 = 0x04;
pub const CMD_REVOKE_ALLOCATION: u8 = 0x05;
pub const CMD_REVOKE_ROUTE: u8 = 0x06;
pub const CMD_INSTALL_OUTBOUND_REGION: u8 = 0x07;
pub const CMD_INSTALL_INBOUND_REGION: u8 = 0x08;
pub const CMD_STATS: u8 = 0x09;
pub const CMD_REVOKE_BRIDGE_ROUTE: u8 = 0x0a;
pub const CMD_REVOKE_ALLOCATION_GEN: u8 = 0x0b;
pub const CMD_REVOKE_ROUTE_GEN: u8 = 0x0c;
pub const CMD_INSTALL_ROUTE_BOUND: u8 = 0x0d;
pub const CMD_REFRESH_VERIFIED_ALLOCATION: u8 = 0x0e;

const CTRL_REQ_DOMAIN: &[u8] = b"Ara-Relay-Ctrl-Req-v1\0";
const CTRL_RESP_DOMAIN: &[u8] = b"Ara-Relay-Ctrl-Resp-v1\0";
pub const CTRL_BOOT_ID_LEN: usize = 16;
const CTRL_NONCE_LEN: usize = 8;
const CTRL_MAC_LEN: usize = 16;

#[derive(Clone, Copy, Debug)]
pub struct EgressBudgets {
    pub max_global_bytes: usize,
    pub max_dest_bytes: usize,
    pub max_dest_packets: usize,
    pub max_packet_age: Duration,
}

#[derive(Clone)]
pub struct DynamicRelayConfig {
    pub udp_bind: SocketAddr,
    pub control_bind: SocketAddr,
    pub admin_key: [u8; 32],
    pub max_allocations: usize,
    pub max_routes: usize,
    pub global_bytes_per_sec: NonZeroU32,
    pub control_ops_per_sec: NonZeroU32,
    pub region: Option<RegionId>,
    pub peer_regions: Vec<RegionPeer>,
    pub egress_budgets: Option<EgressBudgets>,
}

impl fmt::Debug for DynamicRelayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicRelayConfig")
            .field("udp_bind", &self.udp_bind)
            .field("control_bind", &self.control_bind)
            .field("admin_key", &"[redacted]")
            .field("max_allocations", &self.max_allocations)
            .field("max_routes", &self.max_routes)
            .field("global_bytes_per_sec", &self.global_bytes_per_sec)
            .field("control_ops_per_sec", &self.control_ops_per_sec)
            .field("region", &self.region)
            .field("peer_regions", &self.peer_regions)
            .finish()
    }
}

/// Read a 32-byte hex admin key strictly from a bounded, private regular file (never symlinked or argv).
pub fn read_admin_key_file(path: &Path) -> io::Result<[u8; 32]> {
    const MAX_KEY_FILE_BYTES: u64 = 256;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        const O_NOFOLLOW: i32 = 0o100000;
        #[cfg(all(
            target_os = "linux",
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        const O_NOFOLLOW: i32 = 0o400000;
        #[cfg(not(target_os = "linux"))]
        const O_NOFOLLOW: i32 = 0x0100;
        opts.custom_flags(O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "admin key path must be a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "admin key file must not be accessible by group or others (expected 0600)",
            ));
        }
    }
    let mut raw = String::new();
    file.take(MAX_KEY_FILE_BYTES + 1).read_to_string(&mut raw)?;
    if raw.len() as u64 > MAX_KEY_FILE_BYTES {
        raw.zeroize();
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "admin key file exceeds 256 bytes",
        ));
    }
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        raw.zeroize();
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "admin key file must contain 64 hex characters",
        ));
    }
    let mut key = [0u8; 32];
    for (i, slot) in key.iter_mut().enumerate() {
        *slot = match u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16) {
            Ok(b) => b,
            Err(_) => {
                key.zeroize();
                raw.zeroize();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid admin key hex",
                ));
            }
        };
    }
    raw.zeroize();
    Ok(key)
}

pub fn random_secret_32() -> io::Result<[u8; 32]> {
    let mut out = [0u8; 32];
    getrandom::fill(&mut out).map_err(|_| io::Error::other("OS secure random failed"))?;
    Ok(out)
}

fn bind_udp_tuned(bind_addr: SocketAddr) -> io::Result<UdpSocket> {
    let sock = Socket::new(
        Domain::for_address(bind_addr),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    sock.set_nonblocking(true)?;
    for size in [
        8 * 1024 * 1024,
        4 * 1024 * 1024,
        2 * 1024 * 1024,
        1024 * 1024,
    ] {
        if sock.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for size in [
        8 * 1024 * 1024,
        4 * 1024 * 1024,
        2 * 1024 * 1024,
        1024 * 1024,
    ] {
        if sock.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_udp)
}

/// Sign a control request envelope bound to this process's `boot_id` (`boot_id || nonce || body || mac`).
pub fn encode_control_request(
    admin_key: &[u8; 32],
    boot_id: &[u8; CTRL_BOOT_ID_LEN],
    nonce: u64,
    body: &[u8],
) -> Vec<u8> {
    let nonce_bytes = nonce.to_be_bytes();
    let mac = hmac_sha256_128(admin_key, &[CTRL_REQ_DOMAIN, boot_id, &nonce_bytes, body]);
    let mut out = Vec::with_capacity(CTRL_BOOT_ID_LEN + CTRL_NONCE_LEN + body.len() + CTRL_MAC_LEN);
    out.extend_from_slice(boot_id);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(body);
    out.extend_from_slice(&mac);
    out
}

/// Verify a control response envelope signed by the relay daemon for `boot_id` and `expected_nonce`.
pub fn decode_control_response<'a>(
    admin_key: &[u8; 32],
    boot_id: &[u8; CTRL_BOOT_ID_LEN],
    expected_nonce: u64,
    frame: &'a [u8],
) -> Result<(u8, &'a [u8]), ErrorCode> {
    if frame.len() < CTRL_BOOT_ID_LEN + CTRL_NONCE_LEN + 1 + CTRL_MAC_LEN {
        return Err(ErrorCode::InvalidLength);
    }
    let resp_boot = &frame[..CTRL_BOOT_ID_LEN];
    let rest = &frame[CTRL_BOOT_ID_LEN..];
    let nonce_bytes = &rest[..CTRL_NONCE_LEN];
    let mac_offset = rest.len() - CTRL_MAC_LEN;
    let payload = &rest[CTRL_NONCE_LEN..mac_offset];
    let mac = &rest[mac_offset..];
    if resp_boot != boot_id {
        return Err(ErrorCode::Replay);
    }
    let nonce = u64::from_be_bytes(nonce_bytes.try_into().expect("8 bytes"));
    if nonce != expected_nonce {
        return Err(ErrorCode::Replay);
    }
    verify_hmac_sha256_128(
        admin_key,
        &[CTRL_RESP_DOMAIN, resp_boot, nonce_bytes, payload],
        mac,
    )?;
    Ok((payload[0], &payload[1..]))
}

struct ControlNonceWindow {
    high: u64,
    seen: u128,
}

impl ControlNonceWindow {
    fn new() -> Self {
        Self { high: 0, seen: 0 }
    }

    fn check_and_record(&mut self, nonce: u64) -> Result<(), ErrorCode> {
        if nonce == 0 {
            return Err(ErrorCode::Replay);
        }
        if nonce > self.high {
            let shift = nonce - self.high;
            self.seen = if shift >= 128 { 0 } else { self.seen << shift };
            self.high = nonce;
            self.seen |= 1;
            return Ok(());
        }
        let delta = self.high - nonce;
        if delta >= 128 {
            return Err(ErrorCode::Replay);
        }
        let bit = 1u128 << delta;
        if self.seen & bit != 0 {
            return Err(ErrorCode::Replay);
        }
        self.seen |= bit;
        Ok(())
    }
}

struct ControlRequest {
    body: Vec<u8>,
    reply: oneshot::Sender<(u8, Vec<u8>)>,
}

/// Handle returned after binding the dynamic relay sockets.
pub struct BoundDynamicRelay {
    udp: UdpSocket,
    control: Option<TcpListener>,
    udp_addr: SocketAddr,
    control_addr: SocketAddr,
    config: DynamicRelayConfig,
    engine: RelayEngine,
    bridge: Option<StaticRegionBridge>,
    epoch_origin: Instant,
    control_boot_id: [u8; CTRL_BOOT_ID_LEN],
}

impl Drop for BoundDynamicRelay {
    fn drop(&mut self) {
        self.config.admin_key.zeroize();
    }
}

impl BoundDynamicRelay {
    pub async fn bind(config: DynamicRelayConfig) -> io::Result<Self> {
        if !config.control_bind.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "dynamic control listener requires a loopback address until mTLS is configured",
            ));
        }
        if config.max_allocations == 0 || config.max_routes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relay capacity must be non-zero",
            ));
        }
        let epoch_origin = Instant::now();
        let secret = random_secret_32()?;
        let boot_secret = random_secret_32()?;
        let mut control_boot_id = [0u8; CTRL_BOOT_ID_LEN];
        control_boot_id.copy_from_slice(&boot_secret[..CTRL_BOOT_ID_LEN]);
        let engine = RelayEngine::new(
            secret,
            RelayEngineConfig {
                max_allocations: config.max_allocations,
                max_allocations_per_ip: ara_relay::allocation::DEFAULT_MAX_ALLOCATIONS_PER_IP,
                max_routes: config.max_routes,
                control_ops_per_sec: config.control_ops_per_sec,
                global_bytes_per_sec: config.global_bytes_per_sec,
            },
            epoch_origin,
        )
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid relay config: {e:?}"),
            )
        })?;
        let bridge = match &config.region {
            Some(region) => Some(
                StaticRegionBridge::new(
                    region.clone(),
                    config.peer_regions.clone(),
                    RegionBridgeConfig {
                        max_routes: config.max_routes,
                        global_bytes_per_sec: config.global_bytes_per_sec,
                    },
                    epoch_origin,
                )
                .map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid region config: {e:?}"),
                    )
                })?,
            ),
            None => {
                if !config.peer_regions.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--peer-region requires --region",
                    ));
                }
                None
            }
        };
        let udp = bind_udp_tuned(config.udp_bind)?;
        let control = TcpListener::bind(config.control_bind).await?;
        let udp_addr = udp.local_addr()?;
        let control_addr = control.local_addr()?;
        Ok(Self {
            udp,
            control: Some(control),
            udp_addr,
            control_addr,
            config,
            engine,
            bridge,
            epoch_origin,
            control_boot_id,
        })
    }

    pub fn udp_addr(&self) -> SocketAddr {
        self.udp_addr
    }

    pub fn control_addr(&self) -> SocketAddr {
        self.control_addr
    }

    /// Run the single-owner UDP forwarding actor and bounded TCP control listener until shutdown.
    pub async fn serve(mut self, mut shutdown: watch::Receiver<bool>) -> io::Result<()> {
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ControlRequest>(64);
        let (local_stop_tx, local_stop_rx) = watch::channel(false);
        let admin_key = self.config.admin_key;
        let control_boot_id = self.control_boot_id;
        let control_listener = self
            .control
            .take()
            .ok_or_else(|| io::Error::other("control listener already moved"))?;
        let mut ctrl_shutdown = local_stop_rx;
        let control_task = tokio::spawn(async move {
            let permits = Arc::new(Semaphore::new(MAX_CONTROL_CONNS));
            let nonces = Arc::new(tokio::sync::Mutex::new(ControlNonceWindow::new()));
            loop {
                let accepted = tokio::select! {
                    changed = ctrl_shutdown.changed() => {
                        if changed.is_err() || *ctrl_shutdown.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = control_listener.accept() => res,
                };
                let (stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(error = %err, "dynamic relay control accept error; backing off");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let tx = ctrl_tx.clone();
                let nonces = Arc::clone(&nonces);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ =
                        handle_control_conn(stream, admin_key, control_boot_id, nonces, tx).await;
                });
            }
        });

        let mut egress = match self.config.egress_budgets {
            Some(b) => EgressScheduler::with_limits(
                b.max_global_bytes,
                b.max_dest_bytes,
                b.max_dest_packets,
                b.max_packet_age,
            )
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid egress budgets: {e:?}"),
                )
            })?,
            None => EgressScheduler::with_default_budgets(),
        };
        let mut frame = [0u8; MAX_FRAME + 1];
        let mut sweep_interval = tokio::time::interval(Duration::from_secs(1));
        sweep_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut flush_backoff_until: Option<Instant> = None;

        loop {
            let has_pending = egress.counters().pending_packets > 0;
            if !has_pending {
                flush_backoff_until = None;
            }
            let flush_ready = async {
                if has_pending {
                    if let Some(until) = flush_backoff_until {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(until)).await;
                    }
                    let _ = self.udp.writable().await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                Some(req) = ctrl_rx.recv() => {
                    let now = Instant::now();
                    let resp = handle_control_cmd(
                        &mut self.engine,
                        self.bridge.as_mut(),
                        &egress,
                        self.config.max_routes,
                        &req.body,
                        now,
                    );
                    let _ = req.reply.send(resp);
                    if egress.counters().pending_packets > 0 {
                        let st = flush_egress(&self.udp, &self.engine, self.bridge.as_ref(), &mut egress, now);
                        flush_backoff_until = (st.sent_packets == 0 && st.would_block > 0)
                            .then(|| now + Duration::from_millis(1));
                    }
                }
                _ = sweep_interval.tick() => {
                    let now = Instant::now();
                    self.engine.sweep_expired(now);
                    if let Some(bridge) = self.bridge.as_mut() {
                        bridge.sweep_expired(&self.engine, now);
                    }
                    if egress.counters().pending_packets > 0 {
                        let st = flush_egress(&self.udp, &self.engine, self.bridge.as_ref(), &mut egress, now);
                        flush_backoff_until = (st.sent_packets == 0 && st.would_block > 0)
                            .then(|| now + Duration::from_millis(1));
                    }
                }
                _ = flush_ready => {
                    let now = Instant::now();
                    let st = flush_egress(&self.udp, &self.engine, self.bridge.as_ref(), &mut egress, now);
                    flush_backoff_until = (st.sent_packets == 0 && st.would_block > 0)
                        .then(|| now + Duration::from_millis(1));
                }
                recv_ready = self.udp.readable() => {
                    if let Err(err) = recv_ready {
                        let _ = local_stop_tx.send(true);
                        drop(ctrl_rx);
                        let _ = control_task.await;
                        return Err(err);
                    }
                    let now = Instant::now();
                    let mut batch_fwd_pkts = 0u64;
                    let mut batch_fwd_bytes = 0u64;
                    for _ in 0..128 {
                        let (len, from) = match self.udp.try_recv_from(&mut frame) {
                            Ok(pair) => pair,
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                            Err(err) if cfg!(windows) && matches!(err.raw_os_error(), Some(10040 | 10054)) => continue,
                            Err(err) => {
                                let _ = local_stop_tx.send(true);
                                drop(ctrl_rx);
                                let _ = control_task.await;
                                return Err(err);
                            }
                        };
                        if len >= UDP_CTRL_MAGIC.len() && &frame[..UDP_CTRL_MAGIC.len()] == UDP_CTRL_MAGIC {
                            handle_udp_control(
                                &self.udp,
                                &mut self.engine,
                                &admin_key,
                                &control_boot_id,
                                self.epoch_origin,
                                from,
                                &frame[..len],
                                now,
                            );
                            continue;
                        }
                        if !(RelayHeader::LEN + 1..=MAX_FRAME).contains(&len) {
                            continue;
                        }
                        let packet = &mut frame[..len];
                        let incoming_handle = match RelayHeader::decode(&packet[..RelayHeader::LEN]) {
                            Ok(hdr) => hdr.route_handle,
                            Err(_) => continue,
                        };
                        if let Some(bridge) = self.bridge.as_mut()
                            && bridge.has_handle(incoming_handle)
                        {
                            if let Ok((next_hop, final_target, h, route_gen)) =
                                bridge.forward_with_meta_shared(&mut self.engine, from, packet, now)
                                && route_gen < BRIDGE_GEN_BIT
                            {
                                // Fast path: send in-place with zero heap allocation when target queue is empty.
                                if !egress.has_pending_for(final_target) {
                                    match self.udp.try_send_to(packet, next_hop) {
                                        Ok(n) => {
                                            batch_fwd_pkts += 1;
                                            batch_fwd_bytes += n as u64;
                                            continue;
                                        }
                                        Err(err) if err.kind() != io::ErrorKind::WouldBlock => continue,
                                        Err(_) => {}
                                    }
                                }
                                let _ = egress.enqueue_tagged_at(
                                    final_target,
                                    next_hop,
                                    (h, route_gen | BRIDGE_GEN_BIT),
                                    bytes::Bytes::copy_from_slice(packet),
                                    now,
                                );
                            }
                        } else if let Ok((dst, h, route_gen)) =
                            self.engine.forward_with_meta(from, packet, now)
                            && route_gen < BRIDGE_GEN_BIT
                        {
                            // Fast path: send in-place with zero heap allocation when target queue is empty.
                            if !egress.has_pending_for(dst) {
                                match self.udp.try_send_to(packet, dst) {
                                    Ok(n) => {
                                        batch_fwd_pkts += 1;
                                        batch_fwd_bytes += n as u64;
                                        continue;
                                    }
                                    Err(err) if err.kind() != io::ErrorKind::WouldBlock => continue,
                                    Err(_) => {}
                                }
                            }
                            let _ = egress.enqueue_tagged_at(
                                dst,
                                dst,
                                (h, route_gen),
                                bytes::Bytes::copy_from_slice(packet),
                                now,
                            );
                        }
                    }
                    if batch_fwd_pkts > 0 {
                        metrics::counter!("ara_relay_packets_forwarded_total").increment(batch_fwd_pkts);
                        metrics::counter!("ara_relay_bytes_forwarded_total").increment(batch_fwd_bytes);
                    }
                    if egress.counters().pending_packets > 0 {
                        let st = flush_egress(&self.udp, &self.engine, self.bridge.as_ref(), &mut egress, now);
                        flush_backoff_until = (st.sent_packets == 0 && st.would_block > 0)
                            .then(|| now + Duration::from_millis(1));
                    }
                }
            }
        }
        let _ = local_stop_tx.send(true);
        drop(ctrl_rx);
        let _ = control_task.await;
        Ok(())
    }
}

fn flush_egress(
    udp: &UdpSocket,
    engine: &RelayEngine,
    bridge: Option<&StaticRegionBridge>,
    egress: &mut EgressScheduler,
    now: Instant,
) -> ara_relay::egress::FlushStats {
    let stats = egress.flush_batch_validated(
        DEFAULT_BATCH_MAX_ATTEMPTS,
        DEFAULT_BATCH_MAX_DURATION,
        now,
        |(handle, route_gen)| {
            if route_gen & BRIDGE_GEN_BIT != 0 {
                bridge.is_some_and(|b| {
                    b.is_route_live(handle, route_gen & !BRIDGE_GEN_BIT, engine, now)
                })
            } else {
                engine.is_route_live(handle, route_gen, now)
            }
        },
        |_target, next_hop, pkt| udp.try_send_to(pkt, next_hop).map(|_| ()),
    );
    if stats.sent_packets > 0 {
        metrics::counter!("ara_relay_packets_forwarded_total").increment(stats.sent_packets as u64);
        metrics::counter!("ara_relay_bytes_forwarded_total").increment(stats.sent_bytes as u64);
    }
    stats
}

#[expect(clippy::too_many_arguments)]
fn handle_udp_control(
    udp: &UdpSocket,
    engine: &mut RelayEngine,
    admin_key: &[u8; 32],
    control_boot_id: &[u8; CTRL_BOOT_ID_LEN],
    epoch_origin: Instant,
    from: SocketAddr,
    datagram: &[u8],
    now: Instant,
) {
    let op = datagram.get(UDP_CTRL_MAGIC.len()).copied();
    match op {
        Some(UDP_REQ_CHALLENGE) if datagram.len() == UDP_CHALLENGE_REQ_LEN => {
            let mut peer_bytes = [0u8; 32];
            peer_bytes.copy_from_slice(&datagram[9..41]);
            if let Ok(ch) = engine.issue_challenge(PeerId(peer_bytes), from, now) {
                let expiry_ms = ch
                    .expires_at
                    .saturating_duration_since(epoch_origin)
                    .as_millis() as u64;
                let mut resp = [0u8; UDP_CHALLENGE_RESP_LEN];
                resp[..8].copy_from_slice(UDP_CTRL_MAGIC);
                resp[8] = UDP_RESP_CHALLENGE;
                resp[9..17].copy_from_slice(&ch.nonce.to_be_bytes());
                resp[17..25].copy_from_slice(&expiry_ms.to_be_bytes());
                resp[25..41].copy_from_slice(&ch.token);
                debug_assert!(resp.len() <= datagram.len());
                let _ = udp.try_send_to(&resp, from);
            }
        }
        Some(UDP_REQ_CONFIRM) if datagram.len() == UDP_CONFIRM_REQ_LEN => {
            let mut peer_bytes = [0u8; 32];
            peer_bytes.copy_from_slice(&datagram[9..41]);
            let nonce = u64::from_be_bytes(datagram[41..49].try_into().expect("8 bytes"));
            let expiry_ms = u64::from_be_bytes(datagram[49..57].try_into().expect("8 bytes"));
            let mut token = [0u8; 16];
            token.copy_from_slice(&datagram[57..73]);
            let Some(expires_at) = epoch_origin.checked_add(Duration::from_millis(expiry_ms))
            else {
                return;
            };
            let challenge = ara_relay::allocation::AddressChallenge {
                nonce,
                expires_at,
                token,
            };
            if let Ok(lease) = engine.confirm_allocation(PeerId(peer_bytes), from, &challenge, now)
            {
                let ttl_ms = lease.expires_at.saturating_duration_since(now).as_millis() as u64;
                let alloc_id_be = lease.allocation_id.to_be_bytes();
                let ttl_ms_be = ttl_ms.to_be_bytes();
                let proof = hmac_sha256_128(
                    admin_key,
                    &[
                        UDP_ALLOC_PROOF_DOMAIN,
                        control_boot_id,
                        &peer_bytes,
                        &alloc_id_be,
                        &ttl_ms_be,
                    ],
                );
                let mut resp = [0u8; UDP_CONFIRM_RESP_LEN];
                resp[..8].copy_from_slice(UDP_CTRL_MAGIC);
                resp[8] = UDP_RESP_CONFIRM_OK;
                resp[9..17].copy_from_slice(&alloc_id_be);
                resp[17..25].copy_from_slice(&ttl_ms_be);
                resp[25..41].copy_from_slice(control_boot_id);
                resp[41..57].copy_from_slice(&proof);
                debug_assert!(resp.len() <= datagram.len());
                let _ = udp.try_send_to(&resp, from);
            }
        }
        Some(UDP_REQ_REFLEXIVE)
            if datagram.len() == UDP_REFLEXIVE_REQ_LEN
                && engine.check_control_rate(from.ip(), now).is_ok() =>
        {
            let mut resp = [0u8; UDP_REFLEXIVE_RESP_LEN];
            resp[..8].copy_from_slice(UDP_CTRL_MAGIC);
            resp[8] = UDP_RESP_REFLEXIVE;
            resp[9..17].copy_from_slice(&datagram[9..17]);
            match from {
                SocketAddr::V4(v4) => {
                    resp[17] = 4;
                    resp[18..22].copy_from_slice(&v4.ip().octets());
                }
                SocketAddr::V6(v6) => {
                    resp[17] = 6;
                    resp[18..34].copy_from_slice(&v6.ip().octets());
                }
            }
            resp[34..36].copy_from_slice(&from.port().to_be_bytes());
            debug_assert!(resp.len() <= datagram.len());
            let _ = udp.try_send_to(&resp, from);
        }
        _ => {}
    }
}

async fn handle_control_conn(
    mut stream: TcpStream,
    admin_key: [u8; 32],
    boot_id: [u8; CTRL_BOOT_ID_LEN],
    nonces: Arc<tokio::sync::Mutex<ControlNonceWindow>>,
    tx: mpsc::Sender<ControlRequest>,
) -> io::Result<()> {
    // Send this daemon instance's random boot_id first so pre-restart control frames cannot replay.
    timeout(CONTROL_IO_TIMEOUT, stream.write_all(&boot_id)).await??;
    timeout(CONTROL_IO_TIMEOUT, stream.flush()).await??;

    let mut prefix = [0u8; 4];
    timeout(CONTROL_IO_TIMEOUT, stream.read_exact(&mut prefix)).await??;
    let len = u32::from_be_bytes(prefix) as usize;
    if !(CTRL_BOOT_ID_LEN + CTRL_NONCE_LEN + 1 + CTRL_MAC_LEN..=MAX_CONTROL_FRAME_LEN)
        .contains(&len)
    {
        return Ok(());
    }
    let mut frame = vec![0u8; len];
    timeout(CONTROL_IO_TIMEOUT, stream.read_exact(&mut frame)).await??;
    let req_boot = &frame[..CTRL_BOOT_ID_LEN];
    let rest = &frame[CTRL_BOOT_ID_LEN..];
    let nonce_bytes = &rest[..CTRL_NONCE_LEN];
    let mac_off = rest.len() - CTRL_MAC_LEN;
    let body = &rest[CTRL_NONCE_LEN..mac_off];
    let mac = &rest[mac_off..];
    // Authenticate AND match current boot_id BEFORE advancing anti-replay window.
    if verify_hmac_sha256_128(
        &admin_key,
        &[CTRL_REQ_DOMAIN, req_boot, nonce_bytes, body],
        mac,
    )
    .is_err()
        || req_boot != boot_id
    {
        return Ok(());
    }
    let nonce = u64::from_be_bytes(nonce_bytes.try_into().expect("8 bytes"));
    let replay_ok = {
        let mut guard = nonces.lock().await;
        guard.check_and_record(nonce)
    };
    let (status, resp_body) = if let Err(err) = replay_ok {
        (err as u8, Vec::new())
    } else {
        let (reply_tx, reply_rx) = oneshot::channel();
        if tx
            .try_send(ControlRequest {
                body: body.to_vec(),
                reply: reply_tx,
            })
            .is_err()
        {
            (ErrorCode::Busy as u8, Vec::new())
        } else {
            match timeout(CONTROL_IO_TIMEOUT, reply_rx).await {
                Ok(Ok(res)) => res,
                _ => (ErrorCode::Expired as u8, Vec::new()),
            }
        }
    };
    let mut payload = Vec::with_capacity(1 + resp_body.len());
    payload.push(status);
    payload.extend_from_slice(&resp_body);
    let resp_mac = hmac_sha256_128(
        &admin_key,
        &[CTRL_RESP_DOMAIN, &boot_id, nonce_bytes, &payload],
    );
    let total = (CTRL_BOOT_ID_LEN + CTRL_NONCE_LEN + payload.len() + CTRL_MAC_LEN) as u32;
    let mut out = Vec::with_capacity(4 + total as usize);
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&boot_id);
    out.extend_from_slice(nonce_bytes);
    out.extend_from_slice(&payload);
    out.extend_from_slice(&resp_mac);
    timeout(CONTROL_IO_TIMEOUT, stream.write_all(&out)).await??;
    timeout(CONTROL_IO_TIMEOUT, stream.flush()).await??;
    let _ = timeout(CONTROL_IO_TIMEOUT, stream.shutdown()).await;
    Ok(())
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ErrorCode> {
        if self.0.len() < n {
            return Err(ErrorCode::InvalidLength);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, ErrorCode> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ErrorCode> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("2 B")))
    }

    fn u32(&mut self) -> Result<u32, ErrorCode> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4 B")))
    }

    fn u64(&mut self) -> Result<u64, ErrorCode> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("8 B")))
    }

    fn key32(&mut self) -> Result<[u8; 32], ErrorCode> {
        Ok(self.take(32)?.try_into().expect("32 B"))
    }

    fn addr(&mut self) -> Result<SocketAddr, ErrorCode> {
        let fam = self.u8()?;
        let ip = match fam {
            4 => {
                let b: [u8; 4] = self.take(4)?.try_into().expect("4 B");
                IpAddr::V4(Ipv4Addr::from(b))
            }
            6 => {
                let b: [u8; 16] = self.take(16)?.try_into().expect("16 B");
                IpAddr::V6(Ipv6Addr::from(b))
            }
            _ => return Err(ErrorCode::InvalidFrame),
        };
        let port = self.u16()?;
        Ok(SocketAddr::new(ip, port))
    }

    fn region(&mut self) -> Result<RegionId, ErrorCode> {
        let n = self.u8()? as usize;
        let bytes = self.take(n)?;
        let s = std::str::from_utf8(bytes).map_err(|_| ErrorCode::InvalidFrame)?;
        RegionId::new(s)
    }

    fn end(&self) -> Result<(), ErrorCode> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(ErrorCode::InvalidLength)
        }
    }
}

fn check_handle_free(
    engine: &RelayEngine,
    bridge: Option<&StaticRegionBridge>,
    handle: u64,
) -> Result<(), ErrorCode> {
    if handle == UDP_CTRL_MAGIC_HANDLE
        || engine.has_handle(handle)
        || bridge.is_some_and(|b| b.has_handle(handle))
    {
        return Err(ErrorCode::InvalidFrame);
    }
    Ok(())
}

fn parse_auth_expiry(auth_ttl_ms: u64, now: Instant) -> Result<Option<Instant>, ErrorCode> {
    if auth_ttl_ms == 0 {
        return Ok(None);
    }
    now.checked_add(Duration::from_millis(auth_ttl_ms))
        .map(Some)
        .ok_or(ErrorCode::InvalidFrame)
}

fn ensure_combined_route_capacity(
    engine: &mut RelayEngine,
    bridge: Option<&mut StaticRegionBridge>,
    max_routes: usize,
    now: Instant,
) -> Result<(), ErrorCode> {
    let total = engine.route_count() + bridge.as_deref().map_or(0, |b| b.route_count());
    if total < max_routes {
        return Ok(());
    }
    engine.sweep_expired(now);
    let bridge_count = if let Some(b) = bridge {
        b.sweep_expired(engine, now);
        b.route_count()
    } else {
        0
    };
    if engine.route_count() + bridge_count >= max_routes {
        return Err(ErrorCode::Busy);
    }
    Ok(())
}

fn handle_control_cmd(
    engine: &mut RelayEngine,
    mut bridge: Option<&mut StaticRegionBridge>,
    egress: &EgressScheduler,
    max_routes: usize,
    body: &[u8],
    now: Instant,
) -> (u8, Vec<u8>) {
    let res: Result<Vec<u8>, ErrorCode> = (|| {
        let mut c = Cursor(body);
        match c.u8()? {
            CMD_INSTALL_ROUTE_BOUND => {
                let src_alloc = c.u64()?;
                let dst_alloc = c.u64()?;
                let src_peer = PeerId(c.key32()?);
                let dst_peer = PeerId(c.key32()?);
                let in_handle = c.u64()?;
                let in_key = c.key32()?;
                let out_handle = c.u64()?;
                let out_key = c.key32()?;
                let bps = NonZeroU32::new(c.u32()?).ok_or(ErrorCode::InvalidFrame)?;
                let auth_ttl_ms = c.u64()?;
                c.end()?;
                check_handle_free(engine, bridge.as_deref(), in_handle)?;
                check_handle_free(engine, bridge.as_deref(), out_handle)?;
                ensure_combined_route_capacity(engine, bridge.as_deref_mut(), max_routes, now)?;
                let auth_exp = parse_auth_expiry(auth_ttl_ms, now)?;
                let lease = engine.install_route_bound_with_expiry(
                    RouteInstall {
                        source_allocation: src_alloc,
                        dest_allocation: dst_alloc,
                        incoming_handle: in_handle,
                        incoming_key: in_key,
                        outgoing_handle: out_handle,
                        outgoing_key: out_key,
                        bytes_per_second: bps,
                    },
                    src_peer,
                    dst_peer,
                    auth_exp,
                    now,
                )?;
                let route_gen = engine.route_generation(in_handle).unwrap_or(0);
                let mut out = Vec::with_capacity(16);
                out.extend_from_slice(
                    &(lease.expires_at.saturating_duration_since(now).as_millis() as u64)
                        .to_be_bytes(),
                );
                out.extend_from_slice(&route_gen.to_be_bytes());
                Ok(out)
            }
            CMD_INSTALL_ROUTE => {
                let src_alloc = c.u64()?;
                let dst_alloc = c.u64()?;
                let in_handle = c.u64()?;
                let in_key = c.key32()?;
                let out_handle = c.u64()?;
                let out_key = c.key32()?;
                let bps = NonZeroU32::new(c.u32()?).ok_or(ErrorCode::InvalidFrame)?;
                let auth_ttl_ms = c.u64()?;
                c.end()?;
                check_handle_free(engine, bridge.as_deref(), in_handle)?;
                check_handle_free(engine, bridge.as_deref(), out_handle)?;
                ensure_combined_route_capacity(engine, bridge.as_deref_mut(), max_routes, now)?;
                let auth_exp = parse_auth_expiry(auth_ttl_ms, now)?;
                let lease = engine.install_route_with_expiry(
                    RouteInstall {
                        source_allocation: src_alloc,
                        dest_allocation: dst_alloc,
                        incoming_handle: in_handle,
                        incoming_key: in_key,
                        outgoing_handle: out_handle,
                        outgoing_key: out_key,
                        bytes_per_second: bps,
                    },
                    auth_exp,
                    now,
                )?;
                let route_gen = engine.route_generation(in_handle).unwrap_or(0);
                let mut out = Vec::with_capacity(16);
                out.extend_from_slice(
                    &(lease.expires_at.saturating_duration_since(now).as_millis() as u64)
                        .to_be_bytes(),
                );
                out.extend_from_slice(&route_gen.to_be_bytes());
                Ok(out)
            }
            CMD_REFRESH_VERIFIED_ALLOCATION => {
                let current = c.u64()?;
                let fresh = c.u64()?;
                let peer = PeerId(c.key32()?);
                c.end()?;
                let remaining = engine.refresh_verified_allocation(current, fresh, peer, now)?;
                Ok((remaining.as_millis() as u64).to_be_bytes().to_vec())
            }
            CMD_RENEW_ALLOCATION => {
                let alloc_id = c.u64()?;
                let peer = PeerId(c.key32()?);
                let addr = c.addr()?;
                let auth_ttl_ms = c.u64()?;
                c.end()?;
                let auth_exp = parse_auth_expiry(auth_ttl_ms, now)?;
                let exp =
                    engine.renew_allocation_with_expiry(alloc_id, peer, addr, auth_exp, now)?;
                Ok((exp.saturating_duration_since(now).as_millis() as u64)
                    .to_be_bytes()
                    .to_vec())
            }
            CMD_RENEW_ROUTE => {
                let in_handle = c.u64()?;
                let auth_ttl_ms = c.u64()?;
                c.end()?;
                let auth_exp = parse_auth_expiry(auth_ttl_ms, now)?;
                let exp = match bridge {
                    Some(b) if b.has_handle(in_handle) => {
                        b.renew_route(engine, in_handle, auth_exp, now)?
                    }
                    _ => engine.renew_route_with_expiry(in_handle, auth_exp, now)?,
                };
                Ok((exp.saturating_duration_since(now).as_millis() as u64)
                    .to_be_bytes()
                    .to_vec())
            }
            CMD_ROTATE_ROUTE_KEYS => {
                let old_in = c.u64()?;
                let new_in = c.u64()?;
                let new_in_key = c.key32()?;
                let new_out = c.u64()?;
                let new_out_key = c.key32()?;
                let auth_ttl_ms = c.u64()?;
                c.end()?;
                check_handle_free(engine, bridge.as_deref(), new_in)?;
                check_handle_free(engine, bridge.as_deref(), new_out)?;
                let auth_exp = parse_auth_expiry(auth_ttl_ms, now)?;
                let lease = engine.rotate_route_keys(
                    RouteKeyRotation {
                        old_incoming_handle: old_in,
                        new_incoming_handle: new_in,
                        new_incoming_key: new_in_key,
                        new_outgoing_handle: new_out,
                        new_outgoing_key: new_out_key,
                    },
                    auth_exp,
                    now,
                )?;
                let route_gen = engine.route_generation(new_in).unwrap_or(0);
                let mut out = Vec::with_capacity(16);
                out.extend_from_slice(
                    &(lease.expires_at.saturating_duration_since(now).as_millis() as u64)
                        .to_be_bytes(),
                );
                out.extend_from_slice(&route_gen.to_be_bytes());
                Ok(out)
            }
            CMD_REVOKE_ALLOCATION => {
                let alloc_id = c.u64()?;
                c.end()?;
                let found = engine.revoke_allocation(alloc_id);
                if let Some(b) = bridge {
                    b.sweep_expired(engine, now);
                }
                Ok(vec![u8::from(found)])
            }
            CMD_REVOKE_ROUTE => {
                let in_handle = c.u64()?;
                c.end()?;
                Ok(vec![u8::from(engine.revoke_route(in_handle))])
            }
            CMD_REVOKE_ALLOCATION_GEN => {
                let alloc_id = c.u64()?;
                let expected_gen = c.u64()?;
                c.end()?;
                let found = engine.revoke_allocation_generation(alloc_id, expected_gen);
                if let Some(b) = bridge {
                    b.sweep_expired(engine, now);
                }
                Ok(vec![u8::from(found)])
            }
            CMD_REVOKE_ROUTE_GEN => {
                let in_handle = c.u64()?;
                let expected_gen = c.u64()?;
                c.end()?;
                Ok(vec![u8::from(
                    engine.revoke_route_generation(in_handle, expected_gen),
                )])
            }
            CMD_INSTALL_OUTBOUND_REGION => {
                let src_alloc = c.u64()?;
                let region = c.region()?;
                let has_final = c.u8()?;
                let final_destination = match has_final {
                    0 => None,
                    1 => Some(c.addr()?),
                    _ => return Err(ErrorCode::InvalidFrame),
                };
                let in_handle = c.u64()?;
                let in_key = c.key32()?;
                let out_handle = c.u64()?;
                let out_key = c.key32()?;
                let bps = NonZeroU32::new(c.u32()?).ok_or(ErrorCode::InvalidFrame)?;
                c.end()?;
                let Some(b) = bridge.as_deref_mut() else {
                    return Err(ErrorCode::Forbidden);
                };
                check_handle_free(engine, Some(&*b), in_handle)?;
                check_handle_free(engine, Some(&*b), out_handle)?;
                ensure_combined_route_capacity(engine, bridge.as_deref_mut(), max_routes, now)?;
                let b = bridge.ok_or(ErrorCode::Forbidden)?;
                let lease = b.install_outbound(
                    engine,
                    OutboundPeerRouteInstall {
                        source_allocation: src_alloc,
                        dest_region: region,
                        final_destination,
                        incoming_handle: in_handle,
                        incoming_key: in_key,
                        outgoing_handle: out_handle,
                        outgoing_key: out_key,
                        bytes_per_second: bps,
                    },
                    now,
                )?;
                let route_gen = b.route_generation(in_handle).unwrap_or(0);
                let mut out = Vec::with_capacity(16);
                out.extend_from_slice(
                    &(lease.expires_at.saturating_duration_since(now).as_millis() as u64)
                        .to_be_bytes(),
                );
                out.extend_from_slice(&route_gen.to_be_bytes());
                Ok(out)
            }
            CMD_INSTALL_INBOUND_REGION => {
                let dst_alloc = c.u64()?;
                let region = c.region()?;
                let in_handle = c.u64()?;
                let in_key = c.key32()?;
                let out_handle = c.u64()?;
                let out_key = c.key32()?;
                let bps = NonZeroU32::new(c.u32()?).ok_or(ErrorCode::InvalidFrame)?;
                c.end()?;
                let Some(b) = bridge.as_deref_mut() else {
                    return Err(ErrorCode::Forbidden);
                };
                check_handle_free(engine, Some(&*b), in_handle)?;
                check_handle_free(engine, Some(&*b), out_handle)?;
                ensure_combined_route_capacity(engine, bridge.as_deref_mut(), max_routes, now)?;
                let b = bridge.ok_or(ErrorCode::Forbidden)?;
                let lease = b.install_inbound(
                    engine,
                    InboundPeerRouteInstall {
                        source_region: region,
                        dest_allocation: dst_alloc,
                        incoming_handle: in_handle,
                        incoming_key: in_key,
                        outgoing_handle: out_handle,
                        outgoing_key: out_key,
                        bytes_per_second: bps,
                    },
                    now,
                )?;
                let route_gen = b.route_generation(in_handle).unwrap_or(0);
                let mut out = Vec::with_capacity(16);
                out.extend_from_slice(
                    &(lease.expires_at.saturating_duration_since(now).as_millis() as u64)
                        .to_be_bytes(),
                );
                out.extend_from_slice(&route_gen.to_be_bytes());
                Ok(out)
            }
            CMD_STATS => {
                c.end()?;
                let rs = engine.stats();
                let ec = egress.counters();
                let bridge_routes = bridge.map_or(0, |b| b.route_count() as u64);
                let mut out = Vec::with_capacity(12 * 8);
                for v in [
                    engine.allocation_count() as u64,
                    engine.route_count() as u64,
                    bridge_routes,
                    rs.forwarded,
                    ec.dropped_revoked,
                    ec.dropped_expired,
                    ec.dropped_dest_packets,
                    ec.dropped_nexthop_budget,
                    ec.pending_bytes as u64,
                    rs.rejected_replay,
                    rs.rejected_unauthenticated,
                    rs.rejected_forbidden,
                ] {
                    out.extend_from_slice(&v.to_be_bytes());
                }
                Ok(out)
            }
            CMD_REVOKE_BRIDGE_ROUTE => {
                let in_handle = c.u64()?;
                c.end()?;
                let b = bridge.ok_or(ErrorCode::Forbidden)?;
                Ok(vec![u8::from(b.revoke_route(in_handle))])
            }
            _ => Err(ErrorCode::InvalidFrame),
        }
    })();
    match res {
        Ok(bytes) => (0, bytes),
        Err(err) => (err as u8, Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r07_combined_route_capacity_bounds_local_and_bridge_routes() {
        let now = Instant::now();
        let a_addr: SocketAddr = "198.51.100.1:5000".parse().unwrap();
        let b_addr: SocketAddr = "198.51.100.2:5001".parse().unwrap();
        let r2_addr: SocketAddr = "203.0.113.2:4443".parse().unwrap();
        let mut engine = RelayEngine::new(
            [0x51; 32],
            RelayEngineConfig {
                max_allocations: 8,
                max_allocations_per_ip: 8,
                max_routes: 8,
                control_ops_per_sec: NonZeroU32::new(100).unwrap(),
                global_bytes_per_sec: NonZeroU32::new(100_000).unwrap(),
            },
            now,
        )
        .unwrap();
        let ch_a = engine.issue_challenge(PeerId([1; 32]), a_addr, now).unwrap();
        let alloc_a = engine
            .confirm_allocation(PeerId([1; 32]), a_addr, &ch_a, now)
            .unwrap()
            .allocation_id;
        let ch_b = engine.issue_challenge(PeerId([2; 32]), b_addr, now).unwrap();
        let alloc_b = engine
            .confirm_allocation(PeerId([2; 32]), b_addr, &ch_b, now)
            .unwrap()
            .allocation_id;
        engine
            .install_route(
                RouteInstall {
                    source_allocation: alloc_a,
                    dest_allocation: alloc_b,
                    incoming_handle: 1,
                    incoming_key: [1; 32],
                    outgoing_handle: 2,
                    outgoing_key: [2; 32],
                    bytes_per_second: NonZeroU32::new(10_000).unwrap(),
                },
                now,
            )
            .unwrap();
        let mut bridge = StaticRegionBridge::new(
            RegionId::new("r1").unwrap(),
            vec![RegionPeer {
                region: RegionId::new("r2").unwrap(),
                addr: r2_addr,
            }],
            RegionBridgeConfig {
                max_routes: 8,
                global_bytes_per_sec: NonZeroU32::new(100_000).unwrap(),
            },
            now,
        )
        .unwrap();
        assert_eq!(
            ensure_combined_route_capacity(&mut engine, Some(&mut bridge), 2, now),
            Ok(())
        );
        bridge
            .install_outbound(
                &engine,
                OutboundPeerRouteInstall {
                    source_allocation: alloc_a,
                    dest_region: RegionId::new("r2").unwrap(),
                    final_destination: None,
                    incoming_handle: 3,
                    incoming_key: [3; 32],
                    outgoing_handle: 4,
                    outgoing_key: [4; 32],
                    bytes_per_second: NonZeroU32::new(10_000).unwrap(),
                },
                now,
            )
            .unwrap();
        assert_eq!(
            ensure_combined_route_capacity(&mut engine, Some(&mut bridge), 2, now),
            Err(ErrorCode::Busy)
        );
    }
}
