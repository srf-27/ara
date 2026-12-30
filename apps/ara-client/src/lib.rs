//! Ara client dataplane pump connecting TUN (C4), TCP split ingress (C5), and peer sessions (C3).

#[cfg(any(target_os = "linux", windows))]
pub mod ipc;

#[cfg(any(target_os = "linux", windows))]
pub mod control_client;

#[cfg(any(target_os = "linux", windows))]
pub mod daemon;

#[cfg(any(target_os = "linux", windows))]
pub mod daemon_transfer;

#[cfg(any(target_os = "linux", windows))]
pub mod exit_nat;

#[cfg(any(target_os = "linux", windows))]
pub mod lan_discovery;

#[cfg(any(target_os = "linux", windows))]
pub mod metrics_collector;

#[cfg(any(target_os = "linux", windows))]
pub mod peer_tun;

#[cfg(any(target_os = "linux", windows))]
pub mod relay_socket;

#[cfg(any(target_os = "linux", windows))]
pub mod windows_bypass;

use ara_core::PeerSessionHandle;
use ara_platform::TunDevice;
use ara_proto::{ErrorCode, IpPacket, PacketBuffer};
use ara_proxy::{TcpDisposition, TcpSplitIngress};
use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StepStats {
    pub bypassed: usize,
    pub consumed: usize,
    pub rejected: usize,
    pub host_egress: usize,
}

pub struct ClientDataplane<D, P, C> {
    tun: Arc<D>,
    proxy: P,
    session: PeerSessionHandle,
    classifier: C,
    rx_batch: Box<[PacketBuffer]>,
    pending_proxy: Vec<IpPacket>,
    proxy_retry_at: Option<Instant>,
    tx_batch: Vec<PacketBuffer>,
}

impl<D, P, C> ClientDataplane<D, P, C>
where
    D: TunDevice,
    P: TcpSplitIngress,
    C: Fn(&PacketBuffer) -> Result<IpPacket, ErrorCode>,
{
    pub fn new(
        tun: Arc<D>,
        proxy: P,
        session: PeerSessionHandle,
        batch_size: usize,
        classifier: C,
    ) -> Self {
        assert!(batch_size > 0, "batch_size must be positive");
        Self {
            tun,
            proxy,
            session,
            classifier,
            rx_batch: vec![PacketBuffer::new(); batch_size].into_boxed_slice(),
            pending_proxy: Vec::with_capacity(batch_size),
            proxy_retry_at: None,
            tx_batch: Vec::with_capacity(batch_size),
        }
    }

    pub fn tun(&self) -> &Arc<D> {
        &self.tun
    }

    /// A new device needs a fresh proxy: even future poll results belong to the old host.
    pub fn replace_tun(&mut self, tun: Arc<D>, fresh_proxy: P) {
        if Arc::ptr_eq(&self.tun, &tun) {
            return;
        }
        self.pending_proxy.clear();
        self.proxy_retry_at = None;
        self.proxy = fresh_proxy;
        self.tun = tun;
    }

    pub fn proxy(&self) -> &P {
        &self.proxy
    }

    pub fn proxy_mut(&mut self) -> &mut P {
        &mut self.proxy
    }

    pub fn session(&self) -> &PeerSessionHandle {
        &self.session
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        // A ready proxy must not cause busy polling while the TUN queue is full.
        self.proxy_retry_at.or_else(|| self.proxy.next_deadline())
    }

    pub fn step_ingress(&mut self, now: Instant) -> io::Result<StepStats> {
        let count = self.tun.recv_batch(&mut self.rx_batch)?;
        let mut stats = StepStats::default();
        for slot in &mut self.rx_batch[..count] {
            let raw = std::mem::take(slot);
            let Ok(packet) = (self.classifier)(&raw) else {
                stats.rejected += 1;
                continue;
            };
            match self.proxy.ingest(&packet, now) {
                TcpDisposition::Bypass => match self.session.try_send_ip(&packet) {
                    Ok(()) => stats.bypassed += 1,
                    Err(_) => stats.rejected += 1,
                },
                TcpDisposition::Consumed => stats.consumed += 1,
                TcpDisposition::Rejected(_) => stats.rejected += 1,
            }
        }
        stats.host_egress = self.flush_proxy(now)?;
        Ok(stats)
    }

    pub fn flush_proxy(&mut self, now: Instant) -> io::Result<usize> {
        while self.pending_proxy.len() < self.rx_batch.len() {
            let Some(packet) = self.proxy.poll(now) else {
                break;
            };
            self.pending_proxy.push(packet);
        }
        if self.pending_proxy.is_empty() {
            return Ok(0);
        }

        let mut result = Self::send_authorized(
            &self.session,
            &self.tun,
            &mut self.tx_batch,
            &self.pending_proxy,
        );
        // Authorization checks the entire batch. A bad suffix must not discard a valid head.
        if result.is_err() && self.pending_proxy.len() > 1 {
            result = Self::send_authorized(
                &self.session,
                &self.tun,
                &mut self.tx_batch,
                &self.pending_proxy[..1],
            );
        }
        let remove = match &result {
            Ok(Ok(sent)) => *sent,
            Err(_) => 1,
            Ok(Err(err)) if err.kind() == io::ErrorKind::InvalidInput => 1,
            Ok(Err(_)) => 0,
        };
        self.pending_proxy.drain(..remove);
        // poll() already consumed these replies. Arrange a retry without waiting for new ingress.
        self.proxy_retry_at =
            (!self.pending_proxy.is_empty()).then(|| now + Duration::from_millis(1));
        result?
    }

    /// Submit at most one batch. The caller owns and retries the unaccepted suffix.
    pub fn deliver_session_egress(&mut self, packets: &[IpPacket]) -> io::Result<usize> {
        if packets.is_empty() {
            return Ok(0);
        }
        let packets = &packets[..packets.len().min(self.rx_batch.len())];
        Self::send_authorized(&self.session, &self.tun, &mut self.tx_batch, packets)?
    }

    fn send_authorized(
        session: &PeerSessionHandle,
        tun: &D,
        batch: &mut Vec<PacketBuffer>,
        packets: &[IpPacket],
    ) -> io::Result<io::Result<usize>> {
        session
            .with_authorized_ip_egress(packets, || {
                batch.extend(packets.iter().map(|pkt| pkt.payload.clone()));
                let result = tun.send_batch(batch);
                batch.clear();
                result
            })
            .map_err(|reason| {
                let kind = match reason {
                    ErrorCode::NotFound => io::ErrorKind::BrokenPipe,
                    ErrorCode::InvalidLength | ErrorCode::InvalidFrame => {
                        io::ErrorKind::InvalidInput
                    }
                    _ => io::ErrorKind::PermissionDenied,
                };
                io::Error::new(kind, reason)
            })
    }
}
