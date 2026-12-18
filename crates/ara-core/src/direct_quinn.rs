//! A single explicitly approved local IPv4/UDP path on a dedicated C1 connection.
use super::{PathStatsSnapshot, PeerSessionHandle, SessionEvent, StreamRequest};
use ara_identity::SnapshotVerifier;
use ara_proto::{ErrorCode, IpPacket, OverlayHeader, TrafficClass};
use ara_transport::{BoundQuinnSession, TransportKind};
use bytes::BytesMut;
use etherparse::{IpNumber, Ipv4Slice, UdpSlice};
use std::{
    future::poll_fn,
    net::Ipv4Addr,
    num::NonZeroUsize,
    pin::pin,
    sync::{Arc, RwLock, RwLockReadGuard},
    task::Poll,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::mpsc;

pub(super) struct Route {
    bound: BoundQuinnSession,
    trust: Arc<RwLock<SnapshotVerifier>>,
    local: Ipv4Addr,
    remote: Ipv4Addr,
}

fn private_virtual(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_private() || (a == 100 && (64..=127).contains(&b))
}

impl PeerSessionHandle {
    /// Take ownership of an already-bound, dedicated local QUIC connection.
    /// The caller approves this pair in both directions and updates the same C1 verifier
    /// that authorized it. This neither applies control-plane ACLs nor installs routes.
    /// Only private virtual addresses, one complete IPv4/UDP packet per datagram, and
    /// at most 64 queued packets per direction are supported; streams are forbidden.
    pub fn from_local_udp_quinn(
        bound: BoundQuinnSession,
        trust: Arc<RwLock<SnapshotVerifier>>,
        local: Ipv4Addr,
        remote: Ipv4Addr,
        capacity: NonZeroUsize,
    ) -> Result<(Self, mpsc::Receiver<IpPacket>), ErrorCode> {
        let route = Arc::new(Route {
            bound,
            trust,
            local,
            remote,
        });
        let capacity = capacity.get();
        let initial = (|| {
            if capacity > 64 {
                return Err(ErrorCode::InvalidLength);
            }
            if local == remote || !private_virtual(local) || !private_virtual(remote) {
                return Err(ErrorCode::Forbidden);
            }
            let _trust = route.authorized()?;
            route.check_len(28)?;
            tokio::runtime::Handle::try_current().map_err(|_| ErrorCode::NotFound)
        })();
        let runtime = match initial {
            Ok(runtime) => runtime,
            Err(reason) => {
                route.bound.close(reason);
                return Err(reason);
            }
        };
        let (ip, sent) = mpsc::channel(capacity);
        let (incoming, rx) = mpsc::channel(capacity);
        let (streams, requests) = mpsc::channel::<StreamRequest>(capacity);
        let peer = route.bound.peer();
        let (mut handle, state, events) = Self::with_stream_requests(
            peer.peer_id(),
            peer.context().session_id,
            Some(ip),
            streams,
            capacity,
        );
        state.send_modify(|s| {
            s.paths = Arc::new([PathStatsSnapshot {
                path_id: peer.context().path_id,
                transport: TransportKind::Quic,
                rtt: Duration::ZERO,
                jitter: Duration::ZERO,
                loss_ppm: 0,
                samples: 0,
                last_sample_at: None,
            }]);
        });
        handle.direct = Some(route.clone());
        runtime.spawn(async move {
            let reason = tokio::select! {
                biased;
                _ = route.bound.closed() => ErrorCode::NotFound,
                _ = incoming.closed() => ErrorCode::NotFound,
                stream = route.bound.accept_stream() => match stream {
                    Ok(_) => ErrorCode::Forbidden,
                    Err(_) => ErrorCode::NotFound,
                },
                reason = route.watch_membership() => reason,
                reason = route.send(sent) => reason,
                reason = route.receive(&incoming) => reason,
                reason = reject_streams(requests) => reason,
            };
            route.bound.close(reason);
            // Workers above owned the outbound receivers. Close the inbound
            // queue before notifying subscribers that the session is closed.
            drop(incoming);
            let _ = events.send(SessionEvent::Closed(reason));
        });
        Ok((handle, rx))
    }
}

impl Route {
    pub(super) fn authorized(&self) -> Result<RwLockReadGuard<'_, SnapshotVerifier>, ErrorCode> {
        let (trust, now) = self.live_trust()?;
        trust.authorize_ipv4_pair(self.bound.peer(), now, self.local, self.remote)?;
        Ok(trust)
    }

    fn live_trust(&self) -> Result<(RwLockReadGuard<'_, SnapshotVerifier>, u64), ErrorCode> {
        if self.bound.is_closed() {
            return Err(ErrorCode::NotFound);
        }
        if !self.bound.is_loopback() {
            return Err(ErrorCode::Forbidden);
        }
        let trust = self.trust.read().map_err(|_| ErrorCode::Forbidden)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ErrorCode::Expired)?
            .as_secs();
        Ok((trust, now))
    }

    fn check_len(&self, len: usize) -> Result<(), ErrorCode> {
        let limit = self.bound.max_datagram_size().ok_or(ErrorCode::Forbidden)?;
        if len > u16::MAX as usize || len + OverlayHeader::LEN > limit {
            return Err(ErrorCode::InvalidLength);
        }
        Ok(())
    }

    pub(super) fn validate(&self, packet: &IpPacket, inbound: bool) -> Result<(), ErrorCode> {
        self.check_len(packet.payload.len())?;
        if packet.class == TrafficClass::Control {
            return Err(ErrorCode::Forbidden);
        }
        let ip = Ipv4Slice::from_slice(&packet.payload).map_err(|_| ErrorCode::InvalidFrame)?;
        let header = ip.header();
        if header.slice().len() != 20
            || header.is_fragmenting_payload()
            || header.protocol() != IpNumber::UDP
        {
            return Err(ErrorCode::Forbidden);
        }
        if usize::from(header.total_len()) != packet.payload.len() {
            return Err(ErrorCode::InvalidLength);
        }
        let (src, dst) = if inbound {
            (self.remote, self.local)
        } else {
            (self.local, self.remote)
        };
        if header.source() != src.octets() || header.destination() != dst.octets() {
            return Err(ErrorCode::Forbidden);
        }
        let udp =
            UdpSlice::from_slice(ip.payload().payload).map_err(|_| ErrorCode::InvalidLength)?;
        if usize::from(udp.length()) != ip.payload().payload.len() {
            return Err(ErrorCode::InvalidLength);
        }
        let ip_header = header.to_header();
        if ip_header.calc_header_checksum() != header.header_checksum()
            || (udp.checksum() != 0
                && udp
                    .to_header()
                    .calc_checksum_ipv4(&ip_header, udp.payload())
                    .map_err(|_| ErrorCode::InvalidFrame)?
                    != udp.checksum())
        {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(())
    }

    async fn watch_membership(&self) -> ErrorCode {
        let result: Result<(), ErrorCode> = async {
            let mut timer = tokio::time::interval(Duration::from_millis(100));
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut approved_version = None;
            loop {
                timer.tick().await;
                let (trust, now) = self.live_trust()?;
                let peer = self.bound.peer();
                let version = trust.bound_snapshot_version(peer, now)?;
                if approved_version != Some(version) {
                    trust.authorize_ipv4_pair(peer, now, self.local, self.remote)?;
                    approved_version = Some(version);
                }
            }
        }
        .await;
        result.unwrap_err()
    }

    async fn send(&self, mut out: mpsc::Receiver<IpPacket>) -> ErrorCode {
        let result = async {
            let mut seq = 0u64;
            while let Some(packet) = out.recv().await {
                let next = seq.checked_add(1).ok_or(ErrorCode::Expired)?;
                let header = OverlayHeader {
                    body_len: packet
                        .payload
                        .len()
                        .try_into()
                        .map_err(|_| ErrorCode::InvalidLength)?,
                    class: packet.class,
                    fragmented: false,
                    flow_id: packet.flow_id,
                    sequence: seq,
                }
                .encode()?;
                let mut frame = BytesMut::with_capacity(header.len() + packet.payload.len());
                frame.extend_from_slice(&header);
                frame.extend_from_slice(&packet.payload);
                let mut send = pin!(self.bound.send_datagram(frame.freeze()));
                // Keep the current authorization only while polling. Quinn can queue the
                // datagram on any successful poll, including after waiting for send credit.
                poll_fn(|cx| {
                    let _trust = match self.authorized().and_then(|trust| {
                        self.validate(&packet, false)?;
                        Ok(trust)
                    }) {
                        Ok(trust) => trust,
                        Err(reason) => return Poll::Ready(Err(reason)),
                    };
                    send.as_mut().poll(cx).map_err(|_| ErrorCode::NotFound)
                })
                .await?;
                seq = next;
            }
            Err::<(), _>(ErrorCode::NotFound)
        }
        .await;
        result.unwrap_err()
    }

    async fn receive(&self, incoming: &mpsc::Sender<IpPacket>) -> ErrorCode {
        let result: Result<(), ErrorCode> = async {
            let mut seen = Sequences::default();
            loop {
                let room = incoming.reserve().await.map_err(|_| ErrorCode::NotFound)?;
                let bytes = self
                    .bound
                    .read_datagram()
                    .await
                    .map_err(|_| ErrorCode::NotFound)?;
                let _trust = self.authorized()?;
                let (header, fragment, _) = OverlayHeader::decode_packet(&bytes)?;
                if fragment.is_some() {
                    return Err(ErrorCode::Forbidden);
                }
                let packet = IpPacket {
                    flow_id: header.flow_id,
                    class: header.class,
                    payload: bytes.slice(OverlayHeader::LEN..),
                };
                self.validate(&packet, true)?;
                if seen.accept(header.sequence) {
                    room.send(packet);
                }
            }
        }
        .await;
        result.unwrap_err()
    }
}

async fn reject_streams(mut requests: mpsc::Receiver<StreamRequest>) -> ErrorCode {
    while let Some(request) = requests.recv().await {
        let _ = request.reply.send(Err(ErrorCode::Forbidden));
    }
    ErrorCode::NotFound
}

#[derive(Default)]
struct Sequences {
    high: Option<u64>,
    // Bit n records the sequence n behind `high`, youngest word first.
    bits: [u64; 4],
}

impl Sequences {
    fn accept(&mut self, n: u64) -> bool {
        match self.high {
            Some(hi) if n <= hi => {
                let offset = hi - n;
                if offset >= 256 {
                    return false;
                }
                let word = &mut self.bits[(offset / 64) as usize];
                let mask = 1 << (offset % 64);
                if *word & mask != 0 {
                    return false;
                }
                *word |= mask;
            }
            Some(hi) => {
                let delta = n - hi;
                if delta >= 256 {
                    self.bits = [0; 4];
                } else {
                    let words = (delta / 64) as usize;
                    let shift = delta % 64;
                    for i in (0..self.bits.len()).rev() {
                        self.bits[i] = match i.checked_sub(words) {
                            Some(j) => {
                                let upper = self.bits[j] << shift;
                                let carry = if shift != 0 && j > 0 {
                                    self.bits[j - 1] >> (64 - shift)
                                } else {
                                    0
                                };
                                upper | carry
                            }
                            None => 0,
                        };
                    }
                }
                self.bits[0] |= 1;
                self.high = Some(n);
            }
            None => {
                self.bits[0] = 1;
                self.high = Some(n);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::Sequences;

    #[test]
    fn recent_reordering_is_delivered_once_and_old_packets_do_not_stop_the_path() {
        let mut seq = Sequences::default();
        // Cross the 64-bit word boundary both with and without a carry.
        let input = [0, 64, 1, 65, 1, 0, 126, 129, 65, 255, 0, 3, 256, 0, 3, 257];
        let delivered = input
            .into_iter()
            .filter(|&n| seq.accept(n))
            .collect::<Vec<_>>();
        assert_eq!(delivered, [0, 64, 1, 65, 126, 129, 255, 3, 256, 257]);
        assert!(!seq.accept(1)); // exactly 256 behind
        assert!(seq.accept(2)); // exactly 255 behind
        assert!(!seq.accept(2));
        assert!(seq.accept(512)); // 255-step shift
        assert!(!seq.accept(257)); // previous high still inside the window
        assert!(seq.accept(768)); // 256-step reset
        assert!(!seq.accept(512));
        assert!(seq.accept(u64::MAX));
        assert!(seq.accept(u64::MAX - 64));
        assert!(!seq.accept(u64::MAX - 64));
    }
}
