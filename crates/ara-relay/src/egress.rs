//! Bounded egress batching with a hard global pending-byte budget (default 256 MiB),
//! per-target limits (default 32 packets / 64 KiB), aggregate next-hop limits,
//! 20 ms enqueue expiry, and attempt/duration-bounded batch flushing so one slow target
//! never stalls healthy forwarding.
use crate::MAX_FRAME;
use ara_proto::ErrorCode;
use bytes::Bytes;
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    time::{Duration, Instant},
};

pub const DEFAULT_GLOBAL_PENDING_BYTES: usize = 256 * 1024 * 1024;
pub const DEFAULT_DEST_QUEUE_BYTES: usize = 64 * 1024;
pub const DEFAULT_DEST_QUEUE_PACKETS: usize = 32;
pub const DEFAULT_MAX_PACKET_AGE: Duration = Duration::from_millis(20);
pub const DEFAULT_BATCH_MAX_ATTEMPTS: usize = 64;
pub const DEFAULT_BATCH_MAX_DURATION: Duration = Duration::from_micros(250);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlushStats {
    pub attempts: usize,
    pub sent_packets: usize,
    pub sent_bytes: usize,
    pub expired_packets: usize,
    pub revoked_packets: usize,
    pub would_block: usize,
    pub send_errors: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EgressCounters {
    pub pending_bytes: usize,
    pub pending_packets: usize,
    pub active_destinations: usize,
    pub peak_pending_bytes: usize,
    pub peak_pending_packets: usize,
    pub dropped_global_budget: u64,
    pub dropped_dest_budget: u64,
    pub dropped_dest_packets: u64,
    pub dropped_nexthop_budget: u64,
    pub dropped_expired: u64,
    pub dropped_revoked: u64,
}

struct QueuedPacket {
    next_hop: SocketAddr,
    tag: Option<(u64, u64)>,
    bytes: Bytes,
    enqueued_at: Instant,
}

struct DestQueue {
    packets: VecDeque<QueuedPacket>,
    bytes: usize,
    scheduled: bool,
}

impl DestQueue {
    fn new() -> Self {
        Self {
            packets: VecDeque::new(),
            bytes: 0,
            scheduled: false,
        }
    }
}

/// Round-robin per-target egress queue enforcing global byte, per-target packet/byte,
/// shared next-hop packet/byte, packet age, and batch attempt/duration caps.
pub struct EgressScheduler {
    max_global_bytes: usize,
    max_dest_bytes: usize,
    max_dest_packets: usize,
    max_packet_age: Duration,
    pending_bytes: usize,
    pending_packets: usize,
    peak_pending_bytes: usize,
    peak_pending_packets: usize,
    dropped_global_budget: u64,
    dropped_dest_budget: u64,
    dropped_dest_packets: u64,
    dropped_nexthop_budget: u64,
    dropped_expired: u64,
    dropped_revoked: u64,
    queues: HashMap<SocketAddr, DestQueue>,
    nexthop_usage: HashMap<SocketAddr, (usize, usize)>,
    ready: VecDeque<SocketAddr>,
}

impl EgressScheduler {
    pub fn new(max_global_bytes: usize, max_dest_bytes: usize) -> Result<Self, ErrorCode> {
        Self::with_limits(
            max_global_bytes,
            max_dest_bytes,
            DEFAULT_DEST_QUEUE_PACKETS,
            DEFAULT_MAX_PACKET_AGE,
        )
    }

    pub fn with_limits(
        max_global_bytes: usize,
        max_dest_bytes: usize,
        max_dest_packets: usize,
        max_packet_age: Duration,
    ) -> Result<Self, ErrorCode> {
        if max_global_bytes < MAX_FRAME
            || max_dest_bytes < MAX_FRAME
            || max_dest_bytes > max_global_bytes
            || max_dest_packets == 0
            || max_packet_age.is_zero()
        {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(Self {
            max_global_bytes,
            max_dest_bytes,
            max_dest_packets,
            max_packet_age,
            pending_bytes: 0,
            pending_packets: 0,
            peak_pending_bytes: 0,
            peak_pending_packets: 0,
            dropped_global_budget: 0,
            dropped_dest_budget: 0,
            dropped_dest_packets: 0,
            dropped_nexthop_budget: 0,
            dropped_expired: 0,
            dropped_revoked: 0,
            queues: HashMap::new(),
            nexthop_usage: HashMap::new(),
            ready: VecDeque::new(),
        })
    }

    pub fn with_default_budgets() -> Self {
        Self::with_limits(
            DEFAULT_GLOBAL_PENDING_BYTES,
            DEFAULT_DEST_QUEUE_BYTES,
            DEFAULT_DEST_QUEUE_PACKETS,
            DEFAULT_MAX_PACKET_AGE,
        )
        .expect("default egress budgets are valid")
    }

    pub fn has_pending_for(&self, target: SocketAddr) -> bool {
        self.queues.contains_key(&target)
    }

    pub fn counters(&self) -> EgressCounters {
        EgressCounters {
            pending_bytes: self.pending_bytes,
            pending_packets: self.pending_packets,
            active_destinations: self.queues.len(),
            peak_pending_bytes: self.peak_pending_bytes,
            peak_pending_packets: self.peak_pending_packets,
            dropped_global_budget: self.dropped_global_budget,
            dropped_dest_budget: self.dropped_dest_budget,
            dropped_dest_packets: self.dropped_dest_packets,
            dropped_nexthop_budget: self.dropped_nexthop_budget,
            dropped_expired: self.dropped_expired,
            dropped_revoked: self.dropped_revoked,
        }
    }

    /// Enqueue one authenticated frame under default budgets using the current monotonic clock.
    pub fn enqueue(&mut self, dest: SocketAddr, packet: Bytes) -> Result<(), ErrorCode> {
        self.enqueue_target_at(dest, dest, packet, Instant::now())
    }

    /// Enqueue one authenticated frame for a direct destination at `now`.
    pub fn enqueue_at(
        &mut self,
        dest: SocketAddr,
        packet: Bytes,
        now: Instant,
    ) -> Result<(), ErrorCode> {
        self.enqueue_target_at(dest, dest, packet, now)
    }

    /// Enqueue one frame grouped by `final_target` while also bounding shared `next_hop`
    /// usage (so multiple routes sharing one R2 next-hop cannot exceed the aggregate cap).
    pub fn enqueue_target_at(
        &mut self,
        final_target: SocketAddr,
        next_hop: SocketAddr,
        packet: Bytes,
        now: Instant,
    ) -> Result<(), ErrorCode> {
        self.enqueue_inner(final_target, next_hop, None, packet, now)
    }

    /// Same as `enqueue_target_at`, attaching `(route_handle, generation)` so dequeue
    /// re-verifies route liveness/authorization before sending (revocation wins over expiry).
    pub fn enqueue_tagged_at(
        &mut self,
        final_target: SocketAddr,
        next_hop: SocketAddr,
        tag: (u64, u64),
        packet: Bytes,
        now: Instant,
    ) -> Result<(), ErrorCode> {
        self.enqueue_inner(final_target, next_hop, Some(tag), packet, now)
    }

    fn enqueue_inner(
        &mut self,
        final_target: SocketAddr,
        next_hop: SocketAddr,
        tag: Option<(u64, u64)>,
        packet: Bytes,
        now: Instant,
    ) -> Result<(), ErrorCode> {
        let len = packet.len();
        if len == 0 || len > MAX_FRAME {
            return Err(ErrorCode::InvalidLength);
        }
        if self.pending_bytes.saturating_add(len) > self.max_global_bytes {
            self.dropped_global_budget += 1;
            return Err(ErrorCode::Busy);
        }
        let (cur_pkts, cur_bytes) = self
            .queues
            .get(&final_target)
            .map_or((0, 0), |q| (q.packets.len(), q.bytes));
        if cur_pkts >= self.max_dest_packets {
            self.dropped_dest_packets += 1;
            return Err(ErrorCode::Busy);
        }
        if cur_bytes.saturating_add(len) > self.max_dest_bytes {
            self.dropped_dest_budget += 1;
            return Err(ErrorCode::Busy);
        }
        let (nh_pkts, nh_bytes) = self.nexthop_usage.get(&next_hop).copied().unwrap_or((0, 0));
        if nh_pkts >= self.max_dest_packets || nh_bytes.saturating_add(len) > self.max_dest_bytes {
            self.dropped_nexthop_budget += 1;
            return Err(ErrorCode::Busy);
        }
        let queue = self
            .queues
            .entry(final_target)
            .or_insert_with(DestQueue::new);
        queue.bytes += len;
        queue.packets.push_back(QueuedPacket {
            next_hop,
            tag,
            bytes: packet,
            enqueued_at: now,
        });
        let nh = self.nexthop_usage.entry(next_hop).or_insert((0, 0));
        nh.0 += 1;
        nh.1 += len;
        self.pending_bytes += len;
        self.pending_packets += 1;
        self.peak_pending_bytes = self.peak_pending_bytes.max(self.pending_bytes);
        self.peak_pending_packets = self.peak_pending_packets.max(self.pending_packets);
        if !queue.scheduled {
            queue.scheduled = true;
            self.ready.push_back(final_target);
        }
        Ok(())
    }

    fn release_front(&mut self, target: SocketAddr) -> Option<usize> {
        let queue = self.queues.get_mut(&target)?;
        let pkt = queue.packets.pop_front()?;
        let len = pkt.bytes.len();
        queue.bytes -= len;
        self.pending_bytes -= len;
        self.pending_packets -= 1;
        if let Some(nh) = self.nexthop_usage.get_mut(&pkt.next_hop) {
            nh.0 -= 1;
            nh.1 -= len;
            if nh.0 == 0 {
                self.nexthop_usage.remove(&pkt.next_hop);
            }
        }
        if queue.packets.is_empty() {
            queue.scheduled = false;
            self.queues.remove(&target);
        } else {
            self.ready.push_back(target);
        }
        Some(len)
    }

    /// Flush up to `max_packets` attempts round-robin using the default batch duration cap.
    pub fn flush_batch(
        &mut self,
        max_packets: usize,
        mut send: impl FnMut(SocketAddr, &[u8]) -> io::Result<()>,
    ) -> FlushStats {
        self.flush_batch_at(
            max_packets,
            DEFAULT_BATCH_MAX_DURATION,
            Instant::now(),
            |_target, next_hop, pkt| send(next_hop, pkt),
        )
    }

    /// Flush round-robin until `max_attempts` (counting ok, expired, revoked, send error, and WouldBlock)
    /// or `max_duration` is reached. Expired packets (> `max_packet_age`) are reclaimed without
    /// calling `send`. A `WouldBlock` target yields for the rest of this batch.
    pub fn flush_batch_at(
        &mut self,
        max_attempts: usize,
        max_duration: Duration,
        now: Instant,
        send: impl FnMut(SocketAddr, SocketAddr, &[u8]) -> io::Result<()>,
    ) -> FlushStats {
        self.flush_batch_validated(max_attempts, max_duration, now, |_| true, send)
    }

    /// Same as `flush_batch_at`, invoking `is_live((route_handle, generation))` before sending
    /// tagged packets so revoked/rotated routes never transmit queued stale frames.
    pub fn flush_batch_validated(
        &mut self,
        max_attempts: usize,
        max_duration: Duration,
        now: Instant,
        mut is_live: impl FnMut((u64, u64)) -> bool,
        mut send: impl FnMut(SocketAddr, SocketAddr, &[u8]) -> io::Result<()>,
    ) -> FlushStats {
        let mut stats = FlushStats::default();
        if max_attempts == 0 {
            return stats;
        }
        let start = Instant::now();
        let mut deferred = Vec::new();
        while stats.attempts < max_attempts {
            if stats.attempts > 0 && !max_duration.is_zero() && start.elapsed() >= max_duration {
                break;
            }
            let Some(target) = self.ready.pop_front() else {
                break;
            };
            let (next_hop, tag, is_expired) = {
                let Some(queue) = self.queues.get_mut(&target) else {
                    continue;
                };
                let Some(front) = queue.packets.front() else {
                    queue.scheduled = false;
                    self.queues.remove(&target);
                    continue;
                };
                (
                    front.next_hop,
                    front.tag,
                    now.saturating_duration_since(front.enqueued_at) > self.max_packet_age,
                )
            };
            // Revocation takes precedence over readiness and expiry (services.md:35).
            if tag.is_some_and(|t| !is_live(t)) {
                self.release_front(target);
                self.dropped_revoked += 1;
                stats.revoked_packets += 1;
                stats.attempts += 1;
                continue;
            }
            if is_expired {
                self.release_front(target);
                self.dropped_expired += 1;
                stats.expired_packets += 1;
                stats.attempts += 1;
                continue;
            }
            let result = {
                let front = self
                    .queues
                    .get(&target)
                    .and_then(|q| q.packets.front())
                    .expect("front packet checked above");
                send(target, next_hop, &front.bytes)
            };
            stats.attempts += 1;
            match result {
                Ok(()) => {
                    if let Some(len) = self.release_front(target) {
                        stats.sent_packets += 1;
                        stats.sent_bytes += len;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    stats.would_block += 1;
                    // Defer slow target until after this batch so healthy peers drain freely.
                    deferred.push(target);
                }
                Err(_) => {
                    self.release_front(target);
                    stats.send_errors += 1;
                }
            }
        }
        for target in deferred {
            if self.queues.contains_key(&target) {
                self.ready.push_back(target);
            }
        }
        stats
    }
}
