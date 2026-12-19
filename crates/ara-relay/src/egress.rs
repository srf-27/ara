//! Bounded egress batching with a hard global pending-byte budget (default 256 MiB)
//! and per-destination isolation so one slow target never stalls healthy forwarding.
use crate::MAX_FRAME;
use ara_proto::ErrorCode;
use bytes::Bytes;
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
};

pub const DEFAULT_GLOBAL_PENDING_BYTES: usize = 256 * 1024 * 1024;
pub const DEFAULT_DEST_QUEUE_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlushStats {
    pub sent_packets: usize,
    pub sent_bytes: usize,
    pub would_block: usize,
    pub send_errors: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EgressCounters {
    pub pending_bytes: usize,
    pub pending_packets: usize,
    pub active_destinations: usize,
    pub dropped_global_budget: u64,
    pub dropped_dest_budget: u64,
}

struct DestQueue {
    packets: VecDeque<Bytes>,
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

/// Round-robin per-destination egress queue enforcing a hard global byte cap.
pub struct EgressScheduler {
    max_global_bytes: usize,
    max_dest_bytes: usize,
    pending_bytes: usize,
    pending_packets: usize,
    dropped_global_budget: u64,
    dropped_dest_budget: u64,
    queues: HashMap<SocketAddr, DestQueue>,
    ready: VecDeque<SocketAddr>,
}

impl EgressScheduler {
    pub fn new(max_global_bytes: usize, max_dest_bytes: usize) -> Result<Self, ErrorCode> {
        if max_global_bytes < MAX_FRAME
            || max_dest_bytes < MAX_FRAME
            || max_dest_bytes > max_global_bytes
        {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(Self {
            max_global_bytes,
            max_dest_bytes,
            pending_bytes: 0,
            pending_packets: 0,
            dropped_global_budget: 0,
            dropped_dest_budget: 0,
            queues: HashMap::new(),
            ready: VecDeque::new(),
        })
    }

    pub fn with_default_budgets() -> Self {
        Self::new(DEFAULT_GLOBAL_PENDING_BYTES, DEFAULT_DEST_QUEUE_BYTES)
            .expect("default egress budgets are valid")
    }

    pub fn counters(&self) -> EgressCounters {
        EgressCounters {
            pending_bytes: self.pending_bytes,
            pending_packets: self.pending_packets,
            active_destinations: self.queues.len(),
            dropped_global_budget: self.dropped_global_budget,
            dropped_dest_budget: self.dropped_dest_budget,
        }
    }

    /// Enqueue one authenticated frame under both global and per-destination byte caps.
    pub fn enqueue(&mut self, dest: SocketAddr, packet: Bytes) -> Result<(), ErrorCode> {
        let len = packet.len();
        if len == 0 || len > MAX_FRAME {
            return Err(ErrorCode::InvalidLength);
        }
        if self.pending_bytes.saturating_add(len) > self.max_global_bytes {
            self.dropped_global_budget += 1;
            return Err(ErrorCode::Busy);
        }
        let queue = self.queues.entry(dest).or_insert_with(DestQueue::new);
        if queue.bytes.saturating_add(len) > self.max_dest_bytes {
            self.dropped_dest_budget += 1;
            if queue.packets.is_empty() {
                self.queues.remove(&dest);
            }
            return Err(ErrorCode::Busy);
        }
        queue.bytes += len;
        queue.packets.push_back(packet);
        self.pending_bytes += len;
        self.pending_packets += 1;
        if !queue.scheduled {
            queue.scheduled = true;
            self.ready.push_back(dest);
        }
        Ok(())
    }

    /// Flush up to `max_packets` round-robin across destinations.
    /// A `WouldBlock` destination yields immediately without blocking healthy destinations.
    pub fn flush_batch(
        &mut self,
        max_packets: usize,
        mut send: impl FnMut(SocketAddr, &[u8]) -> io::Result<()>,
    ) -> FlushStats {
        let mut stats = FlushStats::default();
        if max_packets == 0 {
            return stats;
        }
        let mut deferred = Vec::new();
        while stats.sent_packets < max_packets {
            let Some(dest) = self.ready.pop_front() else {
                break;
            };
            let Some(queue) = self.queues.get_mut(&dest) else {
                continue;
            };
            let Some(front) = queue.packets.front() else {
                queue.scheduled = false;
                self.queues.remove(&dest);
                continue;
            };
            let len = front.len();
            match send(dest, front) {
                Ok(()) => {
                    queue.packets.pop_front();
                    queue.bytes -= len;
                    self.pending_bytes -= len;
                    self.pending_packets -= 1;
                    stats.sent_packets += 1;
                    stats.sent_bytes += len;
                    if queue.packets.is_empty() {
                        queue.scheduled = false;
                        self.queues.remove(&dest);
                    } else {
                        self.ready.push_back(dest);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    stats.would_block += 1;
                    // Defer slow destination until after this batch so healthy peers drain freely.
                    deferred.push(dest);
                }
                Err(_) => {
                    queue.packets.pop_front();
                    queue.bytes -= len;
                    self.pending_bytes -= len;
                    self.pending_packets -= 1;
                    stats.send_errors += 1;
                    if queue.packets.is_empty() {
                        queue.scheduled = false;
                        self.queues.remove(&dest);
                    } else {
                        self.ready.push_back(dest);
                    }
                }
            }
        }
        for dest in deferred {
            if self.queues.contains_key(&dest) {
                self.ready.push_back(dest);
            }
        }
        stats
    }
}
