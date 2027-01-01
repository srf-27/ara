//! Calibrated, clock-injectable latency, loss, and split traffic accounting for `ara-client`.

use std::collections::{HashMap, VecDeque};

use ara_proto::{
    PeerId,
    ipc::{
        PathKind,
        v2::MAX_IDENTITY_PEERS,
        v3::{MetricsSnapshot, PeerPathMetrics},
    },
};
use bytes::Bytes;

pub const PROBE_WINDOW_MS: u64 = 60_000;
pub const MAX_PROBE_SAMPLES_PER_PATH: usize = 256;
pub const MAX_GAME_SAMPLES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnRole {
    Primary,
    Standby,
    File,
    Draining,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ConnCounterSample {
    pub conn_gen: u64,
    pub role: Option<ConnRole>,
    pub udp_tx_bytes: u64,
    pub udp_rx_bytes: u64,
    pub sent_packets: u64,
    pub lost_packets: u64,
    pub lost_bytes: u64,
    pub rtt_ms: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WireCountersSnapshot {
    pub wire_tx_bytes: u64,
    pub wire_rx_bytes: u64,
    pub relay_encap_bytes: u64,
    pub relay_egress_bytes: u64,
    pub tcp_bridge_tx_bytes: u64,
    pub tcp_bridge_rx_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NicCountersSnapshot {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequencedGameRecord {
    pub seq: u64,
    pub tx_ms: u64,
    pub rx_ms: Option<u64>,
    pub ack_ms: Option<u64>,
    /// Populated only when sender/receiver clocks are synchronized with a known error bound.
    pub clock_error_bound_ms: Option<u32>,
    pub expired: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LivePrimaryPeer {
    pub peer_id: PeerId,
    pub path_id: u64,
    pub path: PathKind,
    pub current_rtt_ms: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeEntry {
    Ok { at_ms: u64, rtt_us: u64 },
    Timeout { at_ms: u64 },
}

impl ProbeEntry {
    fn at_ms(self) -> u64 {
        match self {
            Self::Ok { at_ms, .. } | Self::Timeout { at_ms } => at_ms,
        }
    }
}

#[derive(Debug, Default)]
struct PathProbeWindow {
    path_kind: i32,
    entries: VecDeque<ProbeEntry>,
}

struct ProbeWindowSummary {
    samples: u32,
    timeouts: u32,
    timeout_rate_ppm: Option<u32>,
    p50: Option<u32>,
    p95: Option<u32>,
    p99: Option<u32>,
    jitter_ms: Option<u32>,
    ok_us: Vec<u64>,
}

impl PathProbeWindow {
    fn evict(&mut self, cutoff_ms: u64) {
        while self
            .entries
            .front()
            .is_some_and(|entry| entry.at_ms() < cutoff_ms)
        {
            self.entries.pop_front();
        }
    }

    fn push(&mut self, entry: ProbeEntry, cutoff_ms: u64) {
        self.evict(cutoff_ms);
        if self.entries.len() >= MAX_PROBE_SAMPLES_PER_PATH {
            self.entries.pop_front();
        }
        self.entries.push_back(entry);
    }

    fn summary(&self) -> ProbeWindowSummary {
        let mut ok_us = Vec::with_capacity(self.entries.len());
        let mut timeouts = 0u32;
        let mut jitter_ms: Option<u32> = None;
        let mut prev_ms: Option<u32> = None;
        for entry in &self.entries {
            match *entry {
                ProbeEntry::Ok { rtt_us, .. } => {
                    ok_us.push(rtt_us);
                    let rtt_ms = (rtt_us / 1_000).min(u64::from(u32::MAX)) as u32;
                    jitter_ms = Some(match (prev_ms, jitter_ms) {
                        (Some(prev), Some(j)) => {
                            let delta = u64::from(rtt_ms.abs_diff(prev));
                            ((u64::from(j).saturating_mul(15).saturating_add(delta)) / 16) as u32
                        }
                        _ => 0,
                    });
                    prev_ms = Some(rtt_ms);
                }
                ProbeEntry::Timeout { .. } => {
                    timeouts = timeouts.saturating_add(1);
                }
            }
        }
        let samples = ok_us.len() as u32;
        let timeout_rate_ppm = ratio_ppm(
            u64::from(timeouts),
            u64::from(samples) + u64::from(timeouts),
        );
        let mut sorted = ok_us.clone();
        sorted.sort_unstable();
        let p50 = percentile_us_to_ms(&sorted, 50);
        let p95 = percentile_us_to_ms(&sorted, 95);
        let p99 = percentile_us_to_ms(&sorted, 99);
        ProbeWindowSummary {
            samples,
            timeouts,
            timeout_rate_ppm,
            p50,
            p95,
            p99,
            jitter_ms,
            ok_us,
        }
    }
}

#[derive(Debug, Default)]
pub struct SequencedGameTracker {
    pub sent_packets: u64,
    pub delivered_packets: u64,
    pub undelivered_packets: u64,
    pub expired_drops: u64,
    rtt_samples_ms: VecDeque<u32>,
    one_way_samples_ms: VecDeque<u32>,
    max_clock_error_ms: Option<u32>,
}

impl SequencedGameTracker {
    pub fn record(&mut self, rec: SequencedGameRecord) {
        self.sent_packets = self.sent_packets.saturating_add(1);
        if rec.expired {
            self.expired_drops = self.expired_drops.saturating_add(1);
            self.undelivered_packets = self.undelivered_packets.saturating_add(1);
            return;
        }
        let delivered = rec.rx_ms.is_some() || rec.ack_ms.is_some();
        if delivered {
            self.delivered_packets = self.delivered_packets.saturating_add(1);
        } else {
            self.undelivered_packets = self.undelivered_packets.saturating_add(1);
        }
        if let Some(ack_ms) = rec.ack_ms
            && ack_ms >= rec.tx_ms
        {
            let rtt = (ack_ms - rec.tx_ms).min(u64::from(u32::MAX)) as u32;
            push_bounded(&mut self.rtt_samples_ms, rtt, MAX_GAME_SAMPLES);
        }
        if let (Some(rx_ms), Some(err_ms)) = (rec.rx_ms, rec.clock_error_bound_ms)
            && rx_ms >= rec.tx_ms
        {
            let ow = (rx_ms - rec.tx_ms).min(u64::from(u32::MAX)) as u32;
            push_bounded(&mut self.one_way_samples_ms, ow, MAX_GAME_SAMPLES);
            self.max_clock_error_ms =
                Some(self.max_clock_error_ms.map_or(err_ms, |m| m.max(err_ms)));
        }
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ConnCounterState {
    udp_tx_bytes: u64,
    udp_rx_bytes: u64,
    sent_packets: u64,
    lost_packets: u64,
    lost_bytes: u64,
}

#[inline]
fn counter_delta(cur: u64, prev: u64) -> u64 {
    if cur >= prev { cur - prev } else { cur }
}

#[inline]
fn ratio_ppm(num: u64, denom: u64) -> Option<u32> {
    if denom == 0 {
        return None;
    }
    Some(
        u128::from(num)
            .saturating_mul(1_000_000)
            .checked_div(u128::from(denom))
            .unwrap_or(0)
            .min(1_000_000) as u32,
    )
}

#[inline]
fn rate_bps(delta_bytes: u64, elapsed_ms: u64) -> u64 {
    if elapsed_ms == 0 {
        return 0;
    }
    u128::from(delta_bytes)
        .saturating_mul(1_000)
        .checked_div(u128::from(elapsed_ms))
        .unwrap_or(0)
        .min(u128::from(u64::MAX)) as u64
}

fn push_bounded<T>(q: &mut VecDeque<T>, value: T, cap: usize) {
    if q.len() >= cap {
        q.pop_front();
    }
    q.push_back(value);
}

fn percentile_u32(sorted: &[u32], pct: usize) -> Option<u32> {
    if sorted.is_empty() {
        return None;
    }
    let idx = sorted
        .len()
        .saturating_mul(pct)
        .div_ceil(100)
        .saturating_sub(1);
    Some(sorted[idx.min(sorted.len() - 1)])
}

fn percentile_us_to_ms(sorted_us: &[u64], pct: usize) -> Option<u32> {
    if sorted_us.is_empty() {
        return None;
    }
    let idx = sorted_us
        .len()
        .saturating_mul(pct)
        .div_ceil(100)
        .saturating_sub(1);
    let us = sorted_us[idx.min(sorted_us.len() - 1)];
    Some((us / 1_000).min(u64::from(u32::MAX)) as u32)
}

pub struct MetricsCollector {
    room_epoch: u64,
    window_ms: u64,
    last_sample_ms: Option<u64>,
    probes: HashMap<(PeerId, u64), PathProbeWindow>,
    game: SequencedGameTracker,
    conn_prev: HashMap<u64, ConnCounterState>,
    peer_transport: HashMap<(PeerId, u64), (u64, u64)>,

    prev_wire: Option<WireCountersSnapshot>,
    prev_nic: Option<NicCountersSnapshot>,

    app_tx_bytes: u64,
    app_rx_bytes: u64,
    prev_app_tx_bytes: u64,
    prev_app_rx_bytes: u64,

    tunnel_primary_tx_bytes: u64,
    tunnel_primary_rx_bytes: u64,
    tunnel_standby_tx_bytes: u64,
    tunnel_standby_rx_bytes: u64,
    tunnel_file_tx_bytes: u64,
    tunnel_file_rx_bytes: u64,
    prev_tunnel_tx_total: u64,
    prev_tunnel_rx_total: u64,

    wire_tx_bytes: u64,
    wire_rx_bytes: u64,
    prev_wire_tx_epoch: u64,
    prev_wire_rx_epoch: u64,

    nic_tx_bytes: Option<u64>,
    nic_rx_bytes: Option<u64>,
    nic_tx_bps: Option<u64>,
    nic_rx_bps: Option<u64>,

    transport_lost_bytes: u64,
    redundancy_bytes: u64,
    fragment_overhead_bytes: u64,
    encapsulation_overhead_bytes: u64,
    relay_egress_bytes: u64,

    transport_sent_packets: u64,
    transport_lost_packets: u64,
    app_sent_packets: u64,
    app_rx_packets: u64,
    app_undelivered_packets: u64,
    tx_local_drop_packets: u64,
    rx_reassembly_drop_packets: u64,
    rx_tun_write_drop_packets: u64,
    expired_drop_packets: u64,
}

impl Default for MetricsCollector {
    fn default() -> Self {
        Self::new(PROBE_WINDOW_MS)
    }
}

impl MetricsCollector {
    pub fn new(window_ms: u64) -> Self {
        Self {
            room_epoch: 0,
            window_ms: window_ms.max(1_000),
            last_sample_ms: None,
            probes: HashMap::new(),
            game: SequencedGameTracker::default(),
            conn_prev: HashMap::new(),
            peer_transport: HashMap::new(),
            prev_wire: None,
            prev_nic: None,
            app_tx_bytes: 0,
            app_rx_bytes: 0,
            prev_app_tx_bytes: 0,
            prev_app_rx_bytes: 0,
            tunnel_primary_tx_bytes: 0,
            tunnel_primary_rx_bytes: 0,
            tunnel_standby_tx_bytes: 0,
            tunnel_standby_rx_bytes: 0,
            tunnel_file_tx_bytes: 0,
            tunnel_file_rx_bytes: 0,
            prev_tunnel_tx_total: 0,
            prev_tunnel_rx_total: 0,
            wire_tx_bytes: 0,
            wire_rx_bytes: 0,
            prev_wire_tx_epoch: 0,
            prev_wire_rx_epoch: 0,
            nic_tx_bytes: None,
            nic_rx_bytes: None,
            nic_tx_bps: None,
            nic_rx_bps: None,
            transport_lost_bytes: 0,
            redundancy_bytes: 0,
            fragment_overhead_bytes: 0,
            encapsulation_overhead_bytes: 0,
            relay_egress_bytes: 0,
            transport_sent_packets: 0,
            transport_lost_packets: 0,
            app_sent_packets: 0,
            app_rx_packets: 0,
            app_undelivered_packets: 0,
            tx_local_drop_packets: 0,
            rx_reassembly_drop_packets: 0,
            rx_tun_write_drop_packets: 0,
            expired_drop_packets: 0,
        }
    }

    pub fn room_epoch(&self) -> u64 {
        self.room_epoch
    }

    pub fn reset_for_room_epoch(
        &mut self,
        room_epoch: u64,
        wire_baseline: Option<WireCountersSnapshot>,
        nic_baseline: Option<NicCountersSnapshot>,
    ) {
        let window_ms = self.window_ms;
        *self = Self::new(window_ms);
        self.room_epoch = room_epoch;
        self.prev_wire = wire_baseline;
        self.prev_nic = nic_baseline;
    }

    /// Re-baseline NIC counters after a default-route interface switch without spiking rates
    /// or clearing cumulative totals.
    pub fn reset_nic_baseline(&mut self, nic_baseline: Option<NicCountersSnapshot>) {
        self.prev_nic = nic_baseline;
        self.nic_tx_bps = None;
        self.nic_rx_bps = None;
    }

    pub fn record_probe_rtt(
        &mut self,
        peer_id: PeerId,
        path_id: u64,
        path: PathKind,
        rtt_us: u64,
        now_ms: u64,
    ) {
        let cutoff = now_ms.saturating_sub(self.window_ms);
        let win = self.probes.entry((peer_id, path_id)).or_default();
        win.path_kind = path as i32;
        win.push(
            ProbeEntry::Ok {
                at_ms: now_ms,
                rtt_us,
            },
            cutoff,
        );
    }

    pub fn record_probe_timeout(
        &mut self,
        peer_id: PeerId,
        path_id: u64,
        path: PathKind,
        now_ms: u64,
    ) {
        let cutoff = now_ms.saturating_sub(self.window_ms);
        let win = self.probes.entry((peer_id, path_id)).or_default();
        win.path_kind = path as i32;
        win.push(ProbeEntry::Timeout { at_ms: now_ms }, cutoff);
    }

    /// Return recent `(timeout_rate_ppm, p99_us)` over the last 10 s for soft-switch evaluation.
    pub fn recent_probe_metric(
        &self,
        peer_id: PeerId,
        path_id: u64,
        now_ms: u64,
    ) -> Option<(u32, u64)> {
        let win = self.probes.get(&(peer_id, path_id))?;
        let cutoff = now_ms.saturating_sub(10_000);
        let mut ok_us = Vec::new();
        let mut timeouts = 0u64;
        for entry in &win.entries {
            if entry.at_ms() < cutoff {
                continue;
            }
            match *entry {
                ProbeEntry::Ok { rtt_us, .. } => ok_us.push(rtt_us),
                ProbeEntry::Timeout { .. } => timeouts = timeouts.saturating_add(1),
            }
        }
        let total = ok_us.len() as u64 + timeouts;
        if total == 0 {
            return None;
        }
        let miss_ppm = ratio_ppm(timeouts, total).unwrap_or(0);
        let p99_us = if ok_us.is_empty() {
            1_000_000
        } else {
            ok_us.sort_unstable();
            let idx = (99 * ok_us.len()).div_ceil(100).saturating_sub(1);
            ok_us[idx.min(ok_us.len() - 1)]
        };
        Some((miss_ppm, p99_us))
    }

    pub fn record_game_packet(&mut self, rec: SequencedGameRecord) {
        self.game.record(rec);
    }

    pub fn record_app_tx(&mut self, payload_bytes: usize, encap_overhead_bytes: usize) {
        self.record_app_tx_packets(1, payload_bytes, encap_overhead_bytes);
    }

    pub fn record_app_tx_packets(
        &mut self,
        packet_count: u64,
        payload_bytes: usize,
        encap_overhead_bytes: usize,
    ) {
        self.app_tx_bytes = self.app_tx_bytes.saturating_add(payload_bytes as u64);
        self.app_sent_packets = self.app_sent_packets.saturating_add(packet_count);
        self.encapsulation_overhead_bytes = self
            .encapsulation_overhead_bytes
            .saturating_add(encap_overhead_bytes as u64);
    }

    pub fn record_app_rx(&mut self, payload_bytes: usize) {
        self.record_app_rx_packets(1, payload_bytes);
    }

    pub fn record_app_rx_packets(&mut self, packet_count: u64, payload_bytes: usize) {
        self.app_rx_packets = self.app_rx_packets.saturating_add(packet_count);
        self.app_rx_bytes = self.app_rx_bytes.saturating_add(payload_bytes as u64);
    }

    pub fn record_fragment_overhead(&mut self, overhead_bytes: usize) {
        self.fragment_overhead_bytes = self
            .fragment_overhead_bytes
            .saturating_add(overhead_bytes as u64);
    }

    pub fn record_redundancy_tx(&mut self, duplicate_wire_bytes: usize) {
        self.redundancy_bytes = self
            .redundancy_bytes
            .saturating_add(duplicate_wire_bytes as u64);
    }

    pub fn record_app_undelivered(&mut self, count: u64) {
        self.app_undelivered_packets = self.app_undelivered_packets.saturating_add(count);
    }

    pub fn record_tx_local_drops(&mut self, count: u64) {
        self.tx_local_drop_packets = self.tx_local_drop_packets.saturating_add(count);
        self.app_undelivered_packets = self.app_undelivered_packets.saturating_add(count);
    }

    pub fn record_rx_reassembly_drops(&mut self, count: u64) {
        self.rx_reassembly_drop_packets = self.rx_reassembly_drop_packets.saturating_add(count);
        self.app_undelivered_packets = self.app_undelivered_packets.saturating_add(count);
    }

    pub fn record_rx_tun_write_drops(&mut self, count: u64) {
        self.rx_tun_write_drop_packets = self.rx_tun_write_drop_packets.saturating_add(count);
        self.app_undelivered_packets = self.app_undelivered_packets.saturating_add(count);
    }

    pub fn record_expired_drops(&mut self, count: u64) {
        self.expired_drop_packets = self.expired_drop_packets.saturating_add(count);
    }

    pub fn record_file_payload_delta(&mut self, tx_bytes: u64, rx_bytes: u64) {
        self.app_tx_bytes = self.app_tx_bytes.saturating_add(tx_bytes);
        self.app_rx_bytes = self.app_rx_bytes.saturating_add(rx_bytes);
    }

    /// Observe per-generation connection counters, socket wire counters, optional NIC counters,
    /// and live primary peers to emit a calibrated `MetricsSnapshot`.
    pub fn snapshot(
        &mut self,
        now_ms: u64,
        live_primary: &[LivePrimaryPeer],
        conns: &[(Option<PeerId>, Option<u64>, ConnRole, ConnCounterSample)],
        wire: WireCountersSnapshot,
        nic: Option<NicCountersSnapshot>,
    ) -> MetricsSnapshot {
        let elapsed_ms = self.last_sample_ms.map(|prev| now_ms.saturating_sub(prev));
        self.last_sample_ms = Some(now_ms);

        // Per-connection-generation deltas (handles resets without underflow or spikes).
        for &(peer_opt, path_opt, role, sample) in conns {
            let prev = self
                .conn_prev
                .get(&sample.conn_gen)
                .copied()
                .unwrap_or_default();
            let d_tx = counter_delta(sample.udp_tx_bytes, prev.udp_tx_bytes);
            let d_rx = counter_delta(sample.udp_rx_bytes, prev.udp_rx_bytes);
            let d_sent = counter_delta(sample.sent_packets, prev.sent_packets);
            let d_lost = counter_delta(sample.lost_packets, prev.lost_packets);
            let d_lost_bytes = counter_delta(sample.lost_bytes, prev.lost_bytes);

            self.conn_prev.insert(
                sample.conn_gen,
                ConnCounterState {
                    udp_tx_bytes: sample.udp_tx_bytes,
                    udp_rx_bytes: sample.udp_rx_bytes,
                    sent_packets: sample.sent_packets,
                    lost_packets: sample.lost_packets,
                    lost_bytes: sample.lost_bytes,
                },
            );

            match role {
                ConnRole::Primary | ConnRole::Draining => {
                    self.tunnel_primary_tx_bytes =
                        self.tunnel_primary_tx_bytes.saturating_add(d_tx);
                    self.tunnel_primary_rx_bytes =
                        self.tunnel_primary_rx_bytes.saturating_add(d_rx);
                }
                ConnRole::Standby => {
                    self.tunnel_standby_tx_bytes =
                        self.tunnel_standby_tx_bytes.saturating_add(d_tx);
                    self.tunnel_standby_rx_bytes =
                        self.tunnel_standby_rx_bytes.saturating_add(d_rx);
                }
                ConnRole::File => {
                    self.tunnel_file_tx_bytes = self.tunnel_file_tx_bytes.saturating_add(d_tx);
                    self.tunnel_file_rx_bytes = self.tunnel_file_rx_bytes.saturating_add(d_rx);
                }
            }
            self.transport_sent_packets = self.transport_sent_packets.saturating_add(d_sent);
            self.transport_lost_packets = self
                .transport_lost_packets
                .saturating_add(d_lost)
                .min(self.transport_sent_packets);
            self.transport_lost_bytes = self.transport_lost_bytes.saturating_add(d_lost_bytes);

            if let (Some(pid), Some(path_id)) = (peer_opt, path_opt) {
                let entry = self.peer_transport.entry((pid, path_id)).or_default();
                entry.0 = entry.0.saturating_add(d_sent);
                entry.1 = entry.1.saturating_add(d_lost).min(entry.0);
            }
        }

        // Prune generation baselines for closed/removed sessions after capturing their last deltas.
        let live_gens: std::collections::HashSet<u64> =
            conns.iter().map(|c| c.3.conn_gen).collect();
        self.conn_prev.retain(|g, _| live_gens.contains(g));

        // Socket wire & relay counters delta.
        let prev_w = self.prev_wire.unwrap_or(wire);
        let d_wire_tx = counter_delta(wire.wire_tx_bytes, prev_w.wire_tx_bytes).saturating_add(
            counter_delta(wire.tcp_bridge_tx_bytes, prev_w.tcp_bridge_tx_bytes),
        );
        let d_wire_rx = counter_delta(wire.wire_rx_bytes, prev_w.wire_rx_bytes).saturating_add(
            counter_delta(wire.tcp_bridge_rx_bytes, prev_w.tcp_bridge_rx_bytes),
        );
        let d_encap = counter_delta(wire.relay_encap_bytes, prev_w.relay_encap_bytes);
        let d_relay_egress =
            counter_delta(wire.relay_egress_bytes, prev_w.relay_egress_bytes).saturating_add(
                counter_delta(wire.tcp_bridge_tx_bytes, prev_w.tcp_bridge_tx_bytes),
            );
        self.prev_wire = Some(wire);
        self.wire_tx_bytes = self.wire_tx_bytes.saturating_add(d_wire_tx);
        self.wire_rx_bytes = self.wire_rx_bytes.saturating_add(d_wire_rx);
        self.encapsulation_overhead_bytes =
            self.encapsulation_overhead_bytes.saturating_add(d_encap);
        self.relay_egress_bytes = self.relay_egress_bytes.saturating_add(d_relay_egress);

        // Optional OS NIC counters delta.
        if let Some(cur_nic) = nic {
            let prev_n = self.prev_nic.unwrap_or(cur_nic);
            let d_ntx = counter_delta(cur_nic.tx_bytes, prev_n.tx_bytes);
            let d_nrx = counter_delta(cur_nic.rx_bytes, prev_n.rx_bytes);
            self.prev_nic = Some(cur_nic);
            self.nic_tx_bytes = Some(self.nic_tx_bytes.unwrap_or(0).saturating_add(d_ntx));
            self.nic_rx_bytes = Some(self.nic_rx_bytes.unwrap_or(0).saturating_add(d_nrx));
            self.nic_tx_bps = elapsed_ms.map(|ms| rate_bps(d_ntx, ms));
            self.nic_rx_bps = elapsed_ms.map(|ms| rate_bps(d_nrx, ms));
        } else {
            self.nic_tx_bps = None;
            self.nic_rx_bps = None;
        }

        let tunnel_tx_total = self
            .tunnel_primary_tx_bytes
            .saturating_add(self.tunnel_standby_tx_bytes)
            .saturating_add(self.tunnel_file_tx_bytes);
        let tunnel_rx_total = self
            .tunnel_primary_rx_bytes
            .saturating_add(self.tunnel_standby_rx_bytes)
            .saturating_add(self.tunnel_file_rx_bytes);

        let (app_tx_bps, app_rx_bps, tunnel_tx_bps, tunnel_rx_bps, wire_tx_bps, wire_rx_bps) =
            match elapsed_ms.filter(|&ms| ms > 0) {
                Some(ms) => (
                    rate_bps(self.app_tx_bytes.saturating_sub(self.prev_app_tx_bytes), ms),
                    rate_bps(self.app_rx_bytes.saturating_sub(self.prev_app_rx_bytes), ms),
                    rate_bps(
                        tunnel_tx_total.saturating_sub(self.prev_tunnel_tx_total),
                        ms,
                    ),
                    rate_bps(
                        tunnel_rx_total.saturating_sub(self.prev_tunnel_rx_total),
                        ms,
                    ),
                    rate_bps(
                        self.wire_tx_bytes.saturating_sub(self.prev_wire_tx_epoch),
                        ms,
                    ),
                    rate_bps(
                        self.wire_rx_bytes.saturating_sub(self.prev_wire_rx_epoch),
                        ms,
                    ),
                ),
                None => (0, 0, 0, 0, 0, 0),
            };
        self.prev_app_tx_bytes = self.app_tx_bytes;
        self.prev_app_rx_bytes = self.app_rx_bytes;
        self.prev_tunnel_tx_total = tunnel_tx_total;
        self.prev_tunnel_rx_total = tunnel_rx_total;
        self.prev_wire_tx_epoch = self.wire_tx_bytes;
        self.prev_wire_rx_epoch = self.wire_rx_bytes;

        // Node RTT distribution across live primary sessions (distinct from probe RTT).
        let mut node_rtts: Vec<u32> = live_primary
            .iter()
            .filter_map(|p| p.current_rtt_ms)
            .collect();
        node_rtts.sort_unstable();

        // Evict stale probe entries and retired per-path transport stats.
        let cutoff = now_ms.saturating_sub(self.window_ms);
        self.probes.retain(|_, win| {
            win.evict(cutoff);
            !win.entries.is_empty()
        });
        let mut active_paths: std::collections::HashSet<(PeerId, u64)> = live_primary
            .iter()
            .map(|p| (p.peer_id, p.path_id))
            .collect();
        for &(peer_opt, path_opt, _, _) in conns {
            if let (Some(pid), Some(path_id)) = (peer_opt, path_opt) {
                active_paths.insert((pid, path_id));
            }
        }
        active_paths.extend(self.probes.keys().copied());
        self.peer_transport.retain(|k, _| active_paths.contains(k));

        let mut all_probe_us: Vec<u64> = Vec::new();
        let mut total_probe_timeouts = 0u32;
        let mut peer_metrics: Vec<PeerPathMetrics> = Vec::new();
        let mut primary_map: HashMap<(PeerId, u64), &LivePrimaryPeer> = HashMap::new();
        for p in live_primary {
            primary_map.insert((p.peer_id, p.path_id), p);
        }

        let mut keys: Vec<(PeerId, u64)> = live_primary
            .iter()
            .map(|p| (p.peer_id, p.path_id))
            .chain(self.probes.keys().copied())
            .collect();
        keys.sort_unstable_by_key(|(pid, path_id)| (pid.0, *path_id));
        keys.dedup();
        keys.truncate(MAX_IDENTITY_PEERS);

        let mut mesh_jitter_acc: Vec<u32> = Vec::new();
        for (pid, path_id) in keys {
            let live = primary_map.get(&(pid, path_id)).copied();
            let ProbeWindowSummary {
                samples,
                timeouts,
                timeout_rate_ppm: timeout_ppm,
                p50,
                p95,
                p99,
                jitter_ms: jitter,
                ok_us,
            } = self
                .probes
                .get(&(pid, path_id))
                .map(PathProbeWindow::summary)
                .unwrap_or(ProbeWindowSummary {
                    samples: 0,
                    timeouts: 0,
                    timeout_rate_ppm: None,
                    p50: None,
                    p95: None,
                    p99: None,
                    jitter_ms: None,
                    ok_us: Vec::new(),
                });
            total_probe_timeouts = total_probe_timeouts.saturating_add(timeouts);
            all_probe_us.extend(ok_us);
            if let Some(j) = jitter {
                mesh_jitter_acc.push(j);
            }
            let path = live
                .map(|p| p.path as i32)
                .or_else(|| self.probes.get(&(pid, path_id)).map(|w| w.path_kind))
                .unwrap_or(PathKind::Offline as i32);
            let transport_loss_ppm = self
                .peer_transport
                .get(&(pid, path_id))
                .and_then(|&(s, l)| ratio_ppm(l, s));
            peer_metrics.push(PeerPathMetrics {
                peer_id: Bytes::copy_from_slice(&pid.0),
                path_id,
                path,
                current_rtt_ms: live.and_then(|p| p.current_rtt_ms),
                probe_sample_count: samples,
                probe_timeout_count: timeouts,
                probe_timeout_rate_ppm: timeout_ppm,
                probe_rtt_p50_ms: p50,
                probe_rtt_p95_ms: p95,
                probe_rtt_p99_ms: p99,
                probe_jitter_ms: jitter,
                transport_loss_ppm,
            });
        }

        all_probe_us.sort_unstable();
        let probe_sample_count = all_probe_us.len() as u32;
        let probe_timeout_rate_ppm = ratio_ppm(
            u64::from(total_probe_timeouts),
            u64::from(probe_sample_count) + u64::from(total_probe_timeouts),
        );
        mesh_jitter_acc.sort_unstable();
        let probe_jitter_ms = percentile_u32(&mesh_jitter_acc, 50);

        let mut game_rtts: Vec<u32> = self.game.rtt_samples_ms.iter().copied().collect();
        game_rtts.sort_unstable();
        let mut game_ow: Vec<u32> = self.game.one_way_samples_ms.iter().copied().collect();
        game_ow.sort_unstable();

        MetricsSnapshot {
            room_epoch: self.room_epoch,
            window_secs: (self.window_ms / 1_000).min(u64::from(u32::MAX)) as u32,
            node_rtt_count: node_rtts.len() as u32,
            node_rtt_p50_ms: percentile_u32(&node_rtts, 50),
            node_rtt_p95_ms: percentile_u32(&node_rtts, 95),
            node_rtt_p99_ms: percentile_u32(&node_rtts, 99),
            probe_sample_count,
            probe_timeout_count: total_probe_timeouts,
            probe_timeout_rate_ppm,
            probe_rtt_p50_ms: percentile_us_to_ms(&all_probe_us, 50),
            probe_rtt_p95_ms: percentile_us_to_ms(&all_probe_us, 95),
            probe_rtt_p99_ms: percentile_us_to_ms(&all_probe_us, 99),
            probe_jitter_ms,
            game_sent_packets: self.game.sent_packets,
            game_delivered_packets: self.game.delivered_packets,
            game_undelivered_packets: self.game.undelivered_packets,
            game_expired_drops: self.game.expired_drops,
            game_rtt_p50_ms: percentile_u32(&game_rtts, 50),
            game_rtt_p95_ms: percentile_u32(&game_rtts, 95),
            game_rtt_p99_ms: percentile_u32(&game_rtts, 99),
            game_one_way_p50_ms: self
                .game
                .max_clock_error_ms
                .and_then(|_| percentile_u32(&game_ow, 50)),
            game_one_way_p95_ms: self
                .game
                .max_clock_error_ms
                .and_then(|_| percentile_u32(&game_ow, 95)),
            game_one_way_p99_ms: self
                .game
                .max_clock_error_ms
                .and_then(|_| percentile_u32(&game_ow, 99)),
            game_clock_error_bound_ms: self.game.max_clock_error_ms,
            app_tx_bytes: self.app_tx_bytes,
            app_rx_bytes: self.app_rx_bytes,
            app_tx_bps,
            app_rx_bps,
            tunnel_primary_tx_bytes: self.tunnel_primary_tx_bytes,
            tunnel_primary_rx_bytes: self.tunnel_primary_rx_bytes,
            tunnel_standby_tx_bytes: self.tunnel_standby_tx_bytes,
            tunnel_standby_rx_bytes: self.tunnel_standby_rx_bytes,
            tunnel_file_tx_bytes: self.tunnel_file_tx_bytes,
            tunnel_file_rx_bytes: self.tunnel_file_rx_bytes,
            tunnel_tx_bps,
            tunnel_rx_bps,
            wire_tx_bytes: self.wire_tx_bytes,
            wire_rx_bytes: self.wire_rx_bytes,
            wire_tx_bps,
            wire_rx_bps,
            nic_tx_bytes: self.nic_tx_bytes,
            nic_rx_bytes: self.nic_rx_bytes,
            nic_tx_bps: self.nic_tx_bps,
            nic_rx_bps: self.nic_rx_bps,
            retransmit_bytes: self.transport_lost_bytes,
            redundancy_bytes: self.redundancy_bytes,
            fragment_overhead_bytes: self.fragment_overhead_bytes,
            encapsulation_overhead_bytes: self.encapsulation_overhead_bytes,
            relay_egress_bytes: self.relay_egress_bytes,
            transport_sent_packets: self.transport_sent_packets,
            transport_lost_packets: self.transport_lost_packets,
            transport_loss_ppm: ratio_ppm(self.transport_lost_packets, self.transport_sent_packets),
            app_sent_packets: self.app_sent_packets,
            app_undelivered_packets: self.app_undelivered_packets,
            app_undelivered_ppm: ratio_ppm(self.app_undelivered_packets, self.app_sent_packets),
            expired_drop_packets: self.expired_drop_packets,
            peers: peer_metrics,
            app_rx_packets: self.app_rx_packets,
            tx_local_drop_packets: self.tx_local_drop_packets,
            rx_reassembly_drop_packets: self.rx_reassembly_drop_packets,
            rx_tun_write_drop_packets: self.rx_tun_write_drop_packets,
        }
    }
}

/// Read Linux `/sys/class/net/<iface>/statistics/{tx,rx}_bytes` when available.
#[cfg(target_os = "linux")]
pub fn read_nic_counters(iface: &str) -> Option<NicCountersSnapshot> {
    if iface.is_empty()
        || iface.contains('/')
        || iface.contains("..")
        || !iface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    let base = std::path::Path::new("/sys/class/net")
        .join(iface)
        .join("statistics");
    let tx_bytes = std::fs::read_to_string(base.join("tx_bytes"))
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    let rx_bytes = std::fs::read_to_string(base.join("rx_bytes"))
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    Some(NicCountersSnapshot { tx_bytes, rx_bytes })
}

#[cfg(not(target_os = "linux"))]
pub fn read_nic_counters(_iface: &str) -> Option<NicCountersSnapshot> {
    None
}

/// Best-effort lookup of the primary Linux outbound interface name from `/proc/net/route`.
#[cfg(target_os = "linux")]
pub fn detect_default_nic_name() -> Option<String> {
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in text.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let iface = cols.next()?;
        let dest = cols.next()?;
        if dest == "00000000" && !iface.is_empty() {
            return Some(iface.to_owned());
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
pub fn detect_default_nic_name() -> Option<String> {
    None
}
