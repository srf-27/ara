//! Loss-tolerant, low-bufferbloat BBR QUIC congestion controller for Ara.
//!
//! Wraps `quinn::congestion::BbrConfig` (Google Quiche BBR) with:
//! - Initial window (32 packets) aligned with default `ara-relayd` egress queue depth
//! - Uncorrelated random-loss immunity when `q_delay < 15 ms` and `eff_loss < 0.08`
//!   (preserves BDP under 5% random WAN/wireless loss)
//! - Proportional S6 queue-delay brake above 3 ms (skipping loopback RTT < 2 ms)
//!   to keep loaded latency inflation low.

use std::{
    any::Any,
    sync::Arc,
    time::{Duration, Instant},
};

use quinn::congestion::{BbrConfig, Controller, ControllerFactory, ControllerMetrics};

const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
const INITIAL_WINDOW_PKTS: u64 = 32;
const MIN_WINDOW_PKTS: u64 = 4;

/// Factory for [`AraBbr`].
#[derive(Debug, Clone)]
pub struct AraBbrConfig {
    initial_window_packets: u64,
}

impl Default for AraBbrConfig {
    fn default() -> Self {
        Self {
            initial_window_packets: INITIAL_WINDOW_PKTS,
        }
    }
}

impl ControllerFactory for AraBbrConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(AraBbr::new(self, now, current_mtu))
    }
}

pub struct AraBbr {
    inner: Box<dyn Controller>,
    current_mtu: u64,
    min_cwnd: u64,
    init_cwnd: u64,
    min_rtt: Duration,
    min_rtt_stamp: Instant,
    recent_min_rtt: Duration,
    recent_min_rtt_start: Instant,
    high_rtt_windows: u32,
    latest_rtt: Duration,
    round_acked: u64,
    round_lost: u64,
    last_loss_rate: f64,
    win_acked: u64,
    win_lost: u64,
    win_start: Instant,
    loss_ewma: f64,
    inflight_hi: Option<u64>,
    clean_windows: u32,
    peak_delivered_bdp: u64,
}

impl Clone for AraBbr {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone_box(),
            current_mtu: self.current_mtu,
            min_cwnd: self.min_cwnd,
            init_cwnd: self.init_cwnd,
            min_rtt: self.min_rtt,
            min_rtt_stamp: self.min_rtt_stamp,
            recent_min_rtt: self.recent_min_rtt,
            recent_min_rtt_start: self.recent_min_rtt_start,
            high_rtt_windows: self.high_rtt_windows,
            latest_rtt: self.latest_rtt,
            round_acked: self.round_acked,
            round_lost: self.round_lost,
            last_loss_rate: self.last_loss_rate,
            win_acked: self.win_acked,
            win_lost: self.win_lost,
            win_start: self.win_start,
            loss_ewma: self.loss_ewma,
            inflight_hi: self.inflight_hi,
            clean_windows: self.clean_windows,
            peak_delivered_bdp: self.peak_delivered_bdp,
        }
    }
}

impl AraBbr {
    pub fn new(config: Arc<AraBbrConfig>, now: Instant, current_mtu: u16) -> Self {
        let mtu = u64::from(current_mtu.max(1200));
        let init_cwnd = config.initial_window_packets.saturating_mul(mtu);
        let min_cwnd = MIN_WINDOW_PKTS.saturating_mul(mtu);
        let mut bbr_cfg = BbrConfig::default();
        bbr_cfg.initial_window(init_cwnd);
        let inner = Arc::new(bbr_cfg).build(now, current_mtu);
        Self {
            inner,
            current_mtu: mtu,
            min_cwnd,
            init_cwnd,
            min_rtt: Duration::ZERO,
            min_rtt_stamp: now,
            recent_min_rtt: Duration::ZERO,
            recent_min_rtt_start: now,
            high_rtt_windows: 0,
            latest_rtt: Duration::ZERO,
            round_acked: 0,
            round_lost: 0,
            last_loss_rate: 0.0,
            win_acked: 0,
            win_lost: 0,
            win_start: now,
            loss_ewma: 0.0,
            inflight_hi: None,
            clean_windows: 0,
            peak_delivered_bdp: 0,
        }
    }

    fn q_delay(&self) -> Duration {
        if self.min_rtt.is_zero() {
            Duration::ZERO
        } else {
            self.latest_rtt.saturating_sub(self.min_rtt)
        }
    }

    fn update_rtt(&mut self, now: Instant, sample_rtt: Duration) {
        self.latest_rtt = sample_rtt;
        if sample_rtt.is_zero() {
            return;
        }
        // Track live ACK samples rather than RttEstimator::min() so a base-RTT reset isn't undone.
        if self.recent_min_rtt.is_zero() || sample_rtt < self.recent_min_rtt {
            self.recent_min_rtt = sample_rtt;
        }
        let expired = now.saturating_duration_since(self.min_rtt_stamp) > MIN_RTT_WINDOW;
        if self.min_rtt.is_zero() || sample_rtt <= self.min_rtt || expired {
            self.min_rtt = sample_rtt;
            self.min_rtt_stamp = now;
        }
    }
    fn record_ack_sample(&mut self, now: Instant, sample_rtt: Duration, bytes: u64) {
        self.round_acked = self.round_acked.saturating_add(bytes);
        self.win_acked = self.win_acked.saturating_add(bytes);
        self.update_rtt(now, sample_rtt);
    }
}

impl Controller for AraBbr {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.inner.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        let sample_rtt = now.saturating_duration_since(sent);
        self.record_ack_sample(now, sample_rtt, bytes);
        self.inner.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        let total = self.round_acked.saturating_add(self.round_lost);
        if total > 0 {
            let instant_loss = self.round_lost as f64 / total as f64;
            self.last_loss_rate = 0.5 * self.last_loss_rate + 0.5 * instant_loss;
        }
        self.round_acked = 0;
        self.round_lost = 0;
        self.inner
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);

        // Reset stale min_rtt after a persistent base-RTT step-up while drained near min_cwnd.
        if now.saturating_duration_since(self.recent_min_rtt_start) >= Duration::from_secs(1) {
            if !self.recent_min_rtt.is_zero() {
                let stepped_up = !self.min_rtt.is_zero()
                    && self.recent_min_rtt >= Duration::from_millis(5)
                    && self.recent_min_rtt >= self.min_rtt.saturating_mul(3)
                    && in_flight <= self.min_cwnd.saturating_mul(4);
                if stepped_up {
                    self.high_rtt_windows = self.high_rtt_windows.saturating_add(1);
                    if self.high_rtt_windows >= 2 {
                        self.min_rtt = self.recent_min_rtt;
                        self.latest_rtt = self.recent_min_rtt;
                        self.min_rtt_stamp = now;
                        self.inflight_hi = None;
                        self.peak_delivered_bdp = 0;
                        self.high_rtt_windows = 0;
                        self.win_acked = 0;
                        self.win_lost = 0;
                        self.win_start = now;
                        let mut cfg = BbrConfig::default();
                        cfg.initial_window(self.init_cwnd);
                        self.inner = Arc::new(cfg).build(now, self.current_mtu as u16);
                    }
                } else {
                    self.high_rtt_windows = 0;
                }
            }
            self.recent_min_rtt = Duration::ZERO;
            self.recent_min_rtt_start = now;
        }

        // BBRv2-style inflight_hi ceiling prevents BBRv1 from overshooting flat-RTT UDP policers.
        let win_elapsed = now.saturating_duration_since(self.win_start);
        if win_elapsed >= self.min_rtt.max(Duration::from_millis(40)) {
            let win_total = self.win_acked.saturating_add(self.win_lost);
            if self.min_rtt >= Duration::from_millis(2) && win_total >= 8 * self.current_mtu {
                let min_rtt_s = self.min_rtt.as_secs_f64();
                let elapsed_s = win_elapsed.as_secs_f64().max(min_rtt_s);
                let delivered_bdp = ((self.win_acked as f64) * (min_rtt_s / elapsed_s)) as u64;
                if self.q_delay() > Duration::from_millis(12)
                    && !app_limited
                    && delivered_bdp > 0
                    && delivered_bdp < self.peak_delivered_bdp
                {
                    // Standing queue after capacity drop: converge BDP estimate to measured link BDP.
                    self.peak_delivered_bdp = (self.peak_delivered_bdp + delivered_bdp) / 2;
                } else if win_total >= 48 * self.current_mtu {
                    self.peak_delivered_bdp = ((self.peak_delivered_bdp as f64) * 0.98) as u64;
                }
                self.peak_delivered_bdp = self.peak_delivered_bdp.max(delivered_bdp);
                if win_total >= 48 * self.current_mtu {
                    let win_loss = self.win_lost as f64 / win_total as f64;
                    self.loss_ewma = 0.75 * self.loss_ewma + 0.25 * win_loss;
                    if win_loss >= 0.14 || self.loss_ewma >= 0.095 {
                        self.peak_delivered_bdp = ((self.peak_delivered_bdp as f64) * 0.88) as u64;
                        let bdp_ref = self.peak_delivered_bdp.max(delivered_bdp);
                        let floor_hi = 48 * self.current_mtu;
                        let ref_cwnd = self.inflight_hi.unwrap_or_else(|| {
                            self.inner.window().min(in_flight.max(self.init_cwnd))
                        });
                        let bdp_cap = if bdp_ref > 0 {
                            ((bdp_ref as f64) * 0.85) as u64
                        } else {
                            u64::MAX
                        };
                        let next_hi = bdp_cap.min(((ref_cwnd as f64) * 0.78) as u64).max(floor_hi);
                        self.inflight_hi = Some(next_hi);
                        // Prevent multi-RTT cascade cuts after a single loss burst.
                        self.loss_ewma = 0.0;
                        self.clean_windows = 0;
                    } else if win_loss < 0.08 && !app_limited {
                        self.clean_windows = self.clean_windows.saturating_add(1);
                        // PROBE_CRUISE hold (~1.2 s) avoids policer sawtooth; probe gently afterward.
                        if self.clean_windows >= 30
                            && (self.clean_windows - 30).is_multiple_of(10)
                            && let Some(hi) = self.inflight_hi
                        {
                            let grown = ((hi as f64) * 1.04) as u64;
                            if grown >= self.inner.window() {
                                self.inflight_hi = None;
                            } else {
                                self.inflight_hi = Some(grown);
                            }
                        }
                    } else {
                        self.clean_windows = 0;
                    }
                }
            }
            self.win_acked = 0;
            self.win_lost = 0;
            self.win_start = now;
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if lost_bytes == 0 {
            return;
        }
        self.round_lost = self.round_lost.saturating_add(lost_bytes);
        self.win_lost = self.win_lost.saturating_add(lost_bytes);
        if is_persistent_congestion {
            // Reset inner BBR to min_cwnd (RFC 9002) without pinning inflight_hi so Startup can recover.
            self.inflight_hi = None;
            self.loss_ewma = 0.0;
            self.clean_windows = 0;
            self.inner.on_congestion_event(now, sent, true, lost_bytes);
            self.inner = Arc::new({
                let mut cfg = BbrConfig::default();
                cfg.initial_window(self.min_cwnd);
                cfg
            })
            .build(now, self.current_mtu as u16);
            return;
        }
        let qd = self.q_delay();
        let total = self.round_acked.saturating_add(self.round_lost).max(1);
        let eff_loss = (self.round_lost as f64 / total as f64).max(self.last_loss_rate);
        if qd < Duration::from_millis(15) && eff_loss < 0.08 {
            // Uncorrelated random loss with flat RTT: suppress inner loss cut to preserve BDP.
            return;
        }
        self.inner.on_congestion_event(now, sent, false, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = u64::from(new_mtu.max(1200));
        self.min_cwnd = MIN_WINDOW_PKTS.saturating_mul(self.current_mtu);
        self.inner.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        let raw_inner = self.inner.window();
        let inner_win = if self.peak_delivered_bdp > 0 {
            raw_inner.min(
                self.peak_delivered_bdp
                    .saturating_mul(3)
                    .max(self.init_cwnd.saturating_mul(2)),
            )
        } else {
            raw_inner
        };
        let base = match self.inflight_hi {
            // 0.78 * quinn-proto pacer 1.25 = 0.975 <= 1.0 to avoid policer overshoot.
            Some(hi) if self.clean_windows < 30 => inner_win.min(((hi as f64) * 0.78) as u64),
            Some(hi) => inner_win.min(hi),
            None => inner_win,
        };
        if self.min_rtt < Duration::from_millis(2) {
            // Skip queue-delay brake on loopback links to avoid jitter throttling.
            return base.max(self.min_cwnd);
        }
        let qd_ms = self.q_delay().as_secs_f64() * 1000.0;
        let scaled = if qd_ms > 15.0 {
            let t = ((qd_ms - 15.0) / 10.0).min(1.0);
            let cut = ((base as f64) * (0.45 - 0.20 * t)) as u64;
            if self.peak_delivered_bdp > 0 {
                cut.min(((self.peak_delivered_bdp as f64) * 0.75) as u64)
            } else {
                cut
            }
        } else if qd_ms > 8.0 {
            let cut = ((base as f64) * 0.45) as u64;
            if self.peak_delivered_bdp > 0 {
                cut.min(((self.peak_delivered_bdp as f64) * 0.90) as u64)
            } else {
                cut
            }
        } else if qd_ms > 3.0 {
            let t = (qd_ms - 3.0) / 5.0;
            let cut = ((base as f64) * (1.0 - 0.45 * t)) as u64;
            if self.peak_delivered_bdp > 0 {
                cut.min(((self.peak_delivered_bdp as f64) * 1.15) as u64)
            } else {
                cut
            }
        } else {
            base
        };
        scaled.max(self.min_cwnd)
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = self.inner.metrics();
        m.congestion_window = self.window();
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.init_cwnd
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seeded_bbr(now: Instant, min_rtt_ms: u64) -> AraBbr {
        let mut bbr = AraBbr::new(Arc::new(AraBbrConfig::default()), now, 1432);
        bbr.min_rtt = Duration::from_millis(min_rtt_ms);
        bbr.latest_rtt = Duration::from_millis(min_rtt_ms);
        bbr.min_rtt_stamp = now;
        bbr
    }

    #[test]
    fn random_five_percent_loss_with_flat_rtt_keeps_window() {
        let t0 = Instant::now();
        let mut bbr = seeded_bbr(t0, 40);
        let initial = bbr.window();
        for _ in 0..20 {
            bbr.round_acked = 95_000;
            bbr.on_congestion_event(t0, t0, false, 5_000);
            bbr.on_end_acks(t0, 0, false, None);
        }
        assert!(
            bbr.window() >= initial,
            "random 5% loss with flat RTT must not collapse window: got {} vs {initial}",
            bbr.window()
        );
    }

    #[test]
    fn queue_delay_above_15ms_engages_s6_brake() {
        let t0 = Instant::now();
        let mut bbr = seeded_bbr(t0, 40);
        let flat = bbr.window();
        bbr.latest_rtt = Duration::from_millis(65); // 25 ms queueing delay.
        assert!(
            bbr.window() < flat,
            "25 ms queueing delay must pull window down: got {} vs {flat}",
            bbr.window()
        );
        // Loopback RTT (< 2 ms) skips the brake.
        bbr.min_rtt = Duration::from_micros(500);
        assert_eq!(bbr.window(), flat);
    }

    #[test]
    fn persistent_congestion_collapses_to_min_cwnd() {
        let t0 = Instant::now();
        let mut bbr = seeded_bbr(t0, 40);
        let before = bbr.window();
        bbr.on_congestion_event(t0, t0, true, 100_000);
        assert!(bbr.inflight_hi.is_none());
        assert_eq!(bbr.window(), bbr.min_cwnd);
        assert!(
            bbr.window() < before,
            "persistent congestion must reduce window: got {} vs before {before} min {}",
            bbr.window(),
            bbr.min_cwnd
        );
    }

    #[test]
    fn policer_high_loss_engages_inflight_hi_and_recovers_when_clean() {
        let t0 = Instant::now();
        let mut bbr = seeded_bbr(t0, 40);
        // Grow inner BBR window above floor_hi (48 * 1432) before simulating policer loss.
        let mut t = t0;
        for _ in 0..8 {
            t += Duration::from_millis(45);
            bbr.on_end_acks(t, 128 * 1432, false, None);
        }
        let initial = 128 * 1432;
        bbr.inflight_hi = Some(initial);
        // Simulate 30% flat-RTT policer loss across one 45 ms RTT window (80,000 B >= 48 * 1432).
        bbr.win_acked = 56_000;
        bbr.win_lost = 24_000;
        let t1 = t + Duration::from_millis(45);
        bbr.on_end_acks(t1, initial, false, None);
        let floor_hi = 48 * 1432;
        let hi_after = bbr
            .inflight_hi
            .expect("30% flat-RTT loss must engage inflight_hi");
        assert!(
            hi_after < initial && hi_after >= floor_hi,
            "expected floor {floor_hi} <= inflight_hi {hi_after} < initial {initial}"
        );
        // Hold through 30 clean PROBE_CRUISE windows (exits 0.90 headroom & probes upward by 1.04x).
        let mut t2 = t1;
        for _ in 0..31 {
            t2 += Duration::from_millis(45);
            bbr.win_acked = 80_000;
            bbr.win_lost = 0;
            bbr.on_end_acks(t2, hi_after, false, None);
        }
        assert!(
            bbr.inflight_hi.is_none_or(|h| h > hi_after),
            "clean windows must probe inflight_hi upward: got {:?} vs {hi_after}",
            bbr.inflight_hi
        );
    }

    #[test]
    fn sustained_five_percent_random_loss_does_not_trip_inflight_hi() {
        let mut t = Instant::now();
        let mut bbr = seeded_bbr(t, 40);
        for _ in 0..40 {
            t += Duration::from_millis(45);
            bbr.win_acked = 87_066; // ~95% of 64 * 1432
            bbr.win_lost = 4_582; // ~5%
            bbr.on_end_acks(t, 64 * 1432, false, None);
        }
        assert!(
            bbr.inflight_hi.is_none(),
            "sustained 5% random loss must not trip inflight_hi, got {:?}",
            bbr.inflight_hi
        );
    }

    #[test]
    fn base_rtt_step_up_resets_stale_min_rtt_instead_of_starving() {
        let t0 = Instant::now();
        let mut bbr = seeded_bbr(t0, 1);
        bbr.inflight_hi = Some(bbr.min_cwnd);
        bbr.peak_delivered_bdp = 10_000;
        let t1 = t0 + Duration::from_secs(1);
        bbr.record_ack_sample(t1, Duration::from_millis(16), 1200);
        bbr.on_end_acks(t1, bbr.min_cwnd, false, None);
        assert_eq!(bbr.high_rtt_windows, 1);
        assert_eq!(bbr.min_rtt, Duration::from_millis(1));

        let t2 = t1 + Duration::from_secs(1);
        bbr.record_ack_sample(t2, Duration::from_millis(16), 1200);
        bbr.on_end_acks(t2, bbr.min_cwnd, false, None);
        assert_eq!(bbr.min_rtt, Duration::from_millis(16));
        assert!(bbr.inflight_hi.is_none());
        assert_eq!(bbr.peak_delivered_bdp, 0);
        assert!(bbr.window() >= bbr.init_cwnd);
    }

    #[test]
    fn perf06_bandwidth_step_down_decays_bdp_and_tightens_queue_brake_without_hurting_5pct_loss() {
        let t0 = Instant::now();
        let mut bbr = seeded_bbr(t0, 20);
        // Simulate 100 Mbps BDP (~250 KB at 20 ms RTT) followed by a 10x drop to 10 Mbps (~25 KB) with 25 ms queue delay.
        bbr.peak_delivered_bdp = 250_000;
        bbr.latest_rtt = Duration::from_millis(45);
        let before_step = bbr.window();
        let mut t = t0;
        for _ in 0..4 {
            t += Duration::from_millis(45);
            bbr.win_acked = 56_000; // >= 48 * 1200 to settle window (~10 Mbps delivered)
            bbr.win_lost = 0;
            bbr.on_end_acks(t, 64 * 1200, false, None);
        }
        assert!(
            bbr.peak_delivered_bdp < 100_000,
            "standing queue step-down must fast-decay peak_delivered_bdp, got {}",
            bbr.peak_delivered_bdp
        );
        assert!(
            bbr.window() <= before_step
                && bbr.window() <= (bbr.peak_delivered_bdp * 3 / 4).max(bbr.min_cwnd),
            "severe queueing (>15 ms) must tighten window toward decayed BDP: win={} bdp={} before={before_step}",
            bbr.window(),
            bbr.peak_delivered_bdp
        );
        // Flat RTT with 5% random loss keeps full window unthrottled.
        bbr.latest_rtt = Duration::from_millis(20);
        let flat_win = bbr.window();
        bbr.round_acked = 95_000;
        bbr.on_congestion_event(t, t, false, 5_000);
        bbr.on_end_acks(t, 0, false, None);
        assert!(bbr.window() >= flat_win);
    }

    #[test]
    fn app_limited_acks_keep_window_bounded_against_upstream_bbr_cwnd_growth() {
        #[derive(Clone)]
        struct OversizedInner(u64);
        impl Controller for OversizedInner {
            fn on_ack(
                &mut self,
                _: Instant,
                _: Instant,
                _: u64,
                _: bool,
                _: &quinn_proto::RttEstimator,
            ) {
            }
            fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) {}
            fn on_mtu_update(&mut self, _: u16) {}
            fn window(&self) -> u64 {
                self.0
            }
            fn clone_box(&self) -> Box<dyn Controller> {
                Box::new(self.clone())
            }
            fn initial_window(&self) -> u64 {
                self.0
            }
            fn into_any(self: Box<Self>) -> Box<dyn Any> {
                self
            }
        }

        let t0 = Instant::now();
        let mut bbr = seeded_bbr(t0, 40);
        // Simulate quinn-proto 0.11.19 BBR's cwnd_gain < target_window runaway cwnd (282 MB on ~1 MB BDP).
        bbr.inner = Box::new(OversizedInner(282_000_000));
        // Before peak_delivered_bdp is measured, inner window passes through unchanged.
        assert_eq!(bbr.window(), 282_000_000);

        // Establish ~500 KB peak_delivered_bdp (100 Mbps * 40 ms).
        let t1 = t0 + Duration::from_millis(40);
        bbr.record_ack_sample(t1, Duration::from_millis(40), 500_000);
        bbr.on_end_acks(t1, 500_000, true, Some(1));
        assert!(bbr.peak_delivered_bdp >= 480_000);
        let ceiling = bbr
            .peak_delivered_bdp
            .saturating_mul(3)
            .max(bbr.init_cwnd.saturating_mul(2));
        assert_eq!(bbr.window(), ceiling);

        // Small measured BDP respects the 2 * init_cwnd floor.
        bbr.peak_delivered_bdp = 1_000;
        assert_eq!(bbr.window(), bbr.init_cwnd.saturating_mul(2));
    }
}
