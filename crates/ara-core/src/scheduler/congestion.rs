use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

pub const RTT_BASELINE_WINDOW: Duration = Duration::from_secs(60);
pub const CONGESTION_STEP_INTERVAL: Duration = Duration::from_millis(100);
pub const QUEUE_WARN_5MS: Duration = Duration::from_millis(5);
pub const QUEUE_WARN_10MS: Duration = Duration::from_millis(10);
pub const QUEUE_HIGH_15MS: Duration = Duration::from_millis(15);

/// 60 s sliding minimum RTT baseline per path instance.
#[derive(Debug, Default)]
pub struct RttBaseline {
    samples: VecDeque<(Instant, Duration)>,
}

impl RttBaseline {
    pub fn record(&mut self, now: Instant, rtt: Duration) -> Duration {
        while let Some((at, _)) = self.samples.front() {
            if now.saturating_duration_since(*at) > RTT_BASELINE_WINDOW {
                self.samples.pop_front();
            } else {
                break;
            }
        }
        while let Some((_, back_rtt)) = self.samples.back() {
            if *back_rtt >= rtt {
                self.samples.pop_back();
            } else {
                break;
            }
        }
        self.samples.push_back((now, rtt));
        self.samples.front().map_or(rtt, |(_, min)| *min)
    }

    pub fn queue_delay(&self, srtt: Duration) -> Duration {
        let Some((_, base)) = self.samples.front() else {
            return Duration::ZERO;
        };
        srtt.saturating_sub(*base)
    }

    pub fn reset(&mut self) {
        self.samples.clear();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegulationInput {
    pub hard_stop: bool,
    pub q: Duration,
    pub has_load: bool,
    pub has_p1_demand: bool,
    pub rt_feedback_complete: bool,
    pub rt_worsened: bool,
    pub p1_local_expired: bool,
    pub healthy_rate_sample_bps: Option<u64>,
    pub observable_service_rate_bps: Option<u64>,
    pub non_bulk_overhead_bps: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegulationBranch {
    HardStop,
    Pause,
    Halve,
    Cut30,
    Cut15,
    RecoverStep,
    FirstHealthy,
    Hold,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegulationDecision {
    pub branch: RegulationBranch,
    pub paused: bool,
    pub stop_copies: bool,
    pub limit_bps: Option<u64>,
}

/// Exact 100 ms bulk-credit regulator.
#[derive(Debug, Default)]
pub struct CongestionRegulator {
    q_prev: Option<Duration>,
    healthy_cap_bps: Option<u64>,
    current_limit_bps: Option<u64>,
    pre_pause_limit_bps: Option<u64>,
    paused: bool,
    healthy_streak: u32,
    rt_worsened_streak: u32,
    p1_expired_streak: u32,
}

impl CongestionRegulator {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn paused(&self) -> bool {
        self.paused
    }

    pub fn current_limit_bps(&self) -> Option<u64> {
        self.current_limit_bps
    }

    fn freeze_cap(&mut self, sample: Option<u64>) -> Option<u64> {
        if self.healthy_cap_bps.is_none() {
            self.healthy_cap_bps = sample.filter(|&v| v > 0);
        }
        self.current_limit_bps.or(self.healthy_cap_bps)
    }

    pub fn step(&mut self, input: RegulationInput) -> RegulationDecision {
        if input.hard_stop {
            self.healthy_streak = 0;
            self.rt_worsened_streak = 0;
            self.p1_expired_streak = 0;
            self.q_prev = Some(input.q);
            return RegulationDecision {
                branch: RegulationBranch::HardStop,
                paused: true,
                stop_copies: true,
                limit_bps: self.current_limit_bps,
            };
        }

        let q_rising = self.q_prev.is_some_and(|prev| input.q > prev);
        let rt_worsened = input.rt_feedback_complete && input.rt_worsened;
        if rt_worsened {
            self.rt_worsened_streak = self.rt_worsened_streak.saturating_add(1);
        } else {
            self.rt_worsened_streak = 0;
        }
        if input.p1_local_expired {
            self.p1_expired_streak = self.p1_expired_streak.saturating_add(1);
        } else {
            self.p1_expired_streak = 0;
        }

        // Bandwidth-drop clamp: tighten credit to observed service rate minus non-bulk overhead.
        let mut clamped = false;
        if q_rising && let Some(service_bps) = input.observable_service_rate_bps {
            let net = service_bps.saturating_sub(input.non_bulk_overhead_bps);
            if self.current_limit_bps.is_none_or(|cur| net < cur) {
                self.freeze_cap(input.healthy_rate_sample_bps);
                self.current_limit_bps = Some(net);
                clamped = true;
            }
        }

        let decision = if (input.q >= QUEUE_HIGH_15MS && self.rt_worsened_streak >= 2)
            || self.p1_expired_streak >= 2
        {
            self.pre_pause_limit_bps = self
                .current_limit_bps
                .or(input.healthy_rate_sample_bps.filter(|&v| v > 0))
                .or(self.pre_pause_limit_bps);
            self.freeze_cap(input.healthy_rate_sample_bps);
            self.paused = true;
            self.healthy_streak = 0;
            RegulationDecision {
                branch: RegulationBranch::Pause,
                paused: true,
                stop_copies: true,
                limit_bps: self.current_limit_bps,
            }
        } else if input.q >= QUEUE_HIGH_15MS || (q_rising && rt_worsened) {
            let base = self.freeze_cap(input.healthy_rate_sample_bps);
            self.current_limit_bps = base.map(|b| b / 2);
            self.healthy_streak = 0;
            RegulationDecision {
                branch: RegulationBranch::Halve,
                paused: self.paused,
                stop_copies: true,
                limit_bps: self.current_limit_bps,
            }
        } else if input.q >= QUEUE_WARN_10MS && q_rising {
            let base = self.freeze_cap(input.healthy_rate_sample_bps);
            self.current_limit_bps = base.map(|b| (u128::from(b) * 70 / 100) as u64);
            self.healthy_streak = 0;
            RegulationDecision {
                branch: RegulationBranch::Cut30,
                paused: self.paused,
                stop_copies: self.paused,
                limit_bps: self.current_limit_bps,
            }
        } else if input.q >= QUEUE_WARN_5MS && q_rising {
            let base = self.freeze_cap(input.healthy_rate_sample_bps);
            self.current_limit_bps = base.map(|b| (u128::from(b) * 85 / 100) as u64);
            self.healthy_streak = 0;
            RegulationDecision {
                branch: RegulationBranch::Cut15,
                paused: self.paused,
                stop_copies: self.paused,
                limit_bps: self.current_limit_bps,
            }
        } else {
            let rt_ok = !input.has_p1_demand || input.rt_feedback_complete;
            if !clamped
                && input.has_load
                && input.q < QUEUE_WARN_5MS
                && !input.p1_local_expired
                && !rt_worsened
                && rt_ok
            {
                self.healthy_streak = self.healthy_streak.saturating_add(1);
                if self.healthy_streak >= 2 {
                    if self.paused {
                        self.paused = false;
                        self.current_limit_bps =
                            match (self.pre_pause_limit_bps.take(), self.current_limit_bps) {
                                (Some(pre), Some(cur)) => Some(pre.div_ceil(2).min(cur)),
                                (Some(pre), None) => Some(pre.div_ceil(2)),
                                (None, cur) => cur.map(|v| v.div_ceil(2)),
                            };
                    } else if let (Some(cap), Some(cur)) =
                        (self.healthy_cap_bps, self.current_limit_bps)
                    {
                        let step = cap.div_ceil(10);
                        let next = cur.saturating_add(step);
                        if next >= cap {
                            self.current_limit_bps = None;
                            self.healthy_cap_bps = None;
                        } else {
                            self.current_limit_bps = Some(next);
                        }
                    }
                    RegulationDecision {
                        branch: RegulationBranch::RecoverStep,
                        paused: self.paused,
                        stop_copies: false,
                        limit_bps: self.current_limit_bps,
                    }
                } else {
                    RegulationDecision {
                        branch: RegulationBranch::FirstHealthy,
                        paused: self.paused,
                        stop_copies: self.paused,
                        limit_bps: self.current_limit_bps,
                    }
                }
            } else {
                self.healthy_streak = 0;
                RegulationDecision {
                    branch: RegulationBranch::Hold,
                    paused: self.paused,
                    stop_copies: self.paused,
                    limit_bps: self.current_limit_bps,
                }
            }
        };

        self.q_prev = Some(input.q);
        decision
    }
}

/// Bulk BDP window estimator using goodput (bytes/sec) and smoothed RTT.
pub fn estimate_bulk_windows(
    goodput_bytes_per_sec: Option<u64>,
    srtt: Duration,
    initial_lib_window_bytes: usize,
    max_wire_packet: usize,
) -> (usize, usize) {
    let Some(gps) = goodput_bytes_per_sec.filter(|&v| v > 0) else {
        return (
            initial_lib_window_bytes.max(max_wire_packet),
            initial_lib_window_bytes.max(max_wire_packet),
        );
    };
    let bdp = (u128::from(gps).saturating_mul(srtt.as_nanos()) / 1_000_000_000u128)
        .min(usize::MAX as u128) as usize;
    let pre_lib_cap = ((u128::from(gps) * 10) / 1_000u128).min(usize::MAX as u128) as usize;
    (
        pre_lib_cap.max(max_wire_packet),
        bdp.saturating_mul(2).max(max_wire_packet),
    )
}
