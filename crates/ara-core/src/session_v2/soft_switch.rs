use std::collections::VecDeque;

pub const SOFT_SWITCH_WINDOWS: usize = 5;
pub const SOFT_SWITCH_STREAK: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowMetric {
    Realtime { miss_ppm: u32, p99_us: u64 },
    Bulk { goodput_bps: u64, headroom_bps: u64 },
}

impl WindowMetric {
    fn metrics(self) -> (u64, u64) {
        match self {
            Self::Realtime { miss_ppm, p99_us } => (u64::from(miss_ppm), p99_us),
            Self::Bulk {
                goodput_bps,
                headroom_bps,
            } => (goodput_bps, headroom_bps),
        }
    }
}

/// 5-window fluctuation-bounded, 3-streak soft-switch evaluator per path-scheduling.md:43-44.
#[derive(Debug, Default)]
pub struct SoftSwitchEvaluator {
    candidate_id: Option<u64>,
    current: VecDeque<WindowMetric>,
    candidate: VecDeque<WindowMetric>,
    streak: u32,
}

impl SoftSwitchEvaluator {
    pub fn reset(&mut self) {
        self.candidate_id = None;
        self.current.clear();
        self.candidate.clear();
        self.streak = 0;
    }

    pub fn streak(&self) -> u32 {
        self.streak
    }

    fn clear_window(&mut self) {
        self.current.clear();
        self.candidate.clear();
        self.streak = 0;
    }

    fn metric_kind_matches(a: WindowMetric, b: WindowMetric) -> bool {
        matches!(
            (a, b),
            (WindowMetric::Realtime { .. }, WindowMetric::Realtime { .. })
                | (WindowMetric::Bulk { .. }, WindowMetric::Bulk { .. })
        )
    }

    fn max_adj_diff_u64(values: impl Iterator<Item = u64>) -> u64 {
        let mut iter = values;
        let Some(mut prev) = iter.next() else {
            return 0;
        };
        let mut max_diff = 0u64;
        for next in iter {
            max_diff = max_diff.max(prev.abs_diff(next));
            prev = next;
        }
        max_diff
    }

    fn push_pair(&mut self, current: WindowMetric, candidate: WindowMetric) {
        if self.current.len() == SOFT_SWITCH_WINDOWS {
            self.current.pop_front();
            self.candidate.pop_front();
        }
        self.current.push_back(current);
        self.candidate.push_back(candidate);
    }

    /// Record one paired 1 s window; returns `true` when `candidate_id` reaches 3 consecutive wins.
    pub fn record_pair(
        &mut self,
        candidate_id: u64,
        current: Option<WindowMetric>,
        candidate: Option<WindowMetric>,
    ) -> bool {
        if self.candidate_id != Some(candidate_id) {
            self.reset();
            self.candidate_id = Some(candidate_id);
        }
        let (Some(cur), Some(cand)) = (current, candidate) else {
            self.clear_window();
            return false;
        };
        if !Self::metric_kind_matches(cur, cand) {
            self.clear_window();
            return false;
        }
        if let Some(&prev) = self.current.back()
            && !Self::metric_kind_matches(prev, cur)
        {
            self.clear_window();
        }
        let candidate_won = if self.current.len() == SOFT_SWITCH_WINDOWS {
            let (cur_p, cur_s) = cur.metrics();
            let (cand_p, cand_s) = cand.metrics();
            let p_bound = Self::max_adj_diff_u64(self.current.iter().map(|m| m.metrics().0)).max(
                Self::max_adj_diff_u64(self.candidate.iter().map(|m| m.metrics().0)),
            );
            let s_bound = Self::max_adj_diff_u64(self.current.iter().map(|m| m.metrics().1)).max(
                Self::max_adj_diff_u64(self.candidate.iter().map(|m| m.metrics().1)),
            );
            let prefer_lower = matches!(cur, WindowMetric::Realtime { .. });
            if cur_p.abs_diff(cand_p) > p_bound {
                if prefer_lower {
                    cand_p < cur_p
                } else {
                    cand_p > cur_p
                }
            } else if cur_s.abs_diff(cand_s) > s_bound {
                if prefer_lower {
                    cand_s < cur_s
                } else {
                    cand_s > cur_s
                }
            } else {
                false
            }
        } else {
            false
        };
        self.push_pair(cur, cand);
        if candidate_won {
            self.streak = self.streak.saturating_add(1);
        } else {
            self.streak = 0;
        }
        self.streak >= SOFT_SWITCH_STREAK
    }
}
