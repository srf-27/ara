//! Interactive weak-network multi-path topology simulation for the Ara web showcase.

use std::collections::VecDeque;

use egui::Color32;

use crate::i18n::Lang;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivePath {
    DirectQuic,
    UdpRelay,
    DualRelay,
    Tcp443Bridge,
}

impl ActivePath {
    pub const fn label(self, lang: Lang) -> &'static str {
        match (lang, self) {
            (Lang::Zh, Self::DirectQuic) => "直连 (mTLS 1.3 QUIC)",
            (Lang::Zh, Self::UdpRelay) => "UDP 加密中继 (ara-relayd)",
            (Lang::Zh, Self::DualRelay) => "跨区双中继 (R1 → R2)",
            (Lang::Zh, Self::Tcp443Bridge) => "TCP 443 透明桥接 (ara-tcp-bridge)",
            (Lang::En, Self::DirectQuic) => "Direct (mTLS 1.3 QUIC)",
            (Lang::En, Self::UdpRelay) => "UDP Relay (ara-relayd)",
            (Lang::En, Self::DualRelay) => "Dual Relay (R1 → R2)",
            (Lang::En, Self::Tcp443Bridge) => "TCP 443 Bridge (ara-tcp-bridge)",
        }
    }

    pub const fn color(self) -> Color32 {
        match self {
            Self::DirectQuic => Color32::from_rgb(52, 211, 153),
            Self::UdpRelay => Color32::from_rgb(56, 189, 248),
            Self::DualRelay => Color32::from_rgb(192, 132, 252),
            Self::Tcp443Bridge => Color32::from_rgb(251, 146, 60),
        }
    }
}

pub struct NetSim {
    pub packet_loss_pct: f32,
    pub base_rtt_ms: f32,
    pub symmetric_nat: bool,
    pub block_udp: bool,
    pub cross_region: bool,
    pub redundancy: bool,
    pub file_lanes: u32,
    pub p99_history: VecDeque<f32>,
    pub file_progress: f32,
    last_sample_time: f64,
    phase: f32,
}

impl Default for NetSim {
    fn default() -> Self {
        let mut hist = VecDeque::with_capacity(60);
        for v in [18.0, 19.0, 20.0, 18.0, 21.0, 19.0, 20.0, 22.0] {
            hist.push_back(v);
        }
        Self {
            packet_loss_pct: 2.0,
            base_rtt_ms: 24.0,
            symmetric_nat: false,
            block_udp: false,
            cross_region: false,
            redundancy: true,
            file_lanes: 4,
            p99_history: hist,
            file_progress: 0.42,
            last_sample_time: 0.0,
            phase: 0.0,
        }
    }
}

impl NetSim {
    pub fn active_path(&self) -> ActivePath {
        if self.block_udp {
            ActivePath::Tcp443Bridge
        } else if self.symmetric_nat && self.cross_region {
            ActivePath::DualRelay
        } else if self.symmetric_nat {
            ActivePath::UdpRelay
        } else {
            ActivePath::DirectQuic
        }
    }

    pub fn effective_rtt_ms(&self) -> f32 {
        let hop_overhead = match self.active_path() {
            ActivePath::DirectQuic => 0.0,
            ActivePath::UdpRelay => 14.0,
            ActivePath::DualRelay => 42.0,
            ActivePath::Tcp443Bridge => 28.0,
        };
        let loss_penalty = self.packet_loss_pct * if self.redundancy { 1.4 } else { 3.2 };
        (self.base_rtt_ms + hop_overhead + loss_penalty).round()
    }

    pub fn effective_throughput_mibs(&self) -> f32 {
        let lane_boost = 1.0 + (self.file_lanes.saturating_sub(1) as f32) * 0.42;
        let loss_factor = (1.0 - self.packet_loss_pct * 0.025).clamp(0.18, 1.0);
        let path_cap = match self.active_path() {
            ActivePath::DirectQuic => 96.0,
            ActivePath::UdpRelay => 64.0,
            ActivePath::DualRelay => 42.0,
            ActivePath::Tcp443Bridge => 28.0,
        };
        (24.0 * lane_boost * loss_factor).min(path_cap)
    }

    pub fn phase(&self) -> f32 {
        self.phase
    }

    pub fn step(&mut self, now: f64, dt: f32) {
        self.phase = (self.phase + dt * 0.72) % 1.0;
        let speed = (self.effective_throughput_mibs() / 160.0).clamp(0.02, 0.25);
        self.file_progress = (self.file_progress + dt * speed * 0.35) % 1.0;

        if now - self.last_sample_time >= 0.25 {
            self.last_sample_time = now;
            let wave = ((now * 2.7).sin() as f32) * (1.5 + self.packet_loss_pct * 0.35);
            let sample = (self.effective_rtt_ms() + wave).max(4.0);
            if self.p99_history.len() >= 60 {
                self.p99_history.pop_front();
            }
            self.p99_history.push_back(sample);
        }
    }
}
