use crate::i18n::Language;
use crate::model::{
    LogLevel, MAX_HISTORY_SAMPLES, MIB, PathChange, PathKind, PeerStatus, TransferState,
    TransferStatus, peer_hex_from_index,
};

use super::{AppBackend, AppScene};

#[cfg(feature = "test-harness")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DemoDataset {
    Normal,
    WorstCase,
    Empty,
    Single,
    Huge1024,
}

#[cfg(feature = "test-harness")]
impl DemoDataset {
    pub const ALL: [Self; 5] = [
        Self::Normal,
        Self::WorstCase,
        Self::Empty,
        Self::Single,
        Self::Huge1024,
    ];

    pub const fn label_i18n(self, lang: Language) -> &'static str {
        match (lang, self) {
            (Language::ZhCn, Self::Normal) => "演示",
            (Language::ZhCn, Self::WorstCase) => "极端",
            (Language::ZhCn, Self::Empty) => "空",
            (Language::ZhCn, Self::Single) => "单行",
            (Language::ZhCn, Self::Huge1024) => "1024",
            (Language::EnUs, Self::Normal) => "Demo",
            (Language::EnUs, Self::WorstCase) => "Worst",
            (Language::EnUs, Self::Empty) => "Empty",
            (Language::EnUs, Self::Single) => "One",
            (Language::EnUs, Self::Huge1024) => "1,024",
        }
    }
}

impl AppBackend {
    #[cfg(feature = "test-harness")]
    pub fn enter_demo_mode(&mut self, now: f64) {
        self.stop_live_backend();
        self.demo_mode = true;
        self.local_peer_hex =
            "a4f90c128b3e47d1c502984e71a6f30bc2198de4407fa13b66e8d21990cc4a01".to_owned();
        self.local_virtual_ip = None;
        self.peer_virtual_ips.clear();
        self.daemon_pid = Some(18472);
        self.scene = AppScene::Lobby;
        self.room_name = None;
        self.room_code.clear();
        self.peers.clear();
        self.peer_cache_gen = self.peer_cache_gen.wrapping_add(1);
        self.transfers.clear();
        self.p99_history.clear();
        self.path_changes.clear();
        self.last_error = None;
        self.push_log(
            LogLevel::Info,
            "ara::demo",
            "已进入本地演示模式（无需真实守护进程）",
            now,
        );
        self.notify("已进入演示模式", now);
    }

    #[cfg(feature = "test-harness")]
    pub fn enter_demo_room(&mut self, now: f64) {
        if !self.demo_mode {
            self.enter_demo_mode(now);
        }
        self.scene = AppScene::InRoom;
        self.room_name = Some("山谷联机室".to_owned());
        self.room_code = "072491".to_owned();
        self.local_virtual_ip = Some("10.100.0.1".to_owned());
        self.populate_demo_room();
        self.push_log(
            LogLevel::Info,
            "ara::demo",
            "已加入演示房间「山谷联机室」（虚拟地址 10.100.0.1）",
            now,
        );
    }

    #[cfg(feature = "test-harness")]
    pub fn apply_demo_dataset(&mut self, ds: DemoDataset, now: f64) {
        if !self.demo_mode {
            return;
        }
        self.demo_dataset = ds;
        self.peer_cache_gen = self.peer_cache_gen.wrapping_add(1);
        self.peer_switch_notes.clear();
        self.path_changes.clear();
        match ds {
            DemoDataset::Normal => {
                self.room_name = Some("山谷联机室".to_owned());
                self.populate_demo_room();
            }
            DemoDataset::Empty => {
                self.room_name = Some("空房间".to_owned());
                self.peers.clear();
                self.peer_acl.clear();
                self.transfers.clear();
                self.p99_history.clear();
                self.game_p99_ms = 0;
                self.tx_bytes_per_sec = 0;
            }
            DemoDataset::Single => {
                self.room_name = Some("Single Peer Room".to_owned());
                let (peer_id, peer_hex, _) = peer_hex_from_index(0);
                self.peers = vec![PeerStatus {
                    peer_id,
                    peer_hex: peer_hex.clone(),
                    label: "Jo".to_owned(),
                    path: PathKind::Direct,
                    path_id: 1,
                    rtt_ms: 12,
                    jitter_ms: 1,
                    loss_ppm: 0,
                }];
                self.peer_acl = [(peer_id, true)].into_iter().collect();
                self.transfers = vec![TransferStatus {
                    transfer_id: 5001,
                    peer_hex,
                    display_name: "notes.txt".to_owned(),
                    size: 1024 * 1024,
                    persisted: 512 * 1024,
                    incoming: false,
                    state: TransferState::Active,
                    bytes_per_sec: 256 * 1024,
                }];
                self.p99_history = [Some(12), Some(13), Some(12)].into_iter().collect();
                self.game_p99_ms = 12;
                self.tx_bytes_per_sec = 256 * 1024;
            }
            DemoDataset::WorstCase => {
                self.room_name =
                    Some("超长房间名称-Northwind-Engineering-War-Room-2026".to_owned());
                let rows = [
                    (
                        "Aleksandra Wiśniewska-Kowalczyk",
                        PathKind::RelayPair,
                        9999,
                        888,
                        999_900,
                    ),
                    (
                        "星澜·极长昵称测试节点🚀-Northwind",
                        PathKind::TcpRelay,
                        1420,
                        320,
                        125_000,
                    ),
                    ("Jo", PathKind::Direct, 1, 0, 0),
                    (
                        "bartholomew.fitzgerald@northwind.example.com",
                        PathKind::UdpRelay,
                        250,
                        45,
                        5_000,
                    ),
                    ("离线测试节点-Offline", PathKind::Offline, 0, 0, 0),
                ];
                self.peers = rows
                    .iter()
                    .enumerate()
                    .map(|(i, (label, path, rtt, jit, loss))| {
                        let (peer_id, peer_hex, _) = peer_hex_from_index(i);
                        PeerStatus {
                            peer_id,
                            peer_hex,
                            label: (*label).to_owned(),
                            path: *path,
                            path_id: 9000 + i as u64,
                            rtt_ms: *rtt,
                            jitter_ms: *jit,
                            loss_ppm: *loss,
                        }
                    })
                    .collect();
                self.peer_switch_notes.insert(
                    self.peers[0].peer_id,
                    "Direct → Dual Relay (R1 → R2) due to symmetric NAT + 18% loss".to_owned(),
                );
                self.peer_acl = self
                    .peers
                    .iter()
                    .enumerate()
                    .map(|(i, p)| (p.peer_id, i % 2 == 0))
                    .collect();
                self.transfers = vec![
                    TransferStatus {
                        transfer_id: 6001,
                        peer_hex: self.peers[0].peer_hex.clone(),
                        display_name: "Q3-infrastructure-telemetry-export-final-v12-signed.tar.zst"
                            .to_owned(),
                        size: 48 * 1024 * MIB,
                        persisted: 12 * 1024 * MIB,
                        incoming: true,
                        state: TransferState::Active,
                        bytes_per_sec: 128 * MIB,
                    },
                    TransferStatus {
                        transfer_id: 6002,
                        peer_hex: self.peers[1].peer_hex.clone(),
                        display_name: "a".to_owned(),
                        size: 0,
                        persisted: 0,
                        incoming: true,
                        state: TransferState::Offered,
                        bytes_per_sec: 0,
                    },
                ];
                self.path_changes.push_front(PathChange {
                    sequence: 99_999,
                    peer_label: "Aleksandra Wiśniewska-Kowalczyk".to_owned(),
                    from: PathKind::Direct,
                    to: PathKind::RelayPair,
                });
                self.p99_history = [Some(12), None, Some(450), Some(9999), Some(240)]
                    .into_iter()
                    .collect();
                self.game_p99_ms = 9999;
                self.tx_bytes_per_sec = 128 * MIB;
                self.push_log(
                    LogLevel::Warn,
                    "ara::break_ui",
                    "Worst-case stress line: bartholomew.fitzgerald@northwind-industries-holdings.example.com /path/without/spaces/Q3-infrastructure-telemetry-export-final-v12.tar.zst",
                    now,
                );
                self.notify(
                    "Worst-case toast notification that is intentionally quite long to test clipping",
                    now,
                );
            }
            DemoDataset::Huge1024 => {
                self.room_name = Some("1,024 节点压测".to_owned());
                self.populate_stress_1024(now);
            }
        }
    }

    #[cfg(feature = "test-harness")]
    fn populate_stress_1024(&mut self, now: f64) {
        self.demo_dataset = DemoDataset::Huge1024;
        self.peer_cache_gen = self.peer_cache_gen.wrapping_add(1);
        self.peers = (0..1024usize)
            .map(|i| {
                let (peer_id, peer_hex, label) = peer_hex_from_index(i);
                let path = PathKind::ALL[i % 5];
                PeerStatus {
                    peer_id,
                    peer_hex,
                    label: format!("node-{label}"),
                    path,
                    path_id: 2000 + i as u64,
                    rtt_ms: if path == PathKind::Offline {
                        0
                    } else {
                        10 + (i as u32 % 85)
                    },
                    jitter_ms: if path == PathKind::Offline {
                        0
                    } else {
                        1 + (i as u32 % 14)
                    },
                    loss_ppm: if path == PathKind::Offline {
                        0
                    } else {
                        (i as u32 % 12) * 500
                    },
                }
            })
            .collect();
        self.push_log(
            LogLevel::Info,
            "ara::demo",
            "已切换至 1,024 节点压测视图",
            now,
        );
    }

    #[cfg(feature = "test-harness")]
    pub(super) fn populate_demo_room(&mut self) {
        self.peer_cache_gen = self.peer_cache_gen.wrapping_add(1);
        let names = ["阿澈", "云帆", "星澜", "晚风", "青禾"];
        self.peers = (0..5usize)
            .map(|i| {
                let (peer_id, peer_hex, _) = peer_hex_from_index(i);
                let path = PathKind::ALL[i];
                PeerStatus {
                    peer_id,
                    peer_hex,
                    label: names[i].to_owned(),
                    path,
                    path_id: 1001 + i as u64,
                    rtt_ms: if path == PathKind::Offline {
                        0
                    } else {
                        14 + i as u32 * 15
                    },
                    jitter_ms: if path == PathKind::Offline {
                        0
                    } else {
                        1 + i as u32 * 2
                    },
                    loss_ppm: if path == PathKind::Offline {
                        0
                    } else {
                        i as u32 * 1200
                    },
                }
            })
            .collect();
        self.local_virtual_ip = Some("10.100.0.1".to_owned());
        self.peer_virtual_ips.clear();
        self.peer_acl = self.peers.iter().map(|p| (p.peer_id, true)).collect();
        self.transfers = vec![
            TransferStatus {
                transfer_id: 4001,
                peer_hex: self.peers[0].peer_hex.clone(),
                display_name: "palworld_save_pack.zip".to_owned(),
                size: 128 * MIB,
                persisted: 74 * MIB,
                incoming: true,
                state: TransferState::Active,
                bytes_per_sec: 6 * MIB,
            },
            TransferStatus {
                transfer_id: 4002,
                peer_hex: self.peers[1].peer_hex.clone(),
                display_name: "shader_cache_v2.bin".to_owned(),
                size: 48 * MIB,
                persisted: 0,
                incoming: true,
                state: TransferState::Offered,
                bytes_per_sec: 0,
            },
            TransferStatus {
                transfer_id: 4003,
                peer_hex: self.peers[2].peer_hex.clone(),
                display_name: "replay_clip_01.mp4".to_owned(),
                size: 32 * MIB,
                persisted: 32 * MIB,
                incoming: false,
                state: TransferState::Complete,
                bytes_per_sec: 0,
            },
        ];
        self.game_p99_ms = 22;
        self.tx_bytes_per_sec = 6 * MIB;
        self.effective = self.preferred.simulated_effective();
        self.p99_history.clear();
        for ms in [26, 24, 23, 25, 22, 21, 22] {
            self.p99_history.push_back(Some(ms));
        }
    }

    #[cfg(feature = "test-harness")]
    pub(super) fn tick_demo(&mut self, now: f64) {
        if !self.sim_running || self.scene != AppScene::InRoom {
            return;
        }
        if now - self.last_tick_secs < 1.0 {
            return;
        }
        self.last_tick_secs = now;
        self.sequence = self.sequence.saturating_add(1);

        let jitter = (self.next_u64() % 9) as i32 - 4;
        self.game_p99_ms = (22 + jitter).clamp(11, 68) as u32;
        if self.p99_history.len() >= MAX_HISTORY_SAMPLES {
            self.p99_history.pop_front();
        }
        self.p99_history.push_back(Some(self.game_p99_ms));

        let mut total_tx = 0u64;
        for t in &mut self.transfers {
            if t.state == TransferState::Active {
                let step = t.bytes_per_sec.max(2 * MIB);
                t.persisted = t.persisted.saturating_add(step).min(t.size);
                total_tx = total_tx.saturating_add(step);
                if t.persisted >= t.size {
                    t.state = TransferState::Complete;
                    t.bytes_per_sec = 0;
                }
            }
        }
        self.tx_bytes_per_sec = total_tx.max(384 * 1024);
    }

    #[cfg(feature = "test-harness")]
    pub(super) fn next_u64(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x;
        x
    }
}
