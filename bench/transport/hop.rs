//! One bounded, loopback-only ciphertext hop per shaped path. No packet spawns.
use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::oneshot,
    task::JoinHandle,
    time::{Instant, sleep_until},
};

const MAX_QUEUED: usize = 256;

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
    pub forwarded: usize,
    pub dropped: usize,
    pub dropped_mtu: usize,
    pub dropped_cut: usize,
    pub dropped_queue_full: usize,
    pub peak: usize,
}

/// Fault-injection handle owned exclusively by the independent test orchestrator.
/// Never pass this handle to a session or path-health detector.
#[derive(Clone)]
pub struct HopControl {
    mtu: Arc<AtomicU16>,
    cut: Arc<AtomicBool>,
    exit: Arc<AtomicBool>,
    notify_exit: Arc<tokio::sync::Notify>,
}

#[allow(dead_code)]
impl HopControl {
    /// Silently drop all subsequent packets in both directions without closing sockets.
    pub fn cut_silent(&self) {
        self.cut.store(true, Ordering::Release);
    }

    /// Lower or adjust the hidden outer UDP payload limit without notifying endpoints.
    pub fn set_mtu(&self, new_mtu: u16) {
        self.mtu.store(new_mtu, Ordering::Release);
    }

    /// Terminate the hop forwarding task immediately without sending QUIC close frames.
    pub fn exit_relay(&self) {
        self.cut.store(true, Ordering::Release);
        self.exit.store(true, Ordering::Release);
        self.notify_exit.notify_waiters();
    }
}

pub struct Hop {
    pub addr: SocketAddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<Counters>,
}

impl Hop {
    pub async fn open(ends: [SocketAddr; 2], mtu: u16, rtt_ms: u64) -> Self {
        Self::open_controlled(ends, mtu, rtt_ms).await.0
    }

    pub async fn open_controlled(
        ends: [SocketAddr; 2],
        mtu: u16,
        rtt_ms: u64,
    ) -> (Self, HopControl) {
        assert!(ends.iter().all(|e| e.ip().is_loopback()));
        assert_ne!(ends[0], ends[1]);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let (stop, mut stopped) = oneshot::channel();
        let control = HopControl {
            mtu: Arc::new(AtomicU16::new(mtu)),
            cut: Arc::new(AtomicBool::new(false)),
            exit: Arc::new(AtomicBool::new(false)),
            notify_exit: Arc::new(tokio::sync::Notify::new()),
        };
        let mtu_ref = control.mtu.clone();
        let cut_ref = control.cut.clone();
        let exit_ref = control.exit.clone();
        let notify_ref = control.notify_exit.clone();
        let task = tokio::spawn(async move {
            let delay = Duration::from_micros(500 * rtt_ms);
            let mut queue: VecDeque<(Instant, SocketAddr, Vec<u8>)> =
                VecDeque::with_capacity(MAX_QUEUED);
            let mut counters = Counters::default();
            let mut buf = vec![0; 65535];
            loop {
                if exit_ref.load(Ordering::Acquire) {
                    return counters;
                }
                let due = queue.front().map(|p| p.0).unwrap_or_else(Instant::now);
                tokio::select! {
                    biased;
                    _ = &mut stopped => return counters,
                    _ = notify_ref.notified() => return counters,
                    _ = sleep_until(due), if !queue.is_empty() => {
                        let (_, to, packet) = queue.pop_front().unwrap();
                        if cut_ref.load(Ordering::Acquire) {
                            counters.dropped_cut += 1;
                            continue;
                        }
                        if packet.len() > usize::from(mtu_ref.load(Ordering::Acquire)) {
                            counters.dropped += 1;
                            counters.dropped_mtu += 1;
                            continue;
                        }
                        let _ = socket.send_to(&packet, to).await;
                        counters.forwarded += 1;
                        counters.peak = counters.peak.max(packet.len());
                    }
                    result = socket.recv_from(&mut buf) => {
                        let Ok((n, from)) = result else { return counters };
                        let Some(i) = ends.iter().position(|addr| *addr == from) else { continue };
                        if cut_ref.load(Ordering::Acquire) {
                            counters.dropped_cut += 1;
                            continue;
                        }
                        let limit = usize::from(mtu_ref.load(Ordering::Acquire));
                        if n > limit {
                            counters.dropped += 1;
                            counters.dropped_mtu += 1;
                            continue;
                        }
                        if queue.len() >= MAX_QUEUED {
                            counters.dropped_queue_full += 1;
                            continue;
                        }
                        queue.push_back((Instant::now() + delay, ends[1 - i], buf[..n].to_vec()));
                    }
                }
            }
        });
        (Self { addr, stop, task }, control)
    }

    pub async fn stop(self) -> Counters {
        let _ = self.stop.send(());
        self.task.await.unwrap()
    }
}
