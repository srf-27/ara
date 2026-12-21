//! Automatic outage detection, hot/cold failover, crossed-dial arbitration, and
//! unknown-MTU black-hole recovery (S2-1). Uses loopback QUIC + controlled Hop.
//! Fault handles (`HopControl`) stay exclusively in the orchestrator and are never
//! passed to `ProbeDetector` or `MtuBlackHoleDetector`.

use super::{
    fragments::{self, Table},
    hop::{Hop, HopControl},
    quic::Pair,
};
use ara_core::path_probe::{
    AckOutcome, MAX_PENDING_PROBES, MtuBlackHoleDetector, PathHealthState, ProbeDetector,
    ProbeReservation,
};
use ara_identity::BindContext;
use ara_proto::{
    FlowId, IpPacket, Message, TrafficClass,
    control::{Control, ControlMessage},
};
use bytes::Bytes;
use etherparse::PacketBuilder;
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs::OpenOptions,
    io::{BufWriter, Write},
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::mpsc,
    task::JoinHandle,
    time::{sleep_until, timeout},
};

const DATA_INTERVAL: Duration = Duration::from_millis(10);
const STEADY_WINDOW: Duration = Duration::from_secs(1);
const HOT_RECOVERY_BUDGET: Duration = Duration::from_secs(5);
const COLD_RECOVERY_BUDGET: Duration = Duration::from_secs(8);
const BLACK_HOLE_BUDGET: Duration = Duration::from_secs(5);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const SAFE_1200_CAP: usize = 1140;
const INITIAL_1400_CAP: usize = 1362;

const BDIRS: [&str; 2] = ["A->B", "B->A"];
const CDIRS: [&str; 2] = ["25ms_1400->150ms_1200", "150ms_1200->25ms_1400"];
const FTYPES: [&str; 2] = ["direct_cut", "relay_exit"];

fn profile_pair(cdir_idx: usize) -> ((u16, u64), (u16, u64)) {
    if cdir_idx == 0 {
        ((1400, 25), (1200, 150))
    } else {
        ((1200, 150), (1400, 25))
    }
}

fn endpoints_addrs(eps: &[Endpoint; 2]) -> [SocketAddr; 2] {
    eps.each_ref().map(|e| e.local_addr().unwrap())
}

fn make_ipv6_packet(pair: &Pair, biz_src: usize, seq: u64) -> Bytes {
    let mut ip = Vec::with_capacity(1280);
    let mut payload = [0x73u8; 1232];
    payload[..8].copy_from_slice(&seq.to_be_bytes());
    payload[8..40].copy_from_slice(&pair.id(biz_src).0);
    payload[40..72].copy_from_slice(&pair.id(1 - biz_src).0);
    PacketBuilder::ipv6([1; 16], [2; 16], 64)
        .udp(4321, 4322)
        .write(&mut ip, &payload)
        .unwrap();
    assert_eq!(ip.len(), 1280);
    ip.into()
}

fn cap_for_mtu(mtu: u16, reported: Option<usize>) -> usize {
    let cap = reported.unwrap_or(SAFE_1200_CAP);
    if mtu <= 1200 {
        cap.min(SAFE_1200_CAP)
    } else {
        cap.min(INITIAL_1400_CAP)
    }
}

#[derive(Default)]
struct JsonlSink {
    writer: Option<Mutex<BufWriter<std::fs::File>>>,
    start: Option<Instant>,
}

impl JsonlSink {
    fn from_env() -> Arc<Self> {
        let Ok(path) = std::env::var("ARA_S2_1_JSONL") else {
            return Arc::new(Self::default());
        };
        if let Some(parent) = std::path::Path::new(&path).parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).unwrap();
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&path)
            .unwrap();
        let mut writer = BufWriter::new(file);
        let commit = std::env::var("ARA_S2_1_COMMIT").unwrap_or_else(|_| "unknown".into());
        let lock_sha = std::env::var("ARA_S2_1_LOCK_SHA256").unwrap_or_else(|_| "unknown".into());
        let run_id = std::env::var("ARA_S2_1_RUN_ID").unwrap_or_else(|_| {
            format!(
                "s2-1-{}",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            )
        });
        let attempt = std::env::var("ARA_S2_1_ATTEMPT").unwrap_or_else(|_| "1".into());
        let plan_id = std::env::var("ARA_S2_1_PLAN_ID").unwrap_or_else(|_| "s2-1-auto-v1".into());
        writeln!(
            writer,
            "{{\"kind\":\"meta\",\"plan_id\":\"{plan_id}\",\"commit\":\"{commit}\",\"cargo_lock_sha256\":\"{lock_sha}\",\"run_id\":\"{run_id}\",\"attempt\":\"{attempt}\"}}"
        )
        .unwrap();
        writer.flush().unwrap();
        Arc::new(Self {
            writer: Some(Mutex::new(writer)),
            start: Some(Instant::now()),
        })
    }

    fn now_ns(&self, at: Instant) -> u64 {
        let base = self.start.unwrap_or(at);
        at.saturating_duration_since(base).as_nanos() as u64
    }

    fn write_line(&self, line: &str) {
        if let Some(mutex) = &self.writer {
            let mut w = mutex.lock().unwrap();
            writeln!(w, "{line}").unwrap();
        }
    }

    fn flush(&self) {
        if let Some(mutex) = &self.writer {
            mutex.lock().unwrap().flush().unwrap();
        }
    }
}

async fn write_control(tx: &mut SendStream, body: Control) -> bool {
    let bytes = ControlMessage { body: Some(body) }.encode_to_vec();
    let len = (bytes.len() as u32).to_be_bytes();
    tx.write_all(&len).await.is_ok() && tx.write_all(&bytes).await.is_ok()
}

async fn read_control(rx: &mut RecvStream) -> Option<Control> {
    let mut len_buf = [0u8; 4];
    rx.read_exact(&mut len_buf).await.ok()?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if !(1..=ControlMessage::MAX_LEN).contains(&len) {
        return None;
    }
    let mut frame = vec![0u8; len];
    rx.read_exact(&mut frame).await.ok()?;
    ControlMessage::decode_frame(Bytes::from(frame)).ok()
}

struct Delivered {
    ctx: BindContext,
    seq: u64,
    payload: Bytes,
    frag_count: usize,
    arrived_at: Instant,
}

struct SessionReceiver {
    current_ctx: BindContext,
    delivered_seqs: HashSet<u64>,
    duplicates: u64,
    stale_dropped: u64,
    stale_accepted: u64,
}

impl SessionReceiver {
    fn new(current_ctx: BindContext) -> Self {
        Self {
            current_ctx,
            delivered_seqs: HashSet::new(),
            duplicates: 0,
            stale_dropped: 0,
            stale_accepted: 0,
        }
    }

    fn switch_context(&mut self, next_ctx: BindContext) {
        self.current_ctx = next_ctx;
    }

    fn accept(&mut self, d: Delivered) -> Option<Delivered> {
        if d.ctx != self.current_ctx {
            self.stale_dropped += 1;
            return None;
        }
        if !self.delivered_seqs.insert(d.seq) {
            self.duplicates += 1;
            return None;
        }
        Some(d)
    }

    fn inject_stale_probe(&mut self, stale: Delivered) {
        if self.accept(stale).is_some() {
            self.stale_accepted += 1;
        }
    }

    fn delivered_count(&self) -> u64 {
        self.delivered_seqs.len() as u64
    }
}

fn slot_at(origin: Instant, now: Instant) -> u64 {
    (now.saturating_duration_since(origin).as_nanos() / DATA_INTERVAL.as_nanos()) as u64
}

fn slot_deadline(origin: Instant, slot: u64) -> Instant {
    origin + Duration::from_nanos(slot.saturating_mul(DATA_INTERVAL.as_nanos() as u64))
}

enum ProbeTxOutcome {
    Sent(ProbeReservation, Instant),
    Failed(ProbeReservation, Instant),
}

struct LivePath {
    endpoints: [Endpoint; 2],
    hop: Hop,
    bound: super::quic::Bound,
    context: BindContext,
    mtu: u16,
    biz_src: usize,
    detector: ProbeDetector,
    probe_tx: mpsc::Sender<ProbeReservation>,
    sent_rx: mpsc::Receiver<ProbeTxOutcome>,
    ack_rx: mpsc::Receiver<(u64, Instant)>,
    reserved_ids: VecDeque<u64>,
    early_acks: VecDeque<(u64, Instant)>,
    fb_rx: Option<mpsc::Receiver<u64>>,
    next_probe_due: Instant,
    tasks: Vec<JoinHandle<()>>,
}

impl LivePath {
    #[expect(clippy::too_many_arguments)]
    async fn open_with_control(
        pair: &Pair,
        endpoints: [Endpoint; 2],
        mtu: u16,
        rtt_ms: u64,
        client: usize,
        biz_src: usize,
        generation: u64,
        epochs: [u64; 2],
        crossed_dial: bool,
        deliver_tx: mpsc::Sender<Delivered>,
        with_feedback: bool,
    ) -> (Self, HopControl) {
        let addrs = endpoints_addrs(&endpoints);
        let (hop, control) = Hop::open_controlled(addrs, mtu, rtt_ms).await;
        let bound = if crossed_dial {
            let (a, b) = tokio::join!(
                pair.bind(&endpoints, hop.addr, 0, generation, epochs),
                pair.bind(&endpoints, hop.addr, 1, generation, epochs)
            );
            let (winner, loser) = if pair.id(0).0 < pair.id(1).0 {
                (a, b)
            } else {
                (b, a)
            };
            assert_ne!(winner.context.path_id, loser.context.path_id);
            loser.close();
            winner
        } else {
            pair.bind(&endpoints, hop.addr, client, generation, epochs)
                .await
        };
        let context = bound.context;
        let src_conn = bound.sessions[biz_src].connection().clone();
        let dst_conn = bound.sessions[1 - biz_src].connection().clone();

        // Dedicated authenticated C1 Probe/ProbeAck control stream (biz_src -> biz_dst).
        let (probe_tx, mut probe_rx) = mpsc::channel::<ProbeReservation>(MAX_PENDING_PROBES);
        let (sent_tx, sent_rx) = mpsc::channel::<ProbeTxOutcome>(64);
        let (ack_tx, ack_rx) = mpsc::channel::<(u64, Instant)>(64);
        let (c_tx, c_rx) = src_conn.open_bi().await.unwrap();
        let mut tasks = Vec::new();
        let src_conn_ctrl = src_conn.clone();
        tasks.push(tokio::spawn(async move {
            let mut tx = c_tx;
            let mut rx = c_rx;
            let tx_task = async {
                while let Some(res) = probe_rx.recv().await {
                    // shortcut: quinn SendStream::write_all reports stream acceptance, not wire last-byte commit.
                    if write_control(&mut tx, Control::Probe(res.id())).await {
                        let _ = sent_tx.try_send(ProbeTxOutcome::Sent(res, Instant::now()));
                    } else {
                        let failed_at = Instant::now();
                        let _ = sent_tx.try_send(ProbeTxOutcome::Failed(res, failed_at));
                        while let Ok(rem) = probe_rx.try_recv() {
                            let _ = sent_tx.try_send(ProbeTxOutcome::Failed(rem, failed_at));
                        }
                        break;
                    }
                }
            };
            let rx_task = async {
                while let Some(msg) = read_control(&mut rx).await {
                    if let Control::ProbeAck(id) = msg {
                        let _ = ack_tx.try_send((id, Instant::now()));
                    }
                }
            };
            tokio::select! {
                _ = src_conn_ctrl.closed() => {}
                _ = tx_task => {}
                _ = rx_task => {}
            }
        }));

        // Optional tiny reverse delivery-confirmation stream for black-hole detection.
        let (fb_tx_opt, fb_rx_opt) = if with_feedback {
            let (tx, rx) = mpsc::channel::<u64>(256);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let fb_sender_opt = if with_feedback {
            let (ftx, frx) = dst_conn.open_bi().await.unwrap();
            let dst_conn_fb = dst_conn.clone();
            let (send_fb, mut recv_fb) = mpsc::channel::<u64>(256);
            tasks.push(tokio::spawn(async move {
                let mut ftx = ftx;
                let _keep_frx = frx;
                tokio::select! {
                    _ = dst_conn_fb.closed() => {}
                    _ = async {
                        while let Some(seq) = recv_fb.recv().await {
                            if ftx.write_all(&seq.to_be_bytes()).await.is_err() {
                                break;
                            }
                        }
                    } => {}
                }
            }));
            let src_conn_fb = src_conn.clone();
            let fb_out = fb_tx_opt.unwrap();
            tasks.push(tokio::spawn(async move {
                if let Ok((_, mut rx)) = src_conn_fb.accept_bi().await {
                    let mut buf = [0u8; 8];
                    while rx.read_exact(&mut buf).await.is_ok() {
                        let _ = fb_out.try_send(u64::from_be_bytes(buf));
                    }
                }
            }));
            Some(send_fb)
        } else {
            None
        };

        // Remote echo task for C1 Probe -> ProbeAck (at most once per id).
        let dst_conn_echo = dst_conn.clone();
        tasks.push(tokio::spawn(async move {
            let mut seen = HashSet::new();
            let Ok((mut tx, mut rx)) = dst_conn_echo.accept_bi().await else {
                return;
            };
            while let Some(msg) = read_control(&mut rx).await {
                if let Control::Probe(id) = msg
                    && seen.insert(id)
                    && !write_control(&mut tx, Control::ProbeAck(id)).await
                {
                    break;
                }
            }
        }));

        // Remote datagram receiver forwarding reassembled IPv6 packets to the logical session.
        let src_peer = pair.id(biz_src);
        tasks.push(tokio::spawn(async move {
            let mut table = Table::default();
            let mut frag_counts: HashMap<u64, usize> = HashMap::new();
            loop {
                tokio::select! {
                    _ = dst_conn.closed() => break,
                    wire = dst_conn.read_datagram() => {
                        let Ok(wire) = wire else { break };
                        let now = Instant::now();
                        if let Ok((hdr, frag, _)) = ara_proto::OverlayHeader::decode_packet(&wire) {
                            let count = frag.map_or(1, |f| usize::from(f.count));
                            frag_counts.entry(hdr.sequence).or_insert(count);
                        }
                        if let Ok(Some((seq, payload))) = table.receive(src_peer, wire, now) {
                            let frag_count = frag_counts.remove(&seq).unwrap_or(1);
                            if let Some(fb) = &fb_sender_opt {
                                let _ = fb.try_send(seq);
                            }
                            let _ = deliver_tx.try_send(Delivered {
                                ctx: context,
                                seq,
                                payload,
                                frag_count,
                                arrived_at: now,
                            });
                        }
                        // Prevent unbounded map growth if a fragment expires without completion.
                        if frag_counts.len() > 256 {
                            frag_counts.clear();
                        }
                    }
                }
            }
        }));

        (
            Self {
                endpoints,
                hop,
                bound,
                context,
                mtu,
                biz_src,
                detector: ProbeDetector::new(),
                probe_tx,
                sent_rx,
                ack_rx,
                reserved_ids: VecDeque::with_capacity(MAX_PENDING_PROBES),
                early_acks: VecDeque::with_capacity(64),
                fb_rx: fb_rx_opt,
                next_probe_due: Instant::now(),
                tasks,
            },
            control,
        )
    }

    fn src_conn(&self) -> &Connection {
        self.bound.sessions[self.biz_src].connection()
    }

    fn drain_sent_outcomes(&mut self, on_timely: &mut impl FnMut()) {
        loop {
            match self.sent_rx.try_recv() {
                Ok(ProbeTxOutcome::Sent(res, sent_at)) => {
                    let id = res.id();
                    let pos = self
                        .reserved_ids
                        .iter()
                        .position(|&r| r == id)
                        .expect("desynced ProbeReservation on Sent");
                    self.reserved_ids.remove(pos);
                    self.detector
                        .commit_probe_sent(res, sent_at)
                        .expect("valid ProbeReservation commit");
                    let mut remaining = VecDeque::with_capacity(self.early_acks.len());
                    while let Some((ack_id, ack_at)) = self.early_acks.pop_front() {
                        if ack_id == id {
                            if self.detector.on_ack(ack_id, ack_at.max(sent_at))
                                == AckOutcome::Timely
                            {
                                on_timely();
                            }
                        } else {
                            remaining.push_back((ack_id, ack_at));
                        }
                    }
                    self.early_acks = remaining;
                }
                Ok(ProbeTxOutcome::Failed(res, failed_at)) => {
                    let id = res.id();
                    let pos = self
                        .reserved_ids
                        .iter()
                        .position(|&r| r == id)
                        .expect("desynced ProbeReservation on Failed");
                    self.reserved_ids.remove(pos);
                    self.early_acks.retain(|&(ack_id, _)| ack_id != id);
                    assert!(
                        self.detector.cancel_probe_reservation(res, failed_at),
                        "desynced ProbeDetector cancel for id={id}"
                    );
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    if !self.reserved_ids.is_empty() || self.detector.reserved_len() > 0 {
                        self.reserved_ids.clear();
                        self.early_acks.clear();
                        self.detector.cancel_all_reserved(Instant::now());
                    }
                    break;
                }
            }
        }
    }

    fn process_ack(&mut self, id: u64, at: Instant, on_timely: &mut impl FnMut()) {
        if self.reserved_ids.contains(&id) {
            // Deduplicate early acks so repeated frames cannot evict valid entries for other probes.
            if !self.early_acks.iter().any(|&(eid, _)| eid == id) {
                if self.early_acks.len() == 64 {
                    self.early_acks.pop_front();
                }
                self.early_acks.push_back((id, at));
            }
        } else if self.detector.on_ack(id, at) == AckOutcome::Timely {
            on_timely();
        }
    }

    fn handle_ack(&mut self, id: u64, at: Instant, mut on_timely: impl FnMut()) {
        // Process already-committed acks / buffer early acks before newer Sent commits run settle_due.
        self.process_ack(id, at, &mut on_timely);
        self.drain_sent_outcomes(&mut on_timely);
    }

    fn send_probe_if_due(&mut self, now: Instant, active: bool) {
        if now < self.next_probe_due {
            return;
        }
        match self.detector.reserve_probe(now) {
            Ok(res) => {
                let id = res.id();
                match self.probe_tx.try_send(res) {
                    Ok(()) => self.reserved_ids.push_back(id),
                    Err(
                        mpsc::error::TrySendError::Full(r) | mpsc::error::TrySendError::Closed(r),
                    ) => {
                        assert!(self.detector.cancel_probe_reservation(r, now));
                    }
                }
            }
            Err(_) => {
                self.detector.on_local_send_blocked(now);
            }
        }
        self.next_probe_due = now + self.detector.cadence(active);
    }

    fn drain_acks(&mut self, mut on_timely: impl FnMut()) {
        // Drain already-arrived acks before newer Sent commits advance settle_due.
        while let Ok((id, at)) = self.ack_rx.try_recv() {
            self.process_ack(id, at, &mut on_timely);
        }
        self.drain_sent_outcomes(&mut on_timely);
        while let Ok((id, at)) = self.ack_rx.try_recv() {
            self.process_ack(id, at, &mut on_timely);
        }
    }

    fn send_ipv6(&mut self, seq: u64, payload: Bytes, cap: usize, now: Instant) -> (usize, usize) {
        let packet = IpPacket {
            flow_id: FlowId(17),
            class: TrafficClass::Realtime,
            payload,
        };
        self.detector.record_business_activity(now);
        let frames = fragments::encode(&packet, seq, cap);
        let count = frames.len();
        let max_len = frames.iter().map(Bytes::len).max().unwrap_or(0);
        for frame in frames {
            let _ = self.src_conn().send_datagram(frame);
        }
        (count, max_len)
    }

    async fn retire(self) -> usize {
        for task in &self.tasks {
            task.abort();
        }
        for task in self.tasks {
            let _ = task.await;
        }
        self.bound.close();
        let _ = self.hop.stop().await;
        let mut leaks = 0;
        let _ = timeout(DRAIN_TIMEOUT, async {
            for ep in self.endpoints {
                ep.wait_idle().await;
                leaks += ep.open_connections();
            }
        })
        .await
        .map_err(|_| leaks += 1);
        leaks
    }
}

struct SwitchSpec {
    switch_id: u64,
    mode: &'static str,
    bdir_idx: usize,
    cdir_idx: usize,
    ftype_idx: usize,
    extra_case: Option<&'static str>,
    server_redial: bool,
    crossed_dial: bool,
}

async fn wait_fresh(path: &mut LivePath) -> bool {
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        let now = Instant::now();
        path.send_probe_if_due(now, true);
        path.drain_acks(|| {});
        if path.detector.is_fresh_standby(now, true, true, true) {
            return true;
        }
        let wake = path
            .next_probe_due
            .min(now + Duration::from_millis(5))
            .min(deadline);
        tokio::select! {
            _ = sleep_until(wake.into()) => {}
            Some((id, at)) = path.ack_rx.recv() => {
                path.handle_ack(id, at, || {});
            }
        }
    }
    false
}

async fn run_switch(pair: &Pair, spec: SwitchSpec, sink: &JsonlSink) -> Result<(), String> {
    let ((old_mtu, old_rtt), (new_mtu, new_rtt)) = profile_pair(spec.cdir_idx);
    let biz_src = spec.bdir_idx;
    let is_hot = spec.mode == "hot";
    let is_sim = spec.extra_case == Some("simultaneous_outage");
    let (deliver_tx, mut deliver_rx) = mpsc::channel::<Delivered>(2048);

    let mut wrong_binds = 0u64;
    let mut inherited_state = 0u64;
    let mut leaked_connections = 0u64;
    let mut hot_fell_back_to_cold = false;
    let mut dial_role: &'static str = if is_hot {
        "hot_standby"
    } else if spec.crossed_dial {
        "crossed_dial"
    } else if spec.server_redial {
        "server_redial"
    } else {
        "client"
    };
    let mut epochs = [1u64, 1u64];
    let mut generation = 1u64;

    let eps1 = [pair.endpoint(0, old_mtu), pair.endpoint(1, old_mtu)];
    let (mut primary, primary_ctrl) = LivePath::open_with_control(
        pair,
        eps1,
        old_mtu,
        old_rtt,
        0,
        biz_src,
        generation,
        epochs,
        false,
        deliver_tx.clone(),
        false,
    )
    .await;
    if !wait_fresh(&mut primary).await {
        let leaks = primary.retire().await;
        return Err(format!(
            "switch {}: primary failed initial probe (leaked_connections={leaks})",
            spec.switch_id
        ));
    }

    let mut standby_pair: Option<(LivePath, HopControl)> = None;
    if is_hot || is_sim {
        generation += 1;
        epochs = [epochs[0] + 1, epochs[1] + 1];
        let eps2 = [pair.endpoint(0, new_mtu), pair.endpoint(1, new_mtu)];
        let (mut sb, sb_ctrl) = LivePath::open_with_control(
            pair,
            eps2,
            new_mtu,
            new_rtt,
            0,
            biz_src,
            generation,
            epochs,
            false,
            deliver_tx.clone(),
            false,
        )
        .await;
        if !wait_fresh(&mut sb).await {
            let leaks = primary.retire().await + sb.retire().await;
            return Err(format!(
                "switch {}: standby failed initial probe (leaked_connections={leaks})",
                spec.switch_id
            ));
        }
        standby_pair = Some((sb, sb_ctrl));
    }

    // Track logical receiver state (only accepts current_ctx).
    let mut receiver = SessionReceiver::new(primary.context);
    let mut seq = 0u64;
    let mut planned: HashMap<u64, (Instant, Bytes)> = HashMap::new();
    let mut stale_sample_payload: Option<Bytes> = None;

    // 1. Pre-fault steady window (>= 1.0 s) on strict 10 ms planned slots.
    let pre_start = Instant::now();
    let mut next_slot = 0u64;
    let mut next_data = slot_deadline(pre_start, next_slot);
    let mut pre_delivered = 0u64;
    while Instant::now().duration_since(pre_start) < STEADY_WINDOW || pre_delivered == 0 {
        let now = Instant::now();
        primary.send_probe_if_due(now, true);
        primary.drain_acks(|| {});
        if let Some((sb, _)) = &mut standby_pair {
            sb.send_probe_if_due(now, true);
            sb.drain_acks(|| {});
        }
        if now >= next_data {
            let slot = slot_at(pre_start, now);
            let plan_at = slot_deadline(pre_start, slot);
            seq += 1;
            let payload = make_ipv6_packet(pair, biz_src, seq);
            if stale_sample_payload.is_none() {
                stale_sample_payload = Some(payload.clone());
            }
            let cap = cap_for_mtu(primary.mtu, primary.src_conn().max_datagram_size());
            primary.send_ipv6(seq, payload.clone(), cap, now);
            planned.insert(seq, (plan_at, payload));
            next_slot = slot + 1;
            next_data = slot_deadline(pre_start, next_slot);
        }
        while let Ok(d) = deliver_rx.try_recv() {
            if let Some(accepted) = receiver.accept(d)
                && let Some((_, expected)) = planned.get(&accepted.seq)
                && &accepted.payload == expected
            {
                pre_delivered += 1;
            }
        }
        let wake = next_data
            .min(primary.next_probe_due)
            .min(
                standby_pair
                    .as_ref()
                    .map_or(next_data, |(s, _)| s.next_probe_due),
            )
            .min(pre_start + STEADY_WINDOW + Duration::from_millis(5));
        tokio::select! {
            _ = sleep_until(wake.into()) => {}
            Some((id, at)) = primary.ack_rx.recv() => { primary.handle_ack(id, at, || {}); }
            Some(d) = deliver_rx.recv() => {
                if let Some(accepted) = receiver.accept(d)
                    && let Some((_, expected)) = planned.get(&accepted.seq)
                    && &accepted.payload == expected
                {
                    pre_delivered += 1;
                }
            }
        }
    }
    let pre_fault_window_ns = Instant::now().duration_since(pre_start).as_nanos() as u64;

    // 2. Inject fault ONLY via external HopControl handle (detector is NOT notified).
    let fault_injected_at = Instant::now();
    if spec.ftype_idx == 0 {
        primary_ctrl.cut_silent();
    } else {
        primary_ctrl.exit_relay();
    }
    if is_sim && let Some((_, sb_ctrl)) = &standby_pair {
        sb_ctrl.cut_silent();
    }

    let budget = if is_hot {
        HOT_RECOVERY_BUDGET
    } else {
        COLD_RECOVERY_BUDGET
    };
    let hard_deadline = fault_injected_at + budget;
    let mut detected_at: Option<Instant> = None;
    let mut active_new: Option<(LivePath, HopControl)> = None;
    let mut retired_standby: Option<LivePath> = None;
    let mut first_post_plan_at: Option<Instant> = None;
    let mut recovery_arrived_at: Option<Instant> = None;
    let mut ipv6_fragments = 0usize;
    let mut timed_out = false;
    let old_ctx = primary.context;

    // 3. Autonomous detection + recovery loop.
    loop {
        let now = Instant::now();
        if now >= hard_deadline {
            timed_out = true;
            break;
        }
        primary.drain_acks(|| {});
        if let Some((sb, _)) = &mut standby_pair {
            sb.send_probe_if_due(now, true);
            sb.drain_acks(|| {});
        }
        if detected_at.is_none() {
            primary.send_probe_if_due(now, true);
            let primary_failed = matches!(
                primary.detector.health(now, true),
                PathHealthState::Failed { .. }
            );
            let standby_also_failed = if is_sim {
                standby_pair.as_mut().is_some_and(|(sb, _)| {
                    matches!(
                        sb.detector.health(now, true),
                        PathHealthState::Failed { .. }
                    )
                })
            } else {
                true
            };
            if primary_failed && standby_also_failed {
                detected_at = Some(now);
                // Perform failover strictly after autonomous failure detection.
                let next_pair = if is_hot && let Some((mut sb, sb_ctrl)) = standby_pair.take() {
                    if sb.detector.is_fresh_standby(now, true, true, true) {
                        dial_role = "hot_standby";
                        (sb, sb_ctrl)
                    } else {
                        hot_fell_back_to_cold = true;
                        dial_role = "client";
                        retired_standby = Some(sb);
                        generation += 1;
                        epochs = [epochs[0] + 1, epochs[1]];
                        let eps_new = [pair.endpoint(0, new_mtu), pair.endpoint(1, new_mtu)];
                        let (mut cold, cold_ctrl) = LivePath::open_with_control(
                            pair,
                            eps_new,
                            new_mtu,
                            new_rtt,
                            0,
                            biz_src,
                            generation,
                            epochs,
                            false,
                            deliver_tx.clone(),
                            false,
                        )
                        .await;
                        if !wait_fresh_single(&mut cold, hard_deadline).await {
                            timed_out = true;
                            active_new = Some((cold, cold_ctrl));
                            break;
                        }
                        (cold, cold_ctrl)
                    }
                } else {
                    if let Some((sb, _)) = standby_pair.take() {
                        retired_standby = Some(sb);
                    }
                    generation += 1;
                    let client = if spec.server_redial { 1 } else { 0 };
                    epochs = if spec.crossed_dial {
                        [epochs[0] + 1, epochs[1] + 1]
                    } else {
                        let mut e = epochs;
                        e[client] += 1;
                        e
                    };
                    let eps_new = [pair.endpoint(0, new_mtu), pair.endpoint(1, new_mtu)];
                    let (mut cold, cold_ctrl) = LivePath::open_with_control(
                        pair,
                        eps_new,
                        new_mtu,
                        new_rtt,
                        client,
                        biz_src,
                        generation,
                        epochs,
                        spec.crossed_dial,
                        deliver_tx.clone(),
                        false,
                    )
                    .await;
                    // Verify initial Probe/ProbeAck on the cold path before admitting data.
                    let probe_ok = wait_fresh_single(&mut cold, hard_deadline).await;
                    if !probe_ok {
                        timed_out = true;
                        active_new = Some((cold, cold_ctrl));
                        break;
                    }
                    (cold, cold_ctrl)
                };

                let (new_path, new_ctrl) = next_pair;
                let ctx = new_path.context;
                let expected_client = if spec.crossed_dial {
                    if pair.id(0).0 < pair.id(1).0 { 0 } else { 1 }
                } else if is_hot {
                    0
                } else if spec.server_redial {
                    1
                } else {
                    0
                };
                if ctx.client != pair.id(expected_client)
                    || ctx.server != pair.id(1 - expected_client)
                    || ctx.generation != generation
                {
                    wrong_binds += 1;
                }
                let stats = new_path.src_conn().stats().path;
                let srtt_ok = new_path
                    .detector
                    .srtt()
                    .is_some_and(|r| r >= Duration::from_millis(new_rtt * 8 / 10));
                if stats.current_mtu != new_mtu || !srtt_ok {
                    inherited_state += 1;
                }
                receiver.switch_context(ctx);
                active_new = Some((new_path, new_ctrl));
            }
        } else if let Some((new_path, _)) = &mut active_new {
            new_path.send_probe_if_due(now, true);
            new_path.drain_acks(|| {});
        }

        if now >= next_data {
            let slot = slot_at(pre_start, now);
            let plan_at = slot_deadline(pre_start, slot);
            seq += 1;
            let payload = make_ipv6_packet(pair, biz_src, seq);
            if let Some((new_path, _)) = &mut active_new {
                let cap = cap_for_mtu(new_path.mtu, new_path.src_conn().max_datagram_size());
                new_path.send_ipv6(seq, payload.clone(), cap, now);
            } else {
                let cap = cap_for_mtu(primary.mtu, primary.src_conn().max_datagram_size());
                primary.send_ipv6(seq, payload.clone(), cap, now);
            }
            planned.insert(seq, (plan_at, payload));
            next_slot = slot + 1;
            next_data = slot_deadline(pre_start, next_slot);
        }

        while let Ok(d) = deliver_rx.try_recv() {
            if let Some(accepted) = receiver.accept(d)
                && let Some((plan_at, expected)) = planned.get(&accepted.seq)
                && &accepted.payload == expected
                && accepted.ctx != old_ctx
                && *plan_at >= fault_injected_at
                && recovery_arrived_at.is_none()
            {
                first_post_plan_at = Some(*plan_at);
                recovery_arrived_at = Some(accepted.arrived_at);
                ipv6_fragments = accepted.frag_count;
            }
        }
        if recovery_arrived_at.is_some() {
            break;
        }

        let probe_wake = primary.detector.next_deadline().unwrap_or(hard_deadline);
        let wake = next_data
            .min(primary.next_probe_due)
            .min(probe_wake)
            .min(hard_deadline)
            .min(now + Duration::from_millis(5));
        tokio::select! {
            _ = sleep_until(wake.into()) => {}
            Some((id, at)) = primary.ack_rx.recv() => { primary.handle_ack(id, at, || {}); }
            Some(d) = deliver_rx.recv() => {
                if let Some(accepted) = receiver.accept(d)
                    && let Some((plan_at, expected)) = planned.get(&accepted.seq)
                    && &accepted.payload == expected
                    && accepted.ctx != old_ctx
                    && *plan_at >= fault_injected_at
                    && recovery_arrived_at.is_none()
                {
                    first_post_plan_at = Some(*plan_at);
                    recovery_arrived_at = Some(accepted.arrived_at);
                    ipv6_fragments = accepted.frag_count;
                    break;
                }
            }
        }
    }

    // Exercise the exact SessionReceiver context guard with a late event from the retired context.
    if let Some(payload) = stale_sample_payload {
        let before_dropped = receiver.stale_dropped;
        receiver.inject_stale_probe(Delivered {
            ctx: old_ctx,
            seq: 900_000 + seq,
            payload,
            frag_count: 1,
            arrived_at: Instant::now(),
        });
        if receiver.current_ctx != old_ctx && receiver.stale_dropped == before_dropped {
            receiver.stale_accepted += 1;
        }
    }

    // 4. Post-fault steady window (>= 1.0 s) on the recovered path.
    let mut post_fault_window_ns = 0u64;
    let mut end_instant = Instant::now();
    if let Some((new_path, _)) = &mut active_new
        && !timed_out
    {
        let post_start = Instant::now();
        while Instant::now().duration_since(post_start) < STEADY_WINDOW {
            let now = Instant::now();
            new_path.send_probe_if_due(now, true);
            new_path.drain_acks(|| {});
            if now >= next_data {
                let slot = slot_at(pre_start, now);
                let plan_at = slot_deadline(pre_start, slot);
                seq += 1;
                let payload = make_ipv6_packet(pair, biz_src, seq);
                let cap = cap_for_mtu(new_path.mtu, new_path.src_conn().max_datagram_size());
                new_path.send_ipv6(seq, payload.clone(), cap, now);
                planned.insert(seq, (plan_at, payload));
                next_slot = slot + 1;
                next_data = slot_deadline(pre_start, next_slot);
            }
            while let Ok(d) = deliver_rx.try_recv() {
                let _ = receiver.accept(d);
            }
            let wake = next_data
                .min(new_path.next_probe_due)
                .min(post_start + STEADY_WINDOW + Duration::from_millis(5));
            tokio::select! {
                _ = sleep_until(wake.into()) => {}
                Some((id, at)) = new_path.ack_rx.recv() => { new_path.handle_ack(id, at, || {}); }
                Some(d) = deliver_rx.recv() => { let _ = receiver.accept(d); }
            }
        }
        end_instant = Instant::now();
        post_fault_window_ns = end_instant.duration_since(post_start).as_nanos() as u64;
    }

    // Drain any already-arrived packets before closing endpoints.
    while let Ok(d) = deliver_rx.try_recv() {
        let _ = receiver.accept(d);
    }

    let planned_packets = slot_at(pre_start, end_instant) + 1;
    let sent_packets = seq;
    let unsent_packets = planned_packets.saturating_sub(sent_packets);
    let delivered_packets = receiver.delivered_count();

    // 5. Retire all endpoints and verify zero leaked connections.
    leaked_connections += primary.retire().await as u64;
    if let Some((sb, _)) = standby_pair {
        leaked_connections += sb.retire().await as u64;
    }
    if let Some(sb) = retired_standby {
        leaked_connections += sb.retire().await as u64;
    }
    if let Some((np, _)) = active_new {
        leaked_connections += np.retire().await as u64;
    }

    let fault_ns = sink.now_ns(fault_injected_at);
    let det_ns = detected_at.map_or(fault_ns, |d| sink.now_ns(d));
    let plan_ns = first_post_plan_at.map_or(0, |p| sink.now_ns(p));
    let recovery_ns = recovery_arrived_at.map_or(budget.as_nanos() as u64, |r| {
        r.saturating_duration_since(fault_injected_at).as_nanos() as u64
    });
    let extra_json = match spec.extra_case {
        Some(v) => format!("\"{v}\""),
        None => "null".into(),
    };
    sink.write_line(&format!(
        "{{\"kind\":\"switch\",\"switch_id\":{},\"mode\":\"{}\",\"dial_role\":\"{}\",\"hot_fell_back_to_cold\":{},\"business_dir\":\"{}\",\"carrier_dir\":\"{}\",\"fault_type\":\"{}\",\"extra_case\":{},\"timeout_budget_ns\":{},\"timed_out\":{},\"target_mtu\":{},\"ipv6_fragments\":{},\"fault_injected_ns\":{},\"detected_ns\":{},\"first_post_fault_packet_plan_ns\":{},\"recovery_ns\":{},\"pre_fault_window_ns\":{},\"post_fault_window_ns\":{},\"planned_packets\":{},\"sent_packets\":{},\"unsent_packets\":{},\"delivered_packets\":{},\"wrong_binds\":{},\"inherited_state\":{},\"duplicates\":{},\"stale_accepted\":{},\"leaked_connections\":{}}}",
        spec.switch_id,
        spec.mode,
        dial_role,
        hot_fell_back_to_cold,
        BDIRS[spec.bdir_idx],
        CDIRS[spec.cdir_idx],
        FTYPES[spec.ftype_idx],
        extra_json,
        budget.as_nanos() as u64,
        timed_out,
        new_mtu,
        ipv6_fragments,
        fault_ns,
        det_ns,
        plan_ns,
        recovery_ns,
        pre_fault_window_ns,
        post_fault_window_ns,
        planned_packets,
        sent_packets,
        unsent_packets,
        delivered_packets,
        wrong_binds,
        inherited_state,
        receiver.duplicates,
        receiver.stale_accepted,
        leaked_connections
    ));

    if timed_out {
        return Err(format!(
            "switch {} timed out after {budget:?}",
            spec.switch_id
        ));
    }
    Ok(())
}

async fn wait_fresh_single(path: &mut LivePath, deadline: Instant) -> bool {
    while Instant::now() < deadline {
        let now = Instant::now();
        path.send_probe_if_due(now, true);
        path.drain_acks(|| {});
        if path.detector.srtt().is_some() {
            return true;
        }
        let wake = path
            .next_probe_due
            .min(now + Duration::from_millis(5))
            .min(deadline);
        tokio::select! {
            _ = sleep_until(wake.into()) => {}
            Some((id, at)) = path.ack_rx.recv() => {
                path.handle_ack(id, at, || {});
            }
        }
    }
    false
}

async fn run_black_hole(
    pair: &Pair,
    trial_id: u64,
    bdir_idx: usize,
    rtt_ms: u64,
    sink: &JsonlSink,
) -> Result<(), String> {
    let biz_src = bdir_idx;
    let (deliver_tx, mut deliver_rx) = mpsc::channel::<Delivered>(2048);
    let eps = [pair.endpoint(0, 1400), pair.endpoint(1, 1400)];
    let (mut path, ctrl) = LivePath::open_with_control(
        pair,
        eps,
        1400,
        rtt_ms,
        0,
        biz_src,
        1,
        [1, 1],
        false,
        deliver_tx,
        true,
    )
    .await;
    let mut leaked_connections = 0u64;
    if !wait_fresh(&mut path).await {
        let leaks = path.retire().await;
        return Err(format!(
            "black_hole {trial_id}: initial probe failed (leaked_connections={leaks})"
        ));
    }

    let mut bh = MtuBlackHoleDetector::new(SAFE_1200_CAP, INITIAL_1400_CAP);
    let mut sent_len: HashMap<u64, usize> = HashMap::new();
    let mut planned: HashMap<u64, (Instant, Bytes)> = HashMap::new();
    let mut delivered_seqs: HashSet<u64> = HashSet::new();
    let mut duplicates = 0u64;
    let mut seq = 0u64;

    // 1. Pre-fault steady traffic (1280 B IPv6 unfragmented => 1296 B wire frame).
    let pre_start = Instant::now();
    let mut next_data = pre_start;
    let mut pre_ok = 0u64;
    while Instant::now().duration_since(pre_start) < STEADY_WINDOW || pre_ok == 0 {
        let now = Instant::now();
        path.send_probe_if_due(now, true);
        path.drain_acks(|| bh.on_small_probe_timely_ack());
        if let Some(fb_rx) = &mut path.fb_rx {
            while let Ok(ack_seq) = fb_rx.try_recv() {
                if let Some(len) = sent_len.remove(&ack_seq) {
                    bh.on_large_confirmed(len);
                }
            }
        }
        if now >= next_data {
            seq += 1;
            let payload = make_ipv6_packet(pair, biz_src, seq);
            let (_, max_len) = path.send_ipv6(seq, payload.clone(), bh.active_cap(), now);
            bh.on_large_sent(max_len, now);
            sent_len.insert(seq, max_len);
            planned.insert(seq, (now, payload));
            next_data = now + DATA_INTERVAL;
        }
        while let Ok(d) = deliver_rx.try_recv() {
            if !delivered_seqs.insert(d.seq) {
                duplicates += 1;
            } else if d.frag_count == 1 {
                pre_ok += 1;
            }
        }
        tokio::select! {
            _ = sleep_until(next_data.min(path.next_probe_due).into()) => {}
            Some((id, at)) = path.ack_rx.recv() => {
                path.handle_ack(id, at, || bh.on_small_probe_timely_ack());
            }
            Some(d) = deliver_rx.recv() => {
                if !delivered_seqs.insert(d.seq) {
                    duplicates += 1;
                } else if d.frag_count == 1 {
                    pre_ok += 1;
                }
            }
        }
    }

    // 2. Lower hidden outer-UDP MTU ceiling 1400 -> 1200 silently.
    let fault_injected_at = Instant::now();
    ctrl.set_mtu(1200);
    let hard_deadline = fault_injected_at + BLACK_HOLE_BUDGET;
    let mut detected_at: Option<Instant> = None;
    let mut recovered_at: Option<Instant> = None;
    let mut post_fragments = 0usize;
    let mut timed_out = false;
    let mut post_fault_planned = 0u64;
    let mut post_fault_delivered = 0u64;

    loop {
        let now = Instant::now();
        if now >= hard_deadline {
            timed_out = true;
            break;
        }
        path.send_probe_if_due(now, true);
        path.drain_acks(|| bh.on_small_probe_timely_ack());
        if let Some(fb_rx) = &mut path.fb_rx {
            while let Ok(ack_seq) = fb_rx.try_recv() {
                if let Some(len) = sent_len.remove(&ack_seq) {
                    bh.on_large_confirmed(len);
                }
            }
        }
        let health = path.detector.health(now, true);
        let small_healthy = matches!(health, PathHealthState::Healthy);
        if detected_at.is_none() && bh.check(now, path.detector.current_timeout(), small_healthy) {
            detected_at = Some(now);
            // Send immediately under the newly clamped safe cap (1140 B => 2 fragments).
            seq += 1;
            let payload = make_ipv6_packet(pair, biz_src, seq);
            let (_, max_len) = path.send_ipv6(seq, payload.clone(), bh.active_cap(), now);
            sent_len.insert(seq, max_len);
            planned.insert(seq, (now, payload));
            post_fault_planned += 1;
            next_data = now + DATA_INTERVAL;
        }
        if now >= next_data {
            seq += 1;
            let payload = make_ipv6_packet(pair, biz_src, seq);
            let (_, max_len) = path.send_ipv6(seq, payload.clone(), bh.active_cap(), now);
            bh.on_large_sent(max_len, now);
            sent_len.insert(seq, max_len);
            planned.insert(seq, (now, payload));
            post_fault_planned += 1;
            next_data = now + DATA_INTERVAL;
        }
        while let Ok(d) = deliver_rx.try_recv() {
            if !delivered_seqs.insert(d.seq) {
                duplicates += 1;
                continue;
            }
            if let Some((plan_at, expected)) = planned.get(&d.seq)
                && &d.payload == expected
                && *plan_at >= fault_injected_at
            {
                post_fault_delivered += 1;
                if detected_at.is_some() && d.frag_count >= 2 && recovered_at.is_none() {
                    recovered_at = Some(d.arrived_at);
                    post_fragments = d.frag_count;
                }
            }
        }
        if recovered_at.is_some() {
            break;
        }
        tokio::select! {
            _ = sleep_until(next_data.min(path.next_probe_due).min(now + Duration::from_millis(5)).into()) => {}
            Some((id, at)) = path.ack_rx.recv() => {
                path.handle_ack(id, at, || bh.on_small_probe_timely_ack());
            }
            Some(d) = deliver_rx.recv() => {
                if !delivered_seqs.insert(d.seq) {
                    duplicates += 1;
                } else if let Some((plan_at, expected)) = planned.get(&d.seq)
                    && &d.payload == expected
                    && *plan_at >= fault_injected_at
                {
                    post_fault_delivered += 1;
                    if detected_at.is_some() && d.frag_count >= 2 && recovered_at.is_none() {
                        recovered_at = Some(d.arrived_at);
                        post_fragments = d.frag_count;
                        break;
                    }
                }
            }
        }
    }

    leaked_connections += path.retire().await as u64;
    let fault_ns = sink.now_ns(fault_injected_at);
    let det_ns = detected_at.map_or(fault_ns, |d| sink.now_ns(d));
    let recovery_ns = recovered_at.map_or(BLACK_HOLE_BUDGET.as_nanos() as u64, |r| {
        r.saturating_duration_since(fault_injected_at).as_nanos() as u64
    });
    let missing_packets = post_fault_planned.saturating_sub(post_fault_delivered);
    let recovered_with_fragments = recovered_at.is_some() && post_fragments >= 2;

    sink.write_line(&format!(
        "{{\"kind\":\"black_hole\",\"trial_id\":{},\"business_dir\":\"{}\",\"rtt_ms\":{},\"timeout_budget_ns\":{},\"timed_out\":{},\"fault_injected_ns\":{},\"detected_ns\":{},\"recovery_ns\":{},\"missing_packets\":{},\"recovered_with_fragments\":{},\"post_fragments\":{},\"wrong_binds\":0,\"duplicates\":{},\"leaked_connections\":{}}}",
        trial_id,
        BDIRS[bdir_idx],
        rtt_ms,
        BLACK_HOLE_BUDGET.as_nanos() as u64,
        timed_out,
        fault_ns,
        det_ns,
        recovery_ns,
        missing_packets,
        recovered_with_fragments,
        post_fragments,
        duplicates,
        leaked_connections
    ));

    if timed_out || !recovered_with_fragments {
        return Err(format!(
            "black_hole {trial_id} failed: timed_out={timed_out} frags={post_fragments}"
        ));
    }
    Ok(())
}

async fn run_matrix(
    hot_count: usize,
    cold_count: usize,
    sim_count: usize,
    bh_count: usize,
    shards: usize,
) {
    let sink = JsonlSink::from_env();
    let mut specs = Vec::with_capacity(hot_count + cold_count + sim_count);
    let mut sid = 1u64;
    for i in 0..hot_count {
        specs.push(SwitchSpec {
            switch_id: sid,
            mode: "hot",
            bdir_idx: (i >> 2) & 1,
            cdir_idx: (i >> 1) & 1,
            ftype_idx: i & 1,
            extra_case: None,
            server_redial: false,
            crossed_dial: false,
        });
        sid += 1;
    }
    for i in 0..cold_count {
        let role = i % 3;
        specs.push(SwitchSpec {
            switch_id: sid,
            mode: "cold",
            bdir_idx: (i >> 2) & 1,
            cdir_idx: (i >> 1) & 1,
            ftype_idx: i & 1,
            extra_case: None,
            server_redial: role == 1,
            crossed_dial: role == 2,
        });
        sid += 1;
    }
    for i in 0..sim_count {
        specs.push(SwitchSpec {
            switch_id: sid,
            mode: "cold",
            bdir_idx: i & 1,
            cdir_idx: (i >> 1) & 1,
            ftype_idx: 0,
            extra_case: Some("simultaneous_outage"),
            server_redial: false,
            crossed_dial: true,
        });
        sid += 1;
    }

    let mut bh_specs = Vec::with_capacity(bh_count);
    for i in 0..bh_count {
        bh_specs.push((
            i as u64 + 1,
            (i >> 1) & 1,
            if i & 1 == 0 { 25u64 } else { 150u64 },
        ));
    }

    let mut switch_buckets: Vec<Vec<SwitchSpec>> = (0..shards).map(|_| Vec::new()).collect();
    for (idx, s) in specs.into_iter().enumerate() {
        switch_buckets[idx % shards].push(s);
    }
    let mut bh_buckets: Vec<Vec<(u64, usize, u64)>> = (0..shards).map(|_| Vec::new()).collect();
    for (idx, b) in bh_specs.into_iter().enumerate() {
        bh_buckets[idx % shards].push(b);
    }

    let mut handles = Vec::with_capacity(shards);
    for (sw_list, bh_list) in switch_buckets.into_iter().zip(bh_buckets) {
        let sink = sink.clone();
        handles.push(tokio::spawn(async move {
            let pair = Pair::new();
            let mut errors = Vec::new();
            for s in sw_list {
                if let Err(e) = run_switch(&pair, s, &sink).await {
                    errors.push(e);
                }
            }
            for (tid, bdir, rtt) in bh_list {
                if let Err(e) = run_black_hole(&pair, tid, bdir, rtt, &sink).await {
                    errors.push(e);
                }
            }
            errors
        }));
    }

    let mut all_errors = Vec::new();
    for h in handles {
        all_errors.extend(h.await.unwrap());
    }
    sink.flush();
    assert!(all_errors.is_empty(), "S2-1 failures: {all_errors:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn s2_1_auto_detect_smoke() {
    timeout(Duration::from_secs(120), run_matrix(8, 8, 2, 4, 8))
        .await
        .expect("s2_1_auto_detect_smoke timed out");
}

#[test]
fn saturated_probe_channel_reports_local_blocked_not_failed() {
    let (probe_tx, _probe_rx) = mpsc::channel::<ProbeReservation>(1);
    let mut detector = ProbeDetector::new();
    let t0 = Instant::now();
    let mut reserved_ids = VecDeque::new();

    // Fill the single channel slot and leave it unconsumed so subsequent sends hit local saturation.
    let first = detector.reserve_probe(t0).unwrap();
    let first_id = first.id();
    probe_tx.try_send(first).unwrap();
    reserved_ids.push_back(first_id);

    let block_start = t0 + Duration::from_millis(50);
    for step in 0..=20u64 {
        let now = block_start + Duration::from_millis(step * 50);
        match detector.reserve_probe(now) {
            Ok(res) => {
                let id = res.id();
                match probe_tx.try_send(res) {
                    Ok(()) => reserved_ids.push_back(id),
                    Err(
                        mpsc::error::TrySendError::Full(r) | mpsc::error::TrySendError::Closed(r),
                    ) => {
                        assert!(detector.cancel_probe_reservation(r, now));
                    }
                }
            }
            Err(_) => detector.on_local_send_blocked(now),
        }
        assert_eq!(detector.pending_len(), 0);
        assert_eq!(detector.consecutive_misses(), 0);
    }

    assert_eq!(
        detector.health(block_start + Duration::from_millis(1_000), true),
        PathHealthState::LocalBlocked { since: block_start }
    );
    assert_eq!(detector.consecutive_misses(), 0);
    assert_eq!(reserved_ids.len(), 1);
    assert_eq!(
        detector.cancel_all_reserved(block_start + Duration::from_millis(1_000)),
        1
    );
    assert_eq!(detector.reserved_len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "explicit timed Gate 2 S2-1 auto-detection experiment (1000 switches + black-hole)"]
async fn gate2_s2_1_auto_1000() {
    timeout(Duration::from_secs(1200), run_matrix(500, 500, 16, 16, 8))
        .await
        .expect("gate2_s2_1_auto_1000 timed out");
}
