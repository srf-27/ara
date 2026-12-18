//! Test only: count metadata on the existing loopback path, never inspect packet contents.
#[path = "polls.rs"]
mod polls;
use crate::link::Stage;
use quinn::{
    AsyncUdpSocket, ConnectionStats, Endpoint, EndpointConfig, ServerConfig, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    cell::{Cell, RefCell},
    io::{self, IoSliceMut},
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::Instant,
};

#[derive(Default, Copy, Clone, Debug, PartialEq, Eq)]
struct Count {
    packets: u64,
    bytes: u64,
}

impl Count {
    fn minus(self, other: Self) -> Option<Self> {
        Some(Self {
            packets: self.packets.checked_sub(other.packets)?,
            bytes: self.bytes.checked_sub(other.bytes)?,
        })
    }
}

#[derive(Default, Debug)]
struct Receiver {
    hop: OnceLock<SocketAddr>,
    polls: Option<Box<Mutex<polls::Series>>>,
    packets: AtomicU64,
    bytes: AtomicU64,
    batches: AtomicU64,
    records: AtomicU64,
    invalid: AtomicU64,
}

impl Receiver {
    fn record(&self, meta: &[RecvMeta]) {
        let mut total = Count::default();
        let source = self.hop.get();
        for m in meta {
            if Some(&m.addr) != source || m.len == 0 || m.stride == 0 {
                self.invalid.fetch_add(1, Relaxed);
                continue;
            }
            // Same boundaries as Quinn Endpoint::poll_socket, including a short final segment.
            total.packets += m.len.div_ceil(m.stride) as u64;
            total.bytes += m.len as u64;
        }
        self.packets.fetch_add(total.packets, Relaxed);
        self.bytes.fetch_add(total.bytes, Relaxed);
        self.records.fetch_add(meta.len() as u64, Relaxed);
        self.batches.fetch_add(1, Relaxed);
    }

    fn count(&self) -> Count {
        Count {
            packets: self.packets.load(Relaxed),
            bytes: self.bytes.load(Relaxed),
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct NativeSend {
    to: SocketAddr,
    packets: AtomicU64,
    bytes: AtomicU64,
}

#[derive(Debug)]
struct Observed {
    socket: Arc<dyn AsyncUdpSocket>,
    rx: Arc<Receiver>,
    #[cfg(target_os = "linux")]
    native: Option<Arc<NativeSend>>,
}

#[cfg(target_os = "linux")]
pub(in super::super) struct NativeWire {
    rx: Arc<Receiver>,
    tx: Arc<NativeSend>,
}

#[cfg(target_os = "linux")]
impl NativeWire {
    pub(in super::super) fn new(peer: SocketAddr) -> Self {
        let rx = Arc::new(Receiver::default());
        rx.hop.set(peer).unwrap();
        let tx = Arc::new(NativeSend {
            to: peer,
            packets: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
        });
        Self { rx, tx }
    }

    pub(in super::super) fn listen(
        &self,
        socket: UdpSocket,
        config: ServerConfig,
    ) -> io::Result<Endpoint> {
        let runtime = quinn::default_runtime().ok_or_else(|| io::Error::other("no runtime"))?;
        let socket = Arc::new(Observed {
            socket: runtime.wrap_udp_socket(socket)?,
            rx: self.rx.clone(),
            native: Some(self.tx.clone()),
        });
        Endpoint::new_with_abstract_socket(EndpointConfig::default(), Some(config), socket, runtime)
    }

    // Quinn's UDP wrapper reports offered packets; independent qdisc counters certify admission.
    pub(super) fn reported_offered(&self) -> (u64, u64) {
        (self.tx.packets.load(Relaxed), self.tx.bytes.load(Relaxed))
    }

    pub(in super::super) fn report(&self, i: usize) -> io::Result<()> {
        let rx = self.rx.count();
        let invalid = self.rx.invalid.load(Relaxed);
        println!(
            "C5_VETH_UDP side={i} sent_packets={} sent_bytes={} recv_packets={} recv_bytes={} invalid={invalid}",
            self.tx.packets.load(Relaxed),
            self.tx.bytes.load(Relaxed),
            rx.packets,
            rx.bytes
        );
        if invalid != 0 {
            return Err(io::Error::other("veth UDP sources or metadata invalid"));
        }
        Ok(())
    }
}

impl AsyncUdpSocket for Observed {
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let probe = self.rx.polls.as_ref().map(|p| (p, Instant::now()));
        let result = self.socket.poll_recv(cx, bufs, meta);
        if let Poll::Ready(Ok(n)) = result {
            if let Some(batch) = meta.get(..n) {
                self.rx.record(batch);
            } else {
                self.rx.invalid.fetch_add(1, Relaxed);
            }
        }
        if let Some((p, at)) = probe {
            p.try_lock().unwrap().record(at, &result, self.rx.count());
        }
        result
    }

    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.socket.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(sent) = &self.native {
            if transmit.destination != sent.to
                || transmit.contents.is_empty()
                || transmit.segment_size.is_some()
            {
                return Err(io::Error::other(
                    "unexpected native veth destination or segmentation",
                ));
            }
            self.socket.try_send(transmit)?;
            sent.packets.fetch_add(1, Relaxed);
            sent.bytes
                .fetch_add(transmit.contents.len() as u64, Relaxed);
            return Ok(());
        }
        self.socket.try_send(transmit)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.socket.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.socket.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }
}

#[derive(Default)]
struct Direction {
    hop_in: Cell<Count>,
    injected: Cell<Count>,
    hop_out: Cell<Count>,
    rx: Arc<Receiver>,
}

struct Snapshot {
    hop_in: Count,
    injected: Count,
    hop_out: Count,
    endpoint_rx: Count,
    batches: u64,
    records: u64,
    invalid: u64,
    quinn_tx: Count,
    quinn_rx: Count,
    datagram_rx: u64,
}

// One current-thread runtime per arm: no task can interleave with a snapshot.
// The async socket trait requires Send + Sync even here, hence the relaxed atomics.
pub(super) struct Ledger {
    pub(super) tape: Option<super::stream::Tape>,
    directions: [Direction; 2],
    rows: RefCell<Vec<[Snapshot; 2]>>,
}

pub(super) const BUFFERED_RECV_CAPACITY: usize = 4 << 20;

pub(super) fn set_receive_capacity(handle: &socket2::SockRef<'_>, target: usize) -> io::Result<()> {
    // Linux reports twice the requested value; measure the same readback on every OS.
    let scale = if cfg!(target_os = "linux") { 2 } else { 1 };
    if target == 0 || target > i32::MAX as usize || !target.is_multiple_of(scale) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid receive capacity",
        ));
    }
    let requested = target / scale;
    handle.set_recv_buffer_size(requested)?;
    let actual = handle.recv_buffer_size()?;
    if actual != target {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "non-comparable SO_RCVBUF: requested={requested} actual={actual} required={target}"
            ),
        ));
    }
    Ok(())
}

fn receive_capacity(i: usize, socket: &UdpSocket, buffered: bool) -> io::Result<()> {
    let handle = socket2::SockRef::from(socket);
    let capacity = handle.recv_buffer_size()?;
    println!("endpoint={i} pre_wrap_receive_capacity={capacity}");
    if buffered {
        set_receive_capacity(&handle, BUFFERED_RECV_CAPACITY)
            .map_err(|e| io::Error::new(e.kind(), format!("endpoint={i} {e}")))?;
        println!("endpoint={i} actual_rcvbuf={BUFFERED_RECV_CAPACITY}");
    }
    Ok(())
}

pub(super) fn bind_endpoint(i: usize, buffered: bool) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    receive_capacity(i, &socket, buffered)?;
    Ok(socket)
}

#[cfg(target_os = "linux")]
#[test]
fn linux_receive_capacity_normalizes_kernel_doubling() {
    let socket = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let handle = socket2::SockRef::from(&socket);
    const SMALL: usize = 32 * 1024;
    handle.set_recv_buffer_size(SMALL).unwrap();
    let direct = handle.recv_buffer_size().unwrap();
    set_receive_capacity(&handle, SMALL).unwrap();
    let normalized = handle.recv_buffer_size().unwrap();
    println!("linux_so_rcvbuf direct={direct} normalized={normalized} target={SMALL}");
    assert_eq!(direct, SMALL * 2);
    assert_eq!(normalized, SMALL);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_buffered_endpoint_reports_a_clamped_preflight() {
    let socket = bind_endpoint(0, false).unwrap();
    let handle = socket2::SockRef::from(&socket);
    handle
        .set_recv_buffer_size(BUFFERED_RECV_CAPACITY / 2)
        .unwrap();
    let actual = handle.recv_buffer_size().unwrap();
    let result = bind_endpoint(1, true);
    if actual == BUFFERED_RECV_CAPACITY {
        assert_eq!(
            socket2::SockRef::from(&result.unwrap())
                .recv_buffer_size()
                .unwrap(),
            BUFFERED_RECV_CAPACITY,
        );
    } else {
        let err = result.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(err.to_string().contains(&format!("actual={actual}")));
        assert!(
            err.to_string()
                .contains(&format!("required={BUFFERED_RECV_CAPACITY}"))
        );
        println!("expected invalid preflight: {err}");
    }
}

#[cfg(windows)]
#[test]
fn receive_capacity_is_opt_in_and_verified_on_an_unbound_socket() {
    use socket2::{Domain, Socket, Type};
    let socket: UdpSocket = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap().into();
    let handle = socket2::SockRef::from(&socket);
    let before = handle.recv_buffer_size().unwrap();
    receive_capacity(0, &socket, false).unwrap();
    assert_eq!(handle.recv_buffer_size().unwrap(), before);
    receive_capacity(1, &socket, true).unwrap();
    assert_eq!(handle.recv_buffer_size().unwrap(), 4_194_304);
}

impl Ledger {
    pub(super) fn new() -> Self {
        Self {
            tape: None,
            directions: Default::default(),
            rows: RefCell::new(Vec::with_capacity(super::COLD + super::WARM + 2)),
        }
    }

    pub(super) fn with_polls() -> Self {
        let mut ledger = Self::new();
        for d in &mut ledger.directions {
            let rx = Arc::get_mut(&mut d.rx).unwrap();
            rx.polls = Some(Box::new(Mutex::new(polls::Series::new())));
        }
        ledger
    }

    pub(super) fn polls_usable(&self) -> bool {
        self.directions.iter().all(|d| {
            d.rx.polls
                .as_ref()
                .is_some_and(|p| p.try_lock().unwrap().usable())
        })
    }

    pub(super) fn listen(
        &self,
        i: usize,
        config: ServerConfig,
        socket: UdpSocket,
    ) -> io::Result<Endpoint> {
        assert!(socket.local_addr()?.ip().is_loopback());
        let runtime = quinn::default_runtime().ok_or_else(|| io::Error::other("no runtime"))?;
        let socket = Arc::new(Observed {
            socket: runtime.wrap_udp_socket(socket)?,
            rx: self.directions[1 - i].rx.clone(),
            #[cfg(target_os = "linux")]
            native: None,
        });
        Endpoint::new_with_abstract_socket(EndpointConfig::default(), Some(config), socket, runtime)
    }

    pub(super) fn set_hop(&self, addr: SocketAddr) {
        assert!(addr.ip().is_loopback());
        for d in &self.directions {
            d.rx.hop.set(addr).unwrap();
        }
    }

    pub(super) fn observe(&self, i: usize, stage: Stage, len: usize) {
        let d = &self.directions[i];
        let counter = match stage {
            Stage::In => &d.hop_in,
            Stage::Injected => &d.injected,
            Stage::Out => &d.hop_out,
        };
        let mut c = counter.get();
        c.packets += 1;
        c.bytes += len as u64;
        counter.set(c);
        if let Stage::Out = stage
            && let Some(p) = &d.rx.polls
        {
            p.try_lock().unwrap().out = c;
        }
    }

    pub(super) fn sample(&self, stats: &[ConnectionStats; 2], at: Instant) {
        let rows = [0, 1].map(|i| {
            let d = &self.directions[i];
            let src = &stats[i];
            let dst = &stats[1 - i];
            let snapshot = Snapshot {
                hop_in: d.hop_in.get(),
                injected: d.injected.get(),
                hop_out: d.hop_out.get(),
                endpoint_rx: d.rx.count(),
                batches: d.rx.batches.load(Relaxed),
                records: d.rx.records.load(Relaxed),
                invalid: d.rx.invalid.load(Relaxed),
                quinn_tx: Count {
                    packets: src.udp_tx.datagrams,
                    bytes: src.udp_tx.bytes,
                },
                quinn_rx: Count {
                    packets: dst.udp_rx.datagrams,
                    bytes: dst.udp_rx.bytes,
                },
                datagram_rx: dst.frame_rx.datagram,
            };
            if let Some(p) = &d.rx.polls {
                p.try_lock().unwrap().sample(at, &snapshot);
            }
            snapshot
        });
        self.rows.borrow_mut().push(rows);
    }

    // After FIN, a successful loopback send may still be waiting in the receiving socket.
    // This wait is outside the throughput window and inside the existing per-arm timeout.
    pub(super) async fn settle_socket_cut(&self, budget: std::time::Duration) -> bool {
        let deadline = tokio::time::Instant::now() + budget;
        while self
            .directions
            .iter()
            .any(|d| d.hop_out.get() != d.rx.count())
        {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return false;
            }
            tokio::time::sleep_until(deadline.min(now + std::time::Duration::from_millis(1))).await;
        }
        true
    }

    // The screen uses a common cutoff, not the later watch-channel shutdown.
    pub(super) fn screen_ready(&self, loss: bool, raw: &[super::RawCounts; 2]) -> bool {
        let rows = self.rows.borrow();
        let last = super::COLD + super::WARM;
        rows.len() == last + 2
            && (0..2).all(|i| {
                let start = &rows[0][i];
                let end = &rows[last + 1][i];
                let received = end.endpoint_rx.minus(start.endpoint_rx);
                end.invalid == 0
                    && start.injected == Count::default()
                    && (rows[last][i].injected.packets > 0) == loss
                    && (end.injected.packets > 0) == loss
                    && end
                        .hop_in
                        .minus(end.injected)
                        .and_then(|c| c.minus(end.hop_out))
                        .is_some()
                    && end.quinn_tx == end.hop_in
                    && end.hop_out == end.endpoint_rx
                    && received.is_some_and(|n| n.packets > 0 && n.bytes > 0)
                    && end.quinn_rx.minus(start.quinn_rx) == received
                    && end.datagram_rx.checked_sub(start.datagram_rx)
                        == Some(raw[1 - i].frames_read)
            })
    }

    pub(super) fn report(&self) {
        let rows = self.rows.borrow();
        let drain = super::COLD + super::WARM + 1;
        for (t, pair) in rows.iter().enumerate() {
            for (i, row) in pair.iter().enumerate() {
                println!(
                    "udp_row={t} drain={} from={i} hop_in={:?} hop_out={:?} endpoint_rx={:?} batches={} records={} invalid={} quinn_tx={:?} quinn_rx={:?} datagram_rx={} injected={:?} pending={:?}",
                    t == drain,
                    row.hop_in,
                    row.hop_out,
                    row.endpoint_rx,
                    row.batches,
                    row.records,
                    row.invalid,
                    row.quinn_tx,
                    row.quinn_rx,
                    row.datagram_rx,
                    row.injected,
                    row.hop_in
                        .minus(row.injected)
                        .and_then(|n| n.minus(row.hop_out))
                );
            }
        }
        // Also preserve the last live totals on a timeout/panic with no drain snapshot.
        for (i, d) in self.directions.iter().enumerate() {
            if let Some(p) = &d.rx.polls {
                p.try_lock().unwrap().report(i);
            }
            let (input, drops, output) = (d.hop_in.get(), d.injected.get(), d.hop_out.get());
            println!(
                "udp_stop from={i} hop_in={input:?} injected={drops:?} hop_out={output:?} pending={:?} endpoint_rx={:?} invalid={}",
                input.minus(drops).and_then(|n| n.minus(output)),
                d.rx.count(),
                d.rx.invalid.load(Relaxed)
            );
        }
        let usable = rows.len() == drain + 1
            && rows[drain]
                .iter()
                .all(|r| r.invalid == 0 && r.endpoint_rx.packets > 0 && r.hop_out.packets > 0);
        println!("udp_rows={} metadata_usable={usable}", rows.len());
    }
}

#[derive(Debug, Default)]
struct Fake(AtomicU64);

impl UdpPoller for Fake {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for Fake {
    fn poll_recv(
        &self,
        _: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        assert_eq!((bufs.len(), meta.len()), (3, 3));
        match self.0.fetch_add(1, Relaxed) {
            0 => Poll::Pending,
            1 => Poll::Ready(Err(io::ErrorKind::Interrupted.into())),
            2 => {
                for (i, len) in [9, 4].into_iter().enumerate() {
                    meta[i].addr = self.local_addr()?;
                    meta[i].len = len;
                    meta[i].stride = 4;
                    bufs[i][len - 1] = 77;
                }
                Poll::Ready(Ok(2))
            }
            _ => panic!("unexpected extra poll"),
        }
    }

    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Fake::default())
    }

    fn try_send(&self, t: &Transmit<'_>) -> io::Result<()> {
        assert_eq!(t.segment_size, Some(4));
        Err(io::ErrorKind::WouldBlock.into())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from(([127, 0, 0, 1], 5678)))
    }

    fn max_transmit_segments(&self) -> usize {
        8
    }
    fn max_receive_segments(&self) -> usize {
        4
    }
    fn may_fragment(&self) -> bool {
        false
    }
}

#[test]
fn callback_preserves_poll_batches_and_offload() {
    let socket = Arc::new(Fake::default());
    let observed = Arc::new(Observed {
        socket: socket.clone(),
        rx: Arc::default(),
        #[cfg(target_os = "linux")]
        native: None,
    });
    let addr = socket.local_addr().unwrap();
    observed.rx.hop.set(addr).unwrap();
    assert_eq!(observed.local_addr().unwrap(), addr);
    assert_eq!(observed.max_receive_segments(), 4);
    assert_eq!(observed.max_transmit_segments(), 8);
    assert!(!observed.may_fragment());
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let tx = Transmit {
        destination: addr,
        ecn: None,
        contents: &[0; 8],
        segment_size: Some(4),
        src_ip: None,
    };
    assert_eq!(
        observed.try_send(&tx).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let mut writer = observed.clone().create_io_poller();
    assert!(matches!(
        writer.as_mut().poll_writable(&mut cx),
        Poll::Ready(Ok(()))
    ));

    let mut storage = [[0u8; 9]; 3];
    let mut bufs = storage.each_mut().map(|b| IoSliceMut::new(b));
    let mut meta = [RecvMeta::default(); 3];
    assert!(
        observed
            .poll_recv(&mut cx, &mut bufs, &mut meta)
            .is_pending()
    );
    assert!(
        matches!(observed.poll_recv(&mut cx, &mut bufs, &mut meta), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted)
    );
    assert_eq!(observed.rx.count(), Count::default());
    assert!(matches!(
        observed.poll_recv(&mut cx, &mut bufs, &mut meta),
        Poll::Ready(Ok(2))
    ));
    assert_eq!(socket.0.load(Relaxed), 3);
    assert_eq!(
        (bufs[0][8], bufs[1][3], meta[0].len, meta[0].stride),
        (77, 77, 9, 4)
    );
    assert_eq!(
        observed.rx.count(),
        Count {
            packets: 4,
            bytes: 13
        }
    );
    assert_eq!(observed.rx.batches.load(Relaxed), 1);
    assert_eq!(observed.rx.records.load(Relaxed), 2);
    assert_eq!(observed.rx.invalid.load(Relaxed), 0);
}

#[test]
fn directional_cut_preserves_queue_and_connection_boundaries() {
    let ledger = Ledger::new();
    let hop = SocketAddr::from(([127, 0, 0, 1], 8888));
    ledger.set_hop(hop);
    let mut stats = [ConnectionStats::default(); 2];
    stats[0].udp_tx.datagrams = 3;
    stats[1].udp_rx.bytes = 1200;
    stats[1].frame_rx.datagram = 7;
    let mut meta = RecvMeta {
        addr: hop,
        len: 1200,
        stride: 1200,
        ..Default::default()
    };
    ledger.observe(0, Stage::In, 1200);
    ledger.observe(0, Stage::In, 100);
    ledger.observe(0, Stage::Out, 1200);
    ledger.sample(&stats, Instant::now());
    ledger.directions[0].rx.record(&[meta]);
    meta.addr.set_port(8889);
    ledger.directions[1].rx.record(&[meta]);
    meta.addr = hop;
    meta.stride = 0;
    ledger.directions[1].rx.record(&[meta]);
    ledger.sample(&stats, Instant::now());
    let rows = ledger.rows.borrow();
    assert_eq!(rows[0][0].endpoint_rx, Count::default());
    let [a, b] = &rows[1];
    assert_eq!(
        a.hop_in,
        Count {
            packets: 2,
            bytes: 1300
        }
    );
    assert_eq!(
        a.hop_out,
        Count {
            packets: 1,
            bytes: 1200
        }
    );
    assert_eq!(a.endpoint_rx, a.hop_out);
    assert_eq!(
        (a.quinn_tx.packets, a.quinn_rx.bytes, a.datagram_rx),
        (3, 1200, 7)
    );
    assert_eq!(
        (b.endpoint_rx, b.datagram_rx, b.invalid),
        (Count::default(), 0, 2)
    );
}

#[tokio::test]
async fn screen_cut_keeps_udp_drops_distinct_from_c1_frames() {
    let ledger = Ledger::new();
    let hop = SocketAddr::from(([127, 0, 0, 1], 8888));
    ledger.set_hop(hop);
    let mut stats = [ConnectionStats::default(); 2];
    let mut raw = [super::RawCounts::default(); 2];
    ledger.sample(&stats, Instant::now());
    for i in 0..2 {
        // One datagram dropped, one queued, one forwarded carrying multiple frames.
        for _ in 0..3 {
            ledger.observe(i, Stage::In, 1280);
        }
        ledger.observe(i, Stage::Injected, 1280);
        ledger.observe(i, Stage::Out, 1280);
        ledger.directions[i].rx.record(&[RecvMeta {
            addr: hop,
            len: 1280,
            stride: 1280,
            ..Default::default()
        }]);
        stats[i].udp_tx.datagrams = 3;
        stats[i].udp_tx.bytes = 3840;
        stats[1 - i].udp_rx.datagrams = 1;
        stats[1 - i].udp_rx.bytes = 1280;
        stats[1 - i].frame_rx.datagram = 4 + i as u64;
        raw[1 - i].frames_read = 4 + i as u64;
    }
    for _ in 0..super::COLD + super::WARM {
        ledger.sample(&stats, Instant::now());
    }
    assert!(!ledger.screen_ready(true, &raw)); // complete window, missing drain
    ledger.observe(0, Stage::In, 35);
    ledger.observe(0, Stage::Out, 35);
    stats[0].udp_tx.datagrams += 1;
    stats[0].udp_tx.bytes += 35;
    // Failure to actually receive the datagram cannot be fixed by reaching the deadline.
    assert!(!ledger.settle_socket_cut(std::time::Duration::ZERO).await);
    ledger.sample(&stats, Instant::now());
    assert!(!ledger.screen_ready(true, &raw));
    ledger.rows.borrow_mut().pop();
    let (settled, ()) = tokio::join!(
        ledger.settle_socket_cut(std::time::Duration::from_secs(1)),
        async {
            tokio::task::yield_now().await;
            ledger.directions[0].rx.record(&[RecvMeta {
                addr: hop,
                len: 35,
                stride: 35,
                ..Default::default()
            }]);
        }
    );
    assert!(settled);
    stats[1].udp_rx.datagrams += 1;
    stats[1].udp_rx.bytes += 35;
    ledger.sample(&stats, Instant::now());
    assert!(ledger.screen_ready(true, &raw));
    assert!(!ledger.screen_ready(false, &raw));
    for i in 0..2 {
        let mut missing = raw;
        missing[i].frames_read -= 1;
        assert!(!ledger.screen_ready(true, &missing));
        let last = super::COLD + super::WARM + 1;
        ledger.rows.borrow_mut()[last][i].endpoint_rx.bytes -= 1;
        assert!(!ledger.screen_ready(true, &raw));
        ledger.rows.borrow_mut()[last][i].endpoint_rx.bytes += 1;
        ledger.rows.borrow_mut()[last - 1][i].injected = Count::default();
        assert!(!ledger.screen_ready(true, &raw)); // drop only in drain is insufficient
        ledger.rows.borrow_mut()[last - 1][i].injected = Count {
            packets: 1,
            bytes: 1280,
        };
    }
    assert!(ledger.screen_ready(true, &raw));
}
