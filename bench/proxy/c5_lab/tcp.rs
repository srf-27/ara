//! Local smoltcp endpoint, used unchanged for both application hosts and proxy legs.
#[path = "tcp_trace.rs"]
pub(super) mod trace;
use super::{CHUNK, Mail, gone};
use ara_proto::{ErrorCode, FlowId, IpPacket, TrafficClass};
use ara_proxy::{TcpDisposition, TcpSplitIngress};
use bytes::Bytes;
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{self, Device, DeviceCapabilities, Medium},
    socket::tcp::{RecvError, Socket, SocketBuffer, State},
    time::Instant as Tick,
    wire::{HardwareAddress, IpCidr, IpProtocol, Ipv4Packet, TcpPacket},
};
use std::{
    io,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

const MTU: usize = 1200;
const RING: usize = 64 * 1024;
const ENDS: [(Ipv4Addr, u16); 2] = [
    (Ipv4Addr::new(10, 0, 0, 1), 40001),
    (Ipv4Addr::new(10, 0, 0, 2), 443),
];

pub(super) fn packet(payload: Bytes) -> IpPacket {
    IpPacket {
        flow_id: FlowId(1),
        class: TrafficClass::Bulk,
        payload,
    }
}

fn check(p: &IpPacket, source: usize) -> Result<TcpPacket<&[u8]>, ErrorCode> {
    let invalid = ErrorCode::InvalidFrame;
    let ip = Ipv4Packet::new_checked(&p.payload[..]).map_err(|_| invalid)?;
    if ip.version() != 4
        || usize::from(ip.total_len()) != p.payload.len()
        || p.payload.len() > MTU
        || !ip.verify_checksum()
        || ip.more_frags()
        || ip.frag_offset() != 0
        || ip.next_header() != IpProtocol::Tcp
    {
        return Err(invalid);
    }
    let tcp = TcpPacket::new_checked(ip.payload()).map_err(|_| invalid)?;
    if !tcp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()) {
        return Err(invalid);
    }
    if (ip.src_addr(), tcp.src_port()) != ENDS[source]
        || (ip.dst_addr(), tcp.dst_port()) != ENDS[1 - source]
        || p.flow_id != FlowId(1)
        || p.class != TrafficClass::Bulk
    {
        return Err(ErrorCode::Forbidden);
    }
    Ok(tcp)
}

#[derive(Default)]
struct Port {
    rx: Option<Bytes>,
    tx: Option<IpPacket>,
}

struct Rx(Bytes);
struct Tx<'a>(&'a mut Option<IpPacket>);

impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        assert!(len <= MTU);
        let mut data = vec![0; len];
        let result = f(&mut data);
        assert!(self.0.replace(packet(data.into())).is_none());
        result
    }
}

impl Device for Port {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        // Even after a PMTU fallback, a full TCP segment must fit one C1 DATAGRAM.
        caps.max_transmission_unit = 1162 - ara_proto::OverlayHeader::LEN;
        caps
    }

    fn receive(&mut self, _: Tick) -> Option<(Rx, Tx<'_>)> {
        Some((Rx(self.rx.take()?), Tx(&mut self.tx)))
    }

    fn transmit(&mut self, _: Tick) -> Option<Tx<'_>> {
        self.tx.is_none().then_some(Tx(&mut self.tx))
    }
}

struct Stack {
    start: Instant,
    port: Port,
    iface: Interface,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    trace: Option<trace::Trace>,
    deadline: Option<Instant>,
}

impl Drop for Stack {
    fn drop(&mut self) {
        if let Some(trace) = &self.trace {
            eprintln!("inner_tcp {trace:?}");
        }
        // Normally the driver removes the socket. A cancelled arm must retain its last state.
        if let Some((_, smoltcp::socket::Socket::Tcp(socket))) = self.sockets.iter().next() {
            eprintln!(
                "tcp_unreleased local={:?} remote={:?} state={:?} send_queue={} recv_queue={} pending_ip={}",
                socket.local_endpoint(),
                socket.remote_endpoint(),
                socket.state(),
                socket.send_queue(),
                socket.recv_queue(),
                self.port.tx.is_some()
            );
        }
    }
}

impl Stack {
    fn new(local: usize, start: Instant, capacity: usize) -> Self {
        let mut port = Port::default();
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = crate::link::SEED + local as u64;
        let mut iface = Interface::new(cfg, &mut port, Tick::ZERO);
        iface.update_ip_addrs(|ips| ips.push(IpCidr::new(ENDS[local].0.into(), 24)).unwrap());
        let ring = || SocketBuffer::new(vec![0; capacity]);
        let mut socket = Socket::new(ring(), ring());
        assert_eq!(
            (socket.recv_capacity(), socket.send_capacity()),
            (capacity, capacity)
        );
        if local == 0 {
            socket.connect(iface.context(), ENDS[1], ENDS[0]).unwrap();
        } else {
            socket.listen(ENDS[1]).unwrap();
        }
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(socket);
        Self {
            start,
            port,
            iface,
            sockets,
            handle,
            trace: trace::Trace::new(local),
            deadline: Some(start),
        }
    }

    fn tick(&self, now: Instant) -> Tick {
        Tick::from_micros(now.duration_since(self.start).as_micros() as i64)
    }

    fn input(&mut self, payload: Bytes, now: Instant) -> Result<(), ErrorCode> {
        if self.port.tx.is_some() {
            return Err(ErrorCode::Busy);
        }
        if let Some(trace) = &mut self.trace {
            trace.incoming(&payload, now.duration_since(self.start));
        }
        self.port.rx = Some(payload);
        self.iface
            .poll_ingress_single(self.tick(now), &mut self.port, &mut self.sockets);
        assert!(self.port.rx.is_none());
        self.deadline = Some(now);
        Ok(())
    }

    fn output(&mut self, now: Instant) -> Option<IpPacket> {
        let tick = self.tick(now);
        if self.port.tx.is_none() {
            self.iface.poll_maintenance(tick);
            self.iface
                .poll_egress(tick, &mut self.port, &mut self.sockets);
        }
        let out = self.port.tx.take();
        if let (Some(trace), Some(p)) = (&mut self.trace, &out) {
            trace.outgoing(&p.payload, now.duration_since(self.start));
        }
        self.deadline = if out.is_some() {
            Some(now)
        } else {
            self.iface
                .poll_at(tick, &self.sockets)
                .map(|at| self.start + Duration::from_micros(at.total_micros() as u64))
        };
        out
    }
}

// The driver owns the terminating socket, not the lifetime of a borrowed input packet.
struct Ingress<'a> {
    host: usize,
    terminate: Option<&'a mut Stack>,
}

impl TcpSplitIngress for Ingress<'_> {
    fn ingest(&mut self, p: &IpPacket, now: Instant) -> TcpDisposition {
        if let Err(err) = check(p, self.host) {
            return TcpDisposition::Rejected(err);
        }
        let Some(tcp) = &mut self.terminate else {
            return TcpDisposition::Bypass;
        };
        match tcp.input(p.payload.clone(), now) {
            Ok(()) => TcpDisposition::Consumed,
            Err(e) => TcpDisposition::Rejected(e),
        }
    }

    fn poll(&mut self, now: Instant) -> Option<IpPacket> {
        self.terminate.as_mut()?.output(now)
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.terminate.as_ref()?.deadline
    }
}

fn dispatch(
    ingress: &mut dyn TcpSplitIngress,
    p: IpPacket,
    now: Instant,
) -> Result<Option<IpPacket>, ErrorCode> {
    match ingress.ingest(&p, now) {
        TcpDisposition::Bypass => Ok(Some(p)),
        TcpDisposition::Consumed => Ok(None),
        TcpDisposition::Rejected(err) => Err(err),
    }
}

pub(super) fn bypass(host: usize, p: IpPacket) -> io::Result<IpPacket> {
    let mut raw = Ingress {
        host,
        terminate: None,
    };
    dispatch(&mut raw, p, Instant::now())
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::other("Raw consumed IP"))
}

pub(super) async fn drive(
    local: usize,
    proxy: bool,
    ip: Mail<IpPacket>,
    app: Mail<Bytes>,
    meter: Option<&super::bdp::Meter>,
) -> io::Result<()> {
    drive_on(local, proxy, ip, app, meter, Instant::now, async |at| {
        tokio::time::sleep_until(at.into()).await
    })
    .await
}

async fn drive_on(
    local: usize,
    proxy: bool,
    mut ip: Mail<IpPacket>,
    mut app: Mail<Bytes>,
    meter: Option<&super::bdp::Meter>,
    clock: impl Fn() -> Instant,
    wait: impl AsyncFn(Instant),
) -> io::Result<()> {
    let mut stack = Stack::new(local, clock(), meter.map_or(RING, |m| m.ring));
    let mut pending = None;
    let (mut tx_fin, mut rx_fin) = (false, false);
    let mut input_done = false;
    let mut incoming = 0;
    let mut outgoing = 0;
    loop {
        let now = clock();
        let deadline = if pending.is_some() {
            None
        } else if proxy {
            let mut ingress = Ingress {
                host: 1 - local,
                terminate: Some(&mut stack),
            };
            pending = ingress.poll(now);
            ingress.next_deadline()
        } else {
            pending = stack.output(now);
            stack.deadline
        };
        let socket = stack.sockets.get_mut::<Socket>(stack.handle);
        let closed = socket.state() == State::Closed;
        assert!(
            pending.is_some() || deadline.is_none_or(|at| at > now),
            "immediate deadline without progress"
        );
        // TIME-WAIT still answers retransmitted FINs. Its native timeout clears both queues,
        // so require an explicit application FIN each way, not just empty buffers.
        if closed && !(rx_fin && tx_fin) {
            return Err(gone("TCP terminated before FIN"));
        }
        if closed && pending.is_none() {
            assert!(incoming > 0 && outgoing > 0);
            assert_eq!((socket.recv_queue(), socket.send_queue()), (0, 0));
            stack.sockets.remove(stack.handle);
            assert_eq!(stack.sockets.iter().count(), 0);
            println!(
                "leg_local={local} proxy={proxy} ip_in={incoming} ip_out={outgoing} fin=both released=1"
            );
            return Ok(());
        }
        let can_read = socket.can_recv()
            || (!rx_fin
                && matches!(
                    socket.state(),
                    State::CloseWait | State::Closing | State::LastAck | State::TimeWait
                ));
        let limit = meter.map_or(socket.send_capacity(), |m| m.write_limit.get());
        let can_write = socket.can_send() && socket.send_queue() + CHUNK <= limit;
        let blocked = meter.map(|m| {
            let mut counts = m.counts.get();
            counts.rx_high = counts.rx_high.max(socket.recv_queue());
            counts.tx_high = counts.tx_high.max(socket.send_queue());
            let waits = [
                socket.may_send() && !can_write && !app.rx.is_empty(),
                can_read && app.tx.capacity() == 0,
                pending.is_some() && ip.tx.capacity() == 0,
            ];
            (m, counts, waits)
        });
        tokio::select! {
            biased;
            slot = ip.tx.reserve(), if pending.is_some() => {
                slot.map_err(gone)?.send(pending.take().unwrap());
                outgoing += 1;
            }
            slot = app.tx.reserve(), if can_read => {
                let mut data = vec![0u8; CHUNK];
                match socket.recv_slice(&mut data) {
                    Ok(n) => { assert!(n > 0); data.truncate(n); }
                    Err(RecvError::Finished) => { data.clear(); rx_fin = true; }
                    Err(RecvError::InvalidState) => return Err(gone("invalid TCP read")),
                }
                slot.map_err(gone)?.send(data.into());
            }
            msg = app.rx.recv(), if can_write => {
                let data = msg.ok_or_else(|| gone("lost local writer without FIN"))?;
                if data.is_empty() {
                    socket.close();
                    tx_fin = true;
                } else {
                    assert!(data.len() <= CHUNK);
                    assert_eq!(socket.send_slice(&data).unwrap(), data.len());
                }
            }
            msg = ip.rx.recv(), if !closed && !input_done && stack.port.tx.is_none() => {
                if let Some(p) = msg {
                    // RST can move even LAST-ACK directly to Closed without acknowledging our FIN.
                    let last_ack = socket.state() == State::LastAck
                        && check(&p, 1 - local).is_ok_and(|tcp| tcp.ack() && !tcp.rst());
                    let at = clock();
                    if proxy {
                        let mut ingress = Ingress { host: 1 - local, terminate: Some(&mut stack) };
                        assert!(dispatch(&mut ingress, p, at).map_err(io::Error::other)?.is_none());
                    } else {
                        check(&p, 1 - local).map_err(io::Error::other)?;
                        stack.input(p.payload, at).map_err(io::Error::other)?;
                    }
                    incoming += 1;
                    if stack.sockets.get::<Socket>(stack.handle).state() == State::Closed && !last_ack {
                        return Err(gone("TCP reset"));
                    }
                } else if socket.state() == State::TimeWait && tx_fin && pending.is_none()
                    && socket.send_queue() == 0 && ip.tx.is_closed() {
                    // The paired leg can exit after LAST-ACK. Still drain the app and native timer.
                    input_done = true;
                } else {
                    return Err(gone("lost IP mailbox"));
                }
            }
            _ = async { wait(deadline.unwrap()).await },
                if pending.is_none() && deadline.is_some() => {}
        }
        if let Some((m, mut counts, waits)) = blocked {
            counts.ip_tx = outgoing;
            counts.ip_rx = incoming;
            let ns = now.elapsed().as_nanos() as u64;
            for (total, waiting) in counts.wait_ns.iter_mut().zip(waits) {
                if waiting {
                    *total += ns;
                }
            }
            m.counts.set(counts);
        }
    }
}

#[test]
fn full_segment_needs_no_reassembly_at_the_quic_floor() {
    let mtu = Port::default().capabilities().max_transmission_unit;
    let frames = crate::fragments::encode(&packet(vec![0; mtu].into()), 1, 1162);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].len(), 1162);
    assert!(
        ara_proto::OverlayHeader::decode_packet(&frames[0])
            .unwrap()
            .1
            .is_none()
    );
}

#[test]
fn original_has_exactly_one_disposition_and_timer_retransmits() {
    let t = Instant::now();
    let syn = Stack::new(0, t, RING).output(t).unwrap();
    let mut bypass = Ingress {
        host: 0,
        terminate: None,
    };
    assert_eq!(dispatch(&mut bypass, syn.clone(), t), Ok(Some(syn.clone())));
    assert!(bypass.poll(t).is_none() && bypass.next_deadline().is_none());

    let mut peer = Stack::new(1, t, RING);
    let mut split = Ingress {
        host: 0,
        terminate: Some(&mut peer),
    };
    let mut wrong_flow = syn.clone();
    wrong_flow.flow_id = FlowId(2);
    assert_eq!(
        dispatch(&mut split, wrong_flow, t),
        Err(ErrorCode::Forbidden)
    );
    assert!(split.poll(t).is_none() && split.next_deadline().is_none());
    assert_eq!(dispatch(&mut split, syn, t), Ok(None));
    let response = split.poll(t).unwrap();
    check(&response, 1).unwrap();
    assert!(split.poll(t).is_none());
    let due = split.next_deadline().unwrap();
    assert!(due > t);
    assert!(split.poll(due - Duration::from_micros(1)).is_none());
    let retry = split.poll(due).expect("no new input before the deadline");
    check(&retry, 1).unwrap();
    assert!(split.poll(due).is_none());
    assert!(split.next_deadline().unwrap() > due);
}

mod closing {
    use super::super::mailbox;
    use super::*;
    use std::{
        cell::Cell,
        future::poll_fn,
        task::{Context, Poll, Waker},
    };

    // The driver is polled by hand; only the supplied clock advances.
    fn driver(
        now: &Cell<Instant>,
        local: usize,
        proxy: bool,
        ip: Mail<IpPacket>,
        app: Mail<Bytes>,
    ) -> impl FnMut() -> Poll<io::Result<()>> {
        let wait = async |due| {
            poll_fn(|_| {
                if now.get() >= due {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await
        };
        let mut f = Box::pin(drive_on(local, proxy, ip, app, None, || now.get(), wait));
        move || f.as_mut().poll(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn paired_teardown_still_drains_the_application() {
        for proxy in [false, true] {
            let t = Instant::now();
            let now = Cell::new(t);
            let (ip, packets) = mailbox(1);
            let (mut src, client) = mailbox(1);
            let (mut dst, server) = mailbox(1);
            let held = client.tx.clone().try_reserve_owned().unwrap();
            let mut a = driver(&now, 0, proxy, ip, client);
            let mut b = driver(&now, 1, !proxy, packets, server);
            src.tx.try_send(Bytes::new()).unwrap();
            for _ in 0..3 {
                assert!(a().is_pending() && b().is_pending());
            }
            assert_eq!(dst.rx.try_recv().unwrap(), Bytes::new());
            dst.tx.try_send(Bytes::new()).unwrap();
            assert!(a().is_pending() && b().is_pending());
            assert!(a().is_pending());
            assert!(matches!(b(), Poll::Ready(Ok(()))));
            assert!(a().is_pending());
            drop(held);
            assert!(a().is_pending());
            assert_eq!(src.rx.try_recv().unwrap(), Bytes::new());
            now.set(t + Duration::from_secs(10));
            assert!(matches!(a(), Poll::Ready(Ok(()))));
        }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Case {
        LostAck,
        StalledReader,
        LostWriter,
        LostOutput,
        LostInput,
        ResetLastAck,
        ResetTimeWait,
    }

    fn run(proxy: bool, tail: &[u8], case: Case) {
        let t = Instant::now();
        let now = Cell::new(t);
        let mut peer = Stack::new(1, t, RING);
        let (mut link, ip) = mailbox(1);
        let (mut app, local) = mailbox(1);
        let blocked = local.tx.clone().try_reserve_owned().unwrap();
        let mut poll = driver(&now, 0, proxy, ip, local);
        assert!(poll().is_pending());
        peer.input(link.rx.try_recv().unwrap().payload, t).unwrap();
        link.tx.try_send(peer.output(t).unwrap()).unwrap();
        assert!(poll().is_pending());
        peer.input(link.rx.try_recv().unwrap().payload, t).unwrap();
        assert_eq!(
            peer.sockets.get::<Socket>(peer.handle).state(),
            State::Established
        );

        if case == Case::LostWriter {
            drop(app.tx);
            assert!(matches!(poll(), Poll::Ready(Err(_))));
            assert!(link.rx.try_recv().is_err());
            return;
        }
        if case == Case::ResetLastAck {
            drop(blocked);
            peer.sockets.get_mut::<Socket>(peer.handle).close();
            link.tx.try_send(peer.output(t).unwrap()).unwrap();
            assert!(poll().is_pending());
            assert_eq!(app.rx.try_recv().unwrap(), Bytes::new());
            peer.input(link.rx.try_recv().unwrap().payload, t).unwrap();
            app.tx.try_send(Bytes::new()).unwrap();
            assert!(poll().is_pending());
            peer.input(link.rx.try_recv().unwrap().payload, t).unwrap();
            assert_eq!(
                peer.sockets.get::<Socket>(peer.handle).state(),
                State::TimeWait
            );
            peer.sockets.get_mut::<Socket>(peer.handle).abort();
            link.tx.try_send(peer.output(t).unwrap()).unwrap();
            assert!(
                matches!(poll(), Poll::Ready(Err(_))),
                "RST is not a FIN ACK"
            );
            return;
        }

        app.tx.try_send(Bytes::new()).unwrap();
        assert!(poll().is_pending());
        peer.input(link.rx.try_recv().unwrap().payload, t).unwrap();
        let socket = peer.sockets.get_mut::<Socket>(peer.handle);
        assert_eq!(socket.recv_slice(&mut [0]), Err(RecvError::Finished));
        assert_eq!(socket.send_slice(tail).unwrap(), tail.len());
        socket.close();
        let fin = peer.output(t).unwrap();
        let tcp = check(&fin, 1).unwrap();
        assert!(tcp.fin() && tcp.payload() == tail);
        link.tx.try_send(fin).unwrap();
        if case == Case::LostOutput {
            drop(link);
            let mut result = poll();
            if result.is_pending() {
                now.set(t + Duration::from_millis(20));
                result = poll();
            }
            assert!(matches!(result, Poll::Ready(Err(_))), "unsent final ACK");
            return;
        }
        assert!(peer.output(t).is_none());
        assert!(poll().is_pending());
        now.set(t + Duration::from_millis(20)); // include a possible delayed ACK
        assert!(poll().is_pending());
        let ack = link.rx.try_recv().unwrap();
        assert!(check(&ack, 0).unwrap().ack());
        if case == Case::StalledReader {
            now.set(t + Duration::from_secs(10));
            assert!(
                matches!(poll(), Poll::Ready(Err(_))),
                "reset cleared unread data"
            );
            assert!(app.rx.try_recv().is_err());
            return;
        }

        drop(blocked);
        if !tail.is_empty() {
            assert!(poll().is_pending());
            assert_eq!(app.rx.try_recv().unwrap(), tail);
        }
        assert!(
            poll().is_pending(),
            "local ACK enqueue must not release TIME-WAIT"
        );
        assert_eq!(app.rx.try_recv().unwrap(), Bytes::new());
        if case == Case::LostInput {
            drop(link.tx);
            assert!(matches!(poll(), Poll::Ready(Err(_))));
            return;
        }
        if case == Case::ResetTimeWait {
            peer.sockets.get_mut::<Socket>(peer.handle).abort();
            let rst = peer.output(now.get()).unwrap();
            let mut stale = rst.payload.to_vec();
            let mut ip = Ipv4Packet::new_checked(&mut stale[..]).unwrap();
            let (src, dst) = (ip.src_addr(), ip.dst_addr());
            let mut tcp = TcpPacket::new_checked(ip.payload_mut()).unwrap();
            tcp.set_seq_number(tcp.seq_number() - 1);
            tcp.fill_checksum(&src.into(), &dst.into());
            link.tx.try_send(packet(stale.into())).unwrap();
            assert!(poll().is_pending(), "out-of-window RST");
            link.tx.try_send(rst).unwrap();
            assert!(matches!(poll(), Poll::Ready(Err(_))));
            return;
        }

        // Drop the first final ACK; delay the native LAST-ACK retry until near expiry.
        assert_eq!(
            peer.sockets.get::<Socket>(peer.handle).state(),
            State::LastAck
        );
        let retry = peer.output(peer.deadline.unwrap()).unwrap();
        now.set(t + Duration::from_secs(9));
        link.tx.try_send(retry).unwrap();
        assert!(poll().is_pending());
        peer.input(link.rx.try_recv().unwrap().payload, now.get())
            .unwrap();
        let socket = peer.sockets.get::<Socket>(peer.handle);
        assert_eq!((socket.state(), socket.send_queue()), (State::Closed, 0));
        now.set(t + Duration::from_secs(10));
        assert!(poll().is_pending(), "retry did not extend TIME-WAIT");
        let expiry = t + Duration::from_secs(19);
        now.set(expiry - Duration::from_micros(1));
        assert!(poll().is_pending());
        now.set(expiry);
        assert!(matches!(poll(), Poll::Ready(Ok(()))));
        assert!(app.rx.try_recv().is_err());
    }

    #[test]
    fn time_wait_reacks_late_fin_and_refreshes_the_native_timer() {
        for proxy in [false, true] {
            for tail in [&b""[..], b"trailing data"] {
                run(proxy, tail, Case::LostAck);
            }
        }
    }

    #[test]
    fn early_eof_and_reset_are_not_orderly_closes() {
        run(false, b"unread", Case::StalledReader);
        run(false, b"tail", Case::LostOutput);
        for case in [
            Case::LostWriter,
            Case::LostInput,
            Case::LostOutput,
            Case::ResetLastAck,
            Case::ResetTimeWait,
        ] {
            run(true, b"", case);
        }
    }

    #[test]
    fn time_wait_drains_rx_fin_before_expiry_under_simultaneous_readiness() {
        for proxy in [false, true] {
            for _ in 0..20 {
                let t = Instant::now();
                let now = Cell::new(t);
                let mut peer = Stack::new(1, t, RING);
                let (mut link, ip) = mailbox(1);
                let (mut app, local) = mailbox(1);
                let blocked = local.tx.clone().try_reserve_owned().unwrap();
                let mut poll = driver(&now, 0, proxy, ip, local);
                assert!(poll().is_pending());
                peer.input(link.rx.try_recv().unwrap().payload, t).unwrap();
                link.tx.try_send(peer.output(t).unwrap()).unwrap();
                assert!(poll().is_pending());
                peer.input(link.rx.try_recv().unwrap().payload, t).unwrap();

                app.tx.try_send(Bytes::new()).unwrap();
                assert!(poll().is_pending());
                peer.input(link.rx.try_recv().unwrap().payload, t).unwrap();
                peer.sockets.get_mut::<Socket>(peer.handle).close();
                link.tx.try_send(peer.output(t).unwrap()).unwrap();
                assert!(poll().is_pending());
                now.set(t + Duration::from_millis(20));
                assert!(poll().is_pending());
                let _ack = link.rx.try_recv().unwrap();

                // Both `app.tx` slot readiness and TIME-WAIT expiry are ready simultaneously.
                // Biased select must drain `rx_fin` into `app.rx` before `TIME_WAIT` closes the socket.
                drop(blocked);
                now.set(t + Duration::from_secs(10));
                assert!(matches!(poll(), Poll::Ready(Ok(()))));
                assert_eq!(app.rx.try_recv().unwrap(), Bytes::new());
            }
        }
    }
}
