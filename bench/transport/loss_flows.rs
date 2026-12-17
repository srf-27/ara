//! Only synthetic data. Raw IP and split both count ordered payload at the final TCP sink.
use ara_proto::{FlowId, OverlayHeader, TrafficClass};
use bytes::Bytes;
use quinn::Connection;
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    phy::{self, Device, DeviceCapabilities, Medium},
    socket::tcp,
    time::Instant as Tick,
    wire::{HardwareAddress, IpAddress, IpCidr},
};
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const IP_MTU: usize = 1200;
const BATCH: usize = 32;

#[derive(Default)]
pub struct Progress {
    pub admitted: AtomicU64,
    pub delivered: AtomicU64,
    pub tcp_ready: std::sync::OnceLock<Instant>,
    pub first_byte: std::sync::OnceLock<Instant>,
    pub source_max_flush_us: AtomicU64,
    pub reverse_read: AtomicU64,
}

fn deliver(pattern: &[u8], mut bytes: &[u8], progress: &Progress) {
    let mut total = progress.delivered.load(Ordering::Relaxed);
    while !bytes.is_empty() {
        let expected = &pattern[total as usize % pattern.len()..];
        let n = expected.len().min(bytes.len());
        assert!(
            bytes[..n] == expected[..n],
            "TCP payload mismatch at {total}"
        );
        total += n as u64;
        bytes = &bytes[n..];
    }
    progress.first_byte.get_or_init(Instant::now);
    progress.delivered.store(total, Ordering::Relaxed);
}

async fn local_tcp() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, (server, addr)) = tokio::try_join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    )
    .unwrap();
    assert_eq!(client.local_addr().unwrap(), addr);
    (client, server)
}

pub async fn split([a, b]: [&Connection; 2], pattern: &[u8], progress: &Progress) {
    let (mut source, mut ingress) = local_tcp().await;
    progress.tcp_ready.get_or_init(Instant::now);
    let (mut egress, mut sink) = local_tcp().await;
    tokio::select! {
        _ = async {
            let mut pos=0;
            loop {
                let n=source.write(&pattern[pos % pattern.len()..]).await.unwrap();
                assert_ne!(n,0);
                progress.admitted.fetch_add(n as u64,Ordering::Relaxed);
                pos+=n;
            }
        } => unreachable!(),
        _ = async {
            let (mut tx, _rx) = a.open_bi().await.unwrap();
            tokio::io::copy(&mut ingress, &mut tx).await.unwrap();
        } => panic!("premature ingress EOF"),
        _ = async {
            let (_tx, mut rx) = b.accept_bi().await.unwrap();
            tokio::io::copy(&mut rx, &mut egress).await.unwrap();
        } => panic!("premature egress EOF"),
        _ = async {
            let mut buf = vec![0; 65536];
            loop {
                let n = sink.read(&mut buf).await.unwrap();
                assert_ne!(n,0);
                deliver(pattern,&buf[..n],progress);
            }
        } => unreachable!(),
    }
}

#[derive(Default)]
struct Port {
    input: Option<Rx>,
    output: Vec<Vec<u8>>,
    credit: usize,
}
impl Port {
    fn reserve(&mut self, available: usize) {
        self.credit = BATCH.min(available / (OverlayHeader::LEN + IP_MTU));
    }
}

struct Rx(Bytes);
struct Tx<'a>(&'a mut Vec<Vec<u8>>);

impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        assert!(len <= IP_MTU);
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push(packet);
        result
    }
}

impl Device for Port {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = IP_MTU;
        c
    }
    fn receive(&mut self, _: Tick) -> Option<(Rx, Tx<'_>)> {
        // An inbound ACK must reach TCP even if the next data segment cannot be enqueued.
        Some((self.input.take()?, Tx(&mut self.output)))
    }
    fn transmit(&mut self, _: Tick) -> Option<Tx<'_>> {
        (self.output.len() < self.credit).then_some(Tx(&mut self.output))
    }
}

pub async fn raw(conn: &Connection, sender: bool, pattern: &[u8], progress: &Progress) {
    assert!(conn.max_datagram_size().unwrap() >= IP_MTU + OverlayHeader::LEN);
    let start = Instant::now();
    let mut port = Port::default();
    let mut cfg = Config::new(HardwareAddress::Ip);
    cfg.random_seed = super::link::SEED + u64::from(sender);
    let mut iface = Interface::new(cfg, &mut port, Tick::from_millis(0));
    let server = IpAddress::v4(192, 0, 2, 2);
    let local = if sender {
        IpAddress::v4(192, 0, 2, 1)
    } else {
        server
    };
    iface.update_ip_addrs(|ips| ips.push(IpCidr::new(local, 24)).unwrap());
    let buffer = || tcp::SocketBuffer::new(vec![0; 1 << 20]);
    let mut sock = tcp::Socket::new(buffer(), buffer());
    if sender {
        sock.connect(iface.context(), (server, 443), 40001).unwrap();
    } else {
        sock.listen(443).unwrap();
    }
    let mut sockets = SocketSet::new(vec![]);
    let handle = sockets.add(sock);
    let (mut pos, mut sequence) = (0usize, 0u64);
    let mut buf = vec![0; 65536];
    loop {
        let sock = sockets.get_mut::<tcp::Socket>(handle);
        assert!(sock.is_open(), "inner TCP closed");
        if sender && sock.can_send() {
            progress.tcp_ready.get_or_init(Instant::now);
            let n = sock.send_slice(&pattern[pos % pattern.len()..]).unwrap();
            pos += n;
            progress.admitted.fetch_add(n as u64, Ordering::Relaxed);
        }
        let now = Tick::from_micros(start.elapsed().as_micros() as i64);
        port.reserve(conn.datagram_send_buffer_space());
        iface.poll(now, &mut port, &mut sockets);
        let sock = sockets.get_mut::<tcp::Socket>(handle);
        while !sender && sock.can_recv() {
            let n = sock.recv_slice(&mut buf).unwrap();
            deliver(pattern, &buf[..n], progress);
        }
        let ready =
            port.credit > 0 && (port.output.len() >= port.credit || (sender && sock.can_send()));
        let flush = Instant::now();
        for packet in port.output.drain(..) {
            sequence += 1;
            let header = OverlayHeader {
                class: TrafficClass::Bulk,
                fragmented: false,
                body_len: packet.len() as u16,
                flow_id: FlowId(1),
                sequence,
            };
            let wire = [header.encode().unwrap().as_slice(), packet.as_slice()].concat();
            conn.send_datagram_wait(Bytes::from(wire)).await.unwrap();
        }
        if sender {
            progress
                .source_max_flush_us
                .fetch_max(flush.elapsed().as_micros() as u64, Ordering::Relaxed);
        }
        tokio::select! {
            datagram = conn.read_datagram() => {
                let data = datagram.unwrap();
                if sender { progress.reverse_read.fetch_add(1,Ordering::Relaxed); }
                let (h,ext,_) = OverlayHeader::decode_packet(&data).unwrap();
                assert!(ext.is_none() && h.class==TrafficClass::Bulk && h.flow_id==FlowId(1));
                assert!(port.input.replace(Rx(data.slice(OverlayHeader::LEN..))).is_none());
            }
            _ = tokio::task::yield_now(), if ready => (),
            _ = tokio::time::sleep(Duration::from_millis(5)), if !ready => (),
        }
    }
}

#[test]
fn sink_counts_only_in_order_across_wrap() {
    let n = Progress::default();
    deliver(b"abcd", b"abc", &n);
    deliver(b"abcd", b"dabcda", &n);
    assert_eq!(n.delivered.load(Ordering::Relaxed), 9);
}

#[test]
#[should_panic(expected = "TCP payload mismatch")]
fn sink_rejects_same_length_corruption() {
    deliver(b"abcd", b"abcx", &Progress::default());
}

#[test]
fn ack_ingress_stays_live_without_outgoing_credit() {
    let now = Tick::from_millis(1);
    let mut port = Port::default();
    port.reserve(OverlayHeader::LEN + IP_MTU - 1);
    assert!(port.transmit(now).is_none());
    port.input = Some(Rx(Bytes::from_static(b"reverse")));
    assert!(port.receive(now).is_some());
    port.reserve(OverlayHeader::LEN + IP_MTU);
    assert!(port.transmit(now).is_some());
    assert_eq!(port.credit, 1);
}
