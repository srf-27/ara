//! C5_LAB_COUPLED. No TUN, system TCP, address input or throughput verdict.
mod auth;
mod bdp;
#[cfg(target_os = "linux")]
mod kernel;
mod offset;
mod tcp;
#[cfg(target_os = "linux")]
mod veth;
mod wan;
mod wire;

use crate::{link, quic};
use ara_proto::{IpPacket, PeerId};
use bytes::Bytes;
use quinn::Connection;
use std::{fmt::Display, io, time::Duration};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    time::timeout,
};

const CHUNK: usize = 8192;
const REQUEST: usize = 2 * 1024 * 1024 + 17;
const REPLY: usize = 96 * 1024 + 5;

// Empty Bytes is an explicit half-close. Channel failure is never an EOF.
struct Mail<T> {
    tx: mpsc::Sender<T>,
    rx: mpsc::Receiver<T>,
}

fn mailbox<T>(capacity: usize) -> (Mail<T>, Mail<T>) {
    let (a, b) = mpsc::channel(capacity);
    let (c, d) = mpsc::channel(capacity);
    (Mail { tx: a, rx: d }, Mail { tx: c, rx: b })
}

fn gone(e: impl Display) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())
}

async fn send(tx: &mpsc::Sender<Bytes>, len: usize, tag: u64) -> io::Result<()> {
    for offset in (0..len).step_by(CHUNK) {
        let mut buf = vec![0; CHUNK.min(len - offset)];
        for (i, word) in buf.chunks_mut(8).enumerate() {
            let value = tag + (offset / 8 + i) as u64;
            word.copy_from_slice(&value.to_be_bytes()[..word.len()]);
        }
        tx.send(buf.into()).await.map_err(gone)?;
    }
    tx.send(Bytes::new()).await.map_err(gone)
}

async fn verify(
    rx: &mut mpsc::Receiver<Bytes>,
    len: usize,
    tag: u64,
    mut first: Option<Bytes>,
) -> io::Result<()> {
    let mut n = 0;
    loop {
        let chunk = match first.take() {
            Some(data) => data,
            None => rx.recv().await.ok_or_else(|| gone("no FIN"))?,
        };
        if chunk.is_empty() {
            assert_eq!(n, len);
            return Ok(());
        }
        assert!(n + chunk.len() <= len);
        for byte in chunk {
            let expected = (tag + (n / 8) as u64).to_be_bytes()[n % 8];
            assert_eq!(byte, expected, "payload offset={n}");
            n += 1;
        }
    }
}

async fn exchange(mut a: Mail<Bytes>, mut b: Mail<Bytes>) -> io::Result<()> {
    let write = send(&a.tx, REQUEST, 0);
    tokio::pin!(write);
    // Hold the sink after the first delivery, until its one-slot mailbox fills.
    let first = tokio::select! {
        done = &mut write => { done?; panic!("source completed before first read") }
        chunk = b.rx.recv() => chunk.ok_or_else(|| gone("no request"))?,
    };
    assert!(!first.is_empty());
    assert!(
        timeout(Duration::from_millis(250), &mut write)
            .await
            .is_err()
    );
    assert_eq!(b.rx.capacity(), 0, "sink never backpressured");
    let respond = async {
        verify(&mut b.rx, REQUEST, 0, Some(first)).await?;
        send(&b.tx, REPLY, 1 << 63).await
    };
    tokio::try_join!(write, respond, verify(&mut a.rx, REPLY, 1 << 63, None))?;
    Ok(())
}

async fn side(
    host: usize,
    split: bool,
    peer: PeerId,
    c: &Connection,
    app: Mail<Bytes>,
    meters: Option<&bdp::Side>,
) -> io::Result<()> {
    let (ip, packets) = mailbox::<IpPacket>(32);
    let path = async {
        if split {
            wire::split(host, c, packets, meters.map(|m| &m.proxy)).await
        } else {
            wire::raw(
                host,
                c,
                peer,
                packets,
                meters.map(|m| &m.raw),
                meters.is_some_and(|m| m.adaptive),
            )
            .await
        }
    };
    let endpoint = async {
        #[cfg(target_os = "linux")]
        if let Some(kernel) = kernel::take(host) {
            return kernel::drive(kernel, host, split, ip, app, meters.map(|m| &m.host)).await;
        }
        tcp::drive(host, false, ip, app, meters.map(|m| &m.host)).await
    };
    tokio::try_join!(endpoint, path)?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Case {
    Raw,
    Split,
    InterruptSplit,
}

async fn coupled(case: Case) -> io::Result<()> {
    let split = case != Case::Raw;
    let pair = quic::Pair::new();
    let eps = [0, 1].map(|i| pair.endpoint(i, link::MTU));
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    socket2::SockRef::from(&socket).set_recv_buffer_size(4 << 20)?;
    let dst = socket.local_addr()?;
    let ends = eps.each_ref().map(|ep| ep.local_addr().unwrap());
    let (active, state) = watch::channel(false);
    let hop = link::forward(socket, ends, 0, 1, link::SEED, state);
    tokio::pin!(hop);
    let run = async {
        let bound = pair.bind(&eps, dst, 0, 1, [1, 1]).await;
        assert_eq!(bound.client, 0);
        let [a, b] = bound.sessions.each_ref().map(|s| s.connection());
        let (mut src, client) = mailbox(1);
        let (mut dst, server) = mailbox(1);
        let before = [a, b].map(|c| c.stats().frame_tx);
        active.send(true).unwrap();
        let paths = async {
            tokio::try_join!(
                side(0, split, bound.context.server, a, client, None),
                side(1, split, bound.context.client, b, server, None),
            )
        };
        if case == Case::InterruptSplit {
            let marker = Bytes::from_static(b"x");
            src.tx.send(marker.clone()).await.unwrap();
            tokio::pin!(paths);
            tokio::select! {
                early = &mut paths => panic!("lost path before interruption: {early:?}"),
                first = dst.rx.recv() => assert_eq!(first, Some(marker)),
            }
            a.close(0u32.into(), b"lab stopped");
            let error = paths.await.unwrap_err();
            assert!(matches!(
                a.close_reason(),
                Some(quinn::ConnectionError::LocallyClosed)
            ));
            for app in [&mut src, &mut dst] {
                assert!(app.tx.is_closed());
                assert_eq!(
                    app.rx.recv().await,
                    None,
                    "path loss must not deliver a FIN"
                );
            }
            println!(
                "interrupted after delivery: {} both mailboxes released",
                error.kind()
            );
            bound.close();
            return Ok(());
        }
        let result = tokio::try_join!(paths, exchange(src, dst));
        bound.close();
        result?;
        for (c, prior) in [a, b].into_iter().zip(before) {
            let sent = c.stats().frame_tx;
            if split {
                assert_eq!(sent.datagram, prior.datagram);
                assert!(sent.stream > prior.stream);
            } else {
                assert!(sent.datagram > prior.datagram);
            }
        }
        Ok::<(), io::Error>(())
    };
    let result = tokio::select! {
        _ = &mut hop => panic!("link exited while owned"),
        done = run => done,
    };
    drop(active);
    let counts = hop.await;
    result?;
    if case != Case::InterruptSplit {
        println!(
            "C5_LAB_COUPLED case={case:?} verified_request={REQUEST} verified_reply={REPLY} native=BLOCKED {counts:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn authenticated_coupled_half_close_and_resume() {
    for case in [Case::Raw, Case::Split] {
        timeout(Duration::from_secs(25), coupled(case))
            .await
            .expect("path stalled")
            .unwrap();
    }
}

#[tokio::test]
async fn interrupted_authenticated_stream_is_not_an_orderly_fin() {
    timeout(Duration::from_secs(10), coupled(Case::InterruptSplit))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn lost_ip_owner_closes_both_local_mailboxes() {
    let (app, local) = mailbox(1);
    let (mut peer, ip) = mailbox(1);
    drop(peer.tx);
    let result = timeout(Duration::from_secs(1), tcp::drive(1, true, ip, local, None))
        .await
        .unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    assert!(app.tx.is_closed() && app.rx.is_closed());
    assert!(peer.rx.recv().await.is_none());
}
