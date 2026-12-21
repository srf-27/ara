//! Real yamux framing and flow control, over a bounded in-memory Tokio transport.
use std::{future::poll_fn, pin::pin, sync::Arc, task::Poll, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time::timeout,
};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Config, Connection, ConnectionError, DEFAULT_CREDIT, Mode, Stream};

const MAX_STREAMS: usize = 32;
const APPLICATION: usize = 24;
type Channel = Compat<Stream>;

fn connection(socket: DuplexStream, mode: Mode) -> Connection<Compat<DuplexStream>> {
    let mut config = Config::default();
    // The default 512 streams would require at least 128 MiB before reducing the window.
    config
        .set_max_num_streams(MAX_STREAMS)
        .set_max_connection_receive_window(Some(16 * 1024 * 1024));
    Connection::new(socket.compat(), config, mode)
}

struct Inbound {
    stream: Channel,
    _slot: OwnedSemaphorePermit,
}

async fn exercise(n: usize, body: impl AsyncFnOnce(Vec<Channel>, mpsc::Receiver<Option<Inbound>>)) {
    let (a, b) = duplex(4096);
    let mut client = connection(a, Mode::Client);
    let mut server = connection(b, Mode::Server);
    let mut streams = Vec::new();
    for _ in 0..n {
        streams.push(
            poll_fn(|cx| client.poll_new_outbound(cx))
                .await
                .unwrap()
                .compat(),
        );
    }
    let slots = Arc::new(Semaphore::new(APPLICATION));
    let (tx, rx) = mpsc::channel(APPLICATION);
    let mut run = pin!(body(streams, rx));
    timeout(Duration::from_secs(10), async {
        loop {
            tokio::select! {
                () = &mut run => break,
                _ = poll_fn(|cx| client.poll_next_inbound(cx)) => panic!("unexpected client event"),
                next = poll_fn(|cx| server.poll_next_inbound(cx)) => {
                    let stream = next.unwrap().unwrap();
                    let admitted = slots.clone().try_acquire_owned().ok().map(|slot|
                        Inbound { stream: stream.compat(), _slot: slot });
                    // None records a rejection; dropping the actual stream issues RST.
                    tx.try_send(admitted).expect("application events must stay bounded");
                }
            }
        }
    })
    .await
    .expect("yamux driver stalled");
}

#[tokio::test]
async fn protocol_limit() {
    let (a, _other) = duplex(4096);
    let mut client = connection(a, Mode::Client);
    let mut live = Vec::new();
    for _ in 0..MAX_STREAMS {
        live.push(poll_fn(|cx| client.poll_new_outbound(cx)).await.unwrap());
    }
    assert!(matches!(
        poll_fn(|cx| client.poll_new_outbound(cx)).await,
        Err(ConnectionError::TooManyStreams)
    ));
}

async fn protocol_group_session(verify_33rd_rejection: bool) {
    let (a, b) = duplex(4096);
    let mut client = connection(a, Mode::Client);
    let mut server = connection(b, Mode::Server);
    let mut outbound = Vec::with_capacity(MAX_STREAMS);
    for _ in 0..MAX_STREAMS {
        outbound.push(
            poll_fn(|cx| client.poll_new_outbound(cx))
                .await
                .unwrap()
                .compat(),
        );
    }
    let (tx, mut rx) = mpsc::channel::<Channel>(MAX_STREAMS);
    let (reject_tx, reject_rx) = oneshot::channel::<()>();
    let (rejected_tx, rejected_rx) = oneshot::channel::<bool>();
    let body = async move {
        let mut accepted = Vec::with_capacity(MAX_STREAMS);
        for (idx, stream) in outbound.iter_mut().enumerate() {
            stream.write_all(&[idx as u8, 0xa5]).await.unwrap();
            stream.flush().await.unwrap();
            let mut inc = rx.recv().await.unwrap();
            let mut buf = [0u8; 2];
            inc.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, [idx as u8, 0xa5]);
            accepted.push(inc);
        }
        if verify_33rd_rejection {
            // Assert the 33rd stream is rejected while all 32 streams are live on both sides.
            // yamux 0.14.1 treats TooManyStreams as connection-fatal (active.cleanup), so this
            // check runs in its own 32-stream session after payload transfer completes.
            reject_tx.send(()).unwrap();
            assert!(
                rejected_rx.await.unwrap(),
                "33rd stream must fail with TooManyStreams while all 32 streams are live"
            );
            return;
        }
        // Slow-reader credit exhaustion on stream 0 must isolate stream 0 without blocking others.
        // Account for the 2-byte live-transfer payload already sent on stream 0.
        let (first_out, rest_out) = outbound.split_at_mut(1);
        let (first_in, rest_in) = accepted.split_at_mut(1);
        let chunk = [42; 8192];
        let mut to_write = DEFAULT_CREDIT as usize - 2;
        while to_write > 0 {
            let n = to_write.min(chunk.len());
            first_out[0].write_all(&chunk[..n]).await.unwrap();
            to_write -= n;
        }
        first_out[0].flush().await.unwrap();
        let mut extra = pin!(first_out[0].write_u8(99));
        assert!(poll_fn(|cx| Poll::Ready(extra.as_mut().poll(cx).is_pending())).await);
        // Exercise both client-first and server-first half-close while stream 0 stays blocked.
        half_close(&mut rest_out[0], &mut rest_in[0]).await;
        half_close(&mut rest_in[1], &mut rest_out[1]).await;
        assert!(poll_fn(|cx| Poll::Ready(extra.as_mut().poll(cx).is_pending())).await);
        // Drain stream 0, verify the blocked byte arrives, then close stream 0 cleanly.
        let mut buf = [0u8; 8192];
        let mut to_read = DEFAULT_CREDIT as usize - 2;
        while to_read > 0 {
            let n = to_read.min(buf.len());
            first_in[0].read_exact(&mut buf[..n]).await.unwrap();
            assert_eq!(&buf[..n], &chunk[..n]);
            to_read -= n;
        }
        extra.await.unwrap();
        assert_eq!(first_in[0].read_u8().await.unwrap(), 99);
        half_close(&mut first_out[0], &mut first_in[0]).await;
    };
    let mut run = pin!(body);
    let mut reject_rx = pin!(reject_rx);
    let mut reject_armed = verify_33rd_rejection;
    let mut rejected_sent = false;
    let mut rejected_tx = Some(rejected_tx);
    timeout(Duration::from_secs(10), async {
        loop {
            tokio::select! {
                () = &mut run => break,
                res = &mut reject_rx, if reject_armed => {
                    reject_armed = false;
                    res.unwrap();
                    let rejected = matches!(
                        poll_fn(|cx| client.poll_new_outbound(cx)).await,
                        Err(ConnectionError::TooManyStreams)
                    );
                    rejected_sent = true;
                    rejected_tx.take().unwrap().send(rejected).unwrap();
                }
                ev = poll_fn(|cx| client.poll_next_inbound(cx)), if !rejected_sent => {
                    panic!("unexpected client event: {ev:?}");
                }
                next = poll_fn(|cx| server.poll_next_inbound(cx)), if !rejected_sent => {
                    let stream = next.expect("server EOF").expect("server error").compat();
                    tx.try_send(stream).expect("protocol group accepts all 32 streams");
                }
            }
        }
    })
    .await
    .expect("yamux 32-stream protocol group stalled");
}

#[tokio::test]
async fn protocol_group_transfers_32_live_streams_and_rejects_33rd() {
    protocol_group_session(false).await;
    protocol_group_session(true).await;
}

#[tokio::test]
async fn inbound_limit_counts_live_streams_not_just_queued_events() {
    exercise(APPLICATION + 2, async |mut senders, mut incoming| {
        let mut live = Vec::new();
        for stream in senders.iter_mut().take(APPLICATION) {
            stream.write_u8(0).await.unwrap();
            let mut accepted = incoming.recv().await.unwrap().unwrap();
            assert_eq!(accepted.stream.read_u8().await.unwrap(), 0);
            live.push(accepted);
        }
        let excess = &mut senders[APPLICATION];
        excess.write_u8(1).await.unwrap();
        assert!(incoming.recv().await.unwrap().is_none());
        assert_eq!(excess.read(&mut [0]).await.unwrap(), 0);
        assert!(excess.write_u8(2).await.is_err());
        drop(live.pop().unwrap());
        senders[APPLICATION + 1].write_u8(3).await.unwrap();
        let mut accepted = incoming.recv().await.unwrap().unwrap();
        assert_eq!(accepted.stream.read_u8().await.unwrap(), 3);
    })
    .await;
}

async fn half_close(writer: &mut Channel, reader: &mut Channel) {
    writer.write_all(b"req").await.unwrap();
    writer.shutdown().await.unwrap();
    let mut buf = [0; 3];
    reader.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"req");
    assert_eq!(reader.read(&mut buf).await.unwrap(), 0);
    reader.write_all(b"ack").await.unwrap();
    reader.shutdown().await.unwrap();
    writer.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ack");
    assert_eq!(writer.read(&mut buf).await.unwrap(), 0);
}

#[tokio::test]
async fn either_side_can_finish_first() {
    exercise(2, async |mut senders, mut incoming| {
        for (side, client) in senders.iter_mut().enumerate() {
            client.write_u8(7).await.unwrap();
            let mut accepted = incoming.recv().await.unwrap().unwrap();
            let server = &mut accepted.stream;
            assert_eq!(server.read_u8().await.unwrap(), 7);
            if side == 0 {
                half_close(client, server).await;
            } else {
                half_close(server, client).await;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn stalled_reader_exhausts_credit_but_other_stream_progresses() {
    exercise(2, async |mut senders, mut incoming| {
        let mut slow = senders.remove(0);
        let chunk = [42; 8192];
        for _ in 0..DEFAULT_CREDIT as usize / chunk.len() {
            slow.write_all(&chunk).await.unwrap();
        }
        slow.flush().await.unwrap();
        let mut stalled = incoming.recv().await.unwrap().unwrap();
        let mut extra = pin!(slow.write_u8(99));
        assert!(poll_fn(|cx| Poll::Ready(extra.as_mut().poll(cx).is_pending())).await);
        let fast = &mut senders[0];
        fast.write_u8(9).await.unwrap();
        let mut accepted = incoming.recv().await.unwrap().unwrap();
        assert_eq!(accepted.stream.read_u8().await.unwrap(), 9);
        half_close(fast, &mut accepted.stream).await;
        assert!(poll_fn(|cx| Poll::Ready(extra.as_mut().poll(cx).is_pending())).await);
        let mut buf = [0; 8192];
        for _ in 0..DEFAULT_CREDIT as usize / buf.len() {
            stalled.stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, chunk);
        }
        extra.await.unwrap();
        assert_eq!(stalled.stream.read_u8().await.unwrap(), 99);
    })
    .await;
}
