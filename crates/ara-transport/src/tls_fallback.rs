//! S3-4A authenticated TCP/TLS 443 fallback transports:
//! - TR (`ara-tr/2`): length-prefixed C1 v2 control + `TrOverlay` frames (no EOF wait on bind).
//! - TB (`ara-tb/2`): yamux multiplexed streams with protocol cap 32 and app inbound cap 24.

use std::{
    collections::VecDeque,
    future::poll_fn,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ara_identity::{AuthenticatedPeer, BindContext, DeviceKey, SnapshotVerifier, TlsSession};
use ara_proto::{
    ErrorCode, Message as _,
    control::{Control, ControlMessage},
    mux::{ControlRecord, decode_record_len},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
};
use tokio_rustls::TlsStream;
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Config, Connection, ConnectionError, Mode};

pub const TB_PROTOCOL_MAX_STREAMS: usize = 32;
pub const TB_APP_INBOUND_LIMIT: usize = 24;
pub const TB_MAX_CONN_RECV_WINDOW: usize = 16 * 1024 * 1024;
const MAX_INBOUND_DRAIN_PER_TURN: usize = 32;

/// Verify negotiated ALPN, exchange exact-length `SessionBind` without waiting for EOF
/// (preserving trailing bytes verbatim per contract-02-transport.md:45), and fail closed.
pub async fn authorize_tls_stream<S>(
    mut stream: TlsStream<S>,
    key: &DeviceKey,
    context: BindContext,
    trust: &SnapshotVerifier,
    expected_alpn: &[u8],
    timeout: Duration,
) -> Result<(TlsStream<S>, AuthenticatedPeer), ErrorCode>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let result = tokio::time::timeout(timeout, async {
        let negotiated = match &stream {
            TlsStream::Client(c) => c.get_ref().1.alpn_protocol(),
            TlsStream::Server(s) => s.get_ref().1.alpn_protocol(),
        };
        if negotiated != Some(expected_alpn) {
            return Err(ErrorCode::UnsupportedVersion);
        }
        let binding = match &stream {
            TlsStream::Client(c) => key.bind(c.get_ref().1 as &dyn TlsSession, context)?,
            TlsStream::Server(s) => key.bind(s.get_ref().1 as &dyn TlsSession, context)?,
        };
        let outgoing = ControlMessage {
            body: Some(Control::SessionBind(binding.message())),
        }
        .encode_to_vec();
        let len_prefix = u32::try_from(outgoing.len())
            .map_err(|_| ErrorCode::InvalidLength)?
            .to_be_bytes();

        // Split via raw tokio::io::split so read/write make progress concurrently with zero extra buffering.
        let (mut rd, mut wr) = tokio::io::split(&mut stream);
        let write = async {
            wr.write_all(&len_prefix)
                .await
                .map_err(|_| ErrorCode::NotFound)?;
            wr.write_all(&outgoing)
                .await
                .map_err(|_| ErrorCode::NotFound)?;
            wr.flush().await.map_err(|_| ErrorCode::NotFound)?;
            Ok::<(), ErrorCode>(())
        };
        let read = async {
            let mut prefix = [0u8; 4];
            rd.read_exact(&mut prefix)
                .await
                .map_err(|_| ErrorCode::InvalidLength)?;
            let len = u32::from_be_bytes(prefix) as usize;
            if !(1..=ControlMessage::MAX_LEN).contains(&len) {
                return Err(ErrorCode::InvalidLength);
            }
            let mut frame = vec![0u8; len];
            rd.read_exact(&mut frame)
                .await
                .map_err(|_| ErrorCode::InvalidLength)?;
            Ok::<Vec<u8>, ErrorCode>(frame)
        };
        let ((), frame) = tokio::try_join!(write, read)?;
        let Control::SessionBind(message) = ControlMessage::decode_frame(frame.into())? else {
            return Err(ErrorCode::InvalidFrame);
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ErrorCode::Expired)?
            .as_secs();
        binding.verify(&message, trust, now)
    })
    .await
    .unwrap_or(Err(ErrorCode::Expired));

    match result {
        Ok(peer) => Ok((stream, peer)),
        Err(err) => {
            let _ = tokio::time::timeout(timeout, stream.shutdown()).await;
            Err(err)
        }
    }
}

/// Authenticated TCP/TLS 443 control + realtime fallback session (`ara-tr/2`).
pub struct BoundTrSession<S> {
    stream: TlsStream<S>,
    peer: AuthenticatedPeer,
}

impl<S> BoundTrSession<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    pub async fn authorize(
        stream: TlsStream<S>,
        key: &DeviceKey,
        context: BindContext,
        trust: &SnapshotVerifier,
        timeout: Duration,
    ) -> Result<Self, ErrorCode> {
        let (stream, peer) = authorize_tls_stream(
            stream,
            key,
            context,
            trust,
            ara_proto::mux::ALPN_TR_V2,
            timeout,
        )
        .await?;
        Ok(Self { stream, peer })
    }

    pub fn peer(&self) -> &AuthenticatedPeer {
        &self.peer
    }

    pub async fn send_record(&mut self, record: &ControlRecord) -> Result<(), ErrorCode> {
        let wire = record.encode_record()?;
        self.stream
            .write_all(&wire)
            .await
            .map_err(|_| ErrorCode::NotFound)?;
        self.stream.flush().await.map_err(|_| ErrorCode::NotFound)
    }

    /// Validate 4-byte length prefix before allocating body; allows `TrOverlay` frames.
    pub async fn recv_record(&mut self) -> Result<ControlRecord, ErrorCode> {
        let mut prefix = [0u8; 4];
        self.stream
            .read_exact(&mut prefix)
            .await
            .map_err(|_| ErrorCode::InvalidLength)?;
        let len = decode_record_len(prefix)?;
        let mut body = vec![0u8; len];
        self.stream
            .read_exact(&mut body)
            .await
            .map_err(|_| ErrorCode::InvalidLength)?;
        ControlRecord::decode_record_body(&body, true)
    }

    pub async fn shutdown(&mut self) {
        let _ = self.stream.shutdown().await;
    }
}

type ReleaseBundle = (OwnedSemaphorePermit, Option<OwnedSemaphorePermit>);

/// Tracks whether the underlying TLS stream stalled on a write or flush.
/// In `yamux 0.14.1`, `Active::poll` skips `stream_receivers` while `pending_write_frame`
/// is queued behind a stalled socket write; permits may only be released after a poll
/// completes with `!write_stalled`.
struct TrackedIo<S> {
    inner: TlsStream<S>,
    write_stalled: Arc<AtomicBool>,
}

impl<S> TrackedIo<S> {
    fn new(inner: TlsStream<S>, write_stalled: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            write_stalled,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TrackedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TrackedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Pending => {
                self.write_stalled.store(true, Ordering::Release);
                Poll::Pending
            }
            Poll::Ready(Ok(n)) => {
                self.write_stalled.store(false, Ordering::Release);
                Poll::Ready(Ok(n))
            }
            err => err,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending => {
                self.write_stalled.store(true, Ordering::Release);
                Poll::Pending
            }
            Poll::Ready(Ok(())) => {
                self.write_stalled.store(false, Ordering::Release);
                Poll::Ready(Ok(()))
            }
            err => err,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn handle_incoming(
    stream: yamux::Stream,
    proto_drv: &Arc<Semaphore>,
    in_drv: &Arc<Semaphore>,
    release_tx: &mpsc::Sender<ReleaseBundle>,
    inbound_tx: &mpsc::Sender<TbStream>,
    pending_releases: &mut VecDeque<ReleaseBundle>,
) {
    let Ok(proto_permit) = proto_drv.clone().try_acquire_owned() else {
        // Drop immediately to issue stream RST without killing TB.
        drop(stream);
        return;
    };
    let Ok(app_permit) = in_drv.clone().try_acquire_owned() else {
        drop(stream);
        // Defer permit release until yamux processes the stream drop without write stall.
        pending_releases.push_back((proto_permit, None));
        return;
    };
    let tb = TbStream {
        inner: Some(stream.compat()),
        release_tx: release_tx.clone(),
        protocol_permit: Some(proto_permit),
        inbound_permit: Some(app_permit),
    };
    if let Err(mpsc::error::TrySendError::Full(tb) | mpsc::error::TrySendError::Closed(tb)) =
        inbound_tx.try_send(tb)
    {
        drop(tb);
    }
}

fn poll_inbound_once<S>(
    cx: &mut Context<'_>,
    conn: &mut Connection<Compat<TrackedIo<S>>>,
    write_stalled: &AtomicBool,
    pending_releases: &mut VecDeque<ReleaseBundle>,
) -> Poll<Option<Result<yamux::Stream, ConnectionError>>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let snapshot = pending_releases.len();
    let res = conn.poll_next_inbound(cx);
    if !write_stalled.load(Ordering::Acquire)
        && snapshot > 0
        && matches!(&res, Poll::Pending | Poll::Ready(Some(Ok(_))))
    {
        pending_releases.drain(..snapshot);
    }
    res
}

/// A live yamux stream holding its bounded protocol (and optional inbound) permits until
/// the driver task polls `yamux::Connection` and processes the stream drop.
pub struct TbStream {
    inner: Option<Compat<yamux::Stream>>,
    release_tx: mpsc::Sender<ReleaseBundle>,
    protocol_permit: Option<OwnedSemaphorePermit>,
    inbound_permit: Option<OwnedSemaphorePermit>,
}

impl Drop for TbStream {
    fn drop(&mut self) {
        // Drop the yamux stream first so its close command is already queued before handing
        // the permits to the driver for post-poll release.
        drop(self.inner.take());
        if let Some(protocol_permit) = self.protocol_permit.take() {
            let inbound_permit = self.inbound_permit.take();
            let _ = self.release_tx.try_send((protocol_permit, inbound_permit));
        }
    }
}

impl AsyncRead for TbStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner).poll_read(cx, buf),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for TbStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner).poll_write(cx, buf),
            None => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner).poll_flush(cx),
            None => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

struct OpenStreamRequest {
    permit: OwnedSemaphorePermit,
    reply: oneshot::Sender<Result<TbStream, ErrorCode>>,
}

/// Authenticated TCP/TLS 443 yamux bulk fallback session (`ara-tb/2`).
/// Enforces separate protocol (32) and app inbound (24) live-stream caps without triggering
/// `yamux 0.14.1`'s connection-fatal `TooManyStreams` error during normal overload.
pub struct BoundTbSession {
    peer: AuthenticatedPeer,
    open_tx: mpsc::Sender<OpenStreamRequest>,
    inbound_rx: mpsc::Receiver<TbStream>,
    protocol_permits: Arc<Semaphore>,
    inbound_permits: Arc<Semaphore>,
    close_tx: oneshot::Sender<()>,
    // Tracked so close() can optionally drop the driver cleanly.
    _closed: bool,
}

impl BoundTbSession {
    pub async fn authorize<S>(
        stream: TlsStream<S>,
        key: &DeviceKey,
        context: BindContext,
        trust: &SnapshotVerifier,
        timeout: Duration,
    ) -> Result<Self, ErrorCode>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mode = match &stream {
            TlsStream::Client(_) => Mode::Client,
            TlsStream::Server(_) => Mode::Server,
        };
        let (stream, peer) = authorize_tls_stream(
            stream,
            key,
            context,
            trust,
            ara_proto::mux::ALPN_TB_V2,
            timeout,
        )
        .await?;
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| ErrorCode::NotFound)?;

        let mut config = Config::default();
        config
            .set_max_num_streams(TB_PROTOCOL_MAX_STREAMS)
            .set_max_connection_receive_window(Some(TB_MAX_CONN_RECV_WINDOW));
        let write_stalled = Arc::new(AtomicBool::new(false));
        let mut conn = Connection::new(
            TrackedIo::new(stream, write_stalled.clone()).compat(),
            config,
            mode,
        );

        let protocol_permits = Arc::new(Semaphore::new(TB_PROTOCOL_MAX_STREAMS));
        let inbound_permits = Arc::new(Semaphore::new(TB_APP_INBOUND_LIMIT));
        let (open_tx, mut open_rx) = mpsc::channel::<OpenStreamRequest>(TB_PROTOCOL_MAX_STREAMS);
        let (inbound_tx, inbound_rx) = mpsc::channel::<TbStream>(TB_APP_INBOUND_LIMIT);
        let (release_tx, mut release_rx) = mpsc::channel::<ReleaseBundle>(TB_PROTOCOL_MAX_STREAMS);
        let (close_tx, mut close_rx) = oneshot::channel::<()>();

        let proto_drv = protocol_permits.clone();
        let in_drv = inbound_permits.clone();
        runtime.spawn(async move {
            let mut pending_releases = VecDeque::with_capacity(TB_PROTOCOL_MAX_STREAMS);

            loop {
                tokio::select! {
                    biased;
                    _ = &mut close_rx => {
                        let _ = poll_fn(|cx| conn.poll_close(cx)).await;
                        break;
                    }
                    released = release_rx.recv() => {
                        if let Some(bundle) = released {
                            pending_releases.push_back(bundle);
                            // Drain boundedly so queued StreamCommand::Drop commands run
                            // `on_drop_stream` before returning semaphore permits.
                            let mut conn_dead = false;
                            for _ in 0..MAX_INBOUND_DRAIN_PER_TURN {
                                match poll_fn(|cx| {
                                    Poll::Ready(match poll_inbound_once(
                                        cx,
                                        &mut conn,
                                        &write_stalled,
                                        &mut pending_releases,
                                    ) {
                                        Poll::Ready(v) => Some(v),
                                        Poll::Pending => None,
                                    })
                                }).await {
                                    Some(Some(Ok(stream))) => handle_incoming(
                                        stream,
                                        &proto_drv,
                                        &in_drv,
                                        &release_tx,
                                        &inbound_tx,
                                        &mut pending_releases,
                                    ),
                                    Some(Some(Err(_))) | Some(None) => {
                                        conn_dead = true;
                                        break;
                                    }
                                    None => break,
                                }
                            }
                            if conn_dead {
                                break;
                            }
                        }
                    }
                    req = open_rx.recv() => {
                        let Some(req) = req else {
                            let _ = poll_fn(|cx| conn.poll_close(cx)).await;
                            break;
                        };
                        if req.reply.is_closed() {
                            drop(req.permit);
                            continue;
                        }
                        // Drain boundedly before poll_new_outbound so yamux observes dropped
                        // streams promptly without letting an inbound SYN flood starve the loop.
                        let mut conn_dead = false;
                        for _ in 0..MAX_INBOUND_DRAIN_PER_TURN {
                            match poll_fn(|cx| {
                                Poll::Ready(match poll_inbound_once(
                                    cx,
                                    &mut conn,
                                    &write_stalled,
                                    &mut pending_releases,
                                ) {
                                    Poll::Ready(v) => Some(v),
                                    Poll::Pending => None,
                                })
                            }).await {
                                Some(Some(Ok(stream))) => handle_incoming(
                                    stream,
                                    &proto_drv,
                                    &in_drv,
                                    &release_tx,
                                    &inbound_tx,
                                    &mut pending_releases,
                                ),
                                Some(Some(Err(_))) | Some(None) => {
                                    conn_dead = true;
                                    break;
                                }
                                None => break,
                            }
                        }
                        if conn_dead {
                            let _ = req.reply.send(Err(ErrorCode::NotFound));
                            break;
                        }
                        match poll_fn(|cx| conn.poll_new_outbound(cx)).await {
                            Ok(stream) => {
                                let tb = TbStream {
                                    inner: Some(stream.compat()),
                                    release_tx: release_tx.clone(),
                                    protocol_permit: Some(req.permit),
                                    inbound_permit: None,
                                };
                                if let Err(dropped) = req.reply.send(Ok(tb)) {
                                    drop(dropped);
                                }
                            }
                            Err(ConnectionError::TooManyStreams) => {
                                // `yamux 0.14.1` transitions to Cleanup/Closed on TooManyStreams.
                                let _ = req.reply.send(Err(ErrorCode::Busy));
                                break;
                            }
                            Err(_) => {
                                let _ = req.reply.send(Err(ErrorCode::NotFound));
                                break;
                            }
                        }
                    }
                    incoming = poll_fn(|cx| {
                        poll_inbound_once(cx, &mut conn, &write_stalled, &mut pending_releases)
                    }) => {
                        match incoming {
                            Some(Ok(stream)) => handle_incoming(
                                stream,
                                &proto_drv,
                                &in_drv,
                                &release_tx,
                                &inbound_tx,
                                &mut pending_releases,
                            ),
                            Some(Err(_)) | None => break,
                        }
                    }
                }
            }
        });

        Ok(Self {
            peer,
            open_tx,
            inbound_rx,
            protocol_permits,
            inbound_permits,
            close_tx,
            _closed: false,
        })
    }

    pub fn peer(&self) -> &AuthenticatedPeer {
        &self.peer
    }

    pub fn available_protocol_permits(&self) -> usize {
        self.protocol_permits.available_permits()
    }

    pub fn available_inbound_permits(&self) -> usize {
        self.inbound_permits.available_permits()
    }

    /// Acquire a protocol stream permit before requesting `yamux::poll_new_outbound`.
    pub async fn open_stream(&self, timeout: Duration) -> Result<TbStream, ErrorCode> {
        let permit = tokio::time::timeout(timeout, self.protocol_permits.clone().acquire_owned())
            .await
            .map_err(|_| ErrorCode::Expired)?
            .map_err(|_| ErrorCode::NotFound)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        self.open_tx
            .try_send(OpenStreamRequest {
                permit,
                reply: reply_tx,
            })
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => ErrorCode::Busy,
                mpsc::error::TrySendError::Closed(_) => ErrorCode::NotFound,
            })?;
        tokio::time::timeout(timeout, reply_rx)
            .await
            .map_err(|_| ErrorCode::Expired)?
            .map_err(|_| ErrorCode::NotFound)?
    }

    pub async fn accept_stream(&mut self) -> Option<TbStream> {
        self.inbound_rx.recv().await
    }

    pub fn close(mut self) {
        self._closed = true;
        let _ = self.close_tx.send(());
    }
}
