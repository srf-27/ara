use super::state::{AttemptPauseState, ControlSignal, ProgressWatchdog};
use crate::read_prefixed_body;
use ara_identity::AuthenticatedPeer;
use ara_proto::{
    ErrorCode,
    file::{File, FileMessage},
    file_v2::{CoordFrame, CoordV2Action, CoordV2Record, STREAM_HEADER_LEN},
};
use ara_transport::{BoundQuinnSession, ReliableStream};
use bytes::BytesMut;
use std::{future::Future, sync::Arc, time::Instant};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, watch},
};

pub trait MultistreamTransport: Send + Sync {
    fn peer(&self) -> &AuthenticatedPeer;
    fn require_v2(&self) -> Result<(), ErrorCode>;
    fn open_stream(&self) -> impl Future<Output = Result<ReliableStream, ErrorCode>> + Send;
    fn open_stream_with_priority(
        &self,
        _priority: i32,
    ) -> impl Future<Output = Result<ReliableStream, ErrorCode>> + Send {
        self.open_stream()
    }
    fn accept_stream(&self) -> impl Future<Output = Result<ReliableStream, ErrorCode>> + Send;
}

impl MultistreamTransport for Arc<BoundQuinnSession> {
    fn peer(&self) -> &AuthenticatedPeer {
        BoundQuinnSession::peer(self)
    }

    fn require_v2(&self) -> Result<(), ErrorCode> {
        self.require_file_alpn()
    }

    async fn open_stream(&self) -> Result<ReliableStream, ErrorCode> {
        BoundQuinnSession::open_stream(self)
            .await
            .map_err(|_| ErrorCode::NotFound)
    }

    async fn open_stream_with_priority(&self, priority: i32) -> Result<ReliableStream, ErrorCode> {
        BoundQuinnSession::open_stream_with_priority(self, priority)
            .await
            .map_err(|_| ErrorCode::NotFound)
    }

    async fn accept_stream(&self) -> Result<ReliableStream, ErrorCode> {
        BoundQuinnSession::accept_stream(self)
            .await
            .map_err(|_| ErrorCode::NotFound)
    }
}

pub(super) async fn write_coord_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &CoordFrame,
) -> Result<(), ErrorCode> {
    let mut bytes = frame.encode_prefixed()?;
    writer
        .write_all_buf(&mut bytes)
        .await
        .map_err(|_| ErrorCode::NotFound)?;
    writer.flush().await.map_err(|_| ErrorCode::NotFound)
}

pub(super) async fn read_coord_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    pending: &mut BytesMut,
    allow_v2: bool,
) -> Result<Option<CoordFrame>, ErrorCode> {
    read_prefixed_body(reader, pending)
        .await?
        .map(|body| CoordFrame::decode_body(body, allow_v2))
        .transpose()
}

pub(super) async fn read_exact_header<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<[u8; STREAM_HEADER_LEN], ErrorCode> {
    let mut buf = [0u8; STREAM_HEADER_LEN];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|_| ErrorCode::InvalidLength)?;
    Ok(buf)
}

pub(super) async fn recv_ctrl(
    ctrl_rx: &mut Option<mpsc::Receiver<ControlSignal>>,
) -> Option<ControlSignal> {
    match ctrl_rx.as_mut() {
        Some(rx) => match rx.recv().await {
            Some(sig) => Some(sig),
            None => {
                *ctrl_rx = None;
                std::future::pending().await
            }
        },
        None => std::future::pending().await,
    }
}

pub(super) async fn recv_ctrl_or_closed(
    ctrl_rx: &mut Option<mpsc::Receiver<ControlSignal>>,
) -> Option<ControlSignal> {
    match ctrl_rx.as_mut() {
        Some(rx) => rx.recv().await,
        None => None,
    }
}

pub(super) async fn send_pre_accept_cancel(
    coord_tx: &mut (impl AsyncWrite + Unpin),
    transfer_id: u64,
    code: ErrorCode,
) {
    let _ = coord_tx.write_all(&[0]).await;
    let _ = write_coord_frame(
        coord_tx,
        &CoordFrame::V1(FileMessage {
            transfer_id,
            body: Some(File::Cancel(code as i32)),
        }),
    )
    .await;
    let _ = coord_tx.shutdown().await;
}

pub(super) fn handle_remote_cancel(
    code: i32,
    remote_cancel_flag: Option<&Arc<std::sync::atomic::AtomicBool>>,
) -> ErrorCode {
    let err = ErrorCode::try_from(code).unwrap_or(ErrorCode::InvalidFrame);
    // Only an explicit user cancellation or decline uses Unspecified.
    if err == ErrorCode::Unspecified
        && let Some(flag) = remote_cancel_flag
    {
        flag.store(true, std::sync::atomic::Ordering::Release);
    }
    err
}

pub(super) fn handle_remote_pause_action(
    action: CoordV2Action,
    pause_state: &mut AttemptPauseState,
    paused_tx: Option<&watch::Sender<bool>>,
    remote_pause_hook: Option<&Arc<dyn Fn(bool) + Send + Sync>>,
    watchdog: &mut ProgressWatchdog,
) -> Result<(), ErrorCode> {
    let remote_paused = match action {
        CoordV2Action::Pause => {
            pause_state.apply_remote_pause();
            true
        }
        CoordV2Action::Resume => {
            pause_state.apply_remote_resume();
            false
        }
        _ => return Err(ErrorCode::InvalidFrame),
    };
    let paused = pause_state.is_paused();
    if let Some(tx) = paused_tx {
        let _ = tx.send(paused);
    }
    if let Some(hook) = remote_pause_hook {
        hook(paused);
    }
    watchdog.set_remote_paused(remote_paused, paused, Instant::now());
    Ok(())
}

#[expect(clippy::too_many_arguments)]
pub(super) async fn handle_local_ctrl_signal<W: AsyncWrite + Unpin>(
    sig: Option<ControlSignal>,
    is_sender: bool,
    commit_sent: bool,
    transfer_id: u64,
    pause_state: &mut AttemptPauseState,
    paused_tx: &watch::Sender<bool>,
    pause_hook: Option<&Arc<dyn Fn(bool) + Send + Sync>>,
    watchdog: &mut ProgressWatchdog,
    coord_tx: &mut W,
) -> Result<(), ErrorCode> {
    match sig {
        Some(ControlSignal::Pause) => {
            if commit_sent {
                // Commit already sent; reconcile UI back to active instead of leaving it paused.
                if let Some(hook) = pause_hook {
                    hook(false);
                }
                return Ok(());
            }
            pause_state.apply_local_pause(is_sender)?;
            let paused = pause_state.is_paused();
            let _ = paused_tx.send(paused);
            if let Some(hook) = pause_hook {
                hook(paused);
            }
            watchdog.set_task_paused(paused, Instant::now());
            write_coord_frame(
                coord_tx,
                &CoordFrame::V2 {
                    transfer_id,
                    record: CoordV2Record::pause(),
                },
            )
            .await
        }
        Some(ControlSignal::Resume) => {
            if commit_sent {
                return Ok(());
            }
            pause_state.apply_local_resume();
            let paused = pause_state.is_paused();
            let _ = paused_tx.send(paused);
            if let Some(hook) = pause_hook {
                hook(paused);
            }
            watchdog.set_task_paused(paused, Instant::now());
            write_coord_frame(
                coord_tx,
                &CoordFrame::V2 {
                    transfer_id,
                    record: CoordV2Record::resume(),
                },
            )
            .await
        }
        Some(ControlSignal::Cancel) => {
            if !commit_sent {
                let _ = write_coord_frame(
                    coord_tx,
                    &CoordFrame::V1(FileMessage {
                        transfer_id,
                        body: Some(File::Cancel(ErrorCode::Unspecified as i32)),
                    }),
                )
                .await;
                let _ = coord_tx.shutdown().await;
            }
            Err(ErrorCode::Unspecified)
        }
        None => Ok(()),
    }
}
