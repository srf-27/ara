//! Contract 6. TUN-bypassing 1 MiB chunked P2P file transfer engine.

pub mod budget;
mod chunk_dispatch;
pub use chunk_dispatch::{ChunkDispatch, DEFAULT_CHUNK_LANES, MAX_CHUNK_LANES};
pub mod multistream;
pub use multistream::{
    AttemptPauseState, ControlSignal, DEFAULT_IDLE_TIMEOUT, LanePreference, MissingChunkMap,
    MultistreamConfig, MultistreamHandle, MultistreamReceiver, MultistreamSender,
    MultistreamSource, MultistreamTarget, MultistreamTransport, PROGRESS_REPORT_INTERVAL,
    ProgressFeedbackValidator, ProgressWatchdog, ReceiveOutcome, prehash_file_and_chunks,
    prehash_file_and_chunks_cancelable,
};
mod receiver;
pub use receiver::receive_to_staging;
mod resumable;
pub use resumable::{
    BoundFileSender, ResumeSource, ResumeStats, ResumeTarget, receive_bound_resumable,
    receive_resumable, send_resumable,
};
pub mod storage;
pub use storage::{CommitPolicy, PublishCommitGate, is_symlink_or_reparse};

use ara_core::{PeerSessionHandle, StreamPurpose};
use ara_proto::{
    ErrorCode, Message, PeerId,
    file::{BLOCK_SIZE, Block, CHUNK_SIZE, File, FileMessage, Offer},
    ipc::TransferState,
};
use ara_transport::ReliableStream;
use bytes::{Buf, Bytes, BytesMut};
use std::{
    collections::BTreeMap,
    io::ErrorKind,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Semaphore, broadcast},
};

// Keep inbound and outbound admission independent: a local pair needs one of each.
const ACTIVE_FILES_PER_DIRECTION: usize = 32;
static RESUME_SENDING: Semaphore = Semaphore::const_new(ACTIVE_FILES_PER_DIRECTION);
static FILE_RECEIVING: Semaphore = Semaphore::const_new(ACTIVE_FILES_PER_DIRECTION);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferRequest {
    /// Display-only file label. Never interpreted as a filesystem path.
    pub display_name: String,
    pub size: u64,
    pub sha256: [u8; 32],
}

fn validate_display_label(raw: &str) -> Result<(), ErrorCode> {
    if raw.is_empty() || raw == "." || raw == ".." {
        return Err(ErrorCode::InvalidFrame);
    }
    if raw.ends_with('.') || raw.ends_with(' ') {
        return Err(ErrorCode::InvalidFrame);
    }
    for ch in raw.chars() {
        if matches!(
            ch,
            '/' | '\\' | ':' | '\0' | '<' | '>' | '"' | '|' | '?' | '*'
        ) || ch.is_control()
            || matches!(
                ch,
                '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
            )
        {
            return Err(ErrorCode::InvalidFrame);
        }
    }
    let stem = raw
        .split('.')
        .next()
        .unwrap_or(raw)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "CONIN$"
            | "CONOUT$"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Err(ErrorCode::InvalidFrame);
    }
    Ok(())
}

/// Validate a peer-supplied display filename so it cannot escape directories, invoke NTFS ADS,
/// spoof extensions with BiDi overrides, or collide with Windows reserved device names.
pub fn sanitize_display_name(raw: &str) -> Result<String, ErrorCode> {
    if raw.len() > 255 {
        return Err(ErrorCode::InvalidFrame);
    }
    validate_display_label(raw)?;
    Ok(raw.to_owned())
}

impl TransferRequest {
    fn validate(&self) -> Result<(), ErrorCode> {
        // Legacy v1 wire contract permits up to FileMessage::MAX_LEN here (tested in
        // tests/cancellation.rs); all receiver paths enforce <= 255 B via sanitize_display_name.
        validate_display_label(&self.display_name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferEvent {
    Offered {
        transfer_id: u64,
        peer_id: PeerId,
        display_name: String,
        size: u64,
    },
    Accepted {
        transfer_id: u64,
    },
    CreditUpdated {
        transfer_id: u64,
        limit: u64,
    },
    Paused {
        transfer_id: u64,
    },
    Resumed {
        transfer_id: u64,
    },
    Completed {
        transfer_id: u64,
    },
    Cancelled {
        transfer_id: u64,
        reason: ErrorCode,
    },
    Failed {
        transfer_id: u64,
        reason: ErrorCode,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferSummary {
    pub transfer_id: u64,
    pub peer_id: PeerId,
    pub display_name: String,
    pub size: u64,
    pub persisted: u64,
    pub credit: u64,
    pub state: TransferState,
}

fn encode_frame(message: &FileMessage) -> Result<Bytes, ErrorCode> {
    message.validate_fields()?;
    let encoded_len = message.encoded_len();
    if encoded_len == 0 || encoded_len > FileMessage::MAX_LEN {
        return Err(ErrorCode::InvalidLength);
    }
    let mut frame = Vec::with_capacity(4 + encoded_len);
    frame.extend_from_slice(&(encoded_len as u32).to_be_bytes());
    message
        .encode(&mut frame)
        .map_err(|_| ErrorCode::InvalidFrame)?;
    Ok(frame.into())
}

async fn send_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &mut Bytes,
) -> Result<(), ErrorCode> {
    writer
        .write_all_buf(bytes)
        .await
        .map_err(|_| ErrorCode::NotFound)?;
    writer.flush().await.map_err(|_| ErrorCode::NotFound)
}

pub(crate) async fn write_file_frame_no_flush<W: AsyncWrite + Unpin>(
    writer: &mut W,
    message: &FileMessage,
) -> Result<(), ErrorCode> {
    let mut bytes = encode_frame(message)?;
    writer
        .write_all_buf(&mut bytes)
        .await
        .map_err(|_| ErrorCode::NotFound)
}

/// Writes one C1 length-prefixed message. If cancelled, discard this one-shot stream;
/// TransferEngine retains its own cursor for retryable operations.
pub async fn write_file_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    message: &FileMessage,
) -> Result<(), ErrorCode> {
    send_frame(writer, &mut encode_frame(message)?).await
}

/// Reads one C1 message. If cancelled, discard this one-shot stream.
pub async fn read_file_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<FileMessage>, ErrorCode> {
    receive_frame(reader, &mut BytesMut::new()).await
}

pub(crate) async fn read_prefixed_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    pending: &mut BytesMut,
) -> Result<Option<Bytes>, ErrorCode> {
    loop {
        let target = if pending.len() < 4 {
            4
        } else {
            let length = (&pending[..]).get_u32() as usize;
            if length == 0 {
                return Err(ErrorCode::InvalidFrame);
            }
            if length > FileMessage::MAX_LEN {
                return Err(ErrorCode::InvalidLength);
            }
            if pending.len() == length + 4 {
                pending.advance(4);
                return Ok(Some(pending.split().freeze()));
            }
            length + 4
        };
        // Bound each read to the current prefix or checked payload, never the next frame.
        let remaining = target - pending.len();
        pending.reserve(remaining);
        match (&mut *reader)
            .take(remaining as u64)
            .read_buf(pending)
            .await
        {
            Ok(0) if pending.is_empty() => return Ok(None),
            Ok(0) => return Err(ErrorCode::InvalidFrame),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Err(ErrorCode::InvalidFrame),
            Err(_) => return Err(ErrorCode::NotFound),
        }
    }
}

pub(crate) async fn receive_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    pending: &mut BytesMut,
) -> Result<Option<FileMessage>, ErrorCode> {
    read_prefixed_body(reader, pending)
        .await?
        .map(FileMessage::decode_frame)
        .transpose()
}

struct ActiveTransfer {
    peer_id: PeerId,
    request: TransferRequest,
    persisted: u64,
    credit: u64,
    accepted: bool,
    sent: u64,
    send_finished: bool,
    peer_credit: u64,
    pending_block: Option<(Bytes, Bytes)>,
    state: TransferState,
    stream: ReliableStream,
    incoming: BytesMut,
    pending_credit: Option<Bytes>,
}

impl ActiveTransfer {
    async fn send_credit(&mut self, transfer_id: u64, credit: u64) -> Result<(), ErrorCode> {
        // State changes only after flush, so only the same operation can retry.
        // Some(empty) means all bytes were accepted but flush is still pending.
        let frame = match &mut self.pending_credit {
            Some(frame) => frame,
            None => self.pending_credit.insert(encode_frame(&FileMessage {
                transfer_id,
                body: Some(File::FileCredit(credit)),
            })?),
        };
        send_frame(&mut self.stream, frame).await?;
        self.pending_credit = None;
        Ok(())
    }

    fn try_cancel(&mut self, transfer_id: u64) {
        // Best effort only. Never append Cancel to a partially written credit.
        let mut cx = Context::from_waker(Waker::noop());
        let mut stream = Pin::new(&mut self.stream);
        if self.pending_credit.is_none()
            && self.pending_block.is_none()
            && let Ok(mut frame) = encode_frame(&FileMessage {
                transfer_id,
                body: Some(File::Cancel(ErrorCode::Unspecified as i32)),
            })
        {
            while !frame.is_empty() {
                match stream.as_mut().poll_write(&mut cx, &frame) {
                    Poll::Ready(Ok(n)) if n > 0 => frame.advance(n),
                    _ => break,
                }
            }
        }
        let _ = stream.poll_shutdown(&mut cx);
    }
}

pub struct TransferEngine {
    capacity: usize,
    next_id: u64,
    transfers: BTreeMap<u64, ActiveTransfer>,
    events: broadcast::Sender<TransferEvent>,
}

impl TransferEngine {
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "TransferEngine capacity must be positive");
        let (events, _) = broadcast::channel(capacity);
        Self {
            capacity,
            next_id: 1,
            transfers: BTreeMap::new(),
            events,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<TransferEvent> {
        self.events.subscribe()
    }

    pub fn active_count(&self) -> usize {
        self.transfers.len()
    }

    pub fn summary(&self, transfer_id: u64) -> Option<TransferSummary> {
        let entry = self.transfers.get(&transfer_id)?;
        Some(TransferSummary {
            transfer_id,
            peer_id: entry.peer_id,
            display_name: entry.request.display_name.clone(),
            size: entry.request.size,
            persisted: entry.persisted,
            credit: entry.credit,
            state: entry.state,
        })
    }

    pub async fn offer(
        &mut self,
        session: &PeerSessionHandle,
        request: TransferRequest,
    ) -> Result<u64, ErrorCode> {
        request.validate()?;
        if self.transfers.len() >= self.capacity {
            return Err(ErrorCode::Busy);
        }
        let transfer_id = self.next_id;
        let next_id = transfer_id.checked_add(1).ok_or(ErrorCode::Busy)?;

        let message = FileMessage {
            transfer_id,
            body: Some(File::Offer(Offer {
                display_name: request.display_name,
                size: request.size,
                sha256: Bytes::copy_from_slice(&request.sha256),
            })),
        };
        let mut frame = encode_frame(&message)?;
        let Some(File::Offer(offer)) = message.body else {
            unreachable!()
        };
        let request = TransferRequest {
            display_name: offer.display_name,
            ..request
        };

        let peer_id = session.snapshot().peer_id;
        let mut stream = session.open_stream(StreamPurpose::File).await?;
        // Even an interrupted write or failed flush can expose this ID to the peer.
        self.next_id = next_id;
        send_frame(&mut stream, &mut frame).await?;

        let event = TransferEvent::Offered {
            transfer_id,
            peer_id,
            display_name: request.display_name.clone(),
            size: request.size,
        };
        self.transfers.insert(
            transfer_id,
            ActiveTransfer {
                peer_id,
                request,
                persisted: 0,
                credit: 0,
                accepted: false,
                sent: 0,
                send_finished: false,
                peer_credit: 0,
                pending_block: None,
                state: TransferState::Offered,
                stream,
                incoming: BytesMut::new(),
                pending_credit: None,
            },
        );
        let _ = self.events.send(event);
        Ok(transfer_id)
    }

    pub async fn pause(&mut self, transfer_id: u64) -> Result<(), ErrorCode> {
        if transfer_id == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        let entry = self
            .transfers
            .get_mut(&transfer_id)
            .ok_or(ErrorCode::NotFound)?;
        if !matches!(entry.state, TransferState::Offered | TransferState::Active) {
            return Err(ErrorCode::InvalidFrame);
        }
        if entry.send_finished {
            return Err(ErrorCode::InvalidFrame);
        }
        if entry.pending_block.is_some() {
            return Err(ErrorCode::Busy);
        }
        if let Err(reason) = entry.send_credit(transfer_id, 0).await {
            self.transfers.remove(&transfer_id);
            let _ = self.events.send(TransferEvent::Failed {
                transfer_id,
                reason,
            });
            return Err(reason);
        }
        entry.credit = 0;
        entry.state = TransferState::Paused;
        let _ = self.events.send(TransferEvent::Paused { transfer_id });
        Ok(())
    }

    pub async fn resume(&mut self, transfer_id: u64) -> Result<(), ErrorCode> {
        if transfer_id == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        let entry = self
            .transfers
            .get_mut(&transfer_id)
            .ok_or(ErrorCode::NotFound)?;
        if entry.state != TransferState::Paused {
            return Err(ErrorCode::InvalidFrame);
        }
        let credit = entry.persisted.saturating_add(u64::from(CHUNK_SIZE)).max(1);
        if let Err(reason) = entry.send_credit(transfer_id, credit).await {
            self.transfers.remove(&transfer_id);
            let _ = self.events.send(TransferEvent::Failed {
                transfer_id,
                reason,
            });
            return Err(reason);
        }
        entry.credit = credit;
        entry.state = if entry.accepted {
            TransferState::Active
        } else {
            TransferState::Offered
        };
        let _ = self.events.send(TransferEvent::Resumed { transfer_id });
        Ok(())
    }

    pub async fn cancel(&mut self, transfer_id: u64) -> Result<(), ErrorCode> {
        if transfer_id == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        let mut entry = self
            .transfers
            .remove(&transfer_id)
            .ok_or(ErrorCode::NotFound)?;
        let _ = self.events.send(TransferEvent::Cancelled {
            transfer_id,
            reason: ErrorCode::Unspecified,
        });
        entry.try_cancel(transfer_id);
        Ok(())
    }

    /// Sends the next sequential block, limited by the receiver's absolute credit.
    /// If interrupted, retry with identical bytes or cancel the transfer.
    pub async fn send_block(&mut self, transfer_id: u64, data: Bytes) -> Result<(), ErrorCode> {
        if transfer_id == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        let entry = self
            .transfers
            .get_mut(&transfer_id)
            .ok_or(ErrorCode::NotFound)?;
        if entry.state != TransferState::Active || entry.pending_credit.is_some() {
            return Err(ErrorCode::Busy);
        }
        let expected = (entry.request.size - entry.sent).min(u64::from(BLOCK_SIZE));
        if expected == 0 || data.len() as u64 != expected {
            return Err(ErrorCode::InvalidLength);
        }
        let end = entry.sent + expected;
        if let Some((previous, _)) = &entry.pending_block {
            if data != *previous {
                return Err(ErrorCode::InvalidFrame);
            }
        } else {
            if end > entry.peer_credit {
                return Err(ErrorCode::Busy);
            }
            let chunk = entry.sent / u64::from(CHUNK_SIZE);
            let frame = encode_frame(&FileMessage {
                transfer_id,
                body: Some(File::Block(Block {
                    chunk,
                    offset: (entry.sent % u64::from(CHUNK_SIZE)) as u32,
                    data: data.clone(),
                })),
            })?;
            entry.pending_block = Some((data, frame));
        }
        let (_, frame) = entry
            .pending_block
            .as_mut()
            .expect("block frame initialized");
        if let Err(reason) = send_frame(&mut entry.stream, frame).await {
            self.transfers.remove(&transfer_id);
            let _ = self.events.send(TransferEvent::Failed {
                transfer_id,
                reason,
            });
            return Err(reason);
        }
        entry.pending_block = None;
        entry.sent = end;
        Ok(())
    }

    /// Half-closes the send side after all bytes so the receiver can verify EOF.
    /// Call recv_peer_event afterwards to obtain the receiver's result.
    pub async fn finish_sending(&mut self, transfer_id: u64) -> Result<(), ErrorCode> {
        if transfer_id == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        let entry = self
            .transfers
            .get_mut(&transfer_id)
            .ok_or(ErrorCode::NotFound)?;
        if entry.send_finished {
            return Ok(());
        }
        if entry.state != TransferState::Active
            || entry.sent != entry.request.size
            || entry.pending_credit.is_some()
        {
            return Err(ErrorCode::InvalidFrame);
        }
        if entry.stream.shutdown().await.is_err() {
            let reason = ErrorCode::NotFound;
            self.transfers.remove(&transfer_id);
            let _ = self.events.send(TransferEvent::Failed {
                transfer_id,
                reason,
            });
            return Err(reason);
        }
        entry.send_finished = true;
        Ok(())
    }

    pub async fn recv_peer_event(&mut self, transfer_id: u64) -> Result<TransferEvent, ErrorCode> {
        if transfer_id == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        let entry = self
            .transfers
            .get_mut(&transfer_id)
            .ok_or(ErrorCode::NotFound)?;
        let frame = match receive_frame(&mut entry.stream, &mut entry.incoming).await {
            Ok(Some(msg)) if msg.transfer_id == transfer_id => msg,
            Ok(Some(_)) => {
                self.transfers.remove(&transfer_id);
                let _ = self.events.send(TransferEvent::Failed {
                    transfer_id,
                    reason: ErrorCode::InvalidFrame,
                });
                return Err(ErrorCode::InvalidFrame);
            }
            Ok(None) => {
                self.transfers.remove(&transfer_id);
                let _ = self.events.send(TransferEvent::Failed {
                    transfer_id,
                    reason: ErrorCode::NotFound,
                });
                return Err(ErrorCode::NotFound);
            }
            Err(reason) => {
                self.transfers.remove(&transfer_id);
                let _ = self.events.send(TransferEvent::Failed {
                    transfer_id,
                    reason,
                });
                return Err(reason);
            }
        };

        let event = match frame.body {
            Some(File::Accept(())) if !entry.accepted => {
                entry.accepted = true;
                if entry.state == TransferState::Offered {
                    entry.state = TransferState::Active;
                }
                TransferEvent::Accepted { transfer_id }
            }
            Some(File::FileCredit(limit)) if entry.accepted => {
                let limit = limit.min(entry.request.size);
                entry.peer_credit = limit;
                TransferEvent::CreditUpdated { transfer_id, limit }
            }
            Some(File::Complete(())) if entry.send_finished => {
                self.transfers.remove(&transfer_id);
                TransferEvent::Completed { transfer_id }
            }
            Some(File::Cancel(code)) => {
                self.transfers.remove(&transfer_id);
                let Ok(reason) = ErrorCode::try_from(code) else {
                    let _ = self.events.send(TransferEvent::Failed {
                        transfer_id,
                        reason: ErrorCode::InvalidFrame,
                    });
                    return Err(ErrorCode::InvalidFrame);
                };
                TransferEvent::Cancelled {
                    transfer_id,
                    reason,
                }
            }
            _ => {
                self.transfers.remove(&transfer_id);
                let _ = self.events.send(TransferEvent::Failed {
                    transfer_id,
                    reason: ErrorCode::InvalidFrame,
                });
                return Err(ErrorCode::InvalidFrame);
            }
        };
        let _ = self.events.send(event.clone());
        Ok(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_name_validation_rejects_oversize_and_windows_devices() {
        assert!(sanitize_display_name(&"a".repeat(256)).is_err());
        for bad in ["CON .txt", "COM0", "LPT0", "CONIN$", "CONOUT$", "NUL.bin"] {
            assert_eq!(
                sanitize_display_name(bad).unwrap_err(),
                ErrorCode::InvalidFrame,
                "expected rejection for {bad:?}"
            );
            let req = TransferRequest {
                display_name: bad.to_owned(),
                size: 1,
                sha256: [0u8; 32],
            };
            assert_eq!(req.validate().unwrap_err(), ErrorCode::InvalidFrame);
        }
        assert!(sanitize_display_name(&"a".repeat(255)).is_ok());
        assert_eq!(sanitize_display_name("report.pdf").unwrap(), "report.pdf");
    }
}
