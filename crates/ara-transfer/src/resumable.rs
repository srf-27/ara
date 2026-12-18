//! Single-stream recovery of a contiguous prefix. Each page carries one chunk digest.
use crate::{
    FILE_RECEIVING, RESUME_SENDING, read_file_frame,
    receiver::{validate_offer, verify_staging},
    write_file_frame,
};
use ara_proto::{
    ErrorCode, PeerId,
    file::{
        BLOCK_SIZE, Block, CHUNK_SIZE, ChunkRange, File, FileMessage, HaveRanges, ManifestPage,
        Offer,
    },
};
use bytes::Bytes;
use sha2::{Digest, Sha256};
use std::io::{self, SeekFrom};
use tokio::{
    fs,
    io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt},
};

/// Counts payload bytes; protocol messages are excluded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResumeStats {
    pub reused: u64,
    pub transferred: u64,
}

fn io_error(_: io::Error) -> ErrorCode {
    ErrorCode::Unspecified
}
fn have(chunks: u64) -> File {
    File::HaveRanges(HaveRanges {
        persisted: vec![ChunkRange {
            start: 0,
            end_exclusive: chunks,
        }],
    })
}
async fn put<W: AsyncWrite + Unpin>(tx: &mut W, id: u64, body: File) -> Result<(), ErrorCode> {
    write_file_frame(
        tx,
        &FileMessage {
            transfer_id: id,
            body: Some(body),
        },
    )
    .await
}
async fn next<R: AsyncRead + Unpin>(rx: &mut R, id: u64) -> Result<File, ErrorCode> {
    let msg = read_file_frame(rx).await?.ok_or(ErrorCode::InvalidLength)?;
    if msg.transfer_id != id {
        return Err(ErrorCode::InvalidFrame);
    }
    match msg.body {
        Some(File::Cancel(code)) => {
            Err(ErrorCode::try_from(code).unwrap_or(ErrorCode::InvalidFrame))
        }
        Some(body) => Ok(body),
        None => Err(ErrorCode::InvalidFrame),
    }
}

// This local record is only an identity binding. It never claims a byte was persisted.
async fn bind_stage(
    meta: &mut fs::File,
    peer: PeerId,
    offer: &Offer,
    stage_len: u64,
) -> Result<(), ErrorCode> {
    let mut key = [0u8; 76];
    key[..4].copy_from_slice(b"ARF1");
    key[4..36].copy_from_slice(&peer.0);
    key[36..44].copy_from_slice(&offer.size.to_be_bytes());
    key[44..].copy_from_slice(&offer.sha256);
    let m = meta.metadata().await.map_err(io_error)?;
    if !m.is_file() {
        return Err(ErrorCode::InvalidFrame);
    }
    meta.seek(SeekFrom::Start(0)).await.map_err(io_error)?;
    if m.len() == 0 && stage_len == 0 {
        meta.write_all(&key).await.map_err(io_error)?;
        meta.flush().await.map_err(io_error)?;
        meta.sync_all().await.map_err(io_error)?;
    } else {
        if m.len() != key.len() as u64 {
            return Err(ErrorCode::InvalidFrame);
        }
        let mut saved = [0u8; 76];
        meta.read_exact(&mut saved).await.map_err(io_error)?;
        if saved != key {
            return Err(ErrorCode::Forbidden);
        }
    }
    Ok(())
}

/// Resume-capable mode, selected by both callers before opening this stream. The source is a
/// local authorized handle; its entire contents must still match the pinned Offer, even when
/// the peer can reuse every block. On cancellation, discard this transport stream.
/// Returns Busy before Offer when all local resumable sender slots are occupied.
/// At each manifest boundary the caller can cancel a stalled credit wait by dropping the stream.
pub async fn send_resumable<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    rx: &mut R,
    tx: &mut W,
    id: u64,
    offer: &Offer,
    source: &mut fs::File,
) -> Result<ResumeStats, ErrorCode> {
    validate_offer(id, offer)?;
    let _slot = RESUME_SENDING.try_acquire().map_err(|_| ErrorCode::Busy)?;
    let m = source.metadata().await.map_err(io_error)?;
    if !m.is_file() || m.len() != offer.size {
        return Err(ErrorCode::InvalidLength);
    }
    source.seek(SeekFrom::Start(0)).await.map_err(io_error)?;
    put(tx, id, File::Offer(offer.clone())).await?;
    if next(rx, id).await? != File::Accept(()) {
        return Err(ErrorCode::InvalidFrame);
    }
    let mut stats = ResumeStats::default();
    let mut buf = vec![0; offer.size.min(u64::from(CHUNK_SIZE)) as usize];
    let mut full = Sha256::new();
    let mut pos = 0;
    while pos < offer.size {
        let n = (offer.size - pos).min(u64::from(CHUNK_SIZE)) as usize;
        let data = &mut buf[..n];
        source.read_exact(data).await.map_err(io_error)?;
        let chunk = pos / u64::from(CHUNK_SIZE);
        let end = pos + n as u64;
        full.update(&*data);
        put(
            tx,
            id,
            File::ManifestPage(ManifestPage {
                first_chunk: chunk,
                hashes: Bytes::copy_from_slice(&Sha256::digest(&*data)),
            }),
        )
        .await?;
        let ack = have(chunk + 1);
        let reply = loop {
            match next(rx, id).await? {
                // Zero pauses; a smaller absolute grant still cannot cover this chunk.
                File::FileCredit(limit) if limit < end => continue,
                reply => break reply,
            }
        };
        if reply == ack {
            stats.reused += n as u64;
        } else if matches!(reply,File::FileCredit(limit) if limit>=end) {
            for (i, b) in data.chunks(BLOCK_SIZE as usize).enumerate() {
                put(
                    tx,
                    id,
                    File::Block(Block {
                        chunk,
                        offset: i as u32 * BLOCK_SIZE,
                        data: Bytes::copy_from_slice(b),
                    }),
                )
                .await?;
            }
            if next(rx, id).await? != ack {
                return Err(ErrorCode::InvalidFrame);
            }
            stats.transferred += n as u64;
        } else {
            return Err(ErrorCode::InvalidFrame);
        }
        pos = end;
    }
    if full.finalize()[..] != offer.sha256[..]
        || source.metadata().await.map_err(io_error)?.len() != offer.size
    {
        put(tx, id, File::Cancel(ErrorCode::InvalidFrame as i32)).await?;
        return Err(ErrorCode::InvalidFrame);
    }
    tx.shutdown().await.map_err(io_error)?;
    if next(rx, id).await? != File::Complete(()) {
        return Err(ErrorCode::InvalidFrame);
    }
    Ok(stats)
}

/// Receive into the same two private local files on every connection: staging data plus a
/// binding to the authenticated sender, original size and full hash. Both must be freshly
/// and exclusively created by the authorized caller for a new transfer. Never infer paths
/// from the wire. Re-open these same files for recovery and reject mismatched identity.
/// No persisted claim is sent until the corresponding bytes match the current manifest and
/// sync succeeds. On success publish the verified staging file without overwrite, then reply
/// Complete. On interruption retain the private files; on permanent rejection never publish.
/// Returns Busy before touching the staging files when all local receive slots are occupied.
pub async fn receive_resumable<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    rx: &mut R,
    tx: &mut W,
    id: u64,
    peer: PeerId,
    offer: &Offer,
    stage: &mut fs::File,
    meta: &mut fs::File,
) -> Result<ResumeStats, ErrorCode> {
    validate_offer(id, offer)?;
    let _slot = FILE_RECEIVING.try_acquire().map_err(|_| ErrorCode::Busy)?;
    let m = stage.metadata().await.map_err(io_error)?;
    if !m.is_file() || m.len() > offer.size {
        return Err(ErrorCode::InvalidLength);
    }
    let mut candidate = m.len();
    bind_stage(meta, peer, offer, candidate).await?;
    if candidate != 0 {
        stage.sync_data().await.map_err(io_error)?;
    }
    stage.seek(SeekFrom::Start(0)).await.map_err(io_error)?;
    put(tx, id, File::Accept(())).await?;
    let mut stats = ResumeStats::default();
    let mut buf = vec![0; offer.size.min(u64::from(CHUNK_SIZE)) as usize];
    let mut pos = 0;
    while pos < offer.size {
        let chunk = pos / u64::from(CHUNK_SIZE);
        let n = (offer.size - pos).min(u64::from(CHUNK_SIZE)) as usize;
        let end = pos + n as u64;
        let File::ManifestPage(page) = next(rx, id).await? else {
            return Err(ErrorCode::InvalidFrame);
        };
        if page.first_chunk != chunk || page.hashes.len() != 32 {
            return Err(ErrorCode::InvalidFrame);
        }
        if end <= candidate {
            stage.read_exact(&mut buf[..n]).await.map_err(io_error)?;
            if Sha256::digest(&buf[..n])[..] == page.hashes[..] {
                stats.reused += n as u64;
                put(tx, id, have(chunk + 1)).await?;
                pos = end;
                continue;
            }
        }
        if candidate > pos {
            // A torn/mismatched chunk invalidates the entire unverified suffix.
            stage.set_len(pos).await.map_err(io_error)?;
            stage.seek(SeekFrom::Start(pos)).await.map_err(io_error)?;
            candidate = pos;
        }
        put(tx, id, File::FileCredit(end)).await?;
        let mut offset = 0;
        while offset < n {
            let File::Block(b) = next(rx, id).await? else {
                return Err(ErrorCode::InvalidFrame);
            };
            let expected = (n - offset).min(BLOCK_SIZE as usize);
            if b.chunk != chunk || b.offset as usize != offset || b.data.len() != expected {
                return Err(ErrorCode::InvalidFrame);
            }
            stage.write_all(&b.data).await.map_err(io_error)?;
            offset += expected;
        }
        stage.flush().await.map_err(io_error)?;
        stage.sync_data().await.map_err(io_error)?;
        stage.seek(SeekFrom::Start(pos)).await.map_err(io_error)?;
        stage.read_exact(&mut buf[..n]).await.map_err(io_error)?;
        if Sha256::digest(&buf[..n])[..] != page.hashes[..] {
            return Err(ErrorCode::InvalidFrame);
        }
        stats.transferred += n as u64;
        put(tx, id, have(chunk + 1)).await?;
        pos = end;
    }
    if read_file_frame(rx).await?.is_some() {
        return Err(ErrorCode::InvalidFrame);
    }
    verify_staging(stage, offer).await?;
    Ok(stats)
}
