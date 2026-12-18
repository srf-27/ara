//! Sequential receiver for an already-authorized private staging file.
use crate::{FILE_RECEIVING, read_file_frame, write_file_frame};
use ara_proto::{
    ErrorCode,
    file::{BLOCK_SIZE, CHUNK_SIZE, File, FileMessage, Offer},
};
use sha2::{Digest, Sha256};
use std::io::SeekFrom;
use tokio::{
    fs,
    io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt},
};

/// Accept a fresh sequential transfer into an exclusively owned, empty, read/write staging file.
/// The caller must enforce the peer ACL and size quota before calling. The display name is
/// never a path. On interruption or error, discard the stream and the unpublished staging file.
/// On success the staged file has been synced and read back for verification; only the caller
/// may publish it without replacing an existing destination, then send Complete.
/// Returns Busy before Accept when all local receive slots are occupied.
pub async fn receive_to_staging<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    replies: &mut W,
    id: u64,
    offer: &Offer,
    stage: &mut fs::File,
) -> Result<(), ErrorCode> {
    validate_offer(id, offer)?;
    let _slot = FILE_RECEIVING.try_acquire().map_err(|_| ErrorCode::Busy)?;
    let local_io = |_| ErrorCode::Unspecified;
    let metadata = stage.metadata().await.map_err(local_io)?;
    if !metadata.is_file()
        || metadata.len() != 0
        || stage.stream_position().await.map_err(local_io)? != 0
    {
        return Err(ErrorCode::InvalidFrame);
    }
    let frame = |body| FileMessage {
        transfer_id: id,
        body: Some(body),
    };
    write_file_frame(replies, &frame(File::Accept(()))).await?;
    let mut written = 0u64;
    let mut credit = offer.size.min(u64::from(CHUNK_SIZE));
    write_file_frame(replies, &frame(File::FileCredit(credit))).await?;
    while let Some(msg) = read_file_frame(reader).await? {
        if msg.transfer_id != id {
            return Err(ErrorCode::InvalidFrame);
        }
        match msg.body {
            Some(File::Block(b)) => {
                let expected = (offer.size - written).min(u64::from(BLOCK_SIZE));
                if expected == 0
                    || b.data.len() as u64 != expected
                    || b.chunk != written / u64::from(CHUNK_SIZE)
                    || u64::from(b.offset) != written % u64::from(CHUNK_SIZE)
                {
                    return Err(ErrorCode::InvalidFrame);
                }
                stage.write_all(&b.data).await.map_err(local_io)?;
                written += expected;
                if written == credit && written < offer.size {
                    // A grant is a send window, not a persisted-chunk acknowledgement.
                    stage.flush().await.map_err(local_io)?;
                    credit = written
                        .saturating_add(u64::from(CHUNK_SIZE))
                        .min(offer.size);
                    write_file_frame(replies, &frame(File::FileCredit(credit))).await?;
                }
            }
            // Credit in this direction only applies to outbound data, of which there is none.
            Some(File::FileCredit(_)) => {}
            Some(File::Cancel(code)) => {
                return Err(ErrorCode::try_from(code).unwrap_or(ErrorCode::InvalidFrame));
            }
            _ => return Err(ErrorCode::InvalidFrame),
        }
    }
    if written != offer.size {
        return Err(ErrorCode::InvalidLength);
    }
    verify_staging(stage, offer).await
}

pub(super) fn validate_offer(id: u64, offer: &Offer) -> Result<(), ErrorCode> {
    if id == 0
        || offer.display_name.is_empty()
        || offer.display_name.contains('\0')
        || offer.sha256.len() != 32
    {
        return Err(ErrorCode::InvalidFrame);
    }
    Ok(())
}

pub(super) async fn verify_staging(stage: &mut fs::File, offer: &Offer) -> Result<(), ErrorCode> {
    let local_io = |_| ErrorCode::Unspecified;
    stage.flush().await.map_err(local_io)?;
    stage.sync_all().await.map_err(local_io)?;
    if stage.metadata().await.map_err(local_io)?.len() != offer.size {
        return Err(ErrorCode::InvalidLength);
    }
    stage.seek(SeekFrom::Start(0)).await.map_err(local_io)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; BLOCK_SIZE as usize];
    loop {
        let n = stage.read(&mut buf).await.map_err(local_io)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    if hash.finalize()[..] != offer.sha256[..] {
        return Err(ErrorCode::InvalidFrame);
    }
    Ok(())
}
