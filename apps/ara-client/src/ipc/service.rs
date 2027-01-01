//! Production Contract 7 (C7) IPC service boundary: cancel-safe framing, persisted
//! non-overlapping request ID ranges, numeric-ordered separate bounded read/ack/ctrl/write tables
//! with cross-table watermark replay checks, single-subscription 1–2 Hz telemetry coalescing,
//! persisted revisioned Policy CAS, session-bound single-use grants, private `0600`/`0700`
//! storage with parent-dir fsync, and sanitized diagnostics.

use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use ara_identity::fill_secure_random;
use ara_proto::{
    ErrorCode, SessionId, VERSION,
    ipc::{
        Body, Command, Envelope, MAX_REQUEST_LEN, MAX_RESPONSE_LEN, Mode, Policy, Request,
        Snapshot,
        v2::{
            BodyV2, CommandV2, EnvelopeV2, GrantPurpose, IdentityInfo, MAX_DIAGNOSTICS_TEXT_LEN,
            OpState, OperationStatus, PolicyState, RequestRange, RequestV2, VERSION_V2,
            VersionInfo, peek_version,
        },
        v3::{
            BodyV3, CommandV3, EnvelopeV3, FolderList, IdentityInfoV3, MetricsSnapshot, RequestV3,
            VERSION_V3,
        },
    },
    version::{CLIENT_IPC_RANGE, CONTROL_API_RANGE, Component},
};
use bytes::{Buf, Bytes, BytesMut};
use prost::Message;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Mutex,
    time::timeout,
};

use super::grants::{FileGrantPurpose, FileGrantStore, GRANT_TOKEN_LEN, RedeemedGrant};

pub const MAX_READ_CACHE: usize = 64;
pub const MAX_ACK_CACHE: usize = 64;
pub const MAX_WRITE_ENTRIES: usize = 1024;
pub const C7_IO_TIMEOUT: Duration = Duration::from_secs(3);

const RANGE_FILE_NAME: &str = "c7-id-ranges.bin";
const WRITE_JOURNAL_NAME: &str = "c7-write-journal.bin";
const MAX_WRITE_JOURNAL_BYTES: usize = 256 * 1024;
const POLICY_REV_FILE_NAME: &str = "c7-policy-rev.bin";
const LOCK_FILE_NAME: &str = "c7-service.lock";
const WRITE_LOCK_FILE_NAME: &str = "c7-write-journal.lock";
const POLICY_LOCK_FILE_NAME: &str = "c7-policy-rev.lock";
const RANGE_MAGIC: &[u8; 4] = b"C7R1";
const WRITE_MAGIC: &[u8; 4] = b"C7W1";
const POLICY_MAGIC: &[u8; 4] = b"C7P1";
const POLICY_STATE_MAGIC: &[u8; 4] = b"C7P2";
const MAX_POLICY_STATE_PAYLOAD: usize = 4096;
const MAX_POLICY_STATE_FILE_LEN: usize = 16 + MAX_POLICY_STATE_PAYLOAD + 32;

/// Explicit service capabilities. Never inferred from the first `GetSnapshot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceCapabilities {
    pub snapshot: bool,
    pub telemetry: bool,
    pub rooms: bool,
    pub files: bool,
    pub policy_cas: bool,
    pub repair: bool,
    pub diagnostics: bool,
}

impl ServiceCapabilities {
    pub const fn readonly() -> Self {
        Self {
            snapshot: true,
            telemetry: false,
            rooms: false,
            files: false,
            policy_cas: false,
            repair: false,
            diagnostics: false,
        }
    }

    pub const fn full() -> Self {
        Self {
            snapshot: true,
            telemetry: true,
            rooms: true,
            files: true,
            policy_cas: true,
            repair: true,
            diagnostics: true,
        }
    }
}

/// Canonical 4-byte big-endian length-prefixed request encoder.
pub fn encode_c7_request(request_id: u64, command: Command) -> Result<Vec<u8>, ErrorCode> {
    if request_id == 0 {
        return Err(ErrorCode::InvalidFrame);
    }
    let body = Envelope {
        version: u32::from(VERSION),
        request_id,
        body: Some(Body::Request(Request {
            command: Some(command),
        })),
    }
    .encode_to_vec();
    if body.is_empty() || body.len() > MAX_REQUEST_LEN {
        return Err(ErrorCode::InvalidLength);
    }
    let _ = Envelope::decode_request(&body)?;
    Ok(body)
}

/// Canonical 4-byte big-endian length-prefixed response encoder.
pub fn encode_c7_response(request_id: u64, response: Body) -> Result<Vec<u8>, ErrorCode> {
    if request_id == 0 {
        return Err(ErrorCode::InvalidFrame);
    }
    let body = Envelope {
        version: u32::from(VERSION),
        request_id,
        body: Some(response),
    }
    .encode_to_vec();
    if body.is_empty() || body.len() > MAX_RESPONSE_LEN {
        return Err(ErrorCode::InvalidLength);
    }
    Ok(body)
}

pub fn encode_c7_v2_request(request_id: u64, command: CommandV2) -> Result<Vec<u8>, ErrorCode> {
    if request_id == 0 {
        return Err(ErrorCode::InvalidFrame);
    }
    let body = EnvelopeV2 {
        version: VERSION_V2,
        request_id,
        body: Some(BodyV2::Request(RequestV2 {
            command: Some(command),
        })),
    }
    .encode_to_vec();
    if body.is_empty() || body.len() > MAX_REQUEST_LEN {
        return Err(ErrorCode::InvalidLength);
    }
    let _ = EnvelopeV2::decode_request(&body)?;
    Ok(body)
}

pub fn encode_c7_v2_response(request_id: u64, response: BodyV2) -> Result<Vec<u8>, ErrorCode> {
    if request_id == 0 {
        return Err(ErrorCode::InvalidFrame);
    }
    let body = EnvelopeV2 {
        version: VERSION_V2,
        request_id,
        body: Some(response),
    }
    .encode_to_vec();
    if body.is_empty() || body.len() > MAX_RESPONSE_LEN {
        return Err(ErrorCode::InvalidLength);
    }
    Ok(body)
}

pub fn encode_c7_v3_request(request_id: u64, command: CommandV3) -> Result<Vec<u8>, ErrorCode> {
    if request_id == 0 {
        return Err(ErrorCode::InvalidFrame);
    }
    let body = EnvelopeV3 {
        version: VERSION_V3,
        request_id,
        body: Some(BodyV3::Request(RequestV3 {
            command: Some(command),
        })),
    }
    .encode_to_vec();
    if body.is_empty() || body.len() > MAX_REQUEST_LEN {
        return Err(ErrorCode::InvalidLength);
    }
    let _ = EnvelopeV3::decode_request(&body)?;
    Ok(body)
}

pub fn encode_c7_v3_response(request_id: u64, response: BodyV3) -> Result<Vec<u8>, ErrorCode> {
    if request_id == 0 {
        return Err(ErrorCode::InvalidFrame);
    }
    let body = EnvelopeV3 {
        version: VERSION_V3,
        request_id,
        body: Some(response),
    }
    .encode_to_vec();
    if body.is_empty() || body.len() > MAX_RESPONSE_LEN {
        return Err(ErrorCode::InvalidLength);
    }
    Ok(body)
}

#[derive(Debug, Clone, PartialEq)]
pub enum C7IncomingFrame {
    V1(u64, Command),
    V2(u64, CommandV2),
    V3(u64, CommandV3),
}

pub async fn write_c7_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    max_len: usize,
) -> io::Result<()> {
    if payload.is_empty() || payload.len() > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "C7 frame length out of bounds",
        ));
    }
    writer.write_u32(payload.len() as u32).await?;
    writer.write_all(payload).await?;
    writer.flush().await
}

/// Cancel-safe buffered C7 request reader. Validates the 4-byte length prefix (`1..=MAX_REQUEST_LEN`)
/// before accumulating body bytes, and reads at most the exact remaining frame length.
pub async fn read_c7_request_buffered<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
) -> io::Result<Option<(u64, Command)>> {
    match read_c7_frame_buffered(reader, buf).await? {
        None => Ok(None),
        Some(C7IncomingFrame::V1(id, cmd)) => Ok(Some((id, cmd))),
        Some(C7IncomingFrame::V2(..) | C7IncomingFrame::V3(..)) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            ErrorCode::UnsupportedVersion,
        )),
    }
}

/// Cancel-safe buffered reader accepting canonical C7 v1, v2, or v3 request frames on one stream.
pub async fn read_c7_frame_buffered<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
) -> io::Result<Option<C7IncomingFrame>> {
    let mut unused_deadline = None;
    read_c7_frame_buffered_inner(reader, buf, &mut unused_deadline, None).await
}

/// Cancel-safe buffered C7 reader that enforces `frame_timeout` only while a partial frame is
/// buffered, keeping idle subscribed clients connected indefinitely across telemetry ticks.
pub async fn read_c7_frame_buffered_with_deadline<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    partial_deadline: &mut Option<tokio::time::Instant>,
    frame_timeout: Duration,
) -> io::Result<Option<C7IncomingFrame>> {
    read_c7_frame_buffered_inner(reader, buf, partial_deadline, Some(frame_timeout)).await
}

async fn read_c7_frame_buffered_inner<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    partial_deadline: &mut Option<tokio::time::Instant>,
    frame_timeout: Option<Duration>,
) -> io::Result<Option<C7IncomingFrame>> {
    let mut chunk = [0u8; 4096];
    loop {
        let needed = if buf.len() >= 4 {
            let size = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            if !(1..=MAX_REQUEST_LEN).contains(&size) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid C7 request length",
                ));
            }
            let total = 4 + size;
            if buf.len() >= total {
                buf.advance(4);
                let frame = buf.split_to(size);
                *partial_deadline = if buf.is_empty() {
                    None
                } else {
                    frame_timeout.map(|t| tokio::time::Instant::now() + t)
                };
                let version = peek_version(&frame)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                let decoded = match version {
                    1 => {
                        let (id, cmd) = Envelope::decode_request(&frame)
                            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                        C7IncomingFrame::V1(id, cmd)
                    }
                    2 => {
                        let (id, cmd) = EnvelopeV2::decode_request(&frame)
                            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                        C7IncomingFrame::V2(id, cmd)
                    }
                    3 => {
                        let (id, cmd) = EnvelopeV3::decode_request(&frame)
                            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                        C7IncomingFrame::V3(id, cmd)
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            ErrorCode::UnsupportedVersion,
                        ));
                    }
                };
                return Ok(Some(decoded));
            }
            total - buf.len()
        } else {
            4 - buf.len()
        };
        let to_read = needed.min(chunk.len());
        let n = match (buf.is_empty(), frame_timeout) {
            (true, _) | (false, None) => {
                if buf.is_empty() {
                    *partial_deadline = None;
                }
                reader.read(&mut chunk[..to_read]).await?
            }
            (false, Some(timeout_dur)) => {
                let deadline = *partial_deadline
                    .get_or_insert_with(|| tokio::time::Instant::now() + timeout_dur);
                tokio::time::timeout_at(deadline, reader.read(&mut chunk[..to_read]))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "C7 partial frame timeout")
                    })??
            }
        };
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        buf.extend_from_slice(&chunk[..n]);
        if partial_deadline.is_none() {
            *partial_deadline = frame_timeout.map(|t| tokio::time::Instant::now() + t);
        }
    }
}

pub async fn read_c7_request<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<(u64, Command)> {
    let mut buf = BytesMut::with_capacity(1024);
    read_c7_request_buffered(reader, &mut buf)
        .await?
        .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))
}

pub async fn read_c7_response<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<(u64, Body)> {
    let size = reader.read_u32().await? as usize;
    if !(1..=MAX_RESPONSE_LEN).contains(&size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid C7 response length",
        ));
    }
    let mut frame = vec![0u8; size];
    reader.read_exact(&mut frame).await?;
    Envelope::decode_response(&frame).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

pub async fn read_c7_v2_response<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<(u64, BodyV2)> {
    let size = reader.read_u32().await? as usize;
    if !(1..=MAX_RESPONSE_LEN).contains(&size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid C7 v2 response length",
        ));
    }
    let mut frame = vec![0u8; size];
    reader.read_exact(&mut frame).await?;
    EnvelopeV2::decode_response(&frame)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

pub async fn read_c7_v3_response<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<(u64, BodyV3)> {
    let size = reader.read_u32().await? as usize;
    if !(1..=MAX_RESPONSE_LEN).contains(&size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid C7 v3 response length",
        ));
    }
    let mut frame = vec![0u8; size];
    reader.read_exact(&mut frame).await?;
    EnvelopeV3::decode_response(&frame)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Ensure `dir` exists as a non-symlink directory and on Unix is owner-only (`0700`-compatible).
pub fn ensure_private_dir(dir: &Path) -> Result<(), ErrorCode> {
    if fs::symlink_metadata(dir).is_err() {
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(dir).map_err(|_| ErrorCode::Unspecified)?;
    }
    let meta = fs::symlink_metadata(dir).map_err(|_| ErrorCode::Unspecified)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(ErrorCode::Forbidden);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no pointer arguments or side effects.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid || (meta.mode() & 0o077) != 0 {
            return Err(ErrorCode::Forbidden);
        }
    }
    #[cfg(windows)]
    {
        super::windows::apply_owner_only_dacl(dir, true)?;
    }
    Ok(())
}

#[cfg(unix)]
fn sync_dir_if_unix(dir: &Path) -> Result<(), ErrorCode> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| ErrorCode::Unspecified)
}

#[cfg(not(unix))]
fn sync_dir_if_unix(_dir: &Path) -> Result<(), ErrorCode> {
    Ok(())
}

fn open_private_new(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

pub fn atomic_write_verified(dir: &Path, file_name: &str, data: &[u8]) -> Result<(), ErrorCode> {
    ensure_private_dir(dir)?;
    let mut nonce = [0u8; 8];
    fill_secure_random(&mut nonce)?;
    let mut suffix = String::with_capacity(16);
    for b in nonce {
        use std::fmt::Write;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let tmp_path = dir.join(format!("{file_name}.tmp-{suffix}"));
    let final_path = dir.join(file_name);
    let mut file = open_private_new(&tmp_path).map_err(|_| ErrorCode::Unspecified)?;
    let write_res = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(ErrorCode::Unspecified);
    }
    #[cfg(windows)]
    if let Err(err) = super::windows::apply_owner_only_dacl(&tmp_path, false) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if fs::rename(&tmp_path, &final_path).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(ErrorCode::Unspecified);
    }
    sync_dir_if_unix(dir)
}

fn cleanup_stale_tmp(dir: &Path, prefix: &str) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let needle = format!("{prefix}.tmp-");
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        if entry.file_name().to_string_lossy().starts_with(&needle) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn lock_file(dir: &Path, file_name: &str) -> Result<File, ErrorCode> {
    ensure_private_dir(dir)?;
    let lock_path = dir.join(file_name);
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(lock_path).map_err(|_| ErrorCode::Unspecified)?;
    file.try_lock().map_err(|_| ErrorCode::Busy)?;
    Ok(file)
}

/// Persisted monotonic policy revision and `(preferred, effective)` state (`c7-policy-rev.bin`, BLAKE3-verified).
/// Reads legacy 44-byte `C7P1` revision-only records and writes atomic `C7P2` state records.
pub struct PolicyRevisionStore {
    state_dir: Option<PathBuf>,
    _lock: Option<File>,
    revision: u64,
    policies: Option<(Policy, Policy)>,
}

impl PolicyRevisionStore {
    pub fn in_memory() -> Self {
        Self {
            state_dir: None,
            _lock: None,
            revision: 1,
            policies: None,
        }
    }

    pub fn open(state_dir: PathBuf) -> Result<Self, ErrorCode> {
        let lock = lock_file(&state_dir, POLICY_LOCK_FILE_NAME)?;
        cleanup_stale_tmp(&state_dir, POLICY_REV_FILE_NAME);
        let path = state_dir.join(POLICY_REV_FILE_NAME);
        let mut revision = 1u64;
        let mut policies = None;
        match fs::symlink_metadata(&path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(ErrorCode::Unspecified),
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(ErrorCode::Forbidden);
                }
                let mut bytes = Vec::new();
                File::open(&path)
                    .and_then(|f| {
                        f.take((MAX_POLICY_STATE_FILE_LEN + 1) as u64)
                            .read_to_end(&mut bytes)
                    })
                    .map_err(|_| ErrorCode::Unspecified)?;
                if bytes.len() > MAX_POLICY_STATE_FILE_LEN || bytes.len() < 4 {
                    return Err(ErrorCode::InvalidFrame);
                }
                let magic: [u8; 4] = bytes[..4].try_into().map_err(|_| ErrorCode::InvalidFrame)?;
                match &magic {
                    POLICY_MAGIC => {
                        if bytes.len() != 44 {
                            return Err(ErrorCode::InvalidFrame);
                        }
                        let expected = blake3::hash(&bytes[..12]);
                        if expected.as_bytes() != &bytes[12..44] {
                            return Err(ErrorCode::Crypto);
                        }
                        let stored = u64::from_be_bytes(
                            bytes[4..12]
                                .try_into()
                                .map_err(|_| ErrorCode::InvalidFrame)?,
                        );
                        if stored == 0 {
                            return Err(ErrorCode::InvalidFrame);
                        }
                        revision = stored;
                    }
                    POLICY_STATE_MAGIC => {
                        if bytes.len() < 16 + 32 {
                            return Err(ErrorCode::InvalidFrame);
                        }
                        let body_end = bytes.len() - 32;
                        let expected = blake3::hash(&bytes[..body_end]);
                        if expected.as_bytes() != &bytes[body_end..] {
                            return Err(ErrorCode::Crypto);
                        }
                        let stored = u64::from_be_bytes(
                            bytes[4..12]
                                .try_into()
                                .map_err(|_| ErrorCode::InvalidFrame)?,
                        );
                        let payload_len = u32::from_be_bytes(
                            bytes[12..16]
                                .try_into()
                                .map_err(|_| ErrorCode::InvalidFrame)?,
                        ) as usize;
                        if stored == 0
                            || payload_len > MAX_POLICY_STATE_PAYLOAD
                            || 16 + payload_len != body_end
                        {
                            return Err(ErrorCode::InvalidFrame);
                        }
                        let raw_payload = &bytes[16..body_end];
                        let state = PolicyState::decode(raw_payload)
                            .map_err(|_| ErrorCode::InvalidFrame)?;
                        if state.encode_to_vec() != raw_payload {
                            return Err(ErrorCode::InvalidFrame);
                        }
                        let (Some(pref), Some(eff)) = (state.preferred, state.effective) else {
                            return Err(ErrorCode::InvalidFrame);
                        };
                        if state.revision != stored
                            || Mode::try_from(pref.mode).is_err()
                            || Mode::try_from(eff.mode).is_err()
                        {
                            return Err(ErrorCode::InvalidFrame);
                        }
                        revision = stored;
                        policies = Some((pref, eff));
                    }
                    _ => return Err(ErrorCode::InvalidFrame),
                }
            }
        }
        Ok(Self {
            state_dir: Some(state_dir),
            _lock: Some(lock),
            revision,
            policies,
        })
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn persisted_policies(&self) -> Option<(&Policy, &Policy)> {
        self.policies.as_ref().map(|(p, e)| (p, e))
    }

    pub fn save(&mut self, next_revision: u64) -> Result<(), ErrorCode> {
        // Refuse silent downgrade from C7P2 (with persisted policies) back to revision-only C7P1.
        if self.policies.is_some() {
            return Err(ErrorCode::InvalidFrame);
        }
        if next_revision <= self.revision {
            return Err(ErrorCode::Rollback);
        }
        if let Some(dir) = &self.state_dir {
            let mut buf = Vec::with_capacity(44);
            buf.extend_from_slice(POLICY_MAGIC);
            buf.extend_from_slice(&next_revision.to_be_bytes());
            let hash = blake3::hash(&buf);
            buf.extend_from_slice(hash.as_bytes());
            atomic_write_verified(dir, POLICY_REV_FILE_NAME, &buf)?;
        }
        self.revision = next_revision;
        self.policies = None;
        Ok(())
    }

    fn persist_snapshot(
        &mut self,
        revision: u64,
        policies: Option<(Policy, Policy)>,
    ) -> Result<(), ErrorCode> {
        if let Some(dir) = &self.state_dir {
            let buf = match &policies {
                Some((preferred, effective)) => {
                    let payload = PolicyState {
                        revision,
                        preferred: Some(preferred.clone()),
                        effective: Some(effective.clone()),
                    }
                    .encode_to_vec();
                    if payload.len() > MAX_POLICY_STATE_PAYLOAD {
                        return Err(ErrorCode::InvalidLength);
                    }
                    let mut buf = Vec::with_capacity(16 + payload.len() + 32);
                    buf.extend_from_slice(POLICY_STATE_MAGIC);
                    buf.extend_from_slice(&revision.to_be_bytes());
                    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                    buf.extend_from_slice(&payload);
                    let hash = blake3::hash(&buf);
                    buf.extend_from_slice(hash.as_bytes());
                    buf
                }
                None => {
                    let mut buf = Vec::with_capacity(44);
                    buf.extend_from_slice(POLICY_MAGIC);
                    buf.extend_from_slice(&revision.to_be_bytes());
                    let hash = blake3::hash(&buf);
                    buf.extend_from_slice(hash.as_bytes());
                    buf
                }
            };
            atomic_write_verified(dir, POLICY_REV_FILE_NAME, &buf)?;
        }
        self.revision = revision;
        self.policies = policies;
        Ok(())
    }

    pub fn save_with_policies(
        &mut self,
        next_revision: u64,
        preferred: &Policy,
        effective: &Policy,
    ) -> Result<(), ErrorCode> {
        if next_revision <= self.revision {
            return Err(ErrorCode::Rollback);
        }
        if Mode::try_from(preferred.mode).is_err() || Mode::try_from(effective.mode).is_err() {
            return Err(ErrorCode::InvalidFrame);
        }
        self.persist_snapshot(next_revision, Some((preferred.clone(), effective.clone())))
    }
}

/// Non-overlapping persisted request ID range issued to a single client instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestIdRange {
    pub client_id: String,
    pub start: u64,
    pub end_inclusive: u64,
}

impl RequestIdRange {
    pub fn contains(&self, id: u64) -> bool {
        id != 0 && id >= self.start && id <= self.end_inclusive
    }
}

/// Allocates non-overlapping request ID ranges and persists the high-water mark before handing out.
pub struct RequestRangeAllocator {
    state_dir: Option<PathBuf>,
    _lock: Option<File>,
    next_free_id: u64,
    issued: Vec<RequestIdRange>,
}

impl RequestRangeAllocator {
    pub fn in_memory() -> Self {
        Self {
            state_dir: None,
            _lock: None,
            next_free_id: 1,
            issued: Vec::new(),
        }
    }

    pub fn open(state_dir: PathBuf) -> Result<Self, ErrorCode> {
        let lock = lock_file(&state_dir, LOCK_FILE_NAME)?;
        cleanup_stale_tmp(&state_dir, RANGE_FILE_NAME);
        let path = state_dir.join(RANGE_FILE_NAME);
        let mut next_free_id = 1u64;
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(ErrorCode::Unspecified),
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(ErrorCode::Forbidden);
                }
                let mut bytes = Vec::new();
                File::open(&path)
                    .and_then(|f| f.take(45).read_to_end(&mut bytes))
                    .map_err(|_| ErrorCode::Unspecified)?;
                if bytes.len() != 44 || &bytes[..4] != RANGE_MAGIC {
                    return Err(ErrorCode::InvalidFrame);
                }
                let expected = blake3::hash(&bytes[..12]);
                if expected.as_bytes() != &bytes[12..44] {
                    return Err(ErrorCode::Crypto);
                }
                let stored = u64::from_be_bytes(
                    bytes[4..12]
                        .try_into()
                        .map_err(|_| ErrorCode::InvalidFrame)?,
                );
                if stored == 0 {
                    return Err(ErrorCode::InvalidFrame);
                }
                next_free_id = stored;
            }
        }
        Ok(Self {
            state_dir: Some(state_dir),
            _lock: Some(lock),
            next_free_id,
            issued: Vec::new(),
        })
    }

    pub fn next_free_id(&self) -> u64 {
        self.next_free_id
    }

    /// Persist the updated high-water mark before returning the range. Never wraps around.
    pub fn allocate(
        &mut self,
        client_id: impl Into<String>,
        count: u64,
    ) -> Result<RequestIdRange, ErrorCode> {
        self.allocate_avoiding(client_id, count, |_, _| None)
    }

    pub(crate) fn allocate_avoiding(
        &mut self,
        client_id: impl Into<String>,
        count: u64,
        mut max_conflict: impl FnMut(u64, u64) -> Option<u64>,
    ) -> Result<RequestIdRange, ErrorCode> {
        let client_id = client_id.into();
        if client_id.trim().is_empty() || count == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        let mut start = self.next_free_id;
        let end_inclusive = loop {
            let end = start
                .checked_add(count - 1)
                .ok_or(ErrorCode::InvalidLength)?;
            if let Some(conflict) = max_conflict(start, end) {
                start = conflict.checked_add(1).ok_or(ErrorCode::InvalidLength)?;
            } else {
                break end;
            }
        };
        let new_next = end_inclusive
            .checked_add(1)
            .ok_or(ErrorCode::InvalidLength)?;

        if let Some(dir) = &self.state_dir {
            let mut buf = Vec::with_capacity(44);
            buf.extend_from_slice(RANGE_MAGIC);
            buf.extend_from_slice(&new_next.to_be_bytes());
            let hash = blake3::hash(&buf);
            buf.extend_from_slice(hash.as_bytes());
            atomic_write_verified(dir, RANGE_FILE_NAME, &buf)?;
        }
        self.next_free_id = new_next;
        let range = RequestIdRange {
            client_id,
            start,
            end_inclusive,
        };
        if self.issued.len() >= 1024 {
            self.issued.remove(0);
        }
        self.issued.push(range.clone());
        Ok(range)
    }
}

/// Canonical digest of a `Command` bound to its request ID for replay detection.
fn command_digest(command: &Command) -> [u8; 32] {
    let bytes = Request {
        command: Some(command.clone()),
    }
    .encode_to_vec();
    *blake3::hash(&bytes).as_bytes()
}

fn command_v2_digest(command: &CommandV2) -> [u8; 32] {
    let bytes = RequestV2 {
        command: Some(command.clone()),
    }
    .encode_to_vec();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ara-c7-v2-cmd:");
    hasher.update(&bytes);
    *hasher.finalize().as_bytes()
}

fn command_v3_digest(command: &CommandV3) -> [u8; 32] {
    let bytes = RequestV3 {
        command: Some(command.clone()),
    }
    .encode_to_vec();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ara-c7-v3-cmd:");
    hasher.update(&bytes);
    *hasher.finalize().as_bytes()
}

fn policy_cas_digest(expected_revision: u64, policy: &Policy) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ara-c7-policy-cas-v1:");
    hasher.update(&expected_revision.to_be_bytes());
    hasher.update(&policy.encode_to_vec());
    *hasher.finalize().as_bytes()
}

fn valid_room_code(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())
}

fn diag_stable_ref(token: &[u8; GRANT_TOKEN_LEN]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ara-c7-diag-ref:");
    hasher.update(token);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

#[derive(Debug, Clone, PartialEq)]
pub enum CachedWriteOutcome {
    Success,
    Error(ErrorCode),
    /// Plaintext room code is held only in memory for same-(session, generation) retry;
    /// the durable journal stores only a redacted marker (no credential on disk).
    RoomCode {
        live_code: Option<String>,
    },
    TransferId(u64),
    /// Durable journal stores only `stable_ref`; live `grant_token` is never persisted.
    DiagnosticsIssued {
        stable_ref: [u8; 16],
        grant_token: Option<[u8; GRANT_TOKEN_LEN]>,
    },
    /// Stores the exact revision and effective policy produced by the original CAS write.
    PolicyApplied {
        revision: u64,
        effective: Policy,
    },
}

impl CachedWriteOutcome {
    fn to_body(&self, same_context: bool) -> Body {
        match self {
            Self::Success | Self::PolicyApplied { .. } => Body::Success(()),
            Self::Error(code) => Body::Error(*code as i32),
            Self::RoomCode { live_code } => match live_code {
                Some(code) if same_context => Body::RoomCode(code.clone()),
                _ => Body::Error(ErrorCode::Expired as i32),
            },
            Self::TransferId(id) => Body::TransferId(*id),
            // Expired, reloaded, or cross-session/cross-generation single-use diagnostics grants are never re-issued.
            Self::DiagnosticsIssued { grant_token, .. } => match grant_token {
                Some(token) if same_context => {
                    Body::DiagnosticsGrant(bytes::Bytes::copy_from_slice(token))
                }
                _ => Body::Error(ErrorCode::Expired as i32),
            },
        }
    }

    fn stable_id(&self) -> Option<String> {
        match self {
            Self::TransferId(id) => Some(id.to_string()),
            Self::PolicyApplied { revision, .. } => Some(revision.to_string()),
            Self::DiagnosticsIssued { stable_ref, .. } => {
                let mut hex = String::with_capacity(32);
                for b in stable_ref {
                    use std::fmt::Write;
                    let _ = write!(&mut hex, "{b:02x}");
                }
                Some(hex)
            }
            Self::RoomCode { .. } | Self::Success | Self::Error(_) => None,
        }
    }

    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Error(code) => Some(*code),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum WriteState {
    Pending,
    Completed(CachedWriteOutcome),
    Unknown,
}

#[derive(Debug, Clone, PartialEq)]
struct WriteRecord {
    digest: [u8; 32],
    state: WriteState,
    origin_generation: u64,
    origin_session: Option<SessionId>,
    order_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationQueryResult {
    NotFound,
    Pending,
    Completed {
        stable_id: Option<String>,
        error: Option<ErrorCode>,
    },
    Unknown,
}

/// Bounded write deduplication and intent table keyed by `(principal, request_id)`.
/// Never evicts pending, unknown, or retryable records; full table rejects new writes with `Busy`.
pub struct WriteDedupeTable {
    capacity: usize,
    journal_dir: Option<PathBuf>,
    _lock: Option<File>,
    entries: HashMap<([u8; 32], u64), WriteRecord>,
    next_order_seq: u64,
}

impl WriteDedupeTable {
    pub fn in_memory(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            journal_dir: None,
            _lock: None,
            entries: HashMap::new(),
            next_order_seq: 1,
        }
    }

    pub fn open(journal_dir: PathBuf, capacity: usize) -> Result<Self, ErrorCode> {
        let cap = capacity.max(1);
        let lock = lock_file(&journal_dir, WRITE_LOCK_FILE_NAME)?;
        cleanup_stale_tmp(&journal_dir, WRITE_JOURNAL_NAME);
        let path = journal_dir.join(WRITE_JOURNAL_NAME);
        let mut entries = HashMap::new();
        let mut next_order_seq = 1u64;
        let bytes_opt = match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return Err(ErrorCode::Unspecified),
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(ErrorCode::Forbidden);
                }
                let mut buf = Vec::new();
                File::open(&path)
                    .and_then(|f| {
                        f.take((MAX_WRITE_JOURNAL_BYTES + 1) as u64)
                            .read_to_end(&mut buf)
                    })
                    .map_err(|_| ErrorCode::Unspecified)?;
                if buf.len() > MAX_WRITE_JOURNAL_BYTES {
                    return Err(ErrorCode::InvalidLength);
                }
                Some(buf)
            }
        };
        if let Some(bytes) = bytes_opt {
            if bytes.len() < 40 || &bytes[..4] != WRITE_MAGIC {
                return Err(ErrorCode::InvalidFrame);
            }
            let payload_len = bytes.len() - 32;
            let expected = blake3::hash(&bytes[..payload_len]);
            if expected.as_bytes() != &bytes[payload_len..] {
                return Err(ErrorCode::Crypto);
            }
            let count = u32::from_be_bytes(
                bytes[4..8]
                    .try_into()
                    .map_err(|_| ErrorCode::InvalidFrame)?,
            ) as usize;
            if count > cap {
                return Err(ErrorCode::InvalidLength);
            }
            let mut pos = 8usize;
            for _ in 0..count {
                if pos + 73 > payload_len {
                    return Err(ErrorCode::InvalidFrame);
                }
                let user: [u8; 32] = bytes[pos..pos + 32]
                    .try_into()
                    .map_err(|_| ErrorCode::InvalidFrame)?;
                pos += 32;
                let req_id = u64::from_be_bytes(
                    bytes[pos..pos + 8]
                        .try_into()
                        .map_err(|_| ErrorCode::InvalidFrame)?,
                );
                pos += 8;
                let digest: [u8; 32] = bytes[pos..pos + 32]
                    .try_into()
                    .map_err(|_| ErrorCode::InvalidFrame)?;
                pos += 32;
                let tag = bytes[pos];
                pos += 1;
                let state = match tag {
                    // Restarted pending intents have no proven outcome: stay Unknown, never re-execute.
                    0 | 1 => WriteState::Unknown,
                    2 => WriteState::Completed(CachedWriteOutcome::Success),
                    3 => {
                        if pos + 4 > payload_len {
                            return Err(ErrorCode::InvalidFrame);
                        }
                        let code_raw = i32::from_be_bytes(
                            bytes[pos..pos + 4]
                                .try_into()
                                .map_err(|_| ErrorCode::InvalidFrame)?,
                        );
                        pos += 4;
                        let code =
                            ErrorCode::try_from(code_raw).map_err(|_| ErrorCode::InvalidFrame)?;
                        WriteState::Completed(CachedWriteOutcome::Error(code))
                    }
                    // Redacted room-code marker (zero plaintext credential bytes persisted on disk).
                    4 => WriteState::Completed(CachedWriteOutcome::RoomCode { live_code: None }),
                    5 => {
                        if pos + 8 > payload_len {
                            return Err(ErrorCode::InvalidFrame);
                        }
                        let tid = u64::from_be_bytes(
                            bytes[pos..pos + 8]
                                .try_into()
                                .map_err(|_| ErrorCode::InvalidFrame)?,
                        );
                        pos += 8;
                        WriteState::Completed(CachedWriteOutcome::TransferId(tid))
                    }
                    6 => {
                        if pos + 16 > payload_len {
                            return Err(ErrorCode::InvalidFrame);
                        }
                        let stable_ref: [u8; 16] = bytes[pos..pos + 16]
                            .try_into()
                            .map_err(|_| ErrorCode::InvalidFrame)?;
                        pos += 16;
                        WriteState::Completed(CachedWriteOutcome::DiagnosticsIssued {
                            stable_ref,
                            grant_token: None,
                        })
                    }
                    7 => {
                        if pos + 12 > payload_len {
                            return Err(ErrorCode::InvalidFrame);
                        }
                        let revision = u64::from_be_bytes(
                            bytes[pos..pos + 8]
                                .try_into()
                                .map_err(|_| ErrorCode::InvalidFrame)?,
                        );
                        pos += 8;
                        let plen = u32::from_be_bytes(
                            bytes[pos..pos + 4]
                                .try_into()
                                .map_err(|_| ErrorCode::InvalidFrame)?,
                        ) as usize;
                        pos += 4;
                        if revision == 0 || plen > 256 || pos + plen > payload_len {
                            return Err(ErrorCode::InvalidFrame);
                        }
                        let raw_pol = &bytes[pos..pos + plen];
                        pos += plen;
                        let effective =
                            Policy::decode(raw_pol).map_err(|_| ErrorCode::InvalidFrame)?;
                        if Mode::try_from(effective.mode).is_err()
                            || effective.encode_to_vec() != raw_pol
                        {
                            return Err(ErrorCode::InvalidFrame);
                        }
                        WriteState::Completed(CachedWriteOutcome::PolicyApplied {
                            revision,
                            effective,
                        })
                    }
                    _ => return Err(ErrorCode::InvalidFrame),
                };
                let key = (user, req_id);
                if entries.contains_key(&key) {
                    return Err(ErrorCode::InvalidFrame);
                }
                let order_seq = next_order_seq;
                next_order_seq = next_order_seq.saturating_add(1);
                entries.insert(
                    key,
                    WriteRecord {
                        digest,
                        state,
                        origin_generation: 0,
                        origin_session: None,
                        order_seq,
                    },
                );
            }
            if pos != payload_len {
                return Err(ErrorCode::InvalidFrame);
            }
        }
        Ok(Self {
            capacity: cap,
            journal_dir: Some(journal_dir),
            _lock: Some(lock),
            entries,
            next_order_seq,
        })
    }

    fn alloc_order_seq(&mut self) -> u64 {
        let seq = self.next_order_seq;
        self.next_order_seq = self.next_order_seq.saturating_add(1);
        seq
    }

    pub fn unknown_count(&self) -> usize {
        self.entries
            .values()
            .filter(|r| matches!(r.state, WriteState::Unknown))
            .count()
    }

    pub fn unknown_keys(&self) -> Vec<([u8; 32], u64)> {
        let mut keys: Vec<_> = self
            .entries
            .iter()
            .filter_map(|(&k, r)| matches!(r.state, WriteState::Unknown).then_some(k))
            .collect();
        keys.sort();
        keys
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains_key(&self, principal: [u8; 32], request_id: u64) -> bool {
        self.entries.contains_key(&(principal, request_id))
    }

    pub fn max_key_in_range(
        &self,
        principal: [u8; 32],
        start: u64,
        end_inclusive: u64,
    ) -> Option<u64> {
        self.entries
            .keys()
            .filter_map(|&(p, id)| {
                (p == principal && id >= start && id <= end_inclusive).then_some(id)
            })
            .max()
    }

    fn persist(&self) -> Result<(), ErrorCode> {
        let Some(dir) = &self.journal_dir else {
            return Ok(());
        };
        let mut buf = Vec::with_capacity(40 + self.entries.len() * 96);
        buf.extend_from_slice(WRITE_MAGIC);
        buf.extend_from_slice(&(self.entries.len() as u32).to_be_bytes());
        // Preserve chronological order in C7W1 without changing the on-disk format.
        let mut ordered: Vec<_> = self.entries.iter().collect();
        ordered.sort_by_key(|((_, req_id), rec)| (rec.order_seq, *req_id));
        for ((user, req_id), rec) in ordered {
            buf.extend_from_slice(user);
            buf.extend_from_slice(&req_id.to_be_bytes());
            buf.extend_from_slice(&rec.digest);
            match &rec.state {
                WriteState::Pending => buf.push(0),
                WriteState::Unknown => buf.push(1),
                WriteState::Completed(CachedWriteOutcome::Success) => buf.push(2),
                WriteState::Completed(CachedWriteOutcome::Error(code)) => {
                    buf.push(3);
                    buf.extend_from_slice(&(*code as i32).to_be_bytes());
                }
                WriteState::Completed(CachedWriteOutcome::RoomCode { .. }) => {
                    // Never write plaintext room code credentials to disk.
                    buf.push(4);
                }
                WriteState::Completed(CachedWriteOutcome::TransferId(tid)) => {
                    buf.push(5);
                    buf.extend_from_slice(&tid.to_be_bytes());
                }
                WriteState::Completed(CachedWriteOutcome::DiagnosticsIssued {
                    stable_ref, ..
                }) => {
                    buf.push(6);
                    buf.extend_from_slice(stable_ref);
                }
                WriteState::Completed(CachedWriteOutcome::PolicyApplied {
                    revision,
                    effective,
                }) => {
                    let raw = effective.encode_to_vec();
                    if raw.len() > 256 || *revision == 0 {
                        return Err(ErrorCode::InvalidFrame);
                    }
                    buf.push(7);
                    buf.extend_from_slice(&revision.to_be_bytes());
                    buf.extend_from_slice(&(raw.len() as u32).to_be_bytes());
                    buf.extend_from_slice(&raw);
                }
            }
        }
        let hash = blake3::hash(&buf);
        buf.extend_from_slice(hash.as_bytes());
        atomic_write_verified(dir, WRITE_JOURNAL_NAME, &buf)
    }

    /// Begin a new write or return the original `(CachedWriteOutcome, same_context)` on duplicate.
    pub fn begin_or_replay_outcome(
        &mut self,
        principal: [u8; 32],
        session: SessionId,
        request_id: u64,
        digest: [u8; 32],
        generation: u64,
    ) -> Result<Option<(CachedWriteOutcome, bool)>, ErrorCode> {
        let key = (principal, request_id);
        if let Some(existing) = self.entries.get(&key) {
            if existing.digest != digest {
                return Err(ErrorCode::Replay);
            }
            let same_context = existing.origin_generation == generation
                && generation != 0
                && existing.origin_session == Some(session);
            return match &existing.state {
                WriteState::Pending => Err(ErrorCode::Busy),
                WriteState::Unknown => Err(ErrorCode::Unspecified),
                WriteState::Completed(outcome) => Ok(Some((outcome.clone(), same_context))),
            };
        }
        let mut evicted: Option<(([u8; 32], u64), WriteRecord)> = None;
        if self.entries.len() >= self.capacity {
            let oldest = self
                .entries
                .iter()
                .filter(|(_, r)| matches!(r.state, WriteState::Completed(_)))
                .min_by_key(|((_, rid), r)| (r.order_seq, *rid))
                .map(|(k, _)| *k);
            let Some(victim_key) = oldest else {
                return Err(ErrorCode::Busy);
            };
            evicted = self.entries.remove(&victim_key).map(|v| (victim_key, v));
        }
        let order_seq = self.alloc_order_seq();
        self.entries.insert(
            key,
            WriteRecord {
                digest,
                state: WriteState::Pending,
                origin_generation: generation,
                origin_session: Some(session),
                order_seq,
            },
        );
        if let Err(err) = self.persist() {
            self.entries.remove(&key);
            if let Some((ek, ev)) = evicted {
                self.entries.insert(ek, ev);
            }
            return Err(err);
        }
        Ok(None)
    }

    /// Begin a new write or resolve a duplicate/replay as a wire `Body`.
    pub fn begin_or_replay(
        &mut self,
        principal: [u8; 32],
        session: SessionId,
        request_id: u64,
        digest: [u8; 32],
        generation: u64,
    ) -> Result<Option<Body>, ErrorCode> {
        Ok(self
            .begin_or_replay_outcome(principal, session, request_id, digest, generation)?
            .map(|(outcome, same_ctx)| outcome.to_body(same_ctx)))
    }

    pub fn finish(
        &mut self,
        principal: [u8; 32],
        request_id: u64,
        outcome: CachedWriteOutcome,
    ) -> Result<Body, ErrorCode> {
        let key = (principal, request_id);
        if !self.entries.contains_key(&key) {
            return Err(ErrorCode::NotFound);
        }
        let new_seq = self.alloc_order_seq();
        let rec = self.entries.get_mut(&key).ok_or(ErrorCode::NotFound)?;
        let same_ctx = rec.origin_generation != 0 && rec.origin_session.is_some();
        rec.state = WriteState::Completed(outcome.clone());
        rec.order_seq = new_seq;
        let body = outcome.to_body(same_ctx);
        if self.persist().is_err() {
            if let Some(rec) = self.entries.get_mut(&key) {
                rec.state = WriteState::Unknown;
            }
            return Err(ErrorCode::Unspecified);
        }
        Ok(body)
    }

    pub fn mark_unknown(&mut self, principal: [u8; 32], request_id: u64) {
        if let Some(rec) = self.entries.get_mut(&(principal, request_id)) {
            rec.state = WriteState::Unknown;
            let _ = self.persist();
        }
    }

    /// Reconcile an `Unknown` entry to a caller-proven outcome without re-executing the write.
    /// Rolls back in-memory state if persisting the updated journal fails.
    pub fn reconcile_unknown(
        &mut self,
        principal: [u8; 32],
        request_id: u64,
        outcome: CachedWriteOutcome,
    ) -> Result<bool, ErrorCode> {
        let key = (principal, request_id);
        let Some(existing) = self.entries.get(&key) else {
            return Ok(false);
        };
        if !matches!(existing.state, WriteState::Unknown) {
            return Ok(false);
        }
        let new_seq = self.alloc_order_seq();
        let rec = self.entries.get_mut(&key).ok_or(ErrorCode::NotFound)?;
        let prev_state = std::mem::replace(&mut rec.state, WriteState::Completed(outcome));
        let prev_seq = std::mem::replace(&mut rec.order_seq, new_seq);
        if let Err(err) = self.persist() {
            if let Some(rec) = self.entries.get_mut(&key) {
                rec.state = prev_state;
                rec.order_seq = prev_seq;
            }
            return Err(err);
        }
        Ok(true)
    }

    /// Retire one or all `Unknown` entries for `principal` (after operator review).
    /// Rolls back in-memory state if persisting the updated journal fails.
    pub fn retire_unknown(
        &mut self,
        principal: [u8; 32],
        request_id: Option<u64>,
    ) -> Result<usize, ErrorCode> {
        let keys: Vec<_> = self
            .entries
            .iter()
            .filter_map(|(&k, r)| {
                (k.0 == principal
                    && matches!(r.state, WriteState::Unknown)
                    && request_id.is_none_or(|id| k.1 == id))
                .then_some(k)
            })
            .collect();
        if keys.is_empty() {
            return Ok(0);
        }
        let mut removed = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(rec) = self.entries.remove(&key) {
                removed.push((key, rec));
            }
        }
        if let Err(err) = self.persist() {
            for (key, rec) in removed {
                self.entries.insert(key, rec);
            }
            return Err(err);
        }
        Ok(removed.len())
    }

    pub fn query(&self, principal: [u8; 32], request_id: u64) -> OperationQueryResult {
        match self.entries.get(&(principal, request_id)) {
            None => OperationQueryResult::NotFound,
            Some(rec) => match &rec.state {
                WriteState::Pending => OperationQueryResult::Pending,
                WriteState::Unknown => OperationQueryResult::Unknown,
                WriteState::Completed(outcome) => OperationQueryResult::Completed {
                    stable_id: outcome.stable_id(),
                    error: outcome.error_code(),
                },
            },
        }
    }
}

/// Per-connection bounded read/ack/control caches using numeric-order eviction (`BTreeMap::pop_first`)
/// and shared watermark anti-replay across tables.
pub struct ConnectionState {
    pub generation: u64,
    read_high_water: u64,
    reads: BTreeMap<u64, Snapshot>,
    ack_high_water: u64,
    acks: BTreeMap<u64, u64>,
    ctrl_high_water: u64,
    ctrl_cache: BTreeMap<u64, ([u8; 32], Body)>,
    v2_ctrl_high_water: u64,
    v2_ctrl_cache: BTreeMap<u64, ([u8; 32], BodyV2)>,
    v3_ctrl_high_water: u64,
    v3_ctrl_cache: BTreeMap<u64, ([u8; 32], BodyV3)>,
    sub_request_id: Option<u64>,
    sub_hz: u32,
    last_emitted_seq: u64,
    unacked: Option<(u64, Snapshot)>,
    pending_latest: Option<Snapshot>,
}

impl ConnectionState {
    pub fn new(generation: u64) -> Self {
        Self {
            generation: generation.max(1),
            read_high_water: 0,
            reads: BTreeMap::new(),
            ack_high_water: 0,
            acks: BTreeMap::new(),
            ctrl_high_water: 0,
            ctrl_cache: BTreeMap::new(),
            v2_ctrl_high_water: 0,
            v2_ctrl_cache: BTreeMap::new(),
            v3_ctrl_high_water: 0,
            v3_ctrl_cache: BTreeMap::new(),
            sub_request_id: None,
            sub_hz: 0,
            last_emitted_seq: 0,
            unacked: None,
            pending_latest: None,
        }
    }

    pub fn subscription_hz(&self) -> Option<u32> {
        self.sub_request_id.map(|_| self.sub_hz)
    }

    pub fn subscription_request_id(&self) -> Option<u64> {
        self.sub_request_id
    }

    pub fn has_unacked(&self) -> bool {
        self.unacked.is_some()
    }

    fn max_evicted_watermark(&self) -> u64 {
        self.read_high_water
            .max(self.ack_high_water)
            .max(self.ctrl_high_water)
            .max(self.v2_ctrl_high_water)
            .max(self.v3_ctrl_high_water)
    }

    fn seen_in_any_non_write(&self, id: u64) -> bool {
        self.reads.contains_key(&id)
            || self.acks.contains_key(&id)
            || self.ctrl_cache.contains_key(&id)
            || self.v2_ctrl_cache.contains_key(&id)
            || self.v3_ctrl_cache.contains_key(&id)
    }

    fn record_v3_ctrl(&mut self, id: u64, digest: [u8; 32], body: BodyV3) {
        if self.v3_ctrl_cache.contains_key(&id) {
            return;
        }
        if self.v3_ctrl_cache.len() >= MAX_ACK_CACHE
            && let Some((evicted, _)) = self.v3_ctrl_cache.pop_first()
        {
            self.v3_ctrl_high_water = self.v3_ctrl_high_water.max(evicted);
        }
        self.v3_ctrl_cache.insert(id, (digest, body));
    }

    fn record_v2_ctrl(&mut self, id: u64, digest: [u8; 32], body: BodyV2) {
        if self.v2_ctrl_cache.contains_key(&id) {
            return;
        }
        if self.v2_ctrl_cache.len() >= MAX_ACK_CACHE
            && let Some((evicted, _)) = self.v2_ctrl_cache.pop_first()
        {
            self.v2_ctrl_high_water = self.v2_ctrl_high_water.max(evicted);
        }
        self.v2_ctrl_cache.insert(id, (digest, body));
    }

    fn record_ctrl(&mut self, id: u64, digest: [u8; 32], body: Body) {
        if self.ctrl_cache.contains_key(&id) {
            return;
        }
        if self.ctrl_cache.len() >= MAX_ACK_CACHE
            && let Some((evicted, _)) = self.ctrl_cache.pop_first()
        {
            self.ctrl_high_water = self.ctrl_high_water.max(evicted);
        }
        self.ctrl_cache.insert(id, (digest, body));
    }

    fn lookup_or_record_read(
        &mut self,
        id: u64,
        fetch: impl FnOnce() -> Snapshot,
    ) -> Result<Snapshot, ErrorCode> {
        if self.acks.contains_key(&id)
            || self.ctrl_cache.contains_key(&id)
            || self.v2_ctrl_cache.contains_key(&id)
            || self.v3_ctrl_cache.contains_key(&id)
        {
            return Err(ErrorCode::Replay);
        }
        if let Some(snap) = self.reads.get(&id) {
            return Ok(snap.clone());
        }
        if id <= self.max_evicted_watermark() {
            return Err(ErrorCode::Replay);
        }
        let snap = fetch();
        if self.reads.len() >= MAX_READ_CACHE
            && let Some((evicted, _)) = self.reads.pop_first()
        {
            self.read_high_water = self.read_high_water.max(evicted);
        }
        self.reads.insert(id, snap.clone());
        Ok(snap)
    }

    fn record_ack(&mut self, id: u64, seq: u64) {
        if self.acks.contains_key(&id) {
            return;
        }
        if self.acks.len() >= MAX_ACK_CACHE
            && let Some((evicted, _)) = self.acks.pop_first()
        {
            self.ack_high_water = self.ack_high_water.max(evicted);
        }
        self.acks.insert(id, seq);
    }

    pub fn offer_telemetry(&mut self, snapshot: Snapshot) -> Option<(u64, Body)> {
        let sub_id = self.sub_request_id?;
        if snapshot.sequence == 0 {
            return None;
        }
        if self.unacked.is_some() {
            // Coalesce while one push is in flight: retain only the newest snapshot.
            if self
                .pending_latest
                .as_ref()
                .is_none_or(|prev| snapshot.sequence >= prev.sequence)
            {
                self.pending_latest = Some(snapshot);
            }
            return None;
        }
        if snapshot.sequence <= self.last_emitted_seq {
            return None;
        }
        let seq = snapshot.sequence;
        self.last_emitted_seq = seq;
        self.unacked = Some((seq, snapshot.clone()));
        Some((sub_id, Body::Snapshot(snapshot)))
    }

    pub fn drain_pending_telemetry(&mut self) -> Option<(u64, Body)> {
        if self.unacked.is_some() {
            return None;
        }
        let latest = self.pending_latest.take()?;
        self.offer_telemetry(latest)
    }

    pub fn unsubscribe(&mut self) {
        self.sub_request_id = None;
        self.sub_hz = 0;
        self.unacked = None;
        self.pending_latest = None;
    }
}

/// Allowlisted redacted diagnostics artifact (excludes tokens, keys, paths, room codes, raw logs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedDiagnostics {
    pub schema_version: u32,
    pub online_peers: usize,
    pub total_peers: usize,
    pub active_transfers: usize,
    pub game_p99_ms: u32,
    pub tx_bytes_per_sec: u64,
    pub effective_mode: Mode,
    pub policy_revision: u64,
    pub metrics: Option<MetricsSnapshot>,
}

fn fmt_opt_u32(v: Option<u32>) -> String {
    v.map_or_else(|| "unknown".to_owned(), |n| n.to_string())
}

fn fmt_opt_u64(v: Option<u64>) -> String {
    v.map_or_else(|| "unknown".to_owned(), |n| n.to_string())
}

impl SanitizedDiagnostics {
    pub fn to_sanitized_bytes(&self) -> Vec<u8> {
        let mut out = format!(
            "schema={}\nonline_peers={}\ntotal_peers={}\nactive_transfers={}\ngame_p99_ms={}\ntx_bytes_per_sec={}\neffective_mode={:?}\npolicy_revision={}\n",
            self.schema_version,
            self.online_peers,
            self.total_peers,
            self.active_transfers,
            self.game_p99_ms,
            self.tx_bytes_per_sec,
            self.effective_mode,
            self.policy_revision
        );
        if let Some(m) = &self.metrics {
            use std::fmt::Write;
            let _ = writeln!(
                &mut out,
                "node_rtt_count={}\nnode_rtt_p50_ms={}\nnode_rtt_p95_ms={}\nnode_rtt_p99_ms={}\nprobe_sample_count={}\nprobe_timeout_count={}\nprobe_timeout_rate_ppm={}\nprobe_rtt_p50_ms={}\nprobe_rtt_p95_ms={}\nprobe_rtt_p99_ms={}\nprobe_jitter_ms={}\napp_tx_bps={}\napp_rx_bps={}\ntunnel_tx_bps={}\ntunnel_rx_bps={}\nwire_tx_bps={}\nwire_rx_bps={}\nnic_tx_bps={}\nnic_rx_bps={}\ntransport_lost_bytes={}\nredundancy_bytes={}\nfragment_overhead_bytes={}\nencapsulation_overhead_bytes={}\nrelay_egress_bytes={}\ntransport_loss_ppm={}\napp_undelivered_ppm={}\nexpired_drop_packets={}",
                m.node_rtt_count,
                fmt_opt_u32(m.node_rtt_p50_ms),
                fmt_opt_u32(m.node_rtt_p95_ms),
                fmt_opt_u32(m.node_rtt_p99_ms),
                m.probe_sample_count,
                m.probe_timeout_count,
                fmt_opt_u32(m.probe_timeout_rate_ppm),
                fmt_opt_u32(m.probe_rtt_p50_ms),
                fmt_opt_u32(m.probe_rtt_p95_ms),
                fmt_opt_u32(m.probe_rtt_p99_ms),
                fmt_opt_u32(m.probe_jitter_ms),
                m.app_tx_bps,
                m.app_rx_bps,
                m.tunnel_tx_bps,
                m.tunnel_rx_bps,
                m.wire_tx_bps,
                m.wire_rx_bps,
                fmt_opt_u64(m.nic_tx_bps),
                fmt_opt_u64(m.nic_rx_bps),
                m.retransmit_bytes,
                m.redundancy_bytes,
                m.fragment_overhead_bytes,
                m.encapsulation_overhead_bytes,
                m.relay_egress_bytes,
                fmt_opt_u32(m.transport_loss_ppm),
                fmt_opt_u32(m.app_undelivered_ppm),
                m.expired_drop_packets,
            );
        }
        out.into_bytes()
    }
}

/// Backend hooks executed only after C7 authentication, replay checks, capability gating, and
/// durable intent registration succeed.
pub trait C7Backend: Send {
    fn authorize_user(&self, principal: [u8; 32]) -> Result<(), ErrorCode>;
    fn snapshot(&mut self) -> Snapshot;
    fn create_room(&mut self, name: &str) -> Result<String, ErrorCode>;
    fn join_room(&mut self, code: &str) -> Result<(), ErrorCode>;
    fn leave_room(&mut self) -> Result<(), ErrorCode>;
    fn can_send_file(&self, _peer_id: [u8; 32]) -> Result<(), ErrorCode> {
        Ok(())
    }
    fn can_accept_file(&self, _transfer_id: u64) -> Result<(), ErrorCode> {
        Ok(())
    }
    fn can_confirm_published_receipt(&self, _principal: [u8; 32], _path: &Path) -> bool {
        false
    }
    fn send_file(&mut self, peer_id: [u8; 32], grant: RedeemedGrant) -> Result<u64, ErrorCode>;
    fn accept_file(&mut self, transfer_id: u64, grant: RedeemedGrant) -> Result<(), ErrorCode>;
    fn decline_file(&mut self, transfer_id: u64) -> Result<(), ErrorCode>;
    fn pause_transfer(&mut self, transfer_id: u64) -> Result<(), ErrorCode>;
    fn resume_transfer(&mut self, transfer_id: u64) -> Result<(), ErrorCode>;
    fn cancel_transfer(&mut self, transfer_id: u64) -> Result<(), ErrorCode>;
    fn preview_policy(&self, next: &Policy) -> Result<Policy, ErrorCode> {
        if Mode::try_from(next.mode).is_err() {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(next.clone())
    }
    fn apply_policy(&mut self, next: Policy) -> Result<Policy, ErrorCode>;
    fn live_effective_policy(&self) -> Option<&Policy> {
        None
    }
    fn repair_network(&mut self) -> Result<(), ErrorCode>;
    fn export_diagnostics(&mut self, policy_revision: u64)
    -> Result<(PathBuf, Vec<u8>), ErrorCode>;
    fn metrics_snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot::default()
    }
    fn lan_discovery_enabled(&self) -> bool {
        false
    }
    fn apply_runtime_v3_status(&self, _info: &mut IdentityInfoV3) {}
}

pub struct C7Service<B: C7Backend> {
    capabilities: ServiceCapabilities,
    policy_store: PolicyRevisionStore,
    range_allocator: RequestRangeAllocator,
    preferred_policy: Policy,
    effective_policy: Policy,
    writes: WriteDedupeTable,
    grants: FileGrantStore,
    available_update: Option<String>,
    identity_info: IdentityInfo,
    identity_info_v3: IdentityInfoV3,
    backend: B,
}

impl<B: C7Backend> C7Service<B> {
    pub fn new(
        capabilities: ServiceCapabilities,
        writes: WriteDedupeTable,
        grants: FileGrantStore,
        initial_policy: Policy,
        backend: B,
    ) -> Self {
        Self::with_policy_store(
            capabilities,
            PolicyRevisionStore::in_memory(),
            writes,
            grants,
            initial_policy,
            backend,
        )
    }

    pub fn with_policy_store(
        capabilities: ServiceCapabilities,
        policy_store: PolicyRevisionStore,
        writes: WriteDedupeTable,
        grants: FileGrantStore,
        initial_policy: Policy,
        backend: B,
    ) -> Self {
        Self::with_stores(
            capabilities,
            policy_store,
            RequestRangeAllocator::in_memory(),
            writes,
            grants,
            initial_policy,
            backend,
        )
    }

    pub fn with_stores(
        capabilities: ServiceCapabilities,
        policy_store: PolicyRevisionStore,
        range_allocator: RequestRangeAllocator,
        writes: WriteDedupeTable,
        grants: FileGrantStore,
        initial_policy: Policy,
        backend: B,
    ) -> Self {
        let (preferred_policy, effective_policy) = policy_store
            .persisted_policies()
            .map(|(p, e)| (p.clone(), e.clone()))
            .unwrap_or_else(|| (initial_policy.clone(), initial_policy));
        Self {
            capabilities,
            policy_store,
            range_allocator,
            preferred_policy,
            effective_policy,
            writes,
            grants,
            available_update: None,
            identity_info: IdentityInfo {
                local_peer_id: Bytes::from_static(&[0u8; 32]),
                local_virtual_ip: None,
                room_code: None,
                peer_meta: Vec::new(),
                is_room_owner: false,
            },
            identity_info_v3: IdentityInfoV3 {
                local_peer_id: Bytes::from_static(&[0u8; 32]),
                local_virtual_ip: None,
                local_allow_files: false,
                room_code: None,
                subnet_cidr: None,
                is_room_owner: false,
                peer_meta: Vec::new(),
                lan_discovery_enabled: false,
                allow_exit: false,
                app_route_mode: 0,
                exit_peer_id: None,
                dns_via_exit: false,
                extra_lan_ports: Vec::new(),
                allow_mdns: false,
                app_route_paths: Vec::new(),
            },
            backend,
        }
    }

    pub fn set_identity_info(&mut self, info: IdentityInfo) {
        self.identity_info = info;
    }

    pub fn set_identity_info_v3(&mut self, info: IdentityInfoV3) {
        self.identity_info_v3 = info;
    }

    pub fn identity_info_v3(&self) -> &IdentityInfoV3 {
        &self.identity_info_v3
    }

    pub fn identity_info(&self) -> &IdentityInfo {
        &self.identity_info
    }

    pub fn set_available_update(&mut self, version: Option<String>) {
        self.available_update = version;
    }

    pub fn available_update(&self) -> Option<&str> {
        self.available_update.as_deref()
    }

    pub fn capabilities(&self) -> ServiceCapabilities {
        self.capabilities
    }

    pub fn policy_revision(&self) -> u64 {
        self.policy_store.revision()
    }

    pub fn preferred_policy(&self) -> Policy {
        self.preferred_policy.clone()
    }

    pub fn effective_policy(&self) -> Policy {
        self.backend
            .live_effective_policy()
            .unwrap_or(&self.effective_policy)
            .clone()
    }

    pub fn grants_mut(&mut self) -> &mut FileGrantStore {
        &mut self.grants
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    pub fn write_table_len(&self) -> usize {
        self.writes.len()
    }

    pub fn unknown_write_count(&self) -> usize {
        self.writes.unknown_count()
    }

    pub fn unknown_write_keys(&self) -> Vec<([u8; 32], u64)> {
        self.writes.unknown_keys()
    }

    pub fn reconcile_unknown_write(
        &mut self,
        principal: [u8; 32],
        request_id: u64,
        outcome: CachedWriteOutcome,
    ) -> Result<bool, ErrorCode> {
        self.writes.reconcile_unknown(principal, request_id, outcome)
    }

    pub fn retire_unknown_writes(
        &mut self,
        principal: [u8; 32],
        request_id: Option<u64>,
    ) -> Result<usize, ErrorCode> {
        self.writes.retire_unknown(principal, request_id)
    }

    /// Authenticate, check cross-table replay watermarks, and durably register a `Pending` room
    /// write intent so callers can execute async control-plane I/O without holding the service lock.
    pub fn begin_room_write(
        &mut self,
        conn: &mut ConnectionState,
        principal: [u8; 32],
        session: SessionId,
        request_id: u64,
        command: &Command,
    ) -> Result<Option<Body>, ErrorCode> {
        if request_id == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        self.backend.authorize_user(principal)?;
        if !matches!(
            command,
            Command::CreateRoom(_) | Command::JoinRoom(_) | Command::LeaveRoom(())
        ) {
            return Err(ErrorCode::InvalidFrame);
        }
        if !self.capabilities.rooms {
            return Err(ErrorCode::Forbidden);
        }
        if conn.seen_in_any_non_write(request_id) {
            return Err(ErrorCode::Replay);
        }
        if !self.writes.contains_key(principal, request_id)
            && request_id <= conn.max_evicted_watermark()
        {
            return Err(ErrorCode::Replay);
        }
        let digest = command_digest(command);
        self.writes
            .begin_or_replay(principal, session, request_id, digest, conn.generation)
    }

    /// Finalize a room write started via `begin_room_write` (marking `Unknown` on journal error).
    pub fn finish_room_write(
        &mut self,
        principal: [u8; 32],
        request_id: u64,
        outcome: CachedWriteOutcome,
    ) -> Body {
        match self.writes.finish(principal, request_id, outcome) {
            Ok(body) => body,
            Err(code) => {
                self.writes.mark_unknown(principal, request_id);
                Body::Error(code as i32)
            }
        }
    }

    /// Re-verify current caller identity before answering cross-generation operation status queries.
    pub fn query_operation(
        &self,
        principal: [u8; 32],
        request_id: u64,
    ) -> Result<OperationQueryResult, ErrorCode> {
        self.backend.authorize_user(principal)?;
        Ok(self.writes.query(principal, request_id))
    }

    /// Revisioned Policy CAS (per C7 production write rules). Prevents last-writer-wins overwrites,
    /// checks cross-table connection caches/watermarks, persists revision, and returns original
    /// `(revision, effective_policy)` on idempotent retry.
    pub fn set_policy_cas(
        &mut self,
        conn: &mut ConnectionState,
        principal: [u8; 32],
        session: SessionId,
        request_id: u64,
        expected_revision: u64,
        next: Policy,
    ) -> Result<(u64, Policy), ErrorCode> {
        self.backend.authorize_user(principal)?;
        if !self.capabilities.policy_cas {
            return Err(ErrorCode::Forbidden);
        }
        if request_id == 0 || Mode::try_from(next.mode).is_err() {
            return Err(ErrorCode::InvalidFrame);
        }
        if conn.seen_in_any_non_write(request_id) {
            return Err(ErrorCode::Replay);
        }
        if !self.writes.contains_key(principal, request_id)
            && request_id <= conn.max_evicted_watermark()
        {
            return Err(ErrorCode::Replay);
        }
        let digest = policy_cas_digest(expected_revision, &next);
        if let Some((outcome, _same_ctx)) = self.writes.begin_or_replay_outcome(
            principal,
            session,
            request_id,
            digest,
            conn.generation,
        )? {
            return match outcome {
                CachedWriteOutcome::PolicyApplied {
                    revision,
                    effective,
                } => Ok((revision, effective)),
                CachedWriteOutcome::Error(code) => Err(code),
                _ => Err(ErrorCode::Unspecified),
            };
        }
        let current_rev = self.policy_store.revision();
        if expected_revision != current_rev {
            let _ = self.writes.finish(
                principal,
                request_id,
                CachedWriteOutcome::Error(ErrorCode::Rollback),
            );
            return Err(ErrorCode::Rollback);
        }
        let Some(next_rev) = current_rev.checked_add(1) else {
            let _ = self.writes.finish(
                principal,
                request_id,
                CachedWriteOutcome::Error(ErrorCode::InvalidLength),
            );
            return Err(ErrorCode::InvalidLength);
        };
        let preview_effective = match self.backend.preview_policy(&next) {
            Ok(eff) => eff,
            Err(err) => {
                let _ = self
                    .writes
                    .finish(principal, request_id, CachedWriteOutcome::Error(err));
                return Err(err);
            }
        };
        let old_policies = self
            .policy_store
            .persisted_policies()
            .map(|(p, e)| (p.clone(), e.clone()));
        if let Err(err) =
            self.policy_store
                .save_with_policies(next_rev, &next, &preview_effective)
        {
            let _ = self
                .writes
                .finish(principal, request_id, CachedWriteOutcome::Error(err));
            return Err(err);
        }
        match self.backend.apply_policy(next.clone()) {
            Ok(effective) => {
                if effective != preview_effective
                    && let Err(err) = self
                        .policy_store
                        .persist_snapshot(next_rev, Some((next.clone(), effective.clone())))
                {
                    self.writes.mark_unknown(principal, request_id);
                    return Err(err);
                }
                self.preferred_policy = next;
                self.effective_policy = effective.clone();
                let _ = self.writes.finish(
                    principal,
                    request_id,
                    CachedWriteOutcome::PolicyApplied {
                        revision: next_rev,
                        effective: effective.clone(),
                    },
                )?;
                Ok((next_rev, effective))
            }
            Err(err) => {
                let _ = self.policy_store.persist_snapshot(current_rev, old_policies);
                self.writes.mark_unknown(principal, request_id);
                Err(err)
            }
        }
    }

    /// Dispatch a validated C7 v2 extension command with full cross-table replay isolation.
    pub fn begin_v2_ctrl(
        &self,
        conn: &ConnectionState,
        principal: [u8; 32],
        request_id: u64,
        command: &CommandV2,
    ) -> Result<Option<BodyV2>, ErrorCode> {
        if request_id == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        self.backend.authorize_user(principal)?;
        if conn.reads.contains_key(&request_id)
            || conn.acks.contains_key(&request_id)
            || conn.ctrl_cache.contains_key(&request_id)
            || self.writes.contains_key(principal, request_id)
        {
            return Err(ErrorCode::Replay);
        }
        let digest = command_v2_digest(command);
        if let Some((prior_digest, prior_body)) = conn.v2_ctrl_cache.get(&request_id) {
            return if *prior_digest == digest {
                Ok(Some(prior_body.clone()))
            } else {
                Err(ErrorCode::Replay)
            };
        }
        if request_id <= conn.max_evicted_watermark() {
            return Err(ErrorCode::Replay);
        }
        Ok(None)
    }

    pub fn begin_v2_write(
        &mut self,
        conn: &ConnectionState,
        principal: [u8; 32],
        session: SessionId,
        request_id: u64,
        command: &CommandV2,
    ) -> Result<Option<BodyV2>, ErrorCode> {
        if request_id == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        self.backend.authorize_user(principal)?;
        if conn.seen_in_any_non_write(request_id) {
            return Err(ErrorCode::Replay);
        }
        if !self.writes.contains_key(principal, request_id)
            && request_id <= conn.max_evicted_watermark()
        {
            return Err(ErrorCode::Replay);
        }
        let digest = command_v2_digest(command);
        match self.writes.begin_or_replay_outcome(
            principal,
            session,
            request_id,
            digest,
            conn.generation,
        )? {
            None => Ok(None),
            Some((
                CachedWriteOutcome::RoomCode {
                    live_code: Some(code),
                },
                _,
            )) => Ok(Some(BodyV2::RoomCode(code))),
            Some((CachedWriteOutcome::Success, _)) => Ok(Some(BodyV2::Success(()))),
            Some((CachedWriteOutcome::Error(code), _)) => Ok(Some(BodyV2::Error(code as i32))),
            Some(_) => Ok(Some(BodyV2::Error(ErrorCode::Unspecified as i32))),
        }
    }

    pub fn finish_v2_write(
        &mut self,
        principal: [u8; 32],
        request_id: u64,
        outcome: CachedWriteOutcome,
    ) -> BodyV2 {
        match self.writes.finish(principal, request_id, outcome.clone()) {
            Ok(_) => match outcome {
                CachedWriteOutcome::RoomCode {
                    live_code: Some(code),
                } => BodyV2::RoomCode(code),
                CachedWriteOutcome::Success => BodyV2::Success(()),
                CachedWriteOutcome::Error(code) => BodyV2::Error(code as i32),
                _ => BodyV2::Error(ErrorCode::Unspecified as i32),
            },
            Err(code) => {
                self.writes.mark_unknown(principal, request_id);
                BodyV2::Error(code as i32)
            }
        }
    }

    pub fn finish_v2_ctrl(
        &self,
        conn: &mut ConnectionState,
        request_id: u64,
        command: &CommandV2,
        body: BodyV2,
    ) -> BodyV2 {
        let digest = command_v2_digest(command);
        conn.record_v2_ctrl(request_id, digest, body.clone());
        body
    }

    /// Validate caller authorization, request-id validity, and replay bounds for async C7 v2 commands.
    pub fn authorize_v2_command(
        &self,
        conn: &mut ConnectionState,
        principal: [u8; 32],
        request_id: u64,
    ) -> Result<(), ErrorCode> {
        if request_id == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        self.backend.authorize_user(principal)?;
        if conn.reads.contains_key(&request_id)
            || conn.acks.contains_key(&request_id)
            || conn.ctrl_cache.contains_key(&request_id)
            || conn.v2_ctrl_cache.contains_key(&request_id)
            || conn.v3_ctrl_cache.contains_key(&request_id)
            || self.writes.contains_key(principal, request_id)
            || request_id <= conn.max_evicted_watermark()
        {
            return Err(ErrorCode::Replay);
        }
        Ok(())
    }

    pub fn begin_v3_write(
        &mut self,
        conn: &ConnectionState,
        principal: [u8; 32],
        session: SessionId,
        request_id: u64,
        command: &CommandV3,
    ) -> Result<Option<BodyV3>, ErrorCode> {
        if request_id == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        self.backend.authorize_user(principal)?;
        if conn.seen_in_any_non_write(request_id) {
            return Err(ErrorCode::Replay);
        }
        if !self.writes.contains_key(principal, request_id)
            && request_id <= conn.max_evicted_watermark()
        {
            return Err(ErrorCode::Replay);
        }
        let digest = command_v3_digest(command);
        match self.writes.begin_or_replay_outcome(
            principal,
            session,
            request_id,
            digest,
            conn.generation,
        )? {
            None => Ok(None),
            Some((CachedWriteOutcome::RoomCode { live_code }, same_context)) => match live_code {
                Some(code) if same_context => Ok(Some(BodyV3::RoomCode(code))),
                _ => Ok(Some(BodyV3::Error(ErrorCode::Expired as i32))),
            },
            Some((CachedWriteOutcome::Error(code), _)) => Ok(Some(BodyV3::Error(code as i32))),
            Some(_) => Ok(Some(BodyV3::Error(ErrorCode::Unspecified as i32))),
        }
    }

    pub fn finish_v3_write(
        &mut self,
        principal: [u8; 32],
        request_id: u64,
        outcome: CachedWriteOutcome,
    ) -> BodyV3 {
        match self.writes.finish(principal, request_id, outcome.clone()) {
            Ok(_) => match outcome {
                CachedWriteOutcome::RoomCode {
                    live_code: Some(code),
                } => BodyV3::RoomCode(code),
                CachedWriteOutcome::RoomCode { live_code: None } => {
                    BodyV3::Error(ErrorCode::Expired as i32)
                }
                CachedWriteOutcome::Error(code) => BodyV3::Error(code as i32),
                _ => BodyV3::Error(ErrorCode::Unspecified as i32),
            },
            Err(code) => {
                self.writes.mark_unknown(principal, request_id);
                BodyV3::Error(code as i32)
            }
        }
    }

    pub fn begin_v3_ctrl(
        &self,
        conn: &ConnectionState,
        principal: [u8; 32],
        request_id: u64,
        command: &CommandV3,
    ) -> Result<Option<BodyV3>, ErrorCode> {
        if request_id == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        self.backend.authorize_user(principal)?;
        if conn.reads.contains_key(&request_id)
            || conn.acks.contains_key(&request_id)
            || conn.ctrl_cache.contains_key(&request_id)
            || conn.v2_ctrl_cache.contains_key(&request_id)
            || self.writes.contains_key(principal, request_id)
        {
            return Err(ErrorCode::Replay);
        }
        let digest = command_v3_digest(command);
        if let Some((prior_digest, prior_body)) = conn.v3_ctrl_cache.get(&request_id) {
            return if *prior_digest == digest {
                Ok(Some(prior_body.clone()))
            } else {
                Err(ErrorCode::Replay)
            };
        }
        if request_id <= conn.max_evicted_watermark() {
            return Err(ErrorCode::Replay);
        }
        Ok(None)
    }

    pub fn finish_v3_ctrl(
        &self,
        conn: &mut ConnectionState,
        request_id: u64,
        command: &CommandV3,
        body: BodyV3,
    ) -> BodyV3 {
        let digest = command_v3_digest(command);
        conn.record_v3_ctrl(request_id, digest, body.clone());
        body
    }

    pub fn dispatch_v3(
        &mut self,
        conn: &mut ConnectionState,
        principal: [u8; 32],
        request_id: u64,
        command: CommandV3,
    ) -> BodyV3 {
        self.dispatch_v3_with_session(
            conn,
            principal,
            SessionId([0; 16]),
            request_id,
            command,
            Instant::now(),
        )
    }

    pub fn dispatch_v3_with_session(
        &mut self,
        conn: &mut ConnectionState,
        principal: [u8; 32],
        _session: SessionId,
        request_id: u64,
        command: CommandV3,
        _now: Instant,
    ) -> BodyV3 {
        if request_id == 0 {
            return BodyV3::Error(ErrorCode::InvalidFrame as i32);
        }
        if let Err(code) = self.backend.authorize_user(principal) {
            return BodyV3::Error(code as i32);
        }
        let needs_files = matches!(
            command,
            CommandV3::IssueFolderGrant(_)
                | CommandV3::SendFolder(_)
                | CommandV3::AcceptFolder(_)
                | CommandV3::DeclineFolder(_)
                | CommandV3::CancelFolder(_)
        );
        if needs_files {
            if !self.capabilities.files {
                return BodyV3::Error(ErrorCode::Forbidden as i32);
            }
        } else if !self.capabilities.snapshot {
            return BodyV3::Error(ErrorCode::Forbidden as i32);
        }
        if conn.reads.contains_key(&request_id)
            || conn.acks.contains_key(&request_id)
            || conn.ctrl_cache.contains_key(&request_id)
            || conn.v2_ctrl_cache.contains_key(&request_id)
            || self.writes.contains_key(principal, request_id)
        {
            return BodyV3::Error(ErrorCode::Replay as i32);
        }
        let digest = command_v3_digest(&command);
        if let Some((prior_digest, prior_body)) = conn.v3_ctrl_cache.get(&request_id) {
            return if *prior_digest == digest {
                prior_body.clone()
            } else {
                BodyV3::Error(ErrorCode::Replay as i32)
            };
        }
        if request_id <= conn.max_evicted_watermark() {
            return BodyV3::Error(ErrorCode::Replay as i32);
        }
        let body = match command {
            CommandV3::GetMetricsSnapshot(()) => {
                BodyV3::MetricsSnapshot(Box::new(self.backend.metrics_snapshot()))
            }
            CommandV3::GetIdentityInfoV3(()) => {
                let mut info = self.identity_info_v3.clone();
                info.lan_discovery_enabled = self.backend.lan_discovery_enabled();
                self.backend.apply_runtime_v3_status(&mut info);
                BodyV3::IdentityInfoV3(info)
            }
            CommandV3::ListFolders(()) => BodyV3::FolderList(FolderList {
                folders: Vec::new(),
            }),
            CommandV3::IssueFolderGrant(_)
            | CommandV3::SendFolder(_)
            | CommandV3::AcceptFolder(_)
            | CommandV3::DeclineFolder(_)
            | CommandV3::CancelFolder(_) => BodyV3::Error(ErrorCode::Forbidden as i32),
            CommandV3::CreateRoomV3(_)
            | CommandV3::SetPeerFileGrantV3(_)
            | CommandV3::SetLanDiscovery(_)
            | CommandV3::SetAppRoutePolicyV3(_)
            | CommandV3::SetExitServiceV3(_)
            | CommandV3::SetLanDiscoveryV3(_)
            | CommandV3::SetPeerNetworkAclV3(_) => {
                BodyV3::Error(ErrorCode::UnsupportedVersion as i32)
            }
        };
        conn.record_v3_ctrl(request_id, digest, body.clone());
        body
    }

    pub fn dispatch_v2(
        &mut self,
        conn: &mut ConnectionState,
        principal: [u8; 32],
        session: SessionId,
        request_id: u64,
        command: CommandV2,
        now: Instant,
    ) -> BodyV2 {
        if request_id == 0 {
            return BodyV2::Error(ErrorCode::InvalidFrame as i32);
        }
        if let Err(code) = self.backend.authorize_user(principal) {
            return BodyV2::Error(code as i32);
        }
        match command {
            CommandV2::SetPolicyCas(cas) => {
                let Some(next) = cas.policy else {
                    return BodyV2::Error(ErrorCode::InvalidFrame as i32);
                };
                match self.set_policy_cas(
                    conn,
                    principal,
                    session,
                    request_id,
                    cas.expected_revision,
                    next.clone(),
                ) {
                    // `next` is digest-bound in `WriteDedupeTable`, so replays return the
                    // original `(revision, preferred, effective)` tuple without tearing.
                    Ok((revision, effective)) => BodyV2::PolicyState(PolicyState {
                        revision,
                        preferred: Some(next),
                        effective: Some(effective),
                    }),
                    Err(code) => BodyV2::Error(code as i32),
                }
            }
            ctrl_cmd => {
                if conn.reads.contains_key(&request_id)
                    || conn.acks.contains_key(&request_id)
                    || conn.ctrl_cache.contains_key(&request_id)
                    || conn.v3_ctrl_cache.contains_key(&request_id)
                    || self.writes.contains_key(principal, request_id)
                {
                    return BodyV2::Error(ErrorCode::Replay as i32);
                }
                let digest = command_v2_digest(&ctrl_cmd);
                if let Some((prior_digest, prior_body)) = conn.v2_ctrl_cache.get(&request_id) {
                    return if *prior_digest == digest {
                        prior_body.clone()
                    } else {
                        BodyV2::Error(ErrorCode::Replay as i32)
                    };
                }
                if request_id <= conn.max_evicted_watermark() {
                    return BodyV2::Error(ErrorCode::Replay as i32);
                }
                let body = match ctrl_cmd {
                    CommandV2::GetPolicyState(()) => {
                        if !self.capabilities.snapshot {
                            BodyV2::Error(ErrorCode::Forbidden as i32)
                        } else {
                            BodyV2::PolicyState(PolicyState {
                                revision: self.policy_store.revision(),
                                preferred: Some(self.preferred_policy.clone()),
                                effective: Some(self.effective_policy()),
                            })
                        }
                    }
                    CommandV2::GetVersionInfo(()) => BodyV2::VersionInfo(VersionInfo {
                        component: Component::Client.as_str().to_owned(),
                        component_version: env!("CARGO_PKG_VERSION").to_owned(),
                        ipc_min: CLIENT_IPC_RANGE.min,
                        ipc_max: CLIENT_IPC_RANGE.max,
                        control_api_min: CONTROL_API_RANGE.min,
                        control_api_max: CONTROL_API_RANGE.max,
                        update_available: self.available_update.clone(),
                    }),
                    CommandV2::GetIdentityInfo(()) => {
                        BodyV2::IdentityInfo(self.identity_info.clone())
                    }
                    CommandV2::RedeemDiagnostics(token) => {
                        if !self.capabilities.diagnostics {
                            BodyV2::Error(ErrorCode::Forbidden as i32)
                        } else if let Ok(tok) = <[u8; GRANT_TOKEN_LEN]>::try_from(token.as_ref()) {
                            match self.grants.consume(
                                &tok,
                                principal,
                                session,
                                FileGrantPurpose::DiagnosticsExport,
                                now,
                            ) {
                                Ok(grant) => {
                                    let read_res = fs::symlink_metadata(&grant.path)
                                        .map_err(|_| ErrorCode::NotFound)
                                        .and_then(|meta| {
                                            if meta.file_type().is_symlink() || !meta.is_file() {
                                                return Err(ErrorCode::Forbidden);
                                            }
                                            let mut buf = Vec::new();
                                            File::open(&grant.path)
                                                .and_then(|f| {
                                                    f.take((MAX_DIAGNOSTICS_TEXT_LEN + 1) as u64)
                                                        .read_to_end(&mut buf)
                                                })
                                                .map_err(|_| ErrorCode::Unspecified)?;
                                            if buf.len() > MAX_DIAGNOSTICS_TEXT_LEN {
                                                return Err(ErrorCode::InvalidLength);
                                            }
                                            String::from_utf8(buf)
                                                .map_err(|_| ErrorCode::InvalidFrame)
                                        });
                                    match read_res {
                                        Ok(text) => BodyV2::DiagnosticsText(text),
                                        Err(code) => BodyV2::Error(code as i32),
                                    }
                                }
                                Err(code) => BodyV2::Error(code as i32),
                            }
                        } else {
                            BodyV2::Error(ErrorCode::InvalidFrame as i32)
                        }
                    }
                    CommandV2::QueryOperation(target_id) => {
                        match self.query_operation(principal, target_id) {
                            Ok(OperationQueryResult::NotFound) => {
                                BodyV2::OperationStatus(OperationStatus {
                                    state: OpState::NotFound as i32,
                                    stable_id: None,
                                    error_code: None,
                                })
                            }
                            Ok(OperationQueryResult::Pending) => {
                                BodyV2::OperationStatus(OperationStatus {
                                    state: OpState::Pending as i32,
                                    stable_id: None,
                                    error_code: None,
                                })
                            }
                            Ok(OperationQueryResult::Unknown) => {
                                BodyV2::OperationStatus(OperationStatus {
                                    state: OpState::Unknown as i32,
                                    stable_id: None,
                                    error_code: None,
                                })
                            }
                            Ok(OperationQueryResult::Completed { stable_id, error }) => {
                                BodyV2::OperationStatus(OperationStatus {
                                    state: OpState::Completed as i32,
                                    stable_id,
                                    error_code: error.map(|c| c as i32),
                                })
                            }
                            Err(code) => BodyV2::Error(code as i32),
                        }
                    }
                    CommandV2::AllocateRequestRange(count) => {
                        let any_write = self.capabilities.rooms
                            || self.capabilities.files
                            || self.capabilities.policy_cas
                            || self.capabilities.repair
                            || self.capabilities.diagnostics;
                        if !any_write {
                            BodyV2::Error(ErrorCode::Forbidden as i32)
                        } else {
                            let client_id = format!("gen:{}", conn.generation);
                            match self.range_allocator.allocate_avoiding(
                                client_id,
                                u64::from(count),
                                |start, end| self.writes.max_key_in_range(principal, start, end),
                            ) {
                                Ok(r) => BodyV2::RequestRange(RequestRange {
                                    start: r.start,
                                    end_inclusive: r.end_inclusive,
                                }),
                                Err(code) => BodyV2::Error(code as i32),
                            }
                        }
                    }
                    CommandV2::IssueFileGrant(req) => {
                        if !self.capabilities.files {
                            BodyV2::Error(ErrorCode::Forbidden as i32)
                        } else {
                            let path = PathBuf::from(&req.path);
                            let purpose = match GrantPurpose::try_from(req.purpose) {
                                Ok(GrantPurpose::SendSource) => Ok(FileGrantPurpose::SendSource),
                                Ok(GrantPurpose::ReceiveDestination) => {
                                    Ok(FileGrantPurpose::ReceiveDestination)
                                }
                                Ok(GrantPurpose::Unspecified) | Err(_) => {
                                    Err(ErrorCode::InvalidFrame)
                                }
                            };
                            if !path.is_absolute()
                                || path
                                    .components()
                                    .any(|c| matches!(c, std::path::Component::ParentDir))
                            {
                                let err = BodyV2::Error(ErrorCode::InvalidFrame as i32);
                                conn.record_v2_ctrl(request_id, digest, err.clone());
                                return err;
                            }
                            let res = purpose.and_then(|p| {
                                match self.grants.issue(
                                    principal,
                                    session,
                                    p,
                                    path.clone(),
                                    Duration::from_secs(60),
                                    now,
                                ) {
                                    Ok(issued) => Ok(issued),
                                    Err(ErrorCode::Forbidden)
                                        if p == FileGrantPurpose::ReceiveDestination
                                            && std::fs::symlink_metadata(&path).is_ok()
                                            && self
                                                .backend
                                                .can_confirm_published_receipt(principal, &path) =>
                                    {
                                        self.grants.issue_receive_receipt_confirm(
                                            principal,
                                            session,
                                            path,
                                            Duration::from_secs(60),
                                            now,
                                        )
                                    }
                                    Err(err) => Err(err),
                                }
                            });
                            match res {
                                Ok(issued) => {
                                    // Never cache secret single-use tokens in memory for replay.
                                    conn.record_v2_ctrl(
                                        request_id,
                                        digest,
                                        BodyV2::Error(ErrorCode::Replay as i32),
                                    );
                                    return BodyV2::FileGrant(Bytes::copy_from_slice(
                                        &issued.token,
                                    ));
                                }
                                Err(code) => BodyV2::Error(code as i32),
                            }
                        }
                    }
                    CommandV2::SetPeerFileGrant(_)
                    | CommandV2::RedeemPasskey(_)
                    | CommandV2::PingPeer(_)
                    | CommandV2::GetNetStatus(())
                    | CommandV2::RotateRoomCode(())
                    | CommandV2::KickMember(_)
                    | CommandV2::DeleteRoom(())
                    | CommandV2::SetAppRoutes(_) => BodyV2::Error(ErrorCode::NotFound as i32),
                    CommandV2::SetPolicyCas(_) => unreachable!(),
                };
                conn.record_v2_ctrl(request_id, digest, body.clone());
                body
            }
        }
    }

    pub fn dispatch(
        &mut self,
        conn: &mut ConnectionState,
        principal: [u8; 32],
        session: SessionId,
        request_id: u64,
        command: Command,
        now: Instant,
    ) -> Body {
        if request_id == 0 {
            return Body::Error(ErrorCode::InvalidFrame as i32);
        }
        if let Err(code) = self.backend.authorize_user(principal) {
            return Body::Error(code as i32);
        }

        match command {
            Command::GetSnapshot(()) => {
                if !self.capabilities.snapshot {
                    return Body::Error(ErrorCode::Forbidden as i32);
                }
                if self.writes.contains_key(principal, request_id) {
                    return Body::Error(ErrorCode::Replay as i32);
                }
                match conn.lookup_or_record_read(request_id, || self.backend.snapshot()) {
                    Ok(snap) => Body::Snapshot(snap),
                    Err(code) => Body::Error(code as i32),
                }
            }
            Command::SubscribeTelemetry(hz) => {
                if !self.capabilities.telemetry {
                    return Body::Error(ErrorCode::Forbidden as i32);
                }
                if !matches!(hz, 1 | 2) {
                    return Body::Error(ErrorCode::InvalidFrame as i32);
                }
                if conn.reads.contains_key(&request_id)
                    || conn.acks.contains_key(&request_id)
                    || conn.v2_ctrl_cache.contains_key(&request_id)
                    || conn.v3_ctrl_cache.contains_key(&request_id)
                    || self.writes.contains_key(principal, request_id)
                {
                    return Body::Error(ErrorCode::Replay as i32);
                }
                let digest = command_digest(&Command::SubscribeTelemetry(hz));
                if let Some((prior_digest, prior_body)) = conn.ctrl_cache.get(&request_id) {
                    return if *prior_digest == digest {
                        prior_body.clone()
                    } else {
                        Body::Error(ErrorCode::Replay as i32)
                    };
                }
                if request_id <= conn.max_evicted_watermark() {
                    return Body::Error(ErrorCode::Replay as i32);
                }
                let body = if conn.sub_request_id.is_some() {
                    Body::Error(ErrorCode::Busy as i32)
                } else {
                    conn.sub_request_id = Some(request_id);
                    conn.sub_hz = hz;
                    Body::Success(())
                };
                conn.record_ctrl(request_id, digest, body.clone());
                body
            }
            Command::AckTelemetry(seq) => {
                if !self.capabilities.telemetry {
                    return Body::Error(ErrorCode::Forbidden as i32);
                }
                if seq == 0 {
                    return Body::Error(ErrorCode::InvalidFrame as i32);
                }
                if conn.reads.contains_key(&request_id)
                    || conn.v2_ctrl_cache.contains_key(&request_id)
                    || conn.v3_ctrl_cache.contains_key(&request_id)
                    || self.writes.contains_key(principal, request_id)
                {
                    return Body::Error(ErrorCode::Replay as i32);
                }
                if let Some(&prior_seq) = conn.acks.get(&request_id) {
                    return if prior_seq == seq {
                        Body::Success(())
                    } else {
                        Body::Error(ErrorCode::Replay as i32)
                    };
                }
                let digest = command_digest(&Command::AckTelemetry(seq));
                if let Some((prior_digest, prior_body)) = conn.ctrl_cache.get(&request_id) {
                    return if *prior_digest == digest {
                        prior_body.clone()
                    } else {
                        Body::Error(ErrorCode::Replay as i32)
                    };
                }
                if request_id <= conn.max_evicted_watermark() {
                    return Body::Error(ErrorCode::Replay as i32);
                }
                match &conn.unacked {
                    Some((expected_seq, _)) if *expected_seq == seq => {
                        conn.unacked = None;
                        conn.record_ack(request_id, seq);
                        Body::Success(())
                    }
                    _ => {
                        let body = Body::Error(ErrorCode::InvalidFrame as i32);
                        conn.record_ctrl(request_id, digest, body.clone());
                        body
                    }
                }
            }
            Command::UnsubscribeTelemetry(()) => {
                if !self.capabilities.telemetry {
                    return Body::Error(ErrorCode::Forbidden as i32);
                }
                if conn.reads.contains_key(&request_id)
                    || conn.acks.contains_key(&request_id)
                    || conn.v2_ctrl_cache.contains_key(&request_id)
                    || conn.v3_ctrl_cache.contains_key(&request_id)
                    || self.writes.contains_key(principal, request_id)
                {
                    return Body::Error(ErrorCode::Replay as i32);
                }
                let digest = command_digest(&Command::UnsubscribeTelemetry(()));
                if let Some((prior_digest, prior_body)) = conn.ctrl_cache.get(&request_id) {
                    return if *prior_digest == digest {
                        prior_body.clone()
                    } else {
                        Body::Error(ErrorCode::Replay as i32)
                    };
                }
                if request_id <= conn.max_evicted_watermark() {
                    return Body::Error(ErrorCode::Replay as i32);
                }
                conn.unsubscribe();
                let body = Body::Success(());
                conn.record_ctrl(request_id, digest, body.clone());
                body
            }
            // Plain v1 SetPolicy lacks a revision field; refuse silent last-writer-wins writes
            // and record the ID in ctrl_cache so it cannot be reused for another command.
            Command::SetPolicy(policy) => {
                if conn.reads.contains_key(&request_id)
                    || conn.acks.contains_key(&request_id)
                    || conn.v2_ctrl_cache.contains_key(&request_id)
                    || conn.v3_ctrl_cache.contains_key(&request_id)
                    || self.writes.contains_key(principal, request_id)
                {
                    return Body::Error(ErrorCode::Replay as i32);
                }
                let digest = command_digest(&Command::SetPolicy(policy));
                if let Some((prior_digest, prior_body)) = conn.ctrl_cache.get(&request_id) {
                    return if *prior_digest == digest {
                        prior_body.clone()
                    } else {
                        Body::Error(ErrorCode::Replay as i32)
                    };
                }
                if request_id <= conn.max_evicted_watermark() {
                    return Body::Error(ErrorCode::Replay as i32);
                }
                let body = Body::Error(ErrorCode::UnsupportedVersion as i32);
                conn.record_ctrl(request_id, digest, body.clone());
                body
            }
            write_cmd => {
                if conn.seen_in_any_non_write(request_id) {
                    return Body::Error(ErrorCode::Replay as i32);
                }
                if !self.writes.contains_key(principal, request_id)
                    && request_id <= conn.max_evicted_watermark()
                {
                    return Body::Error(ErrorCode::Replay as i32);
                }
                let allowed = match &write_cmd {
                    Command::CreateRoom(_) | Command::JoinRoom(_) | Command::LeaveRoom(()) => {
                        self.capabilities.rooms
                    }
                    Command::SendFile(_)
                    | Command::AcceptFile(_)
                    | Command::DeclineFile(_)
                    | Command::PauseTransfer(_)
                    | Command::ResumeTransfer(_)
                    | Command::CancelTransfer(_) => self.capabilities.files,
                    Command::RepairNetwork(()) => self.capabilities.repair,
                    Command::ExportDiagnostics(()) => self.capabilities.diagnostics,
                    _ => false,
                };
                if !allowed {
                    return Body::Error(ErrorCode::Forbidden as i32);
                }
                let digest = command_digest(&write_cmd);
                match self.writes.begin_or_replay_outcome(
                    principal,
                    session,
                    request_id,
                    digest,
                    conn.generation,
                ) {
                    Ok(Some((
                        CachedWriteOutcome::DiagnosticsIssued { grant_token, .. },
                        same_ctx,
                    ))) => {
                        if let Some(tok) = grant_token
                            && same_ctx
                            && self.grants.is_live(
                                &tok,
                                principal,
                                session,
                                FileGrantPurpose::DiagnosticsExport,
                                now,
                            )
                        {
                            return Body::DiagnosticsGrant(bytes::Bytes::copy_from_slice(&tok));
                        }
                        return Body::Error(ErrorCode::Expired as i32);
                    }
                    Ok(Some((outcome, same_ctx))) => return outcome.to_body(same_ctx),
                    Ok(None) => {}
                    Err(code) => return Body::Error(code as i32),
                }
                let outcome = self.execute_write(principal, session, write_cmd, now);
                match self.writes.finish(principal, request_id, outcome) {
                    Ok(body) => body,
                    Err(code) => {
                        self.writes.mark_unknown(principal, request_id);
                        Body::Error(code as i32)
                    }
                }
            }
        }
    }

    fn execute_write(
        &mut self,
        principal: [u8; 32],
        session: SessionId,
        cmd: Command,
        now: Instant,
    ) -> CachedWriteOutcome {
        match cmd {
            Command::CreateRoom(name) => match self.backend.create_room(&name) {
                Ok(code) if valid_room_code(&code) => CachedWriteOutcome::RoomCode {
                    live_code: Some(code),
                },
                Ok(_) => CachedWriteOutcome::Error(ErrorCode::InvalidFrame),
                Err(err) => CachedWriteOutcome::Error(err),
            },
            Command::JoinRoom(code) => match self.backend.join_room(&code) {
                Ok(()) => CachedWriteOutcome::Success,
                Err(err) => CachedWriteOutcome::Error(err),
            },
            Command::LeaveRoom(()) => match self.backend.leave_room() {
                Ok(()) => CachedWriteOutcome::Success,
                Err(err) => CachedWriteOutcome::Error(err),
            },
            Command::SendFile(req) => {
                let Ok(peer_id): Result<[u8; 32], _> = req.peer_id.as_ref().try_into() else {
                    return CachedWriteOutcome::Error(ErrorCode::InvalidFrame);
                };
                let Ok(token): Result<[u8; GRANT_TOKEN_LEN], _> =
                    req.source_grant.as_ref().try_into()
                else {
                    return CachedWriteOutcome::Error(ErrorCode::InvalidFrame);
                };
                if let Err(err) = self.backend.can_send_file(peer_id) {
                    return CachedWriteOutcome::Error(err);
                }
                let grant = match self.grants.consume(
                    &token,
                    principal,
                    session,
                    FileGrantPurpose::SendSource,
                    now,
                ) {
                    Ok(g) => g,
                    Err(err) => return CachedWriteOutcome::Error(err),
                };
                match self.backend.send_file(peer_id, grant) {
                    Ok(id) if id != 0 => CachedWriteOutcome::TransferId(id),
                    Ok(_) => CachedWriteOutcome::Error(ErrorCode::Unspecified),
                    Err(err) => CachedWriteOutcome::Error(err),
                }
            }
            Command::AcceptFile(req) => {
                let Ok(token): Result<[u8; GRANT_TOKEN_LEN], _> =
                    req.destination_grant.as_ref().try_into()
                else {
                    return CachedWriteOutcome::Error(ErrorCode::InvalidFrame);
                };
                if let Err(err) = self.backend.can_accept_file(req.transfer_id) {
                    return CachedWriteOutcome::Error(err);
                }
                let grant = match self.grants.consume(
                    &token,
                    principal,
                    session,
                    FileGrantPurpose::ReceiveDestination,
                    now,
                ) {
                    Ok(g) => g,
                    Err(err) => return CachedWriteOutcome::Error(err),
                };
                match self.backend.accept_file(req.transfer_id, grant) {
                    Ok(()) => CachedWriteOutcome::Success,
                    Err(err) => CachedWriteOutcome::Error(err),
                }
            }
            Command::DeclineFile(id) => match self.backend.decline_file(id) {
                Ok(()) => CachedWriteOutcome::Success,
                Err(err) => CachedWriteOutcome::Error(err),
            },
            Command::PauseTransfer(id) => match self.backend.pause_transfer(id) {
                Ok(()) => CachedWriteOutcome::Success,
                Err(err) => CachedWriteOutcome::Error(err),
            },
            Command::ResumeTransfer(id) => match self.backend.resume_transfer(id) {
                Ok(()) => CachedWriteOutcome::Success,
                Err(err) => CachedWriteOutcome::Error(err),
            },
            Command::CancelTransfer(id) => match self.backend.cancel_transfer(id) {
                Ok(()) => CachedWriteOutcome::Success,
                Err(err) => CachedWriteOutcome::Error(err),
            },
            Command::RepairNetwork(()) => match self.backend.repair_network() {
                Ok(()) => CachedWriteOutcome::Success,
                Err(err) => CachedWriteOutcome::Error(err),
            },
            Command::ExportDiagnostics(()) => {
                let (dest_path, bytes) = match self
                    .backend
                    .export_diagnostics(self.policy_store.revision())
                {
                    Ok(out) => out,
                    Err(err) => return CachedWriteOutcome::Error(err),
                };
                let Some(parent) = dest_path.parent() else {
                    return CachedWriteOutcome::Error(ErrorCode::InvalidFrame);
                };
                let Some(fname) = dest_path.file_name().and_then(|n| n.to_str()) else {
                    return CachedWriteOutcome::Error(ErrorCode::InvalidFrame);
                };
                match dest_path.try_exists() {
                    Ok(false) => {}
                    _ => return CachedWriteOutcome::Error(ErrorCode::Forbidden),
                }
                // Write artifact durably FIRST, then issue grant bound to its FileIdentity.
                if atomic_write_verified(parent, fname, &bytes).is_err() {
                    return CachedWriteOutcome::Error(ErrorCode::Unspecified);
                }
                match self.grants.issue_existing_diagnostics(
                    principal,
                    session,
                    dest_path.clone(),
                    Duration::from_secs(300),
                    now,
                ) {
                    Ok(issued) => CachedWriteOutcome::DiagnosticsIssued {
                        stable_ref: diag_stable_ref(&issued.token),
                        grant_token: Some(issued.token),
                    },
                    Err(err) => {
                        let _ = fs::remove_file(&dest_path);
                        CachedWriteOutcome::Error(err)
                    }
                }
            }
            _ => CachedWriteOutcome::Error(ErrorCode::InvalidFrame),
        }
    }
}

/// Serve one authenticated persistent C7 connection with cancel-safe bounded framing and 1–2 Hz telemetry pushes.
pub async fn serve_c7_connection<S, B>(
    mut stream: S,
    service: Arc<Mutex<C7Service<B>>>,
    principal: [u8; 32],
    session: SessionId,
    generation: u64,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    B: C7Backend,
{
    let mut conn = ConnectionState::new(generation);
    let mut req_buf = BytesMut::with_capacity(1024);
    let mut partial_frame_deadline = None;
    let mut ticker = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(1),
        Duration::from_secs(1),
    );
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut current_hz = 0u32;

    loop {
        let subscribed = conn.subscription_hz();
        let next_tick = async {
            if subscribed.is_some() {
                ticker.tick().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            biased;
            req = read_c7_frame_buffered_with_deadline(
                &mut stream,
                &mut req_buf,
                &mut partial_frame_deadline,
                C7_IO_TIMEOUT,
            ) => {
                let incoming = match req? {
                    Some(frame) => frame,
                    None => return Ok(()),
                };
                let encoded = match incoming {
                    C7IncomingFrame::V1(req_id, cmd) => {
                        let body = {
                            let mut svc = service.lock().await;
                            svc.dispatch(&mut conn, principal, session, req_id, cmd, Instant::now())
                        };
                        encode_c7_response(req_id, body)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    }
                    C7IncomingFrame::V2(req_id, cmd) => {
                        let body = {
                            let mut svc = service.lock().await;
                            svc.dispatch_v2(&mut conn, principal, session, req_id, cmd, Instant::now())
                        };
                        encode_c7_v2_response(req_id, body)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    }
                    C7IncomingFrame::V3(req_id, cmd) => {
                        let body = {
                            let mut svc = service.lock().await;
                            svc.dispatch_v3_with_session(
                                &mut conn,
                                principal,
                                session,
                                req_id,
                                cmd,
                                Instant::now(),
                            )
                        };
                        encode_c7_v3_response(req_id, body)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    }
                };
                match conn.subscription_hz() {
                    Some(hz) if hz != current_hz => {
                        current_hz = hz;
                        let period = if hz == 2 {
                            Duration::from_millis(500)
                        } else {
                            Duration::from_secs(1)
                        };
                        ticker = tokio::time::interval_at(
                            tokio::time::Instant::now() + period,
                            period,
                        );
                        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    }
                    None => {
                        current_hz = 0;
                    }
                    Some(_) => {}
                }
                timeout(C7_IO_TIMEOUT, write_c7_frame(&mut stream, &encoded, MAX_RESPONSE_LEN))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "C7 response timeout"))??;
                if let Some((sub_id, push_body)) = conn.drain_pending_telemetry() {
                    let push = encode_c7_response(sub_id, push_body)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    timeout(C7_IO_TIMEOUT, write_c7_frame(&mut stream, &push, MAX_RESPONSE_LEN))
                        .await
                        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "C7 telemetry timeout"))??;
                }
            }
            _ = next_tick => {
                let snap = {
                    let mut svc = service.lock().await;
                    if svc.backend.authorize_user(principal).is_err() {
                        conn.unsubscribe();
                        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "caller revoked"));
                    }
                    svc.backend.snapshot()
                };
                if let Some((sub_id, push_body)) = conn.offer_telemetry(snap) {
                    let push = encode_c7_response(sub_id, push_body)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    timeout(C7_IO_TIMEOUT, write_c7_frame(&mut stream, &push, MAX_RESPONSE_LEN))
                        .await
                        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "C7 telemetry timeout"))??;
                }
            }
        }
    }
}
