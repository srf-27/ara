//! Bounded HTTP/1.1 & HTTPS (TLS 1.3) client for `ara-control` with persistent `DeviceKey`
//! (`0600` BLAKE3-verified `device-key.bin`), session token cache (`control-session.bin`),
//! strict Ed25519 `SnapshotVerifier` enforcement, and zero locks held across `.await`.
//!
//! Plaintext HTTP is permitted ONLY for loopback IP literals (`http://127.0.0.1:<port>` or
//! `http://[::1]:<port>`). Remote hosts require `https://` verified via WebPKI roots or a
//! pinned Ed25519 control authority certificate.

use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File},
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ara_identity::{
    DeviceKey, SnapshotVerifier, fill_secure_random, peer_id_from_certificate,
    verify_peer_signature,
};
use ara_proto::{
    ErrorCode, Message, PeerId,
    control::{NetworkSnapshot, SignedSnapshot},
    passkey::PasskeyToken,
    version::{CONTROL_API_RANGE, ProtocolRange},
};
use bytes::Bytes;
use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
    version::TLS13,
};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Notify,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use zeroize::Zeroize;

use crate::ipc::service::{atomic_write_verified, ensure_private_dir};

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const IO_TIMEOUT: Duration = Duration::from_secs(8);
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024 + 64 * 1024;
pub const MAX_CONTROL_URL_LEN: usize = 256;

const DEVICE_KEY_FILE_NAME: &str = "device-key.bin";
const DEVICE_KEY_MAGIC: &[u8; 4] = b"ADK1";
const DEVICE_KEY_FILE_LEN: usize = 4 + 32 + 32;

const CONTROL_SESSION_FILE_NAME: &str = "control-session.bin";
const CONTROL_SESSION_MAGIC: &[u8; 4] = b"ACS1";
const MAX_CONTROL_SESSION_FILE_LEN: usize = 4 + 2 + MAX_CONTROL_URL_LEN + 32 + 16 + 32;

const SNAPSHOT_FLOORS_FILE_NAME: &str = "snapshot-floors.bin";
const SNAPSHOT_FLOORS_MAGIC: &[u8; 4] = b"ASF1";
const MAX_SNAPSHOT_FLOORS: usize = 256;
const MAX_SNAPSHOT_FLOORS_FILE_LEN: usize = 4 + 4 + MAX_SNAPSHOT_FLOORS * (32 + 16 + 8) + 32;

const SNAPSHOT_FLOORS_ARCHIVE_FILE_NAME: &str = "snapshot-floors-archive.bin";
const SNAPSHOT_FLOORS_ARCHIVE_MAGIC: &[u8; 4] = b"AFA1";
const MAX_ARCHIVED_SNAPSHOT_FLOORS: usize = 65_536;
const MAX_ARCHIVED_SNAPSHOT_FLOORS_FILE_LEN: usize =
    4 + 4 + MAX_ARCHIVED_SNAPSHOT_FLOORS * (32 + 16 + 8) + 32;

const MAX_CONNECT_ADDRS: usize = 16;

const CONTROL_POP_DOMAIN: &[u8] = b"Ara-Control-Pop-v1\0";
const CONTROL_NETCHECK_DOMAIN: &[u8] = b"Ara-Control-Netcheck-v1\0";

fn unix_now_secs() -> Result<u64, ErrorCode> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| ErrorCode::Unspecified)
}

fn read_private_file_bounded(path: &Path, max_len: usize) -> Result<Option<Vec<u8>>, ErrorCode> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(ErrorCode::Unspecified),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(ErrorCode::Forbidden);
            }
            let mut buf = Vec::new();
            File::open(path)
                .and_then(|f| f.take((max_len + 1) as u64).read_to_end(&mut buf))
                .map_err(|_| ErrorCode::Unspecified)?;
            if buf.len() > max_len {
                return Err(ErrorCode::InvalidFrame);
            }
            Ok(Some(buf))
        }
    }
}

/// Validated endpoint for `ara-control`: `https://<host>[:<port>]` or loopback `http://`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlEndpoint {
    is_tls: bool,
    host: String,
    port: u16,
    base_path: String,
    addr: Option<SocketAddr>,
    host_header: String,
    canonical_url: String,
}

impl ControlEndpoint {
    pub fn parse(raw: &str) -> Result<Self, ErrorCode> {
        let p = ara_proto::passkey::parse_control_url(raw)?;
        Ok(Self {
            is_tls: p.is_tls,
            host: p.host,
            port: p.port,
            base_path: p.base_path,
            addr: p.addr,
            host_header: p.host_header,
            canonical_url: p.canonical_url,
        })
    }

    pub fn is_tls(&self) -> bool {
        self.is_tls
    }

    pub fn is_loopback(&self) -> bool {
        self.addr.is_some_and(|a| a.ip().is_loopback())
            || self.host.eq_ignore_ascii_case("localhost")
    }

    pub fn addr(&self) -> Option<SocketAddr> {
        self.addr
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn canonical_url(&self) -> &str {
        &self.canonical_url
    }
}

pub fn parse_enrollment_input(
    raw: &str,
    url: Option<&str>,
    pin: Option<&str>,
) -> Result<PasskeyToken, ErrorCode> {
    if raw
        .trim()
        .starts_with(ara_proto::passkey::CREDENTIAL_PREFIX)
    {
        let authority = PeerId(parse_hex_fixed(pin.ok_or(ErrorCode::Unauthenticated)?)?);
        PasskeyToken::from_credential(raw, url.ok_or(ErrorCode::InvalidFrame)?, authority)
    } else {
        ara_proto::passkey::parse_passkey_input(raw)
    }
}

pub fn parse_hex_fixed<const N: usize>(input: &str) -> Result<[u8; N], ErrorCode> {
    let bytes = hex::decode(input.trim()).map_err(|_| ErrorCode::InvalidFrame)?;
    bytes.try_into().map_err(|_| ErrorCode::InvalidLength)
}

/// Load or create the persistent private `0600` Ed25519 `DeviceKey` (`device-key.bin`).
pub fn open_or_create_device_key(state_dir: &Path) -> Result<DeviceKey, ErrorCode> {
    ensure_private_dir(state_dir)?;
    let path = state_dir.join(DEVICE_KEY_FILE_NAME);
    if let Some(bytes) = read_private_file_bounded(&path, DEVICE_KEY_FILE_LEN)? {
        if bytes.len() != DEVICE_KEY_FILE_LEN || &bytes[..4] != DEVICE_KEY_MAGIC {
            return Err(ErrorCode::InvalidFrame);
        }
        let expected = blake3::hash(&bytes[..36]);
        if expected.as_bytes() != &bytes[36..68] {
            return Err(ErrorCode::Crypto);
        }
        let seed: [u8; 32] = bytes[4..36]
            .try_into()
            .map_err(|_| ErrorCode::InvalidFrame)?;
        return Ok(DeviceKey::from_seed(&seed));
    }
    let mut seed = [0u8; 32];
    fill_secure_random(&mut seed)?;
    let mut buf = Vec::with_capacity(DEVICE_KEY_FILE_LEN);
    buf.extend_from_slice(DEVICE_KEY_MAGIC);
    buf.extend_from_slice(&seed);
    let hash = blake3::hash(&buf);
    buf.extend_from_slice(hash.as_bytes());
    atomic_write_verified(state_dir, DEVICE_KEY_FILE_NAME, &buf)?;
    let key = DeviceKey::from_seed(&seed);
    seed.zeroize();
    buf.zeroize();
    Ok(key)
}

#[derive(Clone)]
struct CachedControlSession {
    url: String,
    authority: PeerId,
    auth_token: [u8; 16],
}

impl Drop for CachedControlSession {
    fn drop(&mut self) {
        self.auth_token.zeroize();
    }
}

type FloorKey = ([u8; 32], [u8; 16]);

fn decode_floor_file(
    path: &Path,
    magic: &[u8; 4],
    max_entries: usize,
    max_file_len: usize,
) -> Result<BTreeMap<FloorKey, u64>, ErrorCode> {
    let mut map = BTreeMap::new();
    if let Some(bytes) = read_private_file_bounded(path, max_file_len)? {
        if bytes.len() < 4 + 4 + 32 || &bytes[..4] != magic {
            return Err(ErrorCode::InvalidFrame);
        }
        let body_end = bytes.len() - 32;
        let expected = blake3::hash(&bytes[..body_end]);
        if expected.as_bytes() != &bytes[body_end..] {
            return Err(ErrorCode::Crypto);
        }
        let count = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        if count > max_entries || 8 + count * 56 != body_end {
            return Err(ErrorCode::InvalidFrame);
        }
        let mut off = 8;
        for _ in 0..count {
            let auth: [u8; 32] = bytes[off..off + 32]
                .try_into()
                .map_err(|_| ErrorCode::InvalidFrame)?;
            let nid: [u8; 16] = bytes[off + 32..off + 48]
                .try_into()
                .map_err(|_| ErrorCode::InvalidFrame)?;
            let ver = u64::from_be_bytes(
                bytes[off + 48..off + 56]
                    .try_into()
                    .map_err(|_| ErrorCode::InvalidFrame)?,
            );
            map.insert((auth, nid), ver);
            off += 56;
        }
    }
    Ok(map)
}

fn encode_floor_file(magic: &[u8; 4], map: &BTreeMap<FloorKey, u64>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8 + map.len() * 56 + 32);
    buf.extend_from_slice(magic);
    buf.extend_from_slice(&(map.len() as u32).to_be_bytes());
    for ((auth, nid), ver) in map {
        buf.extend_from_slice(auth);
        buf.extend_from_slice(nid);
        buf.extend_from_slice(&ver.to_be_bytes());
    }
    let hash = blake3::hash(&buf);
    buf.extend_from_slice(hash.as_bytes());
    buf
}

/// Durable anti-rollback floor map `(authority_peer_id, network_id) -> highest verified version`.
/// Two-tier hot (`ASF1`, <=256) + sealed archive (`AFA1`, <=65,536) preserves every floor
/// monotonically across rotations without ever evicting anti-rollback state.
struct SnapshotFloorStore {
    state_dir: PathBuf,
    hot: BTreeMap<FloorKey, u64>,
    archived: BTreeMap<FloorKey, u64>,
}

impl SnapshotFloorStore {
    fn load(state_dir: &Path) -> Result<Self, ErrorCode> {
        let archived = decode_floor_file(
            &state_dir.join(SNAPSHOT_FLOORS_ARCHIVE_FILE_NAME),
            SNAPSHOT_FLOORS_ARCHIVE_MAGIC,
            MAX_ARCHIVED_SNAPSHOT_FLOORS,
            MAX_ARCHIVED_SNAPSHOT_FLOORS_FILE_LEN,
        )?;
        let hot = decode_floor_file(
            &state_dir.join(SNAPSHOT_FLOORS_FILE_NAME),
            SNAPSHOT_FLOORS_MAGIC,
            MAX_SNAPSHOT_FLOORS,
            MAX_SNAPSHOT_FLOORS_FILE_LEN,
        )?;
        Ok(Self {
            state_dir: state_dir.to_path_buf(),
            hot,
            archived,
        })
    }

    fn get(&self, authority: PeerId, network_id: [u8; 16]) -> u64 {
        let key = (authority.0, network_id);
        self.hot
            .get(&key)
            .copied()
            .unwrap_or(0)
            .max(self.archived.get(&key).copied().unwrap_or(0))
    }

    fn advance(
        &mut self,
        authority: PeerId,
        network_id: [u8; 16],
        version: u64,
    ) -> Result<(), ErrorCode> {
        let key = (authority.0, network_id);
        if version <= self.get(authority, network_id) {
            return Ok(());
        }
        if self.hot.contains_key(&key) || self.hot.len() < MAX_SNAPSHOT_FLOORS {
            let mut next_hot = self.hot.clone();
            next_hot.insert(key, version);
            let buf = encode_floor_file(SNAPSHOT_FLOORS_MAGIC, &next_hot);
            atomic_write_verified(&self.state_dir, SNAPSHOT_FLOORS_FILE_NAME, &buf)?;
            self.hot = next_hot;
            return Ok(());
        }
        // Hot file full: merge all hot floors into archive FIRST (crash-safe max on reload).
        let mut next_archived = self.archived.clone();
        for (&k, &v) in &self.hot {
            next_archived
                .entry(k)
                .and_modify(|cur| *cur = (*cur).max(v))
                .or_insert(v);
        }
        if !next_archived.contains_key(&key) && next_archived.len() >= MAX_ARCHIVED_SNAPSHOT_FLOORS
        {
            return Err(ErrorCode::Busy);
        }
        let archive_buf = encode_floor_file(SNAPSHOT_FLOORS_ARCHIVE_MAGIC, &next_archived);
        atomic_write_verified(
            &self.state_dir,
            SNAPSHOT_FLOORS_ARCHIVE_FILE_NAME,
            &archive_buf,
        )?;
        let mut next_hot = BTreeMap::new();
        next_hot.insert(key, version);
        let hot_buf = encode_floor_file(SNAPSHOT_FLOORS_MAGIC, &next_hot);
        atomic_write_verified(&self.state_dir, SNAPSHOT_FLOORS_FILE_NAME, &hot_buf)?;
        self.archived = next_archived;
        self.hot = next_hot;
        Ok(())
    }
}

fn load_control_session(state_dir: &Path) -> Result<Option<CachedControlSession>, ErrorCode> {
    let path = state_dir.join(CONTROL_SESSION_FILE_NAME);
    let Some(bytes) = read_private_file_bounded(&path, MAX_CONTROL_SESSION_FILE_LEN)? else {
        return Ok(None);
    };
    if bytes.len() < 4 + 2 + 32 + 16 + 32 || &bytes[..4] != CONTROL_SESSION_MAGIC {
        return Err(ErrorCode::InvalidFrame);
    }
    let body_end = bytes.len() - 32;
    let expected = blake3::hash(&bytes[..body_end]);
    if expected.as_bytes() != &bytes[body_end..] {
        return Err(ErrorCode::Crypto);
    }
    let url_len = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    if url_len == 0 || url_len > MAX_CONTROL_URL_LEN || 6 + url_len + 32 + 16 != body_end {
        return Err(ErrorCode::InvalidFrame);
    }
    let url = std::str::from_utf8(&bytes[6..6 + url_len])
        .map_err(|_| ErrorCode::InvalidFrame)?
        .to_owned();
    let auth_start = 6 + url_len;
    let authority = PeerId(
        bytes[auth_start..auth_start + 32]
            .try_into()
            .map_err(|_| ErrorCode::InvalidFrame)?,
    );
    let auth_token: [u8; 16] = bytes[auth_start + 32..auth_start + 48]
        .try_into()
        .map_err(|_| ErrorCode::InvalidFrame)?;
    Ok(Some(CachedControlSession {
        url,
        authority,
        auth_token,
    }))
}

fn save_control_session(state_dir: &Path, session: &CachedControlSession) -> Result<(), ErrorCode> {
    if session.url.is_empty() || session.url.len() > MAX_CONTROL_URL_LEN {
        return Err(ErrorCode::InvalidLength);
    }
    let mut buf = Vec::with_capacity(6 + session.url.len() + 32 + 16 + 32);
    buf.extend_from_slice(CONTROL_SESSION_MAGIC);
    buf.extend_from_slice(&(session.url.len() as u16).to_be_bytes());
    buf.extend_from_slice(session.url.as_bytes());
    buf.extend_from_slice(&session.authority.0);
    buf.extend_from_slice(&session.auth_token);
    let hash = blake3::hash(&buf);
    buf.extend_from_slice(hash.as_bytes());
    atomic_write_verified(state_dir, CONTROL_SESSION_FILE_NAME, &buf)
}

#[derive(Debug, Clone)]
struct HttpResponse {
    status: u16,
    body: Vec<u8>,
    idempotency_replayed: bool,
    next_cursor: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PoolRetryPolicy {
    SafeOrIdempotent,
    FreshNoRetry,
}

fn generate_idempotency_key() -> Result<String, ErrorCode> {
    let mut raw = [0u8; 16];
    fill_secure_random(&mut raw)?;
    Ok(hex::encode(raw))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn read_line_crlf_bounded(
    stream: &mut ControlStream,
    buf: &mut Vec<u8>,
    max_len: usize,
) -> Result<Vec<u8>, ErrorCode> {
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            if pos > max_len {
                return Err(ErrorCode::InvalidLength);
            }
            let line = buf.drain(..pos).collect();
            buf.drain(..2);
            return Ok(line);
        }
        if buf.len() > max_len + 1 {
            return Err(ErrorCode::InvalidLength);
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| ErrorCode::Unspecified)?;
        if n == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Incrementally decode an HTTP/1.1 `Transfer-Encoding: chunked` body (RFC 9112 §7.1),
/// consuming trailers through the terminating empty CRLF line so keep-alive stays synced.
async fn read_chunked_body_from_stream(
    stream: &mut ControlStream,
    buf: &mut Vec<u8>,
    max_decoded_len: usize,
) -> Result<Vec<u8>, ErrorCode> {
    const MAX_CHUNK_LINE_BYTES: usize = 1024;
    const MAX_TRAILER_BYTES: usize = 8192;
    const MAX_WIRE_OVERHEAD: usize = 64 * 1024;

    let mut out = Vec::new();
    let mut overhead = 0usize;
    let mut tmp = [0u8; 4096];

    loop {
        let line_bytes = read_line_crlf_bounded(stream, buf, MAX_CHUNK_LINE_BYTES).await?;
        overhead = overhead
            .checked_add(line_bytes.len() + 2)
            .ok_or(ErrorCode::InvalidLength)?;
        if overhead > MAX_WIRE_OVERHEAD {
            return Err(ErrorCode::InvalidLength);
        }
        let line = std::str::from_utf8(&line_bytes).map_err(|_| ErrorCode::InvalidFrame)?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ErrorCode::InvalidFrame);
        }
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| ErrorCode::InvalidFrame)?;
        if chunk_len == 0 {
            let mut trailer_bytes = 0usize;
            loop {
                let tline = read_line_crlf_bounded(stream, buf, MAX_TRAILER_BYTES).await?;
                if tline.is_empty() {
                    break;
                }
                trailer_bytes = trailer_bytes
                    .checked_add(tline.len() + 2)
                    .ok_or(ErrorCode::InvalidLength)?;
                if trailer_bytes > MAX_TRAILER_BYTES || !tline.contains(&b':') {
                    return Err(if trailer_bytes > MAX_TRAILER_BYTES {
                        ErrorCode::InvalidLength
                    } else {
                        ErrorCode::InvalidFrame
                    });
                }
            }
            if !buf.is_empty() {
                return Err(ErrorCode::InvalidFrame);
            }
            return Ok(out);
        }
        let next_total = out
            .len()
            .checked_add(chunk_len)
            .ok_or(ErrorCode::InvalidLength)?;
        if next_total > max_decoded_len {
            return Err(ErrorCode::InvalidLength);
        }
        let mut remaining = chunk_len;
        if !buf.is_empty() {
            let take = buf.len().min(remaining);
            out.extend_from_slice(&buf[..take]);
            buf.drain(..take);
            remaining -= take;
        }
        while remaining > 0 {
            let want = remaining.min(tmp.len());
            let n = stream
                .read(&mut tmp[..want])
                .await
                .map_err(|_| ErrorCode::Unspecified)?;
            if n == 0 {
                return Err(ErrorCode::InvalidFrame);
            }
            out.extend_from_slice(&tmp[..n]);
            remaining -= n;
        }
        while buf.len() < 2 {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|_| ErrorCode::Unspecified)?;
            if n == 0 {
                return Err(ErrorCode::InvalidFrame);
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[..2] != b"\r\n" {
            return Err(ErrorCode::InvalidFrame);
        }
        buf.drain(..2);
        overhead = overhead.checked_add(2).ok_or(ErrorCode::InvalidLength)?;
        if overhead > MAX_WIRE_OVERHEAD {
            return Err(ErrorCode::InvalidLength);
        }
    }
}

#[derive(Debug)]
struct ControlServerVerifier {
    webpki: Arc<WebPkiServerVerifier>,
    pinned_authority: Option<PeerId>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for ControlServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Some(expected) = self.pinned_authority
            && intermediates.is_empty()
            && peer_id_from_certificate(end_entity).ok() == Some(expected)
        {
            return Ok(ServerCertVerified::assertion());
        }
        self.webpki
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 disabled".to_owned()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if self.pinned_authority.is_some() && dss.scheme == SignatureScheme::ED25519 {
            return verify_tls13_signature(message, cert, dss, &self.algorithms);
        }
        self.webpki.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let mut schemes = self.webpki.supported_verify_schemes();
        if !schemes.contains(&SignatureScheme::ED25519) {
            schemes.push(SignatureScheme::ED25519);
        }
        schemes
    }
}

fn cached_tls_connector(pinned_authority: Option<PeerId>) -> Result<TlsConnector, ErrorCode> {
    if pinned_authority.is_none() {
        static WEBPKI_CONNECTOR: OnceLock<Result<TlsConnector, ErrorCode>> = OnceLock::new();
        return WEBPKI_CONNECTOR
            .get_or_init(|| build_tls_connector(None))
            .clone();
    }
    let pin = pinned_authority.expect("checked Some");
    static PINNED_CONNECTORS: OnceLock<Mutex<HashMap<PeerId, TlsConnector>>> = OnceLock::new();
    let cache = PINNED_CONNECTORS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(existing) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(&pin) {
        return Ok(existing.clone());
    }
    let built = build_tls_connector(Some(pin))?;
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= 32 {
        guard.clear();
    }
    guard.insert(pin, built.clone());
    Ok(built)
}

fn build_tls_connector(pinned_authority: Option<PeerId>) -> Result<TlsConnector, ErrorCode> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[expect(deprecated, reason = "workspace pins rustls to ring")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = if let Some(pin) = pinned_authority {
        let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|_| ErrorCode::Crypto)?;
        let verifier = Arc::new(ControlServerVerifier {
            webpki,
            pinned_authority: Some(pin),
            algorithms: provider.signature_verification_algorithms,
        });
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .map_err(|_| ErrorCode::Crypto)?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .map_err(|_| ErrorCode::Crypto)?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    Ok(TlsConnector::from(Arc::new(cfg)))
}

enum ControlStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl ControlStream {
    async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.write_all(data).await,
            Self::Tls(s) => s.write_all(data).await,
        }
    }

    async fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush().await,
            Self::Tls(s) => s.flush().await,
        }
    }

    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf).await,
            Self::Tls(s) => s.read(buf).await,
        }
    }
}

fn normalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

async fn connect_addrs_with_budget(
    raw_addrs: impl IntoIterator<Item = SocketAddr>,
    deadline: tokio::time::Instant,
    bind_if_index: u32,
) -> Result<(TcpStream, SocketAddr), ErrorCode> {
    let mut addrs: Vec<SocketAddr> = Vec::new();
    for a in raw_addrs {
        let norm = normalize_socket_addr(a);
        if !addrs.contains(&norm) {
            addrs.push(norm);
            if addrs.len() >= MAX_CONNECT_ADDRS {
                break;
            }
        }
    }
    if addrs.is_empty() {
        return Err(ErrorCode::NotFound);
    }
    let min_slice = Duration::from_millis(500);
    let mut saw_timeout = false;
    for (idx, target_addr) in addrs.iter().copied().enumerate() {
        let now = tokio::time::Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            saw_timeout = true;
            break;
        }
        let rem_addrs = addrs.len() - idx;
        let attempt_budget = if rem_addrs > 1 {
            remaining
                .checked_div(rem_addrs as u32)
                .unwrap_or(remaining)
                .max(min_slice)
                .min(remaining)
        } else {
            remaining
        };
        let attempt = timeout(attempt_budget, async {
            #[cfg(windows)]
            if bind_if_index > 0 && !target_addr.ip().is_loopback() {
                use std::os::windows::io::AsRawSocket;
                let sock = if target_addr.is_ipv6() {
                    tokio::net::TcpSocket::new_v6()?
                } else {
                    tokio::net::TcpSocket::new_v4()?
                };
                ara_platform::app_routing::windows_routes::bind_socket_to_interface(
                    sock.as_raw_socket(),
                    target_addr.is_ipv6(),
                    bind_if_index,
                )?;
                return sock.connect(target_addr).await;
            }
            let _ = bind_if_index;
            TcpStream::connect(target_addr).await
        })
        .await;
        match attempt {
            Ok(Ok(tcp)) => {
                let peer = normalize_socket_addr(tcp.peer_addr().unwrap_or(target_addr));
                return Ok((tcp, peer));
            }
            Ok(Err(_)) => continue,
            Err(_) => {
                saw_timeout = true;
                continue;
            }
        }
    }
    Err(if saw_timeout {
        ErrorCode::Busy
    } else {
        ErrorCode::NotFound
    })
}

async fn connect_endpoint(
    endpoint: &ControlEndpoint,
    pinned_authority: Option<PeerId>,
    bind_if_index: u32,
) -> Result<(ControlStream, SocketAddr), ErrorCode> {
    let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
    let (tcp, peer_addr) = if let Some(addr) = endpoint.addr {
        connect_addrs_with_budget([addr], deadline, bind_if_index).await?
    } else {
        let addr_str = format!("{}:{}", endpoint.host, endpoint.port);
        let resolved = tokio::time::timeout_at(deadline, tokio::net::lookup_host(addr_str))
            .await
            .map_err(|_| ErrorCode::Busy)?
            .map_err(|_| ErrorCode::NotFound)?;
        connect_addrs_with_budget(resolved, deadline, bind_if_index).await?
    };
    if !endpoint.is_tls {
        return Ok((ControlStream::Plain(tcp), peer_addr));
    }
    let connector = cached_tls_connector(pinned_authority)?;
    let server_name =
        ServerName::try_from(endpoint.host.clone()).map_err(|_| ErrorCode::InvalidFrame)?;
    let remaining = deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .max(Duration::from_millis(500));
    let tls = timeout(remaining, connector.connect(server_name, tcp))
        .await
        .map_err(|_| ErrorCode::Busy)?
        .map_err(|_| ErrorCode::Unauthenticated)?;
    Ok((ControlStream::Tls(Box::new(tls)), peer_addr))
}

async fn read_to_eof_bounded(
    stream: &mut ControlStream,
    buf: &mut Vec<u8>,
    max_len: usize,
) -> Result<(), ErrorCode> {
    let mut tmp = [0u8; 4096];
    loop {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| ErrorCode::Unspecified)?;
        if n == 0 {
            return Ok(());
        }
        if buf.len().saturating_add(n) > max_len {
            return Err(ErrorCode::InvalidLength);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn read_http_response_from_stream(
    stream: &mut ControlStream,
    close_on_eof: bool,
) -> Result<(HttpResponse, bool), ErrorCode> {
    let mut raw = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&raw) {
            if pos + 4 > MAX_HTTP_HEADER_BYTES {
                return Err(ErrorCode::InvalidLength);
            }
            break pos;
        }
        if raw.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(ErrorCode::InvalidLength);
        }
        let to_read = (MAX_HTTP_HEADER_BYTES - raw.len()).min(tmp.len());
        let n = stream
            .read(&mut tmp[..to_read])
            .await
            .map_err(|_| ErrorCode::Unspecified)?;
        if n == 0 {
            return Err(if raw.is_empty() {
                ErrorCode::Unspecified
            } else {
                ErrorCode::InvalidFrame
            });
        }
        raw.extend_from_slice(&tmp[..n]);
    };

    let header_str =
        std::str::from_utf8(&raw[..header_end]).map_err(|_| ErrorCode::InvalidFrame)?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().ok_or(ErrorCode::InvalidFrame)?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().ok_or(ErrorCode::InvalidFrame)?;
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(ErrorCode::UnsupportedVersion);
    }
    let status_tok = parts.next().ok_or(ErrorCode::InvalidFrame)?;
    if status_tok.len() != 3 || !status_tok.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ErrorCode::InvalidFrame);
    }
    let status: u16 = status_tok.parse().map_err(|_| ErrorCode::InvalidFrame)?;
    if !(100..=599).contains(&status) {
        return Err(ErrorCode::InvalidFrame);
    }

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut server_close = version == "HTTP/1.0";
    let mut idempotency_replayed = false;
    let mut next_cursor: Option<String> = None;
    for line in lines {
        let Some((name, val)) = line.split_once(':') else {
            return Err(ErrorCode::InvalidFrame);
        };
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(ErrorCode::InvalidFrame);
        }
        let lname = name.to_ascii_lowercase();
        let vtrim = val.trim();
        match lname.as_str() {
            "content-length" => {
                if vtrim.is_empty() || !vtrim.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ErrorCode::InvalidFrame);
                }
                let parsed: usize = vtrim.parse().map_err(|_| ErrorCode::InvalidLength)?;
                if let Some(prev) = content_length
                    && prev != parsed
                {
                    return Err(ErrorCode::InvalidFrame);
                }
                content_length = Some(parsed);
            }
            "transfer-encoding" => {
                if chunked || !vtrim.eq_ignore_ascii_case("chunked") {
                    return Err(ErrorCode::InvalidFrame);
                }
                chunked = true;
            }
            "connection" => {
                if vtrim
                    .split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("close"))
                {
                    server_close = true;
                } else if vtrim
                    .split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("keep-alive"))
                {
                    server_close = false;
                }
            }
            "idempotency-replayed" => {
                if vtrim.eq_ignore_ascii_case("true") {
                    idempotency_replayed = true;
                }
            }
            "x-ara-next-cursor" => {
                if !vtrim.is_empty() {
                    next_cursor = Some(vtrim.to_owned());
                }
            }
            _ => {}
        }
    }
    if chunked && content_length.is_some() {
        return Err(ErrorCode::InvalidFrame);
    }

    let mut body_buf = raw.split_off(header_end + 4);
    // Per RFC 9110 §8.6 / RFC 9112 §6.3 Rule 1, 204 and 304 have zero wire body;
    // 304 may legally carry a non-zero Content-Length describing the cached representation.
    if status == 204 {
        if chunked || content_length.is_some_and(|len| len != 0) || !body_buf.is_empty() {
            return Err(ErrorCode::InvalidFrame);
        }
        content_length = Some(0);
    } else if status == 304 {
        if !body_buf.is_empty() {
            return Err(ErrorCode::InvalidFrame);
        }
        if chunked {
            chunked = false;
            server_close = true;
        }
        content_length = Some(0);
    }
    if body_buf.len() > MAX_HTTP_BODY_BYTES + if chunked { 8192 } else { 0 } {
        return Err(ErrorCode::InvalidLength);
    }
    let (body, reusable) = if let Some(expected_len) = content_length {
        if expected_len > MAX_HTTP_BODY_BYTES {
            return Err(ErrorCode::InvalidLength);
        }
        while body_buf.len() < expected_len {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|_| ErrorCode::Unspecified)?;
            if n == 0 {
                return Err(ErrorCode::InvalidFrame);
            }
            let take = n.min(expected_len - body_buf.len());
            body_buf.extend_from_slice(&tmp[..take]);
        }
        if body_buf.len() > expected_len {
            body_buf.truncate(expected_len);
        }
        (body_buf, !close_on_eof && !server_close)
    } else if chunked {
        let decoded =
            read_chunked_body_from_stream(&mut *stream, &mut body_buf, MAX_HTTP_BODY_BYTES)
                .await?;
        (decoded, !close_on_eof && !server_close)
    } else {
        read_to_eof_bounded(&mut *stream, &mut body_buf, MAX_HTTP_BODY_BYTES).await?;
        (body_buf, false)
    };
    Ok((
        HttpResponse {
            status,
            body,
            idempotency_replayed,
            next_cursor,
        },
        reusable,
    ))
}

fn build_http_request_bytes(
    endpoint: &ControlEndpoint,
    method: &str,
    path: &str,
    auth: Option<(&str, &str)>,
    extra_headers: &[(&str, &str)],
    json_body: Option<&[u8]>,
    keep_alive: bool,
) -> Result<String, ErrorCode> {
    if !path.starts_with('/') || path.contains(['\r', '\n', ' ']) {
        return Err(ErrorCode::InvalidFrame);
    }
    let full_path = if endpoint.base_path.is_empty() {
        path.to_owned()
    } else {
        format!("{}{path}", endpoint.base_path)
    };
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    let mut req = format!(
        "{method} {full_path} HTTP/1.1\r\nHost: {}\r\nConnection: {conn_hdr}\r\nAccept: */*\r\nX-Ara-Client-Version: {}\r\nX-Ara-Api-Range: {}\r\n",
        endpoint.host_header,
        env!("CARGO_PKG_VERSION"),
        CONTROL_API_RANGE.format_header(),
    );
    if let Some((peer_hex, token_hex)) = auth {
        req.push_str("x-ara-peer-id: ");
        req.push_str(peer_hex);
        req.push_str("\r\nAuthorization: Bearer ");
        req.push_str(token_hex);
        req.push_str("\r\n");
    }
    for (k, v) in extra_headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    if let Some(body) = json_body {
        use std::fmt::Write;
        let _ = write!(
            &mut req,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
    }
    req.push_str("\r\n");
    Ok(req)
}

fn build_pop_headers(
    device_key: &DeviceKey,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<(String, String), ErrorCode> {
    let ts = unix_now_secs()?;
    let body_hash = blake3::hash(body);
    let msg = format!("{method}\n{path}\n{ts}\n{}", body_hash.to_hex());
    let sig = device_key.sign_domain_message(CONTROL_POP_DOMAIN, msg.as_bytes());
    Ok((ts.to_string(), hex::encode(sig)))
}

async fn http_request(
    endpoint: &ControlEndpoint,
    pinned_authority: Option<PeerId>,
    method: &str,
    path: &str,
    auth: Option<(&str, &str)>,
    json_body: Option<&[u8]>,
) -> Result<HttpResponse, ErrorCode> {
    Ok(http_request_with_headers(
        endpoint,
        pinned_authority,
        method,
        path,
        auth,
        &[],
        json_body,
    )
    .await?
    .0)
}

async fn http_request_with_headers(
    endpoint: &ControlEndpoint,
    pinned_authority: Option<PeerId>,
    method: &str,
    path: &str,
    auth: Option<(&str, &str)>,
    extra_headers: &[(&str, &str)],
    json_body: Option<&[u8]>,
) -> Result<(HttpResponse, SocketAddr), ErrorCode> {
    let req = build_http_request_bytes(
        endpoint,
        method,
        path,
        auth,
        extra_headers,
        json_body,
        false,
    )?;
    let run = async {
        let (mut stream, peer_addr) = connect_endpoint(endpoint, pinned_authority, 0).await?;
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|_| ErrorCode::Unspecified)?;
        if let Some(body) = json_body {
            stream
                .write_all(body)
                .await
                .map_err(|_| ErrorCode::Unspecified)?;
        }
        stream.flush().await.map_err(|_| ErrorCode::Unspecified)?;
        let (resp, _) = read_http_response_from_stream(&mut stream, true).await?;
        Ok((resp, peer_addr))
    };
    timeout(IO_TIMEOUT, run)
        .await
        .map_err(|_| ErrorCode::Busy)?
}

#[derive(Deserialize)]
struct ErrorBodyDto {
    error_code: i32,
}

fn map_http_error(resp: &HttpResponse) -> ErrorCode {
    if let Ok(err) = serde_json::from_slice::<ErrorBodyDto>(&resp.body)
        && let Ok(code) = ErrorCode::try_from(err.error_code)
    {
        return code;
    }
    match resp.status {
        400 => ErrorCode::InvalidFrame,
        401 => ErrorCode::Unauthenticated,
        403 => ErrorCode::Forbidden,
        404 => ErrorCode::NotFound,
        409 => ErrorCode::Rollback,
        410 => ErrorCode::Expired,
        426 => ErrorCode::UnsupportedVersion,
        429 | 503 | 504 => ErrorCode::Busy,
        _ => ErrorCode::Unspecified,
    }
}

#[derive(Serialize)]
struct RegisterDeviceReq<'a> {
    peer_id: &'a str,
    display_name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    passkey_secret_hex: Option<&'a str>,
}

#[derive(Serialize)]
struct RedeemPasskeyReq<'a> {
    peer_id: &'a str,
    display_name: &'a str,
    passkey_secret_hex: &'a str,
}

#[derive(Deserialize)]
struct RedeemPasskeyResp {
    peer_id: String,
    auth_token: Option<String>,
    authority_peer_id: String,
    room: Option<JoinRoomResp>,
}

#[derive(Serialize)]
struct UpsertRelayAllocReq {
    allocation_id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    relay_udp_endpoint: Option<SocketAddr>,
    ttl_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    proof_boot_id_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    proof_ttl_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    proof_mac_hex: Option<String>,
}

#[derive(Deserialize)]
struct UpsertRelayAllocResp {
    expires_at_unix_secs: u64,
}

#[derive(Serialize)]
struct RequestRelayRouteReq<'a> {
    target_peer_id: &'a str,
}

const fn default_relay_hops() -> u8 {
    1
}

#[derive(Deserialize)]
struct RelayRouteLeaseResp {
    route_id: String,
    relay_id: String,
    relay_udp_endpoint: SocketAddr,
    peer_id: String,
    tx_handle: u64,
    tx_key_hex: String,
    rx_handle: u64,
    rx_key_hex: String,
    expires_at_unix_secs: u64,
    #[serde(default = "default_relay_hops")]
    relay_hops: u8,
}

#[derive(Clone)]
pub struct RelayRouteInfo {
    pub route_id: String,
    pub relay_id: String,
    pub relay_udp_endpoint: SocketAddr,
    pub peer_id: PeerId,
    pub tx_handle: u64,
    pub tx_key: [u8; 32],
    pub rx_handle: u64,
    pub rx_key: [u8; 32],
    pub expires_at_unix_secs: u64,
    pub relay_hops: u8,
}

impl Drop for RelayRouteInfo {
    fn drop(&mut self) {
        self.tx_key.zeroize();
        self.rx_key.zeroize();
    }
}

#[derive(Deserialize)]
struct TcpBridgeTicketResp {
    pair_id_hex: String,
    peer_id: String,
    bridge_addr: SocketAddr,
    ticket_hex: String,
    expires_at_unix_secs: u64,
}

#[derive(Clone)]
pub struct TcpBridgeTicketInfo {
    pub pair_id: [u8; 16],
    pub peer_id: PeerId,
    pub bridge_addr: SocketAddr,
    pub ticket: [u8; 51],
    pub expires_at_unix_secs: u64,
}

impl Drop for TcpBridgeTicketInfo {
    fn drop(&mut self) {
        self.ticket.zeroize();
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ControlNetcheckInfo {
    pub region: String,
    pub authority_peer_id: String,
    pub observed_ip: String,
    pub public_https: bool,
    pub relay_udp_endpoint: Option<String>,
    #[serde(default)]
    pub peer_relay_udp_endpoint: Option<String>,
    #[serde(default)]
    pub tcp_bridge_addr: Option<String>,
    pub server_time_unix_secs: u64,
    #[serde(default)]
    pub challenge: Option<String>,
    #[serde(default)]
    pub challenge_sig_hex: Option<String>,
}

#[derive(Deserialize)]
struct ControlVersionResp {
    version: String,
    api_min: u32,
    api_max: u32,
}

#[derive(Deserialize)]
struct RegisterDeviceResp {
    peer_id: String,
    auth_token: String,
    authority_peer_id: String,
}

#[derive(Serialize)]
struct CreateRoomReq<'a> {
    room_name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    subnet_cidr: Option<&'a str>,
}

#[derive(Deserialize)]
struct SnapshotEnvelopeDto {
    network_id: String,
    authority_peer_id: String,
    signed_snapshot_hex: String,
}

#[derive(Deserialize)]
struct CreateRoomResp {
    network_id: String,
    room_name: String,
    room_code: String,
    snapshot: SnapshotEnvelopeDto,
}

#[derive(Serialize)]
struct JoinRoomReq<'a> {
    room_code: &'a str,
}

#[derive(Deserialize)]
struct JoinRoomResp {
    network_id: String,
    room_name: String,
    #[serde(default)]
    role: Option<String>,
    snapshot: SnapshotEnvelopeDto,
}

#[derive(Serialize)]
struct SetFileGrantReq<'a> {
    target_peer_id: &'a str,
    allow_files: bool,
    expires_at_unix_secs: Option<u64>,
}

#[derive(Serialize)]
struct CandidateEndpointReq {
    addr: SocketAddr,
    transport: &'static str,
    priority: u32,
}

#[derive(Serialize)]
struct UpsertCandidatesReq {
    generation: u64,
    ttl_secs: u64,
    candidates: Vec<CandidateEndpointReq>,
}

#[derive(Clone, Deserialize)]
struct CandidateEndpointResp {
    addr: SocketAddr,
    transport: String,
    priority: u32,
}

#[derive(Clone, Deserialize)]
struct CandidateLeaseResp {
    #[serde(default)]
    lease_expires_at_unix_secs: u64,
    peer_id: String,
    candidates: Vec<CandidateEndpointResp>,
}

const MAX_CANDIDATE_PEERS: usize = 1024;

#[derive(Clone)]
pub struct ActiveRoomMeshContext {
    pub epoch: u64,
    pub network_id: [u8; 16],
    pub room_name: String,
    pub peers: Vec<PeerId>,
    pub denied_peers: std::collections::HashSet<PeerId>,
    pub subnet_cidr: Option<String>,
    pub member_vips: Vec<std::net::IpAddr>,
    pub verifier: Arc<RwLock<SnapshotVerifier>>,
}

#[derive(Debug, Clone)]
pub struct VerifiedRoomJoin {
    pub epoch: u64,
    pub network_id: [u8; 16],
    pub room_name: String,
    pub room_code: Option<String>,
    pub peers: Vec<PeerId>,
    signed_bytes: Vec<u8>,
    owner: bool,
}

#[derive(Debug, Clone)]
pub enum PollOutcome {
    NoActiveRoom,
    StaleEpoch,
    Unchanged,
    Expired {
        epoch: u64,
    },
    SelfRevoked {
        epoch: u64,
    },
    Updated {
        epoch: u64,
        room_name: String,
        peers: Vec<PeerId>,
    },
}

struct ActiveRoom {
    owner: bool,
    epoch: u64,
    network_id: [u8; 16],
    room_name: String,
    room_code: Option<String>,
    subnet_cidr: Option<String>,
    local_virtual_ip: Option<String>,
    local_allow_files: bool,
    current_peers: Vec<PeerId>,
    denied_peers: std::collections::HashSet<PeerId>,
    member_vips: Vec<std::net::IpAddr>,
    peer_meta: Vec<ara_proto::ipc::v2::PeerMeta>,
    verifier: Arc<RwLock<SnapshotVerifier>>,
    last_signed_bytes: Vec<u8>,
}

struct PollTarget {
    epoch: u64,
    network_id_hex: String,
    last_signed_bytes: Vec<u8>,
}

/// Thread-safe, lock-across-await-free control client bound to one immutable device registration.
pub struct ControlBridge {
    endpoint: ControlEndpoint,
    device_key: Arc<DeviceKey>,
    self_peer_id: PeerId,
    self_peer_hex: String,
    display_name: String,
    authority_peer_id: PeerId,
    auth_token_hex: String,
    room_op_epoch: AtomicU64,
    installed_room_epoch: AtomicU64,
    candidate_gen: AtomicU64,
    room_notify: Arc<Notify>,
    active_room: Mutex<Option<ActiveRoom>>,
    pending_room_clear: std::sync::atomic::AtomicBool,
    candidates: Mutex<Vec<CandidateLeaseResp>>,
    snapshot_floors: Mutex<SnapshotFloorStore>,
    keepalive: tokio::sync::Mutex<Option<(u32, ControlStream)>>,
    bind_if_index: Arc<std::sync::atomic::AtomicU32>,
    resolved_addr: Arc<Mutex<Option<SocketAddr>>>,
    control_api_range: Option<ProtocolRange>,
    control_version: Option<String>,
}

impl Drop for ControlBridge {
    fn drop(&mut self) {
        self.auth_token_hex.zeroize();
    }
}

impl ControlBridge {
    pub fn bind_if_index_handle(&self) -> Arc<std::sync::atomic::AtomicU32> {
        self.bind_if_index.clone()
    }

    pub fn resolved_control_addr_handle(&self) -> Arc<Mutex<Option<SocketAddr>>> {
        self.resolved_addr.clone()
    }

    /// Send an HTTP/1.1 request reusing a single keep-alive TLS/TCP socket when allowed.
    async fn send_pooled(
        &self,
        method: &str,
        path: &str,
        auth: Option<(&str, &str)>,
        extra_headers: &[(&str, &str)],
        json_body: Option<&[u8]>,
    ) -> Result<HttpResponse, ErrorCode> {
        self.send_pooled_with_policy(
            method,
            path,
            auth,
            extra_headers,
            json_body,
            PoolRetryPolicy::SafeOrIdempotent,
        )
        .await
    }

    async fn send_pooled_with_policy(
        &self,
        method: &str,
        path: &str,
        auth: Option<(&str, &str)>,
        extra_headers: &[(&str, &str)],
        json_body: Option<&[u8]>,
        policy: PoolRetryPolicy,
    ) -> Result<HttpResponse, ErrorCode> {
        let req = build_http_request_bytes(
            &self.endpoint,
            method,
            path,
            auth,
            extra_headers,
            json_body,
            policy == PoolRetryPolicy::SafeOrIdempotent,
        )?;
        let cur_if = self.bind_if_index.load(Ordering::Acquire);
        let mut cached = if policy == PoolRetryPolicy::SafeOrIdempotent {
            self.keepalive
                .lock()
                .await
                .take()
                .and_then(|(bound_if, s)| (bound_if == cur_if).then_some(s))
        } else {
            None
        };
        let max_attempts = if policy == PoolRetryPolicy::SafeOrIdempotent {
            2
        } else {
            1
        };
        for attempt in 0..max_attempts {
            let had_cached = cached.is_some();
            let mut stream = match cached.take() {
                Some(s) => s,
                None => {
                    let (s, peer_addr) =
                        connect_endpoint(&self.endpoint, Some(self.authority_peer_id), cur_if)
                            .await?;
                    *self.resolved_addr.lock().unwrap_or_else(|e| e.into_inner()) = Some(peer_addr);
                    s
                }
            };
            let exchange = timeout(IO_TIMEOUT, async {
                stream
                    .write_all(req.as_bytes())
                    .await
                    .map_err(|_| ErrorCode::Unspecified)?;
                if let Some(body) = json_body {
                    stream
                        .write_all(body)
                        .await
                        .map_err(|_| ErrorCode::Unspecified)?;
                }
                stream.flush().await.map_err(|_| ErrorCode::Unspecified)?;
                read_http_response_from_stream(&mut stream, false).await
            })
            .await;
            match exchange {
                Ok(Ok((resp, reusable))) => {
                    if reusable
                        && policy == PoolRetryPolicy::SafeOrIdempotent
                        && self.bind_if_index.load(Ordering::Acquire) == cur_if
                    {
                        *self.keepalive.lock().await = Some((cur_if, stream));
                    }
                    return Ok(resp);
                }
                Ok(Err(ErrorCode::Unspecified))
                    if policy == PoolRetryPolicy::SafeOrIdempotent
                        && attempt == 0
                        && had_cached =>
                {
                    continue;
                }
                Err(_)
                    if policy == PoolRetryPolicy::SafeOrIdempotent
                        && method == "GET"
                        && attempt == 0
                        && had_cached =>
                {
                    continue;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(ErrorCode::Busy),
            }
        }
        Err(ErrorCode::Unspecified)
    }

    fn snapshot_floor(&self, network_id: [u8; 16]) -> u64 {
        self.snapshot_floors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(self.authority_peer_id, network_id)
    }

    fn advance_snapshot_floor(&self, network_id: [u8; 16], version: u64) -> Result<(), ErrorCode> {
        self.snapshot_floors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .advance(self.authority_peer_id, network_id, version)
    }
    /// Load/create `device-key.bin`, register with `ara-control`, pin authority, and persist session.
    pub async fn connect(
        state_dir: &Path,
        endpoint: ControlEndpoint,
        display_name: &str,
        pinned_authority: Option<PeerId>,
    ) -> Result<Self, ErrorCode> {
        let (bridge, _) =
            Self::connect_with_passkey(state_dir, endpoint, display_name, pinned_authority, None)
                .await?;
        Ok(bridge)
    }

    /// Connect using an optional Tailscale-style `PasskeyToken` (enrollment or room passkey).
    /// When a room passkey is redeemed, returns the verified initial room join for immediate install.
    pub async fn connect_with_passkey(
        state_dir: &Path,
        endpoint: ControlEndpoint,
        display_name: &str,
        pinned_authority: Option<PeerId>,
        passkey: Option<&PasskeyToken>,
    ) -> Result<(Self, Option<VerifiedRoomJoin>), ErrorCode> {
        let device_key = open_or_create_device_key(state_dir)?;
        let snapshot_floors = SnapshotFloorStore::load(state_dir)?;
        let self_peer_id = device_key.peer_id();
        let self_peer_hex = hex::encode(self_peer_id.0);
        let cached = load_control_session(state_dir)?;
        let cached_for_endpoint = cached.as_ref().filter(|s| s.url == endpoint.canonical_url);
        let effective_pin = pinned_authority
            .or_else(|| passkey.map(|t| t.authority_peer_id))
            .or_else(|| cached_for_endpoint.map(|s| s.authority));
        if let (Some(expected), Some(prev)) = (effective_pin, cached_for_endpoint)
            && prev.authority != expected
        {
            return Err(ErrorCode::Unauthenticated);
        }
        // Verify control authority possession BEFORE transmitting any passkey secret or bearer token.
        if endpoint.is_tls()
            && let Some(expected_auth) = effective_pin
        {
            let mut challenge = [0u8; 16];
            fill_secure_random(&mut challenge)?;
            let ch_hex = hex::encode(challenge);
            let nc_path = format!("/v1/netcheck?challenge={ch_hex}");
            let nc_resp =
                http_request(&endpoint, Some(expected_auth), "GET", &nc_path, None, None).await?;
            if nc_resp.status != 200 {
                return Err(ErrorCode::Unauthenticated);
            }
            let nc: ControlNetcheckInfo =
                serde_json::from_slice(&nc_resp.body).map_err(|_| ErrorCode::Unauthenticated)?;
            if parse_hex_fixed::<32>(&nc.authority_peer_id)? != expected_auth.0 {
                return Err(ErrorCode::Unauthenticated);
            }
            let sig_hex = nc
                .challenge_sig_hex
                .as_deref()
                .ok_or(ErrorCode::Unauthenticated)?;
            let sig = parse_hex_fixed::<64>(sig_hex)?;
            verify_peer_signature(expected_auth, CONTROL_NETCHECK_DOMAIN, &challenge, &sig)?;
        }
        let (control_version, control_api_range) =
            match http_request(&endpoint, effective_pin, "GET", "/v1/version", None, None).await {
                Ok(vresp) if vresp.status == 200 => {
                    let info: ControlVersionResp =
                        serde_json::from_slice(&vresp.body).map_err(|_| ErrorCode::InvalidFrame)?;
                    let remote_range = ProtocolRange::new(info.api_min, info.api_max);
                    CONTROL_API_RANGE
                        .negotiate_named("control_api", remote_range)
                        .map_err(|_| ErrorCode::UnsupportedVersion)?;
                    (Some(info.version), Some(remote_range))
                }
                Ok(vresp) if vresp.status == 404 => (None, Some(CONTROL_API_RANGE)),
                Ok(vresp) => return Err(map_http_error(&vresp)),
                Err(err) => return Err(err),
            };

        let cached_token_hex = cached_for_endpoint.map(|s| hex::encode(s.auth_token));
        let auth_hdr = cached_token_hex
            .as_deref()
            .map(|tok| (self_peer_hex.as_str(), tok));

        let (auth_token, authority_peer_id, initial_room, initial_peer_addr) = if let Some(tok) =
            passkey
        {
            let secret_hex = tok.secret_hex();
            let payload = serde_json::to_vec(&RedeemPasskeyReq {
                peer_id: &self_peer_hex,
                display_name,
                passkey_secret_hex: &secret_hex,
            })
            .map_err(|_| ErrorCode::InvalidFrame)?;
            let (pop_ts, pop_sig) =
                build_pop_headers(&device_key, "POST", "/v1/passkeys/redeem", &payload)?;
            let (resp, peer_addr) = http_request_with_headers(
                &endpoint,
                effective_pin,
                "POST",
                "/v1/passkeys/redeem",
                auth_hdr,
                &[("x-ara-pop-ts", &pop_ts), ("x-ara-pop-sig", &pop_sig)],
                Some(&payload),
            )
            .await?;
            if resp.status != 200 {
                return Err(map_http_error(&resp));
            }
            let body: RedeemPasskeyResp =
                serde_json::from_slice(&resp.body).map_err(|_| ErrorCode::InvalidFrame)?;
            if parse_hex_fixed::<32>(&body.peer_id)? != self_peer_id.0 {
                return Err(ErrorCode::Unauthenticated);
            }
            let token_hex = body.auth_token.ok_or(ErrorCode::Unauthenticated)?;
            let auth_token = parse_hex_fixed::<16>(&token_hex)?;
            let authority_peer_id = PeerId(parse_hex_fixed::<32>(&body.authority_peer_id)?);
            (auth_token, authority_peer_id, body.room, peer_addr)
        } else {
            let payload = serde_json::to_vec(&RegisterDeviceReq {
                peer_id: &self_peer_hex,
                display_name,
                passkey_secret_hex: None,
            })
            .map_err(|_| ErrorCode::InvalidFrame)?;
            let (pop_ts, pop_sig) =
                build_pop_headers(&device_key, "POST", "/v1/devices", &payload)?;
            let (resp, peer_addr) = http_request_with_headers(
                &endpoint,
                effective_pin,
                "POST",
                "/v1/devices",
                auth_hdr,
                &[("x-ara-pop-ts", &pop_ts), ("x-ara-pop-sig", &pop_sig)],
                Some(&payload),
            )
            .await?;
            if resp.status != 201 {
                return Err(map_http_error(&resp));
            }
            let body: RegisterDeviceResp =
                serde_json::from_slice(&resp.body).map_err(|_| ErrorCode::InvalidFrame)?;
            if parse_hex_fixed::<32>(&body.peer_id)? != self_peer_id.0 {
                return Err(ErrorCode::Unauthenticated);
            }
            let auth_token = parse_hex_fixed::<16>(&body.auth_token)?;
            let authority_peer_id = PeerId(parse_hex_fixed::<32>(&body.authority_peer_id)?);
            (auth_token, authority_peer_id, None, peer_addr)
        };
        if authority_peer_id == self_peer_id {
            return Err(ErrorCode::Forbidden);
        }
        let _ = SnapshotVerifier::new(authority_peer_id, [0u8; 16], 0)?;
        if let Some(expected) = effective_pin
            && authority_peer_id != expected
        {
            return Err(ErrorCode::Unauthenticated);
        }
        if let Some(prev) = cached_for_endpoint
            && authority_peer_id != prev.authority
        {
            return Err(ErrorCode::Unauthenticated);
        }

        save_control_session(
            state_dir,
            &CachedControlSession {
                url: endpoint.canonical_url.clone(),
                authority: authority_peer_id,
                auth_token,
            },
        )?;

        let candidate_gen = AtomicU64::new(unix_now_secs()?);
        let bridge = Self {
            endpoint,
            device_key: Arc::new(device_key),
            self_peer_id,
            self_peer_hex,
            display_name: display_name.to_owned(),
            authority_peer_id,
            auth_token_hex: hex::encode(auth_token),
            room_op_epoch: AtomicU64::new(0),
            installed_room_epoch: AtomicU64::new(0),
            candidate_gen,
            room_notify: Arc::new(Notify::new()),
            active_room: Mutex::new(None),
            pending_room_clear: std::sync::atomic::AtomicBool::new(false),
            candidates: Mutex::new(Vec::new()),
            snapshot_floors: Mutex::new(snapshot_floors),
            keepalive: tokio::sync::Mutex::new(None),
            bind_if_index: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            resolved_addr: Arc::new(Mutex::new(Some(normalize_socket_addr(initial_peer_addr)))),
            control_api_range,
            control_version,
        };
        let verified_room = if let Some(room) = initial_room {
            let epoch = bridge.begin_room_op();
            let owner = bridge
                .resolve_joined_owner(&room.network_id, room.role.as_deref())
                .await;
            Some(bridge.verify_envelope(
                epoch,
                &room.network_id,
                room.room_name,
                owner,
                None,
                &room.snapshot,
            )?)
        } else {
            None
        };
        Ok((bridge, verified_room))
    }

    /// Lightweight unauthenticated `GET /v1/netcheck` probe against `ara-control`.
    pub async fn netcheck_control(
        endpoint: &ControlEndpoint,
        pinned_authority: Option<PeerId>,
    ) -> Result<ControlNetcheckInfo, ErrorCode> {
        let resp = http_request(
            endpoint,
            pinned_authority,
            "GET",
            "/v1/netcheck",
            None,
            None,
        )
        .await?;
        if resp.status != 200 {
            return Err(map_http_error(&resp));
        }
        serde_json::from_slice(&resp.body).map_err(|_| ErrorCode::InvalidFrame)
    }

    pub fn endpoint_is_loopback(&self) -> bool {
        self.endpoint.is_loopback()
    }

    pub fn endpoint_is_tls(&self) -> bool {
        self.endpoint.is_tls()
    }

    pub fn endpoint_canonical_url(&self) -> &str {
        self.endpoint.canonical_url()
    }

    pub fn control_api_range(&self) -> Option<ProtocolRange> {
        self.control_api_range
    }

    pub fn control_version(&self) -> Option<&str> {
        self.control_version.as_deref()
    }

    pub fn device_key(&self) -> Arc<DeviceKey> {
        self.device_key.clone()
    }

    pub fn endpoint_addr(&self) -> Option<SocketAddr> {
        self.resolved_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .or(self.endpoint.addr)
    }

    pub fn room_changed_notify(&self) -> Arc<Notify> {
        self.room_notify.clone()
    }

    pub fn next_candidate_generation(&self) -> u64 {
        let now = unix_now_secs().unwrap_or(0);
        loop {
            let prev = self.candidate_gen.load(Ordering::Acquire);
            let next = prev.saturating_add(1).max(now).min(i64::MAX as u64);
            if self
                .candidate_gen
                .compare_exchange(prev, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return next;
            }
        }
    }

    pub fn active_room_mesh_context(&self) -> Option<ActiveRoomMeshContext> {
        let guard = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().map(|r| ActiveRoomMeshContext {
            epoch: r.epoch,
            network_id: r.network_id,
            room_name: r.room_name.clone(),
            peers: r.current_peers.clone(),
            denied_peers: r.denied_peers.clone(),
            subnet_cidr: r.subnet_cidr.clone(),
            member_vips: r.member_vips.clone(),
            verifier: r.verifier.clone(),
        })
    }

    pub fn self_peer_id(&self) -> PeerId {
        self.self_peer_id
    }

    pub fn authority_peer_id(&self) -> PeerId {
        self.authority_peer_id
    }

    pub fn begin_room_op(&self) -> u64 {
        self.room_op_epoch.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn active_room_epoch(&self) -> Option<u64> {
        self.active_room
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|r| r.epoch)
    }

    pub fn identity_snapshot(
        &self,
    ) -> (
        Option<String>,
        Option<String>,
        Vec<ara_proto::ipc::v2::PeerMeta>,
    ) {
        let guard = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(r) => (
                r.local_virtual_ip.clone(),
                r.room_code.clone(),
                r.peer_meta.clone(),
            ),
            None => (None, None, Vec::new()),
        }
    }

    pub fn identity_info_v3(&self) -> ara_proto::ipc::v3::IdentityInfoV3 {
        let guard = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(r) => ara_proto::ipc::v3::IdentityInfoV3 {
                local_peer_id: Bytes::copy_from_slice(&self.self_peer_id.0),
                local_virtual_ip: r.local_virtual_ip.clone(),
                local_allow_files: r.local_allow_files,
                room_code: r.room_code.clone(),
                subnet_cidr: r.subnet_cidr.clone(),
                is_room_owner: r.owner,
                peer_meta: r
                    .peer_meta
                    .iter()
                    .map(|pm| {
                        let blocked = <[u8; 32]>::try_from(pm.peer_id.as_ref())
                            .is_ok_and(|raw| r.denied_peers.contains(&PeerId(raw)));
                        ara_proto::ipc::v3::PeerMetaV3 {
                            peer_id: pm.peer_id.clone(),
                            virtual_ip: pm.virtual_ip.clone(),
                            allow_files: pm.allow_files,
                            file_grant_expires_at_unix_secs: None,
                            network_blocked: blocked,
                            exit_capable: false,
                        }
                    })
                    .collect(),
                lan_discovery_enabled: false,
                allow_exit: false,
                app_route_mode: 0,
                exit_peer_id: None,
                dns_via_exit: false,
                extra_lan_ports: Vec::new(),
                allow_mdns: false,
                app_route_paths: Vec::new(),
            },
            None => ara_proto::ipc::v3::IdentityInfoV3 {
                local_peer_id: Bytes::copy_from_slice(&self.self_peer_id.0),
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
        }
    }

    pub fn local_allow_files(&self) -> bool {
        self.active_room
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|r| r.local_allow_files)
    }

    pub fn peer_virtual_ips(&self) -> std::collections::HashMap<PeerId, std::net::IpAddr> {
        let guard = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
        let Some(r) = guard.as_ref() else {
            return std::collections::HashMap::new();
        };
        let mut out = std::collections::HashMap::with_capacity(r.peer_meta.len());
        for pm in &r.peer_meta {
            if let Ok(raw) = <[u8; 32]>::try_from(pm.peer_id.as_ref())
                && let Some(vip_s) = pm.virtual_ip.as_deref()
                && let Ok(ip) = vip_s.parse::<std::net::IpAddr>()
            {
                out.insert(PeerId(raw), ip);
            }
        }
        out
    }

    fn verify_envelope(
        &self,
        epoch: u64,
        network_id_hex: &str,
        room_name: String,
        owner: bool,
        room_code: Option<String>,
        env: &SnapshotEnvelopeDto,
    ) -> Result<VerifiedRoomJoin, ErrorCode> {
        let network_id = parse_hex_fixed::<16>(network_id_hex)?;
        if parse_hex_fixed::<16>(&env.network_id)? != network_id {
            return Err(ErrorCode::Forbidden);
        }
        if parse_hex_fixed::<32>(&env.authority_peer_id)? != self.authority_peer_id.0 {
            return Err(ErrorCode::Unauthenticated);
        }
        let signed_bytes =
            hex::decode(env.signed_snapshot_hex.trim()).map_err(|_| ErrorCode::InvalidFrame)?;
        let signed = SignedSnapshot::decode_frame(Bytes::from(signed_bytes.clone()))?;
        let floor = self.snapshot_floor(network_id);
        let mut verifier =
            SnapshotVerifier::new(self.authority_peer_id, network_id, floor.saturating_sub(1))?;
        let snap = verifier.apply(&signed, unix_now_secs()?)?;
        let peers = extract_remote_peers(snap, self.self_peer_id)?;
        Ok(VerifiedRoomJoin {
            epoch,
            network_id,
            room_name,
            owner,
            room_code,
            peers,
            signed_bytes,
        })
    }

    pub async fn create_room(&self, epoch: u64, name: &str) -> Result<VerifiedRoomJoin, ErrorCode> {
        self.create_room_with_subnet(epoch, name, None).await
    }

    pub async fn create_room_with_subnet(
        &self,
        epoch: u64,
        name: &str,
        subnet_cidr: Option<&str>,
    ) -> Result<VerifiedRoomJoin, ErrorCode> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(ErrorCode::InvalidFrame);
        }
        let subnet_trimmed = subnet_cidr.map(str::trim).filter(|s| !s.is_empty());
        let payload = serde_json::to_vec(&CreateRoomReq {
            room_name: trimmed,
            subnet_cidr: subnet_trimmed,
        })
        .map_err(|_| ErrorCode::InvalidFrame)?;
        let idem_key = generate_idempotency_key()?;
        let resp = self
            .send_pooled(
                "POST",
                "/v1/rooms",
                Some((&self.self_peer_hex, &self.auth_token_hex)),
                &[("Idempotency-Key", &idem_key)],
                Some(&payload),
            )
            .await?;
        if resp.status != 201 {
            return Err(map_http_error(&resp));
        }
        let body: CreateRoomResp =
            serde_json::from_slice(&resp.body).map_err(|_| ErrorCode::InvalidFrame)?;
        let room_code = if resp.idempotency_replayed && body.room_code.is_empty() {
            #[derive(Deserialize)]
            struct Rotated {
                room_code: String,
            }
            let rot_path = format!("/v1/rooms/{}/room-code/rotate", body.network_id);
            let rot = self
                .send_pooled_with_policy(
                    "POST",
                    &rot_path,
                    Some((&self.self_peer_hex, &self.auth_token_hex)),
                    &[],
                    None,
                    PoolRetryPolicy::FreshNoRetry,
                )
                .await?;
            if !matches!(rot.status, 200 | 204) {
                return Err(map_http_error(&rot));
            }
            let v: Rotated =
                serde_json::from_slice(&rot.body).map_err(|_| ErrorCode::InvalidFrame)?;
            v.room_code
        } else {
            body.room_code
        };
        if room_code.len() != 6 || !room_code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ErrorCode::InvalidFrame);
        }
        self.verify_envelope(
            epoch,
            &body.network_id,
            body.room_name,
            true,
            Some(room_code),
            &body.snapshot,
        )
    }

    async fn resolve_joined_owner(&self, network_id: &str, role: Option<&str>) -> bool {
        if let Some(r) = role {
            return r == "owner";
        }
        #[derive(serde::Deserialize)]
        struct RoomRole {
            network_id: String,
            role: String,
        }
        let auth = Some((self.self_peer_hex.as_str(), self.auth_token_hex.as_str()));
        let Ok(resp) = self
            .send_pooled("GET", "/v1/rooms", auth, &[], None)
            .await
        else {
            return false;
        };
        if resp.status != 200 {
            return false;
        }
        serde_json::from_slice::<Vec<RoomRole>>(&resp.body)
            .ok()
            .and_then(|rooms| rooms.into_iter().find(|r| r.network_id == network_id))
            .is_some_and(|r| r.role == "owner")
    }

    pub async fn join_room(&self, epoch: u64, code: &str) -> Result<VerifiedRoomJoin, ErrorCode> {
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ErrorCode::InvalidFrame);
        }
        let payload = serde_json::to_vec(&JoinRoomReq { room_code: code })
            .map_err(|_| ErrorCode::InvalidFrame)?;
        let idem_key = generate_idempotency_key()?;
        let resp = self
            .send_pooled(
                "POST",
                "/v1/rooms/join",
                Some((&self.self_peer_hex, &self.auth_token_hex)),
                &[("Idempotency-Key", &idem_key)],
                Some(&payload),
            )
            .await?;
        if resp.status != 200 {
            return Err(map_http_error(&resp));
        }
        let body: JoinRoomResp =
            serde_json::from_slice(&resp.body).map_err(|_| ErrorCode::InvalidFrame)?;
        let owner = self
            .resolve_joined_owner(&body.network_id, body.role.as_deref())
            .await;
        self.verify_envelope(
            epoch,
            &body.network_id,
            body.room_name,
            owner,
            None,
            &body.snapshot,
        )
    }

    fn remember_room(&self, network: Option<[u8; 16]>) -> Result<(), ErrorCode> {
        let floors = self
            .snapshot_floors
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut bytes = self.authority_peer_id.0.to_vec();
        if let Some(id) = network {
            bytes.extend_from_slice(&id);
        }
        atomic_write_verified(&floors.state_dir, "last-room.bin", &bytes)
    }

    fn clear_remembered_room_best_effort(&self) {
        let guard = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_some() {
            return;
        }
        match self.remember_room(None) {
            Ok(()) => self
                .pending_room_clear
                .store(false, std::sync::atomic::Ordering::Release),
            Err(err) => {
                self.pending_room_clear
                    .store(true, std::sync::atomic::Ordering::Release);
                tracing::warn!(
                    code = ?err,
                    "failed to clear persisted last-room.bin; will retry"
                );
            }
        }
    }

    pub fn flush_pending_room_clear(&self) {
        if self
            .pending_room_clear
            .load(std::sync::atomic::Ordering::Acquire)
        {
            self.clear_remembered_room_best_effort();
        }
    }

    pub fn is_room_owner(&self) -> bool {
        self.active_room
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|r| r.owner)
    }

    pub async fn restore_room(&self) -> Result<Option<VerifiedRoomJoin>, ErrorCode> {
        #[derive(serde::Deserialize)]
        struct Room {
            network_id: String,
            room_name: String,
            role: String,
        }
        let path = self
            .snapshot_floors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .state_dir
            .join("last-room.bin");
        let Some(saved) = read_private_file_bounded(&path, 48)? else {
            return Ok(None);
        };
        if saved.len() != 48 || saved[..32] != self.authority_peer_id.0 {
            return Ok(None);
        }
        let id = hex::encode(&saved[32..]);
        let auth = Some((self.self_peer_hex.as_str(), self.auth_token_hex.as_str()));
        let resp = self
            .send_pooled("GET", "/v1/rooms", auth, &[], None)
            .await?;
        if resp.status != 200 {
            return Err(map_http_error(&resp));
        }
        let rooms: Vec<Room> =
            serde_json::from_slice(&resp.body).map_err(|_| ErrorCode::InvalidFrame)?;
        let Some(room) = rooms.into_iter().find(|r| r.network_id == id) else {
            self.clear_remembered_room_best_effort();
            return Ok(None);
        };
        let resp = self
            .send_pooled(
                "GET",
                &format!("/v1/rooms/{id}/snapshots/latest"),
                auth,
                &[],
                None,
            )
            .await?;
        if matches!(resp.status, 404 | 410) {
            self.clear_remembered_room_best_effort();
            return Ok(None);
        }
        if resp.status != 200 {
            return Err(map_http_error(&resp));
        }
        let snapshot = serde_json::from_slice(&resp.body).map_err(|_| ErrorCode::InvalidFrame)?;
        let owner = room.role == "owner";
        let joined =
            self.verify_envelope(self.begin_room_op(), &id, room.room_name, owner, None, &snapshot)?;
        Ok(Some(joined))
    }

    /// Commit a verified room state only if no newer room operation superseded `joined.epoch`.
    pub fn install_room(&self, joined: &VerifiedRoomJoin) -> Result<(), ErrorCode> {
        if self.room_op_epoch.load(Ordering::Acquire) != joined.epoch {
            return Err(ErrorCode::Busy);
        }
        let floor = self.snapshot_floor(joined.network_id);
        let mut verifier = SnapshotVerifier::new(
            self.authority_peer_id,
            joined.network_id,
            floor.saturating_sub(1),
        )?;
        let signed = SignedSnapshot::decode_frame(Bytes::from(joined.signed_bytes.clone()))?;
        let snap = verifier.apply(&signed, unix_now_secs()?)?;
        self.advance_snapshot_floor(joined.network_id, snap.version)?;
        let mut guard = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
        if self.room_op_epoch.load(Ordering::Acquire) != joined.epoch {
            return Err(ErrorCode::Busy);
        }
        let meta = extract_peer_meta(snap, self.self_peer_id)?;
        self.remember_room(Some(joined.network_id))?;
        self.pending_room_clear
            .store(false, std::sync::atomic::Ordering::Release);
        self.candidates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let installed = self.installed_room_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        *guard = Some(ActiveRoom {
            owner: joined.owner,
            epoch: installed,
            network_id: joined.network_id,
            room_name: joined.room_name.clone(),
            room_code: joined.room_code.clone(),
            subnet_cidr: snap.subnet_cidr.clone(),
            local_virtual_ip: meta.local_vip,
            local_allow_files: meta.local_allow_files,
            current_peers: joined.peers.clone(),
            denied_peers: meta.denied_peers,
            member_vips: meta.member_vips,
            peer_meta: meta.peer_meta,
            verifier: Arc::new(RwLock::new(verifier)),
            last_signed_bytes: joined.signed_bytes.clone(),
        });
        drop(guard);
        self.room_notify.notify_waiters();
        Ok(())
    }

    pub async fn owner_action(
        &self,
        cmd: &ara_proto::ipc::v2::CommandV2,
    ) -> Result<Option<String>, ErrorCode> {
        use ara_proto::ipc::v2::CommandV2;
        if !self.is_room_owner() {
            return Err(ErrorCode::Forbidden);
        }
        let ctx = self.active_room_mesh_context().ok_or(ErrorCode::NotFound)?;
        let base = format!("/v1/rooms/{}", hex::encode(ctx.network_id));
        let (method, path, retry_policy, idem_key) = match cmd {
            CommandV2::RotateRoomCode(()) => (
                "POST",
                format!("{base}/room-code/rotate"),
                PoolRetryPolicy::FreshNoRetry,
                None,
            ),
            CommandV2::KickMember(peer) if peer.len() == 32 => (
                "DELETE",
                format!("{base}/members/{}", hex::encode(peer)),
                PoolRetryPolicy::SafeOrIdempotent,
                Some(generate_idempotency_key()?),
            ),
            CommandV2::DeleteRoom(()) => ("DELETE", base, PoolRetryPolicy::FreshNoRetry, None),
            _ => return Err(ErrorCode::InvalidFrame),
        };
        let extra = idem_key
            .as_deref()
            .map(|k| vec![("Idempotency-Key", k)])
            .unwrap_or_default();
        let resp = self
            .send_pooled_with_policy(
                method,
                &path,
                Some((&self.self_peer_hex, &self.auth_token_hex)),
                &extra,
                None,
                retry_policy,
            )
            .await?;
        if !matches!(resp.status, 200 | 204) {
            return Err(map_http_error(&resp));
        }
        let mut active = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
        let room = active
            .as_mut()
            .filter(|r| r.epoch == ctx.epoch)
            .ok_or(ErrorCode::Busy)?;
        if matches!(cmd, CommandV2::RotateRoomCode(())) {
            #[derive(Deserialize)]
            struct Rotated {
                room_code: String,
            }
            let v: Rotated =
                serde_json::from_slice(&resp.body).map_err(|_| ErrorCode::InvalidFrame)?;
            if v.room_code.len() != 6 || !v.room_code.bytes().all(|c| c.is_ascii_digit()) {
                return Err(ErrorCode::InvalidFrame);
            }
            room.room_code = Some(v.room_code.clone());
            return Ok(Some(v.room_code));
        }
        if matches!(cmd, CommandV2::DeleteRoom(())) {
            *active = None;
            self.candidates
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            drop(active);
            self.room_notify.notify_waiters();
            self.clear_remembered_room_best_effort();
            return Ok(None);
        }
        drop(active);
        self.room_notify.notify_waiters();
        Ok(None)
    }

    /// Keep the local room until the server confirms departure.
    pub async fn leave_room(&self, epoch: u64) -> Result<(), ErrorCode> {
        let nid_hex = {
            let guard = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
            if self.room_op_epoch.load(Ordering::Acquire) != epoch {
                return Err(ErrorCode::Busy);
            }
            guard.as_ref().map(|r| hex::encode(r.network_id))
        };
        if let Some(nid_hex) = nid_hex {
            let path = format!("/v1/rooms/{nid_hex}/leave");
            let resp = self
                .send_pooled_with_policy(
                    "POST",
                    &path,
                    Some((&self.self_peer_hex, &self.auth_token_hex)),
                    &[],
                    None,
                    PoolRetryPolicy::FreshNoRetry,
                )
                .await?;
            if !matches!(resp.status, 200 | 204 | 404 | 410) {
                return Err(map_http_error(&resp));
            }
        }
        let mut guard = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
        if self.room_op_epoch.load(Ordering::Acquire) != epoch {
            return Err(ErrorCode::Busy);
        }
        *guard = None;
        self.candidates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        drop(guard);
        self.room_notify.notify_waiters();
        self.clear_remembered_room_best_effort();
        Ok(())
    }

    /// Update room-level `allow_files` ACL for a member via `ara-control` (owner-only).
    /// Passing an all-zero `PeerId` targets this daemon's own device in the active room.
    pub async fn set_file_grant(
        &self,
        target: PeerId,
        allow_files: bool,
        ttl_secs: u64,
    ) -> Result<(), ErrorCode> {
        let expires_at_unix_secs = if allow_files {
            let ttl = if ttl_secs == 0 {
                3600
            } else {
                ttl_secs.min(86_400)
            };
            Some(unix_now_secs()?.saturating_add(ttl))
        } else {
            None
        };
        self.set_file_grant_with_expiry(target, allow_files, expires_at_unix_secs)
            .await
    }

    /// Update room-level `allow_files` ACL with an explicit optional expiry (`None` = lifetime/revoke).
    pub async fn set_file_grant_with_expiry(
        &self,
        target: PeerId,
        allow_files: bool,
        expires_at_unix_secs: Option<u64>,
    ) -> Result<(), ErrorCode> {
        let (epoch, network_id) = {
            let guard = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
            let Some(room) = guard.as_ref() else {
                return Err(ErrorCode::NotFound);
            };
            (room.epoch, room.network_id)
        };
        self.set_file_grant_for_room(epoch, network_id, target, allow_files, expires_at_unix_secs)
            .await
    }

    /// Update room-level `allow_files` ACL pinned strictly to `(expected_epoch, expected_network_id)`.
    pub async fn set_file_grant_for_room(
        &self,
        expected_epoch: u64,
        expected_network_id: [u8; 16],
        target: PeerId,
        allow_files: bool,
        expires_at_unix_secs: Option<u64>,
    ) -> Result<(), ErrorCode> {
        let (verifier, before_version) = {
            let guard = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
            let Some(room) = guard.as_ref() else {
                return Err(ErrorCode::NotFound);
            };
            if room.epoch != expected_epoch || room.network_id != expected_network_id {
                return Err(ErrorCode::Busy);
            }
            let before = room
                .verifier
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .highest_version();
            (room.verifier.clone(), before)
        };
        let resolved_target = if target.0 == [0u8; 32] {
            self.self_peer_id
        } else {
            target
        };
        let target_hex = hex::encode(resolved_target.0);
        let path = format!("/v1/rooms/{}/file-grants", hex::encode(expected_network_id));
        let payload = serde_json::to_vec(&SetFileGrantReq {
            target_peer_id: &target_hex,
            allow_files,
            expires_at_unix_secs,
        })
        .map_err(|_| ErrorCode::InvalidFrame)?;
        let idem_key = generate_idempotency_key()?;
        let resp = self
            .send_pooled(
                "PUT",
                &path,
                Some((&self.self_peer_hex, &self.auth_token_hex)),
                &[("Idempotency-Key", &idem_key)],
                Some(&payload),
            )
            .await?;
        if resp.status != 200 {
            return Err(map_http_error(&resp));
        }
        let env: SnapshotEnvelopeDto =
            serde_json::from_slice(&resp.body).map_err(|_| ErrorCode::InvalidFrame)?;
        if parse_hex_fixed::<16>(&env.network_id)? != expected_network_id {
            return Err(ErrorCode::Forbidden);
        }
        if parse_hex_fixed::<32>(&env.authority_peer_id)? != self.authority_peer_id.0 {
            return Err(ErrorCode::Unauthenticated);
        }
        let signed_bytes =
            hex::decode(env.signed_snapshot_hex.trim()).map_err(|_| ErrorCode::InvalidFrame)?;
        let signed = SignedSnapshot::decode_frame(Bytes::from(signed_bytes.clone()))?;
        let now = unix_now_secs()?;
        let pre_ver = verifier
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .highest_version();
        let mut scratch =
            SnapshotVerifier::new(self.authority_peer_id, expected_network_id, pre_ver)?;
        match scratch.apply(&signed, now) {
            Ok(snap) => {
                // Persist anti-rollback floor before mutating in-memory verifier or room state.
                self.advance_snapshot_floor(expected_network_id, snap.version)?;
            }
            Err(ErrorCode::Rollback) => {}
            Err(e) => return Err(e),
        }
        let mut guard = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(room) = guard.as_mut()
            && room.epoch == expected_epoch
            && room.network_id == expected_network_id
        {
            let mut vguard = verifier.write().unwrap_or_else(|e| e.into_inner());
            match vguard.apply(&signed, now) {
                Ok(snap) => match extract_remote_peers(snap, self.self_peer_id) {
                    Ok(peers) => {
                        let meta = extract_peer_meta(snap, self.self_peer_id)?;
                        room.last_signed_bytes = signed_bytes;
                        room.subnet_cidr = snap.subnet_cidr.clone();
                        room.current_peers = peers;
                        room.local_virtual_ip = meta.local_vip;
                        room.local_allow_files = meta.local_allow_files;
                        room.denied_peers = meta.denied_peers;
                        room.member_vips = meta.member_vips;
                        room.peer_meta = meta.peer_meta;
                        drop(vguard);
                        drop(guard);
                        self.room_notify.notify_waiters();
                    }
                    Err(ErrorCode::Forbidden) => {
                        drop(vguard);
                        *guard = None;
                        self.candidates
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clear();
                        drop(guard);
                        self.room_notify.notify_waiters();
                        self.clear_remembered_room_best_effort();
                        return Err(ErrorCode::Forbidden);
                    }
                    Err(e) => return Err(e),
                },
                Err(ErrorCode::Rollback) => {
                    // `apply` already verified the authority signature and network_id before
                    // rejecting the version. Tolerate only a strictly newer snapshot superseded
                    // by a concurrent `poll_latest_snapshot` while this PUT was in flight.
                    let snap = NetworkSnapshot::decode(signed.payload.clone())
                        .map_err(|_| ErrorCode::InvalidFrame)?;
                    if snap.expires_at_unix_secs <= now {
                        return Err(ErrorCode::Expired);
                    }
                    if snap.version > before_version
                        && vguard.highest_version() >= snap.version
                        && vguard.current(now).is_ok()
                    {
                        // Keep the strictly newer snapshot and `last_signed_bytes` intact.
                    } else {
                        return Err(ErrorCode::Rollback);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Publish this daemon's QUIC candidate endpoint to `ara-control` for the active room.
    pub async fn upsert_quic_candidate(
        &self,
        network_id: [u8; 16],
        generation: u64,
        addr: SocketAddr,
        ttl_secs: u64,
    ) -> Result<(), ErrorCode> {
        self.upsert_quic_candidates_multi(network_id, generation, &[addr], ttl_secs)
            .await
    }

    /// Publish up to 16 QUIC candidate endpoints (direct LAN, reflexive WAN, explicit public).
    pub async fn upsert_quic_candidates_multi(
        &self,
        network_id: [u8; 16],
        generation: u64,
        addrs: &[SocketAddr],
        ttl_secs: u64,
    ) -> Result<(), ErrorCode> {
        if !(5..=120).contains(&ttl_secs) || addrs.is_empty() {
            return Err(ErrorCode::InvalidFrame);
        }
        let require_loopback = !self.endpoint.is_tls() && self.endpoint.is_loopback();
        let mut candidates = Vec::new();
        for (idx, addr) in addrs.iter().copied().take(16).enumerate() {
            if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
                continue;
            }
            if require_loopback && !addr.ip().is_loopback() {
                continue;
            }
            candidates.push(CandidateEndpointReq {
                addr,
                transport: "quic",
                priority: 120u32.saturating_sub(idx as u32 * 10),
            });
        }
        if candidates.is_empty() {
            return Err(ErrorCode::Forbidden);
        }
        let path = format!("/v1/rooms/{}/candidates", hex::encode(network_id));
        let payload = serde_json::to_vec(&UpsertCandidatesReq {
            generation,
            ttl_secs,
            candidates,
        })
        .map_err(|_| ErrorCode::InvalidFrame)?;
        let idem_key = generate_idempotency_key()?;
        let resp = self
            .send_pooled(
                "PUT",
                &path,
                Some((&self.self_peer_hex, &self.auth_token_hex)),
                &[("Idempotency-Key", &idem_key)],
                Some(&payload),
            )
            .await?;
        if resp.status != 200 {
            let err = map_http_error(&resp);
            if err == ErrorCode::Rollback {
                let _ = self.next_candidate_generation();
            }
            return Err(err);
        }
        Ok(())
    }

    /// Fetch the highest-priority valid QUIC candidate endpoint per remote room peer.
    pub async fn list_quic_candidates(
        &self,
        network_id: [u8; 16],
    ) -> Result<Vec<(PeerId, SocketAddr)>, ErrorCode> {
        Ok(self
            .list_quic_candidates_multi(network_id)
            .await?
            .into_iter()
            .filter_map(|(peer, addrs)| addrs.first().copied().map(|a| (peer, a)))
            .collect())
    }

    /// Fetch all valid QUIC candidate endpoints per remote room peer, sorted highest priority first.
    pub async fn list_quic_candidates_multi(
        &self,
        network_id: [u8; 16],
    ) -> Result<Vec<(PeerId, Vec<SocketAddr>)>, ErrorCode> {
        let base_path = format!("/v1/rooms/{}/candidates", hex::encode(network_id));
        let limit = ara_proto::control::MAX_CANDIDATES_PAGE_LIMIT;
        let max_pages = MAX_CANDIDATE_PEERS.div_ceil(limit);
        let epoch = self.active_room_epoch();
        let mut collected: Vec<CandidateLeaseResp> = Vec::new();
        let mut after_cursor: Option<String> = None;
        let mut prev_last_peer: Option<[u8; 32]> = None;
        let mut offline_fallback = false;

        for page_idx in 0..max_pages {
            let path = match &after_cursor {
                Some(cursor) => format!("{base_path}?after_peer_id={cursor}&limit={limit}"),
                None => format!("{base_path}?limit={limit}"),
            };
            let response = self
                .send_pooled(
                    "GET",
                    &path,
                    Some((&self.self_peer_hex, &self.auth_token_hex)),
                    &[],
                    None,
                )
                .await;
            match response {
                Ok(resp) if resp.status == 200 => {
                    let page: Vec<CandidateLeaseResp> =
                        serde_json::from_slice(&resp.body).map_err(|_| ErrorCode::InvalidFrame)?;
                    let page_len = page.len();
                    let next_cursor = resp.next_cursor;
                    let first_peer = page
                        .first()
                        .and_then(|l| parse_hex_fixed::<32>(&l.peer_id).ok());
                    let last_peer = page
                        .last()
                        .and_then(|l| parse_hex_fixed::<32>(&l.peer_id).ok());
                    let monotonic = match (prev_last_peer, first_peer, last_peer) {
                        (Some(prev), Some(first), Some(last)) => first > prev && last >= first,
                        (None, _, _) => true,
                        _ => false,
                    };
                    if !monotonic && page_idx > 0 {
                        break;
                    }
                    collected.extend(page);
                    // Stop cleanly if fewer than `limit`, more than `limit` (older v0.2.12 server
                    // ignored pagination), or server sent no next cursor.
                    if page_len < limit || page_len > limit || next_cursor.is_none() {
                        break;
                    }
                    let Some(next) = next_cursor else {
                        break;
                    };
                    let Ok(next_peer) = parse_hex_fixed::<32>(&next) else {
                        break;
                    };
                    if prev_last_peer.is_some_and(|prev| next_peer <= prev) {
                        break;
                    }
                    prev_last_peer = Some(next_peer);
                    after_cursor = Some(next);
                }
                Err(ErrorCode::Busy | ErrorCode::Unspecified | ErrorCode::NotFound)
                    if page_idx == 0 =>
                {
                    offline_fallback = true;
                    break;
                }
                Ok(resp) => {
                    let active = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
                    let same_room = active
                        .as_ref()
                        .is_some_and(|r| r.network_id == network_id && Some(r.epoch) == epoch);
                    if same_room {
                        self.candidates
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clear();
                    }
                    return Err(map_http_error(&resp));
                }
                Err(e) => return Err(e),
            }
        }

        let now = unix_now_secs()?;
        let active = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
        let same_room = active
            .as_ref()
            .is_some_and(|r| r.network_id == network_id && Some(r.epoch) == epoch);
        let mut cache = self.candidates.lock().unwrap_or_else(|e| e.into_inner());
        let leases = if offline_fallback && same_room {
            cache.retain(|l| l.lease_expires_at_unix_secs > now);
            cache.clone()
        } else {
            if same_room {
                *cache = collected
                    .iter()
                    .filter(|l| {
                        l.lease_expires_at_unix_secs > now
                            && l.lease_expires_at_unix_secs <= now + 120
                    })
                    .take(MAX_CANDIDATE_PEERS)
                    .cloned()
                    .collect();
            }
            collected
        };
        drop(cache);
        drop(active);
        let require_loopback = !self.endpoint.is_tls() && self.endpoint.is_loopback();
        let mut by_peer: BTreeMap<[u8; 32], Vec<(u32, SocketAddr)>> = BTreeMap::new();
        for lease in leases {
            if lease.lease_expires_at_unix_secs != 0 && lease.lease_expires_at_unix_secs <= now {
                continue;
            }
            let Ok(raw_peer) = parse_hex_fixed::<32>(&lease.peer_id) else {
                continue;
            };
            let peer_id = PeerId(raw_peer);
            if peer_id == self.self_peer_id {
                continue;
            }
            if !by_peer.contains_key(&raw_peer) && by_peer.len() >= MAX_CANDIDATE_PEERS {
                continue;
            }
            let entry = by_peer.entry(raw_peer).or_default();
            for cand in lease.candidates {
                if cand.transport != "quic"
                    || cand.addr.port() == 0
                    || cand.addr.ip().is_unspecified()
                    || cand.addr.ip().is_multicast()
                {
                    continue;
                }
                if require_loopback && !cand.addr.ip().is_loopback() {
                    continue;
                }
                if !entry.iter().any(|(_, a)| *a == cand.addr) {
                    entry.push((cand.priority, cand.addr));
                }
            }
        }
        Ok(by_peer
            .into_iter()
            .filter_map(|(raw, mut list)| {
                if list.is_empty() {
                    None
                } else {
                    list.sort_by_key(|b| std::cmp::Reverse(b.0));
                    Some((PeerId(raw), list.into_iter().map(|(_, a)| a).collect()))
                }
            })
            .collect())
    }

    pub async fn redeem_passkey_into_active(
        &self,
        epoch: u64,
        tok: &PasskeyToken,
    ) -> Result<Option<VerifiedRoomJoin>, ErrorCode> {
        if tok.authority_peer_id != self.authority_peer_id
            || ControlEndpoint::parse(&tok.control_url)?.canonical_url
                != self.endpoint.canonical_url
        {
            return Err(ErrorCode::Unauthenticated);
        }
        let secret_hex = tok.secret_hex();
        let payload = serde_json::to_vec(&RedeemPasskeyReq {
            peer_id: &self.self_peer_hex,
            display_name: &self.display_name,
            passkey_secret_hex: &secret_hex,
        })
        .map_err(|_| ErrorCode::InvalidFrame)?;
        let (pop_ts, pop_sig) =
            build_pop_headers(&self.device_key, "POST", "/v1/passkeys/redeem", &payload)?;
        let resp = self
            .send_pooled_with_policy(
                "POST",
                "/v1/passkeys/redeem",
                Some((&self.self_peer_hex, &self.auth_token_hex)),
                &[("x-ara-pop-ts", &pop_ts), ("x-ara-pop-sig", &pop_sig)],
                Some(&payload),
                PoolRetryPolicy::FreshNoRetry,
            )
            .await?;
        if resp.status != 200 {
            return Err(map_http_error(&resp));
        }
        let body: RedeemPasskeyResp =
            serde_json::from_slice(&resp.body).map_err(|_| ErrorCode::InvalidFrame)?;
        if let Some(room) = body.room {
            let owner = self
                .resolve_joined_owner(&room.network_id, room.role.as_deref())
                .await;
            Ok(Some(self.verify_envelope(
                epoch,
                &room.network_id,
                room.room_name,
                owner,
                None,
                &room.snapshot,
            )?))
        } else {
            Ok(None)
        }
    }

    pub async fn upsert_relay_allocation(
        &self,
        network_id: [u8; 16],
        allocation_id: u64,
        relay_udp_endpoint: Option<SocketAddr>,
        ttl_secs: u64,
        proof: Option<([u8; 16], u64, [u8; 16])>,
    ) -> Result<u64, ErrorCode> {
        let path = format!("/v1/rooms/{}/relay-allocation", hex::encode(network_id));
        let (proof_boot_id_hex, proof_ttl_ms, proof_mac_hex) = match proof {
            Some((boot_id, ttl_ms, mac)) => (
                Some(hex::encode(boot_id)),
                Some(ttl_ms),
                Some(hex::encode(mac)),
            ),
            None => (None, None, None),
        };
        let payload = serde_json::to_vec(&UpsertRelayAllocReq {
            allocation_id,
            relay_udp_endpoint,
            ttl_secs,
            proof_boot_id_hex,
            proof_ttl_ms,
            proof_mac_hex,
        })
        .map_err(|_| ErrorCode::InvalidFrame)?;
        let resp = self
            .send_pooled(
                "PUT",
                &path,
                Some((&self.self_peer_hex, &self.auth_token_hex)),
                &[],
                Some(&payload),
            )
            .await?;
        if resp.status != 200 {
            return Err(map_http_error(&resp));
        }
        let body: UpsertRelayAllocResp =
            serde_json::from_slice(&resp.body).map_err(|_| ErrorCode::InvalidFrame)?;
        Ok(body.expires_at_unix_secs)
    }

    pub async fn request_relay_route(
        &self,
        network_id: [u8; 16],
        target: PeerId,
    ) -> Result<RelayRouteInfo, ErrorCode> {
        let path = format!("/v1/rooms/{}/relay-routes", hex::encode(network_id));
        let target_hex = hex::encode(target.0);
        let payload = serde_json::to_vec(&RequestRelayRouteReq {
            target_peer_id: &target_hex,
        })
        .map_err(|_| ErrorCode::InvalidFrame)?;
        let resp = self
            .send_pooled(
                "POST",
                &path,
                Some((&self.self_peer_hex, &self.auth_token_hex)),
                &[],
                Some(&payload),
            )
            .await?;
        if resp.status != 200 {
            return Err(map_http_error(&resp));
        }
        let dto: RelayRouteLeaseResp =
            serde_json::from_slice(&resp.body).map_err(|_| ErrorCode::InvalidFrame)?;
        parse_relay_route_dto(dto)
    }

    pub async fn list_relay_routes(
        &self,
        network_id: [u8; 16],
    ) -> Result<Vec<RelayRouteInfo>, ErrorCode> {
        let path = format!("/v1/rooms/{}/relay-routes", hex::encode(network_id));
        let resp = self
            .send_pooled(
                "GET",
                &path,
                Some((&self.self_peer_hex, &self.auth_token_hex)),
                &[],
                None,
            )
            .await?;
        if resp.status != 200 {
            return Err(map_http_error(&resp));
        }
        let list: Vec<RelayRouteLeaseResp> =
            serde_json::from_slice(&resp.body).map_err(|_| ErrorCode::InvalidFrame)?;
        Ok(list
            .into_iter()
            .filter_map(|d| parse_relay_route_dto(d).ok())
            .collect())
    }

    pub async fn request_tcp_bridge_ticket(
        &self,
        network_id: [u8; 16],
        target: PeerId,
    ) -> Result<TcpBridgeTicketInfo, ErrorCode> {
        self.request_tcp_bridge_ticket_replacing(network_id, target, None)
            .await
    }

    pub async fn request_tcp_bridge_ticket_replacing(
        &self,
        network_id: [u8; 16],
        target: PeerId,
        replace_pair_id: Option<[u8; 16]>,
    ) -> Result<TcpBridgeTicketInfo, ErrorCode> {
        let path = format!("/v1/rooms/{}/tcp-bridge-tickets", hex::encode(network_id));
        let target_hex = hex::encode(target.0);
        let mut body = serde_json::json!({ "target_peer_id": target_hex });
        if let Some(pid) = replace_pair_id {
            body["replace_pair_id_hex"] = serde_json::Value::String(hex::encode(pid));
        }
        let payload = serde_json::to_vec(&body).map_err(|_| ErrorCode::InvalidFrame)?;
        let resp = self
            .send_pooled(
                "POST",
                &path,
                Some((&self.self_peer_hex, &self.auth_token_hex)),
                &[],
                Some(&payload),
            )
            .await?;
        if resp.status != 200 {
            return Err(map_http_error(&resp));
        }
        let dto: TcpBridgeTicketResp =
            serde_json::from_slice(&resp.body).map_err(|_| ErrorCode::InvalidFrame)?;
        parse_tcp_bridge_ticket_dto(dto)
    }

    pub async fn list_tcp_bridge_tickets(
        &self,
        network_id: [u8; 16],
    ) -> Result<Vec<TcpBridgeTicketInfo>, ErrorCode> {
        let path = format!("/v1/rooms/{}/tcp-bridge-tickets", hex::encode(network_id));
        let resp = self
            .send_pooled(
                "GET",
                &path,
                Some((&self.self_peer_hex, &self.auth_token_hex)),
                &[],
                None,
            )
            .await?;
        if resp.status != 200 {
            return Err(map_http_error(&resp));
        }
        let list: Vec<TcpBridgeTicketResp> =
            serde_json::from_slice(&resp.body).map_err(|_| ErrorCode::InvalidFrame)?;
        Ok(list
            .into_iter()
            .filter_map(|d| parse_tcp_bridge_ticket_dto(d).ok())
            .collect())
    }

    /// Update peer-to-peer network ACL rule in the active room (`PUT /v1/rooms/{net_id}/acl`).
    pub async fn set_network_acl(
        &self,
        src_peer: PeerId,
        dst_peer: PeerId,
        allow_network: bool,
    ) -> Result<(), ErrorCode> {
        let net_hex = {
            let guard = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
            let room = guard.as_ref().ok_or(ErrorCode::NotFound)?;
            hex::encode(room.network_id)
        };
        let path = format!("/v1/rooms/{net_hex}/acl");
        let body = serde_json::to_vec(&serde_json::json!({
            "src_peer_id": hex::encode(src_peer.0),
            "dst_peer_id": hex::encode(dst_peer.0),
            "allow_network": allow_network,
        }))
        .map_err(|_| ErrorCode::InvalidFrame)?;
        let idem_key = generate_idempotency_key()?;
        let resp = self
            .send_pooled(
                "PUT",
                &path,
                Some((&self.self_peer_hex, &self.auth_token_hex)),
                &[("Idempotency-Key", &idem_key)],
                Some(&body),
            )
            .await?;
        if !matches!(resp.status, 200 | 204) {
            return Err(map_http_error(&resp));
        }
        Ok(())
    }

    /// Poll `/v1/rooms/{network_id}/snapshots/latest.pb` without holding any lock across `.await`.
    pub async fn poll_latest_snapshot(&self) -> Result<PollOutcome, ErrorCode> {
        let (target, current_ver) = {
            let guard = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
            match guard.as_ref() {
                Some(r) => {
                    let ver = r
                        .verifier
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .highest_version();
                    (
                        Some(PollTarget {
                            epoch: r.epoch,
                            network_id_hex: hex::encode(r.network_id),
                            last_signed_bytes: r.last_signed_bytes.clone(),
                        }),
                        ver,
                    )
                }
                None => (None, 0),
            }
        };
        let Some(target) = target else {
            self.flush_pending_room_clear();
            return Ok(PollOutcome::NoActiveRoom);
        };
        let path = if current_ver > 0 {
            format!(
                "/v1/rooms/{}/snapshots/latest.pb?since_version={current_ver}",
                target.network_id_hex
            )
        } else {
            format!("/v1/rooms/{}/snapshots/latest.pb", target.network_id_hex)
        };
        let resp = self
            .send_pooled(
                "GET",
                &path,
                Some((&self.self_peer_hex, &self.auth_token_hex)),
                &[],
                None,
            )
            .await?;
        if resp.status == 304 {
            let now = unix_now_secs()?;
            let mut guard = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
            let Some(room) = guard.as_mut() else {
                return Ok(PollOutcome::NoActiveRoom);
            };
            if room.epoch != target.epoch {
                return Ok(PollOutcome::StaleEpoch);
            }
            let current_res = {
                let vguard = room.verifier.read().unwrap_or_else(|e| e.into_inner());
                vguard.current(now).map(|_| ())
            };
            return match current_res {
                Ok(()) => Ok(PollOutcome::Unchanged),
                Err(ErrorCode::Expired) => {
                    *guard = None;
                    drop(guard);
                    self.room_notify.notify_waiters();
                    Ok(PollOutcome::Expired {
                        epoch: target.epoch,
                    })
                }
                Err(e) => Err(e),
            };
        }
        if resp.status == 403 || resp.status == 404 || resp.status == 410 {
            let mut guard = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
            if guard.as_ref().is_some_and(|r| r.epoch == target.epoch) {
                *guard = None;
                self.candidates
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clear();
                drop(guard);
                self.room_notify.notify_waiters();
                self.clear_remembered_room_best_effort();
                return Ok(PollOutcome::SelfRevoked {
                    epoch: target.epoch,
                });
            }
            return Ok(PollOutcome::StaleEpoch);
        }
        if resp.status != 200 {
            return Err(map_http_error(&resp));
        }

        let now = unix_now_secs()?;
        let mut guard = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
        let Some(room) = guard.as_mut() else {
            return Ok(PollOutcome::NoActiveRoom);
        };
        if room.epoch != target.epoch {
            return Ok(PollOutcome::StaleEpoch);
        }
        if resp.body == room.last_signed_bytes && resp.body == target.last_signed_bytes {
            let current_res = {
                let vguard = room.verifier.read().unwrap_or_else(|e| e.into_inner());
                vguard.current(now).map(|_| ())
            };
            return match current_res {
                Ok(()) => Ok(PollOutcome::Unchanged),
                Err(ErrorCode::Expired) => {
                    *guard = None;
                    drop(guard);
                    self.room_notify.notify_waiters();
                    Ok(PollOutcome::Expired {
                        epoch: target.epoch,
                    })
                }
                Err(e) => Err(e),
            };
        }
        let signed = SignedSnapshot::decode_frame(Bytes::from(resp.body.clone()))?;
        let (network_id, pre_ver) = {
            let vguard = room.verifier.read().unwrap_or_else(|e| e.into_inner());
            (room.network_id, vguard.highest_version())
        };
        drop(guard);
        let mut scratch = SnapshotVerifier::new(self.authority_peer_id, network_id, pre_ver)?;
        match scratch.apply(&signed, now) {
            Ok(snap) => {
                // Persist anti-rollback floor before mutating in-memory verifier or room state.
                self.advance_snapshot_floor(network_id, snap.version)?;
            }
            Err(ErrorCode::Expired) => {
                let mut guard = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
                if guard.as_ref().is_some_and(|r| r.epoch == target.epoch) {
                    *guard = None;
                    drop(guard);
                    self.room_notify.notify_waiters();
                }
                return Ok(PollOutcome::Expired {
                    epoch: target.epoch,
                });
            }
            Err(e) => return Err(e),
        }
        let mut guard = self.active_room.lock().unwrap_or_else(|e| e.into_inner());
        let Some(room) = guard.as_mut() else {
            return Ok(PollOutcome::NoActiveRoom);
        };
        if room.epoch != target.epoch {
            return Ok(PollOutcome::StaleEpoch);
        }
        let apply_res = {
            let mut vguard = room.verifier.write().unwrap_or_else(|e| e.into_inner());
            vguard.apply(&signed, now).map(|snap| {
                let ver = snap.version;
                let peers_res = extract_remote_peers(snap, self.self_peer_id);
                let meta = extract_peer_meta(snap, self.self_peer_id);
                (peers_res, meta, snap.subnet_cidr.clone(), ver)
            })
        };
        let (peers_res, meta_res, subnet_cidr, _new_ver) = match apply_res {
            Ok(tuple) => tuple,
            Err(ErrorCode::Expired) => {
                *guard = None;
                drop(guard);
                self.room_notify.notify_waiters();
                return Ok(PollOutcome::Expired {
                    epoch: target.epoch,
                });
            }
            Err(e) => return Err(e),
        };
        let peers = match peers_res {
            Ok(list) => list,
            Err(ErrorCode::Forbidden) => {
                *guard = None;
                self.candidates
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clear();
                drop(guard);
                self.room_notify.notify_waiters();
                self.clear_remembered_room_best_effort();
                return Ok(PollOutcome::SelfRevoked {
                    epoch: target.epoch,
                });
            }
            Err(e) => return Err(e),
        };
        let meta = meta_res?;
        room.last_signed_bytes = resp.body;
        room.subnet_cidr = subnet_cidr;
        room.current_peers = peers.clone();
        room.local_virtual_ip = meta.local_vip;
        room.local_allow_files = meta.local_allow_files;
        room.denied_peers = meta.denied_peers;
        room.member_vips = meta.member_vips;
        room.peer_meta = meta.peer_meta;
        let room_name = room.room_name.clone();
        drop(guard);
        self.room_notify.notify_waiters();
        Ok(PollOutcome::Updated {
            epoch: target.epoch,
            room_name,
            peers,
        })
    }
}

fn parse_relay_route_dto(dto: RelayRouteLeaseResp) -> Result<RelayRouteInfo, ErrorCode> {
    Ok(RelayRouteInfo {
        route_id: dto.route_id,
        relay_id: dto.relay_id,
        relay_udp_endpoint: dto.relay_udp_endpoint,
        peer_id: PeerId(parse_hex_fixed::<32>(&dto.peer_id)?),
        tx_handle: dto.tx_handle,
        tx_key: parse_hex_fixed::<32>(&dto.tx_key_hex)?,
        rx_handle: dto.rx_handle,
        rx_key: parse_hex_fixed::<32>(&dto.rx_key_hex)?,
        expires_at_unix_secs: dto.expires_at_unix_secs,
        relay_hops: dto.relay_hops,
    })
}

fn parse_tcp_bridge_ticket_dto(dto: TcpBridgeTicketResp) -> Result<TcpBridgeTicketInfo, ErrorCode> {
    Ok(TcpBridgeTicketInfo {
        pair_id: parse_hex_fixed::<16>(&dto.pair_id_hex)?,
        peer_id: PeerId(parse_hex_fixed::<32>(&dto.peer_id)?),
        bridge_addr: dto.bridge_addr,
        ticket: parse_hex_fixed::<51>(&dto.ticket_hex)?,
        expires_at_unix_secs: dto.expires_at_unix_secs,
    })
}

fn format_member_ip(raw: &[u8]) -> Option<String> {
    if raw.len() == 4 {
        Some(std::net::Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]).to_string())
    } else if raw.len() == 16 {
        let arr: [u8; 16] = raw.try_into().ok()?;
        Some(std::net::Ipv6Addr::from(arr).to_string())
    } else {
        None
    }
}

struct ExtractedPeerMeta {
    local_vip: Option<String>,
    local_allow_files: bool,
    peer_meta: Vec<ara_proto::ipc::v2::PeerMeta>,
    denied_peers: std::collections::HashSet<PeerId>,
    member_vips: Vec<std::net::IpAddr>,
}

fn extract_peer_meta(
    snapshot: &NetworkSnapshot,
    self_peer_id: PeerId,
) -> Result<ExtractedPeerMeta, ErrorCode> {
    let mut local_vip = None;
    let mut local_allow_files = false;
    let mut peer_meta = Vec::with_capacity(snapshot.members.len());
    let mut member_vips = Vec::with_capacity(snapshot.members.len());
    for member in &snapshot.members {
        let id = PeerId(
            member
                .peer_id
                .as_ref()
                .try_into()
                .map_err(|_| ErrorCode::InvalidLength)?,
        );
        let vip = format_member_ip(member.virtual_ip.as_ref());
        if id == self_peer_id {
            local_vip = vip;
            local_allow_files = member.allow_files;
        } else {
            if let Some(ip) = vip
                .as_deref()
                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
            {
                member_vips.push(ip);
            }
            peer_meta.push(ara_proto::ipc::v2::PeerMeta {
                peer_id: Bytes::copy_from_slice(&id.0),
                virtual_ip: vip,
                allow_files: member.allow_files,
            });
        }
    }
    let mut denied_peers = std::collections::HashSet::new();
    for pair in &snapshot.denied_pairs {
        let Ok(a) = <[u8; 32]>::try_from(pair.peer_a.as_ref()) else {
            continue;
        };
        let Ok(b) = <[u8; 32]>::try_from(pair.peer_b.as_ref()) else {
            continue;
        };
        if a == self_peer_id.0 {
            denied_peers.insert(PeerId(b));
        } else if b == self_peer_id.0 {
            denied_peers.insert(PeerId(a));
        }
    }
    Ok(ExtractedPeerMeta {
        local_vip,
        local_allow_files,
        peer_meta,
        denied_peers,
        member_vips,
    })
}

fn extract_remote_peers(
    snapshot: &NetworkSnapshot,
    self_peer_id: PeerId,
) -> Result<Vec<PeerId>, ErrorCode> {
    if snapshot.members.len() > ara_proto::control::MAX_ROOM_MEMBERS {
        return Err(ErrorCode::InvalidLength);
    }
    let mut seen_self = false;
    let mut peers = Vec::with_capacity(snapshot.members.len());
    for member in &snapshot.members {
        let id = PeerId(
            member
                .peer_id
                .as_ref()
                .try_into()
                .map_err(|_| ErrorCode::InvalidLength)?,
        );
        if id == self_peer_id {
            seen_self = true;
            continue;
        }
        peers.push(id);
    }
    if !seen_self {
        return Err(ErrorCode::Forbidden);
    }
    Ok(peers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn no_content_finishes_without_eof_and_preserves_the_next_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let mut stream = ControlStream::Plain(client);
        let (mut server, _) = listener.accept().await.unwrap();
        for (wire, expected) in [
            ("HTTP/1.1 204 No Content\r\n\r\n", 204),
            ("HTTP/1.1 304 Not Modified\r\n\r\n", 304),
            ("HTTP/1.1 304 Not Modified\r\nContent-Length: 4096\r\n\r\n", 304),
            ("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}", 200),
        ] {
            server.write_all(wire.as_bytes()).await.unwrap();
            let (resp, reusable) = timeout(
                std::time::Duration::from_secs(1),
                read_http_response_from_stream(&mut stream, false),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(resp.status, expected);
            assert_eq!(resp.body.is_empty(), matches!(expected, 204 | 304));
            assert!(reusable);
        }
        // C14: 204 with non-zero Content-Length and 304 with trailing body bytes must fail.
        for bad in [
            "HTTP/1.1 204 No Content\r\nContent-Length: 4\r\n\r\nabcd",
            "HTTP/1.1 304 Not Modified\r\nContent-Length: 4\r\n\r\nabcd",
        ] {
            server.write_all(bad.as_bytes()).await.unwrap();
            let err = timeout(
                std::time::Duration::from_secs(1),
                read_http_response_from_stream(&mut stream, false),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(err, ErrorCode::InvalidFrame);
        }
    }

    #[test]
    fn control_server_verifier_accepts_pin_rejects_wrong_self_signed_and_falls_back_to_webpki() {
        let authority = DeviceKey::from_seed(&[0x41; 32]);
        let wrong = DeviceKey::from_seed(&[0x42; 32]);
        let (good_cert, _) = authority
            .tls_identity_for_sans(&["ctrl.example.com".to_owned()])
            .unwrap();
        let (bad_cert, _) = wrong
            .tls_identity_for_sans(&["ctrl.example.com".to_owned()])
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[expect(deprecated, reason = "workspace pins rustls to ring")]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .unwrap();
        let verifier = ControlServerVerifier {
            webpki,
            pinned_authority: Some(authority.peer_id()),
            algorithms: provider.signature_verification_algorithms,
        };
        let server_name = ServerName::try_from("ctrl.example.com").unwrap();
        let now = UnixTime::now();
        assert!(
            verifier
                .verify_server_cert(&good_cert, &[], &server_name, &[], now)
                .is_ok()
        );
        // Non-matching self-signed cert falls through to WebPKI and fails with UnknownIssuer.
        assert!(
            verifier
                .verify_server_cert(&bad_cert, &[], &server_name, &[], now)
                .is_err()
        );
    }

    fn make_test_bridge(addr: SocketAddr, state_dir: &Path, auth_key: &DeviceKey) -> ControlBridge {
        let endpoint = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();
        let dev = DeviceKey::from_seed(&[0x51; 32]);
        let self_peer_id = dev.peer_id();
        ControlBridge {
            endpoint,
            device_key: Arc::new(dev),
            self_peer_id,
            self_peer_hex: hex::encode(self_peer_id.0),
            display_name: "test".to_owned(),
            authority_peer_id: auth_key.peer_id(),
            auth_token_hex: hex::encode([0x77u8; 16]),
            room_op_epoch: AtomicU64::new(0),
            installed_room_epoch: AtomicU64::new(0),
            candidate_gen: AtomicU64::new(1),
            room_notify: Arc::new(Notify::new()),
            active_room: Mutex::new(None),
            pending_room_clear: std::sync::atomic::AtomicBool::new(false),
            candidates: Mutex::new(Vec::new()),
            snapshot_floors: Mutex::new(SnapshotFloorStore::load(state_dir).unwrap()),
            keepalive: tokio::sync::Mutex::new(None),
            bind_if_index: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            resolved_addr: Arc::new(Mutex::new(Some(addr))),
            control_api_range: None,
            control_version: None,
        }
    }

    #[tokio::test]
    async fn p1_pool_retry_policy_room_replay_rotate_and_pagination_compat() {
        use std::sync::atomic::AtomicUsize;

        let authority = DeviceKey::from_seed(&[0x52; 32]);
        let auth_clone = DeviceKey::from_seed(&[0x52; 32]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dir = std::env::temp_dir().join(format!("ara-ctrl-p1-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let bridge = make_test_bridge(addr, &dir, &authority);

        // 1. FreshNoRetry must NOT use keepalive or retry on 0-byte EOF.
        let (stale_client, stale_server) = {
            let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let c = TcpStream::connect(l2.local_addr().unwrap()).await.unwrap();
            let (s, _) = l2.accept().await.unwrap();
            (c, s)
        };
        drop(stale_server);
        *bridge.keepalive.lock().await = Some((0, ControlStream::Plain(stale_client)));

        let hits = Arc::new(AtomicUsize::new(0));
        let seen_idem_keys = Arc::new(Mutex::new(Vec::<String>::new()));
        let mode = Arc::new(Mutex::new("fresh_eof"));
        let server = tokio::spawn({
            let hits = hits.clone();
            let seen_idem_keys = seen_idem_keys.clone();
            let mode = mode.clone();
            let self_pid = bridge.self_peer_id;
            async move {
                loop {
                    let Ok((mut s, _)) = listener.accept().await else {
                        break;
                    };
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    hits.fetch_add(1, Ordering::SeqCst);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    for line in req.lines() {
                        if let Some(v) = line.strip_prefix("idempotency-key:").or_else(|| line.strip_prefix("Idempotency-Key:")) {
                            seen_idem_keys.lock().unwrap().push(v.trim().to_owned());
                        }
                    }
                    let cur = *mode.lock().unwrap();
                    match cur {
                        "fresh_eof" => {
                            // Close immediately with 0 bytes.
                            drop(s);
                        }
                        "keyed_retry" => {
                            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                            let _ = s.write_all(resp.as_bytes()).await;
                        }
                        "room_replay" => {
                            if req.starts_with("POST /v1/rooms ") {
                                let net_id = [0x99u8; 16];
                                let snap = ara_proto::control::NetworkSnapshot {
                                    network_id: net_id.to_vec().into(),
                                    version: 1,
                                    expires_at_unix_secs: unix_now_secs().unwrap() + 600,
                                    members: vec![ara_proto::control::Member {
                                        peer_id: self_pid.0.to_vec().into(),
                                        virtual_ip: vec![100, 64, 0, 1].into(),
                                        allow_files: false,
                                    }],
                                    subnet_cidr: Some("100.64.0.0/24".to_owned()),
                                    denied_pairs: Vec::new(),
                                };
                                let signed = auth_clone.sign_snapshot(&snap).unwrap();
                                let body = serde_json::json!({
                                    "network_id": hex::encode(net_id),
                                    "room_name": "ReplayRoom",
                                    "room_code": "",
                                    "room_code_expires_at_unix_secs": 0,
                                    "snapshot": {
                                        "network_id": hex::encode(net_id),
                                        "authority_peer_id": hex::encode(auth_clone.peer_id().0),
                                        "signed_snapshot_hex": hex::encode(prost::Message::encode_to_vec(&signed))
                                    }
                                })
                                .to_string();
                                let head = format!(
                                    "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nIdempotency-Replayed: true\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = s.write_all(head.as_bytes()).await;
                                let _ = s.write_all(body.as_bytes()).await;
                            } else if req.contains("/room-code/rotate") {
                                let body = serde_json::json!({
                                    "room_code": "654321",
                                    "room_code_expires_at_unix_secs": unix_now_secs().unwrap() + 600
                                })
                                .to_string();
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = s.write_all(head.as_bytes()).await;
                                let _ = s.write_all(body.as_bytes()).await;
                            }
                        }
                        "paged" => {
                            let mk_peer = |i: u8| {
                                let mut pid = [0u8; 32];
                                pid[31] = i;
                                serde_json::json!({
                                    "peer_id": hex::encode(pid),
                                    "generation": 1,
                                    "lease_expires_at_unix_secs": unix_now_secs().unwrap() + 60,
                                    "candidates": [{"addr": format!("127.0.0.1:{}", 5000 + u16::from(i)), "transport": "quic", "priority": 1}]
                                })
                            };
                            if req.contains("after_peer_id=") {
                                let body = serde_json::Value::Array(vec![mk_peer(65)]).to_string();
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = s.write_all(head.as_bytes()).await;
                                let _ = s.write_all(body.as_bytes()).await;
                            } else {
                                let mut cursor = [0u8; 32];
                                cursor[31] = 64;
                                let list: Vec<_> = (1..=64u8).map(mk_peer).collect();
                                let body = serde_json::Value::Array(list).to_string();
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nx-ara-next-cursor: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    hex::encode(cursor),
                                    body.len()
                                );
                                let _ = s.write_all(head.as_bytes()).await;
                                let _ = s.write_all(body.as_bytes()).await;
                            }
                        }
                        "unpaginated_v0212" => {
                            let mut list = Vec::new();
                            for i in 1..=65u8 {
                                let mut pid = [0u8; 32];
                                pid[31] = i;
                                list.push(serde_json::json!({
                                    "peer_id": hex::encode(pid),
                                    "generation": 1,
                                    "lease_expires_at_unix_secs": unix_now_secs().unwrap() + 60,
                                    "candidates": [{"addr": format!("127.0.0.1:{}", 5000 + u16::from(i)), "transport": "quic", "priority": 1}]
                                }));
                            }
                            let body = serde_json::Value::Array(list).to_string();
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = s.write_all(head.as_bytes()).await;
                            let _ = s.write_all(body.as_bytes()).await;
                        }
                        _ => {}
                    }
                }
            }
        });

        let fresh_err = bridge
            .send_pooled_with_policy("POST", "/v1/test", None, &[], Some(b"{}"), PoolRetryPolicy::FreshNoRetry)
            .await
            .err();
        assert_eq!(fresh_err, Some(ErrorCode::Unspecified));
        assert_eq!(hits.load(Ordering::SeqCst), 1, "FreshNoRetry must not retry");

        // 2. SafeOrIdempotent retries once on pooled 0-byte EOF with the exact same Idempotency-Key.
        *mode.lock().unwrap() = "keyed_retry";
        let (stale2, stale2_srv) = {
            let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let c = TcpStream::connect(l2.local_addr().unwrap()).await.unwrap();
            let (s, _) = l2.accept().await.unwrap();
            (c, s)
        };
        drop(stale2_srv);
        *bridge.keepalive.lock().await = Some((0, ControlStream::Plain(stale2)));
        let idem = generate_idempotency_key().unwrap();
        let ok = bridge
            .send_pooled_with_policy(
                "POST",
                "/v1/test",
                None,
                &[("Idempotency-Key", idem.as_str())],
                Some(b"{}"),
                PoolRetryPolicy::SafeOrIdempotent,
            )
            .await
            .unwrap();
        assert_eq!(ok.status, 200);
        assert_eq!(seen_idem_keys.lock().unwrap().last().map(String::as_str), Some(idem.as_str()));

        // 3. POST /v1/rooms replay with empty room_code transparently calls room-code/rotate.
        *mode.lock().unwrap() = "room_replay";
        let epoch = bridge.begin_room_op();
        let joined = bridge
            .create_room_with_subnet(epoch, "ReplayRoom", None)
            .await
            .unwrap();
        assert_eq!(joined.room_code.as_deref(), Some("654321"));

        // 4. Multi-page cursor pagination traverses 2 pages cleanly.
        *mode.lock().unwrap() = "paged";
        let hits_paged = hits.load(Ordering::SeqCst);
        let cands_paged = bridge.list_quic_candidates_multi([0x99u8; 16]).await.unwrap();
        assert_eq!(cands_paged.len(), 65);
        assert_eq!(hits.load(Ordering::SeqCst) - hits_paged, 2);

        // 5. v0.2.12 unpaginated server returning 65 entries without cursor stops in 1 request.
        *mode.lock().unwrap() = "unpaginated_v0212";
        let hits_before = hits.load(Ordering::SeqCst);
        let cands = bridge.list_quic_candidates_multi([0x99u8; 16]).await.unwrap();
        assert_eq!(cands.len(), 65);
        assert_eq!(hits.load(Ordering::SeqCst) - hits_before, 1);

        // 5. P1-10: clear_remembered_room_best_effort sets pending_room_clear when disk write fails
        //    (simulated by replacing last-room.bin with a directory) and flush clears it once removed.
        let last_room_path = dir.join("last-room.bin");
        let _ = fs::remove_file(&last_room_path);
        fs::create_dir_all(&last_room_path).unwrap();
        bridge.clear_remembered_room_best_effort();
        assert!(bridge.pending_room_clear.load(Ordering::Acquire));
        fs::remove_dir_all(&last_room_path).unwrap();
        bridge.flush_pending_room_clear();
        assert!(!bridge.pending_room_clear.load(Ordering::Acquire));

        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    fn sign_test_snapshot(
        authority: &DeviceKey,
        net_id: [u8; 16],
        self_pid: PeerId,
        version: u64,
        allow_files: bool,
    ) -> serde_json::Value {
        let snap = ara_proto::control::NetworkSnapshot {
            network_id: net_id.to_vec().into(),
            version,
            expires_at_unix_secs: unix_now_secs().unwrap() + 600,
            members: vec![ara_proto::control::Member {
                peer_id: self_pid.0.to_vec().into(),
                virtual_ip: vec![100, 64, 0, 1].into(),
                allow_files,
            }],
            subnet_cidr: Some("100.64.0.0/24".to_owned()),
            denied_pairs: Vec::new(),
        };
        let signed = authority.sign_snapshot(&snap).unwrap();
        serde_json::json!({
            "network_id": hex::encode(net_id),
            "authority_peer_id": hex::encode(authority.peer_id().0),
            "signed_snapshot_hex": hex::encode(prost::Message::encode_to_vec(&signed))
        })
    }

    #[tokio::test]
    async fn c11_join_room_recovers_owner_from_role_or_v0212_rooms_list() {
        let authority = DeviceKey::from_seed(&[0xC1; 32]);
        let auth_clone = DeviceKey::from_seed(&[0xC1; 32]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dir = std::env::temp_dir().join(format!("ara-ctrl-c11-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bridge = make_test_bridge(addr, &dir, &authority);
        let net_id = [0x11u8; 16];
        let mode = Arc::new(Mutex::new("with_role"));
        let self_pid = bridge.self_peer_id;
        let server = tokio::spawn({
            let mode = mode.clone();
            async move {
                loop {
                    let Ok((mut s, _)) = listener.accept().await else {
                        break;
                    };
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let cur = *mode.lock().unwrap();
                    let (status, body) = if req.starts_with("POST /v1/rooms/join ") {
                        let mut obj = serde_json::json!({
                            "network_id": hex::encode(net_id),
                            "room_name": "C11",
                            "virtual_ip": "100.64.0.1",
                            "snapshot": sign_test_snapshot(&auth_clone, net_id, self_pid, 1, false),
                        });
                        if cur == "with_role" {
                            obj["role"] = serde_json::json!("owner");
                        }
                        ("200 OK", obj.to_string())
                    } else if cur == "legacy_rooms_ok" {
                        (
                            "200 OK",
                            serde_json::json!([{
                                "network_id": hex::encode(net_id),
                                "room_name": "C11",
                                "role": "owner",
                                "virtual_ip": "100.64.0.1",
                                "snapshot_version": 1
                            }])
                            .to_string(),
                        )
                    } else {
                        ("404 Not Found", "{}".to_owned())
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(head.as_bytes()).await;
                    let _ = s.write_all(body.as_bytes()).await;
                }
            }
        });

        let j1 = bridge.join_room(bridge.begin_room_op(), "123456").await.unwrap();
        assert!(j1.owner);
        bridge.install_room(&j1).unwrap();
        assert!(bridge.is_room_owner());

        *mode.lock().unwrap() = "legacy_rooms_ok";
        let j2 = bridge.join_room(bridge.begin_room_op(), "123456").await.unwrap();
        assert!(j2.owner);

        *mode.lock().unwrap() = "legacy_rooms_404";
        let j3 = bridge.join_room(bridge.begin_room_op(), "123456").await.unwrap();
        assert!(!j3.owner);

        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn c12_snapshot_floor_store_rotates_to_archive_and_fails_closed_on_corruption() {
        let dir = std::env::temp_dir().join(format!("ara-ctrl-c12-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let auth = PeerId([0xC2; 32]);
        let mut store = SnapshotFloorStore::load(&dir).unwrap();
        for i in 0..300u16 {
            let mut nid = [0u8; 16];
            nid[..2].copy_from_slice(&i.to_be_bytes());
            store.advance(auth, nid, 10 + u64::from(i)).unwrap();
        }
        assert!(dir.join(SNAPSHOT_FLOORS_ARCHIVE_FILE_NAME).exists());

        let reloaded = SnapshotFloorStore::load(&dir).unwrap();
        let nid0 = [0u8; 16];
        assert_eq!(reloaded.get(auth, nid0), 10);
        let auth_key = DeviceKey::from_seed(&[0xC2; 32]);
        let snap9 = auth_key
            .sign_snapshot(&ara_proto::control::NetworkSnapshot {
                network_id: nid0.to_vec().into(),
                version: 9,
                expires_at_unix_secs: unix_now_secs().unwrap() + 600,
                members: Vec::new(),
                subnet_cidr: Some("100.64.0.0/24".to_owned()),
                denied_pairs: Vec::new(),
            })
            .unwrap();
        let mut verifier =
            SnapshotVerifier::new(auth_key.peer_id(), nid0, reloaded.get(auth, nid0).saturating_sub(1))
                .unwrap();
        assert_eq!(
            verifier.apply(&snap9, unix_now_secs().unwrap()).unwrap_err(),
            ErrorCode::Rollback
        );

        let arch_path = dir.join(SNAPSHOT_FLOORS_ARCHIVE_FILE_NAME);
        let mut raw = fs::read(&arch_path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;
        fs::write(&arch_path, raw).unwrap();
        assert_eq!(SnapshotFloorStore::load(&dir).err(), Some(ErrorCode::Crypto));
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn c13_failed_room_ops_do_not_break_file_grants_but_install_invalidates_stale_epoch() {
        let authority = DeviceKey::from_seed(&[0xC3; 32]);
        let auth_clone = DeviceKey::from_seed(&[0xC3; 32]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dir = std::env::temp_dir().join(format!("ara-ctrl-c13-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bridge = make_test_bridge(addr, &dir, &authority);
        let net_id = [0x13u8; 16];
        let self_pid = bridge.self_peer_id;
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let (status, body) = if req.starts_with("POST /v1/rooms/join ") {
                    ("404 Not Found", "{}".to_owned())
                } else if req.contains("/leave ") {
                    ("500 Internal Server Error", "{}".to_owned())
                } else if req.starts_with("PUT /v1/rooms/") && req.contains("/file-grants ") {
                    (
                        "200 OK",
                        sign_test_snapshot(&auth_clone, net_id, self_pid, 2, true).to_string(),
                    )
                } else {
                    ("404 Not Found", "{}".to_owned())
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(body.as_bytes()).await;
            }
        });

        let make_join = |epoch: u64, version: u64| {
            let signed = authority
                .sign_snapshot(&ara_proto::control::NetworkSnapshot {
                    network_id: net_id.to_vec().into(),
                    version,
                    expires_at_unix_secs: unix_now_secs().unwrap() + 600,
                    members: vec![ara_proto::control::Member {
                        peer_id: self_pid.0.to_vec().into(),
                        virtual_ip: vec![100, 64, 0, 1].into(),
                        allow_files: false,
                    }],
                    subnet_cidr: Some("100.64.0.0/24".to_owned()),
                    denied_pairs: Vec::new(),
                })
                .unwrap();
            VerifiedRoomJoin {
                epoch,
                network_id: net_id,
                room_name: "C13".to_owned(),
                room_code: None,
                peers: Vec::new(),
                signed_bytes: prost::Message::encode_to_vec(&signed),
                owner: true,
            }
        };
        bridge.install_room(&make_join(bridge.begin_room_op(), 1)).unwrap();
        let ctx1 = bridge.active_room_mesh_context().unwrap();

        assert!(bridge.join_room(bridge.begin_room_op(), "000000").await.is_err());
        assert!(bridge.leave_room(bridge.begin_room_op()).await.is_err());
        bridge
            .set_file_grant_for_room(ctx1.epoch, ctx1.network_id, self_pid, true, None)
            .await
            .unwrap();

        bridge.install_room(&make_join(bridge.begin_room_op(), 3)).unwrap();
        let ctx2 = bridge.active_room_mesh_context().unwrap();
        assert!(ctx2.epoch > ctx1.epoch);
        assert_eq!(
            bridge
                .set_file_grant_for_room(ctx1.epoch, ctx1.network_id, self_pid, false, None)
                .await
                .unwrap_err(),
            ErrorCode::Busy
        );

        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn c15_chunked_streaming_extensions_trailers_trickle_and_bounds() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let mut stream = ControlStream::Plain(client);
        let (mut server, _) = listener.accept().await.unwrap();

        // 1. Chunk extensions + trailers + follow-up Content-Length response on same keep-alive socket.
        let wire1 = concat!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            "5;ext=1\r\nhello\r\n",
            "6;foo=bar\r\n world\r\n",
            "0\r\nX-Checksum: ok\r\n\r\n",
        );
        server.write_all(wire1.as_bytes()).await.unwrap();
        let (r1, reuse1) = read_http_response_from_stream(&mut stream, false)
            .await
            .unwrap();
        assert_eq!(r1.body, b"hello world");
        assert!(reuse1);
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
            .await
            .unwrap();
        let (r2, reuse2) = read_http_response_from_stream(&mut stream, false)
            .await
            .unwrap();
        assert_eq!(r2.body, b"{}");
        assert!(reuse2);

        // 2. 1-byte trickle decodes cleanly.
        let trickle = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        let trickle_writer = tokio::spawn(async move {
            for b in trickle {
                server.write_all(std::slice::from_ref(b)).await.unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            server
        });
        let (r3, reuse3) = read_http_response_from_stream(&mut stream, false)
            .await
            .unwrap();
        assert_eq!(r3.body, b"abc");
        assert!(reuse3);
        let mut server = trickle_writer.await.unwrap();

        // 3. Oversized chunk line and oversized trailer return InvalidLength.
        let bad_chunk_line = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;{}\r\nhello\r\n0\r\n\r\n",
            "x".repeat(1100)
        );
        server.write_all(bad_chunk_line.as_bytes()).await.unwrap();
        assert_eq!(
            read_http_response_from_stream(&mut stream, false)
                .await
                .unwrap_err(),
            ErrorCode::InvalidLength
        );

        let c2 = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let mut s2_client = ControlStream::Plain(c2);
        let (mut s2_srv, _) = listener.accept().await.unwrap();
        let bad_trailer = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Big: {}\r\n\r\n",
            "y".repeat(8200)
        );
        s2_srv.write_all(bad_trailer.as_bytes()).await.unwrap();
        assert_eq!(
            read_http_response_from_stream(&mut s2_client, false)
                .await
                .unwrap_err(),
            ErrorCode::InvalidLength
        );

        // 4. Truncated chunked EOF returns InvalidFrame.
        let c3 = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let mut s3_client = ControlStream::Plain(c3);
        let (mut s3_srv, _) = listener.accept().await.unwrap();
        s3_srv
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhe")
            .await
            .unwrap();
        drop(s3_srv);
        assert_eq!(
            read_http_response_from_stream(&mut s3_client, false)
                .await
                .unwrap_err(),
            ErrorCode::InvalidFrame
        );
        drop(server);
        drop(s2_srv);
    }

    #[tokio::test]
    async fn c16_c17_connect_failover_no_fake_addr_and_ipv4_unmap() {
        let closed_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_l.local_addr().unwrap();
        drop(closed_l);
        let live_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_l.local_addr().unwrap();
        let accept_task = tokio::spawn(async move { live_l.accept().await });
        let (_stream, peer) = connect_addrs_with_budget(
            [closed_addr, live_addr],
            tokio::time::Instant::now() + Duration::from_secs(3),
            0,
        )
        .await
        .unwrap();
        assert_eq!(peer, live_addr);
        let _ = accept_task.await;

        assert_eq!(
            ControlEndpoint::parse("https://ctrl.example.com:8443")
                .unwrap()
                .addr(),
            None
        );

        let norm = normalize_socket_addr("[::ffff:10.10.0.5]:443".parse().unwrap());
        assert_eq!(norm, "10.10.0.5:443".parse::<SocketAddr>().unwrap());
        assert!(
            crate::peer_tun::detect_subnet_conflict(
                "10.10.0.0/24".parse().unwrap(),
                &[],
                &[norm.ip()],
            )
            .is_some()
        );
    }
}
