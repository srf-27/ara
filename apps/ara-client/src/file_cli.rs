//! Headless CLI driver for S5-2 C6 v2 multi-stream persistent file transfer.
//! Operates strictly through `FileGrantStore`, `SnapshotVerifier`, `BoundQuinnSession` (`ALPN_PEER_V2`),
//! and `MultistreamSender` / `MultistreamReceiver` without launching any GUI.

use ara_client::ipc::grants::{FileGrantPurpose, FileGrantStore, current_user_id_hash};
use ara_identity::{BindContext, DeviceKey, SnapshotVerifier};
use ara_proto::{
    ErrorCode, PathId, PeerId, SessionId,
    control::SignedSnapshot,
    file::Offer,
    file_v2::{MAX_LANES, MIN_LANES},
    mux::ALPN_PEER_V2,
};
use ara_transfer::{
    LanePreference, MultistreamConfig, MultistreamReceiver, MultistreamSender, MultistreamSource,
    MultistreamTarget, ReceiveOutcome,
    budget::{BudgetConfig, DeviceTransferBudget},
    prehash_file_and_chunks,
    storage::{LocalPrincipalBinding, TransferTaskKey, file_identity},
};
use ara_transport::{PeerQuinnEndpoint, quinn_client_config, quinn_server_config};
use bytes::Bytes;
use clap::{Args, Subcommand};
use std::{
    fs,
    io::{self, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Subcommand)]
pub enum FileCommand {
    /// Send a local file headlessly using C6 v2 multi-stream transfer and a single-use C7 grant.
    Send(FileSendArgs),
    /// Receive a file headlessly using C6 v2 multi-stream persistent transfer and a C7 grant.
    Receive(FileReceiveArgs),
}

#[derive(Args)]
pub struct FileCommonArgs {
    #[arg(long)]
    pub key_file: PathBuf,
    #[arg(long)]
    pub peer_cert_file: PathBuf,
    #[arg(long)]
    pub peer_id_file: PathBuf,
    #[arg(long)]
    pub authority_id_file: PathBuf,
    #[arg(long)]
    pub snapshot_file: PathBuf,
    #[arg(long)]
    pub network_id_hex: String,
    #[arg(long)]
    pub session_id_hex: String,
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    pub transfer_id: u64,
    #[arg(long, default_value_t = MIN_LANES, value_parser = clap::value_parser!(u8).range(MIN_LANES as i64..=MAX_LANES as i64))]
    pub lanes: u8,
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub timeout_secs: u64,
}

#[derive(Args)]
pub struct FileSendArgs {
    #[command(flatten)]
    pub common: FileCommonArgs,
    #[arg(long)]
    pub remote: SocketAddr,
    #[arg(long)]
    pub source: PathBuf,
    #[arg(long, default_value = "file.bin")]
    pub display_name: String,
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u64).range(1..))]
    pub attempt: u64,
    #[arg(long)]
    pub reconnect_check: bool,
}

#[derive(Args)]
pub struct FileReceiveArgs {
    #[command(flatten)]
    pub common: FileCommonArgs,
    #[arg(long)]
    pub bind: SocketAddr,
    #[arg(long)]
    pub dest: PathBuf,
    #[arg(long)]
    pub state_dir: PathBuf,
    #[arg(long)]
    pub expected_size: u64,
    #[arg(long)]
    pub expected_sha256_hex: String,
    #[arg(long)]
    pub ready_file: Option<PathBuf>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn map_proto_err(code: ErrorCode) -> io::Error {
    let kind = match code {
        ErrorCode::Forbidden | ErrorCode::Unauthenticated | ErrorCode::Rollback => {
            io::ErrorKind::PermissionDenied
        }
        ErrorCode::Expired => io::ErrorKind::TimedOut,
        ErrorCode::NotFound => io::ErrorKind::NotFound,
        ErrorCode::Busy => io::ErrorKind::WouldBlock,
        ErrorCode::Replay => io::ErrorKind::AlreadyExists,
        _ => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, code)
}

fn decode_hex_fixed<const N: usize>(s: &str) -> io::Result<[u8; N]> {
    if s.len() != N * 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid hex field length",
        ));
    }
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid hex character"))?;
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn load_key(path: &Path) -> io::Result<DeviceKey> {
    let bytes = fs::read(path)?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "key file must be 32 bytes"))?;
    Ok(DeviceKey::from_seed(&seed))
}

fn load_peer_id(path: &Path) -> io::Result<PeerId> {
    let bytes = fs::read(path)?;
    let id: [u8; 32] = bytes
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "peer ID file must be 32 bytes"))?;
    Ok(PeerId(id))
}

fn atomic_write_floor_file(dir: &Path, file_name: &str, data: &[u8]) -> io::Result<()> {
    let dir_meta = fs::symlink_metadata(dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "snapshot floor directory must be a regular directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Reject world-writable directories (e.g. /tmp); allow owner-owned 0755/0775 dirs.
        if (dir_meta.mode() & 0o002) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "snapshot floor directory must not be world-writable",
            ));
        }
        #[cfg(target_os = "linux")]
        {
            // SAFETY: geteuid/getegid have no pointer arguments or side effects.
            let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
            if dir_meta.uid() != euid || ((dir_meta.mode() & 0o020) != 0 && dir_meta.gid() != egid)
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "snapshot floor directory is not owned by the current user",
                ));
            }
        }
    }
    let final_path = dir.join(file_name);
    if let Ok(existing) = fs::symlink_metadata(&final_path)
        && (existing.file_type().is_symlink() || !existing.is_file())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "snapshot floor target must be a regular file",
        ));
    }
    let mut nonce = [0u8; 8];
    ara_identity::fill_secure_random(&mut nonce).map_err(map_proto_err)?;
    let tmp_path = dir.join(format!("{file_name}.tmp-{}", encode_hex(&nonce)));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path)?;
    let write_res = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    #[cfg(unix)]
    {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

fn load_verifier(
    authority_path: &Path,
    network_id: [u8; 16],
    snapshot_path: &Path,
) -> io::Result<SnapshotVerifier> {
    let authority = load_peer_id(authority_path)?;
    let signed_raw = fs::read(snapshot_path)?;
    let signed = SignedSnapshot::decode_frame(signed_raw.into()).map_err(map_proto_err)?;
    let floor_dir = snapshot_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let floor_name = format!(".{}.floor", hex::encode(network_id));
    let floor_path = floor_dir.join(&floor_name);
    let prev_floor = match fs::symlink_metadata(&floor_path) {
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.len() != 40 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "snapshot floor file corrupted",
                ));
            }
            let file = fs::File::open(&floor_path)?;
            let mut b = Vec::with_capacity(40);
            std::io::Read::read_to_end(&mut std::io::Read::take(file, 41), &mut b)?;
            if b.len() != 40 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "snapshot floor file corrupted",
                ));
            }
            let expected = blake3::hash(&b[..8]);
            if expected.as_bytes() != &b[8..40] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "snapshot floor checksum mismatch",
                ));
            }
            u64::from_be_bytes(b[..8].try_into().expect("8 bytes"))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };
    let mut verifier =
        SnapshotVerifier::new(authority, network_id, prev_floor).map_err(map_proto_err)?;
    let snap_version = match verifier.apply(&signed, now_secs()) {
        Ok(s) => s.version,
        Err(ErrorCode::Rollback) if prev_floor > 0 => {
            let mut exact = SnapshotVerifier::new(authority, network_id, prev_floor - 1)
                .map_err(map_proto_err)?;
            let v = exact
                .apply(&signed, now_secs())
                .map_err(map_proto_err)?
                .version;
            if v != prev_floor {
                return Err(map_proto_err(ErrorCode::Rollback));
            }
            verifier = exact;
            v
        }
        Err(e) => return Err(map_proto_err(e)),
    };
    if snap_version > prev_floor {
        let mut floor_buf = [0u8; 40];
        let ver_bytes = snap_version.to_be_bytes();
        let hash = blake3::hash(&ver_bytes);
        floor_buf[..8].copy_from_slice(&ver_bytes);
        floor_buf[8..40].copy_from_slice(hash.as_bytes());
        atomic_write_floor_file(floor_dir, &floor_name, &floor_buf)?;
    }
    Ok(verifier)
}

pub fn run(command: FileCommand) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_io()
        .enable_time()
        .build()?;
    match command {
        FileCommand::Send(args) => runtime.block_on(run_send(args)),
        FileCommand::Receive(args) => runtime.block_on(run_receive(args)),
    }
}

fn select_local_bind(remote: SocketAddr) -> SocketAddr {
    match remote {
        SocketAddr::V4(v4) if v4.ip().is_loopback() => {
            SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0))
        }
        SocketAddr::V4(_) => SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(v6) if v6.ip().is_loopback() => {
            SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0))
        }
        SocketAddr::V6(_) => SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
    }
}

async fn run_send(args: FileSendArgs) -> io::Result<()> {
    let c = &args.common;
    let network_id = decode_hex_fixed::<16>(&c.network_id_hex)?;
    let session_id = SessionId(decode_hex_fixed::<16>(&c.session_id_hex)?);
    let key = load_key(&c.key_file)?;
    let peer_id = load_peer_id(&c.peer_id_file)?;
    let peer_cert = fs::read(&c.peer_cert_file)?;
    let verifier = load_verifier(&c.authority_id_file, network_id, &c.snapshot_file)?;

    // Issue and consume a single-use C7 source grant bound to the real OS user identity.
    let user_hash = current_user_id_hash()?;
    let mut grants = FileGrantStore::default();
    let now = Instant::now();
    let issued = grants
        .issue(
            user_hash,
            session_id,
            FileGrantPurpose::SendSource,
            args.source.clone(),
            Duration::from_secs(c.timeout_secs),
            now,
        )
        .map_err(map_proto_err)?;
    let redeemed = grants
        .consume(
            &issued.token,
            user_hash,
            session_id,
            FileGrantPurpose::SendSource,
            now,
        )
        .map_err(map_proto_err)?;

    let mut source_file = fs::File::open(&redeemed.path)?;
    let source_id = file_identity(&source_file)?;
    let (size, sha256, chunk_hashes) =
        prehash_file_and_chunks(&mut source_file).map_err(map_proto_err)?;
    drop(source_file);
    let client_cfg = quinn_client_config(&key, &peer_cert, ALPN_PEER_V2).map_err(map_proto_err)?;
    let local_bind = select_local_bind(args.remote);
    let ep = PeerQuinnEndpoint::client(local_bind, client_cfg).map_err(map_proto_err)?;
    let timeout_dur = Duration::from_secs(c.timeout_secs);
    let sess = ep
        .connect(args.remote, timeout_dur)
        .await
        .map_err(map_proto_err)?;
    let ctx = BindContext {
        network_id,
        session_id,
        path_id: PathId(1),
        generation: 1,
        client: key.peer_id(),
        client_epoch: 1,
        server: peer_id,
        server_epoch: 1,
    };
    let bound = Arc::new(
        sess.authorize(&key, ctx, &verifier, timeout_dur)
            .await
            .map_err(map_proto_err)?,
    );
    let trust = Arc::new(RwLock::new(verifier));

    let task_key = TransferTaskKey {
        network_id,
        sender: key.peer_id(),
        receiver: peer_id,
        transfer_id: c.transfer_id,
    };
    let budget = DeviceTransferBudget::new(BudgetConfig::default());
    let sender = MultistreamSender::new(
        budget,
        MultistreamConfig {
            lanes: LanePreference {
                requested: c.lanes,
                require_exact: false,
            },
            idle_timeout: timeout_dur,
            hard_deadline: Some(Instant::now() + timeout_dur),
            ..Default::default()
        },
    )
    .with_expected_source_identity(source_id)
    .with_precomputed_chunk_hashes(chunk_hashes);
    let trust_clone = trust.clone();
    let bound_clone = bound.clone();
    let send_res = sender
        .send_attempt(
            &bound,
            MultistreamSource {
                task_key,
                attempt: args.attempt,
                offer: Offer {
                    display_name: args.display_name,
                    size,
                    sha256: Bytes::copy_from_slice(&sha256),
                },
                source_path: redeemed.path,
                allow_receipt_shortcut: args.reconnect_check,
                lane_pref: LanePreference {
                    requested: c.lanes,
                    require_exact: false,
                },
            },
            move || {
                trust_clone
                    .read()
                    .map_err(|_| ErrorCode::Forbidden)?
                    .authorize_file(bound_clone.peer(), now_secs())
            },
            None,
        )
        .await;
    let stats = match send_res {
        Ok(stats) => {
            bound.close(ErrorCode::NotFound);
            let _ = tokio::time::timeout(Duration::from_millis(100), ep.wait_idle()).await;
            stats
        }
        Err(err) => {
            bound.close(err);
            let _ = tokio::time::timeout(Duration::from_millis(100), ep.wait_idle()).await;
            return Err(map_proto_err(err));
        }
    };

    let mut out = io::stdout().lock();
    writeln!(
        out,
        "status=ok role=send transfer_id={} attempt={} reused={} transferred={} sha256={}",
        c.transfer_id,
        args.attempt,
        stats.reused,
        stats.transferred,
        encode_hex(&sha256)
    )?;
    out.flush()
}

async fn run_receive(args: FileReceiveArgs) -> io::Result<()> {
    let c = &args.common;
    let network_id = decode_hex_fixed::<16>(&c.network_id_hex)?;
    let session_id = SessionId(decode_hex_fixed::<16>(&c.session_id_hex)?);
    let expected_sha256 = decode_hex_fixed::<32>(&args.expected_sha256_hex)?;
    let key = load_key(&c.key_file)?;
    let peer_id = load_peer_id(&c.peer_id_file)?;
    let peer_cert = fs::read(&c.peer_cert_file)?;
    let verifier = load_verifier(&c.authority_id_file, network_id, &c.snapshot_file)?;

    // Issue and consume a single-use C7 destination grant bound to the real OS user identity.
    let user_hash = current_user_id_hash()?;
    let mut grants = FileGrantStore::default();
    let now = Instant::now();
    let issued = grants
        .issue(
            user_hash,
            session_id,
            FileGrantPurpose::ReceiveDestination,
            args.dest.clone(),
            Duration::from_secs(c.timeout_secs),
            now,
        )
        .map_err(map_proto_err)?;
    let redeemed = grants
        .consume(
            &issued.token,
            user_hash,
            session_id,
            FileGrantPurpose::ReceiveDestination,
            now,
        )
        .map_err(map_proto_err)?;

    let target_name_hash = *blake3::hash(
        redeemed
            .path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .as_bytes(),
    )
    .as_bytes();
    let principal = LocalPrincipalBinding {
        local_user_id: redeemed.user_id_hash,
        target_dir_id: redeemed.dir_identity_hash,
        target_name_hash,
    };

    let server_cfg = quinn_server_config(&key, &peer_cert, ALPN_PEER_V2).map_err(map_proto_err)?;
    let ep = PeerQuinnEndpoint::server(args.bind, server_cfg).map_err(map_proto_err)?;
    let actual_addr = ep.local_addr().map_err(map_proto_err)?;
    if let Some(ready_path) = &args.ready_file {
        fs::write(ready_path, actual_addr.to_string())?;
    }

    let timeout_dur = Duration::from_secs(c.timeout_secs);
    let sess = ep.accept(timeout_dur).await.map_err(map_proto_err)?;
    let ctx = BindContext {
        network_id,
        session_id,
        path_id: PathId(1),
        generation: 1,
        client: peer_id,
        client_epoch: 1,
        server: key.peer_id(),
        server_epoch: 1,
    };
    let bound = Arc::new(
        sess.authorize(&key, ctx, &verifier, timeout_dur)
            .await
            .map_err(map_proto_err)?,
    );
    let trust = Arc::new(RwLock::new(verifier));

    let task_key = TransferTaskKey {
        network_id,
        sender: peer_id,
        receiver: key.peer_id(),
        transfer_id: c.transfer_id,
    };
    let budget = DeviceTransferBudget::new(BudgetConfig::default());
    let receiver = MultistreamReceiver::new(
        budget,
        MultistreamConfig {
            lanes: LanePreference {
                requested: c.lanes,
                require_exact: false,
            },
            idle_timeout: timeout_dur,
            hard_deadline: Some(Instant::now() + timeout_dur),
            ..Default::default()
        },
    );
    let trust_clone = trust.clone();
    let bound_clone = bound.clone();
    let recv_res = receiver
        .receive_attempt(
            &bound,
            MultistreamTarget {
                task_key,
                size: args.expected_size,
                sha256: expected_sha256,
                principal,
                state_dir: args.state_dir,
                dest_path: redeemed.path,
                lane_pref: LanePreference {
                    requested: c.lanes,
                    require_exact: false,
                },
            },
            move || {
                trust_clone
                    .read()
                    .map_err(|_| ErrorCode::Forbidden)?
                    .authorize_file(bound_clone.peer(), now_secs())
            },
            None,
            None,
        )
        .await;
    let outcome = match recv_res {
        Ok(outcome) => {
            let _ = tokio::time::timeout(Duration::from_millis(500), bound.closed()).await;
            outcome
        }
        Err(err) => {
            let _ = tokio::time::timeout(Duration::from_millis(500), bound.closed()).await;
            bound.close(err);
            tokio::task::yield_now().await;
            return Err(map_proto_err(err));
        }
    };

    let (reused, transferred, state) = match outcome {
        ReceiveOutcome::Completed(stats) => (stats.reused, stats.transferred, "completed"),
        ReceiveOutcome::AlreadyPublished => (0, 0, "already_published"),
    };
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "status=ok role=receive state={state} transfer_id={} reused={reused} transferred={transferred} sha256={}",
        c.transfer_id,
        encode_hex(&expected_sha256)
    )?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn select_local_bind_matches_remote_family_and_scope() {
        assert_eq!(
            select_local_bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 4433))),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
        );
        assert_eq!(
            select_local_bind(SocketAddr::from((Ipv4Addr::new(101, 200, 174, 132), 4433))),
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        );
        assert_eq!(
            select_local_bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 4433))),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0))
        );
        assert_eq!(
            select_local_bind(SocketAddr::from((
                "2001:db8::1".parse::<Ipv6Addr>().unwrap(),
                4433
            ))),
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        );
    }

    #[test]
    fn load_verifier_rejects_corrupt_or_tampered_floor_file() {
        let dir = std::env::temp_dir().join(format!("ara-floor-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let authority = DeviceKey::from_seed(&[0x11; 32]);
        let member = DeviceKey::from_seed(&[0x33; 32]);
        let net = [0x22u8; 16];
        let now = now_secs();
        let snap = ara_proto::control::NetworkSnapshot {
            network_id: Bytes::copy_from_slice(&net),
            version: 1,
            expires_at_unix_secs: now + 3600,
            members: vec![ara_proto::control::Member {
                peer_id: Bytes::copy_from_slice(&member.peer_id().0),
                virtual_ip: Bytes::copy_from_slice(&[10, 0, 0, 1]),
                allow_files: false,
            }],
            subnet_cidr: None,
            denied_pairs: Vec::new(),
        };
        let signed = authority.sign_snapshot(&snap).unwrap();
        let auth_path = dir.join("auth.id");
        let snap_path = dir.join("snap.bin");
        fs::write(&auth_path, authority.peer_id().0).unwrap();
        fs::write(&snap_path, ara_proto::Message::encode_to_vec(&signed)).unwrap();

        // First load creates valid 40-byte checksummed floor file.
        load_verifier(&auth_path, net, &snap_path).unwrap();
        let floor_path = dir.join(format!(".{}.floor", hex::encode(net)));
        let raw = fs::read(&floor_path).unwrap();
        assert_eq!(raw.len(), 40);

        // Truncated floor file fails closed.
        fs::write(&floor_path, &raw[..8]).unwrap();
        assert!(load_verifier(&auth_path, net, &snap_path).is_err());

        // Bit-flipped checksummed floor file fails closed.
        let mut tampered = raw;
        tampered[0] ^= 0xFF;
        fs::write(&floor_path, &tampered).unwrap();
        assert!(load_verifier(&auth_path, net, &snap_path).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let public_dir = dir.join("mode-755");
            fs::create_dir_all(&public_dir).unwrap();
            fs::set_permissions(&public_dir, fs::Permissions::from_mode(0o755)).unwrap();
            let pub_snap = public_dir.join("snap.bin");
            fs::write(&pub_snap, ara_proto::Message::encode_to_vec(&signed)).unwrap();
            load_verifier(&auth_path, net, &pub_snap).unwrap();

            let world_dir = dir.join("mode-777");
            fs::create_dir_all(&world_dir).unwrap();
            fs::set_permissions(&world_dir, fs::Permissions::from_mode(0o777)).unwrap();
            let world_snap = world_dir.join("snap.bin");
            fs::write(&world_snap, ara_proto::Message::encode_to_vec(&signed)).unwrap();
            let err = load_verifier(&auth_path, net, &world_snap)
                .err()
                .expect("mode 0777 directory must be rejected");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
