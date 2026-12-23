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
    storage::{LocalPrincipalBinding, TransferTaskKey, sha256_file_and_len},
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

fn load_verifier(
    authority_path: &Path,
    network_id: [u8; 16],
    snapshot_path: &Path,
) -> io::Result<SnapshotVerifier> {
    let authority = load_peer_id(authority_path)?;
    let signed_raw = fs::read(snapshot_path)?;
    let signed = SignedSnapshot::decode_frame(signed_raw.into()).map_err(map_proto_err)?;
    let mut verifier = SnapshotVerifier::new(authority, network_id, 0).map_err(map_proto_err)?;
    verifier.apply(&signed, now_secs()).map_err(map_proto_err)?;
    Ok(verifier)
}

fn hash_file_stream(path: &Path) -> io::Result<(u64, [u8; 32])> {
    sha256_file_and_len(path)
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

    let (size, sha256) = hash_file_stream(&redeemed.path)?;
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
    );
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
}
