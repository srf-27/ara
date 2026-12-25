mod prearranged;

use std::{
    collections::HashMap,
    env,
    future::Future,
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use zeroize::Zeroize;

use ara_control::{
    ControlConfig, ControlState, MemStore, PgStore, Store, build_router,
    model::{
        BootstrapDirectoryConfig, CreatePasskeyRequest, parse_hex_fixed, parse_peer_id,
        random_bytes,
    },
    relay_broker::{RelayBroker, RelayControlConfig},
};
use ara_identity::{DeviceKey, SnapshotVerifier, load_pem_cert_and_key};
use ara_proto::{
    ErrorCode,
    version::{Component, SemVer},
};
use ara_update::{
    ApplyOutcome, UpdateCheckResult, UpdateConfig, check_and_apply, check_update,
    cleanup_stale_backup, resolve_pinned_public_key,
};
use clap::{Parser, Subcommand};
use metrics_exporter_prometheus::PrometheusBuilder;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, mpsc},
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "ara-control",
    version,
    about = "Ara S4-1 multi-region active-active control plane",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[arg(long)]
    bind: Option<SocketAddr>,

    #[arg(long)]
    region: Option<String>,

    #[arg(long, default_value_t = 16)]
    max_db_conns: u32,

    #[arg(long)]
    migrations_dir: Option<PathBuf>,

    #[arg(long, default_value_t = false)]
    migrate_only: bool,

    #[arg(long)]
    bootstrap_json: Option<PathBuf>,

    /// Serve externally prearranged TLS peers using a bounded public profile on stdin.
    #[arg(long, conflicts_with_all = ["migrate_only", "bootstrap_json"])]
    prearranged_profile: bool,

    /// Terminate HTTPS TLS 1.3 using a self-signed cert derived from the authority key.
    #[arg(long, conflicts_with_all = ["prearranged_profile", "tls_cert", "tls_key"])]
    tls_self_signed: bool,

    /// PEM certificate chain path for HTTPS TLS 1.3 termination.
    #[arg(long, requires = "tls_key", conflicts_with = "prearranged_profile")]
    tls_cert: Option<PathBuf>,

    /// PEM private key path for HTTPS TLS 1.3 termination.
    #[arg(long, requires = "tls_cert", conflicts_with = "prearranged_profile")]
    tls_key: Option<PathBuf>,

    /// Additional DNS/IP SAN entries when using `--tls-self-signed`.
    #[arg(long = "tls-san")]
    tls_sans: Vec<String>,

    /// Public HTTPS base URL embedded in minted `.arakey` passkeys.
    #[arg(long)]
    public_url: Option<String>,

    /// Allow open device registration in TLS mode without an enrollment passkey.
    #[arg(long)]
    open_enrollment: bool,

    /// Write a bootstrap enrollment `.arakey` document at startup (never logged).
    #[arg(long)]
    bootstrap_passkey_file: Option<PathBuf>,

    /// Restrict the temporary 30-minute bootstrap `.arakey` download link to a single download.
    #[arg(long, requires = "bootstrap_passkey_file")]
    bootstrap_passkey_download_once: bool,

    /// Disable publishing the temporary 30-minute bootstrap `.arakey` download link.
    #[arg(long, requires = "bootstrap_passkey_file")]
    no_bootstrap_download_link: bool,

    /// Optional dynamic `ara-relayd` logical ID.
    #[arg(long)]
    relay_id: Option<String>,

    /// Optional dynamic `ara-relayd` public UDP endpoint (`host:port` / `ip:port`).
    #[arg(long)]
    relay_udp_endpoint: Option<SocketAddr>,

    /// Optional dynamic `ara-relayd` loopback TCP control endpoint.
    #[arg(long)]
    relay_control_addr: Option<SocketAddr>,

    /// Path to the 64-hex `ara-relayd` admin key file (never passed on argv).
    #[arg(long)]
    relay_admin_key_file: Option<PathBuf>,

    /// Automatically download, verify, install, and restart on compatible GitHub Release updates.
    #[arg(long)]
    auto_update: bool,

    /// Background update check interval in seconds (0 disables automatic checking).
    #[arg(long, default_value_t = 3600)]
    update_check_interval_secs: u64,

    #[command(subcommand)]
    operator: Option<Operator>,
}

#[derive(Subcommand)]
enum Operator {
    /// Probe one authenticated IPv4-loopback control session.
    #[cfg(target_os = "linux")]
    ProbeSessionReady {
        /// Local control listener port. Use the private inherited stdin pipe for the profile.
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
        port: u16,
    },
    /// Allocate a new C1 control domain; never restore a lost authorization floor.
    ProvisionFreshFloor {
        /// Pinned 32-byte Ed25519 authority public key in hex (never a seed).
        #[arg(long)]
        authority_public_key: String,
    },
    /// Check or apply signed GitHub Releases self-updates for `ara-control`.
    Update {
        #[command(subcommand)]
        action: UpdateAction,
    },
    /// Mint server enrollment passkeys and optional 30-minute download links via `ara-control`.
    Passkey {
        #[command(subcommand)]
        action: PasskeyOperatorAction,
    },
}

#[derive(Subcommand)]
enum PasskeyOperatorAction {
    /// Request a new enrollment passkey from a running `ara-control` instance.
    Create {
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        control_url: String,
        #[arg(long, default_value = "")]
        label: String,
        #[arg(long, conflicts_with = "permanent")]
        ttl_secs: Option<u64>,
        #[arg(long)]
        permanent: bool,
        #[arg(long, conflicts_with_all = ["once", "unlimited"])]
        max_uses: Option<u32>,
        #[arg(long, conflicts_with = "unlimited")]
        once: bool,
        #[arg(long)]
        unlimited: bool,
        /// Write the `.arakey` JSON document to a local file.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Also publish a 30-minute temporary download URL on `ara-control`.
        #[arg(long)]
        download_link: bool,
        /// Make the 30-minute temporary download URL single-use.
        #[arg(long, requires = "download_link")]
        download_once: bool,
    },
}

async fn run_passkey_operator_cli(
    action: PasskeyOperatorAction,
) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        PasskeyOperatorAction::Create {
            control_url,
            label,
            ttl_secs,
            permanent,
            max_uses,
            once,
            unlimited,
            out,
            download_link,
            download_once,
        } => {
            let url = format!("{}/v1/passkeys", control_url.trim_end_matches('/'));
            let body = CreatePasskeyRequest {
                label,
                ttl_secs: if permanent { None } else { ttl_secs },
                max_uses: if once {
                    Some(1)
                } else if unlimited {
                    None
                } else {
                    max_uses
                },
                create_download_link: download_link,
                download_once,
            };
            let payload = serde_json::to_vec(&body)?;
            let admin_token = env::var("ARA_CONTROL_ADMIN_TOKEN").ok();
            let rest = url
                .strip_prefix("http://")
                .ok_or("operator CLI connects to local loopback http:// control URL (use SSH forward for remote TLS)")?;
            let (host_port, path) = rest.split_once('/').unwrap_or((rest, ""));
            let addr: SocketAddr = host_port.parse()?;
            if !addr.ip().is_loopback() {
                return Err("operator passkey CLI only permits loopback http:// addresses".into());
            }
            let mut stream = TcpStream::connect(addr).await?;
            let mut req = format!(
                "POST /{path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                payload.len()
            );
            if let Some(tok) = admin_token.as_deref().filter(|s| !s.is_empty()) {
                req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
            }
            req.push_str("\r\n");
            tokio::io::AsyncWriteExt::write_all(&mut stream, req.as_bytes()).await?;
            tokio::io::AsyncWriteExt::write_all(&mut stream, &payload).await?;
            let mut resp_bytes = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut resp_bytes).await?;
            let resp_text = String::from_utf8_lossy(&resp_bytes);
            let (head, resp_body) = resp_text
                .split_once("\r\n\r\n")
                .ok_or("malformed HTTP response from ara-control")?;
            let status_line = head.lines().next().unwrap_or("");
            if !status_line.contains(" 201 ") {
                return Err(
                    format!("ara-control rejected request: {status_line} {resp_body}").into(),
                );
            }
            let created: ara_control::model::CreatePasskeyResponse =
                serde_json::from_str(resp_body)?;
            if let Some(path) = out {
                write_secret_file(&path, &created.arakey_document)?;
                println!("key_id={} written={}", created.key_id, path.display());
            } else {
                println!("key_id={} token={}", created.key_id, created.passkey_token);
            }
            if let Some(dl) = created.download_url {
                println!(
                    "download_url={dl} expires_at_unix_secs={}",
                    created.download_expires_at_unix_secs.unwrap_or(0)
                );
            }
        }
    }
    Ok(())
}

#[derive(Subcommand)]
enum UpdateAction {
    /// Check GitHub Releases for a newer compatible `ara-control` version.
    Check {
        #[arg(long)]
        public_key_hex: Option<String>,
    },
    /// Download, verify, smoke-check, and atomically install a newer `ara-control` binary.
    Apply {
        #[arg(long)]
        public_key_hex: Option<String>,
    },
}

async fn run_update_cli(action: UpdateAction) -> Result<(), Box<dyn std::error::Error>> {
    let current_version = SemVer::parse(env!("CARGO_PKG_VERSION"))?;
    match action {
        UpdateAction::Check { public_key_hex } => {
            let public_key = resolve_pinned_public_key(public_key_hex.as_deref())?;
            let cfg =
                UpdateConfig::for_production(Component::Control, current_version, public_key, None);
            match check_update(&cfg).await? {
                UpdateCheckResult::UpToDate { current, latest } => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "up_to_date",
                            "component": "control",
                            "current": current.to_string(),
                            "latest": latest.to_string(),
                        })
                    );
                }
                UpdateCheckResult::UpdateAvailable {
                    current,
                    latest,
                    manifest,
                    ..
                } => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "update_available",
                            "component": "control",
                            "current": current.to_string(),
                            "latest": latest.to_string(),
                            "notes": manifest.notes,
                        })
                    );
                }
                UpdateCheckResult::Incompatible {
                    current,
                    latest,
                    reason,
                } => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "incompatible",
                            "component": "control",
                            "current": current.to_string(),
                            "latest": latest.to_string(),
                            "reason": reason,
                        })
                    );
                }
            }
        }
        UpdateAction::Apply { public_key_hex } => {
            let public_key = resolve_pinned_public_key(public_key_hex.as_deref())?;
            let cfg =
                UpdateConfig::for_production(Component::Control, current_version, public_key, None);
            let exe = std::env::current_exe()?;
            match check_and_apply(&cfg, &exe).await? {
                ApplyOutcome::UpToDate { current, latest } => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "up_to_date",
                            "component": "control",
                            "current": current.to_string(),
                            "latest": latest.to_string(),
                        })
                    );
                }
                ApplyOutcome::Incompatible {
                    current,
                    latest,
                    reason,
                } => {
                    return Err(format!(
                        "update {current} -> {latest} blocked by compatibility check: {reason}"
                    )
                    .into());
                }
                ApplyOutcome::Updated {
                    from,
                    to,
                    backup_path,
                } => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "updated",
                            "component": "control",
                            "from": from.to_string(),
                            "to": to.to_string(),
                            "backup_path": backup_path.display().to_string(),
                        })
                    );
                }
            }
        }
    }
    Ok(())
}

async fn provision_fresh_floor(
    authority_public_key: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let authority = parse_peer_id(authority_public_key)
        .map_err(|_| "authority public key must be 32-byte hex")?;
    SnapshotVerifier::new(authority, [0; 16], 0)
        .map_err(|_| "authority public key is not a valid Ed25519 authority")?;

    let url = opt_or_env(None, "ARA_CONTROL_PROVISION_DATABASE_URL")
        .ok_or("ARA_CONTROL_PROVISION_DATABASE_URL is required")?;
    let pg = PgStore::connect(&url, 2)
        .await
        .map_err(|_| "could not connect to the operator database")?;
    let network_id = pg
        .provision_fresh_control_floor(authority)
        .await
        .map_err(|code| {
            if code == ErrorCode::Rollback {
                "new control domain collided with an existing row; existing row unchanged"
            } else {
                "no provisioning success reported; verify the database before trying again"
            }
        })?;

    writeln!(
        io::stdout().lock(),
        "authority_peer_id={} network_id={}",
        hex::encode(authority.0),
        hex::encode(network_id),
    )?;
    Ok(())
}

fn opt_or_env(flag: Option<String>, key: &str) -> Option<String> {
    flag.or_else(|| env::var(key).ok().filter(|v| !v.trim().is_empty()))
}

fn read_hex_key_file(path: &Path) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    const MAX_BYTES: u64 = 256;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "linux")]
        const O_NOFOLLOW: i32 = 0x20000;
        #[cfg(not(target_os = "linux"))]
        const O_NOFOLLOW: i32 = 0x0100;
        opts.custom_flags(O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err("relay admin key path must be a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err("relay admin key file must not be accessible by group or others".into());
        }
    }
    let mut raw = String::new();
    file.take(MAX_BYTES + 1).read_to_string(&mut raw)?;
    if raw.len() as u64 > MAX_BYTES {
        raw.zeroize();
        return Err("relay admin key file exceeds 256 bytes".into());
    }
    let key = parse_hex_fixed::<32>(
        &raw,
        ara_control::ControlError::bad_request(
            ErrorCode::InvalidLength,
            "relay admin key file must contain 64 hex characters",
        ),
    );
    raw.zeroize();
    Ok(key?)
}

fn write_secret_file(path: &Path, content: &str) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()
    }
    #[cfg(not(unix))]
    {
        let mut user_spec = String::new();
        if let Ok(domain) = env::var("USERDOMAIN")
            && !domain.is_empty()
        {
            user_spec.push_str(&domain);
            user_spec.push('\\');
        }
        if let Ok(user) = env::var("USERNAME")
            && !user.is_empty()
        {
            user_spec.push_str(&user);
        } else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cannot determine current Windows user for secret file ACL",
            ));
        }
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|_| io::Error::other("OS secure random failed"))?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let tmp = parent.join(format!(
            ".ara-secret-{:016x}.tmp",
            u64::from_be_bytes(nonce)
        ));
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)?;
        // Apply and verify owner-only ACL BEFORE writing any secret bytes.
        let acl_out = std::process::Command::new("icacls")
            .arg(&tmp)
            .args(["/inheritance:r", "/grant:r", &format!("{user_spec}:(R,W)")])
            .output();
        let acl_ok = acl_out.is_ok_and(|o| o.status.success());
        if !acl_ok {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "failed to restrict secret file ACL via icacls",
            ));
        }
        if let Err(e) = f.write_all(content.as_bytes()).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        drop(f);
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(())
    }
}

const MAX_TLS_ACTIVE_CONNS: usize = 512;
const MAX_TLS_CONNS_PER_IP: usize = 32;
const MAX_TRACKED_IPS: usize = 65_536;
const TLS_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const TLS_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(30);

struct IpConnGuard {
    map: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for IpConnGuard {
    fn drop(&mut self) {
        let mut guard = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = guard.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.ip);
            }
        }
    }
}

fn try_reserve_ip_conn(
    map: &Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
) -> Option<IpConnGuard> {
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    let cur = guard.get(&ip).copied().unwrap_or(0);
    if cur >= MAX_TLS_CONNS_PER_IP {
        return None;
    }
    if cur == 0 && guard.len() >= MAX_TRACKED_IPS {
        return None;
    }
    *guard.entry(ip).or_insert(0) += 1;
    Some(IpConnGuard {
        map: Arc::clone(map),
        ip,
    })
}

/// Wraps a TLS stream with active-connection permits and Slowloris header-read deadlines.
struct GuardedTlsStream {
    inner: TlsStream<TcpStream>,
    _conn_permit: tokio::sync::OwnedSemaphorePermit,
    _ip_guard: IpConnGuard,
    in_header: bool,
    header_tail: [u8; 3],
    header_tail_len: usize,
    deadline: Pin<Box<tokio::time::Sleep>>,
}

impl GuardedTlsStream {
    fn new(
        inner: TlsStream<TcpStream>,
        conn_permit: tokio::sync::OwnedSemaphorePermit,
        ip_guard: IpConnGuard,
    ) -> Self {
        Self {
            inner,
            _conn_permit: conn_permit,
            _ip_guard: ip_guard,
            in_header: true,
            header_tail: [0u8; 3],
            header_tail_len: 0,
            deadline: Box::pin(tokio::time::sleep(TLS_HEADER_READ_TIMEOUT)),
        }
    }

    fn scan_header_end(&mut self, bytes: &[u8]) {
        if !self.in_header && !bytes.is_empty() {
            self.in_header = true;
            self.header_tail_len = 0;
            self.deadline
                .as_mut()
                .reset(tokio::time::Instant::now() + TLS_HEADER_READ_TIMEOUT);
        }
        let mut combined = Vec::with_capacity(self.header_tail_len + bytes.len());
        combined.extend_from_slice(&self.header_tail[..self.header_tail_len]);
        combined.extend_from_slice(bytes);
        if combined.windows(4).any(|w| w == b"\r\n\r\n") {
            self.in_header = false;
            self.header_tail_len = 0;
            self.deadline
                .as_mut()
                .reset(tokio::time::Instant::now() + TLS_KEEPALIVE_TIMEOUT);
        } else {
            let take = combined.len().min(3);
            self.header_tail[..take].copy_from_slice(&combined[combined.len() - take..]);
            self.header_tail_len = take;
        }
    }
}

impl tokio::io::AsyncRead for GuardedTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let filled = buf.filled();
                if filled.len() > before {
                    let newly_read = filled[before..].to_vec();
                    self.scan_header_end(&newly_read);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(err) => Poll::Ready(err),
            Poll::Pending => {
                if self.deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "TLS HTTP header/idle read timed out",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl tokio::io::AsyncWrite for GuardedTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let res = Pin::new(&mut self.inner).poll_flush(cx);
        if matches!(res, Poll::Ready(Ok(()))) {
            self.deadline
                .as_mut()
                .reset(tokio::time::Instant::now() + TLS_KEEPALIVE_TIMEOUT);
        }
        res
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Debug, Clone, Copy)]
struct TlsPeerAddr(SocketAddr);

struct TlsAxumListener {
    local_addr: SocketAddr,
    rx: mpsc::Receiver<(GuardedTlsStream, TlsPeerAddr)>,
    task: tokio::task::JoinHandle<()>,
}

impl TlsAxumListener {
    fn new(listener: TcpListener, acceptor: TlsAcceptor) -> io::Result<Self> {
        let local_addr = listener.local_addr()?;
        let (tx, rx) = mpsc::channel(64);
        let handshake_permits = Arc::new(Semaphore::new(64));
        let active_permits = Arc::new(Semaphore::new(MAX_TLS_ACTIVE_CONNS));
        let ip_counts: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let task = tokio::spawn(async move {
            loop {
                let (tcp, peer) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(error = %err, "TLS accept error; backing off");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(hs_permit) = Arc::clone(&handshake_permits).try_acquire_owned() else {
                    drop(tcp);
                    continue;
                };
                let Ok(conn_permit) = Arc::clone(&active_permits).try_acquire_owned() else {
                    drop(hs_permit);
                    drop(tcp);
                    continue;
                };
                let Some(ip_guard) = try_reserve_ip_conn(&ip_counts, peer.ip()) else {
                    drop(conn_permit);
                    drop(hs_permit);
                    drop(tcp);
                    continue;
                };
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _hs_permit = hs_permit;
                    if let Ok(Ok(tls)) =
                        tokio::time::timeout(Duration::from_secs(5), acceptor.accept(tcp)).await
                    {
                        drop(_hs_permit);
                        let guarded = GuardedTlsStream::new(tls, conn_permit, ip_guard);
                        let _ = tx.send((guarded, TlsPeerAddr(peer))).await;
                    }
                });
            }
        });
        Ok(Self {
            local_addr,
            rx,
            task,
        })
    }
}

impl Drop for TlsAxumListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl axum::serve::Listener for TlsAxumListener {
    type Io = GuardedTlsStream;
    type Addr = TlsPeerAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(pair) => pair,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(TlsPeerAddr(self.local_addr))
    }
}

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, TlsAxumListener>>
    for TlsPeerAddr
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, TlsAxumListener>) -> Self {
        *stream.remote_addr()
    }
}

fn build_tls_acceptor(
    authority_key: &DeviceKey,
    self_signed: bool,
    cert_path: Option<&Path>,
    key_path: Option<&Path>,
    extra_sans: &[String],
    bind: SocketAddr,
) -> Result<TlsAcceptor, Box<dyn std::error::Error>> {
    #[expect(deprecated, reason = "workspace pins rustls to ring")]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (certs, key) = if self_signed {
        let mut sans = vec![
            "localhost".to_owned(),
            "127.0.0.1".to_owned(),
            "::1".to_owned(),
        ];
        if !bind.ip().is_unspecified() {
            let ip_s = bind.ip().to_string();
            if !sans.contains(&ip_s) {
                sans.push(ip_s);
            }
        }
        for s in extra_sans {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !sans.iter().any(|x| x == trimmed) {
                sans.push(trimmed.to_owned());
            }
        }
        let (cert_der, key_der) = authority_key.tls_identity_for_sans(&sans)?;
        (vec![cert_der], key_der)
    } else {
        load_pem_cert_and_key(
            cert_path.ok_or("missing --tls-cert")?,
            key_path.ok_or("missing --tls-key")?,
        )?
    };
    #[expect(deprecated, reason = "workspace pins rustls to ring")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(tls_cfg)))
}

fn isolated_development(mode: Option<&str>, bind: SocketAddr) -> Result<bool, &'static str> {
    match mode {
        Some("isolated-development") => Ok(true),
        None if bind.ip().is_loopback() => Ok(false),
        None => Err(
            "plaintext non-loopback listener refused; production requires an authenticated TLS adapter",
        ),
        _ => Err("unknown ARA_CONTROL_MODE"),
    }
}

async fn connect_ready(url: &str, max: u32) -> Result<PgStore, ara_control::ControlError> {
    // HA ingress can start before a writable primary is elected.
    for attempt in 0..5 {
        if let Ok(pg) = PgStore::connect(url, max).await
            && pg.health_check().await.is_ok()
        {
            return Ok(pg);
        }
        tokio::time::sleep(std::time::Duration::from_secs(1 << attempt)).await;
    }
    let pg = PgStore::connect(url, max).await?;
    pg.health_check().await?;
    Ok(pg)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        // Do not echo stray arguments on this operator path, even on misuse.
        Err(err) if err.use_stderr() && env::args_os().any(|arg| arg == "probe-session-ready") => {
            eprintln!("ara-control: invalid session probe arguments; see --help");
            std::process::exit(2);
        }
        Err(err) => err.exit(),
    };
    match cli.operator {
        Some(Operator::ProvisionFreshFloor {
            authority_public_key,
        }) => {
            return provision_fresh_floor(&authority_public_key).await;
        }
        #[cfg(target_os = "linux")]
        Some(Operator::ProbeSessionReady { port }) => {
            let port = std::num::NonZeroU16::new(port).ok_or("invalid session probe port")?;
            return ara_control::session_probe::run(port)
                .await
                .map_err(|error| error.to_string().into());
        }
        Some(Operator::Update { action }) => {
            return run_update_cli(action).await;
        }
        Some(Operator::Passkey { action }) => {
            return run_passkey_operator_cli(action).await;
        }
        None => {}
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let bind: SocketAddr = match cli.bind {
        Some(addr) => addr,
        None => opt_or_env(None, "ARA_CONTROL_BIND")
            .as_deref()
            .unwrap_or("127.0.0.1:8080")
            .parse()?,
    };
    let region =
        opt_or_env(cli.region, "ARA_CONTROL_REGION").unwrap_or_else(|| "region-a".to_owned());
    let database_url = opt_or_env(None, "DATABASE_URL");
    let tls_enabled = cli.tls_self_signed || cli.tls_cert.is_some();
    let isolated = !cli.migrate_only
        && !tls_enabled
        && isolated_development(opt_or_env(None, "ARA_CONTROL_MODE").as_deref(), bind)?;
    if tls_enabled
        && opt_or_env(None, "ARA_CONTROL_MODE").as_deref() == Some("isolated-development")
    {
        return Err("cannot combine TLS mode with ARA_CONTROL_MODE=isolated-development".into());
    }
    if isolated {
        tracing::warn!(
            "isolated-development: test-only plaintext API; do not expose or use production credentials"
        );
    }
    let migrations_dir = cli.migrations_dir.unwrap_or_else(|| {
        opt_or_env(None, "ARA_CONTROL_MIGRATIONS_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("migrations"))
    });
    if cli.prearranged_profile
        && (bind.ip() != std::net::Ipv4Addr::LOCALHOST
            || isolated
            || database_url.is_none()
            || opt_or_env(None, "ARA_CONTROL_BOOTSTRAP_JSON").is_some())
    {
        return Err("prearranged profile requires IPv4 localhost, PostgreSQL, and no development or bootstrap mode".into());
    }
    let authority_seed_hex = opt_or_env(None, "ARA_CONTROL_AUTHORITY_SEED_HEX");
    let hmac_secret_hex = opt_or_env(None, "ARA_CONTROL_HMAC_SECRET_HEX");
    let bootstrap_json = cli
        .bootstrap_json
        .or_else(|| opt_or_env(None, "ARA_CONTROL_BOOTSTRAP_JSON").map(PathBuf::from));

    if database_url.is_some()
        && !cli.migrate_only
        && (authority_seed_hex.is_none() || hmac_secret_hex.is_none())
    {
        return Err(
            "ARA_CONTROL_AUTHORITY_SEED_HEX and ARA_CONTROL_HMAC_SECRET_HEX are required when DATABASE_URL is set"
                .into(),
        );
    }

    let authority_key = match &authority_seed_hex {
        Some(hex_seed) => {
            let seed = parse_hex_fixed::<32>(
                hex_seed,
                ara_control::ControlError::bad_request(
                    ErrorCode::InvalidLength,
                    "ARA_CONTROL_AUTHORITY_SEED_HEX must be 32-byte hex",
                ),
            )?;
            DeviceKey::from_seed(&seed)
        }
        None => DeviceKey::generate()?,
    };

    let hmac_secret = match &hmac_secret_hex {
        Some(hex_secret) => parse_hex_fixed::<32>(
            hex_secret,
            ara_control::ControlError::bad_request(
                ErrorCode::InvalidLength,
                "ARA_CONTROL_HMAC_SECRET_HEX must be 32-byte hex",
            ),
        )?,
        None => random_bytes::<32>()?,
    };

    let profile = if cli.prearranged_profile {
        let seed = opt_or_env(None, "ARA_CONTROL_DEVICE_SEED_HEX").ok_or(
            "a separate ARA_CONTROL_DEVICE_SEED_HEX is required for the prearranged profile",
        )?;
        Some(prearranged::Profile::read(
            io::stdin().lock(),
            &seed,
            authority_key.peer_id(),
        )?)
    } else {
        None
    };

    let store = match &database_url {
        Some(url) => {
            let pg = connect_ready(url, cli.max_db_conns).await?;
            if profile.is_none() {
                pg.migrate(&migrations_dir).await?;
            }
            Store::Postgres(pg)
        }
        None => {
            if cli.migrate_only {
                return Err("DATABASE_URL is required with --migrate-only".into());
            }
            Store::Memory(MemStore::new())
        }
    };

    if cli.migrate_only {
        info!("database migrations completed");
        return Ok(());
    }

    let prom_handle = PrometheusBuilder::new().install_recorder().ok();
    let tls_acceptor = if tls_enabled {
        Some(build_tls_acceptor(
            &authority_key,
            cli.tls_self_signed,
            cli.tls_cert.as_deref(),
            cli.tls_key.as_deref(),
            &cli.tls_sans,
            bind,
        )?)
    } else {
        None
    };
    let relay_broker = match (
        cli.relay_udp_endpoint,
        cli.relay_control_addr,
        cli.relay_admin_key_file.as_deref(),
    ) {
        (Some(udp_ep), Some(ctrl_addr), Some(key_file)) => {
            let admin_key = read_hex_key_file(key_file)?;
            let relay_id = cli.relay_id.clone().unwrap_or_else(|| "relay-1".to_owned());
            Some(Arc::new(RelayBroker::new(RelayControlConfig {
                relay_id,
                relay_udp_endpoint: udp_ep,
                control_addr: ctrl_addr,
                admin_key,
            })?))
        }
        (None, None, None) => None,
        _ => {
            return Err(
                "relay broker requires --relay-udp-endpoint, --relay-control-addr, and --relay-admin-key-file"
                    .into(),
            );
        }
    };
    let listener = TcpListener::bind(bind).await?;
    let bound_addr = listener.local_addr()?;
    let public_url = match cli.public_url.as_deref().map(str::trim) {
        Some(u) if !u.is_empty() => {
            if !ara_proto::passkey::valid_control_url(u) {
                return Err("--public-url must be https:// or loopback http://".into());
            }
            Some(u.trim_end_matches('/').to_owned())
        }
        _ if tls_enabled => {
            let host = if let Some(first_san) = cli.tls_sans.first().map(|s| s.trim())
                && !first_san.is_empty()
            {
                first_san.to_owned()
            } else if bound_addr.ip().is_unspecified() {
                "127.0.0.1".to_owned()
            } else {
                bound_addr.ip().to_string()
            };
            let formatted = if host.contains(':') && !host.starts_with('[') {
                format!("https://[{host}]:{}", bound_addr.port())
            } else {
                format!("https://{host}:{}", bound_addr.port())
            };
            Some(formatted)
        }
        _ => Some(format!("http://{bound_addr}")),
    };
    let mut cfg = ControlConfig::new(region.clone(), authority_key, hmac_secret);
    cfg.prometheus = prom_handle;
    cfg.isolated_development = isolated;
    cfg.public_https = tls_enabled;
    cfg.require_passkey = tls_enabled && !cli.open_enrollment;
    cfg.public_url = public_url.clone();
    cfg.relay_broker = relay_broker;
    let state = ControlState::new(store, cfg);

    if let Some(profile) = profile {
        return profile.serve(bind, state).await;
    }
    if let Some(path) = &bootstrap_json {
        let raw = tokio::fs::read_to_string(path).await?;
        let bootstrap: BootstrapDirectoryConfig = serde_json::from_str(&raw)?;
        state
            .store()
            .seed_directory(&bootstrap, state.authority_peer_id(), state.now())
            .await?;
    }
    if let Some(passkey_path) = &cli.bootstrap_passkey_file {
        let url = public_url.as_deref().unwrap_or("http://127.0.0.1:8080");
        let created = state
            .store()
            .create_passkey(
                None,
                None,
                CreatePasskeyRequest {
                    label: "bootstrap".to_owned(),
                    ttl_secs: None,
                    max_uses: None,
                    create_download_link: false,
                    download_once: false,
                },
                url,
                state.authority_peer_id(),
                &hmac_secret,
                state.now(),
            )
            .await?;
        write_secret_file(passkey_path, &created.arakey_document)?;
        if !cli.no_bootstrap_download_link {
            let (dl_url, exp) = state.register_passkey_download_link(
                created.arakey_document.clone(),
                cli.bootstrap_passkey_download_once,
            )?;
            info!(
                key_id = %created.key_id,
                path = %passkey_path.display(),
                download_url = %dl_url,
                expires_at_unix_secs = exp,
                ttl_secs = ara_control::PASSKEY_DOWNLOAD_TTL_SECS,
                one_time = cli.bootstrap_passkey_download_once,
                "bootstrap enrollment passkey written with temporary 30m download link"
            );
        } else {
            info!(
                key_id = %created.key_id,
                path = %passkey_path.display(),
                "bootstrap enrollment passkey written"
            );
        }
    }

    let app = build_router(state.clone());
    if let Ok(exe) = std::env::current_exe() {
        cleanup_stale_backup(&exe);
    }
    let shutdown_notify = std::sync::Arc::new(tokio::sync::Notify::new());
    let update_task = if cli.update_check_interval_secs > 0
        && let Ok(public_key) = resolve_pinned_public_key(None)
        && let Ok(current_version) = SemVer::parse(env!("CARGO_PKG_VERSION"))
    {
        let st = state.clone();
        let notify = shutdown_notify.clone();
        let auto_update = cli.auto_update;
        let interval = std::time::Duration::from_secs(cli.update_check_interval_secs);
        Some(tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            let cfg =
                UpdateConfig::for_production(Component::Control, current_version, public_key, None);
            loop {
                match check_update(&cfg).await {
                    Ok(UpdateCheckResult::UpdateAvailable { latest, .. }) => {
                        let latest_str = latest.to_string();
                        info!(version = %latest_str, "newer ara-control release available");
                        st.set_available_update(Some(latest_str));
                        if auto_update && let Ok(exe) = std::env::current_exe() {
                            match check_and_apply(&cfg, &exe).await {
                                Ok(ApplyOutcome::Updated { from, to, .. }) => {
                                    info!(from = %from, to = %to, "ara-control self-updated; shutting down for restart");
                                    notify.notify_waiters();
                                    break;
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    tracing::warn!(error = %err, "ara-control auto-update failed");
                                }
                            }
                        }
                    }
                    Ok(UpdateCheckResult::Incompatible { latest, reason, .. }) => {
                        tracing::warn!(version = %latest, %reason, "incompatible ara-control update skipped");
                    }
                    Ok(UpdateCheckResult::UpToDate { .. }) => {
                        st.set_available_update(None);
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "ara-control update check failed");
                    }
                }
                tokio::time::sleep(interval).await;
            }
        }))
    } else {
        None
    };
    info!(
        bind = %bound_addr,
        tls = tls_enabled,
        require_passkey = tls_enabled && !cli.open_enrollment,
        region = %region,
        authority_peer_id = %hex::encode(state.authority_peer_id().0),
        version = env!("CARGO_PKG_VERSION"),
        "ara-control listening"
    );

    let shutdown_wait = async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut terminate = signal(SignalKind::terminate()).expect("SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
                _ = shutdown_notify.notified() => {}
            }
        }
        #[cfg(not(unix))]
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = shutdown_notify.notified() => {}
        }
    };
    if let Some(acceptor) = tls_acceptor {
        let tls_listener = TlsAxumListener::new(listener, acceptor)?;
        let app = app.layer(axum::middleware::from_fn(
            |mut req: axum::extract::Request, next: axum::middleware::Next| async move {
                if let Some(axum::extract::ConnectInfo(TlsPeerAddr(addr))) = req
                    .extensions()
                    .get::<axum::extract::ConnectInfo<TlsPeerAddr>>()
                    .copied()
                {
                    req.extensions_mut()
                        .insert(axum::extract::ConnectInfo(addr));
                }
                next.run(req).await
            },
        ));
        axum::serve(
            tls_listener,
            app.into_make_service_with_connect_info::<TlsPeerAddr>(),
        )
        .with_graceful_shutdown(shutdown_wait)
        .await?;
    } else {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_wait)
        .await?;
    }
    if let Some(task) = update_task {
        task.abort();
    }

    Ok(())
}

#[test]
fn provisioning_is_a_separate_command_without_a_network_id_arg() {
    assert!(matches!(
        Cli::try_parse_from([
            "ara-control",
            "provision-fresh-floor",
            "--authority-public-key",
            "public",
        ])
        .unwrap()
        .operator,
        Some(Operator::ProvisionFreshFloor { .. })
    ));
    assert!(Cli::try_parse_from(["ara-control", "provision-fresh-floor"]).is_err());
    for extra in ["--network-id", "--database-url"] {
        assert!(
            Cli::try_parse_from([
                "ara-control",
                "provision-fresh-floor",
                "--authority-public-key",
                "public",
                extra,
                "placeholder",
            ])
            .is_err()
        );
    }
    assert!(
        Cli::try_parse_from([
            "ara-control",
            "--migrate-only",
            "provision-fresh-floor",
            "--authority-public-key",
            "public",
        ])
        .is_err()
    );
    assert!(
        Cli::try_parse_from(["ara-control"])
            .unwrap()
            .operator
            .is_none()
    );
}

#[test]
fn no_implicit_dev_or_remote_plaintext() {
    let local = "127.0.0.1:8080".parse().unwrap();
    let any = "0.0.0.0:8080".parse().unwrap();
    assert_eq!(isolated_development(None, local), Ok(false));
    assert!(isolated_development(None, any).is_err());
    assert!(isolated_development(Some("production"), any).is_err());
    assert_eq!(
        isolated_development(Some("isolated-development"), any),
        Ok(true)
    );
    for secret in [
        "--authority-seed-hex",
        "--hmac-secret-hex",
        "--database-url",
    ] {
        assert!(Cli::try_parse_from(["ara-control", secret, "dummy"]).is_err());
    }
}
