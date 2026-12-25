mod prearranged;

use std::{
    env,
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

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
    let file = std::fs::File::open(path)?;
    let mut raw = String::new();
    file.take(MAX_BYTES + 1).read_to_string(&mut raw)?;
    if raw.len() as u64 > MAX_BYTES {
        return Err("relay admin key file exceeds 256 bytes".into());
    }
    let key = parse_hex_fixed::<32>(
        &raw,
        ara_control::ControlError::bad_request(
            ErrorCode::InvalidLength,
            "relay admin key file must contain 64 hex characters",
        ),
    )?;
    Ok(key)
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
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()
    }
}

#[derive(Clone, Copy, Debug)]
struct TlsPeerAddr(SocketAddr);

struct TlsAxumListener {
    local_addr: SocketAddr,
    rx: mpsc::Receiver<(TlsStream<TcpStream>, TlsPeerAddr)>,
    task: tokio::task::JoinHandle<()>,
}

impl TlsAxumListener {
    fn new(listener: TcpListener, acceptor: TlsAcceptor) -> io::Result<Self> {
        let local_addr = listener.local_addr()?;
        let (tx, rx) = mpsc::channel(64);
        let permits = Arc::new(Semaphore::new(64));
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
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    drop(tcp);
                    continue;
                };
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(Ok(tls)) =
                        tokio::time::timeout(Duration::from_secs(5), acceptor.accept(tcp)).await
                    {
                        let _ = tx.send((tls, TlsPeerAddr(peer))).await;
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
    type Io = TlsStream<TcpStream>;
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
        .with_safe_default_protocol_versions()?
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
                },
                url,
                state.authority_peer_id(),
                &hmac_secret,
                state.now(),
            )
            .await?;
        write_secret_file(passkey_path, &created.arakey_document)?;
        info!(
            key_id = %created.key_id,
            path = %passkey_path.display(),
            "bootstrap enrollment passkey written"
        );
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
