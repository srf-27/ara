mod prearranged;

use std::{
    env,
    io::{self, Write},
    net::SocketAddr,
    path::PathBuf,
};

use ara_control::{
    ControlConfig, ControlState, MemStore, PgStore, Store, build_router,
    model::{BootstrapDirectoryConfig, parse_hex_fixed, parse_peer_id, random_bytes},
};
use ara_identity::{DeviceKey, SnapshotVerifier};
use ara_proto::ErrorCode;
use clap::{Parser, Subcommand};
use metrics_exporter_prometheus::PrometheusBuilder;
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "ara-control",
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
    let isolated = !cli.migrate_only
        && isolated_development(opt_or_env(None, "ARA_CONTROL_MODE").as_deref(), bind)?;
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
    let mut cfg = ControlConfig::new(region.clone(), authority_key, hmac_secret);
    cfg.prometheus = prom_handle;
    cfg.isolated_development = isolated;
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

    let app = build_router(state.clone());
    let listener = TcpListener::bind(bind).await?;
    info!(
        bind = %bind,
        region = %region,
        authority_peer_id = %hex::encode(state.authority_peer_id().0),
        "ara-control listening"
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;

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
