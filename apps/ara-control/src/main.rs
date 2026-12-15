use std::{env, net::SocketAddr, path::PathBuf};

use ara_control::{
    ControlConfig, ControlState, MemStore, PgStore, Store, build_router,
    model::{BootstrapDirectoryConfig, parse_hex_fixed, random_bytes},
};
use ara_identity::DeviceKey;
use ara_proto::ErrorCode;
use clap::Parser;
use metrics_exporter_prometheus::PrometheusBuilder;
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "ara-control",
    about = "Ara S4-1 multi-region active-active control plane"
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
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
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

    let store = match &database_url {
        Some(url) => {
            let pg = connect_ready(url, cli.max_db_conns).await?;
            pg.migrate(&migrations_dir).await?;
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
