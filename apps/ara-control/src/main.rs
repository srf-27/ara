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
    relay_broker::{RelayBroker, RelayNodeConfig, TcpBridgeBroker},
};
use ara_identity::{DeviceKey, SnapshotVerifier, load_pem_cert_and_key, peer_id_from_certificate};
use ara_proto::{
    ErrorCode, PeerId,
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

    /// Retire rooms this many seconds after the final signed offline lease expires. Zero disables cleanup.
    #[arg(long, default_value_t = 3600)]
    room_idle_ttl_secs: u64,

    /// Emit the bound address and public authority ID on stdout once initialized.
    #[arg(long)]
    signal_ready: bool,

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

    /// Public HTTPS base URL embedded in minted `arakey1_...` passkeys.
    #[arg(long)]
    public_url: Option<String>,

    /// Allow open device registration in TLS mode without an enrollment passkey.
    #[arg(long)]
    open_enrollment: bool,

    /// Write a bootstrap single-line `arakey1_...` enrollment passkey at startup (never logged).
    #[arg(long)]
    bootstrap_passkey_file: Option<PathBuf>,

    /// Bootstrap passkey expiry in seconds (default: 86400).
    #[arg(
        long,
        requires = "bootstrap_passkey_file",
        conflicts_with = "bootstrap_passkey_permanent",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    bootstrap_passkey_ttl_secs: Option<u64>,

    /// Mint a permanent bootstrap passkey without expiry.
    #[arg(long, requires = "bootstrap_passkey_file")]
    bootstrap_passkey_permanent: bool,

    /// Maximum redemptions for the bootstrap passkey (default: 1).
    #[arg(
        long,
        requires = "bootstrap_passkey_file",
        conflicts_with = "bootstrap_passkey_unlimited",
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    bootstrap_passkey_max_uses: Option<u32>,

    /// Mint a bootstrap passkey with unlimited redemptions.
    #[arg(long, requires = "bootstrap_passkey_file")]
    bootstrap_passkey_unlimited: bool,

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

    /// Optional logical region name for the primary `ara-relayd`.
    #[arg(long)]
    relay_region: Option<String>,

    /// Optional peer `ara-relayd` logical ID for cross-region dual-relay pairing.
    #[arg(long)]
    peer_relay_id: Option<String>,

    /// Optional peer `ara-relayd` region name for cross-region dual-relay pairing.
    #[arg(long)]
    peer_relay_region: Option<String>,

    /// Optional peer `ara-relayd` public UDP endpoint.
    #[arg(long)]
    peer_relay_udp_endpoint: Option<SocketAddr>,

    /// Optional peer `ara-relayd` loopback TCP control endpoint.
    #[arg(long)]
    peer_relay_control_addr: Option<SocketAddr>,

    /// Path to the 64-hex peer `ara-relayd` admin key file.
    #[arg(long)]
    peer_relay_admin_key_file: Option<PathBuf>,

    /// Optional paired `ara-tcp-bridge --paired` public TCP endpoint.
    #[arg(long)]
    tcp_bridge_addr: Option<SocketAddr>,

    /// Path to the 64-hex paired `ara-tcp-bridge` ticket key file.
    #[arg(long)]
    tcp_bridge_ticket_key_file: Option<PathBuf>,

    /// Live `boot_id` printed by `ara-tcp-bridge --paired` (static mode).
    #[arg(long, conflicts_with = "tcp_bridge_control_addr")]
    tcp_bridge_boot_id: Option<u64>,

    /// Loopback control address of `ara-tcp-bridge --paired --control-bind` (dynamic `boot_id`).
    #[arg(long, conflicts_with = "tcp_bridge_boot_id")]
    tcp_bridge_control_addr: Option<SocketAddr>,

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
    /// Mint server enrollment passkeys (`arakey1_...`) via `ara-control`.
    Passkey {
        #[command(subcommand)]
        action: PasskeyOperatorAction,
    },
    /// List or revoke registered devices via `ara-control`.
    Device {
        #[command(subcommand)]
        action: DeviceOperatorAction,
    },
}

#[derive(Subcommand)]
enum DeviceOperatorAction {
    List {
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        control_url: String,
        #[arg(long)]
        authority_peer_id: Option<String>,
        /// Show only active devices with no passkey redemption provenance row (pre-0008 legacy).
        #[arg(long)]
        legacy_untracked: bool,
    },
    Revoke {
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        control_url: String,
        #[arg(long)]
        authority_peer_id: Option<String>,
        #[arg(long)]
        peer_id: String,
    },
}

#[derive(Subcommand)]
enum PasskeyOperatorAction {
    List {
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        control_url: String,
        #[arg(long)]
        authority_peer_id: Option<String>,
    },
    Revoke {
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        control_url: String,
        #[arg(long)]
        authority_peer_id: Option<String>,
        #[arg(long)]
        key_id: String,
    },
    /// Request a new enrollment passkey from a running `ara-control` instance and print `arakey1_...`.
    Create {
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        control_url: String,
        /// Optional pinned authority PeerId (64-hex) for loopback self-signed HTTPS.
        #[arg(long)]
        authority_peer_id: Option<String>,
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
        /// Print a credential without server URL, public identity or policy metadata.
        #[arg(long)]
        credential_only: bool,
    },
}

#[derive(Debug)]
struct OperatorTlsVerifier {
    webpki: Arc<rustls::client::WebPkiServerVerifier>,
    pinned_authority: Option<PeerId>,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for OperatorTlsVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if self.pinned_authority.is_none() {
            return self.webpki.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            );
        }
        if let Some(expected) = self.pinned_authority
            && intermediates.is_empty()
            && peer_id_from_certificate(end_entity).ok() == Some(expected)
        {
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 disabled".to_owned()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        if self.pinned_authority.is_some() && dss.scheme == rustls::SignatureScheme::ED25519 {
            return rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms);
        }
        self.webpki.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        let mut schemes = self.webpki.supported_verify_schemes();
        if !schemes.contains(&rustls::SignatureScheme::ED25519) {
            schemes.push(rustls::SignatureScheme::ED25519);
        }
        schemes
    }
}

fn parse_loopback_operator_url(
    url: &str,
    api_path: &str,
) -> Result<(bool, String, u16, String), Box<dyn std::error::Error>> {
    let trimmed = url.trim().trim_end_matches('/');
    let (is_tls, rest, default_port) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return Err("operator CLI requires loopback http:// or https:// control URL".into());
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (h, after) = bracketed
            .split_once(']')
            .ok_or("invalid IPv6 host in control URL")?;
        let p = match after.strip_prefix(':') {
            Some(ps) => ps.parse::<u16>()?,
            None if after.is_empty() => default_port,
            None => return Err("invalid authority in control URL".into()),
        };
        (h.to_owned(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        (h.to_owned(), ps.parse::<u16>()?)
    } else {
        (authority.to_owned(), default_port)
    };
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if !is_loopback {
        return Err("operator CLI only permits loopback http:// or https:// addresses".into());
    }
    let full_path = if path.is_empty() {
        api_path.to_owned()
    } else {
        format!("/{path}{api_path}")
    };
    Ok((is_tls, host, port, full_path))
}

async fn send_loopback_operator_request(
    control_url: &str,
    api_path: &str,
    authority_peer_id: Option<&str>,
    method: &str,
    suffix: &str,
    payload: &[u8],
) -> Result<(String, String, String), Box<dyn std::error::Error>> {
    let (is_tls, host, port, path) = parse_loopback_operator_url(control_url, api_path)?;
    let pinned_authority = authority_peer_id
        .map(|s| parse_peer_id(s.trim()))
        .transpose()?;
    if !is_tls && pinned_authority.is_some() {
        return Err("authority pin requires HTTPS".into());
    }
    let admin_token = env::var("ARA_CONTROL_ADMIN_TOKEN").ok();
    let target_addrs: Vec<SocketAddr> = if host.eq_ignore_ascii_case("localhost") {
        vec![
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port),
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), port),
        ]
    } else {
        vec![SocketAddr::new(host.parse()?, port)]
    };
    let mut tcp_opt = None;
    let mut last_err = None;
    for addr in target_addrs {
        match TcpStream::connect(addr).await {
            Ok(s) => {
                tcp_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = match tcp_opt {
        Some(s) => s,
        None => return Err(last_err.unwrap().into()),
    };
    let host_header = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!(
        "{method} {path}{suffix} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    if let Some(tok) = admin_token.as_deref().filter(|s| !s.is_empty()) {
        if !tok.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("invalid admin token".into());
        }
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    let mut resp_bytes = Vec::new();
    if is_tls {
        let roots = Arc::new(rustls::RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ));
        #[expect(deprecated, reason = "workspace pins rustls to ring")]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let webpki =
            rustls::client::WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
                .build()?;
        let verifier = Arc::new(OperatorTlsVerifier {
            webpki,
            pinned_authority,
            algorithms: provider.signature_verification_algorithms,
        });
        let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())?;
        let mut tls = connector.connect(server_name, tcp).await?;
        tokio::io::AsyncWriteExt::write_all(&mut tls, req.as_bytes()).await?;
        tokio::io::AsyncWriteExt::write_all(&mut tls, payload).await?;
        tokio::io::AsyncReadExt::read_to_end(&mut tls, &mut resp_bytes).await?;
    } else {
        let mut stream = tcp;
        tokio::io::AsyncWriteExt::write_all(&mut stream, req.as_bytes()).await?;
        tokio::io::AsyncWriteExt::write_all(&mut stream, payload).await?;
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut resp_bytes).await?;
    }
    let resp_text = String::from_utf8_lossy(&resp_bytes);
    let (head, resp_body) = resp_text
        .split_once("\r\n\r\n")
        .ok_or("malformed HTTP response from ara-control")?;
    let status_line = head.lines().next().unwrap_or("").to_owned();
    Ok((status_line, head.to_owned(), resp_body.to_owned()))
}

async fn run_passkey_operator_cli(
    action: PasskeyOperatorAction,
) -> Result<(), Box<dyn std::error::Error>> {
    let credential_only = matches!(
        &action,
        PasskeyOperatorAction::Create {
            credential_only: true,
            ..
        }
    );
    let (control_url, authority_peer_id, method, suffix, payload) = match action {
        PasskeyOperatorAction::List {
            control_url,
            authority_peer_id,
        } => (
            control_url,
            authority_peer_id,
            "GET",
            String::new(),
            Vec::new(),
        ),
        PasskeyOperatorAction::Revoke {
            control_url,
            authority_peer_id,
            key_id,
        } => {
            if key_id.len() != 16 || !key_id.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err("expected 16 hex digits for key-id".into());
            }
            (
                control_url,
                authority_peer_id,
                "DELETE",
                format!("/{key_id}"),
                Vec::new(),
            )
        }
        PasskeyOperatorAction::Create {
            control_url,
            authority_peer_id,
            label,
            ttl_secs,
            permanent,
            max_uses,
            once,
            unlimited,
            ..
        } => {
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
            };
            (
                control_url,
                authority_peer_id,
                "POST",
                String::new(),
                serde_json::to_vec(&body)?,
            )
        }
    };
    let (status_line, head, resp_body) = send_loopback_operator_request(
        &control_url,
        "/v1/passkeys",
        authority_peer_id.as_deref(),
        method,
        &suffix,
        &payload,
    )
    .await?;
    match (method, status_line.split_whitespace().nth(1)) {
        ("POST", Some("201")) => {
            let created: ara_control::model::CreatePasskeyResponse =
                serde_json::from_str(&resp_body)?;
            if credential_only {
                let key = ara_proto::passkey::PasskeyToken::decode_token(&created.passkey_token)?;
                println!("{}", key.encode_credential()?);
            } else {
                println!("{}", created.passkey_token);
            }
        }
        ("GET", Some("200")) => {
            println!("{}", serde_json::from_str::<serde_json::Value>(&resp_body)?)
        }
        ("DELETE", Some("204")) => {
            if let Some(count) = head.lines().find_map(|line| {
                let (name, val) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("x-ara-untracked-redemptions")
                    .then(|| val.trim().parse::<u32>().ok())
                    .flatten()
            }) && count > 0
            {
                eprintln!(
                    "warning: {count} pre-0008 passkey redemption(s) lack provenance rows and were not auto-revoked; inspect with `ara-control device list --legacy-untracked` and revoke affected devices with `ara-control device revoke --peer-id <PEER_ID>`"
                );
            }
        }
        _ => return Err(format!("ara-control rejected request: {status_line}").into()),
    }
    Ok(())
}

async fn run_device_operator_cli(
    action: DeviceOperatorAction,
) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        DeviceOperatorAction::List {
            control_url,
            authority_peer_id,
            legacy_untracked,
        } => {
            let (status_line, _head, resp_body) = send_loopback_operator_request(
                &control_url,
                "/v1/devices",
                authority_peer_id.as_deref(),
                "GET",
                "",
                &[],
            )
            .await?;
            if status_line.split_whitespace().nth(1) != Some("200") {
                return Err(format!("ara-control rejected request: {status_line}").into());
            }
            let mut devices: Vec<ara_control::model::DeviceSummaryDto> =
                serde_json::from_str(&resp_body)?;
            if legacy_untracked {
                devices.retain(|d| !d.tracked_by_passkey && d.revoked_at_unix_secs.is_none());
            }
            println!("{}", serde_json::to_string(&devices)?);
        }
        DeviceOperatorAction::Revoke {
            control_url,
            authority_peer_id,
            peer_id,
        } => {
            let parsed = parse_peer_id(&peer_id)?;
            let hex_id = hex::encode(parsed.0);
            let (status_line, _head, _resp_body) = send_loopback_operator_request(
                &control_url,
                "/v1/devices",
                authority_peer_id.as_deref(),
                "DELETE",
                &format!("/{hex_id}"),
                &[],
            )
            .await?;
            if status_line.split_whitespace().nth(1) != Some("204") {
                return Err(format!("ara-control rejected request: {status_line}").into());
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
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        const O_NOFOLLOW: i32 = 0o100000;
        #[cfg(all(
            target_os = "linux",
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        const O_NOFOLLOW: i32 = 0o400000;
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
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|_| io::Error::other("OS secure random failed"))?;
    let tmp = parent.join(format!(
        ".ara-secret-{:016x}.tmp",
        u64::from_be_bytes(nonce)
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        if !parent.as_os_str().is_empty() && parent != Path::new(".") && !parent.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "secret file path must not be a symlink or non-regular file",
                    ));
                }
                if meta.uid() != unsafe { geteuid() } {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "secret file is owned by another user",
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        let res = f
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .and_then(|()| f.write_all(content.as_bytes()))
            .and_then(|()| f.sync_all());
        drop(f);
        if let Err(e) = res {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn MoveFileExW(src: *const u16, dst: *const u16, flags: u32) -> i32;
        }
        if !parent.as_os_str().is_empty() && parent != Path::new(".") {
            std::fs::create_dir_all(parent)?;
        }
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                    || !meta.file_type().is_file()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "secret file path must not be a symlink, reparse point, or non-regular file",
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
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
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)?;
        // Apply and verify owner-only ACL BEFORE writing any secret bytes.
        let acl_out = std::process::Command::new("icacls")
            .arg(&tmp)
            .args([
                "/inheritance:r",
                "/grant:r",
                &format!("{user_spec}:(R,W,D)"),
            ])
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
        let src_w: Vec<u16> = tmp.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let moved = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved == 0 {
            let err = io::Error::last_os_error();
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }
        if !std::process::Command::new("icacls")
            .arg(path)
            .args(["/grant:r", &format!("{user_spec}:(R,W)")])
            .output()?
            .status
            .success()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "failed to finalize secret file ACL",
            ));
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
        Some(Operator::Device { action }) => {
            return run_device_operator_cli(action).await;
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
    let explicit_migrations_dir = cli
        .migrations_dir
        .or_else(|| opt_or_env(None, "ARA_CONTROL_MIGRATIONS_DIR").map(PathBuf::from));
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

    let ephemeral_identity = authority_seed_hex.is_none();
    let persistent_store = database_url.is_some();
    if cli.auto_update && !persistent_store {
        return Err(
            "--auto-update requires DATABASE_URL to preserve control state across restarts".into(),
        );
    }
    if !cli.migrate_only {
        if authority_seed_hex.is_none() {
            tracing::warn!(
                "ARA_CONTROL_AUTHORITY_SEED_HEX unset; using ephemeral authority identity"
            );
        }
        if hmac_secret_hex.is_none() {
            tracing::warn!("ARA_CONTROL_HMAC_SECRET_HEX unset; using ephemeral HMAC secret");
        }
        if database_url.is_none() {
            tracing::warn!("DATABASE_URL unset; using ephemeral in-memory store");
        }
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
                pg.migrate_or_embedded(explicit_migrations_dir.as_deref())
                    .await?;
                if !cli.migrate_only
                    && let Ok((untracked_uses, untracked_active_devices)) =
                        pg.legacy_untracked_redemption_counts().await
                    && untracked_uses > 0
                {
                    tracing::warn!(
                        untracked_uses,
                        untracked_active_devices,
                        "detected pre-0008 passkey redemptions without provenance rows; revoking those legacy passkeys will not cascade automatically—inspect via `ara-control device list --legacy-untracked` and revoke affected devices via `ara-control device revoke`"
                    );
                }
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
    let peer_relay = match (
        cli.peer_relay_id.as_deref(),
        cli.peer_relay_region.as_deref(),
        cli.peer_relay_udp_endpoint,
        cli.peer_relay_control_addr,
        cli.peer_relay_admin_key_file.as_deref(),
    ) {
        (Some(pid), Some(preg), Some(pudp), Some(pctrl), Some(pkey_file)) => {
            let admin_key = read_hex_key_file(pkey_file)?;
            Some(RelayNodeConfig {
                relay_id: pid.to_owned(),
                region: preg.to_owned(),
                relay_udp_endpoint: pudp,
                control_addr: pctrl,
                admin_key,
            })
        }
        (None, None, None, None, None) => None,
        _ => {
            return Err(
                "peer relay requires --peer-relay-id, --peer-relay-region, --peer-relay-udp-endpoint, --peer-relay-control-addr, and --peer-relay-admin-key-file"
                    .into(),
            );
        }
    };
    let relay_broker = match (
        cli.relay_udp_endpoint,
        cli.relay_control_addr,
        cli.relay_admin_key_file.as_deref(),
    ) {
        (Some(udp_ep), Some(ctrl_addr), Some(key_file)) => {
            let admin_key = read_hex_key_file(key_file)?;
            let relay_id = cli.relay_id.clone().unwrap_or_else(|| "relay-1".to_owned());
            let region = cli
                .relay_region
                .clone()
                .unwrap_or_else(|| "region-a".to_owned());
            Some(Arc::new(RelayBroker::new_with_peer(
                RelayNodeConfig {
                    relay_id,
                    region,
                    relay_udp_endpoint: udp_ep,
                    control_addr: ctrl_addr,
                    admin_key,
                },
                peer_relay,
            )?))
        }
        (None, None, None) if peer_relay.is_none() => None,
        _ => {
            return Err(
                "relay broker requires --relay-udp-endpoint, --relay-control-addr, and --relay-admin-key-file"
                    .into(),
            );
        }
    };
    let tcp_bridge_broker = match (
        cli.tcp_bridge_addr,
        cli.tcp_bridge_ticket_key_file.as_deref(),
        cli.tcp_bridge_control_addr,
        cli.tcp_bridge_boot_id,
    ) {
        (Some(addr), Some(key_file), Some(ctrl_addr), None) => {
            let key = read_hex_key_file(key_file)?;
            Some(Arc::new(TcpBridgeBroker::new_dynamic(
                addr, ctrl_addr, key,
            )?))
        }
        (Some(addr), Some(key_file), None, Some(boot_id)) => {
            let key = read_hex_key_file(key_file)?;
            Some(Arc::new(TcpBridgeBroker::new(addr, key, boot_id)?))
        }
        (None, None, None, None) => None,
        _ => {
            return Err(
                "tcp bridge broker requires --tcp-bridge-addr, --tcp-bridge-ticket-key-file, and one of --tcp-bridge-control-addr or --tcp-bridge-boot-id"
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
    cfg.tcp_bridge_broker = tcp_bridge_broker;
    let state = ControlState::new(store, cfg);

    if let Some(profile) = profile {
        return profile.serve(listener, state).await;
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
        let ttl_secs = if cli.bootstrap_passkey_permanent {
            None
        } else {
            Some(cli.bootstrap_passkey_ttl_secs.unwrap_or(86_400))
        };
        let max_uses = if cli.bootstrap_passkey_unlimited {
            None
        } else {
            Some(cli.bootstrap_passkey_max_uses.unwrap_or(1))
        };
        let created = state
            .store()
            .create_passkey(
                None,
                None,
                CreatePasskeyRequest {
                    label: "bootstrap".to_owned(),
                    ttl_secs,
                    max_uses,
                },
                url,
                state.authority_peer_id(),
                &hmac_secret,
                state.now(),
            )
            .await?;
        write_secret_file(passkey_path, &format!("{}\n", created.passkey_token))?;
        info!(
            key_id = %created.key_id,
            path = %passkey_path.display(),
            ttl_secs = ?ttl_secs,
            max_uses = ?max_uses,
            "bootstrap enrollment passkey written"
        );
    }

    if cli.room_idle_ttl_secs != 0 && profile.is_none() {
        let gc = state.clone();
        let ttl = cli.room_idle_ttl_secs;
        tokio::spawn(async move {
            loop {
                if let Err(err) = gc.collect_idle_rooms(ttl).await {
                    tracing::warn!(?err, "room cleanup failed");
                }
                tokio::time::sleep(std::time::Duration::from_secs(ttl.min(60))).await;
            }
        });
    }
    let app = build_router(state.clone());
    if let Ok(exe) = std::env::current_exe() {
        cleanup_stale_backup(&exe);
    }
    let restart_path = if cli.auto_update {
        Some(std::env::current_exe()?)
    } else {
        None
    };
    let updated = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let shutdown_notify = std::sync::Arc::new(tokio::sync::Notify::new());
    let update_task = if cli.update_check_interval_secs > 0
        && let Ok(public_key) = resolve_pinned_public_key(None)
        && let Ok(current_version) = SemVer::parse(env!("CARGO_PKG_VERSION"))
    {
        let st = state.clone();
        let notify = shutdown_notify.clone();
        let updated = updated.clone();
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
                                    updated.store(true, std::sync::atomic::Ordering::Release);
                                    notify.notify_one();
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
        ephemeral_identity,
        persistent_store,
        region = %region,
        authority_peer_id = %hex::encode(state.authority_peer_id().0),
        version = env!("CARGO_PKG_VERSION"),
        "ara-control listening"
    );

    if cli.signal_ready {
        println!(
            "ARA_READY bind={bound_addr} authority_peer_id={}",
            hex::encode(state.authority_peer_id().0)
        );
    }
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

    if updated.load(std::sync::atomic::Ordering::Acquire)
        && let Some(exe) = restart_path
    {
        ara_update::restart_updated(&exe, Vec::new())?;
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
    assert_eq!(
        Cli::try_parse_from(["ara-control"])
            .unwrap()
            .room_idle_ttl_secs,
        3600
    );
    assert_eq!(
        Cli::try_parse_from(["ara-control", "--room-idle-ttl-secs", "0"])
            .unwrap()
            .room_idle_ttl_secs,
        0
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

#[test]
fn write_secret_file_enforces_atomic_owner_only_and_rejects_symlinks_and_dirs() {
    let base = env::temp_dir().join(format!("ara-secret-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let target = base.join("secret.key");
    write_secret_file(&target, "first").unwrap();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "first");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_secret_file(&target, "second").unwrap();
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let link = base.join("link.key");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(write_secret_file(&link, "bad").is_err());
    }
    #[cfg(not(unix))]
    {
        write_secret_file(&target, "second").unwrap();
    }
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "second");
    let dir = base.join("subdir");
    std::fs::create_dir_all(&dir).unwrap();
    assert!(write_secret_file(&dir, "bad").is_err());
    let _ = std::fs::remove_dir_all(&base);
}
