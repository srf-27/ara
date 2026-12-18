//! Explicit one-shot Linux operator probe. No enrollment, floor writes or proxying.
use std::{
    env, fmt, fs,
    io::{self, Read},
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU16,
    os::unix::fs::FileTypeExt,
    time::Duration,
};

use crate::transport::{
    Agreement, ControlScope, MAX_PREARRANGED_CERT_LEN, connect_committed_probe,
};
use ara_identity::{BindContext, DeviceKey};
use ara_proto::{PeerId, control::SessionBind};
use rustls::pki_types::CertificateDer;
use serde::Deserialize;
use sqlx::{
    ConnectOptions,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::oneshot,
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(5);
const MAX_INPUT: usize = 48 * 1024;
const MAX_REPLY: usize = 4096;
const MAX_BODY: usize = 128;
// SQLx VerifyFull adds the supplied private CA to its built-in WebPKI roots.
// Require the independently assigned reserved name, never a public hostname.
const PROOF_TLS_NAME: &str = "proof-db.ara.invalid";

#[derive(Debug)]
pub enum Failure {
    Input,
    ProofOrSession,
    NotReady,
    Deadline,
}

impl fmt::Display for Failure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Input => "invalid private session probe input",
            Self::ProofOrSession => "trusted proof or authenticated session unavailable",
            Self::NotReady => "session readiness was not confirmed",
            Self::Deadline => "session probe deadline elapsed",
        };
        out.write_str(message)
    }
}
impl std::error::Error for Failure {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile<'a> {
    authority_public_key_hex: &'a str,
    client_seed_hex: &'a str,
    server_cert_der_hex: &'a str,
    bind_context_hex: &'a str,
    bearer_hex: &'a str,
    #[serde(borrow)]
    database: ProofDatabase<'a>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofDatabase<'a> {
    port: NonZeroU16,
    username: &'a str,
    name: &'a str,
    password: String,
    ca_pem: String,
}

fn read_private_input() -> Result<Vec<u8>, Failure> {
    let stdin_fd = "/proc/self/fd/0";
    let target = fs::read_link(stdin_fd).map_err(|_| Failure::Input)?;
    let pipe_id = target
        .to_str()
        .and_then(|s| s.strip_prefix("pipe:["))
        .and_then(|s| s.strip_suffix(']'));
    if !pipe_id.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        || !fs::metadata(stdin_fd)
            .map_err(|_| Failure::Input)?
            .file_type()
            .is_fifo()
    {
        return Err(Failure::Input);
    }
    let mut raw = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_INPUT as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Failure::Input)?;
    if raw.is_empty() || raw.len() > MAX_INPUT {
        return Err(Failure::Input);
    }
    Ok(raw)
}

fn hex_fixed<const N: usize>(value: &str) -> Result<[u8; N], Failure> {
    let mut out = [0; N];
    hex::decode_to_slice(value, &mut out).map_err(|_| Failure::Input)?;
    Ok(out)
}

fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

fn options(db: ProofDatabase<'_>, probe_port: NonZeroU16) -> Result<PgConnectOptions, Failure> {
    if db.port == probe_port
        || !plain_name(db.username)
        || !plain_name(db.name)
        || db.password.is_empty()
        || db.password.len() > 256
        || db.password.contains('\0')
        || db.ca_pem.len() > 8192
        || !db
            .ca_pem
            .trim_start()
            .starts_with("-----BEGIN CERTIFICATE-----")
        || !db.ca_pem.trim_end().ends_with("-----END CERTIFICATE-----")
        || db.ca_pem.matches("-----BEGIN CERTIFICATE-----").count() != 1
    {
        return Err(Failure::Input);
    }
    Ok(PgConnectOptions::new_without_pgpass()
        .host(PROOF_TLS_NAME)
        .hostaddr(Ipv4Addr::LOCALHOST)
        .port(db.port.get())
        .username(db.username)
        .database(db.name)
        .password(&db.password)
        .ssl_mode(PgSslMode::VerifyFull)
        .ssl_root_cert_from_pem(db.ca_pem.into_bytes())
        .application_name("ara-session-ready-probe")
        .options([
            ("default_transaction_read_only", "on"),
            ("search_path", "pg_catalog,public"),
        ])
        .disable_statement_logging())
}

async fn one_probe(port: NonZeroU16) -> Result<(), Failure> {
    // A normal detached thread makes Linux pipe EOF part of the total budget;
    // cancelling this future does not wait for a Tokio blocking-pool task.
    let (tx, rx) = oneshot::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let _ = tx.send(read_private_input());
        })
        .map_err(|_| Failure::Input)?;
    let raw = rx.await.map_err(|_| Failure::Input)??;
    let profile: Profile<'_> = serde_json::from_slice(&raw).map_err(|_| Failure::Input)?;
    let authority = PeerId(hex_fixed::<32>(profile.authority_public_key_hex)?);
    let key = DeviceKey::from_seed(&hex_fixed::<32>(profile.client_seed_hex)?);
    let context = BindContext::decode(&hex_fixed::<{ SessionBind::CONTEXT_LEN }>(
        profile.bind_context_hex,
    )?)
    .map_err(|_| Failure::Input)?;
    if context.client != key.peer_id()
        || context.client == authority
        || context.server == context.client
        || context.server == authority
        || !(2..=2 * MAX_PREARRANGED_CERT_LEN).contains(&profile.server_cert_der_hex.len())
    {
        return Err(Failure::Input);
    }
    let cert =
        CertificateDer::from(hex::decode(profile.server_cert_der_hex).map_err(|_| Failure::Input)?);
    let bearer = profile.bearer_hex.as_bytes();
    if bearer.len() != 32 || !bearer.iter().all(u8::is_ascii_hexdigit) {
        return Err(Failure::Input);
    }
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options(profile.database, port)?)
        .await
        .map_err(|_| Failure::ProofOrSession)?;
    let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port.get());
    let tcp = TcpStream::connect(target)
        .await
        .map_err(|_| Failure::ProofOrSession)?;
    let mut session = connect_committed_probe(
        tcp,
        &key,
        ControlScope {
            authority,
            network_id: context.network_id,
            server: context.server,
        },
        Agreement {
            context,
            remote_cert: cert,
        },
        pool,
    )
    .await
    .map_err(|_| Failure::ProofOrSession)?;
    for part in [
        b"GET /v1/session/ready HTTP/1.1\r\nHost: peer.ara\r\nAuthorization: Bearer ".as_slice(),
        bearer,
        b"\r\nConnection: close\r\n\r\n",
    ] {
        session
            .write_all(part)
            .await
            .map_err(|_| Failure::NotReady)?;
    }
    let mut response = Vec::new();
    session
        .take(MAX_REPLY as u64 + 1)
        .read_to_end(&mut response)
        .await
        .map_err(|_| Failure::NotReady)?;
    confirm_response(&response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Status<'a> {
    status: &'a str,
}

fn confirm_response(reply: &[u8]) -> Result<(), Failure> {
    if reply.len() > MAX_REPLY {
        return Err(Failure::NotReady);
    }
    let end = reply
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(Failure::NotReady)?;
    let header = std::str::from_utf8(&reply[..end]).map_err(|_| Failure::NotReady)?;
    let body = &reply[end + 4..];
    let mut lines = header.split("\r\n");
    if lines.next() != Some("HTTP/1.1 200 OK") || !(1..=MAX_BODY).contains(&body.len()) {
        return Err(Failure::NotReady);
    }
    let mut no_store = false;
    let mut json = false;
    let mut length = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(Failure::NotReady)?;
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(Failure::NotReady);
        }
        if name.eq_ignore_ascii_case("cache-control") {
            if no_store || !value.eq_ignore_ascii_case("no-store") {
                return Err(Failure::NotReady);
            }
            no_store = true;
        }
        if name.eq_ignore_ascii_case("content-type") {
            if json || !value.eq_ignore_ascii_case("application/json") {
                return Err(Failure::NotReady);
            }
            json = true;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length
                || !value.bytes().all(|b| b.is_ascii_digit())
                || value.parse::<usize>().ok() != Some(body.len())
            {
                return Err(Failure::NotReady);
            }
            length = true;
        }
    }
    let expected = serde_json::from_slice::<Status<'_>>(body)
        .is_ok_and(|status| status.status == "session-ready");
    (no_store && json && length && expected)
        .then_some(())
        .ok_or(Failure::NotReady)
}

pub async fn run(port: NonZeroU16) -> Result<(), Failure> {
    // Refuse inherited SQLx PG settings before touching the input or making any
    // socket. Do not use them, read a passfile, or pass their values to SQLx.
    const SQLX_ENV: [&str; 13] = [
        "PGPORT",
        "PGHOST",
        "PGHOSTADDR",
        "PGUSER",
        "PGDATABASE",
        "PGPASSWORD",
        "PGSSLROOTCERT",
        "PGSSLCERT",
        "PGSSLKEY",
        "PGSSLMODE",
        "PGOPTIONS",
        "PGAPPNAME",
        "PGPASSFILE",
    ];
    if SQLX_ENV.iter().any(|key| env::var_os(key).is_some()) {
        return Err(Failure::Input);
    }

    timeout(DEADLINE, one_probe(port))
        .await
        .map_err(|_| Failure::Deadline)??;
    println!("session-ready");
    Ok(())
}
