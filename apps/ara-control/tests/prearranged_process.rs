//! Positive process-level smoke test against a disposable, loopback-only PostgreSQL database.
use ara_control::{
    PgStore, system_clock,
    transport::{Agreement, ControlScope, ControlTrust, VersionJournal, connect},
};
use ara_identity::{BindContext, DeviceKey};
use ara_proto::{
    ErrorCode, Message, PathId, PeerId, SessionId,
    control::{Member, NetworkSnapshot},
};
use std::{
    io::{BufRead, BufReader, Write},
    net::SocketAddr,
    path::Path,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

struct ClientFloor(Mutex<u64>);
impl VersionJournal for ClientFloor {
    fn highest(&self, _: PeerId, _: [u8; 16]) -> Result<u64, ErrorCode> {
        Ok(*self.0.lock().unwrap())
    }
    fn advance(&self, _: PeerId, _: [u8; 16], v: u64) -> Result<(), ErrorCode> {
        let mut current = self.0.lock().unwrap();
        if v <= *current {
            return Err(ErrorCode::Rollback);
        }
        *current = v;
        Ok(())
    }
}
struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[path = "continuity/file.rs"]
mod file_continuity;

async fn lab_db() -> (String, PgStore) {
    let port: u16 = std::env::var("ARA_PROFILE_TEST_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let password = std::env::var("ARA_PROFILE_TEST_PASSWORD").unwrap();
    assert!(password.len() >= 16 && password.bytes().all(|b| b.is_ascii_hexdigit()));
    let url = format!("postgres://ara_profile_lab:{password}@127.0.0.1:{port}/ara_profile_lab");
    let pg = PgStore::connect(&url, 2).await.unwrap();
    pg.migrate(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .unwrap()
            .join("migrations")
            .as_path(),
    )
    .await
    .unwrap();
    (url, pg)
}

fn profile_cmd_at(url: &str, bind: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ara-control"));
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("ARA_CONTROL_")
        {
            cmd.env_remove(k);
        }
    }
    cmd.args(["--prearranged-profile", "--bind", bind])
        .env("RUST_LOG", "warn")
        .env("DATABASE_URL", url)
        .env("ARA_CONTROL_AUTHORITY_SEED_HEX", hex::encode([1; 32]))
        .env("ARA_CONTROL_DEVICE_SEED_HEX", hex::encode([2; 32]))
        .env("ARA_CONTROL_HMAC_SECRET_HEX", hex::encode([5; 32]))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    cmd
}

fn start_profile(cmd: &mut Command, pins: &serde_json::Value) -> Server {
    let mut proc = Server(cmd.spawn().unwrap());
    proc.0
        .stdin
        .take()
        .unwrap()
        .write_all(pins.to_string().as_bytes())
        .unwrap();
    proc
}

fn listener(proc: &mut Server) -> SocketAddr {
    let (tx, rx) = mpsc::channel();
    let stdout = proc.0.stdout.take().unwrap();
    std::thread::spawn(move || {
        for l in BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Some(text) = l.strip_prefix("prearranged_listen=") {
                let _ = tx.send(text.to_owned());
                break;
            }
        }
    });
    let addr: SocketAddr = rx
        .recv_timeout(Duration::from_secs(15))
        .unwrap()
        .parse()
        .unwrap();
    assert!(addr.ip().is_loopback());
    addr
}

#[tokio::test]
#[ignore = "requires an explicitly supplied local disposable PostgreSQL port and password"]
async fn binary_serves_prearranged_tls_with_durable_floor() {
    let (url, pg) = lab_db().await;
    let (authority, server, client) = (
        DeviceKey::from_seed(&[1; 32]),
        DeviceKey::from_seed(&[2; 32]),
        DeviceKey::from_seed(&[3; 32]),
    );
    let network_id = pg
        .provision_fresh_control_floor(authority.peer_id())
        .await
        .unwrap();
    let scope = ControlScope {
        network_id,
        server: server.peer_id(),
        authority: authority.peer_id(),
    };
    let ctx = BindContext {
        network_id,
        session_id: SessionId([4; 16]),
        path_id: PathId(1),
        generation: 1,
        server: server.peer_id(),
        client: client.peer_id(),
        server_epoch: 1,
        client_epoch: 1,
    };
    let members = [&server, &client]
        .into_iter()
        .enumerate()
        .map(|(i, k)| Member {
            peer_id: k.peer_id().0.to_vec().into(),
            virtual_ip: vec![10, 0, 0, i as u8 + 1].into(),
            allow_files: false,
        })
        .collect();
    let signed = authority
        .sign_snapshot(&NetworkSnapshot {
            network_id: network_id.to_vec().into(),
            version: 1,
            expires_at_unix_secs: system_clock()() + 600,
            members,
        })
        .unwrap();
    let client_trust =
        ControlTrust::load(scope, Arc::new(ClientFloor(Mutex::new(0))), &signed).unwrap();
    let pins = serde_json::json!({"client_cert_der_hex":hex::encode(client.tls_identity().unwrap().0),
        "bind_context_hex":hex::encode(ctx.encode()),"signed_snapshot_hex":hex::encode(signed.encode_to_vec())});
    let mut cmd = profile_cmd_at(&url, "127.0.0.1:0");
    let start = |cmd: &mut Command| start_profile(cmd, &pins);
    let mut proc = start(&mut cmd);
    let addr = listener(&mut proc);
    // Pre-enrolled synthetic fixture only: the diagnostic does not enroll peers or write.
    let token = pg
        .register_device(
            client.peer_id(),
            "readiness fixture",
            None,
            authority.peer_id(),
            &[5; 32],
            system_clock()(),
        )
        .await
        .unwrap()
        .auth_token;
    tokio::time::timeout(Duration::from_secs(8), async {
        for (path, bearer, expected) in [
            ("/healthz", None, 200),
            ("/readyz", Some(token.as_str()), 503),
            ("/v1/session/ready", None, 401),
            (
                "/v1/session/ready",
                Some("00000000000000000000000000000000"),
                401,
            ),
            ("/v1/session/ready", Some(token.as_str()), 200),
        ] {
            let mut tls = connect(
                TcpStream::connect(addr).await.unwrap(),
                &client,
                &client_trust,
                Agreement {
                    context: ctx,
                    remote_cert: server.tls_identity().unwrap().0,
                },
            )
            .await
            .unwrap();
            let authorization =
                bearer.map_or_else(String::new, |b| format!("Authorization: Bearer {b}\r\n"));
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: peer.ara\r\n{authorization}Connection: close\r\n\r\n"
            );

            tls.write_all(req.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            tls.take(8192).read_to_end(&mut response).await.unwrap();
            assert!(
                response.starts_with(format!("HTTP/1.1 {expected} ").as_bytes()),
                "{path}"
            );
            if path == "/v1/session/ready" && expected == 200 {
                let rendered = String::from_utf8(response).unwrap();
                let (head, body) = rendered.split_once("\r\n\r\n").unwrap();
                assert!(
                    head.lines()
                        .any(|line| line.eq_ignore_ascii_case("cache-control: no-store"))
                );
                assert_eq!(body, r#"{"status":"session-ready"}"#);
            }
        }
    })
    .await
    .unwrap();
    // An independent connection, not a library-side trust cache, observes
    // the server's committed version. Reopening the same signed snapshot
    // in a new OS process must not advertise a listener.
    drop(proc);
    let (committed, cleared): (Vec<u8>, bool) = sqlx::query_as(
        "SELECT committed_be, pending_be IS NULL AND payload IS NULL AND signature IS NULL
           FROM control_snapshot_floors WHERE authority=$1 AND network_id=$2",
    )
    .bind(&authority.peer_id().0[..])
    .bind(&network_id[..])
    .fetch_one(pg.pool())
    .await
    .unwrap();
    assert_eq!(committed.as_slice(), 1u64.to_be_bytes());
    assert!(cleared);
    let mut replay = start(cmd.stderr(Stdio::piped()));
    let exit = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Some(status) = replay.0.try_wait().unwrap() {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("replayed snapshot was not rejected at startup");
    assert!(!exit.success());
    let mut stdout = String::new();
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut replay.0.stdout.take().unwrap(), &mut stdout).unwrap();
    std::io::Read::read_to_string(&mut replay.0.stderr.take().unwrap(), &mut stderr).unwrap();
    assert!(!stdout.contains("prearranged_listen="));
    assert!(
        stderr.to_ascii_lowercase().contains("rollback"),
        "unexpected rejection: {stderr}"
    );
}
