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
#[cfg(target_os = "linux")]
#[path = "continuity/operator_probe.rs"]
mod operator_probe;

async fn lab_db(isolated: bool) -> (String, PgStore) {
    let port: u16 = std::env::var("ARA_PROFILE_TEST_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let password = std::env::var("ARA_PROFILE_TEST_PASSWORD").unwrap();
    assert!(password.len() >= 16 && password.bytes().all(|b| b.is_ascii_hexdigit()));
    let url = format!("postgres://ara_profile_lab:{password}@127.0.0.1:{port}/ara_profile_lab");
    let url = if isolated {
        let db = PgStore::connect(&url, 1).await.unwrap();
        let schema = format!(
            "lab_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(db.pool())
            .await
            .unwrap();
        format!("{url}?options=-csearch_path%3D{schema}")
    } else {
        url
    };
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
    let (url, pg) = lab_db(true).await;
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
            subnet_cidr: None,
            denied_pairs: Vec::new(),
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
    let (committed, cleared, payload, sig, digest): (Vec<u8>, bool, Vec<u8>, Vec<u8>, Vec<u8>) =
        sqlx::query_as(
            "SELECT committed_be, pending_be IS NULL AND payload IS NULL AND signature IS NULL,
                committed_payload, committed_signature, committed_digest
           FROM control_snapshot_floors WHERE authority=$1 AND network_id=$2",
        )
        .bind(&authority.peer_id().0[..])
        .bind(&network_id[..])
        .fetch_one(pg.pool())
        .await
        .unwrap();
    assert_eq!(committed.as_slice(), 1u64.to_be_bytes());
    assert!(cleared);
    assert_eq!(payload, signed.payload);
    assert_eq!(sig, signed.signature);
    assert_eq!(digest.len(), 32);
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

#[tokio::test]
#[ignore = "requires an explicitly supplied local disposable PostgreSQL port and password"]
async fn one_prearranged_process_authenticates_two_independent_peers() {
    let (url, pg) = lab_db(true).await;
    let authority = DeviceKey::from_seed(&[1; 32]);
    let server = DeviceKey::from_seed(&[2; 32]);
    let clients = [10, 11, 12].map(|seed| DeviceKey::from_seed(&[seed; 32]));
    let now = system_clock()();
    let network_id = pg
        .provision_fresh_control_floor(authority.peer_id())
        .await
        .unwrap();
    let scope = ControlScope {
        network_id,
        server: server.peer_id(),
        authority: authority.peer_id(),
    };
    let contexts = clients.each_ref().map(|client| {
        let id = client.peer_id();
        BindContext {
            network_id,
            session_id: SessionId(id.0[..16].try_into().unwrap()),
            path_id: PathId(1),
            generation: 1,
            server: server.peer_id(),
            client: id,
            server_epoch: 1,
            client_epoch: 1,
        }
    });
    // The third identity is genuinely signed into the same scope, but is not pinned by the listener.
    let signed = authority
        .sign_snapshot(&NetworkSnapshot {
            network_id: network_id.to_vec().into(),
            version: 1,
            expires_at_unix_secs: now + 120,
            members: std::iter::once(&server)
                .chain(&clients)
                .enumerate()
                .map(|(i, k)| Member {
                    peer_id: k.peer_id().0.to_vec().into(),
                    virtual_ip: vec![10, 0, 1, (i + 1) as u8].into(),
                    allow_files: false,
                })
                .collect(),
            subnet_cidr: None,
            denied_pairs: Vec::new(),
        })
        .unwrap();
    let mut tokens = Vec::new();
    for client in &clients[..2] {
        tokens.push(
            pg.register_device(
                client.peer_id(),
                "roster fixture",
                None,
                authority.peer_id(),
                &[5; 32],
                now,
            )
            .await
            .unwrap()
            .auth_token,
        );
    }
    let pins = serde_json::json!({
        "signed_snapshot_hex":hex::encode(signed.encode_to_vec()),
        "peers":(0..2).map(|i| serde_json::json!({
            "bind_context_hex":hex::encode(contexts[i].encode()),
            "client_cert_der_hex":hex::encode(clients[i].tls_identity().unwrap().0),
        })).collect::<Vec<_>>(),
    });
    let mut proc = start_profile(&mut profile_cmd_at(&url, "127.0.0.1:0"), &pins);
    let addr = listener(&mut proc);
    let trusts = [(); 3]
        .map(|_| ControlTrust::load(scope, Arc::new(ClientFloor(Mutex::new(0))), &signed).unwrap());
    let open = |i: usize, context: BindContext| {
        let (client, trust, cert) = (&clients[i], &trusts[i], server.tls_identity().unwrap().0);
        async move {
            connect(
                TcpStream::connect(addr).await.unwrap(),
                client,
                trust,
                Agreement {
                    context,
                    remote_cert: cert,
                },
            )
            .await
        }
    };
    let probe = |mut tls: tokio_rustls::client::TlsStream<TcpStream>, token: String| async move {
        let request = format!(
            "GET /v1/session/ready HTTP/1.1\r\nHost: peer.ara\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tls.take(8192).read_to_end(&mut response).await.unwrap();
        response
    };
    tokio::time::timeout(Duration::from_secs(9), async {
        let (a, b) = tokio::join!(open(0, contexts[0]), open(1, contexts[1]));
        let (a, b) = tokio::join!(
            probe(a.unwrap(), tokens[0].clone()),
            probe(b.unwrap(), tokens[1].clone())
        );
        for response in [a, b] {
            assert!(response.starts_with(b"HTTP/1.1 200 "));
            assert!(response.ends_with(br#"{"status":"session-ready"}"#));
        }
        // Source addresses are loopback for all peers. Neither a wrong C1 epoch
        // from a pinned certificate, nor an unpinned signed member enters HTTP.
        let mismatch = BindContext {
            client_epoch: 2,
            ..contexts[0]
        };
        assert!(open(0, mismatch).await.is_err());
        assert!(open(2, contexts[2]).await.is_err());
        let stolen = probe(open(0, contexts[0]).await.unwrap(), tokens[1].clone()).await;
        assert!(stolen.starts_with(b"HTTP/1.1 401 "));
    })
    .await
    .unwrap();
    let floor: (Vec<u8>,bool) = sqlx::query_as(
        "SELECT committed_be, pending_be IS NULL FROM control_snapshot_floors WHERE authority=$1 AND network_id=$2"
    ).bind(&authority.peer_id().0[..]).bind(&network_id[..]).fetch_one(pg.pool()).await.unwrap();
    assert_eq!(
        (floor.0.as_slice(), floor.1),
        (1u64.to_be_bytes().as_slice(), true)
    );
}

/// Two independently authenticated ingress processes follow only a newer,
/// bound signed commit. Legacy rows and cold old/equal starts still deny.
#[tokio::test]
#[ignore = "requires an explicitly supplied local disposable PostgreSQL port and password"]
async fn shared_floor_refreshes_two_live_ingresses_but_never_cold_replays() {
    use ara_control::model::CreateRoomRequest;
    use ara_identity::SnapshotVerifier;
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncBufReadExt, BufStream};

    let (url, pg) = lab_db(true).await;
    let (authority, client) = (
        DeviceKey::from_seed(&[1; 32]),
        DeviceKey::from_seed(&[14; 32]),
    );
    let servers = [2, 8, 9].map(|i| DeviceKey::from_seed(&[i; 32]));
    let now = system_clock()();
    let registered = pg
        .register_device(
            client.peer_id(),
            "shared floor fixture",
            None,
            authority.peer_id(),
            &[5; 32],
            now,
        )
        .await
        .unwrap();
    let room = pg
        .create_room(
            client.peer_id(),
            CreateRoomRequest {
                room_name: "shared floor lab".into(),
                subnet_cidr: None,
                snapshot_ttl_secs: None,
                offline_grace_secs: None,
                room_code_ttl_secs: None,
            },
            &authority,
            &[5; 32],
            now,
        )
        .await
        .unwrap();
    let business_net: [u8; 16] = hex::decode(&room.network_id).unwrap().try_into().unwrap();
    let network_id = pg
        .provision_fresh_control_floor(authority.peer_id())
        .await
        .unwrap();
    assert_ne!(network_id, business_net);
    let context = servers
        .iter()
        .enumerate()
        .map(|(i, server)| BindContext {
            network_id,
            session_id: SessionId([20 + i as u8; 16]),
            path_id: PathId(1),
            generation: 1,
            server: server.peer_id(),
            client: client.peer_id(),
            server_epoch: 1,
            client_epoch: 1,
        })
        .collect::<Vec<_>>();
    let snapshot = |version| {
        authority
            .sign_snapshot(&NetworkSnapshot {
                network_id: network_id.to_vec().into(),
                version,
                expires_at_unix_secs: now + 120,
                members: servers
                    .iter()
                    .chain(std::iter::once(&client))
                    .enumerate()
                    .map(|(i, k)| Member {
                        peer_id: k.peer_id().0.to_vec().into(),
                        virtual_ip: vec![10, 0, 2, i as u8 + 1].into(),
                        allow_files: false,
                    })
                    .collect(),
                subnet_cidr: None,
                denied_pairs: Vec::new(),
            })
            .unwrap()
    };
    let signed = [snapshot(1), snapshot(2)];
    let launch = |i: usize, version: usize| {
        let mut args = profile_cmd_at(&url, "127.0.0.1:0");
        args.env(
            "ARA_CONTROL_DEVICE_SEED_HEX",
            hex::encode([[2, 8, 9][i]; 32]),
        )
        .stderr(Stdio::piped());
        start_profile(
            &mut args,
            &serde_json::json!({
                "client_cert_der_hex":hex::encode(client.tls_identity().unwrap().0),
                "signed_snapshot_hex":hex::encode(signed[version].encode_to_vec()),
                "bind_context_hex":hex::encode(context[i].encode()),
            }),
        )
    };
    let trust = [0, 1].map(|i| {
        ControlTrust::load(
            ControlScope {
                network_id,
                server: servers[i].peer_id(),
                authority: authority.peer_id(),
            },
            Arc::new(ClientFloor(Mutex::new(0))),
            &signed[i],
        )
        .unwrap()
    });
    let connect_at = |addr: SocketAddr, i: usize| {
        let (client, trust, expected) = (
            &client,
            &trust[i],
            Agreement {
                context: context[i],
                remote_cert: servers[i].tls_identity().unwrap().0,
            },
        );
        async move {
            connect(
                TcpStream::connect(addr).await.unwrap(),
                client,
                trust,
                expected,
            )
            .await
        }
    };

    async fn latest(
        io: &mut BufStream<tokio_rustls::client::TlsStream<TcpStream>>,
        request: &str,
    ) -> (u16, Vec<u8>) {
        tokio::time::timeout(Duration::from_secs(5), async {
            io.write_all(request.as_bytes()).await.unwrap();
            io.flush().await.unwrap();
            let mut line = String::new();
            io.read_line(&mut line).await.unwrap();
            let code = line
                .split_ascii_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            let mut len = None;
            for _ in 0..32 {
                line.clear();
                assert_ne!(io.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = Some(n.trim().parse::<usize>().unwrap());
                }
            }
            let mut body = vec![0; len.filter(|n| *n <= 8192).unwrap()];
            io.read_exact(&mut body).await.unwrap();
            (code, body)
        })
        .await
        .unwrap()
    }

    let request = format!(
        "GET /v1/rooms/{}/snapshots/latest.pb HTTP/1.1\r\nHost: peer.ara\r\nAuthorization: Bearer {}\r\n\r\n",
        room.network_id, registered.auth_token
    );
    let mut a = launch(0, 0);
    let addr_a = listener(&mut a);
    let mut a_session = BufStream::new(connect_at(addr_a, 0).await.unwrap());
    let (a_before, business) = latest(&mut a_session, &request).await;
    assert_eq!(a_before, 200);
    let business_snapshot =
        ara_proto::control::SignedSnapshot::decode_frame(business.clone().into()).unwrap();
    let mut verifier = SnapshotVerifier::new(authority.peer_id(), business_net, 0).unwrap();
    let business = (
        business,
        verifier
            .apply(&business_snapshot, system_clock()())
            .unwrap()
            .version,
    );
    let business_sha = hex::encode(Sha256::digest(&business.0));
    let mut b = launch(1, 1);
    let addr_b = listener(&mut b);
    assert_ne!(addr_a, addr_b);
    let pids = [a.0.id(), b.0.id()];
    assert_ne!(pids[0], pids[1]);
    assert_ne!(servers[0].peer_id(), servers[1].peer_id());
    let mut b_session = BufStream::new(connect_at(addr_b, 1).await.unwrap());
    let ((a_after, business_a), (b_after, business_b)) = tokio::join!(
        latest(&mut a_session, &request),
        latest(&mut b_session, &request)
    );
    assert_eq!((a_after, b_after), (200, 200));
    assert_eq!(business_b, business.0);
    assert_eq!(business_a, business.0);
    assert!(connect_at(addr_a, 0).await.is_ok());
    assert!(a.0.try_wait().unwrap().is_none() && b.0.try_wait().unwrap().is_none());

    let floor: (Vec<u8>, bool, Vec<u8>, Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT committed_be, pending_be IS NULL AND payload IS NULL AND signature IS NULL,
                committed_payload, committed_signature, committed_digest
         FROM control_snapshot_floors WHERE authority=$1 AND network_id=$2",
    )
    .bind(&authority.peer_id().0[..])
    .bind(&network_id[..])
    .fetch_one(pg.pool())
    .await
    .unwrap();
    assert_eq!(floor.0.as_slice(), 2u64.to_be_bytes());
    assert!(floor.1);
    assert_eq!(floor.2, signed[1].payload);
    assert_eq!(floor.3, signed[1].signature);
    assert_eq!(floor.4.len(), 32);

    // A cold third ingress must not start at either v1 or v2 even with the exact
    // committed proof and an otherwise valid independent server pin.
    for version in [0, 1] {
        let mut replay = launch(2, version);
        let exited = tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if let Some(e) = replay.0.try_wait().unwrap() {
                    break e;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert!(!exited.success());
        let mut text = String::new();
        std::io::Read::read_to_string(&mut replay.0.stdout.take().unwrap(), &mut text).unwrap();
        assert!(!text.contains("prearranged_listen="));
        text.clear();
        std::io::Read::read_to_string(&mut replay.0.stderr.take().unwrap(), &mut text).unwrap();
        assert!(text.to_ascii_lowercase().contains("rollback"));
    }

    // A retained v2 number cannot substitute for proof. Model a migrated
    // legacy row in this disposable database; neither warm session can read.
    sqlx::query(
        "UPDATE control_snapshot_floors
                   SET committed_payload=NULL, committed_signature=NULL, committed_digest=NULL
                 WHERE authority=$1 AND network_id=$2",
    )
    .bind(&authority.peer_id().0[..])
    .bind(&network_id[..])
    .execute(pg.pool())
    .await
    .unwrap();
    let ((legacy_a, _), (legacy_b, _)) = tokio::join!(
        latest(&mut a_session, &request),
        latest(&mut b_session, &request)
    );
    assert_eq!((legacy_a, legacy_b), (409, 409));

    // Publish a genuinely newer signed revocation using the normal writer API.
    // Ingress A is removed; B and the already registered client remain.
    let v3 = authority
        .sign_snapshot(&NetworkSnapshot {
            network_id: network_id.to_vec().into(),
            version: 3,
            expires_at_unix_secs: now + 120,
            members: [&servers[1], &client]
                .iter()
                .enumerate()
                .map(|(i, k)| Member {
                    peer_id: k.peer_id().0.to_vec().into(),
                    virtual_ip: vec![10, 0, 2, i as u8 + 1].into(),
                    allow_files: false,
                })
                .collect(),
            subnet_cidr: None,
            denied_pairs: Vec::new(),
        })
        .unwrap();
    let _writer = ControlTrust::load_durable(
        ControlScope {
            network_id,
            server: servers[1].peer_id(),
            authority: authority.peer_id(),
        },
        pg.clone(),
        &v3,
    )
    .await
    .unwrap();
    let ((revoked_a, _), (revoked_b, read_b)) = tokio::join!(
        latest(&mut a_session, &request),
        latest(&mut b_session, &request)
    );
    assert_eq!((revoked_a, revoked_b), (403, 200));
    assert!(connect_at(addr_a, 0).await.is_err());
    assert_eq!(read_b, business.0);
    println!(
        "bound_v2_A={a_after} bound_v2_B={b_after} A_v2_fresh_bind=OK legacy_v2_A={legacy_a} legacy_v2_B={legacy_b} revoked_v3_A={revoked_a} retained_v3_B={revoked_b} business_snapshot_version={} business_signed_sha256={business_sha} shared_floor_network={} business_room={} a_listener={addr_a} b_listener={addr_b} a_pid={} b_pid={} cold_older_v1=DENIED cold_equal_v2=DENIED",
        business.1,
        hex::encode(network_id),
        hex::encode(business_net),
        pids[0],
        pids[1],
    );
}
