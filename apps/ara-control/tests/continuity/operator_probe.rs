//! One disposable, genuinely authenticated operator probe experiment.
use super::*;
use std::process::Output;

fn invoke(addr: SocketAddr, profile: &serde_json::Value) -> Output {
    let mut process = Command::new(env!("CARGO_BIN_EXE_ara-control"));
    let mut child = process
        .env_clear()
        .args(["probe-session-ready", "--port", &addr.port().to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(profile.to_string().as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn fails(addr: SocketAddr, profile: &serde_json::Value, label: &str, secrets: &[&str]) {
    let output = invoke(addr, profile);
    assert!(!output.status.success(), "{label}");
    assert!(output.stdout.is_empty(), "{label}");
    let err = String::from_utf8(output.stderr).unwrap();
    assert!(err.contains("session") || err.contains("proof"), "{label}");
    assert!(
        secrets.iter().all(|secret| !err.contains(secret)),
        "{label}: private data in error"
    );
    println!("session probe rejected {label}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires one disposable TLS PostgreSQL container and its synthetic CA fixtures"]
async fn actual_operator_probe_uses_verified_current_floor() {
    assert_eq!(
        std::env::var("ARA_PROBE_TEST_LOCAL_ONLY").as_deref(),
        Ok("1")
    );
    assert!(Path::new("/.dockerenv").is_file());
    let links: Vec<_> = std::fs::read_dir("/sys/class/net")
        .unwrap()
        .map(|link| link.unwrap().file_name())
        .collect();
    assert_eq!(links, ["lo"]);
    let (url, pg) = lab_db(false).await;
    let ca = std::fs::read_to_string("/fixture-ca/ca.crt").unwrap();
    let other_ca = std::fs::read_to_string("/fixture-ca/wrong-ca.crt").unwrap();
    let [authority, server, client] = [1, 2, 15].map(|byte| DeviceKey::from_seed(&[byte; 32]));
    let password = hex::encode(ara_control::model::random_bytes::<16>().unwrap());
    // Test-only fixed role and generated SQL-safe hexadecimal password. The
    // probe itself never provisions a role, floor, bearer, or peer enrollment.
    let mut role_tx = pg.pool().begin().await.unwrap();
    sqlx::query("SELECT set_config('ara.temporary_probe_password', $1, true)")
        .bind(&password)
        .execute(&mut *role_tx)
        .await
        .unwrap();
    sqlx::raw_sql(
        "DO $fixture$
          BEGIN
            EXECUTE pg_catalog.format('CREATE ROLE ara_probe_lab LOGIN PASSWORD %L',
                pg_catalog.current_setting('ara.temporary_probe_password'));
          END; $fixture$;
         GRANT CONNECT ON DATABASE ara_profile_lab TO ara_probe_lab;
         GRANT USAGE ON SCHEMA public TO ara_probe_lab;
         GRANT SELECT (authority, network_id, committed_be, pending_be, payload, signature,
                       committed_digest, committed_payload, committed_signature)
             ON public.control_snapshot_floors TO ara_probe_lab;",
    )
    .execute(&mut *role_tx)
    .await
    .unwrap();
    role_tx.commit().await.unwrap();
    let now = system_clock()();
    let expires = now + 8;
    let registration = pg
        .register_device(
            client.peer_id(),
            "synthetic probe peer",
            None,
            authority.peer_id(),
            &[5; 32],
            now,
        )
        .await
        .unwrap();
    let network_id = pg
        .provision_fresh_control_floor(authority.peer_id())
        .await
        .unwrap();
    let ctx = BindContext {
        network_id,
        server: server.peer_id(),
        client: client.peer_id(),
        session_id: SessionId([16; 16]),
        path_id: PathId(1),
        generation: 1,
        server_epoch: 1,
        client_epoch: 1,
    };
    let signed = authority
        .sign_snapshot(&NetworkSnapshot {
            network_id: network_id.to_vec().into(),
            version: 1,
            expires_at_unix_secs: expires,
            members: [&client, &server]
                .into_iter()
                .enumerate()
                .map(|(i, key)| Member {
                    peer_id: key.peer_id().0.to_vec().into(),
                    virtual_ip: vec![10, 0, 0, i as u8 + 1].into(),
                    allow_files: false,
                })
                .collect(),
            subnet_cidr: None,
            denied_pairs: Vec::new(),
        })
        .unwrap();
    let mut service = start_profile(
        &mut profile_cmd_at(&url, "127.0.0.1:0"),
        &serde_json::json!({
            "client_cert_der_hex":hex::encode(client.tls_identity().unwrap().0),
            "signed_snapshot_hex":hex::encode(signed.encode_to_vec()),
            "bind_context_hex":hex::encode(ctx.encode()),
        }),
    );
    let addr = listener(&mut service);
    let mut profile = serde_json::json!({
        "authority_public_key_hex":hex::encode(authority.peer_id().0),
        "bind_context_hex":hex::encode(ctx.encode()),
        "client_seed_hex":hex::encode([15; 32]),
        "server_cert_der_hex":hex::encode(server.tls_identity().unwrap().0),
        "bearer_hex":registration.auth_token,
        "database":{
            "port":std::env::var("ARA_PROFILE_TEST_PORT").unwrap().parse::<u16>().unwrap(),
            "username":"ara_probe_lab",
            "name":"ara_profile_lab",
            "password":password,
            "ca_pem":ca,
        },
    });
    let secrets = [
        profile["client_seed_hex"].as_str().unwrap(),
        profile["bearer_hex"].as_str().unwrap(),
        profile["database"]["password"].as_str().unwrap(),
    ];
    let output = invoke(addr, &profile);
    assert!(output.status.success(), "trusted probe did not succeed");
    assert_eq!(output.stdout, b"session-ready\n");
    assert!(output.stderr.is_empty());
    println!(
        "session probe: actual TLS PostgreSQL SELECT-only + real C1 ingress + authenticated ready"
    );

    let mut modified = profile.clone();
    modified["bearer_hex"] = hex::encode([21; 16]).into();
    fails(addr, &modified, "wrong bearer", &secrets);
    modified = profile.clone();
    modified["server_cert_der_hex"] =
        hex::encode(DeviceKey::from_seed(&[31; 32]).tls_identity().unwrap().0).into();
    fails(addr, &modified, "wrong C1 leaf", &secrets);
    modified = profile.clone();
    modified["bind_context_hex"] = hex::encode(
        BindContext {
            generation: 2,
            ..ctx
        }
        .encode(),
    )
    .into();
    fails(addr, &modified, "wrong C1 binding", &secrets);
    modified = profile.clone();
    modified["database"]["ca_pem"] = other_ca.into();
    fails(addr, &modified, "independent wrong PostgreSQL CA", &secrets);
    let unused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let unreachable = unused.local_addr().unwrap();
    drop(unused);
    assert!(TcpStream::connect(unreachable).await.is_err());
    fails(
        unreachable,
        &profile,
        "unreachable loopback ingress",
        &secrets,
    );

    let before: (Vec<u8>, Vec<u8>, bool) = sqlx::query_as(
        "SELECT committed_be, committed_digest, pending_be IS NULL
         FROM control_snapshot_floors WHERE authority=$1 AND network_id=$2",
    )
    .bind(&authority.peer_id().0[..])
    .bind(&network_id[..])
    .fetch_one(pg.pool())
    .await
    .unwrap();
    while system_clock()() < expires {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(service.0.try_wait().unwrap().is_none());
    fails(
        addr,
        &profile,
        "expired committed authoritative snapshot",
        &secrets,
    );
    let after: (Vec<u8>, Vec<u8>, bool) = sqlx::query_as(
        "SELECT committed_be, committed_digest, pending_be IS NULL
         FROM control_snapshot_floors WHERE authority=$1 AND network_id=$2",
    )
    .bind(&authority.peer_id().0[..])
    .bind(&network_id[..])
    .fetch_one(pg.pool())
    .await
    .unwrap();
    assert_eq!(before, after);
    assert_eq!(after.0.as_slice(), 1u64.to_be_bytes());
    assert!(after.2);
    // Hold the original input only for this fixture's diagnostic lifetime.
    profile["database"]["password"] = serde_json::Value::Null;
    println!("session probe: durable floor remained unchanged");
}
