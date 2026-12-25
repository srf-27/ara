use std::{collections::HashMap, fs, sync::Arc};

use ara_proto::version::{Component, ProtocolRange, ProtocolSet, SemVer};
use ara_update::{
    MANIFEST_SCHEMA_VERSION, ManifestProtocols, ReleaseAsset, ReleaseManifest, UpdateCheckResult,
    UpdateConfig, check_update, cleanup_stale_backup, current_target_triple, download_and_stage,
    install_binary_atomic, sign_manifest, verify_signed_manifest,
};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

fn test_keypair() -> ([u8; 32], [u8; 32]) {
    let seed = [0x42u8; 32];
    let pubkey = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    (seed, pubkey)
}

fn sample_manifest(
    component: Component,
    version: &str,
    url: String,
    payload: &[u8],
) -> ReleaseManifest {
    ReleaseManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        component: component.as_str().to_owned(),
        version: version.to_owned(),
        tag: format!("{}{version}", component.tag_prefix()),
        notes: "release notes".to_owned(),
        expires_at_unix_secs: None,
        protocols: ManifestProtocols::from_protocol_set(ProtocolSet::for_component(component)),
        assets: vec![ReleaseAsset {
            target: current_target_triple().to_owned(),
            filename: format!("ara-{component}-bin"),
            url,
            sha256: hex::encode(Sha256::digest(payload)),
            size: payload.len() as u64,
            archive_member: None,
            binary_sha256: None,
        }],
        components: Vec::new(),
    }
}

#[test]
fn manifest_sign_verify_and_tamper_rejections() {
    let (seed, pubkey) = test_keypair();
    let url = "https://github.com/srf-27/ara/releases/download/v0.2.0/ara-client-bin".to_owned();
    let manifest = sample_manifest(Component::Client, "0.2.0", url.clone(), b"binary-v2");
    let signed = sign_manifest(&manifest, &seed).unwrap();
    let raw = serde_json::to_vec(&signed).unwrap();

    let verified = verify_signed_manifest(&raw, Component::Client, &pubkey, false).unwrap();
    assert_eq!(verified.version, "0.2.0");

    // Unified suite manifest resolves per-component entry cleanly.
    let suite = ReleaseManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        component: "suite".to_owned(),
        version: "0.2.0".to_owned(),
        tag: "v0.2.0".to_owned(),
        notes: "unified".to_owned(),
        expires_at_unix_secs: None,
        protocols: ManifestProtocols::from_protocol_set(ProtocolSet::for_component(
            Component::Client,
        )),
        assets: Vec::new(),
        components: vec![ara_update::ComponentEntry {
            component: "desktop".to_owned(),
            protocols: ManifestProtocols::from_protocol_set(ProtocolSet::for_component(
                Component::Desktop,
            )),
            assets: vec![ReleaseAsset {
                target: current_target_triple().to_owned(),
                filename: "ara-v0.2.0-windows-x86_64-portable.zip".to_owned(),
                url: "https://github.com/srf-27/ara/releases/download/v0.2.0/ara-v0.2.0-windows-x86_64-portable.zip".to_owned(),
                sha256: hex::encode(Sha256::digest(b"zip-bytes")),
                size: 9,
                archive_member: Some("ara-suite-0.2.0/bin/ara-desktop.exe".to_owned()),
                binary_sha256: Some(hex::encode(Sha256::digest(b"exe-bytes"))),
            }],
        }],
    };
    let suite_raw = serde_json::to_vec(&sign_manifest(&suite, &seed).unwrap()).unwrap();
    let resolved = verify_signed_manifest(&suite_raw, Component::Desktop, &pubkey, false).unwrap();
    assert_eq!(resolved.component, "desktop");
    assert_eq!(resolved.assets.len(), 1);
    assert!(verify_signed_manifest(&suite_raw, Component::Control, &pubkey, false).is_err());

    // Unsafe archive member path must be rejected.
    let mut bad_suite = suite;
    bad_suite.components[0].assets[0].archive_member = Some("../escape.exe".to_owned());
    let bad_raw = serde_json::to_vec(&sign_manifest(&bad_suite, &seed).unwrap()).unwrap();
    assert!(verify_signed_manifest(&bad_raw, Component::Desktop, &pubkey, false).is_err());

    // Wrong pinned public key rejected.
    let other_pub = SigningKey::from_bytes(&[0x99u8; 32])
        .verifying_key()
        .to_bytes();
    assert!(verify_signed_manifest(&raw, Component::Client, &other_pub, false).is_err());

    // Wrong component rejected.
    assert!(verify_signed_manifest(&raw, Component::Desktop, &pubkey, false).is_err());

    // Tampered payload rejected.
    let mut tampered = signed.clone();
    tampered.payload_json = tampered.payload_json.replace("0.2.0", "0.9.9");
    let tampered_raw = serde_json::to_vec(&tampered).unwrap();
    assert!(verify_signed_manifest(&tampered_raw, Component::Client, &pubkey, false).is_err());

    // Disallowed non-GitHub URL rejected in production mode.
    let evil_manifest = sample_manifest(
        Component::Client,
        "0.2.0",
        "https://evil.example/ara-client".to_owned(),
        b"binary-v2",
    );
    let evil_raw = serde_json::to_vec(&sign_manifest(&evil_manifest, &seed).unwrap()).unwrap();
    assert!(verify_signed_manifest(&evil_raw, Component::Client, &pubkey, false).is_err());
}

#[tokio::test]
async fn update_check_redirect_download_compat_and_atomic_swap() {
    let (seed, pubkey) = test_keypair();
    let payload = b"fake-binary-v0.3.0-payload".to_vec();

    let mut routes = HashMap::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound = listener.local_addr().unwrap();
    routes.insert(
        "/redirect/bin".to_owned(),
        (
            302,
            vec![("Location".to_owned(), "/real/bin".to_owned())],
            vec![],
        ),
    );
    routes.insert("/real/bin".to_owned(), (200, vec![], payload.clone()));
    let mut manifest = sample_manifest(
        Component::Client,
        "0.3.0",
        format!("http://{bound}/redirect/bin"),
        &payload,
    );
    manifest.protocols.ipc_min = Some(1);
    manifest.protocols.ipc_max = Some(2);
    let signed_bytes = serde_json::to_vec(&sign_manifest(&manifest, &seed).unwrap()).unwrap();
    routes.insert("/manifest.json".to_owned(), (200, vec![], signed_bytes));
    let routes = Arc::new(routes);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let routes = routes.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, headers, body) = routes
                    .get(path)
                    .cloned()
                    .unwrap_or_else(|| (404, vec![], b"not found".to_vec()));
                let reason = if status == 302 { "Found" } else { "OK" };
                let mut head = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (k, v) in headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            });
        }
    });

    let cfg_ok = UpdateConfig {
        component: Component::Client,
        current_version: SemVer::parse("0.1.0").unwrap(),
        public_key: pubkey,
        peer_protocols: Some(ProtocolSet {
            control_api: Some(ProtocolRange::new(1, 1)),
            ipc: Some(ProtocolRange::new(2, 2)),
            peer: None,
        }),
        manifest_url_override: Some(format!("http://{bound}/manifest.json")),
        allow_loopback_http: true,
    };

    // Compatible cross-version update succeeds and downloads via 302 redirect.
    let res = check_update(&cfg_ok).await.unwrap();
    let UpdateCheckResult::UpdateAvailable { asset, latest, .. } = res else {
        panic!("expected UpdateAvailable");
    };
    assert_eq!(latest.to_string(), "0.3.0");

    // Current >= latest reports UpToDate.
    let mut cfg_same = cfg_ok.clone();
    cfg_same.current_version = SemVer::parse("0.3.0").unwrap();
    assert!(matches!(
        check_update(&cfg_same).await.unwrap(),
        UpdateCheckResult::UpToDate { .. }
    ));

    // Incompatible peer protocol range blocks update.
    let mut cfg_conflict = cfg_ok.clone();
    cfg_conflict.peer_protocols = Some(ProtocolSet {
        control_api: None,
        ipc: Some(ProtocolRange::new(3, 3)),
        peer: None,
    });
    assert!(matches!(
        check_update(&cfg_conflict).await.unwrap(),
        UpdateCheckResult::Incompatible { .. }
    ));

    let temp_dir = std::env::temp_dir().join(format!("ara-update-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).unwrap();
    let target_exe = temp_dir.join("ara-client");
    fs::write(&target_exe, b"old-binary-v0.1.0").unwrap();

    let staged = download_and_stage(&cfg_ok, &asset, &temp_dir.join("stage"))
        .await
        .unwrap();
    assert_eq!(fs::read(&staged).unwrap(), payload);

    let backup = install_binary_atomic(&target_exe, &staged).unwrap();
    assert_eq!(fs::read(&target_exe).unwrap(), payload);
    assert_eq!(fs::read(&backup).unwrap(), b"old-binary-v0.1.0");
    cleanup_stale_backup(&target_exe);
    assert!(!backup.exists());

    let _ = fs::remove_dir_all(&temp_dir);
    server.abort();
}

#[tokio::test]
async fn archive_backed_download_and_stage_verifies_member_sha256() {
    let (seed, pubkey) = test_keypair();
    let temp_dir = std::env::temp_dir().join(format!("ara-update-archive-{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    let inner_dir = temp_dir.join("src").join("pkg");
    fs::create_dir_all(&inner_dir).unwrap();
    let raw_bin = b"fake-extracted-ara-client-payload-v0.4.0".to_vec();
    let bin_path = inner_dir.join("ara-client");
    fs::write(&bin_path, &raw_bin).unwrap();
    let archive_path = temp_dir.join("ara-v0.4.0-test.tar.gz");
    let status = std::process::Command::new("tar")
        .arg("-czf")
        .arg(&archive_path)
        .arg("-C")
        .arg(temp_dir.join("src"))
        .arg("pkg/ara-client")
        .status()
        .expect("tar must be available");
    assert!(status.success());
    let archive_bytes = fs::read(&archive_path).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound = listener.local_addr().unwrap();
    let suite = ReleaseManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        component: "suite".to_owned(),
        version: "0.4.0".to_owned(),
        tag: "v0.4.0".to_owned(),
        notes: "archive test".to_owned(),
        expires_at_unix_secs: None,
        protocols: ManifestProtocols::from_protocol_set(ProtocolSet::for_component(
            Component::Client,
        )),
        assets: Vec::new(),
        components: vec![ara_update::ComponentEntry {
            component: "client".to_owned(),
            protocols: ManifestProtocols::from_protocol_set(ProtocolSet::for_component(
                Component::Client,
            )),
            assets: vec![ReleaseAsset {
                target: current_target_triple().to_owned(),
                filename: "ara-v0.4.0-test.tar.gz".to_owned(),
                url: format!("http://{bound}/bundle.tar.gz"),
                sha256: hex::encode(Sha256::digest(&archive_bytes)),
                size: archive_bytes.len() as u64,
                archive_member: Some("pkg/ara-client".to_owned()),
                binary_sha256: Some(hex::encode(Sha256::digest(&raw_bin))),
            }],
        }],
    };
    let manifest_bytes = serde_json::to_vec(&sign_manifest(&suite, &seed).unwrap()).unwrap();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let manifest_bytes = manifest_bytes.clone();
            let archive_bytes = archive_bytes.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = if path == "/manifest.json" {
                    manifest_bytes
                } else {
                    archive_bytes
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            });
        }
    });

    let cfg = UpdateConfig {
        component: Component::Client,
        current_version: SemVer::parse("0.2.0").unwrap(),
        public_key: pubkey,
        peer_protocols: None,
        manifest_url_override: Some(format!("http://{bound}/manifest.json")),
        allow_loopback_http: true,
    };
    let UpdateCheckResult::UpdateAvailable { asset, latest, .. } =
        check_update(&cfg).await.unwrap()
    else {
        panic!("expected UpdateAvailable");
    };
    assert_eq!(latest.to_string(), "0.4.0");
    let extracted = download_and_stage(&cfg, &asset, &temp_dir.join("stage"))
        .await
        .unwrap();
    assert_eq!(fs::read(&extracted).unwrap(), raw_bin);

    let _ = fs::remove_dir_all(&temp_dir);
    server.abort();
}
