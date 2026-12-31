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
            installer: None,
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
                installer: None,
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
    manifest.protocols.ipc_max = Some(3);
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
        ipc: Some(ProtocolRange::new(4, 4)),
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
                installer: None,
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

#[tokio::test]
async fn imp10_updater_e2e_components_major_upgrade_smoke_fail_rollback_and_sanitization() {
    use ara_update::{ApplyOutcome, UpdateError, check_and_apply, sanitize_restart_args};
    use std::ffi::OsString;

    // 1. Restart argument sanitization strips secret and one-shot enrollment flags.
    let cleaned = sanitize_restart_args(
        [
            "--state-dir",
            "/var/lib/ara",
            "--auth-key",
            "arakey1_secret",
            "--auth-key=arakey1_inline",
            "--auth-key-stdin",
            "--signal-ready",
            "--bootstrap-passkey-file",
            "/etc/ara/bs",
            "--bootstrap-passkey-ttl-secs",
            "60",
            "--bootstrap-passkey-max-uses=1",
            "--bootstrap-passkey-unlimited",
            "--bootstrap-passkey-permanent",
            "--update-check-interval-secs",
            "0",
        ]
        .into_iter()
        .map(OsString::from),
    );
    let cleaned_strs: Vec<_> = cleaned.iter().map(|s| s.to_string_lossy()).collect();
    assert_eq!(
        cleaned_strs,
        vec![
            "--state-dir",
            "/var/lib/ara",
            "--update-check-interval-secs",
            "0"
        ]
    );

    // 2. Component compatibility checks (desktop, client, control) and wrong-platform / tamper rejections.
    let (seed, pubkey) = test_keypair();
    let bad_target_manifest = ReleaseManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        component: "client".to_owned(),
        version: "0.9.0".to_owned(),
        tag: "v0.9.0".to_owned(),
        notes: "wrong target".to_owned(),
        expires_at_unix_secs: None,
        protocols: ManifestProtocols::from_protocol_set(ProtocolSet::for_component(
            Component::Client,
        )),
        assets: vec![ReleaseAsset {
            target: "mips64-unknown-linux-gnu".to_owned(),
            filename: "ara-client".to_owned(),
            url: "https://github.com/srf-27/ara/releases/download/v0.9.0/ara-client".to_owned(),
            sha256: hex::encode(Sha256::digest(b"x")),
            size: 1,
            archive_member: None,
            binary_sha256: None,
            installer: None,
        }],
        components: Vec::new(),
    };
    let bad_target_raw =
        serde_json::to_vec(&sign_manifest(&bad_target_manifest, &seed).unwrap()).unwrap();
    let verified_bad =
        verify_signed_manifest(&bad_target_raw, Component::Client, &pubkey, false).unwrap();
    assert!(
        !verified_bad
            .assets
            .iter()
            .any(|a| a.target == current_target_triple()),
        "wrong platform target must not match current host"
    );

    // 3. Prepare fake executable scripts for smoke-check failure & atomic swap + rollback.
    #[cfg(windows)]
    let (good_bytes, bad_bytes, exe_name): (Vec<u8>, Vec<u8>, &str) = (
        b"@echo off\r\necho ara-client 0.9.0\r\n".to_vec(),
        b"@echo off\r\necho ara-client 0.0.1\r\nexit /b 1\r\n".to_vec(),
        "ara-client.cmd",
    );
    #[cfg(unix)]
    let (good_bytes, bad_bytes, exe_name): (Vec<u8>, Vec<u8>, &str) = (
        b"#!/bin/sh\necho 'ara-client 0.9.0'\n".to_vec(),
        b"#!/bin/sh\necho 'ara-client 0.0.1'\nexit 1\n".to_vec(),
        "ara-client",
    );
    let orig_bytes = b"original-v0.2.7-bytes".to_vec();

    let mut routes = HashMap::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound = listener.local_addr().unwrap();
    routes.insert("/good".to_owned(), good_bytes.clone());
    routes.insert("/bad-smoke".to_owned(), bad_bytes.clone());

    let make_suite = |ver: &str, path: &str, sha: String, size: u64| {
        let suite = ReleaseManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            component: "suite".to_owned(),
            version: ver.to_owned(),
            tag: format!("v{ver}"),
            notes: "imp10".to_owned(),
            expires_at_unix_secs: None,
            protocols: ManifestProtocols::from_protocol_set(ProtocolSet::for_component(
                Component::Client,
            )),
            assets: Vec::new(),
            components: [Component::Desktop, Component::Client, Component::Control]
                .into_iter()
                .map(|c| ara_update::ComponentEntry {
                    component: c.as_str().to_owned(),
                    protocols: ManifestProtocols::from_protocol_set(ProtocolSet::for_component(c)),
                    assets: vec![ReleaseAsset {
                        target: current_target_triple().to_owned(),
                        filename: exe_name.to_owned(),
                        url: format!("http://{bound}{path}"),
                        sha256: sha.clone(),
                        size,
                        archive_member: None,
                        binary_sha256: None,
                        installer: None,
                    }],
                })
                .collect(),
        };
        serde_json::to_vec(&sign_manifest(&suite, &seed).unwrap()).unwrap()
    };

    routes.insert(
        "/m-size.json".to_owned(),
        make_suite(
            "0.9.0",
            "/good",
            hex::encode(Sha256::digest(&good_bytes)),
            good_bytes.len() as u64 + 10,
        ),
    );
    routes.insert(
        "/m-sha.json".to_owned(),
        make_suite("0.9.0", "/good", "00".repeat(32), good_bytes.len() as u64),
    );
    routes.insert(
        "/m-smoke-fail.json".to_owned(),
        make_suite(
            "0.9.0",
            "/bad-smoke",
            hex::encode(Sha256::digest(&bad_bytes)),
            bad_bytes.len() as u64,
        ),
    );
    routes.insert(
        "/m-good.json".to_owned(),
        make_suite(
            "0.9.0",
            "/good",
            hex::encode(Sha256::digest(&good_bytes)),
            good_bytes.len() as u64,
        ),
    );
    routes.insert(
        "/m-major.json".to_owned(),
        make_suite(
            "1.0.0",
            "/good",
            hex::encode(Sha256::digest(&good_bytes)),
            good_bytes.len() as u64,
        ),
    );

    let routes = Arc::new(routes);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let routes = routes.clone();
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
                let (status, body) = match routes.get(path) {
                    Some(b) => ("200 OK", b.clone()),
                    None => ("404 Not Found", b"not found".to_vec()),
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            });
        }
    });

    let temp_dir = std::env::temp_dir().join(format!("ara-imp10-upd-{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).unwrap();
    let target_exe = temp_dir.join(exe_name);
    fs::write(&target_exe, &orig_bytes).unwrap();

    let cfg_for = |comp: Component, path: &str| UpdateConfig {
        component: comp,
        current_version: SemVer::parse("0.2.7").unwrap(),
        public_key: pubkey,
        peer_protocols: Some(ProtocolSet::for_component(comp)),
        manifest_url_override: Some(format!("http://{bound}{path}")),
        allow_loopback_http: true,
    };

    // Desktop, Client, Control all detect major upgrade 0.2.7 -> 1.0.0.
    for comp in [Component::Desktop, Component::Client, Component::Control] {
        let res = check_update(&cfg_for(comp, "/m-major.json")).await.unwrap();
        assert!(matches!(
            res,
            UpdateCheckResult::UpdateAvailable { latest, .. } if latest.major == 1
        ));
    }

    // Size mismatch, checksum mismatch, and smoke-check failure all preserve original binary.
    assert!(matches!(
        check_and_apply(&cfg_for(Component::Client, "/m-size.json"), &target_exe).await,
        Err(UpdateError::SizeMismatch { .. })
    ));
    assert!(matches!(
        check_and_apply(&cfg_for(Component::Client, "/m-sha.json"), &target_exe).await,
        Err(UpdateError::ChecksumMismatch { .. })
    ));
    assert!(matches!(
        check_and_apply(
            &cfg_for(Component::Client, "/m-smoke-fail.json"),
            &target_exe
        )
        .await,
        Err(UpdateError::SmokeCheckFailed(_))
    ));
    assert_eq!(fs::read(&target_exe).unwrap(), orig_bytes);

    // Valid update replaces atomically and preserves original in .old for rollback.
    let ApplyOutcome::Updated {
        from,
        to,
        backup_path,
    } = check_and_apply(&cfg_for(Component::Client, "/m-good.json"), &target_exe)
        .await
        .unwrap()
    else {
        panic!("expected Updated outcome");
    };
    assert_eq!(from.to_string(), "0.2.7");
    assert_eq!(to.to_string(), "0.9.0");
    assert_eq!(fs::read(&target_exe).unwrap(), good_bytes);
    assert_eq!(fs::read(&backup_path).unwrap(), orig_bytes);

    // Rollback from .old restores original bytes cleanly.
    fs::rename(&backup_path, &target_exe).unwrap();
    assert_eq!(fs::read(&target_exe).unwrap(), orig_bytes);

    let _ = fs::remove_dir_all(&temp_dir);
    server.abort();
}

#[test]
fn imp08_imp09_target_triples_abi_selection_and_duplicate_rejection() {
    use ara_update::{UpdateError, select_asset_for_target, target_triple_for};

    assert_eq!(
        target_triple_for("linux", "x86_64", "gnu"),
        "x86_64-unknown-linux-gnu"
    );
    assert_eq!(
        target_triple_for("linux", "x86_64", "musl"),
        "x86_64-unknown-linux-musl"
    );
    assert_eq!(
        target_triple_for("linux", "aarch64", "gnu"),
        "aarch64-unknown-linux-gnu"
    );
    assert_eq!(
        target_triple_for("linux", "aarch64", "musl"),
        "aarch64-unknown-linux-musl"
    );
    assert_eq!(
        target_triple_for("windows", "x86_64", "msvc"),
        "x86_64-pc-windows-msvc"
    );
    assert_eq!(
        target_triple_for("windows", "aarch64", "msvc"),
        "aarch64-pc-windows-msvc"
    );
    assert_eq!(
        target_triple_for("macos", "aarch64", ""),
        "aarch64-apple-darwin"
    );
    assert_eq!(
        target_triple_for("macos", "x86_64", ""),
        "x86_64-apple-darwin"
    );
    assert_eq!(target_triple_for("freebsd", "x86_64", ""), "unknown");

    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "musl"))]
    assert_eq!(current_target_triple(), "x86_64-unknown-linux-musl");
    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    assert_eq!(current_target_triple(), "x86_64-unknown-linux-gnu");
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    assert_eq!(current_target_triple(), "x86_64-pc-windows-msvc");

    let (seed, pubkey) = test_keypair();
    let sha = hex::encode(Sha256::digest(b"pkg"));
    let targets = [
        "x86_64-pc-windows-msvc",
        "x86_64-unknown-linux-gnu",
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-musl",
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
    ];
    let mk_asset = |target: &str| ReleaseAsset {
        target: target.to_owned(),
        filename: format!("ara-control-{target}.bin"),
        url: format!(
            "https://github.com/srf-27/ara/releases/download/v0.2.8/ara-control-{target}.bin"
        ),
        sha256: sha.clone(),
        size: 3,
        archive_member: None,
        binary_sha256: None,
        installer: None,
    };
    let manifest = ReleaseManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        component: "control".to_owned(),
        version: "0.2.8".to_owned(),
        tag: "v0.2.8".to_owned(),
        notes: "multi-target ABI matrix".to_owned(),
        expires_at_unix_secs: None,
        protocols: ManifestProtocols::from_protocol_set(ProtocolSet::for_component(
            Component::Control,
        )),
        assets: targets.iter().map(|t| mk_asset(t)).collect(),
        components: Vec::new(),
    };
    let raw = serde_json::to_vec(&sign_manifest(&manifest, &seed).unwrap()).unwrap();
    let verified = verify_signed_manifest(&raw, Component::Control, &pubkey, false).unwrap();
    for target in targets {
        let picked = select_asset_for_target(&verified, target).unwrap();
        assert_eq!(picked.target, target);
        assert_eq!(picked.filename, format!("ara-control-{target}.bin"));
    }
    assert!(matches!(
        select_asset_for_target(&verified, "aarch64-unknown-linux-gnu"),
        Err(UpdateError::MissingAsset(ref missing)) if missing == "aarch64-unknown-linux-gnu"
    ));

    let mut dup_manifest = manifest;
    dup_manifest
        .assets
        .push(mk_asset("x86_64-unknown-linux-musl"));
    let dup_raw = serde_json::to_vec(&sign_manifest(&dup_manifest, &seed).unwrap()).unwrap();
    assert!(matches!(
        verify_signed_manifest(&dup_raw, Component::Control, &pubkey, false),
        Err(UpdateError::InvalidManifest(ref msg)) if msg.contains("duplicate asset target")
    ));
}

#[tokio::test]
async fn inno_installer_manifest_validation_and_progress_callbacks() {
    use ara_update::download_and_stage_with_progress;

    let (seed, pubkey) = test_keypair();
    let payload: Vec<u8> = (0..(48 * 1024)).map(|i| (i % 251) as u8).collect();
    let sha = hex::encode(Sha256::digest(&payload));

    let make_inno =
        |filename: &str, installer: Option<&str>, member: Option<&str>| ReleaseManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            component: "desktop".to_owned(),
            version: "0.2.12".to_owned(),
            tag: "v0.2.12".to_owned(),
            notes: "• modal update\n• setup.exe only".to_owned(),
            expires_at_unix_secs: None,
            protocols: ManifestProtocols::from_protocol_set(ProtocolSet::for_component(
                Component::Desktop,
            )),
            assets: vec![ReleaseAsset {
                target: current_target_triple().to_owned(),
                filename: filename.to_owned(),
                url: format!("https://github.com/srf-27/ara/releases/download/v0.2.12/{filename}"),
                sha256: sha.clone(),
                size: payload.len() as u64,
                archive_member: member.map(str::to_owned),
                binary_sha256: member.map(|_| sha.clone()),
                installer: installer.map(str::to_owned),
            }],
            components: Vec::new(),
        };

    let valid_raw = serde_json::to_vec(
        &sign_manifest(
            &make_inno("ara-v0.2.12-windows-x86_64-setup.exe", Some("inno"), None),
            &seed,
        )
        .unwrap(),
    )
    .unwrap();
    let verified = verify_signed_manifest(&valid_raw, Component::Desktop, &pubkey, false).unwrap();
    assert!(verified.assets[0].is_inno_installer());

    for bad in [
        make_inno("ara-v0.2.12-windows-x86_64-setup.exe", Some("msi"), None),
        make_inno("ara-v0.2.12-windows-x86_64-setup.bin", Some("inno"), None),
        make_inno(
            "ara-v0.2.12-windows-x86_64-setup.exe",
            Some("inno"),
            Some("bin/ara-desktop.exe"),
        ),
    ] {
        let raw = serde_json::to_vec(&sign_manifest(&bad, &seed).unwrap()).unwrap();
        assert!(verify_signed_manifest(&raw, Component::Desktop, &pubkey, false).is_err());
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound = listener.local_addr().unwrap();
    let body = payload.clone();
    let server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut req = [0u8; 1024];
            let _ = stream.read(&mut req).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            for chunk in body.chunks(8192) {
                let _ = stream.write_all(chunk).await;
            }
        }
    });

    let cfg = UpdateConfig {
        component: Component::Desktop,
        current_version: SemVer::parse("0.2.11").unwrap(),
        public_key: pubkey,
        peer_protocols: None,
        manifest_url_override: None,
        allow_loopback_http: true,
    };
    let asset = ReleaseAsset {
        target: current_target_triple().to_owned(),
        filename: "ara-v0.2.12-windows-x86_64-setup.exe".to_owned(),
        url: format!("http://{bound}/setup.exe"),
        sha256: sha,
        size: payload.len() as u64,
        archive_member: None,
        binary_sha256: None,
        installer: Some("inno".to_owned()),
    };
    let stage = std::env::temp_dir().join(format!("ara-inno-prog-{}", std::process::id()));
    let _ = fs::remove_dir_all(&stage);
    let mut events = Vec::new();
    let staged = download_and_stage_with_progress(&cfg, &asset, &stage, |done, total| {
        events.push((done, total));
    })
    .await
    .unwrap();
    assert_eq!(fs::read(&staged).unwrap(), payload);
    assert!(events.len() >= 2, "expected multiple progress updates");
    assert!(
        events
            .windows(2)
            .all(|w| w[0].0 <= w[1].0 && w[0].1 == payload.len() as u64)
    );
    assert_eq!(
        events.last().copied(),
        Some((payload.len() as u64, payload.len() as u64))
    );

    let _ = fs::remove_dir_all(&stage);
    server.abort();
}
