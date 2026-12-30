//! Real dual-daemon public-CLI folder transfer E2E tests (`IMP-06B`).
//!
//! Uses ONLY public `ara-client` CLI commands (`up`, `file-grant`, `send --wait`, `transfers`,
//! `accept <id> <dest_root> --wait`, `decline`, `cancel`) — the test never pre-computes or passes
//! per-file destination paths to the receiver.

#![cfg(any(target_os = "linux", windows))]

use std::{
    fs,
    io::{BufRead, BufReader},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use ara_client::ipc::{
    C7Backend, FileGrantPurpose, FileGrantStore, PolicyRevisionStore, RedeemedGrant,
    RequestRangeAllocator, ServiceCapabilities, WriteDedupeTable, encode_c7_v3_request,
    read_c7_v3_response, write_c7_frame,
};
use ara_control::{ControlConfig, ControlState, Store, build_router};
use ara_identity::DeviceKey;
use ara_proto::{
    ErrorCode, PeerId,
    folder::{FolderBody, FolderFrame, FolderOffer, FolderOfferEntry},
    ipc::{
        MAX_REQUEST_LEN, Policy, Snapshot,
        v3::{BodyV3, CommandV3},
    },
    mux::StreamHeader,
};
use ara_transfer::{
    folder::{FolderLimits, validate_folder_manifest},
    sanitize_display_name,
    storage::peek_highest_attempt,
};
use tokio::net::TcpListener;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("ara-folder-e2e-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    d
}

async fn spawn_control() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let mut cfg = ControlConfig::new("r1", DeviceKey::from_seed(&[0xD1; 32]), [0xD2; 32]);
    cfg.isolated_development = true;
    let app = build_router(ControlState::new(
        Store::open_in_memory().await.unwrap(),
        cfg,
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (addr, handle)
}

#[cfg(target_os = "linux")]
fn ipc_args(ep: &str) -> [&str; 2] {
    ["--socket-path", ep]
}
#[cfg(windows)]
fn ipc_args(ep: &str) -> [&str; 2] {
    ["--pipe-name", ep]
}

fn ipc_endpoint(dir: &Path, tag: &str) -> String {
    #[cfg(target_os = "linux")]
    {
        let _ = tag;
        dir.join("daemon.sock").to_string_lossy().into_owned()
    }
    #[cfg(windows)]
    {
        let _ = dir;
        format!(
            r"\\.\pipe\ara-fld-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        )
    }
}

async fn wait_endpoint(ep: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        #[cfg(target_os = "linux")]
        let ok = ara_client::ipc::connect_default_daemon_stream(Some(Path::new(ep)))
            .await
            .is_ok();
        #[cfg(windows)]
        let ok = ara_client::ipc::connect_default_daemon_stream(Some(ep))
            .await
            .is_ok();
        if ok {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("daemon IPC endpoint did not become ready: {ep}");
}

fn spawn_daemon(
    bin: &str,
    state_dir: &Path,
    ctl_url: &str,
    ep: &str,
    room_args: &[&str],
) -> (ChildGuard, Option<String>) {
    let mut cmd = Command::new(bin);
    cmd.args([
        "up",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--control-url",
        ctl_url,
    ])
    .args(room_args)
    .args(ipc_args(ep))
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = ChildGuard(cmd.spawn().unwrap());
    let printed = if room_args.contains(&"--create-room") {
        let stdout = child.0.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Some(code) = line.strip_prefix("room_code=") {
                    let _ = tx.send(code.trim().to_owned());
                    break;
                }
            }
        });
        Some(
            rx.recv_timeout(Duration::from_secs(10))
                .expect("up --create-room timed out printing room_code"),
        )
    } else {
        None
    };
    (child, printed)
}

fn cli(bin: &str, ep: &str, args: &[&str]) -> std::process::Output {
    Command::new(bin)
        .args(args)
        .args(ipc_args(ep))
        .output()
        .unwrap()
}

fn wait_direct_and_allow_files(bin: &str, ep_a: &str, ep_b: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(15);
    let peer_b_hex = loop {
        let out = cli(bin, ep_a, &["status"]);
        if out.status.success()
            && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
            && let Some(p) = v["peers"]
                .as_array()
                .and_then(|arr| arr.first())
                .filter(|p| p["path"] == "Direct")
        {
            break p["peer_id"].as_str().unwrap().to_owned();
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for Direct peer"
        );
        std::thread::sleep(Duration::from_millis(120));
    };
    let grant = cli(
        bin,
        ep_a,
        &["file-grant", "--all-current-members", "--allow"],
    );
    assert!(
        grant.status.success(),
        "file-grant failed: stdout={} stderr={}",
        String::from_utf8_lossy(&grant.stdout),
        String::from_utf8_lossy(&grant.stderr)
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let mut ok = true;
        for ep in [ep_a, ep_b] {
            let out = cli(bin, ep, &["status"]);
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) else {
                ok = false;
                continue;
            };
            if !(v["local_allow_files"] == true
                && v["peers"]
                    .as_array()
                    .and_then(|a| a.first())
                    .is_some_and(|p| p["path"] == "Direct" && p["allow_files"] == true))
            {
                ok = false;
            }
        }
        if ok {
            return peer_b_hex;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for bilateral Direct and allow_files sync"
        );
        std::thread::sleep(Duration::from_millis(120));
    }
}

fn wait_for_offered_folder(bin: &str, ep: &str) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let out = cli(bin, ep, &["transfers"]);
        if out.status.success()
            && let Ok(arr) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
            && let Some(id) = arr.as_array().and_then(|items| {
                items.iter().find_map(|item| {
                    (item["kind"] == "folder"
                        && item["incoming"] == true
                        && item["state"] == "Offered")
                        .then(|| item["transfer_id"].as_u64())
                        .flatten()
                })
            })
        {
            return id;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("never saw Offered incoming folder on {ep}");
}

fn collect_relative_files(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for ent in fs::read_dir(&dir).unwrap() {
            let ent = ent.unwrap();
            let p = ent.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let rel = p
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push(rel);
            }
        }
    }
    out.sort();
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn folder_transfer_dual_daemon_public_cli_structure_backpressure_cancel_and_resume() {
    let (ctrl_addr, ctrl_task) = spawn_control().await;
    let ctl_url = format!("http://{ctrl_addr}");
    let bin = env!("CARGO_BIN_EXE_ara-client");
    let root = temp_dir("main");
    let dir_a = root.join("node-a");
    let dir_b = root.join("node-b");
    let ep_a = ipc_endpoint(&dir_a, "a");
    let ep_b = ipc_endpoint(&dir_b, "b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir_a, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let (_proc_a, code_opt) = spawn_daemon(
        bin,
        &dir_a,
        &ctl_url,
        &ep_a,
        &["--create-room", "FolderRoom"],
    );
    let code = code_opt.unwrap();
    wait_endpoint(&ep_a).await;
    let (mut proc_b, _) = spawn_daemon(bin, &dir_b, &ctl_url, &ep_b, &["--room-code", &code]);
    wait_endpoint(&ep_b).await;
    let peer_b_hex = wait_direct_and_allow_files(bin, &ep_a, &ep_b);

    // 1. Same-named files in different directories + opaque archives + zero writes outside dest_root.
    let src1 = root.join("src-nested");
    let dst1_parent = root.join("dst1-parent");
    let dst1 = dst1_parent.join("confirmed-root");
    fs::create_dir_all(src1.join("a")).unwrap();
    fs::create_dir_all(src1.join("b")).unwrap();
    fs::create_dir_all(src1.join("archives")).unwrap();
    fs::create_dir_all(&dst1).unwrap();
    let zip_bytes = b"PK\x03\x04not-extracted-zip".to_vec();
    let tgz_bytes = b"\x1f\x8b\x08not-extracted-tgz".to_vec();
    fs::write(src1.join("a/x.txt"), b"from-dir-a").unwrap();
    fs::write(src1.join("b/x.txt"), b"from-dir-b").unwrap();
    fs::write(src1.join("archives/sample.zip"), &zip_bytes).unwrap();
    fs::write(src1.join("archives/sample.tar.gz"), &tgz_bytes).unwrap();

    let bin_c = bin.to_owned();
    let ep_b_c = ep_b.clone();
    let dst1_c = dst1.clone();
    let acc1 = tokio::task::spawn_blocking(move || {
        let fid = wait_for_offered_folder(&bin_c, &ep_b_c);
        let out = cli(
            &bin_c,
            &ep_b_c,
            &[
                "accept",
                &fid.to_string(),
                dst1_c.to_str().unwrap(),
                "--wait",
                "--timeout-secs",
                "30",
            ],
        );
        assert!(
            out.status.success(),
            "accept folder failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    });
    let bin_c = bin.to_owned();
    let ep_a_c = ep_a.clone();
    let peer_c = peer_b_hex.clone();
    let src1_c = src1.clone();
    let snd1 = tokio::task::spawn_blocking(move || {
        let out = cli(
            &bin_c,
            &ep_a_c,
            &[
                "send",
                &peer_c,
                src1_c.to_str().unwrap(),
                "--wait",
                "--timeout-secs",
                "30",
            ],
        );
        assert!(
            out.status.success(),
            "send folder failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    });
    let (r_s, r_a) = tokio::join!(snd1, acc1);
    r_s.unwrap();
    r_a.unwrap();

    assert_eq!(
        collect_relative_files(&dst1),
        vec![
            "a/x.txt",
            "archives/sample.tar.gz",
            "archives/sample.zip",
            "b/x.txt"
        ]
    );
    assert_eq!(fs::read(dst1.join("a/x.txt")).unwrap(), b"from-dir-a");
    assert_eq!(fs::read(dst1.join("b/x.txt")).unwrap(), b"from-dir-b");
    assert_eq!(
        fs::read(dst1.join("archives/sample.zip")).unwrap(),
        zip_bytes
    );
    assert_eq!(
        fs::read(dst1.join("archives/sample.tar.gz")).unwrap(),
        tgz_bytes
    );
    let parent_entries: Vec<_> = fs::read_dir(&dst1_parent)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(parent_entries, vec!["confirmed-root"]);

    // 2. Backpressure: >64 files (72 nested files) all complete without Busy failures.
    let src72 = root.join("src-72");
    let dst72 = root.join("dst-72");
    fs::create_dir_all(&dst72).unwrap();
    for i in 0..72usize {
        let sub = src72.join(format!("g{}", i / 9));
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join(format!("f-{i:03}.txt")), format!("payload-{i:03}")).unwrap();
    }
    let bin_c = bin.to_owned();
    let ep_b_c = ep_b.clone();
    let dst72_c = dst72.clone();
    let acc72 = tokio::task::spawn_blocking(move || {
        let fid = wait_for_offered_folder(&bin_c, &ep_b_c);
        let out = cli(
            &bin_c,
            &ep_b_c,
            &[
                "accept",
                &fid.to_string(),
                dst72_c.to_str().unwrap(),
                "--wait",
                "--timeout-secs",
                "60",
            ],
        );
        assert!(
            out.status.success(),
            "accept 72-file folder failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    });
    let bin_c = bin.to_owned();
    let ep_a_c = ep_a.clone();
    let peer_c = peer_b_hex.clone();
    let src72_c = src72.clone();
    let snd72 = tokio::task::spawn_blocking(move || {
        let out = cli(
            &bin_c,
            &ep_a_c,
            &[
                "send",
                &peer_c,
                src72_c.to_str().unwrap(),
                "--wait",
                "--timeout-secs",
                "60",
            ],
        );
        assert!(
            out.status.success(),
            "send 72-file folder failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    });
    let (r_s, r_a) = tokio::join!(snd72, acc72);
    r_s.unwrap();
    r_a.unwrap();
    assert_eq!(collect_relative_files(&dst72).len(), 72);
    assert_eq!(
        fs::read_to_string(dst72.join("g0/f-000.txt")).unwrap(),
        "payload-000"
    );
    assert_eq!(
        fs::read_to_string(dst72.join("g7/f-071.txt")).unwrap(),
        "payload-071"
    );

    // 3. Decline offered folder => zero writes.
    let src_dec = root.join("src-decline");
    let dst_dec = root.join("dst-decline");
    fs::create_dir_all(&src_dec).unwrap();
    fs::create_dir_all(&dst_dec).unwrap();
    fs::write(src_dec.join("nope.txt"), b"should-not-land").unwrap();
    let bin_c = bin.to_owned();
    let ep_b_c = ep_b.clone();
    let dec_task = tokio::task::spawn_blocking(move || {
        let fid = wait_for_offered_folder(&bin_c, &ep_b_c);
        let out = cli(&bin_c, &ep_b_c, &["decline", &fid.to_string()]);
        assert!(
            out.status.success(),
            "decline failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    });
    let snd_dec = tokio::task::spawn_blocking({
        let bin_c = bin.to_owned();
        let ep_a_c = ep_a.clone();
        let peer_c = peer_b_hex.clone();
        let src_dec_c = src_dec.clone();
        move || {
            cli(
                &bin_c,
                &ep_a_c,
                &[
                    "send",
                    &peer_c,
                    src_dec_c.to_str().unwrap(),
                    "--wait",
                    "--timeout-secs",
                    "15",
                ],
            )
        }
    });
    let (s_dec, _) = tokio::join!(snd_dec, dec_task);
    assert!(
        !s_dec.unwrap().status.success(),
        "declined folder must exit non-zero"
    );
    assert!(collect_relative_files(&dst_dec).is_empty());

    // 4. Rate-limited multi-MiB folder: cancel mid-transfer, then restart receiver daemon & resume.
    // Set file rate limit to 512 KiB/s on sender via C7 v2 SetPolicyCas so transfer runs >6s cleanly.
    let (mut ipc_a_stream, _) = {
        #[cfg(target_os = "linux")]
        let s = ara_client::ipc::connect_default_daemon_stream(Some(Path::new(&ep_a)))
            .await
            .unwrap()
            .2;
        #[cfg(windows)]
        let s = ara_client::ipc::connect_default_daemon_stream(Some(&ep_a))
            .await
            .unwrap()
            .2;
        (s, ())
    };
    let get_pol = ara_client::ipc::encode_c7_v2_request(
        900_001,
        ara_proto::ipc::v2::CommandV2::GetPolicyState(()),
    )
    .unwrap();
    write_c7_frame(&mut ipc_a_stream, &get_pol, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (_, pol_body) = ara_client::ipc::read_c7_v2_response(&mut ipc_a_stream)
        .await
        .unwrap();
    let (rev, mut pol) = match pol_body {
        ara_proto::ipc::v2::BodyV2::PolicyState(ps) => (ps.revision, ps.preferred.unwrap()),
        other => panic!("unexpected policy state: {other:?}"),
    };
    pol.file_bytes_per_sec = 512 * 1024;
    let set_pol = ara_client::ipc::encode_c7_v2_request(
        900_002,
        ara_proto::ipc::v2::CommandV2::SetPolicyCas(ara_proto::ipc::v2::SetPolicyCas {
            expected_revision: rev,
            policy: Some(pol),
        }),
    )
    .unwrap();
    write_c7_frame(&mut ipc_a_stream, &set_pol, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let _ = ara_client::ipc::read_c7_v2_response(&mut ipc_a_stream)
        .await
        .unwrap();
    drop(ipc_a_stream);

    // 4a. Cancel mid-transfer folder via public `ara-client cancel`.
    let src_can = root.join("src-cancel");
    let dst_can = root.join("dst-cancel");
    fs::create_dir_all(&src_can).unwrap();
    fs::create_dir_all(&dst_can).unwrap();
    let big_can: Vec<u8> = (0usize..(4 * 1024 * 1024))
        .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
        .collect();
    fs::write(src_can.join("big.bin"), &big_can).unwrap();
    let bin_c = bin.to_owned();
    let ep_a_c = ep_a.clone();
    let peer_c = peer_b_hex.clone();
    let src_can_c = src_can.clone();
    let snd_can = tokio::task::spawn_blocking(move || {
        cli(
            &bin_c,
            &ep_a_c,
            &[
                "send",
                &peer_c,
                src_can_c.to_str().unwrap(),
                "--wait",
                "--timeout-secs",
                "30",
            ],
        )
    });
    let bin_c = bin.to_owned();
    let ep_b_c = ep_b.clone();
    let dst_can_c = dst_can.clone();
    let acc_can = tokio::task::spawn_blocking(move || {
        let fid = wait_for_offered_folder(&bin_c, &ep_b_c);
        let acc = cli(
            &bin_c,
            &ep_b_c,
            &["accept", &fid.to_string(), dst_can_c.to_str().unwrap()],
        );
        assert!(
            acc.status.success(),
            "accept for cancel failed: {}",
            String::from_utf8_lossy(&acc.stderr)
        );
        std::thread::sleep(Duration::from_millis(600));
        let cancel = cli(&bin_c, &ep_b_c, &["cancel", &fid.to_string()]);
        assert!(
            cancel.status.success(),
            "cancel failed: {}",
            String::from_utf8_lossy(&cancel.stderr)
        );
    });
    let (s_can, _) = tokio::join!(snd_can, acc_can);
    assert!(
        !s_can.unwrap().status.success(),
        "cancelled folder send must fail"
    );
    assert!(
        collect_relative_files(&dst_can).is_empty(),
        "cancelled folder must not publish partial file"
    );

    // 4b. Process-restart resume: send small + 4 MiB file, kill receiver daemon after >= 1 chunk persists, restart & resume.
    let src_res = root.join("src-resume");
    let dst_res = root.join("dst-resume");
    fs::create_dir_all(src_res.join("sub")).unwrap();
    fs::create_dir_all(&dst_res).unwrap();
    let big_res: Vec<u8> = (0usize..(4 * 1024 * 1024))
        .map(|i| (i.wrapping_mul(17) & 0xff) as u8)
        .collect();
    fs::write(src_res.join("a-small.txt"), b"already-persisted").unwrap();
    fs::write(src_res.join("sub/big.bin"), &big_res).unwrap();

    let bin_c = bin.to_owned();
    let ep_a_c = ep_a.clone();
    let peer_c = peer_b_hex.clone();
    let src_res_c = src_res.clone();
    let snd_res1 = tokio::task::spawn_blocking(move || {
        cli(
            &bin_c,
            &ep_a_c,
            &[
                "send",
                &peer_c,
                src_res_c.to_str().unwrap(),
                "--wait",
                "--timeout-secs",
                "12",
            ],
        )
    });
    let fid1 = wait_for_offered_folder(bin, &ep_b);
    let acc_res1 = cli(
        bin,
        &ep_b,
        &["accept", &fid1.to_string(), dst_res.to_str().unwrap()],
    );
    assert!(acc_res1.status.success());

    // Wait until a-small.txt publishes and at least one chunk/page bitmap exists in node-b/transfers.
    let xfer_root = dir_b.join("transfers");
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut saw_partial = false;
    while Instant::now() < deadline {
        if dst_res.join("a-small.txt").exists()
            && let Ok(rd) = fs::read_dir(&xfer_root)
            && rd.filter_map(Result::ok).any(|e| {
                e.path().join("page-0.bmp").exists() && e.path().join("staging.part").exists()
            })
        {
            saw_partial = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    assert!(
        saw_partial,
        "did not observe persisted partial folder state before restart"
    );

    // Kill and restart receiver daemon (same state_dir & dest_root).
    let _ = proc_b.0.kill();
    let _ = proc_b.0.wait();
    let _ = snd_res1.await.unwrap();

    let (_proc_b2, _) = spawn_daemon(bin, &dir_b, &ctl_url, &ep_b, &["--room-code", &code]);
    wait_endpoint(&ep_b).await;
    let _ = wait_direct_and_allow_files(bin, &ep_a, &ep_b);

    let bin_c = bin.to_owned();
    let ep_b_c = ep_b.clone();
    let dst_res_c = dst_res.clone();
    let acc_res2 = tokio::task::spawn_blocking(move || {
        let fid = wait_for_offered_folder(&bin_c, &ep_b_c);
        let out = cli(
            &bin_c,
            &ep_b_c,
            &[
                "accept",
                &fid.to_string(),
                dst_res_c.to_str().unwrap(),
                "--wait",
                "--timeout-secs",
                "45",
            ],
        );
        assert!(
            out.status.success(),
            "resume accept failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    });
    let bin_c = bin.to_owned();
    let ep_a_c = ep_a.clone();
    let peer_c = peer_b_hex.clone();
    let src_res_c = src_res.clone();
    let snd_res2 = tokio::task::spawn_blocking(move || {
        let out = cli(
            &bin_c,
            &ep_a_c,
            &[
                "send",
                &peer_c,
                src_res_c.to_str().unwrap(),
                "--wait",
                "--timeout-secs",
                "45",
            ],
        );
        assert!(
            out.status.success(),
            "resume send failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    });
    let (r_s, r_a) = tokio::join!(snd_res2, acc_res2);
    r_s.unwrap();
    r_a.unwrap();

    assert_eq!(
        collect_relative_files(&dst_res),
        vec!["a-small.txt", "sub/big.bin"]
    );
    assert_eq!(
        fs::read(dst_res.join("a-small.txt")).unwrap(),
        b"already-persisted"
    );
    assert_eq!(fs::read(dst_res.join("sub/big.bin")).unwrap(), big_res);

    let max_attempt = fs::read_dir(&xfer_root)
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|e| peek_highest_attempt(&e.path()))
        .max()
        .unwrap_or(0);
    assert!(
        max_attempt >= 2,
        "expected resumed folder task store highest_attempt >= 2, got {max_attempt}"
    );

    // P0-5: re-sending the exact same folder to a fresh empty directory must transfer all files
    // instead of short-circuiting on the previous published receipt from `dst_res`.
    let dst_res_again = dst_res.parent().unwrap().join("dst-resume-again");
    fs::create_dir_all(&dst_res_again).unwrap();
    let bin_c = bin.to_owned();
    let ep_b_c = ep_b.clone();
    let dst_again_c = dst_res_again.clone();
    let acc_again = tokio::task::spawn_blocking(move || {
        let fid = wait_for_offered_folder(&bin_c, &ep_b_c);
        let out = cli(
            &bin_c,
            &ep_b_c,
            &[
                "accept",
                &fid.to_string(),
                dst_again_c.to_str().unwrap(),
                "--wait",
                "--timeout-secs",
                "45",
            ],
        );
        assert!(
            out.status.success(),
            "resend-to-new-dir accept failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    });
    let bin_c = bin.to_owned();
    let ep_a_c = ep_a.clone();
    let peer_c = peer_b_hex.clone();
    let src_res_c = src_res.clone();
    let snd_again = tokio::task::spawn_blocking(move || {
        let out = cli(
            &bin_c,
            &ep_a_c,
            &[
                "send",
                &peer_c,
                src_res_c.to_str().unwrap(),
                "--wait",
                "--timeout-secs",
                "45",
            ],
        );
        assert!(
            out.status.success(),
            "resend-to-new-dir send failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    });
    let (r_sa, r_aa) = tokio::join!(snd_again, acc_again);
    r_sa.unwrap();
    r_aa.unwrap();
    assert_eq!(
        collect_relative_files(&dst_res_again),
        vec!["a-small.txt", "sub/big.bin"]
    );
    assert_eq!(
        fs::read(dst_res_again.join("a-small.txt")).unwrap(),
        b"already-persisted"
    );
    assert_eq!(
        fs::read(dst_res_again.join("sub/big.bin")).unwrap(),
        big_res
    );

    ctrl_task.abort();
}

#[test]
fn folder_wire_security_and_single_filename_rules() {
    // Single-file display name validation must still reject any path separator.
    assert!(sanitize_display_name("a/x.txt").is_err());
    assert!(sanitize_display_name("a\\x.txt").is_err());

    // StreamHeader::FolderCoord is distinct from FileCoord/FileData.
    assert_eq!(StreamHeader::decode(0x06), Ok(StreamHeader::FolderCoord));
    assert_ne!(StreamHeader::FolderCoord, StreamHeader::FileCoord);

    // FolderFrame canonical encoding rejects invalid/duplicate entries.
    let bad = FolderFrame {
        body: Some(FolderBody::Offer(FolderOffer {
            folder_id: 1,
            root_name: "ok".into(),
            entries: vec![
                FolderOfferEntry {
                    rel_path: "a/x.txt".into(),
                    size: 1,
                    sha256: vec![1u8; 32].into(),
                    file_transfer_id: 7,
                },
                FolderOfferEntry {
                    rel_path: "b/x.txt".into(),
                    size: 1,
                    sha256: vec![2u8; 32].into(),
                    file_transfer_id: 7,
                },
            ],
        })),
    };
    assert_eq!(bad.encode_body(), Err(ErrorCode::InvalidFrame));

    // Malformed manifest rejected before any write.
    let limits = FolderLimits::default();
    assert!(validate_folder_manifest(&[("../escape", 1)], &limits).is_err());
    assert!(validate_folder_manifest(&[("A/x.txt", 1), ("a/X.txt", 1)], &limits).is_err());
    assert!(validate_folder_manifest(&[("foo", 1), ("foo/bar", 1)], &limits).is_err());

    // Folder grant rejects symlink root and accepts real directory.
    let tmp = temp_dir("grant-root");
    let real_dir = tmp.join("real-dir");
    fs::create_dir_all(&real_dir).unwrap();
    let user = ara_client::ipc::grants::current_user_id_hash().unwrap();
    let sess = ara_proto::SessionId([0x44; 16]);
    let mut store = FileGrantStore::default();
    let g = store
        .issue(
            user,
            sess,
            FileGrantPurpose::ReceiveFolderRoot,
            real_dir.clone(),
            Duration::from_secs(10),
            Instant::now(),
        )
        .unwrap();
    let consumed = store
        .consume(
            &g.token,
            user,
            sess,
            FileGrantPurpose::ReceiveFolderRoot,
            Instant::now(),
        )
        .unwrap();
    assert_eq!(consumed.path, real_dir);

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_dir = tmp.join("sym-dir");
        symlink(&real_dir, &sym_dir).unwrap();
        assert_eq!(
            store.issue(
                user,
                sess,
                FileGrantPurpose::ReceiveFolderRoot,
                sym_dir,
                Duration::from_secs(10),
                Instant::now(),
            ),
            Err(ErrorCode::Forbidden)
        );

        let outside_dir = tmp.join("outside-target");
        let dest_root = tmp.join("dest-root");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::create_dir_all(&dest_root).unwrap();
        symlink(&outside_dir, dest_root.join("escape_link")).unwrap();
        assert!(
            ara_transfer::folder::prepare_folder_destination(
                &dest_root,
                "escape_link/pwn.txt",
                &limits,
            )
            .is_err()
        );
        assert!(!outside_dir.join("pwn.txt").exists());
    }

    // Old C7Service default backend cleanly rejects folder commands with UnsupportedVersion.
    struct LegacyStub([u8; 32]);
    impl C7Backend for LegacyStub {
        fn authorize_user(&self, p: [u8; 32]) -> Result<(), ErrorCode> {
            if p == self.0 {
                Ok(())
            } else {
                Err(ErrorCode::Forbidden)
            }
        }
        fn snapshot(&mut self) -> Snapshot {
            Snapshot::default()
        }
        fn create_room(&mut self, _: &str) -> Result<String, ErrorCode> {
            Err(ErrorCode::NotFound)
        }
        fn join_room(&mut self, _: &str) -> Result<(), ErrorCode> {
            Err(ErrorCode::NotFound)
        }
        fn leave_room(&mut self) -> Result<(), ErrorCode> {
            Ok(())
        }
        fn send_file(&mut self, _: [u8; 32], _: RedeemedGrant) -> Result<u64, ErrorCode> {
            Err(ErrorCode::NotFound)
        }
        fn accept_file(&mut self, _: u64, _: RedeemedGrant) -> Result<(), ErrorCode> {
            Err(ErrorCode::NotFound)
        }
        fn decline_file(&mut self, _: u64) -> Result<(), ErrorCode> {
            Err(ErrorCode::NotFound)
        }
        fn pause_transfer(&mut self, _: u64) -> Result<(), ErrorCode> {
            Err(ErrorCode::NotFound)
        }
        fn resume_transfer(&mut self, _: u64) -> Result<(), ErrorCode> {
            Err(ErrorCode::NotFound)
        }
        fn cancel_transfer(&mut self, _: u64) -> Result<(), ErrorCode> {
            Err(ErrorCode::NotFound)
        }
        fn apply_policy(&mut self, p: Policy) -> Result<Policy, ErrorCode> {
            Ok(p)
        }
        fn repair_network(&mut self) -> Result<(), ErrorCode> {
            Ok(())
        }
        fn export_diagnostics(&mut self, _: u64) -> Result<(PathBuf, Vec<u8>), ErrorCode> {
            Err(ErrorCode::NotFound)
        }
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let p = [0x12; 32];
        let svc = Arc::new(tokio::sync::Mutex::new(
            ara_client::ipc::C7Service::with_stores(
                ServiceCapabilities::full(),
                PolicyRevisionStore::in_memory(),
                RequestRangeAllocator::in_memory(),
                WriteDedupeTable::in_memory(64),
                FileGrantStore::default(),
                Policy::default(),
                LegacyStub(p),
            ),
        ));
        let (mut cli_s, srv_s) = tokio::io::duplex(16 * 1024);
        let t = tokio::spawn(ara_client::ipc::serve_c7_connection(
            srv_s,
            svc,
            p,
            ara_proto::SessionId([1; 16]),
            1,
        ));
        let req = encode_c7_v3_request(1, CommandV3::DeclineFolder(99)).unwrap();
        write_c7_frame(&mut cli_s, &req, MAX_REQUEST_LEN)
            .await
            .unwrap();
        let (_, resp) = read_c7_v3_response(&mut cli_s).await.unwrap();
        assert_eq!(resp, BodyV3::Error(ErrorCode::UnsupportedVersion as i32));
        drop(cli_s);
        t.await.unwrap().unwrap();

        // Simulate an old peer closing FolderCoord immediately after reading 0x06 header.
        let (mut snd_s, mut old_rx_s) = tokio::io::duplex(4096);
        let offer = FolderFrame {
            body: Some(FolderBody::Offer(FolderOffer {
                folder_id: 7,
                root_name: "legacy".into(),
                entries: vec![FolderOfferEntry {
                    rel_path: "a.txt".into(),
                    size: 1,
                    sha256: vec![3u8; 32].into(),
                    file_transfer_id: 1,
                }],
            })),
        };
        let offer_bytes = offer.encode_prefixed().unwrap();
        let peer_task = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut hdr = [0u8; 1];
            old_rx_s.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], StreamHeader::FolderCoord.encode());
            drop(old_rx_s);
        });
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        snd_s
            .write_all(&[StreamHeader::FolderCoord.encode()])
            .await
            .unwrap();
        let _ = snd_s.write_all(&offer_bytes).await;
        let _ = snd_s.flush().await;
        let mut len_buf = [0u8; 4];
        let eof = tokio::time::timeout(Duration::from_secs(2), snd_s.read_exact(&mut len_buf))
            .await
            .expect("peer close must not hang");
        assert_eq!(eof.unwrap_err().kind(), std::io::ErrorKind::UnexpectedEof);
        peer_task.await.unwrap();
    });

    // Silence unused PeerId warning.
    let _ = PeerId([0; 32]);
}
