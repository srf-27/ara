use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ara-client"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn cli_help_and_version_exclude_removed_legacy_commands() {
    let ver = run(&["--version"]);
    assert!(ver.status.success());
    assert!(
        String::from_utf8(ver.stdout)
            .unwrap()
            .starts_with("ara-client ")
    );

    let help = run(&["--help"]);
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    for kept in [
        "up",
        "daemon",
        "status",
        "send",
        "app-routes",
        "lan-discovery",
    ] {
        assert!(help.contains(kept), "missing subcommand {kept}");
    }
    for removed in ["snapshot-serve", "bench", "\n  file "] {
        assert!(
            !help.contains(removed),
            "legacy subcommand {removed} still exposed"
        );
    }
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn cli_send_rejects_directory_path_before_connecting() {
    let dir = std::env::temp_dir().join(format!("ara-cli-dir-reject-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let dir_s = dir.to_string_lossy().into_owned();
    let out = run(&["send", "100.64.0.2", &dir_s]);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!out.status.success(), "sending a directory must fail");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("folder transfer is disabled"),
        "expected folder rejection message, got: {combined}"
    );
}
