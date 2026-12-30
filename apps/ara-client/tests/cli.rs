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
