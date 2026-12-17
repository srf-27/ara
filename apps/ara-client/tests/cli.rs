use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ara-client"))
        .args(args)
        .env_remove("ARA_TUN_LAB")
        .output()
        .unwrap()
}

#[test]
fn observation_requires_valid_inputs_and_an_isolated_linux_lab() {
    let help = run(&["tun", "observe", "--help"]);
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    for flag in ["--address", "--packets", "--timeout-secs"] {
        assert!(help.contains(flag));
    }

    for invalid in [
        ("--packets", "0"),
        ("--timeout-secs", "0"),
        ("--timeout-secs", "3601"),
    ] {
        let r = run(&[
            "tun",
            "observe",
            "--address",
            "192.0.2.1/30",
            invalid.0,
            invalid.1,
        ]);
        assert_eq!(r.status.code(), Some(2));
        assert!(r.stdout.is_empty());
    }
    for address in ["0.0.0.0/0", "192.0.2.1/30"] {
        let r = run(&[
            "tun",
            "observe",
            "--address",
            address,
            "--timeout-secs",
            "1",
        ]);
        assert!(!r.status.success());
        assert!(r.stdout.is_empty(), "the CLI falsely announced readiness");
    }
}
