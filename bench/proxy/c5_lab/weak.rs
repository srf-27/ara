//! Compare complete sets of Raw and Split samples under the same seed.
use super::{ARMS, Arm, Trial, attempt};

#[derive(Clone, Copy, Debug)]
pub(super) struct Warm {
    pub(super) bytes: u64,
    pub(super) ns: u128,
}

pub(super) type Row = Result<Warm, &'static str>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
    Original,
    Buffered,
}

impl Mode {
    pub(super) fn tag(self) -> &'static str {
        match self {
            Self::Original => "C5_WEAK_SCREEN_03",
            Self::Buffered => "C5_WEAK_RXBUF_05",
        }
    }
}

pub(super) fn floor(pct: u64) -> u64 {
    match pct {
        15 => 40_000_000,
        25 => 20_000_000,
        _ => unreachable!("unregistered screen"),
    }
}

fn compare(raw: Row, split: Row, pct: u64) -> (&'static str, &'static str, &'static str) {
    let Ok(s) = split else {
        return ("INVALID", "INVALID", "INVALID");
    };
    let enough = u128::from(s.bytes) * 8_000_000_000 >= u128::from(floor(pct)) * s.ns;
    let threshold = if enough { "PASS" } else { "FAIL" };
    let Ok(r) = raw else {
        return (threshold, "INVALID", "INVALID");
    };
    let faster = u128::from(s.bytes) * r.ns > u128::from(r.bytes) * s.ns;
    (
        threshold,
        if faster { "PASS" } else { "FAIL" },
        if enough && faster { "PASS" } else { "FAIL" },
    )
}

// Keep failed arms in their own slots. Never short-circuit the other arms of a set.
fn drive(mode: Mode, mut record: impl FnMut(&str), mut run: impl FnMut(Arm, Trial) -> Row) -> bool {
    let mut primary = true;
    let mut matched = true;
    let mut n = 0;
    for (seed, pct) in [
        (36053030, 0),
        (36053030, 15),
        (36053030, 25),
        (36053031, 15),
        (36053031, 25),
    ] {
        let rows = ARMS.map(|arm| {
            let id = if pct == 0 {
                format!("P{}", n + 1)
            } else {
                format!("{:02}", n - 3)
            };
            n += 1;
            let key = format!(
                "row={id} seed={seed} loss_pct={pct} split={} bbr={}",
                arm.split, arm.bbr
            );
            record(&format!("BEGIN {key}"));
            let row = run(arm, Trial::Screen { seed, pct, mode });
            record(&format!("END {key} result={row:?}"));
            row
        });
        if pct == 0 {
            let count = rows.iter().filter(|v| v.is_ok()).count();
            record(&format!("prerequisite={count}/4"));
            if count != ARMS.len() {
                record("matrix=NOT_RUN native=BLOCKED");
                return false;
            }
            continue;
        }
        let [rc, sc, rb, sb] = rows;
        for (label, raw, split, is_primary) in [
            ("primary_rc_sb", rc, sb, true),
            ("matched_rc_sc", rc, sc, false),
            ("matched_rb_sb", rb, sb, false),
        ] {
            let (minimum, gain, decision) = compare(raw, split, pct);
            record(&format!(
                "pair={label} seed={seed} loss_pct={pct} floor_bps={} minimum={minimum} strictly_faster={gain} decision={decision}",
                floor(pct)
            ));
            if is_primary {
                primary &= decision == "PASS";
            } else {
                matched &= decision == "PASS";
            }
        }
    }
    let green = primary && matched && n == 20;
    record(&format!(
        "matrix_rows={} primary_all_pass={primary} matched_all_pass={matched} all_pass={green} native=BLOCKED",
        n - 4
    ));
    green
}

#[test]
#[ignore = "release matrix with default receive buffers"]
fn screen() {
    measure(Mode::Original);
}

#[test]
#[ignore = "release matrix with larger receive buffers"]
fn buffered_screen() {
    measure(Mode::Buffered);
}

fn measure(mode: Mode) {
    if cfg!(debug_assertions) {
        panic!("release only");
    }
    assert!(
        drive(mode, |s| println!("{s}"), attempt),
        "incomplete or failing matrix"
    );
}

fn warm(bytes: u64) -> Row {
    Ok(Warm {
        bytes,
        ns: 15_000_000_000,
    })
}

#[test]
fn only_the_new_screen_changes_receive_capacity_and_keeps_the_ledger_gate() {
    for trial in [Trial::Plain, Trial::Observed, Trial::Polls] {
        assert!(!trial.buffered());
    }
    for mode in [Mode::Original, Mode::Buffered] {
        let mut count = 0;
        assert!(!drive(
            mode,
            |_| {},
            |_, trial| {
                assert_eq!(trial.buffered(), mode == Mode::Buffered);
                assert_eq!(trial.tag(), mode.tag());
                assert_eq!(trial.network(), (36053030, 0));
                count += 1;
                if count == 2 {
                    Err("INVALID_LEDGER")
                } else {
                    warm(180_000_000)
                }
            }
        ));
        assert_eq!(count, 4);
    }
    assert_ne!(Mode::Buffered.tag(), Mode::Original.tag());
}

#[test]
fn unrounded_floor_strict_gain_and_missing_members_are_independent() {
    for (pct, bytes) in [(15, 75_000_000), (25, 37_500_000)] {
        let exact = warm(bytes);
        let slow = Ok(Warm {
            bytes,
            ns: 15_000_000_001,
        });
        let invalid = Err("TIMEOUT");
        assert_eq!(compare(slow, exact, pct), ("PASS", "PASS", "PASS"));
        assert_eq!(compare(exact, exact, pct), ("PASS", "FAIL", "FAIL"));
        assert_eq!(compare(warm(0), slow, pct), ("FAIL", "PASS", "FAIL"));
        assert_eq!(
            compare(warm(0), warm(bytes - 1), pct),
            ("FAIL", "PASS", "FAIL")
        );
        assert_eq!(compare(invalid, exact, pct), ("PASS", "INVALID", "INVALID"));
        assert_eq!(compare(invalid, slow, pct), ("FAIL", "INVALID", "INVALID"));
        assert_eq!(
            compare(exact, invalid, pct),
            ("INVALID", "INVALID", "INVALID")
        );
    }
}

#[test]
fn prerequisite_rejects_each_invalid_slot_before_any_loss() {
    for bad in 0..4 {
        let mut seen = Vec::new();
        let mut output = Vec::new();
        assert!(!drive(
            Mode::Original,
            |s| output.push(s.to_string()),
            |arm, trial| {
                assert_eq!(trial.network(), (36053030, 0));
                seen.push(arm);
                if seen.len() == bad + 1 {
                    Err("INVALID_LEDGER")
                } else {
                    warm(180_000_000)
                }
            }
        ));
        assert_eq!(seen, ARMS);
        assert!(output.last().unwrap().starts_with("matrix=NOT_RUN"));
    }
}

#[test]
fn sixteen_rows_once_and_all_comparisons_survive_an_invalid_raw() {
    for bad in [None, Some(4), Some(6), Some(19)] {
        let mut seen = Vec::new();
        let mut output = Vec::new();
        let green = drive(
            Mode::Buffered,
            |s| output.push(s.to_string()),
            |arm, trial| {
                assert!(trial.buffered());
                let i = seen.len();
                seen.push((arm.split, arm.bbr, trial.network()));
                if bad == Some(i) {
                    Err("INVALID_IO")
                } else if i < 4 || arm.split {
                    warm(180_000_000)
                } else {
                    warm(1)
                }
            },
        );
        assert_eq!(green, bad.is_none());
        assert_eq!(seen.len(), 20);
        for (i, item) in seen.into_iter().enumerate() {
            let net = if i < 4 {
                (36053030, 0)
            } else {
                (
                    36053030 + (i - 4) as u64 / 8,
                    if (i - 4) % 8 < 4 { 15 } else { 25 },
                )
            };
            assert_eq!(item, (i % 2 == 1, i % 4 >= 2, net));
        }
        assert_eq!(output.iter().filter(|s| s.starts_with("END ")).count(), 20);
        assert_eq!(output.iter().filter(|s| s.starts_with("pair=")).count(), 12);
        if bad == Some(4) {
            assert!(output.iter().any(|s| {
                s.starts_with("pair=primary_rc_sb seed=36053030 loss_pct=15 ")
                    && s.ends_with("decision=INVALID")
            }));
            assert!(output.iter().any(|s| {
                s.starts_with("pair=matched_rb_sb seed=36053030 loss_pct=15 ")
                    && s.ends_with("decision=PASS")
            }));
        }
    }
}

#[test]
fn failed_threshold_cannot_hide_behind_a_valid_measurement() {
    let mut log = Vec::new();
    assert!(!drive(
        Mode::Buffered,
        |s| log.push(s.to_string()),
        |arm, t| {
            if t.network().1 == 0 {
                warm(180_000_000)
            } else if !arm.split {
                warm(1)
            } else if !arm.bbr {
                warm(2)
            } else {
                warm(80_000_000)
            }
        }
    ));
    assert!(
        log.last()
            .unwrap()
            .contains("matrix_rows=16 primary_all_pass=true matched_all_pass=false all_pass=false")
    );
}
