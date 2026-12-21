# S2-1 | Quinn path changes and MTU limits

Run from the repository root, without elevated network permissions. All sockets bind
`127.0.0.1:0`; nothing changes a host route, interface, firewall, or VPN.

```powershell
$env:CARGO_TARGET_DIR = 'target/codex'
cargo +1.95.0 test --locked -p ara-transport -p ara-core
cargo +1.95.0 test --locked --release -p ara-core --test s2_1 gate2_1000 -- --ignored --exact --nocapture
```

The first command runs the short six-switch guard, certificate and exporter
negative cases, and fragment limits. It **does not** qualify the timed gate.
The second runs 1,000 switches, prints one row per switch, then checks the
nearest-rank percentiles. Keep the output, CPU, OS, toolchain, revision, and
lockfile hash together. A timeout, assertion or nonzero exit is a failed run.

## What crosses the sockets

- Real Quinn connections, mutual TLS 1.3 with per-run Ed25519 identities, and C1
  length-prefixed SESSION_BIND confirmation messages on a bidirectional stream.
  The receiver checks its own expected context, not a context chosen by the wire.
  Each bind also tries both incorrect peer identities. A separate negative test
  presents foreign certificates and reuses a valid confirmation on a different
  TLS connection with the same context.
- A's original C3 handle and session ID enqueue an inner 1280-byte IPv6/UDP packet
  addressed to B for every new path. Each row distinguishes the business direction
  from the winning QUIC roles. A separate stream regression forces B to dial,
  then races both dials: A opens the stream even as QUIC server and checks a
  distinct B-to-A reply. The C3 queue and snapshots use MockSession; the data and
  duplicates use actual QUIC DATAGRAMs. The test sends two copies, with fragments
  in reverse order, and requires one byte-identical delivery. This is a single
  in-order flow; its high-water mark is not a general reorder window.
- Both peers replace their sockets and race authenticated dials, then the previous
  client and previous server move individually and redial. The next steps replace
  direct transport with a loopback UDP hop and switch from 25 ms / 1400 bytes to
  150 ms / 1200 bytes. These six steps repeat with alternating hot/cold timing.
  Each retired generation is replayed at the snapshot and packet boundaries.
  Retired endpoints drain in bounded batches. The old-mapping check covers stale
  snapshot installation, late payloads, and Quinn's endpoint association count
  after `wait_idle()`. It does not prove reclamation of all external references,
  kernel resources, or heap allocations.

## What is simulated

The hop forwards ciphertext only between its two fixed local endpoints. It
introduces half the target RTT each way and drops oversized UDP payloads. The
MTU numbers refer to the QUIC UDP payload, not the inner IP packet or a host NIC.
Each connection starts with its own configured MTU. Discovery probes above 1200
must encounter the synthetic black hole; fragmentation uses the current Quinn
datagram allowance, not the raw MTU. The experiment checks for stale path state,
not learning a previously unknown device MTU.

Recovery starts at explicit old-path closure and stops at first complete IPv6
delivery. Ready paths have already finished binding; cold paths must open and
authenticate after closure. The limits are hot P95 ≤ 500 ms, hot P99 ≤ 1 s,
cold P95 ≤ 3 s, and zero incorrect binds, inherited state, duplicate deliveries
or stale mappings. This excludes automatic outage detection. It is not a physical
network handover, native multi-host measurement, production relay, or Gate 2
approval for the other experiments.

## Automatic outage detection and black-hole recovery (`auto`)

Run the hardened 1,000-switch automatic detection matrix (`500` hot + `500` cold +
`16` `simultaneous_outage` + `16` unknown-MTU `black_hole`) and evaluate the JSONL
output independently:

```powershell
$env:CARGO_TARGET_DIR = 'target/codex'
$env:ARA_S2_1_JSONL = 'D:\repo-REPO\ara\docs\benchmarks\raw\s2-1-auto\events-win-final.jsonl'
cargo +1.95.0 test --locked --release -p ara-core --test s2_1 auto::gate2_s2_1_auto_1000 -- --ignored --exact --nocapture
python -B bench/transport/evaluate_s2_1.py docs/benchmarks/raw/s2-1-auto/events-win-final.jsonl
python -B -m unittest discover -s bench/transport -p "test_*.py" -v
```

`crates/ara-core/src/path_probe.rs` (`ProbeDetector` and `MtuBlackHoleDetector`)
never receives `HopControl`. Each path uses a dedicated C1 `Probe`/`ProbeAck`
control stream; `black_hole` adds a tiny reverse delivery-confirmation stream
through the same `Hop`. `evaluate_s2_1.py` returns `0` (`REVIEW_REQUIRED`), `1`
(`FAIL`), or `2` (`INVALID`), enforces strict types/duplicate checks, all 16
base cells (spread ≤ 1), cold `dial_role` coverage, `hot_fell_back_to_cold`,
`timeout_budget_ns`, and `planned_packets = sent_packets + unsent_packets`.
Results stay scoped to loopback QUIC + controlled synthetic `Hop` (not dual
physical NICs, real `ara-relayd` exits, Quinn PLPMTUD re-probing, or wire-level
crossed-dial negotiation).
