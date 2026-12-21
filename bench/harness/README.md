# Ara Weak-Network Benchmark Harness

This harness configures selected network conditions. Its output is evidence for the [acceptance matrix](../../docs/architecture/acceptance.md). It cannot certify an entire stage or the physical topology.

## Files
- `profiles.json` lists individual network profiles. The symmetric RTT calculation applies to the dual-veth layout below. The native 25% profile specifies 10 ms forward jitter. The legacy burst profile has 20% bad-state occupancy and 14.08% expected loss. Additional formal combinations require separate evidence.
- `netem_apply.sh` checks the default root qdisc before application and the netem type and handle before cleanup. Use isolated interfaces whose ownership is independently established. A matching handle alone does not prove ownership.
- `run_matrix.py` validates profiles, builds `tc` commands and writes per-run JSON and workload logs. Keep the original records and digests separately. A unique directory name cannot prevent later edits.
- `test_harness.py`: Standard-library `unittest` regression suite covering root qdisc overwrite refusal, `apply`/`clear` failure guards, live `--iface` / loopback safety preflight, bounded binary-safe workload log streaming, zero-delay jitter rejection, path traversal rejection, `tc` single-source parity, and same-second archive collision safety.

## Dry-Run & Regression Verification (Windows & Linux)
```bash
python -m unittest discover -s bench/harness -p "test_*.py" -v
python bench/harness/run_matrix.py --dry-run
```
- `--dry-run` works without specifying `--iface` (renders commands against placeholder `veth0` without invoking `tc` or any workload).
- Live execution (without `--dry-run`) requires Linux and an explicit `--iface <dev>` (there is no implicit `lo` default). Before executing any `tc` or workload command, `run_matrix.py` validates the entire selected matrix and refuses `--iface lo` if any selected profile sets `loss_pct > 0` or `burst_gemodel`.

## Bidirectional Delay & Impairment Topology (Critical for Gate 2 RTT Accuracy)

Linux `tc qdisc ... root netem` shapes **egress only** on a single interface. In `profiles.json`, `delay_ms` is defined as **one-way per-leg propagation delay** (`target_rtt_ms = 2 * delay_ms`, e.g., `delay_ms: 40` -> `target_rtt_ms: 80`). Applying `delay_ms: 40` to only one `veth` end yields a 40ms RTT instead of 80ms; conversely, applying `loss_pct: 15` to both ends compounds packet/ACK drop probability to `1 - (1 - 0.15)^2 = 27.75%`.

### 1. Canonical Topology: Dual-End `netns` + `veth` Pair (Recommended)
Create an isolated namespace pair so host NICs remain untouched, apply full forward impairment on `veth-c`, and apply return propagation delay + rate cap on `veth-s`:

```bash
# 1) Create isolated client/server network namespaces and veth pair
sudo ip netns add ara-ns-client
sudo ip netns add ara-ns-server
sudo ip link add veth-c type veth peer name veth-s
sudo ip link set veth-c netns ara-ns-client
sudo ip link set veth-s netns ara-ns-server

sudo ip netns exec ara-ns-client ip addr add 10.200.0.1/24 dev veth-c
sudo ip netns exec ara-ns-server ip addr add 10.200.0.2/24 dev veth-s
sudo ip netns exec ara-ns-client ip link set lo up
sudo ip netns exec ara-ns-server ip link set lo up
sudo ip netns exec ara-ns-client ip link set veth-c up
sudo ip netns exec ara-ns-server ip link set veth-s up

# 2) Example (loss-15-80ms-100m: target_rtt_ms=80, forward loss=15%, rate=100mbit)
# Return leg (server -> client): one-way delay + rate only (no loss/jitter compounding)
sudo ip netns exec ara-ns-server bash bench/harness/netem_apply.sh apply \
  --iface veth-s --delay-ms 40 --rate-mbit 100

# Forward leg (client -> server): run single profile via run_matrix.py inside client netns
sudo ip netns exec ara-ns-client python3 bench/harness/run_matrix.py \
  --iface veth-c --profile loss-15-80ms-100m --workload "<benchmark-cmd>"

# 3) Cleanup return leg and namespaces
sudo ip netns exec ara-ns-server bash bench/harness/netem_apply.sh clear --iface veth-s
sudo ip netns del ara-ns-client
sudo ip netns del ara-ns-server
```

### 2. Single-egress diagnostics
Adding the full delay to one direction can reproduce a nominal RTT on a local link with negligible native delay. It changes one-way propagation and queueing. Measure native delay first. These runs cannot certify a two-direction or deadline-sensitive profile.
- **Never** run live packet-loss or burst-loss benchmarks on `lo` (loopback): every request and reply traverses `lo`'s single root qdisc twice, doubling delay *and* compounding `loss_pct` across forward data and return ACKs. `netem_apply.sh apply` rejects live loss or burst loss on `lo` before any `tc` call, but still supports `--dry-run`. `run_matrix.py` enforces this in live mode by requiring an explicit `--iface <dev>` and rejecting the entire selected matrix before any `tc` or workload call if `--iface lo` is combined with any `loss_pct > 0` or `burst_gemodel` profile.

### 3. Mandatory Pre-Benchmark RTT & Loss Calibration
Before recording Gate 2 throughput/latency numbers, calibrate actual unloaded RTT and loss on the shaped link:

```bash
# Verify mean RTT matches target_rtt_ms within +/- 3ms (e.g., ~80ms for loss-15-80ms-100m)
sudo ip netns exec ara-ns-client ping -c 40 -i 0.05 10.200.0.2
```
Archive unloaded RTT min/mean/max/deviation and loss. For this veth calibration the mean must be within 3 ms of target, or 5% for high jitter. Also apply the [S2-2 timing and traffic requirements](../../docs/architecture/acceptance.md). A successful ping alone cannot qualify a transport run.

For the S0 zero-loss UDP check, run the following with Python 3.12+ and a kernel and `tc` supporting netem seeds. Save the complete output, including errors.

```bash
sudo unshare --net --mount --propagation private -- python3 -B bench/harness/calibrate_udp.py --linux-veth
```

The probe creates two private namespaces and reuses the same connected UDP sockets before and after shaping. Each endpoint originates 40 echoes per phase. The shaped phase uses the zero-loss 80 ms / 100 Mbps profile with seeds 21 and 22. Both mean RTT and the increase over baseline must be within 80 ±3 ms in each direction. Each qdisc must send exactly 80 packets (40 requests and 40 replies), with no drops or backlog. Keep the separate per-arm application Echo, impairment and throughput checks.

## Windows Developer Reproduction Guide

WSL2 with `netns` can exercise the Linux shaping profiles. Native Windows smoke runs use a different injection path. Neither can replace the physical-host matrix or the 52-row software comparison.

### Option A. WSL2 isolated `netns` and `tc/netem`
1. **Verify WSL2 kernel `sch_netem` support** (from Windows PowerShell):
   ```powershell
   wsl -e bash -lc "sudo modprobe sch_netem && tc -V"
   ```
2. **Run Linux-to-Linux matrix inside WSL2** using the exact Dual-End `netns` + `veth` procedure above (keeps WSL2's shared `eth0` untouched).
3. **Cross-OS `Windows Host <-> WSL2` path testing**:
   - Query WSL2 VM IP: `wsl hostname -I` (e.g., `172.24.x.y`).
   - Run an explicitly selected fixture on an isolated test address. Verify the actual route and endpoint ownership.
   - Keep the shared WSL2 interface unchanged. Single-egress Windows-to-WSL2 measurements are diagnostic only.

### Option B: Native Windows Host via Clumsy `0.3` (WinDivert)
When testing two native Windows processes or Windows-outbound traffic with [Clumsy 0.3](https://jagt.github.io/clumsy/):

Use this procedure only on an isolated Windows test host. Keep management traffic outside the filter. Reserve both UDP ports for the entire observation. For the loopback example use exactly this pair.

```text
udp and ip.SrcAddr == 127.0.0.1 and ip.DstAddr == 127.0.0.1 and ((udp.SrcPort == 47836 and udp.DstPort == 47837) or (udp.SrcPort == 47837 and udp.DstPort == 47836))
```

For two hosts replace each direction with the corresponding exact source and destination address **and** port tuple. Never select a whole peer or a single shared port. Record filter and driver versions, actual settings, packet counts in each direction and cleanup. A UDP filter cannot be calibrated with ICMP.

[WinDivert](https://reqrypt.org/windivert-doc.html) classifies both legs of a local exchange as outbound. The [Clumsy manual](https://jagt.github.io/clumsy/manual.html) explains the effect on lag. With the filter above, 40 ms outbound delays the request and reply by 40 ms each. Setting 80 ms outbound adds about 160 ms to the round trip. Two physical hosts using one injector need 40 ms inbound and 40 ms outbound for this profile, subject to the measured baseline and the path requirements.

1. Disable Lag and Drop. Run `python -B bench/harness/calibrate_udp.py --loopback 47836` and archive all 40 raw echoes per origin. This command binds only the two local endpoints above.
2. Enable only the specified lag, repeat the probe and retain every attempt. Require 40 complete echoes per origin. Check both the unloaded mean RTT and the increase over baseline against 80 ±3 ms separately for each origin. Verify 80 matched datagrams per port direction per shaped phase. The probe alone cannot prove filter hits or release.
3. Stop the injector and verify filter removal before releasing the reserved pair. Archive loss, min/mean/max/deviation and any timeouts. A successful observation does not qualify workload impairment or throughput.

Save each probe's complete stdout as a separate UTF-8 file. Run `python -B bench/harness/compare_udp.py 47836 baseline.log shaped.log` to check the two observations. It recomputes the means from raw integer sums, checks the summaries and reports both input hashes. Exit 1 indicates an RTT miss and 2 indicates invalid input. Exit 0 covers only the two RTT checks per origin. The files do not authenticate the host, phase or driver state. Keep a separate run index linking them to the filter evidence.

For decimal KB/s the nominal conversion is `rate_mbit * 125` (100 Mbps gives 12500 KB/s). Confirm the tool's actual unit, including whether it uses 1024 bytes per KB, before configuring Bandwidth.

For workloads follow the [per-arm requirements](../../docs/architecture/acceptance.md). With the bidirectional loopback filter, outbound Drop affects **both** legs. At independent 15% loss per leg, an echo can fail with probability `1 - 0.85² = 27.75%`. Do not infer one-way loss from echo failures or change the prescribed per-leg loss. A single bandwidth setting cannot by itself prove separate per-direction budgets. Verify actual rates and accounting units. Keep high-jitter calibration within ±5% of its target and use the specified netem environment for jitter and Gilbert–Elliott profiles.

## Archive Layout
Each run creates a separate, gitignored directory under `bench/harness/results/<run_id>/` with `exist_ok=False`.
```text
<run_id>/
├── manifest.json
└── profiles/
    └── <profile-id>/
        ├── result.json
        ├── harness.log
        ├── workload.stdout.log  # created on live runs when --workload is set
        └── workload.stderr.log  # created on live runs when --workload is set
```
