# Ara Weak-Network Benchmark Harness

Reproducible weak-network simulation harness for Gate 2+ benchmarks (`loss`, `jitter`, `rate-limit`, and Gilbert-Elliott `burst-loss`).

## Files
- `profiles.json`: Declarative weak-network profile matrix (`delay_ms` one-way egress delay + `target_rtt_ms = 2 * delay_ms`, aligned with Workplan Gate 2 targets).
- `netem_apply.sh`: Safe Linux `tc qdisc add ... handle a4a0: netem` wrapper supporting `apply`, `clear`, `show`, and `--dry-run` (verifies default `0:` root qdisc before `apply`, and verifies `netem` + `a4a0:` handle ownership before `clear` so foreign shaping rules are never overwritten or deleted).
- `run_matrix.py`: Matrix validator, canonical `tc` command builder, executor, and immutable raw JSON/log archiver (requires explicit `--iface` for live runs, blocks loopback loss/burst profiles up front, rejects `delay_ms == 0` with `jitter_ms > 0`, and streams live workload stdout/stderr directly to disk).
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

### 2. Single-Egress Fallback Topology
If an environment only allows shaping a single `veth` egress interface (return leg unshaped `0ms`), you MUST double the single-sided delay to `2 * delay_ms` (`= target_rtt_ms`, e.g., `--delay-ms 80` for `loss-15-80ms-100m`).
- **Never** run live packet-loss or burst-loss benchmarks on `lo` (loopback): every request and reply traverses `lo`'s single root qdisc twice, doubling delay *and* compounding `loss_pct` across forward data and return ACKs. `netem_apply.sh apply` rejects live loss or burst loss on `lo` before any `tc` call, but still supports `--dry-run`. `run_matrix.py` enforces this in live mode by requiring an explicit `--iface <dev>` and rejecting the entire selected matrix before any `tc` or workload call if `--iface lo` is combined with any `loss_pct > 0` or `burst_gemodel` profile.

### 3. Mandatory Pre-Benchmark RTT & Loss Calibration
Before recording Gate 2 throughput/latency numbers, calibrate actual unloaded RTT and loss on the shaped link:

```bash
# Verify mean RTT matches target_rtt_ms within +/- 3ms (e.g., ~80ms for loss-15-80ms-100m)
sudo ip netns exec ara-ns-client ping -c 40 -i 0.05 10.200.0.2
```
Record the `rtt min/avg/max/mdev` output alongside the benchmark archive; reject runs where baseline `avg` deviates from `target_rtt_ms` by more than `±3 ms` (or `±5%` on high-jitter profiles).

## Windows Developer Reproduction Guide

Windows lacks native `tc/netem`. Use **Option A (WSL2 `netns`)** for full Gate 2 fidelity (including normal-distribution jitter and Gilbert-Elliott burst loss), or **Option B (Clumsy / WinDivert)** for native Windows `.exe` smoke tests.

### Option A: WSL2 Isolated `netns` + `tc/netem` (Full Fidelity, Recommended)
1. **Verify WSL2 kernel `sch_netem` support** (from Windows PowerShell):
   ```powershell
   wsl -e bash -lc "sudo modprobe sch_netem && tc -V"
   ```
2. **Run Linux-to-Linux matrix inside WSL2** using the exact Dual-End `netns` + `veth` procedure above (keeps WSL2's shared `eth0` untouched).
3. **Cross-OS `Windows Host <-> WSL2` path testing**:
   - Query WSL2 VM IP: `wsl hostname -I` (e.g., `172.24.x.y`).
   - Run server/peer inside WSL2 bound to `0.0.0.0:<port>` and run `ara-client.exe` on Windows targeting `172.24.x.y:<port>`.
   - Shape only inside a dedicated WSL2 test distribution (first check `bash bench/harness/netem_apply.sh show --iface eth0` confirms default `0:` root qdisc); if shaping only WSL2 `eth0` egress (server -> Windows return leg), either apply full `target_rtt_ms` on WSL2 `eth0` or pair with Clumsy outbound `delay_ms` on Windows, then verify `ping -n 30 172.24.x.y` averages `target_rtt_ms ± 3ms` and always run `clear` immediately after.

### Option B: Native Windows Host via Clumsy `0.3` (WinDivert)
When testing two native Windows processes or Windows-outbound traffic with [Clumsy 0.3](https://jagt.github.io/clumsy/):

1. **WinDivert Filter (Avoid Loopback Double-Shaping)**:
   - Across two hosts (`<PEER_IP>`): `udp and (ip.DstAddr == <PEER_IP> or ip.SrcAddr == <PEER_IP>)`
   - Local loopback (`127.0.0.1`, server on `<PORT>`): WinDivert captures loopback packets once per socket traversal; filter strictly by port (`udp and (udp.DstPort == <PORT> or udp.SrcPort == <PORT>)`) and verify with a UDP Echo RTT probe that delay is not applied 2x before benchmarking.
2. **Profile Parameter Mapping (`profiles.json` -> Clumsy)**:
   | `profiles.json` Field | Clumsy Module | Direction & Value Mapping |
   | :--- | :--- | :--- |
   | `delay_ms` / `target_rtt_ms` | **Lag** | Enable `Inbound` + `Outbound` with `Time = delay_ms` (e.g., `40 ms` each way -> `80 ms` RTT), **or** `Outbound` only with `Time = target_rtt_ms` (`80 ms`) |
   | `loss_pct` | **Drop** | Enable **`Outbound` only** (uncheck `Inbound`), `Chance = loss_pct` (e.g., `15.0%`, prevents `27.75%` bidirectional compounding) |
   | `rate_mbit` | **Bandwidth** | Enable `Inbound` + `Outbound`, `Limit = rate_mbit * 125 KB/s` (`100 Mbps -> 12500 KB/s`, `50 Mbps -> 6250 KB/s`, `10 Mbps -> 1250 KB/s`) |
   | `jitter_ms` / `burst_gemodel` | *(Unsupported)* | Clumsy lacks Gaussian jitter and 4-state Gilbert-Elliott `gemodel`; use **Option A (WSL2 `tc/netem`)** for `jitter-heavy-50m` and `burst-gemodel-20` |
3. **Calibration on Windows (UDP Echo RTT Probe — Never Use ICMP `ping`)**:
   - Because the WinDivert filters above match **`udp` only**, ICMP `ping` packets do not match the filter and **must not** be used as calibration evidence for Windows Clumsy runs.
   - Use a UDP Echo RTT probe (for example, a small Python `socket.SOCK_DGRAM` echo responder + 30-sample RTT probe) whose target IP, UDP port, and both request/response directions match the active filter:
     - **Two-host setup (`<PEER_IP>`)**: run the UDP echo responder on `<PEER_IP>:<PORT>` and probe from the Windows host so requests (`ip.DstAddr == <PEER_IP>`) and replies (`ip.SrcAddr == <PEER_IP>`) both hit `udp and (ip.DstAddr == <PEER_IP> or ip.SrcAddr == <PEER_IP>)`.
     - **Local loopback (`127.0.0.1`, server on `<PORT>`)**: bind the UDP echo responder on `127.0.0.1:<PORT>` and probe `127.0.0.1:<PORT>` so requests (`udp.DstPort == <PORT>`) and replies (`udp.SrcPort == <PORT>`) both hit `udp and (udp.DstPort == <PORT> or udp.SrcPort == <PORT>)`; verify single-pass vs double-pass RTT behavior before running workloads.
   - **Calibration steps & tolerance**:
     1. With `Lag` and `Drop` disabled, run the UDP Echo RTT probe (at least 30 samples) and record the unloaded baseline mean RTT (`baseline_rtt_ms`).
     2. Enable `Lag` on both `Inbound` and `Outbound` with `Time = delay_ms` (e.g., `40 ms` each way) while keeping `Drop` temporarily disabled, re-run the same UDP Echo RTT probe, and verify mean RTT increases by `target_rtt_ms` (`2 * delay_ms`, e.g., `~80 ms`) relative to `baseline_rtt_ms` within `±3 ms` (or `±5%` on high-jitter profiles).
     3. Only after UDP RTT calibration passes, enable `Drop` (`Outbound` only) and start the workload.

## Archive Layout
Each run writes an immutable, uniquely named directory under `bench/harness/results/<run_id>/` (`exist_ok=False`, gitignored):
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
