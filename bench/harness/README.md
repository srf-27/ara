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

1. **WinDivert Filter (Avoid Loopback Double-Shaping)**:
   - Across two hosts (`<PEER_IP>`): `udp and (ip.DstAddr == <PEER_IP> or ip.SrcAddr == <PEER_IP>)`
   - Local loopback (`127.0.0.1`, server on `<PORT>`): WinDivert captures loopback packets once per socket traversal; filter strictly by port (`udp and (udp.DstPort == <PORT> or udp.SrcPort == <PORT>)`) and verify with a UDP Echo RTT probe that delay is not applied 2x before benchmarking.
2. **Profile Parameter Mapping (`profiles.json` -> Clumsy)**:
   | `profiles.json` Field | Clumsy Module | Direction & Value Mapping |
   | :--- | :--- | :--- |
   | `delay_ms` / `target_rtt_ms` | **Lag** | Enable `Inbound` + `Outbound` with `Time = delay_ms` (e.g., `40 ms` each way -> `80 ms` RTT), **or** `Outbound` only with `Time = target_rtt_ms` (`80 ms`) |
   | `loss_pct` | **Drop** | Enable **`Outbound` only** (uncheck `Inbound`), `Chance = loss_pct` (e.g., `15.0%`, prevents `27.75%` bidirectional compounding) |
   | `rate_mbit` | **Bandwidth** | Enable `Inbound` + `Outbound`, `Limit = rate_mbit * 125 KB/s` (`100 Mbps -> 12500 KB/s`, `50 Mbps -> 6250 KB/s`, `10 Mbps -> 1250 KB/s`) |
   | `jitter_ms` / `burst_gemodel` | Unsupported here | Use Linux `tc/netem` for the configured jitter and two-state Gilbert–Elliott profiles |
3. **Calibration on Windows (UDP Echo RTT Probe — Never Use ICMP `ping`)**:
   - For an isolated loopback observation, `python -B bench/harness/calibrate_udp.py --loopback 47836` binds only 127.0.0.1 ports 47836 and 47837. Reserve both ports. Restrict the test filter to both loopback addresses and the exact pair in both directions. Run once without shaping and once with the approved no-loss delay. Save both outputs and the separate filter hit and cleanup records. Each invocation emits 40 RTTs per origin in nanoseconds and fails on missing or mismatched echoes. It cannot attest to driver configuration or compare two invocations by itself.
   - Because the WinDivert filters above match **`udp` only**, ICMP `ping` packets do not match the filter and **must not** be used as calibration evidence for Windows Clumsy runs.
   - Use a UDP Echo RTT probe (for example, a small Python `socket.SOCK_DGRAM` echo responder + 30-sample RTT probe) whose target IP, UDP port, and both request/response directions match the active filter:
     - **Two-host setup (`<PEER_IP>`)**: run the UDP echo responder on `<PEER_IP>:<PORT>` and probe from the Windows host so requests (`ip.DstAddr == <PEER_IP>`) and replies (`ip.SrcAddr == <PEER_IP>`) both hit `udp and (ip.DstAddr == <PEER_IP> or ip.SrcAddr == <PEER_IP>)`.
     - **Local loopback (`127.0.0.1`, server on `<PORT>`)**: bind the UDP echo responder on `127.0.0.1:<PORT>` and probe `127.0.0.1:<PORT>` so requests (`udp.DstPort == <PORT>`) and replies (`udp.SrcPort == <PORT>`) both hit `udp and (udp.DstPort == <PORT> or udp.SrcPort == <PORT>)`; verify single-pass vs double-pass RTT behavior before running workloads.
   - **Calibration steps & tolerance**:
     1. With `Lag` and `Drop` disabled, run the UDP Echo RTT probe (at least 30 samples) and record the unloaded baseline mean RTT (`baseline_rtt_ms`).
     2. Enable `Lag` on both `Inbound` and `Outbound` with `Time = delay_ms` (e.g., `40 ms` each way) while keeping `Drop` temporarily disabled, re-run the same UDP Echo RTT probe, and verify mean RTT increases by `target_rtt_ms` (`2 * delay_ms`, e.g., `~80 ms`) relative to `baseline_rtt_ms` within `±3 ms` (or `±5%` on high-jitter profiles).
     3. Only after UDP RTT calibration passes, enable `Drop` (`Outbound` only) and start the workload.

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
