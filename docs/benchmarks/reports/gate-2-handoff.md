# Gate 2 阶段交付文档（交接基线）

- **交接时间**：2026-12-19 (UTC+8)
- **仓库路径**：Windows `D:\repo-REPO\ara` / WSL2 `/mnt/d/repo-REPO/ara`
- **当前总状态**：**Gate 2 整体未通过（软件、WSL2、两台阿里云 KVM 10/10、Windows Wintun 生命周期、跨机公网 S2-3B / S2-2 高丢包矩阵、S2-2 跨机 0% 台架收敛复验与 S4-3 双机/跨公网 `ara-tcp-bridge` 实机压测已完成；仍剩 S2-2 跨机 0% Raw 臂未达 85 Mbps 与专用物理硬件门禁）**——S2-3B 在阿里云跨机公网（`bj1 ↔ sh1`, UDP `51820`）`dual` ΔP99 `+4.295 ms`、100 Mbps 同口径 `file_only/file_reference = 100.01%`、`step` `79.58 ms` 全绿；S2-2 跨机公网裸链路 4 臂 `176–197 Mbps`，80 ms/100 Mbps 整形下 Split BBR 在 0%/15%/25%/burst20 达 `93.47 / 57.15 / 49.76 / 48.69 Mbps`（全部远超门禁且 100% 字节守恒）；S2-2 0% 台架收敛复验（`§4.1.2`）已将 `veth` 与跨机 `bj1 → sh1` 四臂丢包全部清零（跨机 `split_cubic`/`split_bbr` `93.23 / 92.97 Mbps` 双绿，跨机 `raw_cubic`/`raw_bbr` `78.11 / 77.71 Mbps` 仍未达 85 Mbps）；S4-3 在阿里云双机 KVM（`s4_3_relay` 4/4 PASS）与跨公网 `bj1 → sh1:443` `ara-tcp-bridge` 64 并发压测（`151.75 / 303.50 Mbps`，FD 与内存零泄漏）全绿（`§4.4`）；专用物理硬件门禁（S2-3A 8 核 10 GbE、S2-4 双机物理 1 GbE、S2-2 物理网卡复验）仍未验。

---

## 1. 环境与硬性约束（新会话必须遵守）

- **工具链与锁定依赖**：Rust `1.95.0`（`rust-toolchain.toml` 已核验；Root WSL2 执行前须 `export PATH="/root/.cargo/bin:$PATH"`，编译目录固定 `target/gemini/native-linux`）；`Cargo.lock` 已复核锁定 `quinn 0.11.12`、`quinn-proto 0.11.19`、`quinn-udp 0.5.16`，未引入 `quinn-udp 0.6`、`aws-lc-rs`、`iroh`。
- **禁止放宽门槛与污染生产代码**：未经明确授权不得改动 `crates/` 生产代码、`Cargo.lock` 与任何 Gate 2 门槛（`limit=1000`、0% ≥85 Mbps 且双向 0 丢包、45 s arm deadline、15 s 暖窗、75–90 ms echo RTT、15% ≥40 Mbps & Split > Raw、25% ≥20 Mbps & Split > Raw）。
- **操作规范**：
  - 交互式 bash 命令**严禁使用 `set -e`**（失败会直接关闭用户终端）。
  - `git add` **必须显式指定文件路径**，严禁 `git add .` 或 `git reset --hard`。
  - 原始日志保留在 `docs/benchmarks/raw/`（已 gitignore），不得覆盖历史日志；所有 `C5_VETH_*` 输出保持 `gate=NOT_EVALUATED`。
  - 物理硬件门禁（8 核 10 GbE、物理 WAN、跨物理 1 GbE）不得在 WSL2 中伪造。
  - 全程中文回复，每次仓库回复末尾保留 1–2 行 `未检查项` 与 `风险提示`。

---

## 2. 上一轮基线实测证据（已合入 `main`：`c8a5156` / `1f12dc0`）

- `c8a5156`：`bench/proxy/c5_lab/bdp.rs` / `wire.rs` / `veth.rs` / `kernel_veth.py` 完成了无硬编码自适应 $\Delta\text{RTT}$ 背压与全量 12 臂原生 veth 实测（0% 4/4 PASS；种子 `36053030` 下 `loss15_split_bbr` **54.974646 Mbps** / 353×、`loss25_split_bbr` **45.378588 Mbps** / 638×）。
- `1f12dc0`（9 文件已推送 `origin/main`）：
  1. **S2-2 多种子与 Gilbert-Elliott 突发丢包**：0% 四臂复验 4/4 PASS（85.40–92.77 Mbps，双向 `tc_drop=0`）；`loss15` 种子 `36053031`/`36053032` Split BBR 达 **56.07 / 57.02 Mbps**（≥40 Mbps，276×–290× Raw）；`loss25` 种子 `36053031`/`36053032` Split BBR 达 **44.19 / 39.70 Mbps**（≥20 Mbps，357×–368× Raw）；`burst-gemodel-20` 种子 `36053030`/`36053031` Split BBR 达 **45.39 / 43.10 Mbps**（≥20 Mbps，109×–182× Raw）。
  2. **S2-3B `single` 臂弱网 P99 收敛**：`bench/relay/live.rs` 仅针对 `arm == "single"` 收紧共享连接 `send_window` 与排队退避；WSL2 隔离复测 `normal` 新增 P99 **`+0.178 ms`**（≤15 ms PASS）、`weak` 新增 P99 **`+7.444 ms`**（≤30 ms PASS），文件吞吐比 `99.58%` / `101.22%`（≥90% PASS）。

---

## 3. 本轮推进核验记录（2026-12-18 22:40–22:50）

- **基线、远端 CI 与单测复核**：
  - `git rev-parse HEAD` / `origin/main` 均指向 `1f12dc0a0e37f24acd4b56f03dd46863680cf66e1b9104e97153017ad04bdc50`。
  - 远端 CI 已确认全绿：GitHub Actions Run `50314625682`（`1f12dc0`）3/3 `success`：
    - `Linux x86_64 Workspace & Harness Dry-Run`（`2026-12-18T14:23:11Z -> 14:25:50Z`）
    - `Windows Client & Desktop Build`（`2026-12-18T14:23:07Z -> 14:25:24Z`）
    - `Linux x86_64 Rust 1.100.0 Forward Compatibility`（`2026-12-18T14:23:11Z -> 14:25:58Z`）
  - 本地 Python 单测（上一会话已核验）：`python -B -m unittest discover -s bench/mixed -p test_*.py -v` **15/15 OK**；`python -B -m unittest discover -s bench/harness -p test_c5_*.py -v` **26/26 OK**。
- **S2-4 Windows 本机实测与受控 Wintun 生命周期归档（零 `crates/*/src/` 生产代码改动）**：
  - Windows 本机单测与 Mock 夹具（`docs/benchmarks/raw/g2-s24-win-unit-20261218-225311.log`）：`ara-platform` `src/lib.rs` **36 passed / 0 failed / 1 ignored**、`tests/platform.rs` **3 passed / 0 failed**；`tun_fixture` 320,000 包 / 448,000,000 B（0.352 s，`physical_gate=NOT_RUN`）。
  - 受控 Windows Wintun 生命周期集成测试（`crates/ara-platform/tests/windows_wintun_lifecycle.rs`，`docs/benchmarks/raw/g2-s24-wintun-20261218-231353.log`）：`cargo +1.95.0 fmt -p ara-platform -- --check` 通过；未授权 fail-closed 测试 PASS；管理员 PowerShell 5.1 下 `ARA_WINTUN_LAB=1` 实测 `EXIT_CODE_WINTUN=0`（4.28 s），输出 `native_wintun_lifecycle=PASS generations=2 udp_round_trip=PASS active_interrupt=PASS reopen_after_drop=PASS physical_gate=NOT_RUN`（严格不计入 1 GbE 物理吞吐或等吞吐 CPU 门禁）。

---

## 4. S2-3B 选项 A 与两台阿里云 KVM（`bj1`/`sh1`）10/10 全绿闭环

已按**选项 A**完成拓扑校准，并在 WSL2 与两台独立阿里云 Linux 4 KVM（`bj1`: `101.200.174.132`，`sh1`: `114.55.224.84`，均为 2 vCPU Intel Xeon Platinum / `6.6.102-5.3.1.alnx4.x86_64`，静态 `x86_64-unknown-linux-musl` 二进制）完成全量复测（`deadline_ns = 20 ms` 与 `≥70%` 改善门槛零放宽）：
- WSL2（`20261218-230118`）：`independent` 70→3（**95.71% PASS**，有效丢包 `0.83%`）；`shared` 熔断抑制 **180/360 PASS**。
- 两台阿里云 KVM（`20261219-083527`，原始文件 `g2-{bj1,sh1}-{normal,weak,independent,shared,step}-20261219-083527.*`）：
  - `bj1`：`normal` −0.225/−0.176 ms（文件 99.99%）、`weak` **+0.630/+0.191 ms**（文件 116.00%）、`independent` 70→1（**98.57% PASS**，有效丢包 **0.28%**，`late=0`）、`shared` 熔断 **180/360 PASS**、`step` **56.873 ms PASS**。
  - `sh1`：`normal` −0.381/−0.578 ms（文件 99.43%）、`weak` **−0.140/+0.743 ms**（文件 98.05%）、`independent` 65→2（**96.92% PASS**，有效丢包 **0.56%**，`late=0`）、`shared` 熔断 **180/360 PASS**、`step` **52.937 ms PASS**。
- 同期两城公网双向基线（`g2-vps-env-20261219-081532.log`）：`bj1 ↔ sh1` 10/10、0% 丢包、平均 RTT **`39.295 / 39.329 ms`**（mdev 0.116 / 0.040 ms）；两台主机安全组均已确认放行 **UDP `51820`** 用于后续跨主机公网 WAN 实测。

### 4.1 阿里云双机跨公网 WAN 实测归档（`bj1 → sh1:51820`，2026-12-19 09:42–10:06）

- **测试夹具与零生产代码改动**：新增 `bench/relay/wan.rs`（`mixed::wan::{server,client}`）与 `bench/proxy/c5_lab/wan.rs`（`c5_lab::wan::{server,client}`），单 UDP `51820` 复用、真实 mTLS + `SnapshotVerifier` + `QuinnSession::authorize`，全部延迟与吞吐仅采信同机单调时钟（零跨机时钟混算），零修改 `crates/*/src/` 与 `Cargo.lock`。原始日志归档于 `docs/benchmarks/raw/g2-wan-*-20261219-094253*.log` 与 `g2-wan-*-20261219-095512*.log`。
- **S2-3B 跨机公网结果（全面 PASS）**：
  - `game_only`：P1 `360/360` 零丢包，Sched Echo RTT P50/P95/P99 = `31.686 / 32.546 / 33.499 ms`；
  - `single`：P1 `360/360`，Sched P99 = `30.311 ms`，P3 吞吐 `26.81 Mbps`；
  - `dual`：P1 `360/360`，Sched P99 = `37.794 ms`（相对 `game_only` ΔP99 = **`+4.295 ms ≤ 15 ms` PASS**，`sched-wire` P99 开销仅 `+1.841 ms`），P3 吞吐 **`86.81 Mbps`**（`single` 的 3.24×）；
  - `file_only / file_reference`（`bj1` UDP `51820` 施加 `rate 100mbit` 同口径）：`93.8082 / 93.8018 Mbps` = **`100.01% ≥ 90%` PASS**（100% 字节守恒）；裸公网未整形时 `file_reference` 实测 `223.06 Mbps`；
  - `step`（`100 → 10 Mbps` 阶跃）：`bulk_response_ns` = **`79.58 ms ≤ 1 s` PASS**，`suppressed_transitions = 2`，逐秒吞吐 `[86.97, 86.90, 43.58, 7.47, 8.78, 8.72]` Mbps。
- **S2-2 跨机公网结果（裸链路 ~200 Mbps；80 ms 弱网 Split BBR 全绿，80 ms Raw 0% 校准如实记录限制）**：
  - **裸公网 0%（Echo RTT `35.22 ms`）**：服务端 15 s 暖窗 `raw_cubic` **177.93 Mbps**、`raw_bbr` **176.40 Mbps**、`split_cubic` **181.86 Mbps**、`split_bbr` **197.01 Mbps**（均超 85 Mbps 2 倍以上）；
  - **80 ms / 100 Mbps 0% 校准（双端 UDP `51820` `delay 22ms rate 100mbit`，Echo RTT `75.1–83.7 ms`，双向 `tc_drop = 0`，4/4 两端 0 报错且字节 100% 守恒）**：`split_bbr` **`93.47 Mbps`（≥ 85 Mbps PASS）**；`split_cubic` `82.97 Mbps`、`raw_cubic` `63.11 Mbps`、`raw_bbr` `57.71 Mbps`（未达 85 Mbps，正式校准未通过；经 `§4.1.1` 单变量诊断已证伪 `smoltcp` 窗口受限并定位为三处台架问题，不放宽门槛）；
  - **80 ms / 100 Mbps 高丢包矩阵（`bj1` 实测 `tc` 丢包确认）**：
    - `loss15`（15% 随机丢包，`±5 ms`）：`split_bbr` **`57.15 Mbps`**（≥ 40 Mbps PASS，`170.58 MB` 100% 守恒，`reply_verified=true`）；`raw_bbr` 66.1 s 超时崩塌；
    - `loss25`（25% 随机丢包，`±10 ms`）：`split_bbr` **`49.76 Mbps`**（≥ 20 Mbps PASS，`157.63 MB` 100% 守恒，`reply_verified=true`）；`raw_bbr` 73.9 s 超时崩塌；
    - `burst20`（Gilbert-Elliott `5%/20%/70%/0.1%`）：`split_bbr` **`48.69 Mbps`**（≥ 20 Mbps PASS，`159.88 MB` 100% 守恒，`reply_verified=true`）；`raw_bbr` 67.1 s 超时崩塌。
- **跨机避坑记录补充**：
  - `Start-RemoteBg` 远端拉起后台进程须用 `echo $b64 | base64 -d | sh`（仅对内层 `setsid $Cmd > log 2>&1 < /dev/null &` 重定向，严禁对 `sh` 本身加 `</dev/null`）；清理远端进程须用 `pkill -9 -x`（严禁 `pkill -f` 误杀自身 `ssh` shell）；
  - `c5_lab::wan::server` 在 `raw` 模式下被动关闭无 `TimeWait`，须通过 `timeout(15s, conn.closed())` 等待客户端完成 10 s `TimeWait` 后再关闭 QUIC 连接。

#### 4.1.1 S2-2 跨机 80 ms 0% 校准根因诊断（`DIAGNOSTIC_ONLY`，`gate=NOT_EVALUATED`，2026-12-19 12:12）

- **实验配置与原始日志**：在 `bench/proxy/c5_lab/wan.rs` 增加默认关闭的 opt-in 诊断环境变量（`ARA_WAN_DIAG_GO_FILE`、`ARA_WAN_DIAG_ADAPTIVE`、`ARA_WAN_DIAG_TRACE`；未设置时原行为不变，零改动 `crates/*/src/` 与 `Cargo.lock`），通过本地未入库脚本 `docs/benchmarks/raw/run_s22_diag.ps1` 在 `bj1 → sh1` 执行 8 组单变量对比（`clippy -D warnings` 与 WSL2 `x86_64-unknown-linux-musl` 构建通过），原始日志归档于 `docs/benchmarks/raw/g2-wan-diag-*-20261219-121215.*.log`（每臂独立重置 `tc`）。
- **核心结论（`smoltcp` 窗口受限已 100% 证伪）**：在完全相同的 `bj1 → sh1` 80 ms / 100 Mbps 0% 环境下，D2（`limit=4096`、`adaptive=0`、`go_file`）实测 **`raw_cubic` `88.69 Mbps`**、**`raw_bbr` `88.69 Mbps`**，双向 `tc_drop = 0`、`lost_packets = 0`、`host_tx_high = 2,097,152 B`；配合 D1 `split_cubic` `93.05 Mbps` 与 `split_bbr` `93.52 Mbps`，四臂全部超过 85 Mbps。
- **三项台架根因**：
  1. **根因 A — 客户端 `sleep(300ms)` 握手竞态**：原台架盲等 300 ms 导致客户端在 `sh1` 绑定 UDP `51820` 前抢发 3 个 QUIC Initial 丢包（`lost_packets - bj1_tc_dropped == 3`），把 CUBIC 首轮踢出慢启动。D1 加入 `ARA_WAN_DIAG_GO_FILE` 屏障后，8 组全部满足 `lost_packets == bj1_tc_dropped`；`limit=4096` 下 `split_cubic` 从 `82.97 Mbps` 升至 **`93.05 Mbps`**（`lost=0`，冷启动 10 s 吞吐从 `~9.8 Mbps` 恢复到 `~83.5 Mbps`）。
  2. **根因 B — `RawDelayBackpressure::pace`（`adaptive=true`）在 2 vCPU KVM 上过度反压**：同为 `limit=4096`、`go_file`、`lost=0`，D1（`adaptive=1`）下 `raw_cubic` 的 `host_wait_ns[2]`（`tcp.rs:341` 中 `smoltcp` 有待发 IP 包但 `ip.tx` 被背压阻塞的累计耗时）高达 **`23.19 s`**（占 25 s 传输窗 93%），`warm` 仅 **`56.56 Mbps`**；D2 仅改 `adaptive=0`，`host_wait_ns[2]` 骤降至 **`0.51 s`**，`raw_cubic` 跃升至 **`88.69 Mbps`**（+32.13 Mbps），`raw_bbr` 亦跃升至 **`88.69 Mbps`**（`host_wait_ns[2] = 0.10 s`）。
  3. **根因 C — `netem limit 1000` 在跨机全速慢启动突发下发生出口队列尾丢包**：D3（`limit=1000`、`go_file`）在 `sh1 tc_drop = 0` 的同时，`bj1` 出口出现真实 `netem` 尾丢包——`split_cubic` 在 `tick=10`（首秒内）即丢 `146` 包（`warm` 仍恢复到 `93.48 Mbps`）；`raw_cubic` 丢 `454` 包（`adaptive=1`，`67.48 Mbps`，`wait_ns[2] = 18.89 s`）与 `479` 包（`adaptive=0`，`81.94 Mbps`，`wait_ns[2] = 0.74 s`）；`raw_bbr`（`adaptive=0`）Startup 突发撞击 `limit=1000` 丢 `8852` 包导致内层 TCP 退避跌至 `5.88 Mbps`。
- **附带环境观测**：`wan.rs` 申请的 4 MiB UDP socket 缓冲被两机内核默认 `rmem_max`/`wmem_max` 静默截断为 **`425,984 B`（≈416 KiB，约 0.4× BDP）**；该值未阻挡 D2 在 `limit=4096` 跑出 `88.69 Mbps`，但属于跨机台架已知环境约束。

#### 4.1.2 S2-2 跨机 0% 正式台架收敛与宿主机复验（2026-12-19 13:49–14:30，`gate=NOT_EVALUATED`）

- **改动范围（零生产代码修改、零依赖变更、正式门槛不变）**：仅更新 `bench/proxy/c5_lab/wire.rs` 与 `bench/proxy/c5_lab/wan.rs`，保持 `netem limit=1000`、`delay 22ms rate 100mbit`、45 s deadline、15 s 暖窗与 `50 µs` 最小休眠阈值不变：
  1. **实测速率锚定有界令牌桶（`wire.rs`）**：将 `RawDelayBackpressure::pace` 改为有界令牌桶（`MAX_BURST_BYTES = 24,576 B`，约 20 个 MTU 帧 / 2.0 ms@100 Mbps，保留 `MIN_SLEEP = 50 µs`）；增加 100 ms 实测发包窗口 `window_bytes`，将空队列增速上限锚定至 `observed_bps * 1.25`（杜绝慢启动期间 `rate_bps` 盲乘冲到 `2 Gbps` 引发 `netem limit=1000` 尾丢包），拥塞回退锚定 `min(rate_bps, observed_bps)` 并对轻度队列（`target_rtt..target_rtt+target_q`）施以 `>= 0.975` 温和回退。
  2. **转正握手同步屏障、补齐 `tick=0` 窗口收敛与 Linux `SO_*BUFFORCE`（`wan.rs`）**：转正 `ARA_WAN_GO_FILE`（兼容 `ARA_WAN_DIAG_GO_FILE`）、主循环前对齐 `tick=0` 窗口、Linux 优先 `SO_*BUFFORCE` 绕过默认 `212992 B` 截断。
- **本机验证（Windows 本机，`bench/` 台架层）**：`cargo +1.95.0 fmt -p ara-proxy -- --check`、`clippy --locked -p ara-proxy --test s2_2_c5 -- -D warnings` 与 `test --locked -p ara-proxy --test s2_2_c5` **65/65 PASS**（含 `raw_delay_backpressure_recovers_timer_overshoot_with_bounded_burst` 与 `raw_delay_backpressure_does_not_run_away_when_app_limited`）。
- **宿主机全样本复验记录（全部保留，不挑样本）**：
  - 首轮 `b9702f6` 未锚定速率（`20261219-134954`）：WSL2 `veth` `zero_raw_cubic`/`zero_raw_bbr` 尾丢 `67`/`70` 包 FAIL（`84.81 / 84.36 Mbps`），`bj1 → sh1` `raw_cubic`/`raw_bbr` 尾丢 `433`/`118` 包 FAIL（`78.07 / 68.18 Mbps`）。
  - 二轮/三轮速率锚定修正后（`20261219-140636`、`20261219-141645`）：`veth` 与 `bj1 → sh1` 四臂丢包全部清零，但 `raw_*` 因锯齿回退仍停在 `84.0–84.6 Mbps`（veth）与 `78.3–81.2 Mbps`（WAN）。
  - 最终收敛实测（`20261219-142727`，原始日志 `docs/benchmarks/raw/g2-veth-*-20261219-142727.log` 与 `g2-wan-s22-formal0-*-20261219-142727.{client,server,tc}.log`）：
    - **WSL2 `veth.rs`（`bench/` 台架层）**：四臂全部 `tc_drop = 0`、`conserved = true`；`zero_raw_bbr` **`85.081 Mbps` PASS**、`zero_split_cubic` **`92.700 Mbps` PASS**、`zero_split_bbr` **`92.729 Mbps` PASS**、`zero_raw_cubic` `84.986 Mbps` FAIL（`BELOW_85`，差 0.014 Mbps）。
    - **`bj1 → sh1` 跨机公网正式 0%（`limit=1000`、`delay 22ms rate 100mbit`、`ARA_WAN_GO_FILE`、`adaptive=true`，`bench/` 台架层）**：四臂全部 `LostPkts = 0`、`BjTcDrop = 0`、`ShTcDrop = 0`、`reply_verified = true`、`echo_rtt` 全部落入 `75–90 ms`；`split_cubic` **`93.234 Mbps`（`78.77 ms`）PASS**、`split_bbr` **`92.973 Mbps`（`78.50 ms`）PASS**；`raw_cubic` `78.114 Mbps`（`82.91 ms`）FAIL、`raw_bbr` `77.708 Mbps`（`75.08 ms`）FAIL（公网底噪 3 分钟内自然波动 ~8 ms，单调 `min_rtt_us` 在无队列时保守限速；正式校准整体仍记为未通过）。

### 4.2 S2-3A 云主机 Linux 服务器基线与生产 MAC 升级优化（`bj1`/`sh1`，2026-12-19，`hardware_gate=NOT_EVALUATED`）

- **原始日志**：
  - 优化前（`hmac-sha256-128`）：`docs/benchmarks/raw/g2-s23a-bj1-20261219-102411.log`、`docs/benchmarks/raw/g2-s23a-sh1-20261219-102411.log`；
  - 优化后（生产 `blake3-keyed-128`）：`docs/benchmarks/raw/g2-s23a-bj1-20261219-105815.log`、`docs/benchmarks/raw/g2-s23a-sh1-20261219-105815.log`（静态 `x86_64-unknown-linux-musl` `ara-relay --test s2_3a --release`，双节点均为 2 vCPU Intel Xeon Platinum，具备 `aes`/`pclmulqdq`/`avx2`/`avx512*`，**无 `sha_ni`**）。
- **生产优化内容（零新增 crate，复用 `Cargo.lock` 既有 `blake3 = "=1.8.2"` / `subtle = "=2.6.1"`）**：
  - 将 `crates/ara-identity/src/mac.rs` 的逐跳 `RelaySigner`、`ReplayWindow`、`sign_relay` 升级为 `blake3_keyed_128`（128 位左截断 + 常时间比对），同步更新 `docs/contracts/contract-01-wire.md`、`crates/ara-identity/tests/mac.rs` 与 `crates/ara-proto/tests/wire.rs` 黄金向量（`8bd5cde59d8626f6ae19313087749218`）；`SESSION_BIND` 握手确认仍保持 `HMAC-SHA256-128`。
- **优化前后实测对比（`resident_table` / `hot_path` / `published_forward`，单核中位数，`in_memory=true`）**：
  - **500k 路由驻留内存（`resident_table`）**：`window_value_B` `176 B → 64 B`（-63.6%），`route_value_B` `448 B → 128 B`（-71.4%），`windows_only_MiB` `83.923 → 30.518 MiB`；真实 Linux `VmRSS` 增量由 `380.492 / 380.160 MiB` 降至 **`156.449 / 156.449 MiB`**（**-58.9%**，单机省 224 MiB）。
  - **1200 B 生产 `published_forward`**：
    - 优化前：`bj1` `13,962.85 ns/pkt`（**0.688 Gbps/核**）、`sh1` `13,919.76 ns/pkt`（**0.690 Gbps/核**，8 核零 I/O 理论上限 ~5.52 Gbps < 7 Gbps）；
    - 优化后：`bj1` **`2,752.60 ns/pkt`**（`0.3633 Mpps` ≈ **`3.488 Gbps/核`**，**5.07×**）、`sh1` **`2,761.76 ns/pkt`**（`0.3621 Mpps` ≈ **`3.476 Gbps/核`**，**5.04×**）；8 核理论零 I/O 上限由 5.52 Gbps 提升至 **`~27.8–27.9 Gbps`**（约 7 Gbps 门槛的 4×）。
  - **64 B 生产 `published_forward`**：
    - 优化前：`bj1` `0.583 Mpps/核`、`sh1` `0.592 Mpps/核`；
    - 优化后：`bj1` **`2.167 Mpps/核`**（`461.47 ns/pkt`，**3.72×**）、`sh1` **`2.168 Mpps/核`**（`461.34 ns/pkt`，**3.66×**），单核已超 8 核 1 Mpps 门槛 2.16×。
  - **生产 `hot_path`（`blake3-keyed-128-prod`）**：1200 B 实测 `bj1` `2,878.88 ns/pkt`（`3.335 Gbps/核`）、`sh1` `2,803.78 ns/pkt`（`3.424 Gbps/核`），与参考 `blake3-keyed-128-ref`（`2,884.13 / 2,798.62 ns/pkt`）持平。

### 4.3 S2-4 云主机跨网 TUN-to-TUN 预演与 `OsTunDevice` 接收热路径优化（`bj1 ↔ sh1:51820`，2026-12-19，`physical_gate=NOT_EVALUATED`）

- **测试套件与原始日志**：新增 `crates/ara-platform/tests/linux_tun_cross_host.rs`（`clippy -D warnings` 0 警告）及一键脚本 `docs/benchmarks/raw/run_vps_s24.ps1`（接入物理 1 GbE 双机时传 `-TargetMbps 950 -EnvLabel physical_1gbe` 即可原样复用）。
  - 优化前：`docs/benchmarks/raw/g2-s24-cloud_wan_precheck-{baseline,tun}-20261219-103711.{client,server}.log`；
  - 优化后：`docs/benchmarks/raw/g2-s24-cloud_wan_precheck-{baseline,tun}-20261219-110010.{client,server}.log`。
- **生产优化内容（`crates/ara-platform/src/lib.rs`）**：
  - `OsTunDevice::recv_batch_wait` 改用 `thread_local!` 复用 64 KiB `RECV_SCRATCH`，消除每次调用的堆分配与清零；
  - Unix 已启用 `O_NONBLOCK`，`try_recv_nonblocking` 改为直接 `self.inner.recv(scratch)`，消除排空循环每包一次多余 `poll()` 系统调用，并在首包读取前增加非阻塞快速路径（仅 `WouldBlock` 时回退 `recv_intr_timeout`），完整保留 `interrupt()`、`UnexpectedEof` 与 `EBADFD` 语义。
- **120 Mbps 等吞吐优化前后实测对比（1400 B L3 IPv4 帧，仅计唯一往返校验载荷）**：
  - **`bj1` 客户端（`s24_tun_client`）**：
    - 优化前：`119.959 Mbps`、`corrupted=0`、P50 RTT `31.622 ms`、进程 CPU `49.17%`（`user 0.790 / sys 3.340 s`，相对 UDP 基线 `13.81%` 增幅 `+35.36%`）；
    - 优化后：`119.874 Mbps`、`corrupted=0`、`interrupt_ok=true`、P50 RTT **`28.947 ms`**、进程 CPU **`38.81%`**（`user 0.700 / sys 2.560 s`，总 CPU **-21.1%**，`sys` **-23.4%**；相对同轮 UDP 基线 `15.59%` 增幅降至 **`+23.22%`**，TUN 增量开销 **-34.3%**）。
  - **`sh1` 服务端（`s24_tun_server`）**：
    - 优化前：进程 CPU `43.66%`（`user 0.660 / sys 3.010 s`，相对 UDP 基线 `12.50%` 增幅 `+31.16%`）；
    - 优化后：`87,467 rx / 87,465 echoed`、`corrupted=0`、`interrupt_ok=true`、进程 CPU **`30.60%`**（`user 0.480 / sys 2.090 s`，总 CPU **-29.9%**，`sys` **-30.6%**；相对同轮 UDP 基线 `12.26%` 增幅降至 **`+18.34%`**，TUN 增量开销 **-41.1%**）。
- **物理 1 GbE 门禁说明**：当前云主机带宽受限于公网配额（120 Mbps），`physical_gate=NOT_EVALUATED` 保持不变；未来具备两台物理 1 GbE 主机时，直接复用 `run_vps_s24.ps1 -TargetMbps 950 -EnvLabel physical_1gbe` 验证 ≥ 850 Mbps 与等吞吐 CPU ≤ +15%。

### 4.4 S4-3 双机 Linux KVM 与跨公网 `ara-tcp-bridge` 并发实机压测（`bj1 → sh1:443`，2026-12-19 14:06，生产代码层）

- **原始日志**：`docs/benchmarks/raw/g2-s43-verify-20261219-140636.log`（静态 `x86_64-unknown-linux-musl` 构建：`s4_3_relay` 与 `ara-tcp-bridge`）。
- **`StaticRegionBridge` 双机验证（阿里云 Linux KVM，生产代码 `crates/ara-relay`）**：`bj1` 4/4 PASS（2.23 s）、`sh1` 4/4 PASS（2.31 s），覆盖静态 `R1→R2` 单跳跨区转发与三次转发硬拦截。
- **`ara-tcp-bridge` 跨公网并发压测（`bj1 → sh1:443`，生产代码 `apps/ara-relayd/src/bin/ara-tcp-bridge.rs`）**：
  - 负载：64 并发连接 × 2 轮（共 128 连接，每连接 512 KiB 双向回显 + SHA-256 全量字节校验），`--buffer-bytes 32768 --write-timeout-secs 3 --max-connections 4096 --connects-per-sec-per-ip 200`；
  - 结果：`ROUND=1 64/64`、`ROUND=2 64/64`，**`errs = 0`**，总校验载荷 **`67,108,864 B`（3.538 s）**，单向有效吞吐 **`151.75 Mbps`**、双向线速载荷 **`303.50 Mbps`**；
  - 资源与稳定性：`sh1` 进程 `BEFORE fd_count=10, VmRSS=1376 kB, VmHWM=1376 kB` → 压测后静置 2 s `AFTER fd_count=10, VmRSS=1392 kB, VmHWM=6024 kB`（峰值内存仅 ~6 MiB，**FD 与内存零泄漏**）。

---

## 5. 物理硬件环境就绪后的最小验收执行清单

所有原始 stdout/stderr 与 JSON 日志统一归档至 `docs/benchmarks/raw/`（按 `g2-<item>-<host>-<YYYYMMDD-HHMMSS>.{log,json}` 命名，严禁覆盖旧文件）。

### 5.1 S2-2 跨物理链路复验（两台物理机 / 独立跨机真实链路）
- **前置条件**：两台机器通过真实物理网卡直连或经独立整形节点互联（关闭 GRO/GSO/TSO，记录网卡型号/驱动/内核/MTU/实际协商速率），锁定 Rust 1.95.0 与 `Cargo.lock`。
- **执行项**：顺序完成 0% 校准（Raw/Split × CUBIC/BBR，四臂均需 `≥85 Mbps`、Echo RTT `75–90 ms`、双向 `tc_drop=0` 且双侧包/字节守恒）→ 通过后再执行 ≥2 组随机种子的 15% 随机丢包、25% 随机丢包与 Gilbert-Elliott 突发丢包。
- **通过门槛**：15% 下 Split BBR `≥40 Mbps` 且 Split > Raw；25% 与突发丢包下 Split BBR `≥20 Mbps` 且 Split > Raw；全部双侧守恒、无超时、无未解释丢包。

### 5.2 S2-3A 单跳中继硬件性能门禁（8 核、10 GbE 实机链路）
- **前置条件**：独立 8 核被测中继主机 + 独立发包/收包主机，10 GbE 物理网卡直连或无拥塞交换机互联；记录 CPU 型号、核数、NIC/驱动、队列数与绑核方案。
- **执行项**：先以 `cargo +1.95.0 test --locked --release -p ara-relay --test s2_3a` 验证回环基线与驻留内存表（`TABLE` 对照 83.92 MiB），再在 10 GbE 真实 UDP 链路上以生产 `ara-relay` 路径跑 1200 B 大包吞吐与小包 PPS，并同步采集同窗口进程 CPU / MAC 占比（`perf` / `/proc/self/stat`）。
- **通过门槛**：1200 B 实测 `≥7 Gbps`，小包实测 `≥1,000,000 PPS`，同次采样 MAC CPU 占比 `≤25%`；不以单线程内存微基准外推。

### 5.3 S2-3B 物理 WAN 混合流量与路径切换验收（跨主机真实公网/独立双路）
- **前置条件**：两台跨区域主机（如北京/杭州独立节点或物理双出口链路），先完成 `independent` 口径裁决；独立核对二进制版本、路径隔离、每路真实 RTT/丢包、共享瓶颈速率、时钟误差（不混用未经校准的双机单调时钟）与持续积压。
- **执行项**：按 `bench/mixed/scenarios.json` 对照组跑完 `normal`、`weak`（重点复验 `single` 臂收敛后的新增 P99 稳定性）、`independent`（按裁决口径）、`shared` 与同一试次内完成的 `step` 降速，并将配对原始 JSON 传入 `python -B bench/mixed/report.py` 离线复算。
- **通过门槛**：`normal` 新增 P99 `≤15 ms`、`weak` 新增 P99 `≤30 ms`；`file_only / file_reference ≥90%`；`independent` 有效丢包 `≤1%` 且按裁决口径达标；`shared` 观测到显式熔断抑制；`step` 发送端 `bulk_response_ns ≤1 s`。

### 5.4 S2-4 Windows 本机可测子项 & 跨物理 1 GbE 硬件门禁（严格分层）
- **第一层（Windows 本机管理员可测，非物理吞吐门禁）**：
  1. 在 Windows PowerShell 5.1 运行 `cargo +1.95.0 test --locked --target-dir target/gemini -p ara-platform -- --nocapture` 与 `cargo +1.95.0 run --locked --target-dir target/gemini -p ara-platform --example tun_fixture`，归档至 `docs/benchmarks/raw/g2-s24-win-unit-<ts>.log`（验证 `native_eof_retires_the_generation_but_batch_exhaustion_does_not` 与 Mock 320,000 包基准）。
  2. 在管理员权限终端放置官方签名 `wintun.dll` 后，推进受控 Wintun 适配器创建、实包回环、主动 `interrupt()` 中断、设备拆除后 `UnexpectedEof` 与清理核验（仅证明驱动生命周期与 EOF 语义，**不计入 1 GbE 吞吐或 CPU 门禁**）。
- **第二层（跨物理 1 GbE 双机硬件门禁）**：
  1. 两台独立物理机通过协商为 1 Gb/s 的专用物理链路直连，记录双方硬件/系统/内核/网卡/驱动/MTU/队列数/offload 实际状态。
  2. 由独立实验驱动对带序号大包（如 1400 B）做双向发送与内容校验，仅计完整往返且校验通过的唯一有效载荷（不将收发各加一次），同步采集同窗口用户态+内核态进程 CPU，并与等吞吐绑定基线对照。
  3. **通过门槛**：大包往返吞吐 `≥850 Mbps`；同等吞吐下 `tun-rs` 相对绑定基线 CPU 增幅 `≤15%` 且无不可靠中断/EOF 恢复失败（缺任一对照不可推定通过）。

---

## 6. 关键避坑记录
1. **`wire.rs` pacing 阈值**：`RawDelayBackpressure::pace` 最小休眠阈值必须保持 `50 us`；改为 `1 ms` 会在 `veth.rs` 单线程 Tokio runtime 下引发 56–71 个 qdisc 突发丢包。
2. **`bdp.rs` 无损/有损分流**：`DelayWindow` 必须依据实时 `lost_packets > 0` 切换 `target_q` 与 `cwnd_ceiling`。
3. **release 二进制选取**：`target/gemini/native-linux/release/deps/` 会残留多个 `s2_2_c5-*` / `s2_3a_mixed-*` 文件，须用 `ls -t ... | grep -v '\.d$' | head -n 1` 选中最新产物。
4. **`weak.rs` 丢包档位注册**：`veth.rs` 新增 `loss_arm!(..., pct)` 须同步在 `weak.rs` 的 `floor(pct)` 注册，否则触发 `unregistered screen` panic。
5. **S2-3B 测试二进制归属与 Cargo 缓存**：`bench/relay/mixed.rs` 由 `-p ara-core --test s2_3a_mixed` 编译（非 `ara-relayd`）；Root WSL2 缓存缺包时去 `--offline` 但必留 `--locked`。
6. **S2-3B `independent` 不可靠改代码通过**：45 ms 对称 Relay 单向 22.5 ms 物理大于 20 ms 截止，切勿空转或私自放宽门槛。
7. **S2-4 严禁混淆回环与跨物理 1 GbE**：Windows `tun_fixture` 或单机 Wintun/KVM 回环仅验证生命周期与正确性，不能计入 ≥850 Mbps 或等吞吐 CPU 门禁。
8. **跨机 `wan.rs` 握手屏障与 PowerShell 5.1 → WSL2 传参**：`wan.rs` 客户端若仅用 `sleep(300ms)` 会在服务端绑定 UDP 端口前丢失 3 个 Initial 包（踢出 CUBIC 慢启动），须以 `WAN_S22_LISTENING` + 就绪文件同步；PowerShell 5.1 调用 `wsl` 构建时严禁用 `sh -c "..."`（易拆参静默跳过）或管道喂 `sh -s`（会追加 `\r\n`），须落盘纯 LF 无 BOM 脚本执行并校验产物时间戳。

---

## 7. 下一会话交付约定
下一会话在完成本阶段工作、准备切换会话或交付前，**必须同步更新本文件（`docs/benchmarks/reports/gate-2-handoff.md`）**，记录：
1. 新增实测数据、原始日志文件名与验证命令；
2. 已关闭的待办项与仍剩余的软件/硬件门禁；
3. 新发现的根因或避坑记录；
4. 更新 `WORKPLAN-CHECKLIST.md` 与对应 `docs/benchmarks/reports/*.md`，并输出可供再下一会话无缝接力的交付提示词。
