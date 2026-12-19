# Gate 2 阶段交付文档（交接基线）

**交接时间**：2026-12-19 08:43 (UTC+8)  
**仓库路径**：Windows `D:\repo-REPO\ara` / WSL2 `/mnt/d/repo-REPO/ara`  
**当前基线提交**：`c76dbdd` 已推送 `origin/main` 且远端 CI Run `50415893232` **3/3 PASS**（本次阿里云 KVM `bj1`/`sh1` 10/10 复测归档随后续提交同步）  
**当前总状态**：**Gate 2 整体未通过（本机软件、WSL2 隔离、两台阿里云 Linux KVM 10/10 与 Windows Wintun 生命周期全部 PASS；仅剩跨主机物理 WAN 与专用物理硬件门禁）**——S2-2 原生 veth 0%/15%/25%/burst 全绿；S2-3B WSL2 与两台阿里云 KVM（`bj1`/`sh1`）全部 5 场景 **10/10 PASS**；S2-4 Windows 单测、`tun_fixture` 与受控 Wintun 2 代生命周期全绿；剩余跨主机物理 WAN（S2-3B / S2-2）与专用硬件门禁（S2-3A 8C/10GbE、S2-4 双机物理 1GbE）。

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

---

## 7. 下一会话交付约定
下一会话在完成本阶段工作、准备切换会话或交付前，**必须同步更新本文件（`docs/benchmarks/reports/gate-2-handoff.md`）**，记录：
1. 新增实测数据、原始日志文件名与验证命令；
2. 已关闭的待办项与仍剩余的软件/硬件门禁；
3. 新发现的根因或避坑记录；
4. 更新 `WORKPLAN-CHECKLIST.md` 与对应 `docs/benchmarks/reports/*.md`，并输出可供再下一会话无缝接力的交付提示词。
