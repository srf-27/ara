# Gate 2 阶段交付文档（交接基线）

**交接时间**：2026-12-18 22:55 (UTC+8)  
**仓库路径**：Windows `D:\repo-REPO\ara` / WSL2 `/mnt/d/repo-REPO/ara`  
**当前基线提交**：`1e51672`（`1f12dc0` 远端 CI Run `50314625682` **3/3 PASS**；`1e51672` 已推送 `origin/main`，CI Run `50320162188`）  
**当前总状态**：**Gate 2 整体未通过**（S2-2 原生 veth 0% 四臂校准 **4/4 PASS**，多种子 15%/25% 随机丢包与 Gilbert-Elliott 突发丢包 Split BBR 均已超额达标；S2-3B WSL2 隔离 `normal`/`weak` 单连接新增 P99 已收敛至 `+0.178 ms` / `+7.444 ms` 达标；`1f12dc0` 远端 CI 全绿；S2-4 Windows 本机 `ara-platform` 单测 36+3 PASS 与 `tun_fixture` 320,000 包已实测归档；剩余 S2-3B `independent` 规格物理冲突裁决、S2-4 受控 Wintun 回环实测（缺 `wintun.dll`），以及全部物理硬件门禁 S2-2/S2-3A/S2-3B/S2-4）。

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
- **S2-4 Windows 本机实测归档与 Wintun 边界核验（零 `crates/` 改动）**：
  - Windows 本机实测已由用户在管理员 PowerShell 5.1 完成并归档至 `docs/benchmarks/raw/g2-s24-win-unit-20261218-225311.log`（忽略此前探针生成的 273 B 空壳日志 `g2-s24-win-unit-20261218-224802.log`）：
    - `cargo +1.95.0 test --locked --target-dir target/gemini -p ara-platform -- --nocapture`：`EXIT_CODE_TEST=0`，`src/lib.rs` **36 passed / 0 failed / 1 ignored**（`native_eof_retires_the_generation_but_batch_exhaustion_does_not`、`eof_does_not_turn_into_a_successful_empty_batch`、`r3_external_read_interrupt_fails_the_trial` 等全绿），`tests/platform.rs` **3 passed / 0 failed**。
    - `cargo +1.95.0 run --locked --target-dir target/gemini -p ara-platform --example tun_fixture`：`EXIT_CODE_FIXTURE=0`，`source=synthetic_mock physical_gate=NOT_RUN payload_bytes=1400 packets=320000 verified_bytes=448000000 wall_s=0.352444 mock_mbps=10168.980`。
  - Wintun 回环前置条件：递归检索确认仓库内仍**无 `wintun.dll`**（0 匹配），当前仅存在离线 `MockTunDevice` 夹具（`examples/tun_fixture.rs`）与 Linux 隔离生命周期测试（`tests/linux_tun_lifecycle.rs`），未编写 Windows 原生 Wintun 回环集成测试。

---

## 4. S2-3B `independent` 规格物理冲突裁决选项（待项目负责人拍板）

`bench/mixed/scenarios.json` 固定 `deadline_ns = 20_000_000`（20 ms），而 `independent`（及 `shared`）配置 `relay_rtt_ms = 45`，`bench/mixed/netns.py:45` 对称设置为单向 `22.5 ms`。任何经 Relay 抢救的副本物理上不可能早于 `22.5 ms` 到达（hz2/bj1 实测最早 `22.826 / 22.905 ms`，355/355 晚到）。**严禁私自放宽门槛或篡改统计口径**，供裁决的三个互斥选项如下：

1. **选项 A（推荐：调整场景物理延迟拓扑）**：保持 `20 ms` 截止与 `≥70%` 改善门槛不变，将 `independent`（及对照 `shared`）的对称 RTT 调整为 `direct_rtt_ms = 20` / `relay_rtt_ms = 30`（单向 10 ms / 15 ms，为 Relay 副本留出 5 ms 调度与抖动余量），重新执行隔离与跨机复测。
2. **选项 B（按场景显式配置截止）**：保持 `30 ms / 45 ms` RTT 拓扑不变，在 `scenarios.json` 与 `report.py` 中为 `independent` 场景单独声明合理截止（如 `30 ms` 或 `35 ms`），确保高于 22.5 ms 单向延迟并保留余量，并在报告中显式标注场景级截止。
3. **选项 C（拆分物理可达性口径）**：保持 45 ms Relay 与 20 ms 截止均不变，将 `independent` 验收拆分为“有效丢包率 ≤1%（已 PASS）”与“按期交付改善 ≥70% 仅适用于 Relay 单向延迟 < 截止的物理路径”，并将 45 ms Relay 的截止未达显式记为物理不可达。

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
