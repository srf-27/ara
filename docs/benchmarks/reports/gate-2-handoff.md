# Gate 2 阶段交付文档（交接基线）

**交接时间**：2026-12-18 22:15 (UTC+8)  
**仓库路径**：Windows `D:\repo-REPO\ara` / WSL2 `/mnt/d/repo-REPO/ara`  
**当前总状态**：**Gate 2 整体未通过**（S2-2 原生 veth 0% 四臂校准 **4/4 PASS**，多种子 15%/25% 随机丢包与 Gilbert-Elliott 突发丢包 Split BBR 均已超额达标；S2-3B WSL2 隔离 `normal`/`weak` 单连接新增 P99 已收敛至 `+0.178 ms` / `+7.444 ms` 达标；剩余 S2-3B `independent` 规格物理冲突裁决、S2-4 Windows 管理员 Wintun 回环实测，以及全部物理硬件门禁 S2-2/S2-3A/S2-3B/S2-4）。

---

## 1. 环境与硬性约束（新会话必须遵守）

- **工具链与锁定依赖**：Rust `1.95.0`（Root WSL2 执行前须 `export PATH="/root/.cargo/bin:$PATH"`，编译目录固定 `target/gemini/native-linux`）；锁定 `quinn 0.11.12`、`quinn-proto 0.11.19`、`quinn-udp 0.5.16`。**严禁**升级或引入 `quinn-udp 0.6`、`aws-lc-rs`、`iroh`。
- **禁止放宽门槛与污染生产代码**：未经明确授权不得改动 `crates/` 生产代码、`Cargo.lock` 与任何 Gate 2 门槛（`limit=1000`、0% ≥85 Mbps 且双向 0 丢包、45 s arm deadline、15 s 暖窗、75–90 ms echo RTT、15% ≥40 Mbps & Split > Raw、25% ≥20 Mbps & Split > Raw）。
- **操作规范**：
  - 交互式 bash 命令**严禁使用 `set -e`**（失败会直接关闭用户终端）。
  - `git add` **必须显式指定文件路径**，严禁 `git add .` 或 `git reset --hard`。
  - 原始日志保留在 `docs/benchmarks/raw/`（已 gitignore），不得覆盖历史日志；所有 `C5_VETH_*` 输出保持 `gate=NOT_EVALUATED`。
  - 物理硬件门禁（8 核 10 GbE、物理 WAN、跨物理 1 GbE）不得在 WSL2 中伪造。
  - 全程中文回复，每次仓库回复末尾保留 1–2 行 `未检查项` 与 `风险提示`。

---

## 2. 上一轮基线实测证据（`20261218-212135`，已合入 `main`）

- `bench/proxy/c5_lab/bdp.rs` / `wire.rs` / `veth.rs` / `kernel_veth.py` 完成了无硬编码自适应 $\Delta\text{RTT}$ 背压与全量 12 臂原生 veth 实测（0% 4/4 PASS；种子 `36053030` 下 `loss15_split_bbr` **54.974646 Mbps** / 353×、`loss25_split_bbr` **45.378588 Mbps** / 638×）。

---

## 3. 本轮已完成改动与新增实测证据（`20261218-214653` / `20261218-220727`，待提交推送）

### 3.1 最小改动清单（仅限 `bench/` 与报告文档，零 `crates/` 及 `Cargo.lock` 改动）
1. **S2-2 多种子与 Gilbert-Elliott 突发丢包扩展**：
   - `bench/proxy/c5_lab/kernel_veth.py`：新增 `DEFAULT_SEED = 36053030`、`LOSS_PREFIXES = ("loss15_", "loss25_", "burst20_")`、`parse_seed` / `parse_cli`（严格校验 `--seed <u64>` 为 ASCII 十进制且 `0 < seed < 2^64 - 1`，拒绝重复/非法参数）；新增 `burst20_{raw,split}_{cubic,bbr}` 映射至 `profiles.json` 已有的 `burst-gemodel-20`（40 ms ± 10 ms、100 Mbps、`p=5%/r=20%/1-h=70%/1-k=0.1%`），保持反向 0 丢包与双侧守恒强校验，并在 `C5_VETH_PHASE` / `C5_VETH_LOSS_MEASURED` / `C5_VETH_ZERO_CALIBRATION` 中记录 `seed={seed}`（保持 `gate=NOT_EVALUATED`）。
   - `bench/proxy/c5_lab/veth.rs`：注册 `burst20_{raw,split}_{cubic,bbr}` 四个 `loss_arm!` 原生测试臂。
   - `bench/proxy/c5_lab/weak.rs`：在 `weak::floor(pct)` 中补齐 `20 => 20_000_000`，消除 `burst20_*` 触发 `unregistered screen` panic。
   - `bench/harness/test_c5_seeded.py`：补齐 `burst-gemodel-20` 方向性校验、`burst20_split_bbr` 守恒对账及 `--seed` 边界拒绝单测。
2. **S2-3B `single` 臂弱网 P99 排队收敛**：
   - `bench/relay/live.rs`：定位 `bj1/weak` 单连接新增 P99 `+59.512 ms`（超 30 ms 门槛）根因为 `single` 臂共享 `qd` 连接时 `send_window` 上限高达 `1_000_000` B，在 15% 丢包下 P3 重传/队列占满共享 BBR 管道。仅针对 `arm == "single"` 将 `send_window` 收紧至 `(0.25 * bdp).clamp(32_768, 131_072)`，并在检测到 `lost_packets` 增长或 `queue > 5 ms`（回落 `2 ms`）时立即退避、`queue > 15 ms` 或活跃丢包时进入 `drain`；`dual` / `duplicate` / `step` / `file_only` / `file_reference` 逻辑完全保持不变。
3. **文档同步**：`docs/benchmarks/reports/gate-2-veth.md`、`docs/benchmarks/reports/p2-mixed.md`、`WORKPLAN-CHECKLIST.md` 与本文档已同步回填全部实测数据与原始日志 SHA-256。

### 3.2 新增实测数据（全部原始日志归档于 `docs/benchmarks/raw/`，未覆盖旧文件）
- **S2-2 原生 veth 0% 校准复验（`20261218-214653`，4/4 PASS，双向 `tc_drop=0`、`conserved=true`）**：
  - `zero_raw_cubic`：`85.930206 Mbps`（Echo `80.335 ms`，`271,901 / 0 / 271,901`，SHA-256 `8fbfb20be3e0a568`）
  - `zero_split_cubic`：`92.632292 Mbps`（Echo `80.278 ms`，`279,213 / 0 / 279,213`，SHA-256 `44d03c2f351b8fcf`）
  - `zero_raw_bbr`：`85.404431 Mbps`（Echo `80.419 ms`，`283,453 / 0 / 283,453`，SHA-256 `50cf126e15dc9d52`）
  - `zero_split_bbr`：`92.772313 Mbps`（Echo `80.291 ms`，`286,165 / 0 / 286,165`，SHA-256 `d6d6292e4b28327f`）
- **S2-2 多种子 15% & 25% 随机丢包（`20261218-214653`，全部 `conserved=true`、反向 `tc_drop=0`）**：
  - `loss15` 种子 `36053031`：Raw BBR `0.193110 Mbps`（`675ae474dde9cb5f`）vs Split BBR **`56.072579 Mbps`**（`d0e026eea26e0d8d`，290×，正向 `200,730 / 55,758 / 144,972`）— **≥40 Mbps PASS**
  - `loss15` 种子 `36053032`：Raw BBR `0.206520 Mbps`（`314a3c3bdb4f7d06`）vs Split BBR **`57.021526 Mbps`**（`90e2c693a4c4d96c`，276×，正向 `196,660 / 52,166 / 144,494`）— **≥40 Mbps PASS**
  - `loss25` 种子 `36053031`：Raw BBR `0.123688 Mbps`（`6a9674ca33060217`）vs Split BBR **`44.186048 Mbps`**（`643c788a31fd7a75`，357×，正向 `163,465 / 49,668 / 113,797`）— **≥20 Mbps PASS**
  - `loss25` 种子 `36053032`：Raw BBR `0.107933 Mbps`（`96d0457cfc1e9dc7`）vs Split BBR **`39.704850 Mbps`**（`590126d460dcf54c`，368×，正向 `162,389 / 51,362 / 111,027`）— **≥20 Mbps PASS**
- **S2-2 Gilbert-Elliott 突发丢包（`burst-gemodel-20`，`20261218-220727`，全部 `conserved=true`、反向 `tc_drop=0`）**：
  - `burst20` 种子 `36053030`：Raw BBR `0.417140 Mbps`（`719fc21170a48acc`，正向 `1,576 / 158 / 1,418`）vs Split BBR **`45.385184 Mbps`**（`cf84c212f54202ba`，109×，正向 `159,476 / 42,714 / 116,762`）— **≥20 Mbps PASS**
  - `burst20` 种子 `36053031`：Raw BBR `0.236287 Mbps`（`f30330f6ff42426b`，正向 `1,310 / 197 / 1,113`）vs Split BBR **`43.101718 Mbps`**（`07e5be9ddd9cf68e`，182×，正向 `143,324 / 34,505 / 108,819`）— **≥20 Mbps PASS**
- **S2-3B WSL2 隔离混合流量验收（`20261218-220727`）**：
  - `docs/benchmarks/raw/g2-wsl-normal-20261218-220727.json`（SHA-256 `74a24d062d015665`）：`game_only` `6.497/7.194/7.657 ms`；`single` `6.554/7.413/7.835 ms`，新增 P99 **`+0.178 ms`**（≤15 ms PASS）；`dual` `6.479/7.051/7.178 ms`，新增 P99 **`-0.479 ms`**（PASS）；`file_only/file_reference` `93.924 / 94.317 Mbps` = **`99.58%`**（≥90% PASS）。
  - `docs/benchmarks/raw/g2-wsl-weak-20261218-220727.json`（SHA-256 `02f20ad772024fe4`）：`game_only` `42.077/50.754/54.720 ms`；`single` `42.891/54.582/62.164 ms`，新增 P99 **`+7.444 ms`**（≤30 ms PASS，较此前 `bj1/weak` 的 `+59.512 ms` 显著收敛）；`dual` `45.950/53.232/55.598 ms`，新增 P99 **`+0.879 ms`**（PASS）；`file_only/file_reference` `32.604 / 32.211 Mbps` = **`101.22%`**（≥90% PASS）。
- **S2-3B `independent` 20 ms 截止改善的规格冲突结论**：
  - `bench/mixed/scenarios.json` 固定 `deadline_ns = 20_000_000`（20 ms），而 `independent` 配置 `relay_rtt_ms = 45`（`netns.py` 对称单向 `22.5 ms`）。任何经 Relay 抢救的副本物理上不可能早于 22.5 ms 到达（hz2/bj1 实测最早 `22.826 ms / 22.905 ms`，355/355 晚到）。在严守“不得放宽门槛或篡改 netem 延迟”前提下，属规格物理冲突，须明确口径裁决，严禁改脚本伪造通过。
- **静态检查、单测与安全复审结论**：
  - Root WSL2 已通过 `cargo +1.95.0 fmt --all -- --check`、`clippy --locked -p ara-proxy --test s2_2_c5 -- -D warnings`、`clippy --locked -p ara-core --test s2_3a_mixed -- -D warnings`；Windows Python 单测 `bench/harness/test_c5_*.py` **26/26 OK**、`bench/mixed/test_*.py` **15/15 OK**。
  - 安全复审通过：零 `crates/` 生产代码改动、零 `Cargo.lock`/依赖变动；`parse_seed` 严格限制 ASCII 十进制与 `0 < seed < 2^64 - 1`，无命令注入或权限扩张；`C5_VETH_*` 保持 `gate=NOT_EVALUATED`。

---

## 4. 待办事项与 Gate 2 剩余验收清单

### A. 优先项：可在本机（Windows / WSL2）直接推进
1. **提交并推送本轮 9 个已验证文件，核验远端 CI 全绿**。
2. **S2-3B `independent` 规格物理冲突口径裁决**：明确 22.5 ms 单向 Relay 延迟 vs 20 ms 游戏截止的正式验收口径（如调整 `independent` 场景配置或明确区分场景截止，须经项目负责人批准）。
3. **S2-4 Windows Wintun 与字面零字节 EOF 本机可测子项**：
   - `crates/ara-platform/src/lib.rs:575` 已有 `native_eof_retires_the_generation_but_batch_exhaustion_does_not` 覆盖 `received_packet(Ok(0), ...)`。
   - 待在具备管理员权限与 `wintun.dll` 的 Windows 本机运行 `cargo +1.95.0 test --locked -p ara-platform`，并推进受控 Wintun 回环/拆除集成验收（严格独立于跨物理 1 GbE ≥850 Mbps 及等吞吐 CPU 门禁）。

### B. 物理硬件门禁（需真实硬件环境，不可在 WSL2 模拟）
- **S2-2 跨物理链路复验**：真实网卡/跨主机下的 0% / 15% / 25% / 突发丢包复核。
- **S2-3A**：8 核、10 GbE 实测 ≥7 Gbps 且 ≥1,000,000 PPS。
- **S2-3B 物理 WAN**：真实跨主机公网混合流量（复验 `single` 臂 `+7.444 ms` 收敛效果在公网/弱网环境下的稳定性）与路径切换验收。
- **S2-4 跨物理 1 GbE**：跨物理 1 GbE ≥850 Mbps 与等吞吐 CPU 对比。

---

## 5. 关键避坑记录
1. **`wire.rs` pacing 阈值**：`RawDelayBackpressure::pace` 的最小休眠阈值必须保持 `50 us`；曾尝试改为 `1 ms`，在 `veth.rs` 单线程 Tokio runtime 下导致 10 包连续不让出调度器，引发 56–71 个 qdisc 突发丢包。
2. **`bdp.rs` 无损/有损分流**：`DelayWindow` 必须依据实时 `lost_packets > 0` 切换 `target_q` 与 `cwnd_ceiling`；无条件放宽 `target_q` 会使 `zero_split_cubic` 慢启动溢出 78 包，无条件收紧会使 15%/25% 5 ms 抖动下 `send_window` 阻塞 25 秒。
3. **release 二进制选取**：`target/gemini/native-linux/release/deps/` 会残留多个 `s2_2_c5-*` / `s2_3a_mixed-*` 文件，脚本必须使用 `ls -t ... | grep -v '\.d$' | head -n 1` 选中最新产物。
4. **`weak.rs` 丢包档位注册**：`bench/proxy/c5_lab/veth.rs` 中新增 `loss_arm!(..., pct)` 时，必须在 `bench/proxy/c5_lab/weak.rs` 的 `floor(pct)` 中同步注册对应 `pct`（如 `20 => 20_000_000`），否则运行时直接 panic `unregistered screen`。
5. **S2-3B 测试二进制归属与 Cargo 缓存**：`bench/relay/mixed.rs` 由 `-p ara-core --test s2_3a_mixed` 编译（非 `ara-relayd`）；Root WSL2 首次编译 `ara-core` 若 `/root/.cargo` 缓存缺少个别已锁 crate（如 `anstream v1.0.1`），需去掉 `--offline` 但必须保留 `--locked`。
6. **S2-3B `independent` 不可靠改代码通过**：`scenarios.json` 中 Relay RTT 45 ms 对应对称单向 22.5 ms，已物理超过 20 ms 截止；任何仅改业务代码的尝试都无法使 22.5 ms 路径满足 20 ms 截止，切勿反复空转或私自放宽门槛。

---

## 6. 下一会话交付约定
下一会话在完成本阶段工作、准备切换会话或交付前，**必须同步更新本文件（`docs/benchmarks/reports/gate-2-handoff.md`）**，记录：
1. 新增实测数据、原始日志文件名与验证命令；
2. 已关闭的待办项与仍剩余的软件/硬件门禁；
3. 新发现的根因或避坑记录；
4. 更新 `WORKPLAN-CHECKLIST.md` 与对应 `docs/benchmarks/reports/*.md`，并输出可供再下一会话无缝接力的交付提示词。
