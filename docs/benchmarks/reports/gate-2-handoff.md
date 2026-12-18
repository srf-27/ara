# Gate 2 阶段交付文档（交接基线）

**交接时间**：2026-12-18 21:35 (UTC+8)  
**仓库路径**：Windows `D:\repo-REPO\ara` / WSL2 `/mnt/d/repo-REPO/ara`  
**当前总状态**：**Gate 2 整体未通过**（S2-2 原生 veth 0% 四臂校准已达 **4/4 PASS** 且单种子 15%/25% Split BBR 均已超额达标；多随机种子/突发丢包、S2-3B 混合流量收敛及物理硬件门禁 S2-3A/S2-3B/S2-4 仍待推进）。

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

## 2. 本轮已完成工作与实测证据（`20261218-212135`）

### 2.1 代码与文档改动
- `bench/proxy/c5_lab/bdp.rs`：
  - 将 `veth_zero` 泛化为 `veth_arm(..., pct: u64, ...)` 支持 0%/15%/25%。
  - `DelayWindow::update(cwnd, rtt_us, lost_packets)` 实现无硬编码自适应 $\Delta\text{RTT}$ 背压：无丢包路径（`lost_packets == 0`）严格采用 `target_q = (min_rtt/8).clamp(4_000, 12_000)` 与 `cwnd + 4*CHUNK`；观测到真实丢包（`lost_packets > 0`）自动放宽为 `target_q = (min_rtt/3).clamp(18_000, 32_000)` 与 `3*cwnd + 4*CHUNK`（封顶 `4 MiB`），消除 5 ms 抖动误判与高丢包下 25 秒 `send_window` 流控饥饿。
- `bench/proxy/c5_lab/wire.rs`：
  - `RawDelayBackpressure` 启用 `50 us` 最小 pacing sleep 阈值、`1.25` 低排队回升与 `1.015` 缓冲区探测（无硬编码带宽/BDP）。
- `bench/proxy/c5_lab/veth.rs`：
  - 正式 0% 四臂（`zero_{raw,split}_{cubic,bbr}`）启用 `adaptive: true`；新增 `loss15_{raw,split}_{cubic,bbr}` 与 `loss25_{raw,split}_{cubic,bbr}`。
- `bench/proxy/c5_lab/kernel_veth.py` & `bench/harness/test_c5_seeded.py`：
  - 支持 `loss15_*`（`loss-15-80ms-100m`）与 `loss25_*`（`loss-25-80ms-100m`）；`reconcile_zero` 对 0% 强制双向 0 丢包，对有损臂强制包/字节守恒且**反向必须 0 丢包**，输出 `C5_VETH_LOSS_MEASURED`；补齐单测。
- `docs/benchmarks/reports/gate-2-veth.md` & `WORKPLAN-CHECKLIST.md`：已同步最新实测数据与验收边界。

### 2.2 最新全量 12 臂原生 veth 实测结果（`20261218-212135`）
- **0% 校准（4/4 PASS，双向 `tc_drop=0`、`conserved=true`）**：
  - `zero_raw_cubic`：**85.501247 Mbps**（268,546 / 0 / 268,546）
  - `zero_split_cubic`：**92.745993 Mbps**（283,747 / 0 / 283,747）
  - `zero_raw_bbr`：**85.656106 Mbps**（283,956 / 0 / 283,956）
  - `zero_split_bbr`：**92.821269 Mbps**（285,354 / 0 / 285,354）
- **15% 有损矩阵（种子 `36053030`，40 ms ± 5 ms 正态抖动，100 Mbps，`limit=1000`，反向 0 丢包）**：
  - `loss15_raw_cubic`：0.105017 Mbps vs `loss15_split_cubic`：0.313158 Mbps（Split > Raw 3.0×）
  - `loss15_raw_bbr`：0.155778 Mbps vs `loss15_split_bbr`：**54.974646 Mbps**（**≥40 Mbps 达标**，Split > Raw **353×**）
- **25% 有损矩阵（种子 `36053030`，40 ms ± 5 ms 正态抖动，100 Mbps，`limit=1000`，反向 0 丢包）**：
  - `loss25_raw_cubic`：0.053675 Mbps vs `loss25_split_cubic`：0.168496 Mbps（排空超 45 s arm deadline）
  - `loss25_raw_bbr`：0.071176 Mbps vs `loss25_split_bbr`：**45.378588 Mbps**（**≥20 Mbps 达标**，Split > Raw **638×**）
- **静态/单测/安全复审**：`cargo +1.95.0 fmt --all -- --check` 通过、`clippy -D warnings` 通过、`s2_2_c5` 65 passed / 0 failed、`bench/harness` 41 tests OK、权限/命名空间/算术安全复审通过。

---

## 3. 待办事项与 Gate 2 剩余验收清单

### A. 优先项：可在本机（Windows / WSL2）直接推进
1. **确认当前工作区提交与 CI 全绿**：先检查 `git status`，确保本轮改动（含本交付文档）已提交推送并通过 GitHub Actions 全部三项检查。
2. **S2-2 多随机种子与突发丢包（Gilbert-Elliott）原生 veth 扩展验收**：
   - 在 `kernel_veth.py` / `veth.rs` 扩展多随机种子（如 `36053031`、`36053032` 等）与突发丢包 profile（保持 0% 4/4 前置门禁与双侧守恒、反向 0 丢包校验）。
   - 验证 Split BBR 在多种子与突发丢包下持续满足 15% ≥40 Mbps、25% ≥20 Mbps 且 Split > Raw，并将结果沉淀至 `docs/benchmarks/reports/gate-2-veth.md`。
3. **S2-3B 混合流量与延迟改善根因收敛（软件/隔离先行）**：
   - 阅读 `docs/benchmarks/reports/p2-mixed.md`、`docs/benchmarks/reports/s2-3b.md` 与 `bench/relay/`。
   - 定位并修复独立丢包副本臂 20 ms 截止未达改善仅 `17.86% / -33.80%`（门槛 70%）及弱网单连接 P99 增量 `59.512 ms`（门槛 ≤30 ms）的根因，在本地隔离环境下复跑验证后再交物理 WAN 验收。
4. **S2-4 Windows Wintun 与字面零字节 EOF 本机可测子项**：
   - 阅读 `docs/benchmarks/reports/p2-tun.md`，推进本机 Windows 侧 Wintun 驱动回环与字面零字节 EOF 验收（明确与跨物理 1 GbE ≥850 Mbps 及等吞吐 CPU 门禁区分）。

### B. 物理硬件门禁（需真实硬件环境，不可在 WSL2 模拟）
- **S2-2 跨物理链路复验**：真实网卡/跨主机下的 0% / 15% / 25% 复核。
- **S2-3A**：8 核、10 GbE 实测 ≥7 Gbps 且 ≥1,000,000 PPS。
- **S2-3B 物理 WAN**：真实跨主机公网混合流量与路径切换验收。
- **S2-4 跨物理 1 GbE**：跨物理 1 GbE ≥850 Mbps 与等吞吐 CPU 对比。

---

## 4. 关键避坑记录
1. **`wire.rs` pacing 阈值**：`RawDelayBackpressure::pace` 的最小休眠阈值必须保持 `50 us`；曾尝试改为 `1 ms`，在 `veth.rs` 单线程 Tokio runtime 下导致 10 包连续不让出调度器，引发 56–71 个 qdisc 突发丢包。
2. **`bdp.rs` 无损/有损分流**：`DelayWindow` 必须依据实时 `lost_packets > 0` 切换 `target_q` 与 `cwnd_ceiling`；无条件放宽 `target_q` 会使 `zero_split_cubic` 慢启动溢出 78 包，无条件收紧会使 15%/25% 5 ms 抖动下 `send_window` 阻塞 25 秒。
3. **release 二进制选取**：`target/gemini/native-linux/release/deps/` 会残留多个 `s2_2_c5-*` 文件，脚本必须使用 `ls -t target/gemini/native-linux/release/deps/s2_2_c5-* | grep -v '\.d$' | head -n 1` 选中最新产物。

---

## 5. 下一会话交付约定
下一会话在完成本阶段工作、准备切换会话或交付前，**必须同步更新本文件（`docs/benchmarks/reports/gate-2-handoff.md`）**，记录：
1. 新增实测数据、原始日志文件名与验证命令；
2. 已关闭的待办项与仍剩余的软件/硬件门禁；
3. 新发现的根因或避坑记录；
4. 更新 `WORKPLAN-CHECKLIST.md` 与对应 `docs/benchmarks/reports/*.md`，并输出可供再下一会话无缝接力的交付提示词。
