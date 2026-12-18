# Gate 2：Raw / Split 弱网补测

**未通过。** 15% 和 25% 的 24 项比较没有一项两臂都有效。6 个有效的 Split BBR 高丢包样本达到绝对门槛，但不能证明比 Raw 快；另 2 个 Split BBR 样本超时。

## 来源与判定

- Windows release，`s2_2_c5::c5_lab::bdp::weak::buffered_screen`，日志标签 `C5_WEAK_BDP_RXBUF`。测量时使用未提交的工作区源码。矩阵代码和报告随后在 `00648e3` 一并合入，原始结果不代表该提交的复跑。台架使用实际 Quinn、双向认证和 smoltcp，数据经同机 UDP 回环，未经过原生 TUN、独立主机或系统 netem。日志结尾为 `all_pass=false native=BLOCKED`。后续原生校准见[双 veth 报告](gate-2-veth.md)。
- [注入源码](../../../bench/transport/loss_link.rs)按方向模拟 100 Mbps 和单程 40 ms，以 `(seed, direction, index / group)` 散列决定丢包。`group=1` 是逐数据报独立丢包模型，`group=4` 是固定四包一组的相关丢包，**不是 Gilbert–Elliott**。同方向 FIFO，无可控乱序注入；Gilbert–Elliott 和受控乱序本次均未运行。[系统 netem 的 Gilbert–Elliott 配置](../../../bench/harness/profiles.json)不是这份数据。
- [采样](../../../bench/proxy/c5_lab/bdp.rs)要求 RTT 75–90 ms、路由与账本核对、10 秒预热后至少 15 秒的有效窗口、完整采样与排空，总时限 45 秒。0% 四臂均须 ≥85 Mbps。按同一 `group / seed / loss_pct` 比较，[判定](../../../bench/proxy/c5_lab/weak.rs)要求 Split 在 15% 时 ≥40 Mbps、25% 时 ≥20 Mbps，且严格快于对应 Raw；5% 只要求更快。任一臂无效时配对记为 `INVALID`，不补零。

## 实测

0% 校准 4/4 通过（Mbps，Raw CUBIC / Split CUBIC / Raw BBR / Split BBR）：**92.314220 / 97.292372 / 92.321039 / 97.322950**。

下表数值均为有效热窗的 Mbps。比较列按「Raw CUBIC → Split BBR / Raw CUBIC → Split CUBIC / Raw BBR → Split BBR」排序；✓ 表示通过，— 表示无效。

| 丢包模型 | 种子 | 丢包率 | Raw CUBIC | Split CUBIC | Raw BBR | Split BBR | 三项比较 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| 独立 | 36053030 | 15% | TIMEOUT | 0.282398 | TIMEOUT | 58.535907 | — / — / — |
| 独立 | 36053030 | 25% | TIMEOUT | 0.112875 | TIMEOUT | 45.056608 | — / — / — |
| 独立 | 36053030 | 5% | 0.288952 | 0.567613 | TIMEOUT | 74.931279 | ✓ / ✓ / — |
| 独立 | 36053031 | 15% | TIMEOUT | 0.287323 | TIMEOUT | 55.149861 | — / — / — |
| 独立 | 36053031 | 25% | TIMEOUT | 0.146972 | TIMEOUT | 45.912248 | — / — / — |
| 独立 | 36053031 | 5% | 0.331891 | 0.688988 | TIMEOUT | 71.352585 | ✓ / ✓ / — |
| 四包组 | 36053030 | 15% | TIMEOUT | 0.175646 | TIMEOUT | TIMEOUT | — / — / — |
| 四包组 | 36053030 | 25% | TIMEOUT | INVALID_IO | TIMEOUT | TIMEOUT | — / — / — |
| 四包组 | 36053030 | 5% | INVALID_RTT | INVALID_RTT | TIMEOUT | 77.354035 | — / — / — |
| 四包组 | 36053031 | 15% | TIMEOUT | 0.419437 | TIMEOUT | 59.650547 | — / — / — |
| 四包组 | 36053031 | 25% | TIMEOUT | TIMEOUT | TIMEOUT | 47.974592 | — / — / — |
| 四包组 | 36053031 | 5% | 0.679121 | 1.386744 | TIMEOUT | 78.041043 | ✓ / ✓ / — |

弱网 48 行：22 有效，23 个 `TIMEOUT`，2 个 `INVALID_RTT`（91.6894 / 91.8101 ms，行 33 / 34），1 个 `INVALID_IO`（行 30：`ConnectionLost(TimedOut)`）。Raw BBR 12/12 均超时；有效的 6 个 15%/25% Split CUBIC 样本全部低于绝对门槛。36 项比较共 6 通过、30 无效；通过项均为 5%，没有一项 Raw BBR → Split BBR 比较有效。

## 复核原始输出

原始日志 `docs/benchmarks/raw/g2-matrix2.log` 保留在本地（未入库），SHA-256：`235e884bfd6839ffe223a5ee1231a098b2713b4a6d248bf5db61e1e5ba4f8937`。从仓库根目录只读提取：

```text
rg -n '^(BEGIN |END |pair=|prerequisite=|matrix_rows=|execution_error=)|screen=INVALID_RTT' docs/benchmarks/raw/g2-matrix2.log
```

对每个 `END` 的 `Ok(Warm { bytes, ns })`，可用同臂 `tick=250` 与 `tick=100` 的 `verified` 与 `t_ns` 差值核对。吞吐为 `bytes * 8000 / ns` Mbps；用 `Split.bytes * 8_000_000_000 >= floor_bps * Split.ns` 判绝对门槛，用 `Split.bytes * Raw.ns > Raw.bytes * Split.ns` 判相对增益，不以表内舍入值判定。Python 离线复算与 52 行、36 项比较一致。复算、单臂诊断和同机回环都不能替代原生端到端配对验收。
