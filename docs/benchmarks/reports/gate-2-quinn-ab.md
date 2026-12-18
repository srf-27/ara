# Gate 2：Quinn BBR 候选隔离 A/B

**不采用候选。** 同一真实私有 veth 的单次 0% Split BBR 对照中，候选令前向 qdisc 丢包从 112,780 降到 14,951（约少 86.7%），但有效窗吞吐从 85.075656 降到 76.006254 Mbps（约少 10.7%）。基线因实际丢包不合格；候选不但仍丢包，也低于 85 Mbps。未运行有损臂，不改变 Gate 2 的 0/4 结论。

## 原始对照

| 单臂 | Echo RTT | 有效窗验证 B / ns | Mbps | 最终验证 B | 前向 UDP offered / TC 丢 / 对端实收 | 用户 / 内核 CPU 秒 | 峰值 RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 锁版基线 | 80.171341 ms | 159,527,547 / 15,001,005,382 | 85.075656 | 260,849,664 | 325,963 / 112,780 / 213,183 | 4.56 / 2.10 | 17,804 KiB |
| 候选 | 80.297877 ms | 142,521,121 / 15,000,988,930 | 76.006254 | 240,402,432 | 208,482 / 14,951 / 193,531 | 3.78 / 1.88 | 20,344 KiB |

由原始 tick 100/250 独立重算字节与时长；前向两臂 offered 都等于 TC 发出加 TC 丢，对端实收等于发出，配置相同。反向分别 108,859 / 97,012 个 UDP 包全部对账、无丢包，四个最终队列积压为 0。两臂都在原 45 秒预算内完成，具有双向 FIN、逐字节核验、相同 RTT/时窗/路由判据；两个 Split 代理释放，主动发端 Linux TCP 仍有 TIME_WAIT（不是内核 TCB 已清）。CPU 为各数据进程单次观察，不是正式 CPU 门槛。

基线→候选固定顺序各执行一次，没有随机化顺序或重复试验。同一实际私有 veth 两个命名空间，分别新建 seed 36053030 / 36053031 的 qdisc（40+40 ms、100 Mbps、配置 0% 丢失，limit=1000 不变），每臂独立干净 Echo 与精确 4 MiB 的两个新建 UDP 数据面 socket，原 10 秒热身、15 秒观测、45 秒总时限和 85 Mbps/0 实际丢包不变。数据面降权；宿主链路及路由前后 SHA-256 均为 `aaef5b39f5a219ea0c4f43393197242a835841bd85cb457de710d7e98c20d44c`，匿名拓扑已回收。本次不能宣称跨主机物理、统计显著、已达到任一生产/完整门禁。

## 构建隔离与产物

测量时本地归档的 Ara 提交 `5b77cab340d8c27d711575366981a392b302e303601c151964266d80fb4f4c17`（归档 SHA-256 `07a25920cf0441144453e972f86924c94e1a7fabe5e67e8986771896f8d829ee`）。同一冻结源码、同一路径的单份锁版 `quinn-proto 0.11.19` 先构建基线，再仅替换 [Quinn #3102](https://github.com/quinn-rs/quinn/pull/3102) 的候选提交 `5b3c6213fcb79441e1e74cfd120db14c6d841e47` 中的 `bw_estimation.rs` 与 `mod.rs`，编译候选。构建在新建断网网络/挂载命名空间，原 Cargo registry 只读，独立 CARGO_HOME/target，Rust 1.95.0 release（opt-level=3）。独立锁 SHA-256 `90773a8eaa394d555e229f63e9bea620079fc7170b47df29b7bea475802eab01`，与主锁的语义差只有该包指向隔离路径（同版本、其他依赖均一致）。

对照两份编译 JSON，169 个 package/target/profile/features 元组完全相同，两个变体的 `quinn_proto` 和 `s2_2_c5` 都真实重新编译而非 fresh cache。构建前后 Ara 文件哈希一致；完整 `quinn-proto` 文件哈希只差上述两文件：

| 输入 | 基线 SHA-256 | 候选 SHA-256 |
| --- | --- | --- |
| `bw_estimation.rs` | `02eed27edb40e4c12f992f7f683fac238ced0dd153ecb87fdd689654bfb36eb7` | `df05bf96b1b05a18a652252c7187800433f8109ba2f7079f1ff9d758806aecae` |
| `mod.rs` | `60cf8196e8c17b1ef5228128615c0d0df31cd76cafa47c3c9198ee4b5d0fa9fd` | `6c123f2b5127402ee99f9d4b3f3b29659f0cf81f0ed7572d6552e52c46b73ddc` |
| release ELF | `a3d9c0baf0e26e52e113e125779f3840f8d0b84d955d0cbaaebaf0fe88416396` | `6cb19f3dc4cf5039b9da1f5f34b48a0e1a24f1eba595c0cc2e12bf540e872c91` |

完整构建资料与两次独立 ELF 在本机 `target/codex/c5-quinn-3102-y4f99hbw/ab/artifacts/`，只读验证或按其兄弟 `run_ab.py` 中的固定同拓扑方式复跑；不能用新仪器/二进制混合旧基线。实际原始日志位于 `docs/benchmarks/raw/`：

- `g2-veth-isolated-ab-20261218-101338-baseline.log` SHA-256 `827ab41ee889e788cee09ea671a2b420203a7576999e16d80100bbabe4d1a904`。
- `g2-veth-isolated-ab-20261218-101338-candidate.log` SHA-256 `277bc1a92fda1bd829f4557ba03e98910d7ea10500a3b54317be83f5d1e197c7`。

此前确定性离线估算器测试仍成立，但此次原生结果不足以在生产依赖中采用候选。该实验未替换项目锁定的 Quinn 依赖。
