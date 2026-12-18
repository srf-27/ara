# Gate 2：真实 veth/netem 低载通过，0% 校准未通过

**真实私有 veth 的 Raw 与 Split 低负荷链路通过。四臂 0% 吞吐校准为 0/4，有损矩阵没有运行。** 这不是 [较早双向软件注入](gate-2-linux-admission.md) 的重复，也不是物理链路验收。

## 路径边界

WSL2 Linux 6.6.87.2、i9-13900H，固定 Rust 1.95.0。两只外层 UDP socket 分别在一个只含私有 veth 和 lo 的命名空间，地址为 198.18.42.1/30、198.18.42.2/30，无默认路由。控制进程没有 veth，两端只有对彼此的固定路由；根权限只用于搭建/回收与精确预配。Rust 数据面无 capability、NoNewPrivs，验证 root 唯一签发的描述符束、内核 namespace cookie、inode、端口与角色。内层应用 TCP 各有独立真实 TUN；原 Raw DATAGRAM、Split Quinn stream、mTLS/SESSION_BIND、四元组、双 FIN 和逐字节核验不变。没有软件 hop；GRO/GSO/TSO 在 veth 上关闭，Quinn 也禁用发端 GSO。

低载烟测：普通 Linux UDP socket，分别走 Raw 与 Split，各正向 65,553 B / 反向 8,197 B，两向包数和 L2 字节精确对账。Raw 两向 93 / 73 个 UDP，Split 66 / 37，qdisc 丢包及最终积压均为 0。日志为 `g2-veth-smoke-20261218-094325-raw.log` 和 `g2-veth-smoke-20261218-094328-split.log`。这是完整性测试，不是 85 Mbps 验收。

## 0% 校准原始结果

每臂独立 clean QUIC RTT probe，再拆除并新建同一方向的 netem：源/目标分别 seed 36053030 / 36053031，40ms 单程、100 Mbps、无抖动/随机丢失配置，limit=1000。数据臂显式预配 4,194,304 B 接收容量（两个专用 veth socket）；普通主机没有这项准入保证。各臂内核应用端使用 CUBIC；表中算法指 Quinn 外层。

| 0% 臂 | 15 秒业务 Mbps | 最终核验 B | 前向 UDP 发 / qdisc 丢 / 对端实收 | 数据进程 user/sys 秒；峰值 RSS | 校准结果 |
| --- | ---: | ---: | ---: | ---: | --- |
| Raw CUBIC | 87.049784 | 268,165,120 | 264,785 / 82 / 264,703 | 5.76 / 2.87；13,600 KiB | 失败：实际丢包 |
| Split CUBIC | 94.241812 | 290,488,320 | 235,237 / 2,098 / 233,139 | 6.42 / 2.81；14,720 KiB | 失败：业务通过，外层实际丢包 |
| Raw BBR | 87.172368 | 269,041,664 | 305,794 / 70 / 305,724 | 5.69 / 3.00；13,920 KiB | 失败：实际丢包 |
| Split BBR | 80.809382 | 258,539,520 | 323,958 / 112,865 / 211,093 | 4.46 / 2.06；18,296 KiB | 失败：实际丢包且低于 85 Mbps |

各臂 RTT 80.135–80.406 ms，原时间窗均合格。前向发包均等于已转发加 qdisc 丢包，前向实收等于已转发；反向无丢包，逐向 L2 bytes 等于对端 UDP payload bytes 加每包 42 B，结束时无积压。Raw 的既有 `UNACCOUNTED` 业务输出不等于来源不明：缺失 DATAGRAM 可由这次的前向 qdisc 丢失解释。Split CUBIC 日志中的 `screen=VALID` 仅是业务层判定，不能抵消 qdisc 的硬失败。后续脚本分为 `body_screen` 和独立 `C5_VETH_LEDGER`，将守恒但 0% 实际丢包标记为 `configured_zero_loss_but_qdisc_dropped`，不冒充合格。

## 单臂只读归因

为区分配置的 0% 与实际发送压力，只额外跑了一次 Raw CUBIC。两端实读 TSO/GSO/GRO 都关闭。通过内核 netlink 元数据以约 2 ms 被动采样，前向实测队列达到固定 limit=1000；相对采样器起点 5.292 s 和 5.384 s 两次观测到 qlen=1000 时 drop 分别从 3 增到 5、从 48 增到 50。全臂前向 245,345 发 − 80 qdisc 丢 = 245,265 到达，反向 220,853 发且全部到达，最终队列为零。有效窗业务 88.447000 Mbps 仍不合格。此诊断不提高 limit、缓冲、截止或吞吐门槛，也不把这个臂的队列结论套用到另外三个臂。

`docs/benchmarks/raw/g2-veth-netlink-diagnostic-20261218-095252.log`，SHA-256 `9d3f745dd17ce9199b4423b8709d5b9e5e75e23945e7b2315813cd6a9a56c7f5`。为避免把 body 的错误短路成泛失败，后续先核独立 qdisc；离线重放上述文件以及初始四份均归类为配置零损失但 qdisc 确实丢包。逐份模拟少收到一个包时，必须归类为守恒失败。

## 复跑与校验

Linux release：`cargo +1.95.0 test --release --offline --locked -p ara-proxy --test s2_2_c5 --no-run`。使用此 Cargo 输出的绝对 `$BIN`，在独立具备命名空间能力的测试机顺序运行：

```bash
for mode in raw split; do
  unshare --net --mount --propagation private -- python3 -I bench/proxy/c5_lab/kernel_veth.py "$BIN" "$mode"
done
for mode in zero_raw_cubic zero_split_cubic zero_raw_bbr zero_split_bbr; do
  unshare --net --mount --propagation private -- python3 -I bench/proxy/c5_lab/kernel_veth.py "$BIN" "$mode"
done
```

四臂有任一失败，不得进入有损验证。保留每次原始 stdout/stderr，不覆盖旧证据；没有改变 limit、85 Mbps、45 秒或其他本轮门槛。初始四份 `docs/benchmarks/raw/g2-veth-20261218-094747-zero_*.log`（每文件独立）：

| 文件后缀 | SHA-256 |
| --- | --- |
| `zero_raw_cubic.log` | `abcbf2b87215310f55db061b37794b27a33b6abbc01a5b5396b80383e973d022` |
| `zero_split_cubic.log` | `7379e6e07bffa1430452c0a682d5324695a2df685710855a2a15aa9325eb997d` |
| `zero_raw_bbr.log` | `5de5d6db7d8f701482fc5384db4b09b7e8c5aaf657cf92f38b230ba7852ec28f` |
| `zero_split_bbr.log` | `1ce856b0a73d95187d08cc5c4b5d44b56ed5ea6ec0c766c84839aebc66e1ef37` |

Linux 测量二进制 SHA-256 `056edeaccc909fad40d708e234625e362d7d5c6fb57f29571509ef8735e6736f`；测量前后宿主链路/路由指纹相同。正式 15%/25% 随机、突发、物理链路均未执行。
