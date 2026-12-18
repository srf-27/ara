# Gate 2：真实 veth 上的纯 Linux TCP CUBIC 正对照

**同一 qdisc 参数允许接近链路容量且无掉包。** 一次不经过 Ara、QUIC 或 TUN 的正对照，在该 WSL2 的私有 veth 上，用 Linux 普通 TCP CUBIC 达到 **95.638227 Mbps**，两个方向实际 qdisc 丢包均为 **0**。因此 “这套台架用 100 Mbps 接近满载必然溢出” 不成立；不能单凭这一臂断言某个 Ara 组件有缺陷或改变 Gate 2 的 0/4 判定。

## 试验和独立计数

同 [原生 C5 台架](gate-2-veth.md) 的双 private veth、40+40 ms/100 Mbps、配置 0% 丢失、默认 qdisc limit=1000、seed 36053030/36053031、offloads 关闭。两端实际进程降到 uid/gid 65534、无附加组与 caps，没有宿主或外部连接。两个 socket 都确认选中内核 CUBIC，使用普通 TCP autotuning（不把 4 MiB UDP 接收缓冲设置当作 TCP 配置）。从共同单调时钟起点使用原 10 s 热身和 15 s 业务窗口，正向仍为 8 KiB 的顺序字节块，反向 96 KiB + 5；对读到的每个有效字节、双向 FIN 和原 45 秒预算均检查。无安装软件。

- **业务。** SYN/ACK RTT **80.234 ms**。暖窗从 (113,172,480) B 到 (292,494,968) B，增量 **179,322,488 B / 15,000,068,023 ns**。最终正向发送/接收逐字节核验均 **294,535,168 B**，反向均 **98,309 B**。双向 FIN 和端点状态在 25.423 s 内收齐；发端 Linux TIME_WAIT 仍存，收端 TCB 已释放。两端 TCP_INFO 累计 retrans=0。
- **内核转发账本。** 前向 qdisc 发出、源 veth TX、对端 veth RX 各 **203,482 包 / 307,964,988 L2 B**；反向各 **35,978 包 / 2,472,865 L2 B**。两个方向实际 drops/qlen/backlog 均 0。这个等式使用的是独立的内核/链路计数；业务 payload 另核，不与包含 TCP/IP/Ethernet 头部和 ACK 的链路 bytes 直接画等号。
- **运行边界。** 源端 / 收端 CPU user+sys 为 0.96+0.26 / 1.11+0.26 s，独立进程峰值 RSS 为 14,720 / 16,000 KiB。宿主 link/route 指纹前后相同（`aaef5b39f5a219ea0c4f43393197242a835841bd85cb457de710d7e98c20d44c`），所有匿名 qdisc、veth、keeper 和数据进程回收。

原始 `docs/benchmarks/raw/g2-pure-tcp-cubic-20261218-102041.log`，SHA-256 `a76e04154da0f51bb45ed3e548271495c7f66948a79d3d785143ff03d113b580`。复跑入口（本轮实际只跑一次）：

```bash
unshare --net --mount --propagation private -- python3 -I bench/harness/c5_native_tcp_control.py
```

## 工程判断

[现有 Ara 四臂](gate-2-veth.md) 的实际前向丢包不能解释为“台架只要近满载就必丢”；[未合并的 BBR 候选](gate-2-quinn-ab.md)也没有减到 0 且其吞吐不足。这条直接 TCP 对照移除了 UDP/QUIC、代理缓冲和内层 TCP 三层，并有不同的包大小和 ACK 反馈，不能从它单独挑出责任层。

同一环境补做了[直连 Quinn CUBIC 对照](gate-2-direct-quinn-cubic.md)。去掉内层 TCP、TUN 和 Split 桥后，仍出现 2,085 个前向 qdisc 丢包。
