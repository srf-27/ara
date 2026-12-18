# Gate 2：直接 Quinn CUBIC 也在 0% veth 上丢包

**移除内层 TCP、TUN 和代理桥后，直连 CUBIC 仍会丢包。** 新的一条直连 Quinn CUBIC 流在同样的 0% 私有 netem 上达到 **94.276369085 Mbps**，却实测有 **2,085** 个前向 qdisc drops。旧 Split CUBIC 是 **94.241812 Mbps / 2,098 drops**；相同台架上仅用 Linux TCP CUBIC 的正对照是 **95.638226560 Mbps / 0 drops**。这是单臂鉴别，不是统计等价或四臂验收。**Gate 2 仍是正式 0% 校准 0/4，未启动 15%/25% 正式矩阵。**

## 保留与移除的变量

- 同一私有 veth 脚手架、两个不连通宿主的子网络空间、封存 FD 凭据、固定 IPv4 点对点及原 mTLS / SESSION_BIND。0% 配置双向各 40 ms / 100 Mbps，前后种子 36053030/36053031、qdisc limit 1000，双方无配置抖动/随机丢包。双向 GRO/GSO/TSO 禁用，Quinn 禁用发送分段；无软件 hop。
- 原独立 RTT echo 为 80.209451 ms，8/7 个 UDP 包均获对方接收，前后零丢包。正式诊断重新建立空 qdisc 与两个已预配、确切回读 4,194,304 B 的 UDP socket；启动后无应有之外的地址、身份或能力。echo 与业务分别用不同 socket，不共享计数。
- Cargo 锁定 **quinn 0.11.12 / quinn-proto 0.11.19**，Rust 1.95.0 release，未采用 BBR 候选。保留 MTU 1280、双向接收信用、按 cwnd 更新的应用前送窗口、8KiB 顺序块、100ms 采样、10s 预热和完整 15s 暖窗。和 Split 不同的是，负载直接通过单条双向 Quinn 可靠流写读，没有内层 TCP/TUN/代理桥、IP 仿真或业务 mailbox。双方在实际 EOF 检查长度/字节并确认发侧 FIN 得到确认；无业务 DATAGRAM。
- 仅这一条数据臂完成。第一条 PowerShell 包装命令丢失 shell 引号，setpriv 未能启动二进制，没有进行任何 echo 或数据传输；原始结果来自修正后唯一成功进入数据阶段的命令。未修改宿主路由或 Git，测试前后宿主网络指纹一致。

## 单臂原始账本

测量窗的 tick100→250 对端应用交付 **176,780,219 B / 15,001,020,571 ns**，独立复算 94.276369085 Mbps；251 个采样均在原各自 100ms 槽内。最终前向 **291,422,208 B**、反向应答 **98,309 B**，两方向内容和 FIN 已核，业务退出 27.182s、连同独立 echo 28.498s，在原 45s 内；业务进程 user/sys 3.26/1.32s、峰值 RSS 14,080 KiB。

| 业务方向 | UDP 报告发送 | qdisc 实出 | qdisc 丢包 | 对端 UDP 实收 | UDP 发送/接收载荷 B | qdisc L2 B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 前向 | 235,976 | 233,891 | 2,085 | 233,891 | 301,956,217 / 299,299,668 | 309,123,090 |
| 回程 | 116,475 | 116,475 | 0 | 116,475 | 5,278,396 / 5,278,396 | 10,170,346 |

两端队列与 backlog 都是 0，包数满足 `UDP reported offered = qdisc 实出 + qdisc 丢包`，且 `qdisc L2 B = 对端 UDP payload B + 42 × 实出包数`。前向 UDP 字节差 **2,656,549 B** 与 Quinn 声明的丢字节相同，丢包值亦同；回程无丢失。这个账本不单独把 Quinn socket 回报当作发送成功，也没有将“能交付/通过吞吐线”写成“路径零丢包”。程序将该臂标为 `MEASURED`、`zero_loss_compatible=false`、`gate=NOT_EVALUATED`。

## 能定位到哪里

直连 **CUBIC** 就可复现，因而既不是内桥特有的问题，也不需要先前发现的 **BBR estimator** 缺陷才能发生。前向 Quinn 的丢包累计在业务 **0.90–1.50s** 内从 0 到 **2,073**（终值的 **99.4%**）；暖窗约 **19.10–19.30s** 另增 **12**。0.80s 采样处 cwnd 到 **2,832,932 B**、SRTT **112.105 ms**，下一采样 396 个声明丢失且 SRTT **145.642 ms**，预热期最大 SRTT **145.685 ms**。稳定窗也能丢，不能把仅修起步当作完整修复。100ms 是观察到 Quinn **判定丢失** 的分辨率，不是核内 qdisc 入队/丢弃发生的精确时间；未在这一次数据臂加高速内核轮询。

锁定的 `quinn-proto` 精确源码 `congestion/cubic.rs:72–114` 以 `ssthresh=u64::MAX` 启动，非 app-limited 的慢启动 ACK 直接以确认的字节增加 cwnd；此分支无 RTT 膨胀退出。`connection/mod.rs:621–639` 仍调用 `connection/pacing.rs:48–151` 的通用 pacer；后者按 `1.25×cwnd/SRTT` 加 token，常规容量随 2ms 比例并钳到 10–256 个 MTU。这与先增窗/增时延、后大批损失相符，**不是**这条流没有使用 pacer 的证据，也不是实测发速或确证单一根因。

后续[逐 ACK 的 RTT 观测](gate-2-hystart-observation.md)显示，慢启动预警取决于 QUIC 划轮方式。尚无证据表明它能阻止第一次实际丢包，默认控制器与验收条件保持不变。

## 复核

```bash
cargo +1.95.0 test --release --offline --locked -p ara-proxy --test s2_2_c5 --no-run
unshare --net --mount --propagation private -- python3 -I bench/proxy/c5_lab/kernel_veth.py "$BIN" zero_direct_cubic
```

- 测量时本地基线 `5b77cab340d8c27d711575366981a392b302e303601c151964266d80fb4f4c17`，另含当时的直连诊断源码。测量 ELF SHA-256 `3973e9387a42769ed029b08641fefb31efd8788ddcc9c992de63e115a217b2e2`。原始日志头保存参与测量的源码、锁、profile、harness 实际哈希。
- 原始 stdout/stderr `docs/benchmarks/raw/g2-direct-quinn-cubic-20261218-102601.log`，SHA-256 `a53f74b451525edb623d06a4147a0195d2f3be216ece6b2d98f84789b53ca9f7`。比较项为 [正式四臂报告](gate-2-veth.md) 和 [仅原生 TCP 正对照](gate-2-native-tcp-control.md)。
