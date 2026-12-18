# Gate 2：Linux 内核 TCP / TUN 单组准入实验

**结论：一种特定配置的 15% Raw/Split BBR 配对有效，完整 Gate 2 仍未通过。** 普通 WSL UDP 缓冲预检没有通过。下述结果依赖私有命名空间内单独预配的三个 UDP 接收缓冲，并非普通非特权环境的默认能力。

## 实测结果

2026-12-18，WSL2 Linux 6.6.87.2；i9-13900H（WSL 可用 20 个逻辑 CPU），Rust 1.95.0 release。两臂均用 Linux 内核 CUBIC 应用端和真实 TUN（MTU 1146），Quinn BBR、相同认证、100 Mbps / 单程 40 ms 的软件注入路径，逐包随机 15%，seed 36053030，group=1。两个方向都注入软件丢包。正式 bench/harness/profiles.json 的 dual-veth 配置是前向丢包/抖动、回程仅延迟/限速，不是同一实验。没有使用系统 netem、物理 NIC 或公网。源和目的端内核 socket 初始 sndbuf/rcvbuf 均为 16,384/131,072 B；原报表中的 host_ring 指 smoltcp 配置，不是 Linux 内核 socket 的读回值。

| 15% 单组 | 实测 echo RTT | 15 秒有效窗：收到的字节 / 纳秒 | 计算 Mbps | 最终逐字节核验 | 测试耗时 | 进程 user/sys 秒；峰值 RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Raw BBR | 81.584 ms | 84,238 / 15,001,093,448 | 0.044924 | 229,376 B | 33.70 s | 0.10 / 0.19；13,920 KiB |
| Split BBR | 82.132 ms | 109,201,947 / 15,001,469,450 | 58.235333 | 177,815,552 B | 36.62 s | 1.64 / 1.02；21,280 KiB |

两个样本都在原 45 秒内完成，路由、公共观测窗口和接收账本均有效。吞吐用 `bytes * 8000 / ns`，门槛与增益使用未舍入值；该组 Split 超过 40 Mbps 且严格快于 Raw。相同的逐包丢包序列前缀不等于两个不同长度流的实际丢包率相同。

两臂都观察到双向 FIN 和应用描述符关闭；主动关闭的 Linux 端仍保留 TIME_WAIT，不能写成全部内核 TCB 回收。Split 的两个 smoltcp 代理均在原超时内释放；应用字节和代理/IP 账目相符。Raw 最终公共截面方向 1 还有 1 个 33 B 的 UDP 包在延时队列中，两个方向已转发的 UDP 都与 endpoint_rx 相等；不能宣称整个在途 UDP 队列清空。Split 最终两个方向的 UDP pending 均为零。实验结束确认无存活测试进程，匿名网络命名空间消失，宿主链路和路由指纹不变。

**证据边界：** 本次未完成该新夹具的四臂 0% 校准、两个种子、25%、成组/突发、中继/物理链路、系统 netem 或全矩阵。低负荷同路烟测用了普通 socket，Raw 成功；Split 首次出现一次 TCP reset，后续四次普通烟测及一次回复端 TCP_CORK 尾包/FIN 诊断成功，未查明首次重置原因。不能以这五次通过覆盖首次失败。

## 普通模式与预配模式

- 普通 `raw` / `split`：先按平台规则设置 SO_RCVBUF，要求读回**恰好 4,194,304 B**。本 WSL 普通 Linux 请求 2,097,152 B，实读 425,984 B；两臂均以零样本 `INVALID_PREREQUISITE` 退出，没有把缺失样本当零吞吐。不得修改宿主 sysctl 或改低门槛来使之通过。
- 显式 `raw_prepared` / `split_prepared`：只在新建且只含 lo 的外层网络命名空间中，由受信启动器对两个 endpoint 与一个 hop 的单个 127.0.0.1 UDP socket 各预配容量，不改 sysctl、宿主路由或防火墙。数据进程以 65534:65534、空附加组、各项 capabilities=0、NoNewPrivs=1 运行；只收经身份/命名空间/角色/实际容量核对的描述符。普通模式不会接收预配套接字；吞吐门槛未改。
- `fixture` 只验命名空间、TUN 和 socket 的来源及回收，不发业务包。`raw_smoke` / `split_smoke` 经同一 Raw DATAGRAM / Split stream，正向验证 65,553 B、反向 8,197 B，不作吞吐验收。

## 复跑与原始数据定位

在支持私有 user/net/mount namespace、IPv4 TUN、util-linux setpriv/unshare 和 Python 3 的专用 Linux 测试机运行。编译不需要 root；只有创建临时外层 namespace 的启动步骤需要相应权限。不要直接从宿主默认网络命名空间运行启动器。

```bash
cargo +1.95.0 test --release --offline --locked -p ara-proxy --test s2_2_c5 --no-run
# BIN 为本次 Cargo 显示的 s2_2_c5 可执行文件绝对路径，不要猜测历史哈希。
for mode in fixture raw_smoke split_smoke; do
  unshare --net --mount --propagation private -- python3 -I bench/proxy/c5_lab/kernel_host.py "$BIN" "$mode" || break
done
# 有意选择本实验的预配模式时，依次执行两个全新夹具：
for mode in raw_prepared split_prepared; do
  /usr/bin/time -f 'user=%U sys=%S elapsed=%e max_rss_kib=%M' \
    unshare --net --mount --propagation private -- python3 -I bench/proxy/c5_lab/kernel_host.py "$BIN" "$mode"
done
```

本机原始输出位于 `docs/benchmarks/raw/`（不入库）；用 `tick=250` 与 `tick=100` 的 verified 和 t_ns 相减，交叉核对原始 Warm 行、route/windows/ledger、FIN 和资源计数。

| 文件 / 输出 | SHA-256 |
| --- | --- |
| `g2-kernel-admission-20261218-093438-raw_prepared.log` | `cd45a81f310192d171a30b1c5255642c4206b7689108ac555ea007b15ffe936a` |
| `g2-kernel-admission-20261218-093438-split_prepared.log` | `5ef56551f09ef265e9a93022d04c8acea07e16c2eabe90c9d46ae304187b8999` |
| 当时的 Linux release 可执行文件 | `ae2f3cd7cd3aa6d3084e6bd162886693b93bd12afabc62ebccde9b59f3fcfe70` |

普通预检的两份 `g2-kernel-preflight-20261218-093225-*.log`、低负载首次失败 `g2-kernel-split_smoke-20261218-092659.log` 与随后 `g2-kernel-finrace-20261218-*.log` 一并保留，未以成功结果替换。
