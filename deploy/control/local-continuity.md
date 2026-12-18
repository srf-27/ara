# 本机控制容器数据面连续性

这是一项 **S4-1 本机隔离子验收**。它复用实际 `ara-control` 的预配 C1/mTLS 入口和持久 PostgreSQL floor。测试从该入口认证读取真实业务房间的签名快照；同一条已 C1 绑定的 QUIC 连接经两个原生 Linux TUN 和 UDP 应用端点传送标记 IPv4 包。对**同一个完整 Docker 容器 ID**执行停止和启动；确认 PID 归零后发送中段包，重新启动时提供更高的预配控制版本，并认证读回同一业务快照。

原 `verify_continuity.py` 接收唯一完整序号 0..11，要求停机前、确认退出期间、恢复后各 4 对发收，且没有含糊的边界样本。发送由 TUN 读出内核数据包并实际提交给 QUIC；接收由另一端读出实际数据报、注入 TUN 并收到应用载荷。测试逐包比对两端 IP SHA-256、应用载荷和未变的 C1 连接。观察者只使用自己的单调时钟，为每次实际操作记录请求至确认的区间。接收是为测量界限分阶段触发的，因此最大间隔**不是**生产延迟指标。

## 在具备条件的本机复跑

需要 Windows 的 Docker Desktop Linux 本地 named pipe、WSL Ubuntu、可新建私有 PID/net/mnt 的本机 TUN 实验能力，以及已缓存的 Rust 1.95 依赖和镜像。仅对受信任的本地 checkout 使用。WSL 数据面继续走 `apps/ara-control/tests/continuity/ip_lab.sh` 的固定入口；不授予 Docker 容器 TUN 或额外权限。

先在 WSL 同一 checkout 根目录离线编译，记下 Cargo 打印的原生测试 ELF 相对路径：

```sh
cargo +1.95.0 test --offline --locked -p ara-control --test prearranged_process \
  --no-run --target-dir target/codex/native-linux
```

在 Windows 的仓库根目录运行（把 `<hash>` 换成 Cargo 打印的 16 位十六进制后缀）：

```powershell
python -I -B deploy/control/capture_local_continuity.py --run target/codex/native-linux/debug/deps/prearranged_process-<hash>
```

操作者只需已有的本地缓存，脚本始终传 `--pull never`。默认引用按最初复验机器现有 **repository digest** 固定，不能假定其他机器已缓存。若本机有不同的可信官方缓存，检查 `docker image inspect <本地标签> --format '{{json .RepoDigests}}'`，用 `--runtime-image postgres@sha256:…` 选择足以运行所编 ELF 的 linux/amd64 Debian 镜像（首验为 glibc 2.41），用 `--pg-image postgres@sha256:…` 选择已有的 linux/amd64 PostgreSQL 16。填写 `RepoDigests` 中的官方仓库引用，**不是** `docker image ls` 或 `image inspect .Id` 显示的本地配置 ID。缺少匹配缓存时，不能执行测试；不会拉取镜像作为隐式后备。

脚本只创建三个本次归属的临时容器。PostgreSQL 使用临时数据卷和隔离的 `--network none`；控制、客户端仅共享这个测试数据库的回环网络，不加入已有业务网络，也不发布宿主端口。挂载只读且分别限于控制 ELF、测试 ELF、迁移目录、仅放置本次公共预配 profile 的临时目录；不挂载整个 checkout 或 Docker socket。密钥种子是公开的合成测试常量；PostgreSQL 使用每次随机的临时口令，不读取真实密钥和数据库。脚本结束时按容器完整 ID 和本次归属清退资源。

成功时，在 `target/codex/s4-continuity-*.json` 留存原 verifier 的标准输入，在同名 `.audit.json` 留存实际容器状态、签名快照摘要和镜像仓库摘要。可用同一 Python 解释器将标准输入文件重新送给旧 verifier，例如：

```powershell
Get-Content -Raw target/codex/s4-continuity-<run>.json |
  python -I -B deploy/control/verify_continuity.py --stdin
```

`EVIDENCE_VALID` 表示证据相关性通过；旧 verifier 仍明确标注 `ha: NOT_RUN`、`provenance: UNVERIFIED`。本地采集没有验收跨物理域数据面连续性、数据库选主、DCS 不丢多数、真实公网入口、首次入网签发或产品级 S4-1 完成。
