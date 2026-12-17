# S4-1 三物理故障域验收

## 2026-12-17 三域实测

**HA/DCS 通过（矩阵 22、26）**。S4-1 总项仍受生产认证和真实数据面连续性阻塞。用 Rust 1.95.0 从提交 `73e0b5b7` 的独立源码副本锁定构建，未纳入工作树改动。该版本的控制面、身份、协议及锁文件与远端 `29113b4f` 一致。

A 为本地工作站的 WSL Ubuntu，B、C 分别为阿里云杭州 G、北京 H 可用区的独立主机，按云元数据核对。三域各运行一套原生 PostgreSQL 15.20、Patroni 4.1.0、etcd 3.5.16 和 HAProxy 3.2.0，A、B 各运行一个隔离开发模式的 ara-control。服务仅监听回环，三对主机各有独立加密隧道。分区只断实验链路，管理连接保持可用。初始 B 主、A 同步、C 异步。全程启用严格同步，要求一个同步副本，`synchronous_commit=on`、`maximum_lag_on_failover=0`、租约 30 秒。

时间按 UTC 记录。恢复耗时由同一观测端从注入计至首次确认并读回新快照，包含检查与等待时间。下表的日志名省略本地前缀 `docs/benchmarks/raw/s4-1-three-` 和后缀 `.log`。

| 注入时间 | 故障与观测 | 控制面写入读回 | 日志 |
| --- | --- | --- | --- |
| 15:50 | 停 C 后 2/3 可读写。再停 A，B 的 etcd 写超时。第二次停机信号后 12.194 秒，三个 `/primary` 均为 503，随后双入口就绪检查 503、快照写入 500。人工重启原成员后恢复 3/3 | 2/3 写入 v5。第二次信号至 v6 共 24.662 秒，含人工恢复，启动完成后用时 8.295 秒 | `dcs-02` |
| 15:51:00 | 强制结束 A 控制进程，B 继续服务。人工重启 A，故障后 2.701 秒恢复就绪 | B 在 0.411 秒读回 v7 | `control-01` |
| 15:51:18 | 结束 B 的 Patroni，PG 以 `immediate` 异常停库。A 在 29.423 秒自动升主，C 同步至 `0/4568060`。人工仅重启 B 的 Patroni | 32.597 秒读回 v8 | `pg-crash-01`、`rejoin-01` |
| 15:52:48 | 隔离主域 A，保留 B↔C。A 自降级，直写返回 `25006`，控制面写入返回 500。B 在 26.176 秒自动升主 | 27.397 秒读回 v9 | `partition-02`、`partition-rejoin-01` |
| 15:54:25 | 隔离 etcd 领导节点兼同步备库 C。首个 5 秒提案未获确认，5.155 秒观测到多数派可读，随后写入成功。B 改用 A 同步 | 9.737 秒读回 v10 | `partition-03` |

首轮验签工具误将建房时成员数断言为 2，改为入房前 1、入房后 2 并复验。首轮 DCS 在发出停止信号后 99 毫秒仍收到成功响应，复测先确认进程退出。首次切断同时担任 PG 主库和 etcd 领导节点的 A 时，首个 5 秒请求也超时，该次中止并恢复链路，读回旧值。保留 `setup-01/02`、`dcs-01`、`dcs-recover-01`、`partition-01` 和 `partition-recover-01`。遇到超时须先读回再决定是否重试。

两次换主均由 Patroni 完成，HAProxy 摘除并恢复后端。两任旧主均由 `pg_rewind` 重新加入。最终时间线 4，B 主、A 同步、C 异步，B 的 LSN 为 `0/4597E98`。三库的设备、房间、成员、ACL、文件授权、租约、快照与 Floor 八表一致。演练房间快照 v1 至 v10 连续，双入口拒绝 v9 和重复 v10，独立签名 Floor 为 8，租约代次 16。

三库直连探针共 2101 次，确认 573 笔，三库逐笔核对均无缺失或多余，已确认探针写入的观测 RPO 为 0。未观测到双主同时确认写入。另有 1446 次只读拒绝、82 次连接或执行异常，跨机时钟相差约 0.55 秒，采样无法排除间隙内的双写。三域均无硬件 watchdog，仅验证了软件降级和拒写。

环境与配置见 `git-01`、`hosts-01`、`versions-01`、`status-01`。路由、时间线及逐笔核对见 `routing-01`、`end-state-01`、`samples-01`、`audit-01`。清退见 `cleanup-01` 至 `cleanup-06`。独立复查确认三域的实验进程、监听、隧道、测试库、角色和临时目录均已清退。

## 复测准入

以下步骤仅适用于获准、可销毁的三域实验环境。Docker 命令适用于每域独立宿主的容器部署。单机 Compose 的三张网络不能用于签收本项。

1. 留存 A、B、C 的物理宿主或云故障域证明、管理入口、磁盘和网络归属。每域一个 etcd 成员。A、B 各放一个 Patroni + PG、ara-control 和独立的 HAProxy 入口。C 至少承载见证成员。若只有两份数据，失去同步副本期间允许安全阻塞写入。要求此时仍确认同步写入则 C 还需一份可同步的数据副本。
2. 使用一次性集群名、独立数据目录、专用加密实验网络与凭据。先核对镜像摘要、PG 主版本、时钟误差、etcd peer/client 地址和 Patroni 的 DCS 前缀。保留独立管理通道及恢复控制台。清点 watchdog 类型、设备可用性、触发日志和宿主隔离范围。没有独占硬件时禁止触发宿主复位。
3. 核对 Patroni 实际 DCS 配置中的同步模式、严格同步保护、同步副本数和最大允许落后量。检查每个写入会话的同步提交设置。现有单机样例允许无同步副本时继续写入，不能直接用于严格三域验收。未满足保护条件时停止。
4. 预置只指向该集群的 etcdctl TLS 环境、Patroni REST 客户端凭据和 libpq 服务名。下文的 `$PATRONI`、`$PGSERVICE` 每次分别取各节点直连地址和服务名。另查每个 HAProxy 写入口。不得把凭据拼入命令行或日志。仅在实验网用隔离开发模式和一次性测试身份。

## 观测与故障顺序

先运行以下只读命令，随后从独立观测端持续取样。记录 UTC、同一单调时钟、采样误差、节点、退出码和失败响应。单点不可达时仍应直查其余节点。

```sh
etcdctl endpoint status --cluster -w table
etcdctl endpoint health --cluster
curl -fsS "$PATRONI/cluster"
curl -fsS "$PATRONI/config"
curl -sS -o /dev/null -w '%{http_code}\n' "$PATRONI/primary"
psql -X -v ON_ERROR_STOP=1 "service=$PGSERVICE" <<'SQL'
SELECT clock_timestamp(),inet_server_addr(),pg_is_in_recovery(),
       current_setting('transaction_read_only'),current_setting('synchronous_commit'),
       CASE WHEN pg_is_in_recovery() THEN pg_last_wal_replay_lsn() ELSE pg_current_wal_flush_lsn() END;
SELECT application_name,state,sync_state,sent_lsn,flush_lsn,replay_lsn FROM pg_stat_replication;
SQL
```

用 `verify_failover.py` 的 `Stack.verify` 所列 HTTP 请求顺序在两端交叉注册、建房、入房、发布和读回。另写入 ACL、临时文件授权、候选租约及独立的已签名 Floor。只保存请求编号、确认时间、响应状态、版本和授权状态。独立使用 C1 固定的公钥验签。以确认写集合为基准，逐行对照房间、成员、ACL、授权、租约代次和到期时间、快照、Floor 的 committed/pending。保留不可判定的超时请求，先读回再决定是否重试。

每次故障前核对实验资源完整 ID、归属标签和当前角色。以下 Docker 命令只在对应实验宿主的独立管理通道中运行，变量必须为已核准的完整容器 ID。每步结束均等待唯一主、同步复制、3/3 和双入口恢复，再进行下一步。

1. 从 3/3 开始，执行 `docker stop "$ETCD_C"`。验证剩余两节点线性读写成功。再停 B 的 `"$ETCD_B"`，记录多数派丢失、租约到期、两库拒写和入口摘除的时间。分别在 B、C 用 `docker start` 启动原 ID。验证 DCS 主键、任期及多数派恢复，不重建集群。
2. 执行 `docker kill "$CONTROL_A"`，经 B 读回、写入并经 HAProxy 复核。用 `docker start "$CONTROL_A"` 恢复 A，确认后端重新加入。
3. 确认同步备库后执行 `docker kill "$PG_PRIMARY"`，同时观测 DCS、两库直连写探针和两个入口。等待 Patroni 自行升主。先确认旧主隔离，再用 `docker start "$PG_PRIMARY"` 交由 Patroni 以副本重入。记录 rewind 或重建干预。禁止手动升主或放宽同步保护。
4. 通过实验网络已有的独立故障开关注入主域与其余两域之间的分区，保留各域本地写探针和管理链路。检查旧主失去 DCS 后的降级与实际隔离事件。撤销分区后确认唯一主、旧主同步重入和旧版本拒绝。不得更改防火墙、安全组、SSH 或宿主路由。

从故障注入到首笔重新确认并读回的写入计业务 RTO，单列选主耗时。以恢复后缺失的已确认写入及其时间跨度计 RPO，并核对 LSN 与时间线。任一双写、确认数据丢失、Floor 回退或授权错误均为 FAIL。探针断档不能证明无双写。记录自动行为和人工步骤，按创建清单清退并与基线逐项比对。
