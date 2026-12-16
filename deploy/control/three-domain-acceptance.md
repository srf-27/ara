# S4-1 三物理故障域验收步骤

当前为 **BLOCKED**。本机和一台云主机只有两个物理域。以下步骤仅适用于另行获准、可销毁的三域实验环境。单机 Compose 的三张网络不能用于签收本项。

## 准入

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
