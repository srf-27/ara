# Contract 5 · TCP 分流入口

[ara-proxy](../../crates/ara-proxy/src/lib.rs) 定义可用作 trait 对象的 `TcpSplitIngress`。调用方持有入口，串行调用三个同步方法，传入同一单调时钟的 `std::time::Instant`。入口借用已分类的 [C1](contract-01-wire.md) `IpPacket`，不接管 TUN，也不启动独立定时任务。

## 原包去向

`ingest(&mut self, packet: &IpPacket, now: Instant) -> TcpDisposition` 对一个包作出一次决定。返回值标为 `must_use`，调用方按结果处理原包。

| TcpDisposition | 入口动作 | 调用方动作 |
| --- | --- | --- |
| `Bypass` | 未接管 | 允许沿常规 IP 路径投递一次，例如调用 [C3](contract-03-session.md) 的 `try_send_ip` |
| `Consumed` | 已接管，若需保留载荷由入口持有副本 | 停止转发原包，后续输出走 `poll` |
| `Rejected(ErrorCode)` | 显式拒绝，携带 C1 错误码 | 丢弃原包并处理原因，禁止回落到普通 IP 转发 |

只有 `Bypass` 允许原包通过。即使拒绝原因是 `Busy`，也不能靠旁路绕过已作出的决定。返回 `Consumed` 不保证远端已经收到数据。

## 驱动与截止时间

- `poll(&mut self, now: Instant) -> Option<IpPacket>` 每次最多取走一个可交回本地主机的包。没有就绪输出时立即返回 `None`，不表示入口关闭。返回包不能作为同一次入站流量再次送入 `ingest`。
- `next_deadline(&self) -> Option<Instant>` 查询下一次需要驱动的绝对时刻，不改变状态。`None` 表示无待处理定时工作。已到期时直接轮询，不等待新包。
- 调用方在输入或到期后轮询就绪输出，再查询下一截止时间。等待、调度和本地回注由调用方负责。

## 离线 Mock

`MockProxyIngress { disposition, output }` 对每次输入返回当前设定的决定。它不解析 IP 或模拟 TCP 状态机。`output` 为独立的单槽 `Option<(Instant, IpPacket)>`，由测试设置，不会自动回显原包。

时刻早于截止时间时，`poll` 返回 `None` 并保留槽位。等于或晚于截止时间时取出一次并清空。空槽没有截止时间。[测试](../../crates/ara-proxy/tests/ingress.rs) 覆盖三种去向、提前轮询、准时交付和重复轮询，全程无需睡眠或系统网络接口。
