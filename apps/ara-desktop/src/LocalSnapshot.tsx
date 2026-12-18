import { bytes } from "./telemetry";
import { localGameP99Ms, type SnapshotSummary } from "./snapshot";

export function LocalSnapshot({ snapshot }: { snapshot: SnapshotSummary }) {
  const gameP99Ms = localGameP99Ms(snapshot);
  const rateExact = snapshot.tx_bytes_per_sec + " B/s";
  const [rate, unit] = bytes(snapshot.tx_bytes_per_sec).split(" ");
  return <>
    <section className="room" aria-labelledby="snapshot-heading">
      <div>
        <h2 id="snapshot-heading">本机快照 · 只读</h2>
        <p className="hint">仅显示本次读取结果，不持续订阅。房间、文件和网络操作均不可用。</p>
      </div>
      <bdi>{snapshot.room_name ?? "未入房"}</bdi>
    </section>
    <dl className="metrics">
      <div><dt>节点数</dt><dd>{snapshot.peer_count}</dd></div>
      <div><dt>文件任务数</dt><dd>{snapshot.transfer_count}</dd></div>
      <div><dt>总出口速率</dt><dd className="whitespace-nowrap" title={rateExact}>
        {rate}<small> {unit}/s</small>
      </dd></div>
      <div><dt>游戏 P99</dt><dd>{gameP99Ms === null ? "暂无样本" : <>{gameP99Ms}<small> ms</small></>}</dd></div>
    </dl>
    <dl className="summary">
      <div><dt>快照序号</dt><dd>{snapshot.sequence}</dd></div>
      <div><dt>精确出口速率</dt><dd>{rateExact}</dd></div>
      {snapshot.first_peer_id !== null && <div><dt>首个节点标识</dt><dd>{snapshot.first_peer_id}</dd></div>}
      {snapshot.first_path_id !== null && <div><dt>首条路径编号</dt><dd>{snapshot.first_path_id}</dd></div>}
      {snapshot.first_transfer_id !== null && <div><dt>首个文件任务编号</dt><dd>{snapshot.first_transfer_id}</dd></div>}
    </dl>
  </>;
}
