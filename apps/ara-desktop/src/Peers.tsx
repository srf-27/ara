import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { nodeLabel } from "./mock";
import { Icon, Route, routes, type ViewProps } from "./ui";

export function Peers({ demo }: ViewProps) {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("");
  const viewport = useRef<HTMLDivElement>(null);
  const [{ top, height, row }, setRange] = useState({ top: 0, height: 320, row: 44 });
  const { peers } = demo.snapshot;
  const results = useMemo(() => peers.filter(peer =>
    (!filter || peer.path === filter) && nodeLabel(peer.peer_id).includes(query.trim())
  ), [query, filter, peers]);

  useLayoutEffect(() => {
    const list = viewport.current!;
    function measure() {
      setRange({ top: list.scrollTop, height: list.clientHeight,
        row: parseFloat(getComputedStyle(list).getPropertyValue("--row")) });
    }
    const observer = new ResizeObserver(measure);
    observer.observe(list);
    list.addEventListener("scroll", measure);
    measure();
    return () => {
      list.removeEventListener("scroll", measure);
      observer.disconnect();
    };
  }, []);

  useLayoutEffect(() => { viewport.current!.scrollTop = 0; }, [query, filter]);

  const start = Math.min(results.length, Math.max(0, Math.floor(top / row) - 4));
  const end = Math.min(results.length, Math.ceil((top + height) / row) + 4);
  return <>
    <div className="filter">
      <input aria-label="搜索节点编号" placeholder="搜索节点编号" type="search" value={query}
        onChange={e => setQuery(e.target.value)} />
      <select aria-label="路径筛选" value={filter} onChange={e => setFilter(e.target.value)}>
        <option value="">所有路径</option>
        {Object.entries(routes).map(([path, label]) => <option key={path} value={path}>{label}</option>)}
      </select>
      <span role="status">{results.length} 个节点</span>
    </div>
    <div className="table" role="table" aria-label="节点路径与质量" aria-rowcount={results.length + 1}>
      <div className="peer headings" role="row" aria-rowindex={1}>
        {["节点", "当前路径", "RTT", "抖动", "丢包率"].map(h => <span role="columnheader" key={h}>{h}</span>)}
      </div>
      <div ref={viewport} className="viewport" role="rowgroup" tabIndex={0} aria-label="使用方向键或翻页键滚动">
        <div role="presentation" style={{ paddingTop: start * row, paddingBottom: (results.length - end) * row }}>
          {results.slice(start, end).map((peer, offset) => {
            const online = peer.path !== "Offline";
            return <div className="peer" role="row" key={peer.peer_id} aria-rowindex={start + offset + 2}>
              <span role="cell">节点 {nodeLabel(peer.peer_id)}</span>
              <span role="cell"><Route path={peer.path} /></span>
              <span role="cell">{online ? peer.rtt_ms + " ms" : "—"}</span>
              <span role="cell">{online ? peer.jitter_ms + " ms" : "—"}</span>
              <span role="cell">{online ? (peer.loss_ppm / 10000).toFixed(2) + "%" : "—"}</span>
            </div>;
          })}
        </div>
        {!results.length && <p className="empty">没有匹配的节点，请调整筛选条件。</p>}
      </div>
    </div>
    <section className="changes">
      <h2>房间路径变更</h2>
      {demo.changes.length === 0 && <p className="hint">正在等待首次路径变更。</p>}
      <ol>{demo.changes.map(event =>
        <li key={event.sequence}>
          <span>节点 {nodeLabel(event.peer)}</span>
          <Route path={event.from} /><Icon name="right" /><Route path={event.to} />
        </li>)}</ol>
    </section>
  </>;
}
