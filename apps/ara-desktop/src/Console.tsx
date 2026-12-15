import { useState } from "react";
import { create, room, scenario, unavailable } from "./mock";
import { bytes, validRoomCode } from "./telemetry";
import { Copy, Icon, Route, routes, type ViewProps } from "./ui";
import type { PathKind } from "./types/generated";

function Lobby({ demo, setDemo }: ViewProps) {
  const [name, setName] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const preferred = demo.snapshot.preferred;
  const disabled = unavailable(demo);
  return <>
    <div className="lobby">
      <form onSubmit={e => {
        e.preventDefault();
        if (disabled) return;
        if (!name.trim()) return setError("name");
        setDemo(create(name, preferred));
      }}>
        <h2>创建房间</h2>
        <label>房间名称<input disabled={disabled} placeholder="给房间起个名字" value={name} maxLength={64}
          aria-invalid={error === "name"} aria-describedby={error === "name" ? "nameError" : undefined} onChange={e => { setName(e.target.value); setError(""); }} /></label>
        {error === "name" && <p role="alert" id="nameError">房间名称不能为空或只有空格。</p>}
        <button className="primary" disabled={disabled}><Icon name="add" />创建房间</button>
      </form>
      <form onSubmit={e => {
        e.preventDefault();
        if (disabled) return;
        if (!validRoomCode(code)) return setError("code");
        setDemo(room("已加入的房间", code, preferred));
      }}>
        <h2>加入房间</h2>
        <label>房间码<input disabled={disabled} placeholder="6 位数字" inputMode="numeric" autoComplete="off" value={code}
          aria-invalid={error === "code"} aria-describedby={error === "code" ? "codeError" : undefined} onChange={e => { setCode(e.target.value); setError(""); }} /></label>
        {error === "code" && <p role="alert" id="codeError">请输入恰好 6 位半角数字，可用 0 开头。</p>}
        <button disabled={disabled}>加入房间<Icon name="right" /></button>
      </form>
    </div>
    <p className="hint">仅在本机模拟开房和加入，不连接真实服务。每个房间提供 1,024 个示例节点。</p>
  </>;
}

function Trend({ values }: { values: number[] }) {
  const points = values.map((value, i) => (i * 20) + "," + (40 - value)).join(" ");
  return <figure>
    <figcaption><h2>游戏延迟 P99</h2><span>最近 30 个样本 · 1 Hz</span></figcaption>
    <div className="trend">
      <div aria-hidden="true"><span>40 ms</span><span>20 ms</span><span>0</span></div>
      <svg viewBox="0 0 580 40" preserveAspectRatio="none" role="img"
        aria-label={"最低 " + Math.min(...values) + "，最高 " + Math.max(...values) + " 毫秒"}>
        <path d="M0 0H580M0 20H580M0 40H580" stroke="var(--line)" vectorEffect="non-scaling-stroke" />
        <polygon points={"0,40 " + points + " 580,40"} fill="currentColor" opacity=".09" />
        <polyline points={points} fill="none" stroke="currentColor" strokeWidth="2" vectorEffect="non-scaling-stroke" />
      </svg>
    </div>
  </figure>;
}

export function Console({ demo, setDemo, openPeers }: ViewProps & { openPeers: () => void }) {
  if (demo.snapshot.room_name === null) return <Lobby demo={demo} setDemo={setDemo} />;
  const { peers, transfers, room_name, tx_bytes_per_sec, game_p99_ms } = demo.snapshot;
  const paths = (Object.keys(routes) as PathKind[]).map(path => ({
    path, count: peers.filter(peer => peer.path === path).length,
  }));
  const online = peers.filter(p => p.path !== "Offline").length;
  const active = transfers.filter(t => t.state === "Active").length;
  const [rate, unit] = bytes(tx_bytes_per_sec).split(" ");
  return <>
    <section className="room" aria-label="当前房间">
      <div className="room-title"><Icon name="room" /><h2><bdi>{room_name}</bdi></h2></div>
      <div className="code"><span>房间码</span><strong>{demo.code}</strong>
        <Copy key={demo.code} text={demo.code} label="复制" /></div>
      <button className="quiet" disabled={demo.scene !== "ready"}
        onClick={() => setDemo(scenario(demo, "empty"))}>离开房间</button>
    </section>
    <dl className="metrics">
      <div><dt>在线节点</dt><dd>{online}<small> / {peers.length}</small></dd></div>
      <div><dt>活跃传输</dt><dd>{active}<small> 项</small></dd></div>
      <div><dt>总出口速率</dt><dd>{rate}<small> {unit}/s</small></dd></div>
      <div><dt>游戏 P99</dt><dd>{game_p99_ms}<small> ms</small></dd></div>
    </dl>
    <Trend values={demo.history} />
    <section className="summary">
      <div className="line"><h2>路径分布</h2>
        <button className="quiet" onClick={openPeers}>查看路径<Icon name="right" /></button>
      </div>
      <div className="bar" aria-hidden="true">
        {paths.map(({ path, count }) => <i className={path} key={path} style={{ flexGrow: count }} />)}
      </div>
      <ul>{paths.map(({ path, count }) =>
        <li key={path}><Route path={path} /><strong>{count}</strong></li>)}</ul>
    </section>
  </>;
}
