import { useEffect, useRef, useState } from "react";
import { Console } from "./Console";
import { Peers } from "./Peers";
import { Transfers } from "./Transfers";
import { Preferences } from "./Preferences";
import { recover, room, scenario, tick, unavailable, type Demo, type Scene } from "./mock";
import { bytes } from "./telemetry";
import { Icon, type ViewProps } from "./ui";
import { LocalSnapshot } from "./LocalSnapshot";
import { hasSnapshotBridge, querySnapshot, type SnapshotSummary } from "./snapshot";

const pages = { home: "控制台", peers: "路径健康", files: "文件传输", policy: "策略与诊断" };
const scenes = { ready: "已连接", empty: "未入房", reconnecting: "重连中", error: "连接失败" };
type Page = keyof typeof pages;

function DemoContent({ demo, setDemo, page, setPage }: ViewProps & { page: Page; setPage: (p: Page) => void }) {
  const { scene, snapshot } = demo;
  const props = { demo, setDemo };
  return <>
    <div className="notice">
      <Icon name="warn" />
      <span>演示模式：节点、流量和文件任务都是示例，不会建立连接或传输文件。</span>
    </div>
    {unavailable(demo) && <div className="notice" role="alert">
      <Icon name="warn" />
      <span>{scene === "error" ? "模拟服务连接失败。" : "模拟重连中。"}当前显示上次的示例快照，操作已停用。</span>
      <button onClick={() => setDemo(recover)}>模拟恢复</button>
    </div>}
    {snapshot.room_name === null && (page === "peers" || page === "files")
      ? <div className="empty"><p>还没有加入演示房间</p>
          <button className="primary" onClick={() => setPage("home")}>前往控制台</button></div>
      : <>
          {page === "home" && <Console {...props} openPeers={() => setPage("peers")} />}
          {page === "peers" && <Peers {...props} />}
          {page === "files" && <Transfers {...props} />}
          {page === "policy" && <Preferences key={snapshot.room_name === null ? "lobby" : "room"} {...props} />}
        </>}
  </>;
}

export function App() {
  const [page, setPage] = useState<Page>("home");
  const [dark, setDark] = useState(() => matchMedia("(prefers-color-scheme: dark)").matches);
  // No demo state or sample telemetry exists until the user knowingly enables it.
  const [demo, setLocalDemo] = useState<Demo | null>(null);
  const demoEnabled = demo !== null;
  const nativeSnapshot = hasSnapshotBridge();
  const [snapshot, setSnapshot] = useState<SnapshotSummary | null>(null);
  const [requesting, setRequesting] = useState(false);
  const generation = useRef(0);
  const autoRead = useRef(false);
  const setDemo: ViewProps["setDemo"] = next =>
    setLocalDemo(current => current === null ? null : typeof next === "function" ? next(current) : next);

  useEffect(() => {
    document.documentElement.lang = "zh-CN";
  }, []);

  useEffect(() => {
    if (!demoEnabled) return;
    const timer = window.setInterval(() => {
      if (!document.hidden) setLocalDemo(current => current === null ? null : tick(current));
    }, 1000);
    return () => clearInterval(timer);
  }, [demoEnabled]);

  async function refreshSnapshot() {
    const request = ++generation.current;
    setRequesting(true);
    setSnapshot(null);
    try {
      const result = await querySnapshot();
      if (generation.current === request) setSnapshot(result);
    } catch {
      // No stale data or mock success is substituted for a refused or dead daemon.
    } finally {
      if (generation.current === request) setRequesting(false);
    }
  }

  useEffect(() => {
    if (!nativeSnapshot || autoRead.current) return;
    autoRead.current = true;
    void refreshSnapshot();
  }, [nativeSnapshot]);

  function toggleDemo() {
    generation.current++;
    setRequesting(false);
    setSnapshot(null);
    setPage("home");
    setLocalDemo(current => current ? null : room("山谷联机室", "072491", undefined, true));
  }

  return (
    <div className="shell" data-theme={dark ? "dark" : "light"} data-mode={demoEnabled ? "demo" : snapshot ? "snapshot" : "disconnected"}
      onDragOver={e => e.preventDefault()} onDrop={e => e.preventDefault()}>
      <aside>
        <div className="brand">
          <svg width="28" height="28" viewBox="0 0 32 32" aria-hidden="true">
            <rect width="32" height="32" rx="8" fill="currentColor" />
            <path fill="var(--paper)" d="M5 25 14 7h4l9 18h-5l-6-12-6 12Z" />
            <circle cx="16" cy="23" r="2.6" fill="var(--brand-dot)" />
          </svg>
          Ara
        </div>
        <nav aria-label="主导航">
          {(Object.keys(pages) as Page[]).map(key =>
            <button key={key} disabled={!demoEnabled && key !== "home"}
              aria-current={page === key ? "page" : undefined} onClick={() => setPage(key)}>
              <Icon name={key} />{pages[key]}
            </button>)}
        </nav>
        <div className="rail-bottom">
          <div className="connection">
            <strong role="status" className={demo?.scene}>{demo ? "演示 · " + scenes[demo.scene] : snapshot ? "本机快照 · 只读" : "未连接"}</strong>
            {demo?.scene === "ready" && <span className="numeric"><Icon name="up" />示例 {bytes(demo.snapshot.tx_bytes_per_sec)}/s</span>}
          </div>
          <button className="quiet" onClick={() => setDark(!dark)}>
            <Icon name={dark ? "sun" : "moon"} />{dark ? "浅色" : "深色"}模式
          </button>
        </div>
      </aside>

      <main aria-label="Ara Desktop">
        <header>
          <h1>{pages[page]}</h1>
          <div className="actions">
            {demo && <label className="mock">演示场景
              <select aria-label="演示连接场景" value={demo.scene}
                onChange={e => setDemo(scenario(demo, e.currentTarget.value as Scene))}>
                {Object.entries(scenes).map(([key, name]) => <option key={key} value={key}>{name}</option>)}
              </select>
            </label>}
            {!demo && nativeSnapshot && <button disabled={requesting} onClick={() => void refreshSnapshot()}>
              {requesting ? "正在读取快照" : "读取本机快照"}
            </button>}
            <button onClick={toggleDemo}>{demoEnabled ? "退出演示" : "打开演示"}</button>
          </div>
        </header>
        {demo
          ? <DemoContent demo={demo} setDemo={setDemo} page={page} setPage={setPage} />
          : snapshot ? <LocalSnapshot snapshot={snapshot} />
            : <section className="empty" aria-labelledby="connection-required">
                <h2 id="connection-required">尚未连接 Ara 服务</h2>
                <p className="hint" aria-live="polite">{requesting ? "正在验证并读取本机快照。"
                  : nativeSnapshot ? "未取得通过身份验证的本机快照。房间、文件和网络操作均不可用。"
                  : "当前界面尚未接入本机服务，无法读取真实快照。房间、文件和网络操作均不可用。"}</p>
              </section>}
      </main>
    </div>
  );
}
