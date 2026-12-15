import { useEffect, useState } from "react";
import { Console } from "./Console";
import { Peers } from "./Peers";
import { Transfers } from "./Transfers";
import { Preferences } from "./Preferences";
import { recover, room, scenario, tick, unavailable, type Scene } from "./mock";
import { bytes } from "./telemetry";
import { Icon } from "./ui";

const pages = { home: "控制台", peers: "路径健康", files: "文件传输", policy: "策略与诊断" };
const scenes = { ready: "已连接", empty: "未入房", reconnecting: "重连中", error: "连接失败" };
type Page = keyof typeof pages;

export function App() {
  const [page, setPage] = useState<Page>("home");
  const [dark, setDark] = useState(() => matchMedia("(prefers-color-scheme: dark)").matches);
  const [demo, setDemo] = useState(() => room("山谷联机室", "072491", undefined, true));
  const { scene, snapshot } = demo;
  const props = { demo, setDemo };

  useEffect(() => {
    document.documentElement.lang = "zh-CN";
    const timer = window.setInterval(() => {
      if (!document.hidden) setDemo(tick);
    }, 1000);
    return () => clearInterval(timer);
  }, []);

  return (
    <div className="shell" data-theme={dark ? "dark" : "light"}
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
            <button key={key} aria-current={page === key ? "page" : undefined} onClick={() => setPage(key)}>
              <Icon name={key} />{pages[key]}
            </button>)}
        </nav>
        <div className="rail-bottom">
          <div className="connection">
            <strong role="status" className={scene}>{scenes[scene]}</strong>
            {scene === "ready" && <span className="numeric"><Icon name="up" />{bytes(snapshot.tx_bytes_per_sec)}/s</span>}
          </div>
          <button className="quiet" onClick={() => setDark(!dark)}>
            <Icon name={dark ? "sun" : "moon"} />{dark ? "浅色" : "深色"}模式
          </button>
        </div>
      </aside>

      <main aria-label="Ara Desktop">
        <header>
          <h1>{pages[page]}</h1>
          <label className="mock">本地模拟
            <select aria-label="模拟连接场景" value={scene}
              onChange={e => setDemo(scenario(demo, e.currentTarget.value as Scene))}>
              {Object.entries(scenes).map(([key, name]) => <option key={key} value={key}>{name}</option>)}
            </select>
          </label>
        </header>

        {unavailable(demo) && <div className="notice" role="alert">
          <Icon name="warn" />
          <span>{scene === "error" ? "无法连接模拟服务。" : "正在等待重新连接。"}当前为上次快照，操作已停用。</span>
          <button onClick={() => setDemo(recover)}>模拟恢复</button>
        </div>}

        {snapshot.room_name === null && (page === "peers" || page === "files")
          ? <div className="empty"><p>还没有加入房间</p>
              <button className="primary" onClick={() => setPage("home")}>前往控制台</button></div>
          : <>
              {page === "home" && <Console {...props} openPeers={() => setPage("peers")} />}
              {page === "peers" && <Peers {...props} />}
              {page === "files" && <Transfers {...props} />}
              {page === "policy" && <Preferences key={snapshot.room_name === null ? "lobby" : "room"} {...props} />}
            </>}
      </main>
    </div>
  );
}
