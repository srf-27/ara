import { useState, type Dispatch, type SetStateAction } from "react";
import type { Demo } from "./mock";
import type { PathKind } from "./types/generated";

export type ViewProps = { demo: Demo; setDemo: Dispatch<SetStateAction<Demo>> };

const icons = {
  home: "M3 4h7v7H3zM14 4h7v4h-7zM14 12h7v8h-7zM3 15h7v5H3z",
  peers: "M9 6a3 3 0 1 0 6 0 3 3 0 1 0-6 0M2 18a3 3 0 1 0 6 0 3 3 0 1 0-6 0M16 18a3 3 0 1 0 6 0 3 3 0 1 0-6 0M10 9l-3 5m7-5 3 5M9 18h6",
  files: "M7 21V4m-5 5 5-5 5 5m5-6v17m-5-5 5 5 5-5",
  policy: "M4 6h9m5 0h2M4 12h3m5 0h8M4 18h9m5 0h2M13 4v4m-6 2v4m6 2v4",
  copy: "M9 9h11v12H9zM5 15H3V3h11v2",
  sun: "M12 2v2m0 16v2m10-10h-2M4 12H2m3-7 1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5M7 12a5 5 0 1 0 10 0 5 5 0 1 0-10 0",
  moon: "M21 14A9 9 0 0 1 10 3a9 9 0 1 0 11 11Z",
  up: "M12 20V4m-6 6 6-6 6 6",
  right: "M4 12h16m-6-6 6 6-6 6",
  room: "M4 20V5L15 3v17M2 20h20M15 6h5v14M11 12v1",
  add: "M12 5v14M5 12h14",
  warn: "M12 3 2 21h20L12 3ZM12 10v4m0 3v.5",
};

export function Icon({ name }: { name: keyof typeof icons }) {
  return <svg className="icon" aria-hidden="true" viewBox="0 0 24 24">
    <path d={icons[name]} />
  </svg>;
}

export const routes: Record<PathKind, string> = {
  Direct: "直连", UdpRelay: "UDP 中继", RelayPair: "R1 → R2", TcpRelay: "TCP 443 降级", Offline: "离线",
};

export function Route({ path }: { path: PathKind }) {
  return <span className={"route " + path}><i aria-hidden="true" />{routes[path]}</span>;
}

export function Copy({ text, label }: { text: string; label: string }) {
  const [message, setMessage] = useState("");
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setMessage("已复制");
    } catch {
      setMessage("复制失败，请选中文本手动复制");
    }
  }
  return <span className="copy">
    <button className="quiet" onClick={copy}><Icon name="copy" />{label}</button>
    <span role="status">{message}</span>
  </span>;
}
