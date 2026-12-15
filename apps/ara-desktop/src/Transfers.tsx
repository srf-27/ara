import { useRef, useState } from "react";
import { checkFile, nodeLabel, send, updateTask, type TaskAction } from "./mock";
import { bytes, progress } from "./telemetry";
import { Icon, type ViewProps } from "./ui";
import type { TransferState } from "./types/generated";

const states: Record<TransferState, string> = {
  Active: "传输中", Offered: "等待接受", Paused: "已暂停",
  Cancelled: "已取消", Failed: "失败", Complete: "完成",
};

const actions: Record<TransferState, TaskAction[]> = {
  Active: ["pause", "cancel"], Paused: ["resume", "cancel"], Offered: ["accept", "decline"],
  Cancelled: [], Failed: [], Complete: [],
};
const labels = { pause: "暂停", resume: "继续", accept: "接受", cancel: "取消", decline: "拒绝" };

function focusOnRemoval(button: HTMLButtonElement | null) {
  if (!button) return;
  return () => {
    if (button === document.activeElement) button.closest("li")?.focus({ preventScroll: true });
  };
}

export function Transfers({ demo, setDemo }: ViewProps) {
  const [target, setTarget] = useState("0001");
  const [error, setError] = useState("");
  const [drag, setDrag] = useState(false);
  const picker = useRef<HTMLInputElement>(null);
  const { peers, transfers } = demo.snapshot;
  const enabled = demo.scene === "ready";
  const full = transfers.length >= 32;
  const recipient = peers.find(peer => nodeLabel(peer.peer_id) === target && peer.path !== "Offline");

  function add(files: FileList) {
    if (!enabled || full) return;
    if (!recipient) return setError("请填写 4 位在线节点编号。");
    if (files.length !== 1) return setError("每次仅支持一个文件，不支持文件夹或链接。");
    const { name, size } = files[0];
    const file = { name, size };
    const reason = checkFile(file);
    setError(reason);
    if (!reason) setDemo(d => send(d, recipient.peer_id, file));
  }

  return <>
    <section className="sender" aria-label="模拟发送">
      <label>发往节点<input value={target} inputMode="numeric" disabled={!enabled || full}
        aria-invalid={!recipient} onChange={e => { setTarget(e.target.value); setError(""); }} /></label>
      <input hidden type="file" ref={picker} onChange={e => {
        const input = e.currentTarget;
        if (input.files?.length) add(input.files);
        input.value = "";
      }} />
      <button className={drag ? "drop over" : "drop"}
        disabled={!enabled || full} onClick={() => recipient ? picker.current?.click() : setError("请填写 4 位在线节点编号。")}
        onDragOver={e => { e.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)}
        onDrop={e => { e.preventDefault(); setDrag(false); add(e.dataTransfer.files); }}>
        <Icon name="add" />选择文件，或拖到这里
      </button>
    </section>
    {full ? <p role="alert">本房间模拟任务已达 32 项上限，可重新入房。</p>
      : !recipient || error ? <p role="alert">{!recipient ? "请填写 4 位在线节点编号。" : error}</p>
      : <p className="hint">只使用文件名和大小，不读取内容，不实际收发。按 1 MiB 模拟分块。</p>}
    {!transfers.length && <p className="empty">尚无传输任务</p>}
    <ul className="tasks">
      {transfers.map(task => {
        const { transfer_id: id, state } = task;
        const { percent, chunks, total } = progress(task);
        const context = task.display_name + " · 节点 " + nodeLabel(task.peer_id);
        return <li key={id} tabIndex={-1} aria-label={context + " · " + states[state]}>
          <div className="line">
            <h2><bdi>{task.display_name}</bdi></h2>
            <strong className={state} role="status">{states[state]}</strong>
          </div>
          <div className="line meta">
            <span>{task.incoming ? "来自" : "发往"}节点 {nodeLabel(task.peer_id)}</span>
            {state === "Active" && <span>{bytes(task.bytes_per_sec)}/s</span>}
          </div>
          <div className="progress">
            <progress max={100} value={percent.toString()} aria-label={"模拟持久化进度：" + task.display_name} />
            <strong>{percent.toString()}%</strong>
          </div>
          <div className="line">
            <span className="meta" title={task.persisted + " / " + task.size + " B"}>已持久化 {bytes(task.persisted)} / {bytes(task.size)} · 分块 {chunks.toString()} / {total.toString()}</span>
            <div className="actions">
              {actions[state].map(kind =>
                <button key={kind === "cancel" || kind === "decline" ? "stop" : "primary"}
                  ref={focusOnRemoval} disabled={!enabled} aria-label={labels[kind] + "：" + context}
                  onClick={() => setDemo(d => updateTask(d, id, kind))}>{labels[kind]}</button>)}
            </div>
          </div>
        </li>;
      })}
    </ul>
  </>;
}
