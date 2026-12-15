import { useState } from "react";
import { applyPolicy, repair, unavailable } from "./mock";
import { diagnostics, validLimit } from "./telemetry";
import { Copy, Icon, type ViewProps } from "./ui";
import type { Mode, Policy } from "./types/generated";

const modes: Record<Mode, string> = { Auto: "自动", LowLatency: "低延迟", Throughput: "吞吐优先" };
const switches = {
  tcp_split: "TCP Split",
  redundancy: "双路冗余",
  disable_offload: "禁用 Offload",
};

export function Preferences({ demo, setDemo }: ViewProps) {
  const { preferred, effective } = demo.snapshot;
  const [policy, setPolicy] = useState<Policy>(preferred);
  const [saved, setSaved] = useState(false);
  const [repaired, setRepaired] = useState(false);
  const [report, setReport] = useState("");
  const disabled = unavailable(demo);
  const valid = validLimit(policy.file_bytes_per_sec);

  function change(patch: Partial<Policy>) {
    setSaved(false);
    setPolicy({ ...policy, ...patch });
  }

  return <>
    <form className="settings" onSubmit={e => {
      e.preventDefault();
      if (disabled || !valid) return;
      setDemo(d => applyPolicy(d, policy));
      setSaved(true);
    }}>
      <fieldset disabled={disabled}>
        <legend>首选策略</legend>
        <div className="modes">
          {(Object.keys(modes) as Mode[]).map(mode =>
            <label key={mode}>
              <input type="radio" name="mode" checked={policy.mode === mode} onChange={() => change({ mode })} />
              {modes[mode]}
            </label>)}
        </div>
        <div className="toggles">
          {(Object.keys(switches) as (keyof typeof switches)[]).map(key =>
            <label key={key}>
              <input type="checkbox" checked={policy[key]} onChange={e => change({ [key]: e.target.checked })} />
              {switches[key]}
            </label>)}
        </div>
        <div className="limit">
          <label>文件上限（B/s）
            <input value={policy.file_bytes_per_sec} inputMode="numeric" aria-invalid={!valid}
              onChange={e => change({ file_bytes_per_sec: e.target.value })} />
          </label>
          <button className="primary" disabled={!valid}>应用偏好</button>
          <span role="status">{saved ? "已应用到模拟环境" : "0 表示不限速"}</span>
        </div>
        {!valid && <p role="alert">请输入 0 到 18446744073709551615 的半角整数，不要加前导零。</p>}
      </fieldset>
    </form>

    <section className="effective">
      <h2>实际生效</h2>
        <dl>
          <div><dt>模式</dt><dd>{modes[effective.mode]}</dd></div>
          <div><dt>TCP Split</dt><dd>{effective.tcp_split ? "开启" : "关闭"}</dd></div>
          <div><dt>双路冗余</dt><dd>{effective.redundancy ? "开启" : "关闭"}</dd></div>
          <div><dt>Offload</dt><dd>{effective.disable_offload ? "关闭" : "开启"}</dd></div>
          <div><dt>文件上限</dt><dd>{effective.file_bytes_per_sec} B/s</dd></div>
        </dl>
        <div className="reasons">
          {preferred.redundancy && <strong><Icon name="warn" />双路冗余熔断：备用路径不稳定。</strong>}
          {preferred.tcp_split && !effective.tcp_split && <span>低延迟模式不启用 TCP Split。</span>}
          {!preferred.disable_offload && <span>模拟设备不支持 Offload。</span>}
          {preferred.file_bytes_per_sec !== effective.file_bytes_per_sec && <span>安全上限为 8 MiB/s。</span>}
        </div>
    </section>

    <section className="diagnostics">
      <h2>网络诊断</h2>
      <div className="actions">
        <button disabled={disabled} onClick={() => { setDemo(repair); setRepaired(true); }}>模拟修复网络</button>
        <button disabled={disabled} onClick={() => setReport(diagnostics(demo.snapshot))}>模拟导出脱敏诊断</button>
      </div>
      {repaired && <p role="status">已模拟刷新状态，未修改设备或路由。安全限制仍生效。</p>}
      {report && <>
        <div className="line"><span>本地预览 · 仅含汇总数据，不写入磁盘</span><Copy key={report} text={report} label="复制报告" /></div>
        <pre>{report}</pre>
      </>}
    </section>
  </>;
}
