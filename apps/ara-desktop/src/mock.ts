import { MiB, validLimit, validRoomCode } from "./telemetry.ts";
import type { PathKind, PeerStatus, Policy, Snapshot, TransferStatus } from "./types/generated";

// Local Mock Adapter: C7 snapshots plus UI-only scenario and sample history.
type MockSnapshot = Snapshot & { preferred: Policy; effective: Policy };
export type Scene = "ready" | "empty" | "reconnecting" | "error";
type Change = { sequence: string; peer: string; from: PathKind; to: PathKind };
export type Demo = {
  scene: Scene;
  code: string;
  snapshot: MockSnapshot;
  history: number[];
  changes: Change[];
  frame: number;
};

const defaults: Policy = {
  mode: "Auto", tcp_split: true, redundancy: true, file_bytes_per_sec: "0", disable_offload: false,
};
export const safetyLimit = 8n * MiB;

function effective(policy: Policy): Policy {
  const limit = BigInt(policy.file_bytes_per_sec);
  return {
    ...policy,
    tcp_split: policy.tcp_split && policy.mode !== "LowLatency",
    redundancy: false, // Simulated open circuit, not a new C7 state.
    disable_offload: true,
    file_bytes_per_sec: (limit && limit < safetyLimit ? limit : safetyLimit).toString(),
  };
}

const paths: PathKind[] = ["Direct", "UdpRelay", "RelayPair", "TcpRelay", "Offline"];
const latency = { Direct: 11, UdpRelay: 26, RelayPair: 48, TcpRelay: 76, Offline: 0 };
const samples = [23, 22, 24, 24, 23, 21, 22, 26, 25, 23, 25, 33, 28, 24, 25,
  26, 24, 23, 25, 26, 26, 28, 30, 26, 24, 23, 25, 25, 23, 24];

// Fixtures use a synthetic 32-byte identity, never an address or a real key.
export const nodeLabel = (id: string) => BigInt("0x" + id).toString().padStart(4, "0");

function peer(index: number, path: PathKind, pathId: string): PeerStatus {
  const delay = latency[path];
  return {
    peer_id: (index + 1).toString(16).padStart(64, "0"), path, path_id: pathId,
    rtt_ms: delay && delay + index % 11,
    jitter_ms: delay && 1 + index % 5,
    loss_ppm: delay && (index * 370) % 12000,
  };
}

function fixtures() {
  return Array.from({ length: 1024 }, (_, i) => {
    const slot = i % 20;
    const route = slot < 5 ? paths[slot] : slot < 17 ? "Direct" : "UdpRelay";
    return peer(i, route, route === "Offline" ? "0" : (1001n + BigInt(i)).toString());
  });
}

const minimum = (a: bigint, b: bigint) => a < b ? a : b;

function aggregate(snapshot: MockSnapshot, advance = false) {
  const policy = snapshot.effective;
  const active = BigInt(snapshot.transfers.filter(t => t.state === "Active").length);
  const allowance = BigInt(policy.file_bytes_per_sec);
  const share = active ? allowance / active : 0n;
  const extra = active ? allowance % active : 0n;
  // Rotate the leftover bytes so a cap below the task count cannot starve later rows.
  const first = active ? BigInt(snapshot.sequence) % active : 0n;
  let rank = 0n;
  let tx = snapshot.room_name ? 48128n : 0n;
  const transfers = snapshot.transfers.map((task): TransferStatus => {
    if (task.state !== "Active") return { ...task, bytes_per_sec: "0" };
    const size = BigInt(task.size);
    const rate = share + ((rank + active - first) % active < extra ? 1n : 0n);
    rank += 1n;
    const done = minimum(size, BigInt(task.persisted) + (advance ? rate : 0n));
    const speed = minimum(rate, size - done);
    if (!task.incoming) tx += speed;
    return {
      ...task, persisted: done.toString(), bytes_per_sec: speed.toString(),
      state: done === size ? "Complete" : "Active",
    };
  });
  return { ...snapshot, transfers, tx_bytes_per_sec: tx.toString() };
}

export function create(name: string, policy: Policy): Demo {
  const fixture = Math.floor(Math.random() * 1000000).toString().padStart(6, "0");
  return room(name, fixture, policy);
}

export function room(name: string, code: string, preferred: Policy = defaults, examples = false): Demo {
  if (!validRoomCode(code) || !name.trim()) throw new Error("Invalid demo room");
  const peers = fixtures();
  const transfers: TransferStatus[] = [
    { transfer_id: "9007199254740993", peer_id: peers[0].peer_id, display_name: "高原地形包.zip",
      size: (8192n * MiB).toString(), persisted: (2985n * MiB).toString(), incoming: false, state: "Active", bytes_per_sec: "0" },
    { transfer_id: "9007199254740994", peer_id: peers[1].peer_id, display_name: "回放素材.mov",
      size: (760n * MiB).toString(), persisted: (487n * MiB).toString(), incoming: true, state: "Paused", bytes_per_sec: "0" },
    { transfer_id: "9007199254740995", peer_id: peers[2].peer_id, display_name: "战术标记.json",
      size: "6527", persisted: "0", incoming: true, state: "Offered", bytes_per_sec: "0" },
  ];
  return {
    scene: "ready", code, changes: [], history: samples, frame: 0,
    snapshot: aggregate({
      sequence: "9007199254740993", room_name: name.trim(), preferred, effective: effective(preferred),
      peers, transfers: examples ? transfers : [], tx_bytes_per_sec: "0", game_p99_ms: samples[samples.length - 1],
    }),
  };
}

export function scenario(demo: Demo, scene: Scene): Demo {
  const { preferred } = demo.snapshot;
  if (scene === "empty") {
    return {
      ...demo, scene, code: "", changes: [], history: [],
      snapshot: { ...demo.snapshot, room_name: null, peers: [], transfers: [], game_p99_ms: 0, tx_bytes_per_sec: "0" },
    };
  }
  if (scene === "ready" && demo.snapshot.room_name === null) {
    return room("山谷联机室", "072491", preferred, true);
  }
  return { ...demo, scene };
}

export function recover(demo: Demo): Demo {
  return { ...demo, scene: demo.snapshot.room_name === null ? "empty" : "ready" };
}

export function tick(demo: Demo): Demo {
  if (demo.scene !== "ready") return demo;
  const { snapshot: s, history } = demo;
  const sequence = (BigInt(s.sequence) + 1n).toString();
  const game_p99_ms = samples[demo.frame % samples.length];
  const frame = demo.frame + 1;
  let { changes } = demo;
  let peers = s.peers;
  if (frame % 4 === 0) {
    peers = s.peers.slice();
    const i = 5 + (frame / 4) % 4;
    const prev = peers[i];
    const to = paths[(paths.indexOf(prev.path) + 1) % 4];
    peers[i] = peer(i, to, sequence);
    changes = [{ sequence, peer: prev.peer_id, from: prev.path, to }, ...changes].slice(0, 5);
  }
  return {
    ...demo, frame, changes, history: [...history.slice(1), game_p99_ms],
    snapshot: aggregate({ ...s, peers, sequence, game_p99_ms }, true),
  };
}

export function repair(demo: Demo): Demo {
  // Simulate a fresh snapshot from the local fixture; never write networking state.
  return applyPolicy(demo, demo.snapshot.preferred);
}

export function applyPolicy(demo: Demo, preferred: Policy): Demo {
  if (!validLimit(preferred.file_bytes_per_sec) || unavailable(demo)) return demo;
  return { ...demo, snapshot: aggregate({ ...demo.snapshot, preferred, effective: effective(preferred) }) };
}

export const unavailable = (demo: Demo) => demo.scene === "error" || demo.scene === "reconnecting";

export type TaskAction = "pause" | "resume" | "cancel" | "accept" | "decline";
const transitions: Record<TaskAction, Partial<Record<TransferStatus["state"], TransferStatus["state"]>>> = {
  pause: { Active: "Paused" }, resume: { Paused: "Active" },
  cancel: { Paused: "Cancelled", Active: "Cancelled" },
  accept: { Offered: "Active" }, decline: { Offered: "Cancelled" },
};

export function updateTask(demo: Demo, id: string, action: TaskAction): Demo {
  if (demo.scene !== "ready") return demo;
  const transfers = demo.snapshot.transfers.map(task => {
    const state = task.transfer_id === id && transitions[action][task.state];
    return state ? { ...task, state } : task;
  });
  return { ...demo, snapshot: aggregate({ ...demo.snapshot, transfers }) };
}

export function checkFile(file: Pick<File, "name" | "size">) {
  if (!file.name.trim() || /[\\/\u0000-\u001f]/.test(file.name)) return "文件名无效，请重新选择。";
  if (!Number.isSafeInteger(file.size) || file.size < 1) return "请选取非空、大小可精确表示的文件。";
  return "";
}

export function send(demo: Demo, peer_id: string, file: Pick<File, "name" | "size">): Demo {
  const s = demo.snapshot;
  if (demo.scene !== "ready" || checkFile(file) || s.transfers.length >= 32 ||
      !s.peers.some(p => p.peer_id === peer_id && p.path !== "Offline")) return demo;
  const transfers: TransferStatus[] = [...s.transfers, {
    transfer_id: (BigInt(s.transfers.at(-1)?.transfer_id ?? "0") + 1n).toString(), peer_id,
    display_name: file.name, size: BigInt(file.size).toString(), persisted: "0",
    bytes_per_sec: "0", state: "Active", incoming: false,
  }];
  return { ...demo, snapshot: aggregate({ ...s, transfers }) };
}
