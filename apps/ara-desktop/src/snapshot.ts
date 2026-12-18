import { validLimit } from "./telemetry.ts";

export type SnapshotSummary = {
  sequence: string;
  room_name: string | null;
  peer_count: number;
  transfer_count: number;
  tx_bytes_per_sec: string;
  game_p99_ms: number;
  first_peer_id: string | null;
  first_path_id: string | null;
  first_transfer_id: string | null;
};

// The read-only idle service cannot have observed game traffic. Only there
// does the default zero represent absence; other snapshots carry no sample count.
export function localGameP99Ms(snapshot: Pick<SnapshotSummary, "room_name" | "peer_count" | "game_p99_ms">): number | null {
  return snapshot.room_name === null && snapshot.peer_count === 0 && snapshot.game_p99_ms === 0
    ? null
    : snapshot.game_p99_ms;
}

type SnapshotBridge = { core: { invoke(command: "get_snapshot"): Promise<unknown> } };
const bridge = () => (globalThis as typeof globalThis & { __TAURI__?: SnapshotBridge }).__TAURI__;
export const hasSnapshotBridge = (): boolean => typeof bridge()?.core?.invoke === "function";

function decimal(value: unknown): value is string {
  return typeof value === "string" && validLimit(value);
}

function count(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

export function isSnapshotSummary(value: unknown): value is SnapshotSummary {
  if (typeof value !== "object" || value === null) return false;
  const s = value as Partial<SnapshotSummary>;
  const peer = s.first_peer_id;
  return decimal(s.sequence) && s.sequence !== "0"
    && (s.room_name === null || typeof s.room_name === "string")
    && count(s.peer_count) && count(s.transfer_count)
    && decimal(s.tx_bytes_per_sec) && count(s.game_p99_ms)
    && (s.peer_count === 0
        ? peer === null && s.first_path_id === null
        : typeof peer === "string" && /^[0-9a-f]{64}$/.test(peer) && decimal(s.first_path_id))
    && (s.transfer_count === 0 ? s.first_transfer_id === null : decimal(s.first_transfer_id) && s.first_transfer_id !== "0");
}

export async function querySnapshot(): Promise<SnapshotSummary> {
  const summary = await bridge()?.core.invoke("get_snapshot");
  if (!isSnapshotSummary(summary)) throw new Error("snapshot unavailable");
  return summary;
}
