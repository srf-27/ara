import type { Snapshot, TransferStatus } from "./types/generated";

export const MiB = 1048576n;
export const validRoomCode = (input: string) => /^[0-9]{6}$/.test(input);

export function validLimit(input: string) {
  return /^(0|[1-9][0-9]{0,19})$/.test(input) && BigInt(input) <= 18446744073709551615n;
}

const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] as const;

export function bytes(value: string) {
  const count = BigInt(value);
  let scale = 1n;
  let index = 0;
  while (index < units.length - 1 && count >= scale * 1024n) {
    scale *= 1024n;
    index++;
  }
  if (index === 0) return value + " B";
  // Truncate: don't report a whole unit until it's durable.
  const tenths = count * 10n / scale;
  return tenths / 10n + "." + tenths % 10n + " " + units[index];
}

export function progress(task: TransferStatus) {
  const size = BigInt(task.size);
  const done = BigInt(task.persisted);
  return {
    percent: size ? done * 100n / size : task.state === "Complete" ? 100n : 0n,
    chunks: done === size ? (size + MiB - 1n) / MiB : done / MiB,
    total: (size + MiB - 1n) / MiB,
  };
}

// Export only aggregate values; never serialize a snapshot, grant or user input.
export function diagnostics(snapshot: Snapshot) {
  return JSON.stringify({
    simulation: true,
    online: snapshot.peers.filter(p => p.path !== "Offline").length,
    tasks: snapshot.transfers.length,
    game_p99_ms: snapshot.game_p99_ms,
    tx_bytes_per_sec: snapshot.tx_bytes_per_sec,
    effective_mode: snapshot.effective?.mode,
  }, null, 2);
}
