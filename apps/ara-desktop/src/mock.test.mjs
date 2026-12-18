// node --experimental-strip-types --test apps/ara-desktop/src/mock.test.mjs
import assert from "node:assert/strict";
import test from "node:test";
import { applyPolicy, checkFile, create, recover, repair, room, scenario, send, tick, updateTask } from "./mock.ts";
import { bytes, diagnostics, progress, validLimit, validRoomCode } from "./telemetry.ts";
import { isSnapshotSummary, localGameP99Ms } from "./snapshot.ts";

const demo = room("fixture-name", "000027", undefined, true);
const { preferred, transfers, peers } = demo.snapshot;

test("room codes are six ASCII digits; decimal u64s are canonical", () => {
  assert.ok(validRoomCode(demo.code));
  assert.ok(validRoomCode(create("local", preferred).code));
  assert.throws(() => room("  ", demo.code));
  for (const input of ["", "12345", "1234567", "１２３４５６", "12345a", "000027 "]) {
    assert.equal(validRoomCode(input), false);
  }
  for (const input of ["", "01", " 1", "1.0", "-1", "+1", "1e3", "18446744073709551616"]) {
    assert.equal(validLimit(input), false);
  }
  assert.ok(validLimit("18446744073709551615") && validLimit("0"));
  assert.equal(tick(demo).snapshot.sequence, "9007199254740994");
  const size = "18446744073709551615";
  assert.equal(progress({ size, persisted: "18446744073709551614" }).percent, 99n);
  assert.deepEqual(progress({ size, persisted: size }), { percent: 100n, chunks: 17592186044416n, total: 17592186044416n });
});

test("bounded path history and stale scenario freeze", () => {
  assert.equal(peers.length, 1024);
  assert.equal(new Set(peers.map(p => p.peer_id)).size, peers.length);
  assert.ok(peers.every(p => /^[a-f0-9]{64}$/.test(p.peer_id)));
  assert.equal(new Set(peers.map(p => p.path)).size, 5);
  let state = demo;
  for (let i = 0; i < 40; i++) state = tick(state);
  assert.equal(state.changes.length, 5);
  assert.equal(state.history.length, 30);
  assert.equal(state.history.at(-1), state.snapshot.game_p99_ms);
  for (const scene of ["reconnecting", "error"]) {
    const stale = scenario(state, scene);
    assert.equal(tick(stale), stale);
    assert.equal(updateTask(stale, transfers[0].transfer_id, "cancel"), stale);
    assert.equal(applyPolicy(stale, preferred), stale);
    assert.deepEqual(recover(stale), state);
  }
  const lobby = scenario(state, "empty");
  assert.equal(lobby.code, "");
  assert.equal(lobby.snapshot.peers.length + lobby.snapshot.transfers.length, 0);
});

test("reconnect and failure preserve the empty lobby until an explicit new room action", () => {
  const lobby = scenario(demo, "empty");
  for (const scene of ["reconnecting", "error"]) {
    const stale = scenario(lobby, scene);
    assert.equal(stale.snapshot, lobby.snapshot);
    assert.equal(stale.code, "");
    assert.equal(stale.snapshot.room_name, null);
    assert.deepEqual(stale.history, []);
    assert.deepEqual(stale.changes, []);
    assert.equal(diagnostics(stale.snapshot), diagnostics(lobby.snapshot));
    assert.deepEqual(recover(stale), lobby);
    assert.equal(recover(stale).snapshot, lobby.snapshot);
    assert.equal(scenario(stale, "ready").snapshot.peers.length, 1024);
  }
});

test("mock transfers cannot resume cancelled tasks or read files", () => {
  const id = transfers[0].transfer_id;
  const paused = tick(updateTask(demo, id, "pause"));
  assert.equal(paused.snapshot.transfers[0].persisted, transfers[0].persisted);
  const resumed = tick(updateTask(paused, id, "resume"));
  assert.ok(BigInt(resumed.snapshot.transfers[0].persisted) > BigInt(transfers[0].persisted));
  const cancelled = updateTask(resumed, id, "cancel");
  assert.equal(updateTask(cancelled, id, "resume").snapshot.transfers[0].state, "Cancelled");
  assert.equal(tick(updateTask(demo, transfers[2].transfer_id, "accept")).snapshot.transfers[2].state, "Complete");
  assert.equal(updateTask(demo, transfers[2].transfer_id, "decline").snapshot.transfers[2].state, "Cancelled");
  const file = { name: "fixture.zip", size: 1258291 };
  assert.ok(checkFile({ ...file, name: "../name" }));
  assert.ok(checkFile({ ...file, size: 0 }));
  assert.ok(checkFile({ ...file, size: Number.MAX_SAFE_INTEGER + 1 }));
  assert.equal(send(demo, peers[4].peer_id, file), demo);
  let fresh = room("fixture", demo.code);
  for (let i = 0; i < 32; i++) fresh = send(fresh, peers[0].peer_id, file);
  assert.equal(fresh.snapshot.transfers.length, 32);
  assert.equal(send(fresh, peers[0].peer_id, file), fresh);
  for (let i = 0; i < 6; i++) fresh = tick(fresh);
  assert.ok(fresh.snapshot.transfers.every(t => t.state === "Complete" && t.persisted === "1258291"));
});

test("safety limits survive repair and diagnostics only include aggregate fields", () => {
  const policy = { ...preferred, mode: "LowLatency", file_bytes_per_sec: "5" };
  const limited = repair(applyPolicy(updateTask(demo, transfers[1].transfer_id, "resume"), policy));
  const { snapshot } = limited;
  assert.equal(snapshot.preferred, policy);
  assert.deepEqual(snapshot.effective, { ...policy, tcp_split: false, redundancy: false, disable_offload: true });
  assert.equal(snapshot.transfers.reduce((sum, t) => sum + BigInt(t.bytes_per_sec), 0n), 5n);
  assert.equal(applyPolicy(demo, { ...policy, file_bytes_per_sec: "01" }), demo);
  assert.equal(applyPolicy(demo, { ...policy, file_bytes_per_sec: "18446744073709551615" }).snapshot.effective.file_bytes_per_sec, "8388608");
  const exported = JSON.parse(diagnostics(snapshot));
  assert.deepEqual(exported, { simulation: true, online: 973, tasks: 3, game_p99_ms: 24,
    tx_bytes_per_sec: "48130", effective_mode: "LowLatency" });
});

test("one byte per second rotates among three active tasks without exceeding the cap", () => {
  let state = applyPolicy(demo, { ...preferred, file_bytes_per_sec: "1" });
  state = updateTask(state, transfers[1].transfer_id, "resume");
  state = updateTask(state, transfers[2].transfer_id, "accept");
  for (let second = 0; second < 3; second++) {
    state = tick(state);
    assert.equal(state.snapshot.transfers.reduce((sum, t) => sum + BigInt(t.bytes_per_sec), 0n), 1n);
  }
  state.snapshot.transfers.forEach((t, i) => assert.equal(BigInt(t.persisted) - BigInt(transfers[i].persisted), 1n));
});

test("read-only incoming snapshot preserves decimal u64 values without Number coercion", () => {
  const incoming = {
    sequence: "9007199254740993", room_name: null, peer_count: 1, transfer_count: 1,
    tx_bytes_per_sec: "18446744073709551615", game_p99_ms: 17,
    first_peer_id: "aa".repeat(32), first_path_id: "18446744073709551615",
    first_transfer_id: "9007199254740997",
  };
  assert.equal(isSnapshotSummary(incoming), true);
  for (const invalid of [
    { ...incoming, sequence: Number(incoming.sequence) },
    { ...incoming, tx_bytes_per_sec: "18446744073709551616" },
    { ...incoming, first_path_id: "01" },
    { ...incoming, first_peer_id: "AA".repeat(32) },
    { ...incoming, first_transfer_id: "0" },
    { ...incoming, peer_count: 0 },
  ]) assert.equal(isSnapshotSummary(invalid), false);
});

test("idle local snapshots do not turn an absent game sample into zero latency", () => {
  const idle = { room_name: null, peer_count: 0, game_p99_ms: 0 };
  assert.equal(localGameP99Ms(idle), null);
  assert.equal(localGameP99Ms({ ...idle, room_name: "room" }), 0);
  assert.equal(localGameP99Ms({ ...idle, peer_count: 1 }), 0);
  assert.equal(localGameP99Ms({ ...idle, game_p99_ms: 17 }), 17);
});

test("IEC units preserve exact BigInt boundaries and do not round up", () => {
  assert.equal(bytes("0"), "0 B");
  assert.equal(bytes("1023"), "1023 B");
  const names = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
  for (const [i, unit] of names.entries()) {
    const scale = 1024n ** BigInt(i + 1);
    assert.equal(bytes(scale.toString()), "1.0 " + unit);
    if (i > 0) assert.equal(bytes((scale - 1n).toString()), "1023.9 " + names[i - 1]);
    assert.equal(bytes((scale + scale / 2n).toString()), "1.5 " + unit);
  }
  assert.equal(bytes("9007199254740995"), "8.0 PiB");
  assert.equal(bytes("18446744073709551615"), "15.9 EiB");
});
