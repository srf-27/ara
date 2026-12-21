#!/usr/bin/env python3
"""Independent S2-3A Relay matrix evaluator.

Implements docs/architecture/acceptance.md#s2-3a-中继 and
docs/architecture/evidence.md#s2-3a.

Exit codes:
  0: REVIEW_REQUIRED (complete 8C/16GiB/10GbE physical matrix + all 7 security checks)
  1: FAIL (any hard threshold, memory, queue, coverage, conservation, MAC CPU, or security failure)
  2: INVALID (malformed, duplicate, missing, or unregistered evidence)
  3: BLOCKED (valid checks passed so far, but physical hardware / perf counters are absent)

Priority: FAIL (1) > INVALID (2) > BLOCKED (3) > REVIEW_REQUIRED (0).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

REQUIRED_ARMS = tuple(
    arm
    for frame_bytes in (1200, 64)
    for arm in (
        (1, frame_bytes, "healthy"),
        (1, frame_bytes, "slow10"),
        (2, frame_bytes, "healthy"),
        (2, frame_bytes, "slow10_r1"),
        (2, frame_bytes, "slow10_r2"),
        (2, frame_bytes, "slow10_both"),
    )
)
SLOW_MODES = ("slow10", "slow10_r1", "slow10_r2", "slow10_both")
SECURITY_CLASSES = (
    "unverified",
    "revoked",
    "expired",
    "wrong_dir",
    "tampered",
    "replayed",
    "third_hop",
)
VALID_ENVS = ("linux_physical", "linux_vm", "windows", "loopback")

NS_PER_SEC = 1_000_000_000
WARMUP_MIN_NS = 30 * NS_PER_SEC
WINDOW_MIN_NS = 180 * NS_PER_SEC
REQUIRED_ALLOCATIONS = 100_000
REQUIRED_ROUTES = 500_000
STATE_MAX_BYTES = 512 * 1024 * 1024
EGRESS_MAX_BYTES = 256 * 1024 * 1024
DEST_MAX_PACKETS = 32
DEST_MAX_BYTES = 64 * 1024
BATCH_MAX_ATTEMPTS = 64


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key: {k!r}")
        obj[k] = v
    return obj


def _reject_const(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {token}")


def _is_nonneg_int(v: Any) -> bool:
    return type(v) is int and v >= 0


def _is_pos_int(v: Any) -> bool:
    return type(v) is int and v > 0


def _check_arm(
    rec: dict[str, Any],
    hw_counters: bool,
    fails: list[str],
    invalids: list[str],
    blocked: list[str],
) -> None:
    aid = str(rec.get("arm_id", "?"))
    hops = rec.get("hops")
    frame_bytes = rec.get("frame_bytes")
    mode = rec.get("mode")
    int_fields = (
        "warmup_ns",
        "window_ns",
        "allocations",
        "routes",
        "route_min_hits",
        "route_max_hits",
        "injected_frames",
        "healthy_delivered_frames",
        "alloc_renewals",
        "route_renewals",
        "state_peak_bytes",
        "egress_pending_peak_bytes",
        "max_dest_pending_packets",
        "max_dest_pending_bytes",
        "max_batch_attempts",
    )
    for k in int_fields:
        if k not in rec or not _is_nonneg_int(rec[k]):
            invalids.append(f"arm {aid}: missing/invalid int {k}={rec.get(k)!r}")

    if _is_nonneg_int(rec.get("warmup_ns")) and rec["warmup_ns"] < WARMUP_MIN_NS:
        fails.append(f"arm {aid}: warmup_ns={rec['warmup_ns']} < {WARMUP_MIN_NS}")
    window_ns = rec.get("window_ns") if _is_pos_int(rec.get("window_ns")) else None
    if _is_nonneg_int(rec.get("window_ns")) and rec["window_ns"] < WINDOW_MIN_NS:
        fails.append(f"arm {aid}: window_ns={rec['window_ns']} < {WINDOW_MIN_NS}")

    if _is_nonneg_int(rec.get("allocations")) and rec["allocations"] < REQUIRED_ALLOCATIONS:
        fails.append(f"arm {aid}: allocations={rec['allocations']} < {REQUIRED_ALLOCATIONS}")
    if _is_nonneg_int(rec.get("routes")) and rec["routes"] < REQUIRED_ROUTES:
        fails.append(f"arm {aid}: routes={rec['routes']} < {REQUIRED_ROUTES}")

    rmin = rec.get("route_min_hits")
    rmax = rec.get("route_max_hits")
    routes = rec.get("routes") if _is_nonneg_int(rec.get("routes")) else None
    allocs = rec.get("allocations") if _is_nonneg_int(rec.get("allocations")) else None
    inj = rec.get("injected_frames") if _is_nonneg_int(rec.get("injected_frames")) else None
    deliv = rec.get("healthy_delivered_frames") if _is_nonneg_int(rec.get("healthy_delivered_frames")) else None

    if _is_nonneg_int(rmin) and _is_nonneg_int(rmax):
        if rmin < 1:
            fails.append(f"arm {aid}: route_min_hits={rmin} < 1 (incomplete route coverage)")
        if rmax < rmin or rmax - rmin > 1:
            fails.append(f"arm {aid}: uneven route rotation min={rmin} max={rmax}")
        if routes is not None and routes > 0 and inj is not None:
            if routes * rmin > inj or inj > routes * rmax:
                fails.append(f"arm {aid}: route hits [{rmin}, {rmax}] * {routes} inconsistent with injected_frames={inj}")

    if window_ns is not None and allocs is not None and _is_nonneg_int(rec.get("alloc_renewals")):
        min_alloc_ren = allocs * (window_ns // (120 * NS_PER_SEC))
        if rec["alloc_renewals"] == 0 or rec["alloc_renewals"] < min_alloc_ren:
            fails.append(f"arm {aid}: alloc_renewals={rec['alloc_renewals']} < required {max(1, min_alloc_ren)}")
    if window_ns is not None and routes is not None and _is_nonneg_int(rec.get("route_renewals")):
        min_route_ren = routes * (window_ns // (60 * NS_PER_SEC))
        if rec["route_renewals"] == 0 or rec["route_renewals"] < min_route_ren:
            fails.append(f"arm {aid}: route_renewals={rec['route_renewals']} < required {max(1, min_route_ren)}")

    if _is_nonneg_int(rec.get("state_peak_bytes")) and rec["state_peak_bytes"] > STATE_MAX_BYTES:
        fails.append(f"arm {aid}: state_peak_bytes={rec['state_peak_bytes']} > {STATE_MAX_BYTES}")
    if _is_nonneg_int(rec.get("egress_pending_peak_bytes")) and rec["egress_pending_peak_bytes"] > EGRESS_MAX_BYTES:
        fails.append(f"arm {aid}: egress_pending_peak_bytes={rec['egress_pending_peak_bytes']} > {EGRESS_MAX_BYTES}")
    if _is_nonneg_int(rec.get("max_dest_pending_packets")) and rec["max_dest_pending_packets"] > DEST_MAX_PACKETS:
        fails.append(f"arm {aid}: max_dest_pending_packets={rec['max_dest_pending_packets']} > {DEST_MAX_PACKETS}")
    if _is_nonneg_int(rec.get("max_dest_pending_bytes")) and rec["max_dest_pending_bytes"] > DEST_MAX_BYTES:
        fails.append(f"arm {aid}: max_dest_pending_bytes={rec['max_dest_pending_bytes']} > {DEST_MAX_BYTES}")
    if _is_nonneg_int(rec.get("max_batch_attempts")) and rec["max_batch_attempts"] > BATCH_MAX_ATTEMPTS:
        fails.append(f"arm {aid}: max_batch_attempts={rec['max_batch_attempts']} > {BATCH_MAX_ATTEMPTS}")

    if window_ns is not None and inj is not None and deliv is not None:
        if deliv > inj:
            fails.append(f"arm {aid}: healthy_delivered_frames={deliv} > injected_frames={inj}")
        if frame_bytes == 1200:
            if inj < 150_000_000:
                fails.append(f"arm {aid}: 1200B injected_frames={inj} < 150000000")
            if inj * 1200 * 8 * NS_PER_SEC < 8_000_000_000 * window_ns:
                fails.append(f"arm {aid}: 1200B injection below 8 Gbps")
            if deliv * 1200 * 8 * NS_PER_SEC < 7_000_000_000 * window_ns:
                fails.append(f"arm {aid}: 1200B healthy delivery below 7 Gbps")
        elif frame_bytes == 64:
            if inj < 216_000_000:
                fails.append(f"arm {aid}: 64B injected_frames={inj} < 216000000")
            if inj * NS_PER_SEC < 1_200_000 * window_ns:
                fails.append(f"arm {aid}: 64B injection below 1.2 Mpps")
            if deliv * NS_PER_SEC < 1_000_000 * window_ns:
                fails.append(f"arm {aid}: 64B healthy delivery below 1.0 Mpps")

    s_del_valid: int | None = None
    if mode in SLOW_MODES:
        for k in ("slow_target_pct", "slow_route_pct", "slow_inject_pct"):
            v = rec.get(k)
            if not _is_nonneg_int(v):
                invalids.append(f"arm {aid}: missing/invalid {k}={v!r}")
            elif v != 10:
                fails.append(f"arm {aid}: {k}={v} != 10")
        s_inj = rec.get("slow_injected_frames")
        s_del = rec.get("slow_delivered_frames")
        s_qd = rec.get("slow_queued_or_dropped")
        if not _is_pos_int(s_inj) or not _is_nonneg_int(s_del) or not _is_nonneg_int(s_qd):
            invalids.append(f"arm {aid}: missing/invalid slow_injected/delivered/queued_or_dropped")
        else:
            s_del_valid = s_del
            if inj is not None and abs(s_inj * 10 - inj) > 10:
                fails.append(f"arm {aid}: slow_injected_frames={s_inj} is not 10% of injected_frames={inj}")
            if s_del * 2 > s_inj:
                fails.append(f"arm {aid}: slow_delivered_frames={s_del} exceeds half of slow_injected={s_inj}")
            if s_qd == 0:
                fails.append(f"arm {aid}: slow_queued_or_dropped == 0 (no observable egress pressure)")
            if deliv is not None and inj is not None and s_del + deliv > inj:
                fails.append(f"arm {aid}: slow+healthy delivered ({s_del}+{deliv}) > injected={inj}")
        for bk in ("slow_recovered_after_lift", "healthy_all_targets_active"):
            bv = rec.get(bk)
            if type(bv) is not bool:
                invalids.append(f"arm {aid}: missing/invalid bool {bk}={bv!r}")
            elif not bv:
                fails.append(f"arm {aid}: {bk}=false")

    if hops == 2:
        nodes = rec.get("nodes")
        if not isinstance(nodes, list) or len(nodes) != 2:
            invalids.append(f"arm {aid}: hops=2 requires 2 node records")
        else:
            ok_nodes = True
            for i, node in enumerate(nodes):
                if not isinstance(node, dict) or not _is_nonneg_int(node.get("rx_frames")) or not _is_nonneg_int(node.get("tx_frames")):
                    invalids.append(f"arm {aid}: node {i} missing/invalid rx_frames/tx_frames")
                    ok_nodes = False
            if ok_nodes and inj is not None and deliv is not None:
                r1_rx, r1_tx = nodes[0]["rx_frames"], nodes[0]["tx_frames"]
                r2_rx, r2_tx = nodes[1]["rx_frames"], nodes[1]["tx_frames"]
                total_deliv = deliv + (s_del_valid or 0)
                if r1_rx > inj or r1_tx > r1_rx or r2_rx > r1_tx or r2_tx > r2_rx or total_deliv > r2_tx:
                    fails.append(f"arm {aid}: hops=2 conservation violation r1=({r1_rx},{r1_tx}) r2=({r2_rx},{r2_tx}) inj={inj} total_deliv={total_deliv}")

    if hw_counters:
        mac_c = rec.get("mac_cycles")
        wrk_c = rec.get("worker_active_cycles")
        cpp = rec.get("cycles_per_packet")
        if not _is_nonneg_int(mac_c) or not _is_pos_int(wrk_c) or not _is_pos_int(cpp):
            invalids.append(f"arm {aid}: missing/invalid mac_cycles/worker_active_cycles/cycles_per_packet")
        elif mac_c * 100 > 25 * wrk_c:
            fails.append(f"arm {aid}: MAC CPU {mac_c}/{wrk_c} exceeds 25%")
    else:
        blocked.append(f"arm {aid}: hardware perf counters unavailable")


def _check_security(rec: dict[str, Any], fails: list[str], invalids: list[str]) -> None:
    cls = rec.get("security_class")
    delivered = rec.get("delivered")
    rejected = rec.get("rejected")
    # Always inspect delivered and challenge amplification before reporting invalid counts (FAIL > INVALID).
    if not _is_nonneg_int(delivered):
        invalids.append(f"security {cls!r}: invalid delivered={delivered!r}")
    elif delivered != 0:
        fails.append(f"security {cls}: delivered={delivered} != 0")
    if not _is_pos_int(rejected):
        invalids.append(f"security {cls!r}: invalid rejected={rejected!r}")
    if cls == "unverified":
        ch_max = rec.get("challenge_max_bytes")
        req_min = rec.get("challenge_min_request_bytes")
        if not _is_nonneg_int(ch_max) or not _is_pos_int(req_min):
            invalids.append("security unverified: missing challenge_max_bytes/challenge_min_request_bytes")
        elif ch_max > req_min:
            fails.append(f"security unverified: challenge amplification {ch_max} > {req_min}")


def evaluate_lines(lines: list[str]) -> dict[str, Any]:
    fails: list[str] = []
    invalids: list[str] = []
    blocked: list[str] = []
    meta: dict[str, Any] | None = None
    arms: dict[tuple[int, int, str], dict[str, Any]] = {}
    seen_arm_ids: set[str] = set()
    sec: dict[str, dict[str, Any]] = {}

    for lineno, raw in enumerate(lines, start=1):
        text = raw.strip()
        if not text:
            continue
        try:
            rec = json.loads(text, object_pairs_hook=_no_dup_pairs, parse_constant=_reject_const)
        except Exception as exc:  # noqa: BLE001
            invalids.append(f"line {lineno}: invalid JSON: {exc}")
            continue
        if not isinstance(rec, dict):
            invalids.append(f"line {lineno}: JSON record is not an object")
            continue
        kind = rec.get("kind")
        if kind == "meta":
            if meta is not None:
                invalids.append(f"line {lineno}: duplicate meta")
                continue
            for key in ("plan_id", "env", "commit", "cargo_lock_sha256", "run_id"):
                if not isinstance(rec.get(key), str) or not rec[key]:
                    invalids.append(f"line {lineno}: meta missing/empty {key}")
            if rec.get("env") not in VALID_ENVS:
                invalids.append(f"line {lineno}: meta invalid env {rec.get('env')!r}")
            for key in ("cpus", "ram_gib", "nic_gbps"):
                if not _is_nonneg_int(rec.get(key)):
                    invalids.append(f"line {lineno}: meta missing/invalid int {key}")
            if type(rec.get("hw_counters_available")) is not bool:
                invalids.append(f"line {lineno}: meta missing/invalid bool hw_counters_available")
            meta = rec
        elif kind == "arm":
            aid = rec.get("arm_id")
            if not isinstance(aid, str) or not aid:
                invalids.append(f"line {lineno}: missing arm_id")
                aid = f"line-{lineno}"
            elif aid in seen_arm_ids:
                invalids.append(f"line {lineno}: duplicate arm_id {aid!r}")
                continue
            seen_arm_ids.add(aid)
            hops, fb, mode = rec.get("hops"), rec.get("frame_bytes"), rec.get("mode")
            if type(hops) is not int or type(fb) is not int or not isinstance(mode, str):
                invalids.append(f"arm {aid}: invalid hops/frame_bytes/mode")
                continue
            cell = (hops, fb, mode)
            if cell in arms:
                invalids.append(f"duplicate matrix cell {cell}")
                continue
            arms[cell] = rec
        elif kind == "security":
            cls = rec.get("security_class")
            if not isinstance(cls, str) or cls not in SECURITY_CLASSES:
                invalids.append(f"line {lineno}: invalid security_class {cls!r}")
                continue
            if cls in sec:
                invalids.append(f"line {lineno}: duplicate security_class {cls!r}")
                continue
            sec[cls] = rec
        else:
            invalids.append(f"line {lineno}: unknown kind {kind!r}")

    hw_counters = False
    if meta is None:
        invalids.append("missing meta header")
    else:
        hw_counters = bool(meta.get("hw_counters_available") is True)
        if meta.get("env") != "linux_physical":
            blocked.append(f"env={meta.get('env')} is not linux_physical 8C/16GiB/10GbE")
        if _is_nonneg_int(meta.get("cpus")) and meta["cpus"] < 8:
            blocked.append(f"cpus={meta['cpus']} < 8")
        if _is_nonneg_int(meta.get("ram_gib")) and meta["ram_gib"] < 16:
            blocked.append(f"ram_gib={meta['ram_gib']} < 16")
        if _is_nonneg_int(meta.get("nic_gbps")) and meta["nic_gbps"] < 10:
            blocked.append(f"nic_gbps={meta['nic_gbps']} < 10")
        if not hw_counters:
            blocked.append("hw_counters_available=false")

    for cell, rec in arms.items():
        if cell not in REQUIRED_ARMS:
            invalids.append(f"unexpected extra matrix cell {cell}")
        _check_arm(rec, hw_counters, fails, invalids, blocked)
    for cell in REQUIRED_ARMS:
        if cell not in arms:
            invalids.append(f"missing matrix cell {cell}")

    for cls in SECURITY_CLASSES:
        if cls not in sec:
            invalids.append(f"missing security_class {cls!r}")
        else:
            _check_security(sec[cls], fails, invalids)

    if fails:
        status, exit_code = "FAIL", 1
    elif invalids:
        status, exit_code = "INVALID", 2
    elif blocked:
        status, exit_code = "BLOCKED", 3
    else:
        status, exit_code = "REVIEW_REQUIRED", 0

    return {
        "status": status,
        "exit_code": exit_code,
        "meta": meta,
        "summary": {
            "arms_seen": len(arms),
            "expected_arms": len(REQUIRED_ARMS),
            "security_seen": len(sec),
            "expected_security": len(SECURITY_CLASSES),
        },
        "fails": fails,
        "invalids": invalids,
        "blocked": blocked,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: evaluate_s2_3a.py <events.jsonl>", file=sys.stderr)
        return 2
    lines = Path(argv[1]).read_text(encoding="utf-8").splitlines()
    res = evaluate_lines(lines)
    print(json.dumps(res, indent=2, sort_keys=True))
    return int(res["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
