#!/usr/bin/env python3
"""Independent S2-4 TUN throughput, CPU parity, and lifecycle evaluator.

Implements docs/architecture/acceptance.md#s2-4-tun-与平台,
docs/architecture/evidence.md#s2-4, and #最小反例集 (L125).

Exit codes:
  0: REVIEW_REQUIRED (dual physical 1 GbE complete, all hard checks satisfied)
  1: FAIL (any throughput, rate-parity, CPU delta, queue, offload, error, or lifecycle failure)
  2: INVALID (malformed, duplicate, missing, self-compared, zero-CPU, or unregistered evidence)
  3: BLOCKED (checks valid so far, but non-physical / <1GbE / missing direct binding baseline)

Priority: FAIL (1) > INVALID (2) > BLOCKED (3) > REVIEW_REQUIRED (0).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

DIRECTIONS = ("win_to_linux", "linux_to_win")
TIERS = ((1400, 1500), (1280, 1280))
MODES = ("single_q_no_offload", "multi_q_no_offload", "multi_q_offload")
BINDING_COMBOS = (
    ("direct", "direct"),
    ("candidate", "direct"),
    ("direct", "candidate"),
    ("candidate", "candidate"),
)
LIFECYCLE_CHECKS = (
    "windows_eof",
    "linux_interrupt",
    "stale_gen_refusal",
    "recreate_bidirectional",
)
VALID_ENVS = ("dual_physical_1gbe", "linux_vm", "windows_local", "cloud_wan")

REQUIRED_THROUGHPUT = tuple(
    (d, fb, mtu, m) for d in DIRECTIONS for (fb, mtu) in TIERS for m in MODES
)
REQUIRED_CPU = tuple(
    (d, fb, mtu, init_b, resp_b)
    for d in DIRECTIONS
    for (fb, mtu) in TIERS
    for (init_b, resp_b) in BINDING_COMBOS
)

NS_PER_SEC = 1_000_000_000
WARMUP_MIN_NS = 10 * NS_PER_SEC
WINDOW_MIN_NS = 60 * NS_PER_SEC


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


def _check_zero_errors(rec: dict[str, Any], label: str, fails: list[str], invalids: list[str]) -> None:
    for k in ("corrupted_packets", "duplicate_packets", "unexplained_loss", "ip_fragmented"):
        v = rec.get(k)
        if not _is_nonneg_int(v):
            invalids.append(f"{label}: missing/invalid int {k}={v!r}")
        elif v != 0:
            fails.append(f"{label}: {k}={v} != 0")


def _check_throughput(rec: dict[str, Any], fails: list[str], invalids: list[str]) -> None:
    aid = str(rec.get("record_id", "?"))
    mode = rec.get("mode")
    ev_str = rec.get("unsupported_capability_evidence")
    if ev_str is not None:
        # Never short-circuit hard failures (FAIL > INVALID > BLOCKED).
        for k in ("corrupted_packets", "duplicate_packets", "unexplained_loss", "ip_fragmented"):
            v = rec.get(k)
            if _is_nonneg_int(v) and v != 0:
                fails.append(f"throughput {aid}: {k}={v} != 0 on unsupported row")
        if rec.get("offload_claimed_supported") is True or rec.get("offload_actual") is True:
            fails.append(f"throughput {aid}: unsupported_capability_evidence conflicts with supported/active offload")
        if mode == "single_q_no_offload":
            fails.append(f"throughput {aid}: single_q_no_offload cannot be marked unsupported")
            return
        if not isinstance(ev_str, str) or not ev_str.strip():
            invalids.append(f"throughput {aid}: empty unsupported_capability_evidence")
        return

    for k in ("warmup_ns", "window_ns", "verified_unique_bytes", "queues"):
        if not _is_nonneg_int(rec.get(k)):
            invalids.append(f"throughput {aid}: missing/invalid int {k}={rec.get(k)!r}")

    _check_zero_errors(rec, f"throughput {aid}", fails, invalids)

    warmup = rec.get("warmup_ns")
    window = rec.get("window_ns")
    vbytes = rec.get("verified_unique_bytes")
    if _is_nonneg_int(warmup) and warmup < WARMUP_MIN_NS:
        fails.append(f"throughput {aid}: warmup_ns={warmup} < {WARMUP_MIN_NS}")
    if _is_nonneg_int(window) and window < WINDOW_MIN_NS:
        fails.append(f"throughput {aid}: window_ns={window} < {WINDOW_MIN_NS}")
    if _is_pos_int(window) and _is_nonneg_int(vbytes):
        if vbytes * 8000 < 850 * window:
            fails.append(f"throughput {aid}: round-trip below 850 Mbps ({vbytes} B / {window} ns)")

    queues = rec.get("queues")
    if _is_nonneg_int(queues):
        if queues == 0:
            fails.append(f"throughput {aid}: queues must be >= 1")
        elif mode == "single_q_no_offload" and queues != 1:
            fails.append(f"throughput {aid}: single_q_no_offload requires queues=1 (got {queues})")
        elif mode in ("multi_q_no_offload", "multi_q_offload") and queues < 2:
            fails.append(f"throughput {aid}: {mode} requires queues>=2 (got {queues})")
    pq = rec.get("per_queue_packets")
    if not isinstance(pq, list) or not all(_is_nonneg_int(x) for x in pq):
        invalids.append(f"throughput {aid}: missing/invalid per_queue_packets")
    elif _is_pos_int(queues):
        if len(pq) != queues:
            fails.append(f"throughput {aid}: per_queue_packets len={len(pq)} != queues={queues}")
        if any(x == 0 for x in pq):
            fails.append(f"throughput {aid}: inactive queue in per_queue_packets={pq}")

    off_req = rec.get("offload_requested")
    if type(off_req) is not bool:
        invalids.append(f"throughput {aid}: missing/invalid bool offload_requested")
    else:
        expect_off = mode == "multi_q_offload"
        if mode in MODES and off_req != expect_off:
            fails.append(f"throughput {aid}: mode={mode} conflicts with offload_requested={off_req}")
        if not off_req:
            if rec.get("offload_actual") is True:
                fails.append(f"throughput {aid}: offload_actual=true when offload_requested=false")
        else:
            claimed = rec.get("offload_claimed_supported")
            if type(claimed) is not bool:
                invalids.append(f"throughput {aid}: missing/invalid bool offload_claimed_supported")
            elif claimed:
                if rec.get("offload_actual") is not True:
                    fails.append(f"throughput {aid}: offload claimed supported but offload_actual={rec.get('offload_actual')!r}")
                agg = rec.get("aggregated_segments")
                if not _is_pos_int(agg):
                    fails.append(f"throughput {aid}: offload active without aggregated_segments > 0 (got {agg!r})")
            else:
                if rec.get("offload_actual") is True:
                    fails.append(f"throughput {aid}: offload_actual=true when offload_claimed_supported=false")
                cap_ev = rec.get("capability_evidence")
                if not isinstance(cap_ev, str) or not cap_ev.strip():
                    invalids.append(f"throughput {aid}: unsupported offload missing capability_evidence")


def _check_cpu_record(rec: dict[str, Any], label: str, fails: list[str], invalids: list[str]) -> bool:
    ok = True
    for k in ("demand_mbps", "window_ns", "verified_unique_bytes", "cpu_ns"):
        if not _is_nonneg_int(rec.get(k)):
            invalids.append(f"{label}: missing/invalid int {k}={rec.get(k)!r}")
            ok = False
    if _is_nonneg_int(rec.get("demand_mbps")) and rec["demand_mbps"] != 900:
        fails.append(f"{label}: demand_mbps={rec['demand_mbps']} != 900")
        ok = False
    if _is_nonneg_int(rec.get("window_ns")) and rec["window_ns"] < WINDOW_MIN_NS:
        fails.append(f"{label}: window_ns={rec['window_ns']} < {WINDOW_MIN_NS}")
        ok = False
    if _is_pos_int(rec.get("window_ns")) and _is_nonneg_int(rec.get("verified_unique_bytes")):
        if rec["verified_unique_bytes"] * 8000 < 850 * rec["window_ns"]:
            fails.append(f"{label}: round-trip below 850 Mbps")
            ok = False
    if _is_nonneg_int(rec.get("cpu_ns")) and rec["cpu_ns"] == 0:
        invalids.append(f"{label}: cpu_ns == 0 (missing CPU measurement)")
        ok = False
    _check_zero_errors(rec, label, fails, invalids)
    return ok


def evaluate_lines(lines: list[str]) -> dict[str, Any]:
    fails: list[str] = []
    invalids: list[str] = []
    blocked: list[str] = []
    meta: dict[str, Any] | None = None
    tp_rows: dict[tuple[str, int, int, str], dict[str, Any]] = {}
    cpu_rows: dict[tuple[str, int, int, str, str], dict[str, Any]] = {}
    lc_rows: dict[str, dict[str, Any]] = {}
    seen_ids: set[str] = set()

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
            if not _is_nonneg_int(rec.get("nic_mbps")):
                invalids.append(f"line {lineno}: meta missing/invalid int nic_mbps")
            for bk in ("has_windows_wintun_direct", "has_linux_direct_tun"):
                if type(rec.get(bk)) is not bool:
                    invalids.append(f"line {lineno}: meta missing/invalid bool {bk}")
            meta = rec
        elif kind in ("throughput", "cpu_pair", "lifecycle"):
            rid = rec.get("record_id")
            if not isinstance(rid, str) or not rid:
                invalids.append(f"line {lineno}: missing record_id")
            elif rid in seen_ids:
                invalids.append(f"line {lineno}: duplicate record_id {rid!r}")
                continue
            else:
                seen_ids.add(rid)
            if kind == "throughput":
                d, fb, mtu, m = rec.get("direction"), rec.get("frame_bytes"), rec.get("mtu"), rec.get("mode")
                if not isinstance(d, str) or type(fb) is not int or type(mtu) is not int or not isinstance(m, str):
                    invalids.append(f"line {lineno}: invalid throughput key fields")
                    continue
                cell = (d, fb, mtu, m)
                if cell in tp_rows:
                    invalids.append(f"duplicate throughput cell {cell}")
                    continue
                tp_rows[cell] = rec
            elif kind == "cpu_pair":
                d, fb, mtu = rec.get("direction"), rec.get("frame_bytes"), rec.get("mtu")
                ib, rb = rec.get("initiator_binding"), rec.get("responder_binding")
                if (
                    not isinstance(d, str)
                    or type(fb) is not int
                    or type(mtu) is not int
                    or not isinstance(ib, str)
                    or not isinstance(rb, str)
                ):
                    invalids.append(f"line {lineno}: invalid cpu_pair key fields")
                    continue
                cell5 = (d, fb, mtu, ib, rb)
                if cell5 in cpu_rows:
                    invalids.append(f"duplicate cpu_pair cell {cell5}")
                    continue
                cpu_rows[cell5] = rec
            else:
                chk = rec.get("check")
                if not isinstance(chk, str):
                    invalids.append(f"line {lineno}: invalid lifecycle check")
                    continue
                if chk in lc_rows:
                    invalids.append(f"duplicate lifecycle check {chk!r}")
                    continue
                lc_rows[chk] = rec
        else:
            invalids.append(f"line {lineno}: unknown kind {kind!r}")

    if meta is None:
        invalids.append("missing meta header")
    else:
        if meta.get("env") != "dual_physical_1gbe":
            blocked.append(f"env={meta.get('env')} is not dual_physical_1gbe")
        if _is_nonneg_int(meta.get("nic_mbps")) and meta["nic_mbps"] < 1000:
            blocked.append(f"nic_mbps={meta['nic_mbps']} < 1000")
        if meta.get("has_windows_wintun_direct") is not True:
            blocked.append("has_windows_wintun_direct=false")
        if meta.get("has_linux_direct_tun") is not True:
            blocked.append("has_linux_direct_tun=false")

    for cell, rec in tp_rows.items():
        if cell not in REQUIRED_THROUGHPUT:
            invalids.append(f"unexpected extra throughput cell {cell}")
        _check_throughput(rec, fails, invalids)
    for cell in REQUIRED_THROUGHPUT:
        if cell not in tp_rows:
            invalids.append(f"missing throughput cell {cell}")

    cpu_pair_names: dict[tuple[str, int, int], tuple[str, str]] = {}
    for cell5, rec in cpu_rows.items():
        if cell5 not in REQUIRED_CPU:
            invalids.append(f"unexpected extra cpu_pair cell {cell5}")
        label = f"cpu_pair {cell5}"
        _check_cpu_record(rec, label, fails, invalids)
        cb, bb = rec.get("candidate_binding"), rec.get("baseline_binding")
        if not isinstance(cb, str) or not cb.strip() or not isinstance(bb, str) or not bb.strip():
            invalids.append(f"{label}: missing/blank candidate_binding/baseline_binding")
        else:
            pair_norm = (cb.strip().lower(), bb.strip().lower())
            if pair_norm[0] == pair_norm[1]:
                fails.append(f"{label}: self-comparison candidate_binding == baseline_binding ({cb.strip()!r})")
            group_key = cell5[:3]
            if group_key not in cpu_pair_names:
                cpu_pair_names[group_key] = pair_norm
            elif cpu_pair_names[group_key] != pair_norm:
                fails.append(f"{label}: inconsistent binding pair {pair_norm} != {cpu_pair_names[group_key]}")
    for cell5 in REQUIRED_CPU:
        if cell5 not in cpu_rows:
            invalids.append(f"missing cpu_pair cell {cell5}")

    # Compare single-end candidate substitutions against the exact (direct, direct) baseline.
    for d in DIRECTIONS:
        for fb, mtu in TIERS:
            base = cpu_rows.get((d, fb, mtu, "direct", "direct"))
            if base is None:
                continue
            b_bytes = base.get("verified_unique_bytes")
            b_ns = base.get("window_ns")
            b_cpu = base.get("cpu_ns")
            if not (_is_pos_int(b_bytes) and _is_pos_int(b_ns) and _is_pos_int(b_cpu)):
                continue
            for combo in (("candidate", "direct"), ("direct", "candidate")):
                cand = cpu_rows.get((d, fb, mtu, combo[0], combo[1]))
                if cand is None:
                    continue
                c_bytes = cand.get("verified_unique_bytes")
                c_ns = cand.get("window_ns")
                c_cpu = cand.get("cpu_ns")
                if not (_is_pos_int(c_bytes) and _is_pos_int(c_ns) and _is_pos_int(c_cpu)):
                    continue
                label = f"cpu_pair {(d, fb, mtu, combo[0], combo[1])}"
                lhs = abs(c_bytes * b_ns - b_bytes * c_ns) * 100
                rhs = b_bytes * c_ns
                if lhs > rhs:
                    fails.append(f"{label}: throughput mismatch exceeds 1% vs direct baseline")
                # CPU/GiB delta <= +15%.
                if c_cpu * b_bytes * 100 > b_cpu * c_bytes * 115:
                    fails.append(f"{label}: CPU/GiB cost exceeds +15% vs direct baseline")
                # Same-window CPU seconds delta <= +15% (normalized if windows differ slightly).
                if c_cpu * b_ns * 100 > b_cpu * c_ns * 115:
                    fails.append(f"{label}: CPU seconds exceed +15% vs direct baseline")

    for chk, rec in lc_rows.items():
        if chk not in LIFECYCLE_CHECKS:
            invalids.append(f"unexpected extra lifecycle check {chk!r}")
        if type(rec.get("passed")) is not bool:
            invalids.append(f"lifecycle {chk!r}: missing/invalid bool passed")
        elif not rec["passed"]:
            fails.append(f"lifecycle {chk}: passed=false")
    for chk in LIFECYCLE_CHECKS:
        if chk not in lc_rows:
            invalids.append(f"missing lifecycle check {chk!r}")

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
            "throughput_seen": len(tp_rows),
            "expected_throughput": len(REQUIRED_THROUGHPUT),
            "cpu_seen": len(cpu_rows),
            "expected_cpu": len(REQUIRED_CPU),
            "lifecycle_seen": len(lc_rows),
            "expected_lifecycle": len(LIFECYCLE_CHECKS),
        },
        "fails": fails,
        "invalids": invalids,
        "blocked": blocked,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: evaluate_s2_4.py <events.jsonl>", file=sys.stderr)
        return 2
    lines = Path(argv[1]).read_text(encoding="utf-8").splitlines()
    res = evaluate_lines(lines)
    print(json.dumps(res, indent=2, sort_keys=True))
    return int(res["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
