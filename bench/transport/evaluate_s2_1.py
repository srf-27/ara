#!/usr/bin/env python3
"""Independent S2-1 automatic-detection & unknown-MTU black-hole evaluator.

Follows docs/architecture/acceptance.md#s2-1-漫游与-mtu and
docs/architecture/evidence.md#s2-1.

Exit codes:
  0: REVIEW_REQUIRED (all mandatory cells complete and within hard bounds)
  1: FAIL (at least one hard bound, timing, safety, or integrity check failed)
  2: INVALID (malformed, truncated, duplicate, missing, or unbalanced evidence)
"""

from __future__ import annotations

import json
import math
import sys
from collections import defaultdict
from pathlib import Path

BUSINESS_DIRS = ("A->B", "B->A")
CARRIER_DIRS = ("25ms_1400->150ms_1200", "150ms_1200->25ms_1400")
FAULT_TYPES = ("direct_cut", "relay_exit")
MODES = ("hot", "cold")
DIAL_ROLES = ("hot_standby", "client", "server_redial", "crossed_dial")
COLD_DIAL_ROLES = ("client", "server_redial", "crossed_dial")

HOT_P95_LIMIT_NS = 500_000_000
HOT_P99_LIMIT_NS = 1_000_000_000
COLD_P95_LIMIT_NS = 3_000_000_000
BLACK_HOLE_LIMIT_NS = 3_000_000_000
WINDOW_MIN_NS = 1_000_000_000

REQUIRED_SWITCH_FIELDS = (
    "switch_id",
    "kind",
    "mode",
    "dial_role",
    "hot_fell_back_to_cold",
    "business_dir",
    "carrier_dir",
    "fault_type",
    "extra_case",
    "timeout_budget_ns",
    "timed_out",
    "target_mtu",
    "ipv6_fragments",
    "fault_injected_ns",
    "detected_ns",
    "first_post_fault_packet_plan_ns",
    "recovery_ns",
    "pre_fault_window_ns",
    "post_fault_window_ns",
    "planned_packets",
    "sent_packets",
    "unsent_packets",
    "delivered_packets",
    "wrong_binds",
    "inherited_state",
    "duplicates",
    "stale_accepted",
    "leaked_connections",
)

REQUIRED_BLACK_HOLE_FIELDS = (
    "trial_id",
    "kind",
    "business_dir",
    "rtt_ms",
    "timeout_budget_ns",
    "timed_out",
    "fault_injected_ns",
    "detected_ns",
    "recovery_ns",
    "missing_packets",
    "recovered_with_fragments",
    "post_fragments",
    "wrong_binds",
    "duplicates",
    "leaked_connections",
)

REQUIRED_INT_NONNEG_SWITCH = (
    "switch_id",
    "timeout_budget_ns",
    "target_mtu",
    "ipv6_fragments",
    "fault_injected_ns",
    "detected_ns",
    "first_post_fault_packet_plan_ns",
    "recovery_ns",
    "pre_fault_window_ns",
    "post_fault_window_ns",
    "planned_packets",
    "sent_packets",
    "unsent_packets",
    "delivered_packets",
    "wrong_binds",
    "inherited_state",
    "duplicates",
    "stale_accepted",
    "leaked_connections",
)

REQUIRED_INT_NONNEG_BH = (
    "trial_id",
    "rtt_ms",
    "timeout_budget_ns",
    "fault_injected_ns",
    "detected_ns",
    "recovery_ns",
    "missing_packets",
    "post_fragments",
    "wrong_binds",
    "duplicates",
    "leaked_connections",
)


def _no_dup_pairs_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key: {k!r}")
        obj[k] = v
    return obj


def _is_strict_int(v: object) -> bool:
    return type(v) is int


def _is_nonneg_int(v: object) -> bool:
    return _is_strict_int(v) and v >= 0  # type: ignore[operator]


def nearest_rank(values: list[int], pct: int) -> int:
    if not values:
        raise ValueError("empty percentile sample")
    ordered = sorted(values)
    idx = math.ceil(pct * len(ordered) / 100) - 1
    return ordered[max(0, min(idx, len(ordered) - 1))]


def evaluate_lines(lines: list[str]) -> dict[str, object]:
    fails: list[str] = []
    invalids: list[str] = []
    meta: dict[str, object] | None = None
    switches: list[dict[str, object]] = []
    black_holes: list[dict[str, object]] = []
    seen_switch_ids: set[int] = set()
    seen_bh_ids: set[int] = set()

    for lineno, raw in enumerate(lines, start=1):
        text = raw.strip()
        if not text:
            continue
        try:
            rec = json.loads(text, object_pairs_hook=_no_dup_pairs_hook)
        except Exception as exc:  # noqa: BLE001
            invalids.append(f"line {lineno}: invalid JSON: {exc}")
            continue
        if not isinstance(rec, dict):
            invalids.append(f"line {lineno}: JSON record is not an object")
            continue
        kind = rec.get("kind")
        if kind == "meta":
            if meta is not None:
                invalids.append(f"line {lineno}: duplicate meta record")
                continue
            for key in ("plan_id", "commit", "cargo_lock_sha256", "run_id", "attempt"):
                if key not in rec or not isinstance(rec[key], str) or not rec[key]:
                    invalids.append(f"line {lineno}: meta missing/empty {key}")
            meta = rec
        elif kind == "switch":
            missing = [f for f in REQUIRED_SWITCH_FIELDS if f not in rec]
            if missing:
                invalids.append(f"line {lineno}: switch missing fields {missing}")
                continue
            bad_int = [f for f in REQUIRED_INT_NONNEG_SWITCH if not _is_nonneg_int(rec[f])]
            if bad_int:
                invalids.append(f"line {lineno}: switch invalid nonneg ints {bad_int}")
                continue
            if type(rec["timed_out"]) is not bool or type(rec["hot_fell_back_to_cold"]) is not bool:
                invalids.append(f"line {lineno}: switch bool field invalid")
                continue
            if int(rec["timeout_budget_ns"]) == 0:  # type: ignore[arg-type]
                invalids.append(f"line {lineno}: switch timeout_budget_ns must be > 0")
                continue
            if rec["dial_role"] not in DIAL_ROLES:
                invalids.append(f"line {lineno}: invalid dial_role {rec['dial_role']!r}")
                continue
            if rec["mode"] == "cold" and rec["dial_role"] == "hot_standby":
                invalids.append(f"line {lineno}: cold switch cannot use dial_role='hot_standby'")
                continue
            if rec["mode"] == "cold" and rec["hot_fell_back_to_cold"]:
                invalids.append(f"line {lineno}: cold switch cannot set hot_fell_back_to_cold=true")
                continue
            sid = int(rec["switch_id"])  # type: ignore[arg-type]
            if sid in seen_switch_ids:
                invalids.append(f"line {lineno}: duplicate switch_id {sid}")
                continue
            seen_switch_ids.add(sid)

            mode = rec["mode"]
            bdir = rec["business_dir"]
            cdir = rec["carrier_dir"]
            ftype = rec["fault_type"]
            extra = rec["extra_case"]
            if mode not in MODES or bdir not in BUSINESS_DIRS or cdir not in CARRIER_DIRS or ftype not in FAULT_TYPES:
                invalids.append(f"line {lineno}: invalid switch label ({mode}, {bdir}, {cdir}, {ftype})")
                continue
            if extra is not None and extra != "simultaneous_outage":
                invalids.append(f"line {lineno}: invalid extra_case {extra!r}")
                continue
            if extra == "simultaneous_outage" and mode != "cold":
                invalids.append(f"line {lineno}: simultaneous_outage must be counted as cold")
                continue
            switches.append(rec)
        elif kind == "black_hole":
            missing = [f for f in REQUIRED_BLACK_HOLE_FIELDS if f not in rec]
            if missing:
                invalids.append(f"line {lineno}: black_hole missing fields {missing}")
                continue
            bad_int = [f for f in REQUIRED_INT_NONNEG_BH if not _is_nonneg_int(rec[f])]
            if bad_int:
                invalids.append(f"line {lineno}: black_hole invalid nonneg ints {bad_int}")
                continue
            if type(rec["timed_out"]) is not bool or type(rec["recovered_with_fragments"]) is not bool:
                invalids.append(f"line {lineno}: black_hole bool field invalid")
                continue
            if int(rec["timeout_budget_ns"]) == 0:  # type: ignore[arg-type]
                invalids.append(f"line {lineno}: black_hole timeout_budget_ns must be > 0")
                continue
            tid = int(rec["trial_id"])  # type: ignore[arg-type]
            if tid in seen_bh_ids:
                invalids.append(f"line {lineno}: duplicate trial_id {tid}")
                continue
            seen_bh_ids.add(tid)
            if rec["business_dir"] not in BUSINESS_DIRS or rec["rtt_ms"] not in (25, 150):
                invalids.append(f"line {lineno}: invalid black_hole label")
                continue
            black_holes.append(rec)
        else:
            invalids.append(f"line {lineno}: unknown record kind {kind!r}")

    if meta is None:
        invalids.append("missing meta header record")

    hot_base: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    cold_base: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    hot_by_bdir: dict[str, list[int]] = defaultdict(list)
    cold_by_bdir: dict[str, list[int]] = defaultdict(list)
    hot_by_cdir: dict[str, list[int]] = defaultdict(list)
    cold_by_cdir: dict[str, list[int]] = defaultdict(list)
    hot_all: list[int] = []
    cold_all: list[int] = []
    extra_simultaneous: list[int] = []
    cold_dial_roles_seen: set[str] = set()
    hot_fallbacks = 0

    for rec in switches:
        sid = rec["switch_id"]
        mode = str(rec["mode"])
        bdir = str(rec["business_dir"])
        cdir = str(rec["carrier_dir"])
        ftype = str(rec["fault_type"])
        extra = rec["extra_case"]
        recovery_ns = int(rec["recovery_ns"])  # type: ignore[arg-type]
        fault_ns = int(rec["fault_injected_ns"])  # type: ignore[arg-type]
        detected_ns = int(rec["detected_ns"])  # type: ignore[arg-type]
        plan_ns = int(rec["first_post_fault_packet_plan_ns"])  # type: ignore[arg-type]

        if rec["timed_out"]:
            fails.append(f"switch {sid}: timed_out")
        if rec["hot_fell_back_to_cold"]:
            hot_fallbacks += 1
            fails.append(f"switch {sid}: hot_fell_back_to_cold")
        budget_ns = int(rec["timeout_budget_ns"])  # type: ignore[arg-type]
        if not rec["timed_out"] and recovery_ns > budget_ns:
            fails.append(f"switch {sid}: recovery_ns ({recovery_ns}) > timeout_budget_ns ({budget_ns})")
        planned_pkts = int(rec["planned_packets"])  # type: ignore[arg-type]
        sent_pkts = int(rec["sent_packets"])  # type: ignore[arg-type]
        unsent_pkts = int(rec["unsent_packets"])  # type: ignore[arg-type]
        delivered_pkts = int(rec["delivered_packets"])  # type: ignore[arg-type]
        if planned_pkts < 200:
            fails.append(f"switch {sid}: planned_packets ({planned_pkts}) < 200")
        if sent_pkts + unsent_pkts != planned_pkts:
            fails.append(f"switch {sid}: sent ({sent_pkts}) + unsent ({unsent_pkts}) != planned ({planned_pkts})")
        if delivered_pkts > sent_pkts:
            fails.append(f"switch {sid}: delivered_packets ({delivered_pkts}) > sent_packets ({sent_pkts})")
        if mode == "cold":
            cold_dial_roles_seen.add(str(rec["dial_role"]))
        if detected_ns <= fault_ns:
            fails.append(f"switch {sid}: detected_ns ({detected_ns}) <= fault_injected_ns ({fault_ns})")
        if plan_ns < fault_ns:
            fails.append(f"switch {sid}: first_post_fault_packet_plan_ns ({plan_ns}) < fault_injected_ns ({fault_ns})")
        if int(rec["pre_fault_window_ns"]) < WINDOW_MIN_NS:  # type: ignore[arg-type]
            fails.append(f"switch {sid}: pre_fault_window_ns < 1s")
        if int(rec["post_fault_window_ns"]) < WINDOW_MIN_NS:  # type: ignore[arg-type]
            fails.append(f"switch {sid}: post_fault_window_ns < 1s")
        for counter in ("wrong_binds", "inherited_state", "duplicates", "stale_accepted", "leaked_connections"):
            val = int(rec[counter])  # type: ignore[arg-type]
            if val != 0:
                fails.append(f"switch {sid}: {counter}={val}")
        if int(rec["target_mtu"]) == 1200 and int(rec["ipv6_fragments"]) < 2:  # type: ignore[arg-type]
            fails.append(f"switch {sid}: target_mtu=1200 but ipv6_fragments={rec['ipv6_fragments']}")

        if extra == "simultaneous_outage":
            extra_simultaneous.append(recovery_ns)
            cold_all.append(recovery_ns)
        elif mode == "hot":
            hot_all.append(recovery_ns)
            hot_base[(bdir, cdir, ftype)].append(recovery_ns)
            hot_by_bdir[bdir].append(recovery_ns)
            hot_by_cdir[cdir].append(recovery_ns)
        else:
            cold_all.append(recovery_ns)
            cold_base[(bdir, cdir, ftype)].append(recovery_ns)
            cold_by_bdir[bdir].append(recovery_ns)
            cold_by_cdir[cdir].append(recovery_ns)

    expected_base = [
        (b, c, f) for b in BUSINESS_DIRS for c in CARRIER_DIRS for f in FAULT_TYPES
    ]
    hot_base_total = sum(len(hot_base[k]) for k in expected_base)
    cold_base_total = sum(len(cold_base[k]) for k in expected_base)
    if hot_base_total < 500:
        invalids.append(f"hot base switches {hot_base_total} < 500")
    if cold_base_total < 500:
        invalids.append(f"cold base switches {cold_base_total} < 500")
    else:
        missing_roles = [r for r in COLD_DIAL_ROLES if r not in cold_dial_roles_seen]
        if missing_roles:
            invalids.append(f"missing cold dial_role(s): {missing_roles}")

    hot_counts = [len(hot_base[k]) for k in expected_base]
    cold_counts = [len(cold_base[k]) for k in expected_base]
    if any(c == 0 for c in hot_counts):
        invalids.append("missing hot base cell(s)")
    elif max(hot_counts) - min(hot_counts) > 1:
        invalids.append(f"unbalanced hot base cell counts: {hot_counts}")
    if any(c == 0 for c in cold_counts):
        invalids.append("missing cold base cell(s)")
    elif max(cold_counts) - min(cold_counts) > 1:
        invalids.append(f"unbalanced cold base cell counts: {cold_counts}")

    cell_stats: dict[str, dict[str, object]] = {}
    for k in expected_base:
        if hot_base[k]:
            vals = hot_base[k]
            p50, p95, p99 = nearest_rank(vals, 50), nearest_rank(vals, 95), nearest_rank(vals, 99)
            label = f"hot|{k[0]}|{k[1]}|{k[2]}"
            cell_stats[label] = {"count": len(vals), "p50_ns": p50, "p95_ns": p95, "p99_ns": p99}
            if p95 > HOT_P95_LIMIT_NS:
                fails.append(f"{label}: p95_ns {p95} > {HOT_P95_LIMIT_NS}")
            if p99 > HOT_P99_LIMIT_NS:
                fails.append(f"{label}: p99_ns {p99} > {HOT_P99_LIMIT_NS}")
        if cold_base[k]:
            vals = cold_base[k]
            p50, p95, p99 = nearest_rank(vals, 50), nearest_rank(vals, 95), nearest_rank(vals, 99)
            label = f"cold|{k[0]}|{k[1]}|{k[2]}"
            cell_stats[label] = {"count": len(vals), "p50_ns": p50, "p95_ns": p95, "p99_ns": p99}
            if p95 > COLD_P95_LIMIT_NS:
                fails.append(f"{label}: p95_ns {p95} > {COLD_P95_LIMIT_NS}")

    for label, groups, p95_lim, p99_lim in (
        ("hot_bdir", hot_by_bdir, HOT_P95_LIMIT_NS, HOT_P99_LIMIT_NS),
        ("hot_cdir", hot_by_cdir, HOT_P95_LIMIT_NS, HOT_P99_LIMIT_NS),
        ("cold_bdir", cold_by_bdir, COLD_P95_LIMIT_NS, None),
        ("cold_cdir", cold_by_cdir, COLD_P95_LIMIT_NS, None),
    ):
        for gkey, vals in groups.items():
            p95 = nearest_rank(vals, 95)
            p99 = nearest_rank(vals, 99)
            if p95 > p95_lim:
                fails.append(f"{label}|{gkey}: p95_ns {p95} > {p95_lim}")
            if p99_lim is not None and p99 > p99_lim:
                fails.append(f"{label}|{gkey}: p99_ns {p99} > {p99_lim}")

    if hot_all:
        hp95 = nearest_rank(hot_all, 95)
        hp99 = nearest_rank(hot_all, 99)
        if hp95 > HOT_P95_LIMIT_NS:
            fails.append(f"hot_overall: p95_ns {hp95} > {HOT_P95_LIMIT_NS}")
        if hp99 > HOT_P99_LIMIT_NS:
            fails.append(f"hot_overall: p99_ns {hp99} > {HOT_P99_LIMIT_NS}")
    if cold_all:
        cp95 = nearest_rank(cold_all, 95)
        if cp95 > COLD_P95_LIMIT_NS:
            fails.append(f"cold_overall: p95_ns {cp95} > {COLD_P95_LIMIT_NS}")

    if not black_holes:
        invalids.append("missing black_hole trials")
    else:
        bh_combos = {(str(r["business_dir"]), int(r["rtt_ms"])) for r in black_holes}  # type: ignore[arg-type]
        for b in BUSINESS_DIRS:
            for rtt in (25, 150):
                if (b, rtt) not in bh_combos:
                    invalids.append(f"missing black_hole combo ({b}, {rtt}ms)")
        for rec in black_holes:
            tid = rec["trial_id"]
            if rec["timed_out"]:
                fails.append(f"black_hole {tid}: timed_out")
            elif int(rec["recovery_ns"]) > int(rec["timeout_budget_ns"]):  # type: ignore[arg-type]
                fails.append(f"black_hole {tid}: recovery_ns > timeout_budget_ns")
            if int(rec["detected_ns"]) <= int(rec["fault_injected_ns"]):  # type: ignore[arg-type]
                fails.append(f"black_hole {tid}: detected_ns <= fault_injected_ns")
            if int(rec["recovery_ns"]) > BLACK_HOLE_LIMIT_NS:  # type: ignore[arg-type]
                fails.append(f"black_hole {tid}: recovery_ns {rec['recovery_ns']} > {BLACK_HOLE_LIMIT_NS}")
            if not rec["recovered_with_fragments"] or int(rec["post_fragments"]) < 2:  # type: ignore[arg-type]
                fails.append(f"black_hole {tid}: did not recover with >=2 fragments")
            for counter in ("wrong_binds", "duplicates", "leaked_connections"):
                if int(rec[counter]) != 0:  # type: ignore[arg-type]
                    fails.append(f"black_hole {tid}: {counter}={rec[counter]}")

    if fails:
        status = "FAIL"
        exit_code = 1
    elif invalids:
        status = "INVALID"
        exit_code = 2
    else:
        status = "REVIEW_REQUIRED"
        exit_code = 0

    return {
        "status": status,
        "exit_code": exit_code,
        "meta": meta,
        "summary": {
            "hot_base_total": hot_base_total,
            "cold_base_total": cold_base_total,
            "hot_fallbacks": hot_fallbacks,
            "cold_dial_roles": sorted(cold_dial_roles_seen),
            "extra_simultaneous": len(extra_simultaneous),
            "black_hole_trials": len(black_holes),
            "hot_p50_ns": nearest_rank(hot_all, 50) if hot_all else None,
            "hot_p95_ns": nearest_rank(hot_all, 95) if hot_all else None,
            "hot_p99_ns": nearest_rank(hot_all, 99) if hot_all else None,
            "cold_p50_ns": nearest_rank(cold_all, 50) if cold_all else None,
            "cold_p95_ns": nearest_rank(cold_all, 95) if cold_all else None,
            "cold_p99_ns": nearest_rank(cold_all, 99) if cold_all else None,
            "black_hole_max_ns": max((int(r["recovery_ns"]) for r in black_holes), default=None),  # type: ignore[arg-type]
        },
        "cells": cell_stats,
        "fails": fails,
        "invalids": invalids,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: evaluate_s2_1.py <events.jsonl>", file=sys.stderr)
        return 2
    path = Path(argv[1])
    lines = path.read_text(encoding="utf-8").splitlines()
    result = evaluate_lines(lines)
    print(json.dumps(result, indent=2, sort_keys=True))
    return int(result["exit_code"])  # type: ignore[arg-type]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
