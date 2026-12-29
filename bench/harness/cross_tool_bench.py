#!/usr/bin/env python3
"""Cross-tool Virtual IP benchmark statistics, paired CI evaluator, and orchestrator for Ara PERF-02."""

from __future__ import annotations

import json
import math
import statistics
from typing import Any

# Two-sided 95% Student-t critical values indexed by degrees of freedom (df = n - 1).
T95_CRIT: dict[int, float] = {
    1: 12.706,
    2: 4.303,
    3: 3.182,
    4: 2.776,
    5: 2.571,
    6: 2.447,
    7: 2.365,
    8: 2.306,
    9: 2.262,
    10: 2.228,
    14: 2.145,
    19: 2.093,
    29: 2.045,
}


def t95_critical(df: int) -> float:
    if df <= 0:
        return math.inf
    if df in T95_CRIT:
        return T95_CRIT[df]
    keys = sorted(T95_CRIT)
    for k in keys:
        if df < k:
            return T95_CRIT[k]
    return 1.96


def repeatability_noise_band(samples: list[float], *, min_abs: float = 0.0, rel_floor: float = 0.05) -> float:
    """Compute empirical half-width noise band delta from same-version repeat runs."""
    clean = [float(x) for x in samples if isinstance(x, (int, float)) and math.isfinite(x)]
    if len(clean) < 2:
        return max(min_abs, 0.0)
    med = abs(statistics.median(clean))
    span = (max(clean) - min(clean)) / 2.0
    stdev = statistics.stdev(clean)
    return max(min_abs, med * rel_floor, span, stdev * 1.5)


def evaluate_paired_ci(
    ara_samples: list[float],
    peer_samples: list[float],
    noise_band: float,
    *,
    higher_is_better: bool = True,
) -> dict[str, Any]:
    """Compare alternating paired samples via 95% Student-t CI of (ara - peer) vs [-delta, +delta]."""
    if not ara_samples or not peer_samples or len(ara_samples) != len(peer_samples):
        return {
            "verdict": "UNTESTED",
            "n_pairs": min(len(ara_samples), len(peer_samples)),
            "ara_median": statistics.median(ara_samples) if ara_samples else None,
            "peer_median": statistics.median(peer_samples) if peer_samples else None,
            "diff_mean": None,
            "ci_low": None,
            "ci_high": None,
            "noise_band": noise_band,
        }

    diffs = [
        (float(a) - float(b)) if higher_is_better else (float(b) - float(a))
        for a, b in zip(ara_samples, peer_samples)
    ]
    n = len(diffs)
    mean = statistics.fmean(diffs)
    ara_med = statistics.median(ara_samples)
    peer_med = statistics.median(peer_samples)
    if n == 1:
        return {
            "verdict": "INCONCLUSIVE",
            "n_pairs": 1,
            "ara_median": round(ara_med, 4),
            "peer_median": round(peer_med, 4),
            "diff_mean": round(mean, 4),
            "ci_low": None,
            "ci_high": None,
            "noise_band": round(noise_band, 4),
        }

    sd = statistics.stdev(diffs)
    half = t95_critical(n - 1) * (sd / math.sqrt(n))
    lo = mean - half
    hi = mean + half
    delta = abs(float(noise_band))
    if lo > delta:
        verdict = "WIN"
    elif hi < -delta:
        verdict = "LOSS"
    elif lo >= -delta and hi <= delta:
        verdict = "TIE"
    else:
        verdict = "INCONCLUSIVE"
    return {
        "verdict": verdict,
        "n_pairs": n,
        "ara_median": round(ara_med, 4),
        "peer_median": round(peer_med, 4),
        "diff_mean": round(mean, 4),
        "ci_low": round(lo, 4),
        "ci_high": round(hi, 4),
        "noise_band": round(delta, 4),
    }


def classify_path_transition(pre_path: str, mid_path: str, post_path: str) -> dict[str, Any]:
    """Flag mid-run route changes separately so fixed-path tables never mix switched runs."""
    states = [s.strip() for s in (pre_path, mid_path, post_path)]
    changed = len(set(states)) > 1
    return {
        "pre": states[0],
        "mid": states[1],
        "post": states[2],
        "path_changed": changed,
        "stable_path": None if changed else states[0],
    }


def egress_bytes_per_gib(egress_bytes: int, delivered_bytes: int) -> float | None:
    if delivered_bytes <= 0 or egress_bytes < 0:
        return None
    gib = 1024.0 ** 3
    return round(egress_bytes * (gib / float(delivered_bytes)), 2)


REQUIRED_VIP_SUBITEMS: tuple[str, ...] = (
    "tcp_up_1s",
    "tcp_down_1s",
    "tcp_bidir_1s",
    "tcp_up_4s",
    "tcp_down_4s",
    "tcp_bidir_4s",
    "udp_pps_150b",
    "udp_mtu_1200b",
    "game_only",
    "game_bulk",
)


def align_paired_rounds(
    rounds_a: list[dict[str, Any]],
    rounds_b: list[dict[str, Any]],
    *,
    id_key: str = "pair_id",
) -> list[tuple[Any, dict[str, Any], dict[str, Any]]]:
    """Align rounds strictly by `id_key` when present so missing rounds never shift pairs."""
    has_id = any(isinstance(r, dict) and r.get(id_key) is not None for r in (*rounds_a, *rounds_b))
    if not has_id:
        return [(idx, a, b) for idx, (a, b) in enumerate(zip(rounds_a, rounds_b), 1)]
    map_a = {r[id_key]: r for r in rounds_a if isinstance(r, dict) and r.get(id_key) is not None}
    map_b = {r[id_key]: r for r in rounds_b if isinstance(r, dict) and r.get(id_key) is not None}
    common = set(map_a) & set(map_b)
    ordered = sorted(common) if all(isinstance(k, (int, float)) for k in common) else sorted(common, key=str)
    return [(k, map_a[k], map_b[k]) for k in ordered]


def _is_finite_num(v: Any) -> bool:
    return not isinstance(v, bool) and isinstance(v, (int, float)) and math.isfinite(v)


def compute_counter_delta(
    before: dict[str, Any] | None,
    after: dict[str, Any] | None,
    fields: tuple[str, ...],
) -> dict[str, Any]:
    """Compute counter deltas without hiding counter resets or missing baseline fields."""
    deltas: dict[str, int | float | None] = {}
    reset_fields: list[str] = []
    unknown_fields: list[str] = []
    for key in fields:
        bv = before.get(key) if isinstance(before, dict) else None
        av = after.get(key) if isinstance(after, dict) else None
        if not _is_finite_num(bv) or not _is_finite_num(av):
            deltas[key] = None
            unknown_fields.append(key)
            continue
        if av < bv:
            deltas[key] = None
            reset_fields.append(key)
            continue
        deltas[key] = (av - bv) if (isinstance(av, int) and isinstance(bv, int)) else round(float(av) - float(bv), 4)
    return {
        "deltas": deltas,
        "counter_reset": bool(reset_fields),
        "reset_fields": reset_fields,
        "unknown_fields": unknown_fields,
    }


def classify_workload_sample(
    item: dict[str, Any] | None,
    *,
    pre_path: str | None = None,
    post_path: str | None = None,
    expected_path: str | None = None,
    counter_reset: bool = False,
    policy_fallback: bool = False,
) -> dict[str, Any]:
    """Separate completed, usable, and comparable statuses for a single workload measurement."""
    completed = isinstance(item, dict)
    reasons: list[str] = []
    incomp_reasons: list[str] = []
    usable = False
    if not completed:
        reasons.append("missing")
    else:
        ok = item.get("ok") is True
        if not ok:
            reasons.append(str(item.get("error") or "not_ok"))
        tx_ok = item.get("tx_ok")
        rx_u = item.get("rx_unique_packets")
        if ok and _is_finite_num(tx_ok) and tx_ok <= 0:
            ok = False
            reasons.append("zero_tx_ok")
        if _is_finite_num(rx_u):
            if _is_finite_num(tx_ok) and rx_u > tx_ok:
                ok = False
                reasons.append("rx_exceeds_tx")
            elif ok and rx_u == 0 and tx_ok is not None:
                ok = False
                reasons.append("zero_rx_packets")
        usable = ok
    pre_s = pre_path.strip() if isinstance(pre_path, str) else None
    post_s = post_path.strip() if isinstance(post_path, str) else None
    exp_s = expected_path.strip() if isinstance(expected_path, str) else None
    if pre_s is not None and post_s is not None and pre_s != post_s:
        incomp_reasons.append("path_changed")
    if exp_s is not None and ((pre_s is not None and pre_s != exp_s) or (post_s is not None and post_s != exp_s)):
        incomp_reasons.append("unexpected_path")
    if counter_reset:
        incomp_reasons.append("counter_reset")
    if policy_fallback:
        incomp_reasons.append("policy_fallback")
    comparable = usable and not incomp_reasons
    return {
        "completed": completed,
        "usable": usable,
        "comparable": comparable,
        "status": "COMPARABLE" if comparable else ("INCOMPARABLE" if usable else "FAILED"),
        "reasons": reasons + incomp_reasons,
    }


def evaluate_round_status(
    round_data: dict[str, Any],
    required_subitems: tuple[str, ...] = REQUIRED_VIP_SUBITEMS,
) -> dict[str, Any]:
    """Compute honest round completion: ok=True iff connect_ok and every required subitem succeeded."""
    connect_ok = round_data.get("connect_ok") is True
    subitem_ok: dict[str, bool] = {}
    failed_subitems: list[dict[str, Any]] = []
    incomparable_subitems: list[dict[str, Any]] = []
    sc_map = round_data.get("sample_classification") if isinstance(round_data.get("sample_classification"), dict) else {}
    for name in required_subitems:
        item = round_data.get(name)
        is_ok = isinstance(item, dict) and item.get("ok") is True
        subitem_ok[name] = is_ok
        if not is_ok:
            reason = item.get("error") if isinstance(item, dict) else "missing"
            failed_subitems.append({"subitem": name, "error": reason or "not_ok"})
        else:
            sc = sc_map.get(name) if isinstance(sc_map, dict) else None
            if (isinstance(item, dict) and item.get("comparable") is False) or (
                isinstance(sc, dict) and sc.get("comparable") is False
            ):
                incomp_reasons = sc.get("reasons") if isinstance(sc, dict) else ["incomparable"]
                incomparable_subitems.append({"subitem": name, "reasons": incomp_reasons or ["incomparable"]})
    path_changed = bool(((round_data.get("meta") or {}).get("path_check") or {}).get("path_changed"))
    offload_fb = round_data.get("offload_fallback_detected") is True
    return {
        "connect_ok": connect_ok,
        "ok": connect_ok and not failed_subitems,
        "comparable": connect_ok and not failed_subitems and not incomparable_subitems and not path_changed and not offload_fb,
        "subitem_ok": subitem_ok,
        "failed_subitems": failed_subitems,
        "incomparable_subitems": incomparable_subitems,
    }


def extract_valid_metric(
    round_data: dict[str, Any],
    path: str,
    required_subitems: tuple[str, ...] = REQUIRED_VIP_SUBITEMS,
    *,
    require_comparable: bool = False,
) -> float | None:
    """Read a numeric metric only when connect_ok is True and its owning subitem succeeded."""
    if not isinstance(round_data, dict) or round_data.get("connect_ok") is not True:
        return None
    parts = path.split(".")
    if not parts:
        return None
    owner = parts[0]
    sc_map = round_data.get("sample_classification") if isinstance(round_data.get("sample_classification"), dict) else {}
    if owner in required_subitems:
        sub = round_data.get(owner)
        if not isinstance(sub, dict) or sub.get("ok") is not True:
            return None
        if require_comparable:
            sc = sc_map.get(owner)
            if sub.get("comparable") is False or (isinstance(sc, dict) and sc.get("comparable") is False):
                return None
    elif owner == "meta":
        st = evaluate_round_status(round_data, required_subitems)
        if not st["ok"] or (require_comparable and not st["comparable"]):
            return None
    else:
        st = evaluate_round_status(round_data, required_subitems)
        if not st["ok"] or (require_comparable and not st["comparable"]):
            return None
    cur: Any = round_data
    for part in parts:
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    if isinstance(cur, bool) or not isinstance(cur, (int, float)) or not math.isfinite(cur):
        return None
    return float(cur)


def reconcile_round_metrics(round_data: dict[str, Any]) -> dict[str, Any]:
    """Return independent TX/RX/expired/undelivered/transport_lost reconciliation without conflation."""
    cal = round_data.get("ara_calibrated_metrics") or {}
    loss = cal.get("loss") or {}
    udp150 = round_data.get("udp_pps_150b") or {}
    udp1200 = round_data.get("udp_mtu_1200b") or {}
    game_only = round_data.get("game_only") or {}
    game_bulk = round_data.get("game_bulk") or {}
    return {
        "round_status": evaluate_round_status(round_data),
        "workload_udp150": {
            "ok": udp150.get("ok") is True,
            "sent": udp150.get("sent_packets"),
            "recv_unique": udp150.get("rx_unique_packets"),
            "error": udp150.get("error"),
        },
        "workload_udp1200": {
            "ok": udp1200.get("ok") is True,
            "sent": udp1200.get("sent_packets"),
            "recv_unique": udp1200.get("rx_unique_packets"),
            "error": udp1200.get("error"),
        },
        "workload_game_only": {
            "ok": game_only.get("ok") is True,
            "sent": game_only.get("sent"),
            "recv": game_only.get("recv"),
        },
        "workload_game_bulk": {
            "ok": game_bulk.get("ok") is True,
            "sent": game_bulk.get("game_sent"),
            "recv": game_bulk.get("game_recv"),
        },
        "ara_loss_breakdown": {
            "app_sent_packets": loss.get("app_sent_packets"),
            "app_rx_packets": loss.get("app_rx_packets"),
            "tx_local_drop_packets": loss.get("tx_local_drop_packets"),
            "rx_reassembly_drop_packets": loss.get("rx_reassembly_drop_packets"),
            "rx_tun_write_drop_packets": loss.get("rx_tun_write_drop_packets"),
            "app_undelivered_packets": loss.get("app_undelivered_packets"),
            "expired_drop_packets": loss.get("expired_drop_packets"),
            "transport_sent_packets": loss.get("transport_sent_packets"),
            "transport_lost_packets": loss.get("transport_lost_packets"),
        },
    }


def summarize_gap_table(comparisons: list[dict[str, Any]]) -> str:
    """Render concise Markdown comparison rows without hiding failures or untested metrics."""
    lines = [
        "| 场景/指标 | Ara 中位数 | 对照工具 | 对照中位数 | 有效配对 | 差值 95% CI | 波动带 | 结论 |",
        "| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    label_map = {
        "WIN": "领先",
        "LOSS": "落后",
        "TIE": "持平",
        "INCONCLUSIVE": "证据不足",
        "UNTESTED": "未测",
        "NOT_COMPARABLE": "不可比",
    }
    for c in comparisons:
        ci = (
            f"[{c['ci_low']}, {c['ci_high']}]"
            if c.get("ci_low") is not None and c.get("ci_high") is not None
            else "—"
        )
        ara_v = f"{c['ara_median']}" if c.get("ara_median") is not None else "未测"
        peer_v = f"{c['peer_median']}" if c.get("peer_median") is not None else "未测"
        n_pairs = c.get("n_pairs", 0)
        lines.append(
            f"| {c['metric']} | {ara_v} | {c['peer']} | {peer_v} | {n_pairs} | {ci} | ±{c['noise_band']} | {label_map.get(c['verdict'], c['verdict'])} |"
        )
    return "\n".join(lines) + "\n"


def alternating_schedule(tool_a: str, tool_b: str, pairs: int) -> list[tuple[str, int]]:
    if pairs < 1:
        raise ValueError("pairs must be >= 1")
    out: list[tuple[str, int]] = []
    for i in range(1, pairs + 1):
        out.append((tool_a, i))
        out.append((tool_b, i))
    return out


if __name__ == "__main__":
    print(json.dumps({"schedule_3": alternating_schedule("ara", "peer", 3)}))
