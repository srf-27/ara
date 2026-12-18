"""S2-3B offline event accounting. No sockets, subprocesses or acceptance decisions."""

import json
import sys
from pathlib import Path

MANIFEST = json.loads(Path(__file__).with_name("scenarios.json").read_text(encoding="utf-8"))
NS = 1_000_000_000
HZ = MANIFEST["game_hz"]
DEADLINE = MANIFEST["deadline_ns"]
FRAME = MANIFEST["game_body_bytes"] + MANIFEST["overlay_bytes"]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def number(value, low=0, high=2**64 - 1):
    require(type(value) is int and low <= value <= high, "integer out of range")
    return value


def fields(obj, keys):
    require(isinstance(obj, dict) and obj.keys() == set(keys), f"expected fields {keys}")


def due_ns(seq):
    return seq * NS // HZ


def game_stats(rows, duplicate, end, drain, step, switch_seq=None):
    count = (end * HZ + NS - 1) // NS
    require(isinstance(rows, list) and len(rows) == count, "incomplete game schedule")
    stats = {p: dict(sent=0, received=0, drop=0, unknown=0) for p in ("direct", "relay")}
    latencies = []
    drops = late = suppressed = 0
    first = timely = None
    for i, row in enumerate(rows):
        require(isinstance(row, list) and len(row) == 3, "expected [seq, direct, relay]")
        seq, direct, relay = row
        require(number(seq) == i, "missing or repeated sequence")
        if switch_seq is not None and i >= switch_seq:
            require(not duplicate and direct is None and relay != "breaker", "wrong generation")
        else:
            require(relay is None or (duplicate and direct is not None), "unpaired copy")
        if direct is None and relay is None:
            continue
        if relay == "breaker":
            suppressed += 1
            relay = None
        due = due_ns(i)
        arrivals = []
        all_dropped = True
        for path, event in (("direct", direct), ("relay", relay)):
            if event is None:
                continue
            require(isinstance(event, list) and len(event) == 2, "expected [send_ns, outcome]")
            sent = number(event[0], due, end - 1)
            if path == "relay" and duplicate:
                require(sent >= direct[0], "copy precedes primary")
            outcome = event[1]
            counters = stats[path]
            counters["sent"] += 1
            if outcome != "drop":
                all_dropped = False
            if outcome in ("drop", "unknown"):
                counters[outcome] += 1
            else:
                arrivals.append(number(outcome, sent, drain))
                counters["received"] += 1
        if not arrivals:
            drops += all_dropped
            continue
        at = min(arrivals)
        latency = at - due
        latencies.append(latency)
        late += latency > DEADLINE
        if step is not None and due >= step:
            if first is None or at < first:
                first = at
            if latency <= DEADLINE and (timely is None or at < timely):
                timely = at

    latencies.sort()
    unique = len(latencies)
    direct, relay = stats["direct"], stats["relay"]
    sent = direct["sent"] + (relay["sent"] if switch_seq is not None else 0)
    missed = count - unique + late
    result = dict(
        scheduled=count, sent=sent, unsent=count - sent, unique=unique,
        on_time=unique - late, late=late, missed=missed, miss_fraction=missed / count,
        undelivered=sent - unique, confirmed_dropped=drops, unknown=sent - unique - drops,
        effective_loss_fraction=(sent - unique) / sent if sent else None,
        duplicate_arrivals=direct["received"] + relay["received"] - unique,
        redundant_bytes=relay["sent"] * FRAME if duplicate else 0, explicit_breaker_suppressed=suppressed,
        paths=stats,
    )
    for p in (50, 95, 99):
        result[f"p{p}_ns"] = latencies[(p * unique - 1) // 100] if unique else None
    if step is not None:
        result["first_after_step_ns"] = None if first is None else first - step
        result["first_timely_after_step_ns"] = None if timely is None else timely - step
    return result


def file_stats(samples, end, step):
    require(isinstance(samples, list) and len(samples) >= 2, "missing file samples")
    times = {}
    last, total = -1, 0
    for sample in samples:
        require(isinstance(sample, list) and len(sample) == 2, "expected [time_ns, verified_bytes]")
        last = number(sample[0], last + 1, end)
        total = times[last] = number(sample[1], total)

    def bps(start, stop):
        require(start in times and stop in times, "missing counter at window boundary")
        return (times[stop] - times[start]) * 8 * NS / (stop - start)

    result = {"goodput_bps": bps(0, end)}
    if step is not None:
        result.update(before_bps=bps(0, step), transition_bps=bps(step, step + NS),
                      after_bps=bps(step + NS, end))
    return result


def report(trace):
    fields(trace, ("schema", "profile", "pair_id", "seed", "end_ns", "drain_ns", "step_ns", "arms"))
    require(trace["schema"] == MANIFEST["schema"], "wrong schema")
    profile = trace["profile"]
    require(isinstance(profile, str) and profile in MANIFEST["profiles"], "unknown profile")
    require(isinstance(trace["pair_id"], str) and 0 < len(trace["pair_id"]) <= 128, "bad pair ID")
    number(trace["seed"])
    end = number(trace["end_ns"], 1)
    drain = number(trace["drain_ns"], max(end, due_ns((end * HZ - 1) // NS) + DEADLINE))
    step = trace["step_ns"]
    if profile == "step":
        number(step, 1, end - NS - 1)
    else:
        require(step is None, "unexpected rate change")
    required = MANIFEST["profiles"][profile]["arms"]
    fields(trace["arms"], required)
    results = {}
    for name in required:
        arm = trace["arms"][name]
        keys = [] if name in ("file_reference", "file_only") else ["games"]
        if name != "game_only":
            keys.append("file")
        if step is not None:
            keys.append("bulk_suppressed_ns")
        fields(arm, keys)
        row = results[name] = {}
        if "games" in arm:
            row.update(game_stats(arm["games"], name == "duplicate", end, drain, step))
        if "file" in arm:
            row.update(file_stats(arm["file"], end, step))
        if step is not None:
            at = arm["bulk_suppressed_ns"]
            row["bulk_response_ns"] = None if at is None else number(at, step, end) - step

    if "game_only" in results:
        ref = results["game_only"]["p99_ns"]
        for name in ("single", "dual"):
            value = results[name]["p99_ns"]
            results[name]["added_p99_ns"] = None if None in (value, ref) else value - ref

        # Both arms span [0, end]. A future 90% gate must compare 10 * actual >= 9 * base.
        def file_bytes(name):
            samples = trace["arms"][name]["file"]
            return samples[-1][1] - samples[0][1]

        base = file_bytes("file_reference")
        results["file_only"]["goodput_ratio"] = file_bytes("file_only") / base if base else None
    if "duplicate" in results:
        base = results["dual"]["missed"]
        saved = base - results["duplicate"]["missed"]
        results["duplicate"]["miss_reduction_fraction"] = saved / base if base else None
    return {**trace, "arms": results, "deadline_ns": DEADLINE,
            "evidence": "offline replay only", "native_comparison": "NOT_EVALUATED"}


def unique_object(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


if __name__ == "__main__":
    try:
        limit = 16 * 1024 * 1024
        raw = sys.stdin.buffer.read(limit + 1)
        require(len(raw) <= limit, "input exceeds 16 MiB")
        print(json.dumps(report(json.loads(raw, object_pairs_hook=unique_object)), sort_keys=True))
    except (ValueError, RecursionError) as exc:
        sys.exit(f"invalid S2-3B trace: {exc}")
