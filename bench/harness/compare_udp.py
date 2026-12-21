"""Recompute loopback RTTs only. Driver hits and cleanup need separate evidence."""

import argparse
import hashlib
import json
import math
from pathlib import Path
import statistics


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def observation(path, port):
    with path.open("rb") as stream:
        data = stream.read(16385)
    if len(data) > 16384 or not data.endswith(b"\n"):
        raise ValueError("oversized or incomplete observation")
    lines = data.decode("utf-8").splitlines()
    if len(lines) != 5 or lines[-1] != "External filter and calibration NOT_EVALUATED":
        raise ValueError("expected one complete loopback observation")
    clock, forward, reverse, summary = [
        json.loads(line, object_pairs_hook=unique) for line in lines[:4]
    ]
    if not all(type(row) is dict for row in (clock, forward, reverse, summary)):
        raise ValueError("expected JSON objects")
    resolution = clock.get("resolution")
    if (set(clock) != {"clock", "monotonic", "adjustable", "implementation", "resolution"}
            or clock.get("clock") != "perf_counter_ns" or clock.get("monotonic") is not True
            or clock.get("adjustable") is not False or not isinstance(clock.get("implementation"), str)
            or not clock["implementation"]
            or type(resolution) is not float or not math.isfinite(resolution) or resolution <= 0):
        raise ValueError("invalid performance clock")
    totals = []
    stats = []
    for index, row in enumerate((forward, reverse)):
        samples = row.get("rtt_ns")
        if (type(samples) is not list or len(samples) != 40
                or any(type(ns) is not int or not 0 < ns < 2**64 for ns in samples)):
            raise ValueError("expected 40 positive integer RTTs per origin")
        expected = dict(phase="loopback-observation", source=["127.0.0.1", port + index],
                        destination=["127.0.0.1", port + 1 - index], rtt_ns=samples, errors={})
        if not same_fields(row, expected):
            raise ValueError("unexpected origin, destination or echo error")
        totals.append(sum(samples))
        stats.append(dict(min_ns=min(samples), mean_ns=statistics.mean(samples),
                          max_ns=max(samples), deviation_ns=statistics.pstdev(samples)))
    if not same_fields(summary, dict(phase="loopback-observation", summaries=stats)):
        raise ValueError("reported statistics disagree with samples")
    return clock, totals, hashlib.sha256(data).hexdigest()


def same_fields(actual, expected):
    # Python equality alone treats True, 1 and 1.0 as interchangeable.
    return json.dumps(actual, sort_keys=True, allow_nan=False) == json.dumps(expected, sort_keys=True)


def compare(baseline, shaped, port):
    if not 1024 <= port <= 65534:
        raise ValueError("expected consecutive unprivileged ports")
    clock, before, first = observation(baseline, port)
    other, after, second = observation(shaped, port)
    if clock != other or first == second:
        raise ValueError("clock mismatch or reused observation")
    rows = []
    for index, (start, end) in enumerate(zip(before, after)):
        delta = end - start
        # Compare sums so a one-nanosecond miss across 40 echoes cannot round away.
        within = all(77_000_000 * 40 <= n <= 83_000_000 * 40 for n in (end, delta))
        rows.append(dict(origin=port + index, count=40, baseline_sum_ns=str(start),
                         shaped_sum_ns=str(end), increase_sum_ns=str(delta), within=within))
    return dict(baseline_sha256=first, shaped_sha256=second, origins=rows,
                driver="NOT_EVALUATED", gate="NOT_EVALUATED")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("shaped", type=Path)
    args = parser.parse_args()
    try:
        result = compare(args.baseline, args.shaped, args.port)
    except (ValueError, OSError, RecursionError) as exc:
        parser.error(str(exc))
    print(json.dumps(result))
    if not all(row["within"] for row in result["origins"]):
        raise SystemExit(1)
