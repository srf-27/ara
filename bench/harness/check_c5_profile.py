#!/usr/bin/env python3
"""Compare one declared C5 dual-leg configuration on stdin, never a run or log.

python bench/harness/check_c5_profile.py loss-15-80ms-100m < declaration.json
Synthetic example (forward = client to server, return = server to client):
{"topology":"dual-veth-netns", "delay_unit":"one_way_egress_ms", "target_rtt_ms":80,
 "forward":{"delay_ms":40, "rate_mbit":100, "loss_pct":15, "loss_model":"random",
            "jitter_ms":5, "jitter_distribution":"normal"},
 "return":{"delay_ms":40, "rate_mbit":100, "loss_pct":0, "loss_model":"none",
           "jitter_ms":0, "jitter_distribution":"none"}}

Exit 0: configuration match only; 1: mismatch; 2: invalid input/reference.
Actual topology, traffic and independent unloaded mean RTT/loss calibration
(README section 3, not a single echo) cannot be established by a declaration.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from decimal import Decimal, InvalidOperation

if __package__:
    from . import run_matrix
else:
    import run_matrix


def unique_keys(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return obj


def reference(profile_id: str) -> dict:
    matrix = json.loads(
        run_matrix.DEFAULT_PROFILES.read_text(encoding="utf-8"),
        parse_constant=run_matrix.reject_nonstandard_json_constant,
        object_pairs_hook=unique_keys,
    )
    topology = matrix["topology"]
    if (
        type(matrix["schema_version"]) is not int or matrix["schema_version"] != 1
        or topology["reference_mode"] != "dual-veth-netns"
        or topology["delay_unit"] != "one_way_egress_ms"
        or topology["return_leg_applies"] != ["delay_ms", "rate_mbit"]
        or topology["forward_leg_applies"] != [
            "delay_ms", "jitter_ms", "loss_pct_or_burst_gemodel", "rate_mbit"
        ]
    ):
        raise ValueError("Unsupported reference topology")
    profiles = matrix["profiles"]
    if not isinstance(profiles, list) or not profiles or not all(
        isinstance(p, dict) for p in profiles
    ):
        raise ValueError("Reference profiles must be a nonempty list of objects")
    seen_ids: set[str] = set()
    for p in profiles:
        run_matrix.validate_profile(p, seen_ids)
    profile, = (p for p in profiles if p["id"] == profile_id)
    if (
        profile["category"] != "loss" or profile["burst_gemodel"] is not None
        or min(profile["jitter_ms"], profile["rate_mbit"], profile["loss_pct"]) <= 0
        or profile["target_rtt_ms"] != 2 * profile["delay_ms"]
    ):
        raise ValueError("Unsupported loss reference")
    both = {"delay_ms": profile["delay_ms"], "rate_mbit": profile["rate_mbit"]}
    # run_matrix.build_tc_command uses random loss and normal jitter on this leg.
    return {
        "topology": topology["reference_mode"],
        "delay_unit": topology["delay_unit"],
        "target_rtt_ms": profile["target_rtt_ms"],
        "forward": {
            **both, "loss_pct": profile["loss_pct"], "loss_model": "random",
            "jitter_ms": profile["jitter_ms"], "jitter_distribution": "normal",
        },
        "return": {
            **both, "loss_pct": 0, "loss_model": "none",
            "jitter_ms": 0, "jitter_distribution": "none",
        },
    }


def differences(declared, expected: dict, prefix: str = "") -> dict:
    if not isinstance(declared, dict) or declared.keys() != expected.keys():
        raise ValueError(f"{prefix.rstrip('.') or 'Declaration'} requires exactly: {', '.join(expected)}")
    required = {}
    for key, target in expected.items():
        path, value = prefix + key, declared[key]
        if isinstance(target, dict):
            required.update(differences(value, target, path + "."))
            continue
        if isinstance(target, str):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{path} requires a nonempty string")
        elif (
            type(value) not in (int, Decimal) or not math.isfinite(value)
            or value < 0 or (key == "loss_pct" and value > 100)
        ):
            raise ValueError(f"Invalid number for {path}")
        if value != target:
            required[path] = target
    return required


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "profile",
        choices=("loss-5-80ms-100m", "loss-15-80ms-100m", "loss-25-j5-80ms-100m", "loss-25-80ms-100m"),
    )
    profile = parser.parse_args(argv).profile
    report = {"profile": profile, "scope": "CONFIG_ONLY"}
    try:
        expected = reference(profile)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        print(json.dumps({**report, "status": "INVALID_REFERENCE"}))
        return 2
    try:
        # Compare decimal input exactly, including sub-float differences from 0.
        declared = json.load(
            sys.stdin, parse_float=Decimal, object_pairs_hook=unique_keys,
            parse_constant=run_matrix.reject_nonstandard_json_constant,
        )
        required = differences(declared, expected)
    except (OSError, ValueError, InvalidOperation, OverflowError, RecursionError) as exc:
        print(json.dumps({**report, "status": "INVALID_DECLARATION", "error": str(exc)}))
        return 2
    status = "CONFIG_MISMATCH" if required else "CONFIG_MATCH"
    print(json.dumps({**report, "status": status, "required_changes": required}))
    return 1 if required else 0


if __name__ == "__main__":
    raise SystemExit(main())
