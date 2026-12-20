"""Run the opt-in Linux C7 tests in the CI job's private /run."""

import json
import os
from pathlib import Path
import subprocess
import sys


def run_tests(messages):
    if not os.getuid():
        raise RuntimeError("snapshot tests must run unprivileged")
    cases = {
        "linux_snapshot": "per_user_snapshot_cli",
        "linux_snapshot_service": "real_snapshot_service_lifecycle",
    }
    binaries = {}
    for line in messages:
        event = json.loads(line)
        if event["reason"] != "compiler-artifact" or not event["executable"]:
            continue
        name = event["target"]["name"]
        if name in cases and event["target"]["kind"] == ["test"]:
            if name in binaries:
                raise RuntimeError(f"ambiguous test binary for {name}")
            binaries[name] = event["executable"]

    for name, case in cases.items():
        # libtest exits successfully when an obsolete --exact filter matches nothing.
        command = [binaries[name], "--ignored", "--exact", case]
        listing = subprocess.check_output([*command, "--list"], text=True, timeout=10)
        if f"{case}: test" not in listing.splitlines():
            raise RuntimeError(f"missing isolated test {case}")
        subprocess.run([*command, "--nocapture"], check=True, timeout=60)
        if any(Path(f"/run/ara/{os.getuid()}").iterdir()):
            raise RuntimeError(f"{case} left files in its runtime directory")


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as build:
        run_tests(build)
