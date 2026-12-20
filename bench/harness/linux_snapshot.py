"""Run the opt-in Linux C7 tests in the CI job's private /run."""

import json
import os
from pathlib import Path
import subprocess
import sys


def require_private_tmpfs(path, source):
    # Stacked mounts share a pathname. Only the mount reached by opening it counts.
    fd = os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
        mount_id, = [line.split()[1] for line in info if line.startswith("mnt_id:")]
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            fields, filesystem = line.split(" - ", 1)
            parts = fields.split()
            if parts[0] == mount_id:
                if (parts[3:5] == ["/", path] and filesystem.split()[:2] == ["tmpfs", source]
                        and not any(f.startswith(("shared:", "master:")) for f in parts[6:])):
                    return
                raise RuntimeError(f"unexpected active mount for {path}: {line}")
        raise RuntimeError(f"no mount record for {path}")
    finally:
        os.close(fd)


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
    require_private_tmpfs("/run", "ara-snapshot-test")
    require_private_tmpfs("/opt", "ara-test-install")
    with open(sys.argv[1], encoding="utf-8") as build:
        run_tests(build)
