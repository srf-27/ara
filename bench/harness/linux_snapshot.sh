#!/bin/bash
# Called after CI has isolated /run, /opt, networking and processes and dropped privileges.
set -euo pipefail
test "$(id -u)" -ne 0
python3 bench/harness/linux_snapshot.py "$1"
