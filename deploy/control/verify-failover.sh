#!/usr/bin/env bash
# Explicit opt-in: bash verify-failover.sh --run (disposable local Compose fixture).
set -euo pipefail
exec python3 -I -B "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/verify_failover.py" "$@"
