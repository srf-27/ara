#!/usr/bin/env bash
set -euo pipefail

# Linux tc/netem weak-network shaper for Ara benchmarks.
# Supports --dry-run on any host (no root or iproute2 required when dry-running).

usage() {
  cat <<'EOF'
Usage:
  netem_apply.sh apply --iface <dev> --delay-ms <N> [--jitter-ms <N>] [--loss-pct <F>] \
                       [--rate-mbit <N>] [--burst-gemodel "<p> <r> <1-h> <1-k>"] [--dry-run]
  netem_apply.sh clear --iface <dev> [--dry-run]
  netem_apply.sh show  --iface <dev> [--dry-run]
EOF
}

if [[ $# -lt 1 ]]; then
  usage >&2
  exit 2
fi

ACTION="$1"
shift

IFACE=""
DELAY_MS="0"
JITTER_MS="0"
LOSS_PCT="0"
RATE_MBIT="0"
BURST_GEMODEL=""
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iface) IFACE="$2"; shift 2 ;;
    --delay-ms) DELAY_MS="$2"; shift 2 ;;
    --jitter-ms) JITTER_MS="$2"; shift 2 ;;
    --loss-pct) LOSS_PCT="$2"; shift 2 ;;
    --rate-mbit) RATE_MBIT="$2"; shift 2 ;;
    --burst-gemodel) BURST_GEMODEL="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$IFACE" ]]; then
  echo "Error: --iface is required" >&2
  exit 2
fi

run_cmd() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

case "$ACTION" in
  apply)
    cmd=(tc qdisc replace dev "$IFACE" root netem)
    if [[ "$DELAY_MS" != "0" ]]; then
      if [[ "$JITTER_MS" != "0" ]]; then
        cmd+=(delay "${DELAY_MS}ms" "${JITTER_MS}ms" distribution normal)
      else
        cmd+=(delay "${DELAY_MS}ms")
      fi
    fi

    if [[ -n "$BURST_GEMODEL" ]]; then
      # shellcheck disable=SC2206
      parts=($BURST_GEMODEL)
      if [[ "${#parts[@]}" -ne 4 ]]; then
        echo "Error: --burst-gemodel requires 4 percentages: '<p> <r> <1-h> <1-k>'" >&2
        exit 2
      fi
      cmd+=(loss gemodel "${parts[0]}%" "${parts[1]}%" "${parts[2]}%" "${parts[3]}%")
    elif [[ "$LOSS_PCT" != "0" && "$LOSS_PCT" != "0.0" ]]; then
      cmd+=(loss random "${LOSS_PCT}%")
    fi

    if [[ "$RATE_MBIT" != "0" ]]; then
      cmd+=(rate "${RATE_MBIT}mbit")
    fi

    run_cmd "${cmd[@]}"
    ;;
  clear)
    run_cmd tc qdisc del dev "$IFACE" root
    ;;
  show)
    run_cmd tc qdisc show dev "$IFACE"
    ;;
  *)
    echo "Unknown action: $ACTION" >&2
    usage >&2
    exit 2
    ;;
esac
