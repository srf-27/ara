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

# The Python emitter passes one argument per line to mapfile.
if [[ -z "$IFACE" || "$IFACE" == *[[:space:][:cntrl:]]* ]]; then
  echo "Error: --iface is required and must not contain whitespace or control characters" >&2
  exit 2
fi

ensure_safe_root_qdisc() {
  local iface="$1"
  local existing_qdisc line
  if ! existing_qdisc="$(tc qdisc show dev "$iface")"; then
    echo "Error: failed to inspect existing qdisc on '$iface'" >&2
    exit 1
  fi

  while IFS= read -r line; do
    [[ -z "${line//[[:space:]]/}" ]] && continue
    if [[ ! "$line" =~ ^qdisc[[:space:]]+(noqueue|pfifo_fast|fq_codel|mq|noop)[[:space:]]+0:[[:space:]]+(root|parent[[:space:]]+:[0-9a-fA-F]+)([[:space:]]|$) ]]; then
      echo "Error: refusing to overwrite existing non-default qdisc on '$iface': $line" >&2
      exit 3
    fi
  done <<< "$existing_qdisc"
}

ensure_owned_root_qdisc() {
  local iface="$1"
  local existing_qdisc line matched=0
  if ! existing_qdisc="$(tc qdisc show dev "$iface")"; then
    echo "Error: failed to inspect existing qdisc on '$iface' before clear" >&2
    exit 1
  fi

  while IFS= read -r line; do
    [[ -z "${line//[[:space:]]/}" ]] && continue
    if [[ "$line" =~ ^qdisc[[:space:]]+netem[[:space:]]+a4a0:(0+)?[[:space:]]+root([[:space:]]|$) ]]; then
      matched=$((matched + 1))
    else
      echo "Error: refusing to clear qdisc on '$iface': active qdisc is not owned by ara-harness (expected 'qdisc netem a4a0: root', found: $line)" >&2
      exit 4
    fi
  done <<< "$existing_qdisc"

  if [[ "$matched" -ne 1 ]]; then
    echo "Error: refusing to clear qdisc on '$iface': expected ara-harness 'qdisc netem a4a0: root' not present" >&2
    exit 4
  fi
}

run_cmd() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

resolve_python_and_matrix_script() {
  local script_dir
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  if [[ -n "${ARA_PYTHON_BIN:-}" ]]; then
    PYTHON_BIN="$ARA_PYTHON_BIN"
  elif command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="python3"
  elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN="python"
  else
    echo "Error: python3/python is required to build canonical tc arguments" >&2
    exit 2
  fi

  if command -v cygpath >/dev/null 2>&1; then
    RUN_MATRIX_PY="$(cygpath -m "$script_dir/run_matrix.py")"
  else
    RUN_MATRIX_PY="$script_dir/run_matrix.py"
  fi
}

case "$ACTION" in
  apply)
    resolve_python_and_matrix_script
    emit_args=(
      --emit-tc-argv
      "--action=apply"
      "--iface=$IFACE"
      "--delay-ms=$DELAY_MS"
      "--jitter-ms=$JITTER_MS"
      "--loss-pct=$LOSS_PCT"
      "--rate-mbit=$RATE_MBIT"
    )
    if [[ -n "$BURST_GEMODEL" ]]; then
      emit_args+=("--burst-gemodel=$BURST_GEMODEL")
    fi
    if [[ "$DRY_RUN" -eq 0 ]]; then
      emit_args+=(--live)
    fi
    raw_argv="$("$PYTHON_BIN" "$RUN_MATRIX_PY" "${emit_args[@]}")"
    mapfile -t cmd <<< "$raw_argv"

    if [[ "$DRY_RUN" -eq 0 ]]; then
      ensure_safe_root_qdisc "$IFACE"
    fi

    run_cmd "${cmd[@]}"
    ;;
  clear)
    resolve_python_and_matrix_script
    raw_argv="$("$PYTHON_BIN" "$RUN_MATRIX_PY" --emit-tc-argv --action=clear "--iface=$IFACE")"
    mapfile -t cmd <<< "$raw_argv"

    if [[ "$DRY_RUN" -eq 0 ]]; then
      ensure_owned_root_qdisc "$IFACE"
    fi

    run_cmd "${cmd[@]}"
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
