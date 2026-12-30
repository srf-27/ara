#!/usr/bin/env bash
# Idempotent single-node setup and SQLite backup/restore helper.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${DIR}/../.." && pwd -P)"
ENV_FILE="${DIR}/.env"
SECRETS_DIR="${DIR}/secrets"
COMPOSE=(docker compose -f "${DIR}/docker-compose.yml" --env-file "${ENV_FILE}")

write_secret_if_missing() {
    local path="$1"
    local bytes="$2"
    if [[ -e "${path}" ]]; then
        return 0
    fi
    umask 077
    openssl rand -hex "${bytes}" > "${path}"
    chmod 600 "${path}"
}

cmd_init() {
    local target_uid target_gid
    if [[ "$(id -u)" -eq 0 ]]; then
        target_uid="${ARA_UID:-65532}"
        target_gid="${ARA_GID:-65532}"
    else
        target_uid="$(id -u)"
        target_gid="$(id -g)"
    fi

    mkdir -p "${SECRETS_DIR}" "${DIR}/data"
    chmod 700 "${SECRETS_DIR}" "${DIR}/data"
    write_secret_if_missing "${SECRETS_DIR}/relay-admin.key" 32
    write_secret_if_missing "${SECRETS_DIR}/ticket.key" 32

    if [[ "$(id -u)" -eq 0 ]]; then
        chown "${target_uid}:${target_gid}" "${SECRETS_DIR}" "${DIR}/data" "${SECRETS_DIR}/relay-admin.key" "${SECRETS_DIR}/ticket.key"
    fi

    if [[ ! -f "${ENV_FILE}" ]]; then
        umask 077
        cat > "${ENV_FILE}" <<EOF
ARA_CONTROL_AUTHORITY_SEED_HEX=$(openssl rand -hex 32)
ARA_CONTROL_HMAC_SECRET_HEX=$(openssl rand -hex 32)
ARA_CONTROL_ADMIN_TOKEN=$(openssl rand -hex 24)
ARA_CONTROL_METRICS_TOKEN=$(openssl rand -hex 24)
ARA_UID=${target_uid}
ARA_GID=${target_gid}
ARA_PUBLIC_IP=127.0.0.1
ARA_TLS_SAN=127.0.0.1
ARA_PUBLIC_URL=https://127.0.0.1:8443
ARA_CONTROL_PUBLISH_BIND=127.0.0.1
ARA_RELAY_PUBLISH_BIND=127.0.0.1
ARA_TCP_BRIDGE_PORT=443
ARA_ROOM_IDLE_TTL_SECS=3600
EOF
        chmod 600 "${ENV_FILE}"
        echo "Initialized ${ENV_FILE} (update ARA_PUBLIC_IP / ARA_TLS_SAN / ARA_PUBLIC_URL / ARA_CONTROL_PUBLISH_BIND=0.0.0.0 / ARA_RELAY_PUBLISH_BIND=0.0.0.0 before exposing publicly)."
    else
        echo "Keeping existing ${ENV_FILE} and secrets unchanged."
    fi
}

cmd_backup() (
    local out="${1:?usage: $0 backup <file.db>}"
    local out_dir out_base out_abs
    out_dir="$(dirname "${out}")"
    out_base="$(basename "${out}")"
    mkdir -p "${out_dir}"
    out_abs="$(cd "${out_dir}" && pwd -P)/${out_base}"
    if [[ "${out_abs}" == "${REPO_ROOT}" || "${out_abs}" == "${REPO_ROOT}/"* ]]; then
        echo "Refusing to write backup inside repository root (${REPO_ROOT})." >&2
        exit 1
    fi
    umask 077
    tmp="$(mktemp "${out_abs}.XXXXXXXX")"
    trap 'rm -f -- "$tmp"' EXIT
    "${COMPOSE[@]}" exec -T ara-control sh -ec '
        db=$(mktemp /tmp/ara-backup.XXXXXXXX)
        trap "rm -f $db" EXIT
        sqlite3 -readonly /var/lib/ara/control.db ".timeout 5000" ".backup $db"
        cat "$db"
    ' > "$tmp"
    test -s "$tmp"
    mv -fT -- "$tmp" "${out_abs}"
    echo "SQLite backup written to ${out_abs}."
)

case "${1:-}" in
    init) cmd_init ;;
    backup) shift; cmd_backup "$@" ;;
    *)
        echo "Usage: $0 {init|backup <file.db>}" >&2
        exit 2
        ;;
esac
