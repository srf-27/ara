#!/usr/bin/env bash
# Idempotent single-node setup, migration, atomic backup, and staging restore helper (`IMP-07`).
# Repeated `init` never overwrites existing keys, `.env`, or database data.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${DIR}/../.." && pwd -P)"
ENV_FILE="${DIR}/.env"
SECRETS_DIR="${DIR}/secrets"
COMPOSE=(docker compose -f "${DIR}/docker-compose.yml" --env-file "${ENV_FILE}")

TMP_BACKUP=""
RESTORE_STAGE_DB=""
cleanup_on_exit() {
    if [[ -n "${TMP_BACKUP}" && -e "${TMP_BACKUP}" ]]; then
        rm -f "${TMP_BACKUP}"
    fi
    if [[ -n "${RESTORE_STAGE_DB}" ]]; then
        "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U ara -d postgres \
            -c "DROP DATABASE IF EXISTS \"${RESTORE_STAGE_DB}\";" >/dev/null 2>&1 || true
    fi
}
trap cleanup_on_exit EXIT INT TERM

read_env_value() {
    local key="$1"
    if [[ ! -f "${ENV_FILE}" ]]; then
        return 0
    fi
    awk -F= -v k="${key}" '
        $1 == k {
            sub(/^[^=]*=/, "")
            sub(/\r$/, "")
            print
            exit
        }
    ' "${ENV_FILE}"
}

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

file_mode_octal() {
    stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"
}

file_owner_uid() {
    stat -c '%u' "$1" 2>/dev/null || stat -f '%u' "$1"
}

verify_secret_file() {
    local path="$1"
    local expected_uid="$2"
    if [[ -L "${path}" || ! -f "${path}" ]]; then
        echo "Secret file must be a regular non-symlink file: ${path}" >&2
        exit 1
    fi
    local mode uid
    mode="$(file_mode_octal "${path}")"
    uid="$(file_owner_uid "${path}")"
    if [[ "${mode}" != "600" ]]; then
        echo "Secret file ${path} has mode ${mode}; expected 600 (run chmod 600 '${path}')." >&2
        exit 1
    fi
    if [[ "${uid}" != "${expected_uid}" ]]; then
        echo "Secret file ${path} is owned by UID ${uid}, but ARA_UID is ${expected_uid}; container cannot read 0600 secret." >&2
        exit 1
    fi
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

    mkdir -p "${SECRETS_DIR}"
    chmod 700 "${SECRETS_DIR}"
    write_secret_if_missing "${SECRETS_DIR}/relay-admin.key" 32
    write_secret_if_missing "${SECRETS_DIR}/ticket.key" 32

    if [[ "$(id -u)" -eq 0 ]]; then
        chown "${target_uid}:${target_gid}" "${SECRETS_DIR}" "${SECRETS_DIR}/relay-admin.key" "${SECRETS_DIR}/ticket.key"
    fi

    if [[ ! -f "${ENV_FILE}" ]]; then
        umask 077
        cat > "${ENV_FILE}" <<EOF
POSTGRES_PASSWORD=$(openssl rand -hex 24)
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
        echo "Initialized ${ENV_FILE} (update ARA_PUBLIC_IP / ARA_TLS_SAN / ARA_PUBLIC_URL / ARA_RELAY_PUBLISH_BIND before exposing)."
    else
        echo "Keeping existing ${ENV_FILE} and secrets unchanged."
    fi

    local env_uid
    env_uid="$(read_env_value ARA_UID)"
    env_uid="${env_uid:-65532}"
    verify_secret_file "${SECRETS_DIR}/relay-admin.key" "${env_uid}"
    verify_secret_file "${SECRETS_DIR}/ticket.key" "${env_uid}"

    "${COMPOSE[@]}" up -d postgres
    "${COMPOSE[@]}" run --rm ara-control --migrate-only
    echo "Migrations completed."
}

cmd_backup() {
    local out="${1:?usage: $0 backup <file.sql>}"
    local out_dir out_base out_abs
    out_dir="$(dirname "${out}")"
    out_base="$(basename "${out}")"
    if [[ -z "${out_base}" || "${out_base}" == "." || "${out_base}" == ".." ]]; then
        echo "Invalid backup file path: ${out}" >&2
        exit 1
    fi
    mkdir -p "${out_dir}"
    out_abs="$(cd "${out_dir}" && pwd -P)/${out_base}"
    if [[ "${out_abs}" == "${REPO_ROOT}" || "${out_abs}" == "${REPO_ROOT}/"* ]]; then
        echo "Refusing to write backup inside repository root (${REPO_ROOT}); choose a path outside the repo." >&2
        exit 1
    fi

    umask 077
    TMP_BACKUP="$(mktemp "$(dirname "${out_abs}")/.ara-backup.XXXXXX")"
    chmod 600 "${TMP_BACKUP}"
    "${COMPOSE[@]}" exec -T postgres pg_dump -U ara -d ara --format=plain --no-owner --no-privileges > "${TMP_BACKUP}"

    if [[ ! -s "${TMP_BACKUP}" ]]; then
        echo "Backup dump is empty; existing backup preserved." >&2
        exit 1
    fi
    if ! grep -qF -- "-- PostgreSQL database dump complete" "${TMP_BACKUP}"; then
        echo "Backup dump missing completion marker; existing backup preserved." >&2
        exit 1
    fi

    mv -f "${TMP_BACKUP}" "${out_abs}"
    TMP_BACKUP=""
    chmod 600 "${out_abs}"
    echo "Backup written atomically to ${out_abs}."
}

cmd_restore() {
    local src="${1:?usage: $0 restore <file.sql>}"
    if [[ -L "${src}" || ! -f "${src}" || ! -s "${src}" ]]; then
        echo "Backup file must be a non-empty regular file: ${src}" >&2
        exit 1
    fi
    if grep -qE '^[[:space:]]*\\c(onnect)?([[:space:]]|$)' "${src}"; then
        echo "Refusing backup containing \\connect directive." >&2
        exit 1
    fi

    local pg_pw
    pg_pw="$(read_env_value POSTGRES_PASSWORD)"
    if [[ -z "${pg_pw}" ]]; then
        echo "Missing POSTGRES_PASSWORD in ${ENV_FILE}" >&2
        exit 1
    fi

    local stamp stage_db prev_db
    stamp="$(date +%s)_$$"
    stage_db="ara_restore_${stamp}"
    prev_db="ara_prev_${stamp}"
    RESTORE_STAGE_DB="${stage_db}"

    "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U ara -d postgres \
        -c "CREATE DATABASE \"${stage_db}\" OWNER ara;"
    "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U ara -d "${stage_db}" < "${src}"
    "${COMPOSE[@]}" run --rm -e "DATABASE_URL=postgres://ara:${pg_pw}@postgres:5432/${stage_db}" ara-control --migrate-only
    "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U ara -d "${stage_db}" \
        -c "SELECT count(*) FROM _sqlx_migrations; SELECT count(*) FROM devices; SELECT count(*) FROM rooms;" >/dev/null

    local was_running=0
    if [[ -n "$("${COMPOSE[@]}" ps -q --status running ara-control 2>/dev/null || true)" ]]; then
        was_running=1
        "${COMPOSE[@]}" stop ara-control
    fi

    "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U ara -d postgres \
        -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname IN ('ara', '${stage_db}') AND pid <> pg_backend_pid();" >/dev/null
    "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U ara -d postgres \
        -c "ALTER DATABASE ara RENAME TO \"${prev_db}\";"
    if ! "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U ara -d postgres \
        -c "ALTER DATABASE \"${stage_db}\" RENAME TO ara;"; then
        "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U ara -d postgres \
            -c "ALTER DATABASE \"${prev_db}\" RENAME TO ara;" || true
        if [[ "${was_running}" -eq 1 ]]; then
            "${COMPOSE[@]}" start ara-control || true
        fi
        echo "Restore cutover failed; rolled back live database ara." >&2
        exit 1
    fi
    RESTORE_STAGE_DB=""
    "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U ara -d postgres \
        -c "DROP DATABASE IF EXISTS \"${prev_db}\";"
    if [[ "${was_running}" -eq 1 ]]; then
        "${COMPOSE[@]}" start ara-control
    fi
    echo "Restore, migration, schema check, and cutover completed."
}

case "${1:-}" in
    init) cmd_init ;;
    backup) shift; cmd_backup "$@" ;;
    restore) shift; cmd_restore "$@" ;;
    *)
        echo "Usage: $0 {init|backup <file.sql>|restore <file.sql>}" >&2
        exit 2
        ;;
esac
