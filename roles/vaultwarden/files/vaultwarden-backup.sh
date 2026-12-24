#!/usr/bin/env bash
# Hot-backup Vaultwarden SQLite DB and data folder, encrypt, upload to S3.

set -euo pipefail
IFS=$'\n\t'
umask 077

usage() {
    cat <<'EOF'
Usage: vaultwarden-backup.sh [--help|-h]

Creates a consistent SQLite backup of Vaultwarden along with config.json,
rsa_key*, attachments/, and sends/, streams the gzip tar archive through
AES-256 GPG symmetric encryption, uploads it to an S3-compatible bucket via
rclone, and optionally prunes older remote archives.

Required environment variables:
  S3_BUCKET              Target S3 bucket name
  S3_ACCESS_KEY_ID       S3 access key ID
  S3_SECRET_ACCESS_KEY   S3 secret access key
  BACKUP_ENCRYPTION_KEY  Passphrase used for AES-256 symmetric encryption

Optional environment variables:
  S3_ENDPOINT            S3 endpoint URL (empty for AWS S3)
  S3_REGION              S3 region (default: auto)
  S3_PROVIDER            rclone S3 provider (default: Other)
  S3_PREFIX              Key prefix inside bucket (default: vaultwarden)
  BACKUP_RETENTION_DAYS  Days to keep remote archives, 0 disables (default: 30)
  VAULTWARDEN_DATA_DIR   Vaultwarden data path (default: /var/lib/vaultwarden)

When CREDENTIALS_DIRECTORY is set (systemd LoadCredential=), the script also
loads ${CREDENTIALS_DIRECTORY}/backup.env using a strict KEY=VAL parser that
allows only the documented variables above without shell expansion.

Exit codes:
  0  Backup created, encrypted, and uploaded (or --help shown)
  1  Validation, configuration, backup, or upload error
  2  Invalid command-line arguments
EOF
}

if (( $# > 0 )); then
    case "${1}" in
        -h|--help)
            if (( $# > 1 )); then
                echo "ERROR: Unexpected argument: ${2}" >&2
                usage >&2
                exit 2
            fi
            usage
            exit 0
            ;;
        *)
            echo "ERROR: Unknown argument: ${1}" >&2
            usage >&2
            exit 2
            ;;
    esac
fi

require_cmd() {
    local cmd="${1}"
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "ERROR: Required command not found: ${cmd}" >&2
        exit 1
    fi
}

require_env() {
    local name="${1}"
    if [[ -z "${!name:-}" ]]; then
        echo "ERROR: Required environment variable is not set: ${name}" >&2
        exit 1
    fi
}

for cmd in sqlite3 tar gpg rclone; do
    require_cmd "${cmd}"
done

load_env_file() {
    local env_file="${1}"
    local line key val
    local lineno=0
    while IFS= read -r line || [[ -n "${line}" ]]; do
        lineno=$(( lineno + 1 ))
        line="${line%$'\r'}"
        [[ "${line}" =~ ^[[:space:]]*(#.*)?$ ]] && continue
        if [[ "${line}" != *=* ]]; then
            echo "ERROR: Invalid line in backup.env:${lineno}" \
                "(missing '=')" >&2
            exit 1
        fi
        key="${line%%=*}"
        val="${line#*=}"
        case "${key}" in
            S3_BUCKET|S3_ACCESS_KEY_ID|S3_SECRET_ACCESS_KEY|\
BACKUP_ENCRYPTION_KEY|S3_ENDPOINT|S3_REGION|S3_PROVIDER|\
S3_PREFIX|BACKUP_RETENTION_DAYS|VAULTWARDEN_DATA_DIR)
                ;;
            *)
                echo "ERROR: Disallowed key in backup.env:${lineno}:" \
                    "${key}" >&2
                exit 1
                ;;
        esac
        if (( ${#val} >= 2 )); then
            if [[ "${val}" == \"*\" || "${val}" == \'*\' ]]; then
                val="${val:1:${#val}-2}"
            fi
        fi
        printf -v "${key}" '%s' "${val}"
    done < "${env_file}"
}

if [[ -n "${CREDENTIALS_DIRECTORY:-}" &&
    -f "${CREDENTIALS_DIRECTORY}/backup.env" ]]; then
    load_env_file "${CREDENTIALS_DIRECTORY}/backup.env"
fi

for var in S3_BUCKET S3_ACCESS_KEY_ID S3_SECRET_ACCESS_KEY \
    BACKUP_ENCRYPTION_KEY; do
    require_env "${var}"
done

# Keep secrets shell-local so unrelated child processes cannot inspect them.
export -n BACKUP_ENCRYPTION_KEY S3_ACCESS_KEY_ID S3_SECRET_ACCESS_KEY

S3_ENDPOINT="${S3_ENDPOINT:-}"
S3_REGION="${S3_REGION:-auto}"
S3_PROVIDER="${S3_PROVIDER:-Other}"
S3_PREFIX="${S3_PREFIX:-vaultwarden}"
BACKUP_RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-30}"
VAULTWARDEN_DATA_DIR="${VAULTWARDEN_DATA_DIR:-/var/lib/vaultwarden}"

if [[ -n "${S3_ENDPOINT}" && "${S3_ENDPOINT}" != https://* ]]; then
    echo "ERROR: S3_ENDPOINT must use https://" >&2
    exit 1
fi

if [[ "${S3_BUCKET}" =~ [/[:space:]] ]]; then
    echo "ERROR: S3_BUCKET must not contain '/' or whitespace" >&2
    exit 1
fi

if [[ "/${S3_PREFIX}/" == *"/../"* ]]; then
    echo "ERROR: S3_PREFIX must not contain '..' path segments" >&2
    exit 1
fi

if [[ ! "${BACKUP_RETENTION_DAYS}" =~ ^[0-9]+$ ]]; then
    echo "ERROR: BACKUP_RETENTION_DAYS must be a non-negative integer" >&2
    exit 1
fi
retention_days="$(( 10#${BACKUP_RETENTION_DAYS} ))"

db_path="${VAULTWARDEN_DATA_DIR}/db.sqlite3"
if [[ -L "${db_path}" || ! -f "${db_path}" ]]; then
    echo "ERROR: SQLite database not found or is a symlink: ${db_path}" >&2
    exit 1
fi

if [[ "${TMPDIR:-}" == */vaultwarden-backup && -d "${TMPDIR}" ]]; then
    find "${TMPDIR}" -mindepth 1 -maxdepth 1 -type d -name 'tmp.*' \
        -mmin +120 -exec rm --force --recursive -- {} + || true
fi

tmp_dir="$(mktemp --directory)"
gnupg_home="${tmp_dir}/gnupg"
cleanup() {
    if [[ -n "${gnupg_home:-}" && -d "${gnupg_home}" ]] &&
        command -v gpgconf >/dev/null 2>&1; then
        gpgconf --homedir "${gnupg_home}" --kill gpg-agent \
            >/dev/null 2>&1 || true
    fi
    rm --force --recursive -- "${tmp_dir}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
chmod 0700 "${tmp_dir}"

stage_dir="${tmp_dir}/stage"
mkdir --mode=0700 --parents "${stage_dir}" "${gnupg_home}"

backup_db_escaped="${stage_dir//\'/\'\'}/db.sqlite3"
sqlite3 "${db_path}" ".timeout 10000" ".backup '${backup_db_escaped}'"

copy_regular_file() {
    local src="${1}"
    if [[ -L "${src}" ]]; then
        echo "ERROR: Refusing to back up symlink: ${src}" >&2
        exit 1
    fi
    if [[ -f "${src}" ]]; then
        cp --no-dereference --preserve=mode,timestamps "${src}" "${stage_dir}/"
    fi
}

copy_regular_file "${VAULTWARDEN_DATA_DIR}/config.json"

shopt -s nullglob
for key_file in "${VAULTWARDEN_DATA_DIR}"/rsa_key*; do
    copy_regular_file "${key_file}"
done
shopt -u nullglob

tar_args=(--create --gzip --directory="${stage_dir}" .)
for sub_dir in attachments sends; do
    if [[ -L "${VAULTWARDEN_DATA_DIR}/${sub_dir}" ]]; then
        echo "ERROR: Refusing to back up symlink directory: ${sub_dir}" >&2
        exit 1
    fi
    if [[ -d "${VAULTWARDEN_DATA_DIR}/${sub_dir}" ]]; then
        tar_args+=(--directory="${VAULTWARDEN_DATA_DIR}" "${sub_dir}")
    fi
done

timestamp="$(date --utc +'%Y%m%dT%H%M%SZ')"
encrypted_name="vaultwarden-${timestamp}.tar.gz.gpg"
encrypted_path="${tmp_dir}/${encrypted_name}"

# Stream tar directly into gpg with --compress-algo none to avoid double
# compression and extra temp copies on small/tmpfs-backed hosts.
tar "${tar_args[@]}" | gpg \
    --batch \
    --cipher-algo AES256 \
    --compress-algo none \
    --force-mdc \
    --homedir "${gnupg_home}" \
    --no-options \
    --output "${encrypted_path}" \
    --passphrase-fd 3 \
    --pinentry-mode loopback \
    --symmetric \
    --yes \
    3<<<"${BACKUP_ENCRYPTION_KEY}"

rm --force --recursive -- "${stage_dir}"

prefix="${S3_PREFIX#/}"
prefix="${prefix%/}"
if [[ -n "${prefix}" ]]; then
    remote_dir="${S3_BUCKET}/${prefix}"
else
    remote_dir="${S3_BUCKET}"
fi

run_rclone() {
    (
        export \
            RCLONE_CONFIG_BACKUP_TYPE="s3" \
            RCLONE_CONFIG_BACKUP_PROVIDER="${S3_PROVIDER}" \
            RCLONE_CONFIG_BACKUP_ACCESS_KEY_ID="${S3_ACCESS_KEY_ID}" \
            RCLONE_CONFIG_BACKUP_SECRET_ACCESS_KEY="${S3_SECRET_ACCESS_KEY}" \
            RCLONE_CONFIG_BACKUP_REGION="${S3_REGION}" \
            RCLONE_CONFIG_BACKUP_ENV_AUTH="false"
        if [[ -n "${S3_ENDPOINT}" ]]; then
            export RCLONE_CONFIG_BACKUP_ENDPOINT="${S3_ENDPOINT}"
        fi
        exec rclone --config /dev/null "$@"
    )
}

run_rclone copyto "${encrypted_path}" "backup:${remote_dir}/${encrypted_name}"

if (( retention_days > 0 )); then
    run_rclone delete \
        --include "vaultwarden-*.tar.gz.gpg" \
        --min-age "${retention_days}d" \
        "backup:${remote_dir}"
fi
