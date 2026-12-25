#!/usr/bin/env bash
# Import Portage binpkg OpenPGP key(s) and set ultimate ownertrust.
set -euo pipefail
IFS=$'\n\t'

homedir="/etc/portage/gnupg"
key_file="/etc/portage/keys/binpkg.asc"
active_homedir=""

usage() {
    cat << 'EOF'
Usage: trust-binpkg-key.sh [options]

Import an OpenPGP public key into a Portage GnuPG home directory and grant
ultimate ownertrust to its primary public key fingerprint(s).

Options:
  --help, -h         Show this help message and exit
  --homedir=DIR      GnuPG home directory (default: /etc/portage/gnupg)
  --key-file=PATH    Armored OpenPGP public key file
                     (default: /etc/portage/keys/binpkg.asc)

Exit codes:
  0  Key imported and trusted (prints CHANGED to stdout if modified)
  1  Missing files/directories, GPG failure, or no primary fingerprint found
  2  Invalid command-line arguments
EOF
}

log_error() {
    printf 'ERROR: %s\n' "${1}" >&2
}

cleanup() {
    if [[ -n "${active_homedir}" ]]; then
        gpgconf --homedir "${active_homedir}" --kill all 2>/dev/null || true
        active_homedir=""
    fi
}

trap cleanup EXIT

parse_args() {
    while (( $# > 0 )); do
        case "${1}" in
            -h|--help)
                if (( $# > 1 )); then
                    log_error "Unexpected argument: ${2}"
                    usage >&2
                    exit 2
                fi
                usage
                exit 0
                ;;
            --homedir=*)
                homedir="${1#*=}"
                ;;
            --key-file=*)
                key_file="${1#*=}"
                ;;
            *)
                log_error "Unknown argument: ${1}"
                usage >&2
                exit 2
                ;;
        esac
        shift
    done
}

validate_inputs() {
    if [[ -z "${homedir}" || "${homedir}" == -* ]]; then
        log_error "Invalid GnuPG home directory: ${homedir:-<empty>}"
        exit 2
    fi

    if [[ -z "${key_file}" || "${key_file}" == -* ]]; then
        log_error "Invalid key file path: ${key_file:-<empty>}"
        exit 2
    fi

    if [[ ! -d "${homedir}" ]]; then
        log_error "GnuPG home directory not found: ${homedir}"
        exit 1
    fi

    if [[ ! -f "${key_file}" ]]; then
        log_error "Key file not found: ${key_file}"
        exit 1
    fi
}

# Extract only primary 'pub' fingerprints (skipping 'sub' subkeys) so
# ownertrust is always applied to primary key identities.
extract_primary_fingerprints() {
    local gnupg_dir="${1}"
    local pinned_key_file="${2}"
    local show_output=""

    show_output="$(gpg --batch --homedir "${gnupg_dir}" --show-keys \
        --with-colons -- "${pinned_key_file}")"
    awk -F: '
        $1 == "pub" { want_fpr = 1; next }
        $1 == "sub" { want_fpr = 0; next }
        want_fpr && $1 == "fpr" { print $10; want_fpr = 0 }
    ' <<< "${show_output}"
}

main() {
    parse_args "$@"
    validate_inputs

    export LC_ALL=C
    active_homedir="${homedir}"

    local changed=false
    local import_output=""
    if ! import_output="$(
        gpg --batch --homedir "${homedir}" --import -- "${key_file}" 2>&1
    )"; then
        if [[ -n "${import_output}" ]]; then
            printf '%s\n' "${import_output}" >&2
        fi
        log_error "Failed to import OpenPGP key from ${key_file}"
        exit 1
    fi
    if grep --extended-regexp --quiet 'imported:[[:space:]]*[1-9][0-9]*' \
        <<< "${import_output}"; then
        changed=true
    fi

    local primary_fprs=""
    primary_fprs="$(extract_primary_fingerprints "${homedir}" "${key_file}")"
    if [[ -z "${primary_fprs}" ]]; then
        log_error \
            "Failed to extract primary fingerprint from ${key_file}"
        exit 1
    fi

    local ownertrust=""
    ownertrust="$(gpg --batch --export-ownertrust --homedir "${homedir}")"

    local -a missing_trust=()
    local fpr=""
    while IFS= read -r fpr; do
        if [[ -z "${fpr}" ]]; then
            continue
        fi
        if ! grep --fixed-strings --line-regexp --quiet \
            -- "${fpr}:6:" <<< "${ownertrust}"; then
            missing_trust+=("${fpr}:6:")
        fi
    done <<< "${primary_fprs}"

    if (( ${#missing_trust[@]} > 0 )); then
        printf '%s\n' "${missing_trust[@]}" | \
            gpg --batch --homedir "${homedir}" --import-ownertrust
        gpg --batch --check-trustdb --homedir "${homedir}"
        # Root-invoked gpg --check-trustdb can rewrite trustdb.gpg with mode
        # 0600, breaking non-root portage binary package verification.
        chmod -- ugo+r "${homedir}/trustdb.gpg"
        changed=true
    fi

    if [[ "${changed}" == true ]]; then
        printf 'CHANGED\n'
    fi
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
