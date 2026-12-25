#!/usr/bin/env bash
# Systemd ExecCondition= pre-check for ansible-pull.service.
#
# Inverted ExecCondition= exit-code contract:
#   0  Proceed (run ExecStart=): repo missing, update available, or check error
#   1  Skip (do not run ExecStart=): local HEAD, applied stamp, and remote match
#   2  Reject invalid command-line arguments
set -euo pipefail
IFS=$'\n\t'

repo_dir="/var/lib/ansible/potential-memory"
repo_url="https://github.com/compact-orb/potential-memory.git"

usage() {
    cat << 'EOF'
Usage: ansible-pull-check.sh [options]

Systemd ExecCondition= pre-check for ansible-pull.service.

Options:
  --directory=DIR  Local repository checkout directory
                   (default: /var/lib/ansible/potential-memory)
  --help, -h       Show this help message and exit
  --url=URL        Remote Git repository URL (default:
                   https://github.com/compact-orb/potential-memory.git)

Exit codes (systemd ExecCondition= contract):
  0  Proceed with ansible-pull (changes detected or state/remote unavailable)
  1  Skip ansible-pull (local HEAD, applied stamp, and remote HEAD match)
  2  Invalid command-line arguments
EOF
}

while (( $# > 0 )); do
    case "${1}" in
        --directory=*)
            repo_dir="${1#*=}"
            if [[ -z "${repo_dir}" || "${repo_dir}" == -* ]]; then
                printf 'ERROR: Invalid directory: %s\n' \
                    "${repo_dir:-<empty>}" >&2
                usage >&2
                exit 2
            fi
            ;;
        -h|--help)
            if (( $# > 1 )); then
                printf 'ERROR: Unexpected argument: %s\n' "${2}" >&2
                usage >&2
                exit 2
            fi
            usage
            exit 0
            ;;
        --url=*)
            repo_url="${1#*=}"
            if [[ -z "${repo_url}" || "${repo_url}" == -* ]]; then
                printf 'ERROR: Invalid URL: %s\n' "${repo_url:-<empty>}" >&2
                usage >&2
                exit 2
            fi
            ;;
        *)
            printf 'ERROR: Unknown argument: %s\n' "${1}" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

# Fail open (exit 0) when local state is missing or git/network queries fail so
# verified-ansible-pull runs and logs any real errors.
if [[ ! -d "${repo_dir}" ]]; then
    exit 0
fi

local_head="$(
    git -C "${repo_dir}" -c safe.directory="${repo_dir}" \
        rev-parse --quiet --verify "HEAD^{commit}" 2>/dev/null
)" || exit 0

remote_output="$(
    GIT_TERMINAL_PROMPT=0 timeout --kill-after=10s 60s \
        git -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=30 \
        ls-remote -- "${repo_url}" HEAD 2>/dev/null
)" || exit 0

remote_head="$(
    awk '$2 == "HEAD" { print $1; exit }' <<< "${remote_output}"
)"

stamp_file="${repo_dir}/.git/verified-ansible-pull-applied"
if [[ ! -f "${stamp_file}" || ! -r "${stamp_file}" ]]; then
    exit 0
fi

applied_commit="$(<"${stamp_file}")" || exit 0

# Local checkout, applied stamp, and remote HEAD all match -> skip service run.
if [[ -n "${local_head}" && -n "${applied_commit}" && \
    -n "${remote_head}" && "${local_head}" == "${remote_head}" && \
    "${applied_commit}" == "${remote_head}" ]]; then
    exit 1
fi

exit 0
