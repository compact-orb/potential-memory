#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_dir="/var/lib/ansible/potential-memory"
repo_url="https://github.com/compact-orb/potential-memory.git"

while (( $# > 0 )); do
    case "${1}" in
        --directory=*)
            repo_dir="${1#*=}"
            ;;
        --url=*)
            repo_url="${1#*=}"
            ;;
        *)
            printf 'ERROR: Unknown argument: %s\n' "${1}" >&2
            exit 2
            ;;
    esac
    shift
done

if [[ ! -d "${repo_dir}" ]]; then
    exit 0
fi

local_head="$(
    git -C "${repo_dir}" -c safe.directory="${repo_dir}" \
        rev-parse --quiet --verify "HEAD^{commit}" 2>/dev/null
)" || exit 0

remote_output="$(
    GIT_TERMINAL_PROMPT=0 git ls-remote -- "${repo_url}" HEAD 2>/dev/null
)" || exit 0

remote_head="$(
    awk '$2 == "HEAD" { print $1; exit }' <<< "${remote_output}"
)"

stamp_file="${repo_dir}/.git/verified-ansible-pull-applied"
if [[ ! -f "${stamp_file}" || ! -r "${stamp_file}" ]]; then
    exit 0
fi

applied_commit="$(<"${stamp_file}")" || exit 0

if [[ -n "${local_head}" && -n "${applied_commit}" && \
    -n "${remote_head}" && "${local_head}" == "${remote_head}" && \
    "${applied_commit}" == "${remote_head}" ]]; then
    exit 1
fi

exit 0
