#!/usr/bin/env bash
# Run offline lint and syntax checks for potential-memory.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${REPO_ROOT}"

find_yaml_python() {
    local candidate
    for candidate in python3 /usr/bin/python3; do
        if command -v "${candidate}" >/dev/null 2>&1 &&
            "${candidate}" -c 'import yaml' 2>/dev/null; then
            printf '%s\n' "${candidate}"
            return 0
        fi
    done
    echo "ERROR: python3 with PyYAML (python3-yaml) is required" >&2
    return 1
}

check_shell_scripts() {
    local -a scripts=(
        "lint.sh"
        "roles/ansible_pull/files/ansible-pull-check.sh"
        "roles/ansible_pull/files/verified-ansible-pull"
        "roles/bootloader/files/update-bootloader.sh"
        "roles/portage/files/trust-binpkg-key.sh"
    )
    local script
    for script in "${scripts[@]}"; do
        if [[ ! -f "${script}" ]]; then
            echo "ERROR: Missing expected shell script: ${script}" >&2
            exit 1
        fi
        bash -n "${script}"
    done
    shellcheck "${scripts[@]}"
    awk '
        length($0) > 80 {
            printf "ERROR: %s:%d exceeds 80 columns (%d)\n",
                FILENAME, FNR, length($0) > "/dev/stderr"
            failed = 1
        }
        END { exit failed }
    ' "${scripts[@]}"
    echo "Checked ${#scripts[@]} shell scripts."
}

check_workflow_yaml() {
    local py_bin
    py_bin="$(find_yaml_python)"
    "${py_bin}" - <<'EOF'
import glob
import sys
import yaml

paths = sorted(glob.glob(".github/workflows/*.yml"))
if not paths:
    sys.exit("ERROR: No workflow YAML files found")
for path in paths:
    with open(path, encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        sys.exit(f"ERROR: {path} did not parse to a YAML mapping")
print(f"Validated {len(paths)} workflow YAML files.")
EOF
}

check_ansible() {
    yamllint .ansible-lint local.yml vars/ roles/
    ansible-lint
    ansible-playbook --syntax-check local.yml
}

run_unit_tests() {
    local py_bin
    py_bin="$(find_yaml_python)"
    PYTHONDONTWRITEBYTECODE=1 "${py_bin}" -m unittest discover
}

lint_only=false
if [[ "${1:-}" == "--lint-only" ]]; then
    lint_only=true
    shift
fi
if [[ $# -ne 0 ]]; then
    echo "Usage: $0 [--lint-only]" >&2
    exit 2
fi

check_shell_scripts
check_workflow_yaml
check_ansible
if [[ "${lint_only}" != true ]]; then
    run_unit_tests
fi
echo "All checks passed."
