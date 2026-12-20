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

check_line_length() {
    awk '
        length($0) > 80 {
            printf "ERROR: %s:%d exceeds 80 columns (%d)\n",
                FILENAME, FNR, length($0) > "/dev/stderr"
            failed = 1
        }
        END { exit failed }
    ' "$@"
}

check_shell_scripts() {
    local -a scripts=()
    local candidate first_line
    while IFS= read -r -d '' candidate; do
        candidate="${candidate#./}"
        if [[ "${candidate}" == *.sh ]]; then
            scripts+=("${candidate}")
            continue
        fi
        first_line=""
        IFS= read -r first_line < "${candidate}" 2>/dev/null || true
        if [[ "${first_line}" =~ ^#!.*(/|[[:space:]])bash([[:space:]]|$) ]];
        then
            scripts+=("${candidate}")
        fi
    done < <(
        find . -path './.git' -prune -o -type f -print0 |
            LC_ALL=C sort --zero-terminated
    )
    if [[ ${#scripts[@]} -eq 0 ]]; then
        echo "ERROR: No shell scripts found" >&2
        exit 1
    fi
    local script
    for script in "${scripts[@]}"; do
        bash -n "${script}"
    done
    shellcheck "${scripts[@]}"
    check_line_length "${scripts[@]}"
    echo "Checked ${#scripts[@]} shell scripts."
}

check_python_tests() {
    local py_bin
    py_bin="$(find_yaml_python)"
    local -a py_files=()
    local candidate
    while IFS= read -r -d '' candidate; do
        py_files+=("${candidate}")
    done < <(
        find tests -type f -name '*.py' -print0 |
            LC_ALL=C sort --zero-terminated
    )
    if [[ ${#py_files[@]} -eq 0 ]]; then
        echo "ERROR: No Python test files found under tests/" >&2
        exit 1
    fi
    local tmp_cache rc=0
    tmp_cache="$(mktemp --directory)"
    PYTHONPYCACHEPREFIX="${tmp_cache}" \
        "${py_bin}" -m py_compile "${py_files[@]}" || rc=$?
    rm --force --recursive -- "${tmp_cache}"
    if (( rc != 0 )); then
        return "${rc}"
    fi
    check_line_length "${py_files[@]}"
    echo "Checked ${#py_files[@]} Python test files."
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
    yamllint .yamllint .ansible-lint .github/workflows/ local.yml vars/ roles/
    ansible-lint
    ansible-playbook --syntax-check local.yml
}

run_unit_tests() {
    local py_bin
    py_bin="$(find_yaml_python)"
    PYTHONDONTWRITEBYTECODE=1 "${py_bin}" -m unittest discover
}

mode="all"
case "${1:-}" in
    "")
        ;;
    --lint-only)
        mode="lint"
        shift
        ;;
    --tests-only)
        mode="tests"
        shift
        ;;
    *)
        echo "Usage: $0 [--lint-only|--tests-only]" >&2
        exit 2
        ;;
esac
if [[ $# -ne 0 ]]; then
    echo "Usage: $0 [--lint-only|--tests-only]" >&2
    exit 2
fi

if [[ "${mode}" != "tests" ]]; then
    check_shell_scripts
    check_python_tests
    check_workflow_yaml
    check_ansible
fi
if [[ "${mode}" != "lint" ]]; then
    run_unit_tests
fi
echo "All checks passed."
