#!/usr/bin/env bash
# Run offline lint, syntax checks, and unit tests for potential-memory.

set -euo pipefail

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

find_test_python() {
    local candidate
    for candidate in python3 /usr/bin/python3; do
        if command -v "${candidate}" >/dev/null 2>&1 &&
            "${candidate}" -c 'import jinja2, yaml' 2>/dev/null; then
            printf '%s\n' "${candidate}"
            return 0
        fi
    done
    echo "ERROR: python3 with PyYAML (python3-yaml) and Jinja2" \
        "(python3-jinja2) is required" >&2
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
    if ! command -v flake8 >/dev/null 2>&1; then
        echo "ERROR: flake8 is required" >&2
        return 1
    fi
    if ! command -v mypy >/dev/null 2>&1; then
        echo "ERROR: mypy is required" >&2
        return 1
    fi
    local py_bin
    py_bin="$(find_yaml_python)"
    local -a py_files=()
    local candidate
    local -a py_dirs=(tests)
    if [[ -d scripts ]]; then
        py_dirs=(scripts tests)
    fi
    if [[ -d test_plugins ]]; then
        py_dirs+=(test_plugins)
    fi
    if [[ -d filter_plugins ]]; then
        py_dirs+=(filter_plugins)
    fi
    if [[ -d plugin_utils ]]; then
        py_dirs+=(plugin_utils)
    fi
    while IFS= read -r -d '' candidate; do
        py_files+=("${candidate}")
    done < <(
        find "${py_dirs[@]}" roles -type f -name '*.py' -print0 |
            LC_ALL=C sort --zero-terminated
    )
    if [[ ${#py_files[@]} -eq 0 ]]; then
        echo "ERROR: No Python files found under scripts/, tests/," \
            "test_plugins/, filter_plugins/, plugin_utils/, or roles/" >&2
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
    flake8 --max-line-length=80 "${py_files[@]}"
    mypy \
        --strict \
        --ignore-missing-imports \
        --explicit-package-bases \
        --disable-error-code=import-untyped \
        --cache-dir=/dev/null \
        "${py_files[@]}"
    echo "Checked ${#py_files[@]} Python files."
}

check_workflow_yaml() {
    local py_bin
    py_bin="$(find_yaml_python)"
    "${py_bin}" - <<'EOF'
import collections.abc
import glob
import sys
import yaml


class UniqueKeyLoader(yaml.SafeLoader):
    pass


def construct_mapping(loader, node, deep=False):
    loader.flatten_mapping(node)
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, collections.abc.Hashable):
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                "found unhashable key",
                key_node.start_mark,
            )
        typed_key = (type(key), key)
        if typed_key in seen:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        seen.add(typed_key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    construct_mapping,
)

paths = sorted(
    glob.glob(".github/workflows/*.yml")
    + glob.glob(".github/workflows/*.yaml")
)
if not paths:
    sys.exit("ERROR: No workflow YAML files found")
for path in paths:
    try:
        with open(path, encoding="utf-8") as handle:
            data = yaml.load(handle, Loader=UniqueKeyLoader)
    except yaml.YAMLError as exc:
        sys.exit(f"ERROR: {path}: {exc}")
    if not isinstance(data, dict):
        sys.exit(f"ERROR: {path} did not parse to a YAML mapping")
print(f"Validated {len(paths)} workflow YAML files.")
EOF
}

check_systemd_units() {
    if ! command -v systemd-analyze >/dev/null 2>&1; then
        echo "ERROR: systemd-analyze is required" >&2
        return 1
    fi
    local -a units=()
    local candidate
    while IFS= read -r -d '' candidate; do
        units+=("${candidate}")
    done < <(
        find roles -type f \( \
            -name '*.service' -o \
            -name '*.timer' -o \
            -name '*.path' -o \
            -name '*.socket' \
        \) -print0 | LC_ALL=C sort --zero-terminated
    )
    if [[ ${#units[@]} -eq 0 ]]; then
        echo "ERROR: No systemd unit files found under roles/" >&2
        return 1
    fi
    local output="" rc=0
    output="$(
        systemd-analyze verify \
            --man=no \
            --recursive-errors=no \
            "${units[@]}" 2>&1
    )" || rc=$?
    local line unexpected=""
    local matched_expected=0
    local allowed_re
    allowed_re='^[^:]+: Command ('
    allowed_re+='/usr/local/bin/ansible-pull-check\.sh|'
    allowed_re+='/usr/local/sbin/verified-ansible-pull|'
    allowed_re+='/usr/local/bin/update-bootloader\.sh|'
    allowed_re+='/usr/local/sbin/vaultwarden-backup\.sh|'
    allowed_re+='/usr/local/sbin/update-bunny-ips\.py|'
    allowed_re+='/usr/sbin/nft'
    allowed_re+=') is not executable: No such file or directory$'
    while IFS= read -r line; do
        [[ -z "${line}" ]] && continue
        if [[ "${line}" =~ ${allowed_re} ]]; then
            matched_expected=1
            continue
        fi
        unexpected+="${line}"$'\n'
    done <<< "${output}"
    if [[ -n "${unexpected}" ]]; then
        printf '%s' "${unexpected}" >&2
        return 1
    fi
    if (( rc != 0 && (rc != 1 || matched_expected == 0) )); then
        echo "ERROR: systemd-analyze verify failed (exit ${rc})" >&2
        return 1
    fi
    echo "Verified ${#units[@]} systemd unit files."
}

check_ansible() {
    yamllint .yamllint .ansible-lint .github/ local.yml vars/ roles/
    ansible-lint
    ansible-playbook --syntax-check local.yml
}

run_unit_tests() {
    local py_bin
    py_bin="$(find_test_python)"
    if [[ -n "${TEST_JOBS:-}" ]]; then
        PYTHONDONTWRITEBYTECODE=1 "${py_bin}" tests/run_tests.py \
            --jobs "${TEST_JOBS}"
    else
        PYTHONDONTWRITEBYTECODE=1 "${py_bin}" tests/run_tests.py
    fi
}

usage() {
    cat << 'EOF'
Usage: lint.sh [options]

Run offline lint, syntax checks, and unit tests for potential-memory.

Options:
  --help, -h    Show this help message and exit
  --lint-only   Run only lint and syntax checks (skip unit tests)
  --tests-only  Run only Python unit tests (skip lint and syntax checks)

Environment:
  TEST_JOBS     Worker count for parallel unit tests (default: CPU count)

Exit codes:
  0  All selected checks passed
  1  One or more checks failed or required tools are missing
  2  Invalid command-line arguments
EOF
}

main() {
    local repo_root
    repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    cd "${repo_root}"

    local mode="all"
    if (( $# > 0 )); then
        case "${1}" in
            -h|--help)
                shift
                if (( $# > 0 )); then
                    printf 'ERROR: Unexpected argument: %s\n' "${1}" >&2
                    usage >&2
                    exit 2
                fi
                usage
                exit 0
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
                printf 'ERROR: Unknown argument: %s\n' "${1}" >&2
                usage >&2
                exit 2
                ;;
        esac
    fi
    if (( $# > 0 )); then
        printf 'ERROR: Unexpected argument: %s\n' "${1}" >&2
        usage >&2
        exit 2
    fi

    if [[ "${mode}" != "tests" ]]; then
        check_shell_scripts
        check_python_tests
        check_workflow_yaml
        check_systemd_units
        check_ansible
    fi
    if [[ "${mode}" != "lint" ]]; then
        run_unit_tests
    fi
    case "${mode}" in
        lint)
            echo "Lint checks passed."
            ;;
        tests)
            echo "Unit tests passed."
            ;;
        all)
            echo "All checks passed."
            ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
