#!/usr/bin/env python3
"""Shared offline test helpers and batched Ansible probe runners."""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import jinja2
import yaml

from filter_plugins.pm_filters import FilterModule, normalize_nginx_vhost

REPO_ROOT = Path(__file__).resolve().parent.parent
ROLES_DIR = REPO_ROOT / "roles"
TEST_PLUGINS_DIR = REPO_ROOT / "test_plugins"
FILTER_PLUGINS_DIR = REPO_ROOT / "filter_plugins"
NGINX_DEFAULTS_PATH = REPO_ROOT / "roles" / "nginx" / "defaults" / "main.yml"

_BOOTED_RE = re.compile(r"\bsystemd_is_booted\b")
_PATH_MODULES = (
    "ansible.builtin.copy",
    "ansible.builtin.file",
    "ansible.builtin.template",
    "ansible.builtin.lineinfile",
    "ansible.builtin.stat",
    "copy",
    "file",
    "template",
    "lineinfile",
    "stat",
)


@dataclass(frozen=True)
class ProbeCase:
    """Single variable-override case for a batched Ansible assertion probe."""

    name: str
    overrides: Mapping[str, object]
    expect_pass: bool = True
    expected_errors: tuple[str, ...] = ()
    forbidden_errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProbeCaseResult:
    """Structured outcome recorded for one batched probe case."""

    name: str
    passed: bool
    error_text: str
    messages: tuple[str, ...]


@dataclass(frozen=True)
class ProbeBatchResult:
    """Combined outcome of a multi-play batched Ansible probe invocation."""

    cases: dict[str, ProbeCaseResult]
    stdout: str
    stderr: str
    returncode: int

    @property
    def combined_output(self) -> str:
        """Return concatenated stdout and stderr from ansible-playbook."""
        return self.stdout + self.stderr


def load_yaml(path: Path) -> object:
    """Load and return parsed YAML content from *path*."""
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def load_yaml_list(path: Path) -> list[dict[str, object]]:
    """Load *path* and validate that it is a YAML list of mappings."""
    data = load_yaml(path)
    if not isinstance(data, list) or not all(
        isinstance(item, dict) for item in data
    ):
        raise TypeError(
            f"Expected list of mappings in {path}, got {type(data).__name__}"
        )
    return data


def find_task_by_name(
    tasks: Sequence[object],
    name: str,
) -> dict[str, object]:
    """Return the unique task or handler dict with exact *name*."""
    matches = [
        task
        for task, _ in walk_tasks(list(tasks))
        if task.get("name") == name
    ]
    if len(matches) != 1:
        raise AssertionError(
            f"Expected 1 task named {name!r}, found {len(matches)}"
        )
    return matches[0]


def find_tasks_by_dest(
    tasks: Sequence[object],
    dest: str,
    *,
    module: str | None = None,
) -> list[dict[str, object]]:
    """Return tasks targeting *dest* via dest: or path: attributes."""
    modules = (module,) if module is not None else _PATH_MODULES
    matches: list[dict[str, object]] = []
    for task, _ in walk_tasks(list(tasks)):
        for mod in modules:
            cfg = task.get(mod)
            if isinstance(cfg, dict) and (
                cfg.get("dest") == dest or cfg.get("path") == dest
            ):
                matches.append(task)
                break
    return matches


def find_task_by_dest(
    tasks: Sequence[object],
    dest: str,
    *,
    module: str | None = None,
) -> dict[str, object]:
    """Return the unique task targeting *dest* via dest: or path:."""
    matches = find_tasks_by_dest(tasks, dest, module=module)
    if len(matches) != 1:
        mod_hint = f" (module={module!r})" if module is not None else ""
        raise AssertionError(
            f"Expected 1 task targeting {dest!r}{mod_hint}, "
            f"found {len(matches)}"
        )
    return matches[0]


def assert_owner_group_mode(
    test_case: unittest.TestCase,
    cfg: Mapping[str, object],
    *,
    mode: str,
    owner: str = "root",
    group: str = "root",
) -> None:
    """Assert that a task module config sets owner, group, and mode."""
    test_case.assertEqual(cfg.get("owner"), owner)
    test_case.assertEqual(cfg.get("group"), group)
    test_case.assertEqual(cfg.get("mode"), mode)


def assert_handler_boot_guarded(
    test_case: unittest.TestCase,
    handler: Mapping[str, object],
) -> list[str]:
    """Assert that *handler* is gated on systemd_is_booted; return clauses."""
    clauses = normalize_when(handler.get("when"))
    when_text = " ".join(clauses)
    test_case.assertRegex(
        when_text,
        _BOOTED_RE,
        msg=(
            f"Handler {handler.get('name')!r} must be gated on "
            f"systemd_is_booted; got when={clauses!r}"
        ),
    )
    return clauses


def make_jinja_env(templates_dir: Path) -> jinja2.Environment:
    """Build a strict Jinja2 environment with common Ansible filters."""
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(templates_dir)),
        undefined=jinja2.StrictUndefined,
        keep_trailing_newline=True,
    )
    env.filters["bool"] = lambda val: bool(val)
    env.filters["dictsort"] = lambda val: sorted(val.items())
    env.filters["unique"] = lambda seq: list(dict.fromkeys(seq))
    env.filters.update(FilterModule().filters())
    return env


def parse_unit_sections(path: Path) -> dict[str, list[tuple[str, str]]]:
    """Parse an INI-style systemd unit file into ordered section entries."""
    sections: dict[str, list[tuple[str, str]]] = {}
    current: str | None = None
    pending_line = ""

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not pending_line and (not stripped or stripped[0] in ("#", ";")):
            continue

        if raw_line.endswith("\\"):
            chunk = raw_line[:-1].strip() if pending_line else raw_line[:-1]
            pending_line = (
                f"{pending_line} {chunk}" if pending_line else chunk
            )
            continue

        if pending_line:
            line = f"{pending_line} {raw_line.strip()}"
            pending_line = ""
        else:
            line = raw_line

        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            sections.setdefault(current, [])
            continue

        if "=" in line and current is not None:
            key, val = line.split("=", 1)
            sections[current].append((key.strip(), val.strip()))

    if pending_line and "=" in pending_line and current is not None:
        key, val = pending_line.split("=", 1)
        sections[current].append((key.strip(), val.strip()))

    return sections


def normalize_when(when: object) -> list[str]:
    """Normalize an Ansible when: clause into a list of strings."""
    if when is None:
        return []
    if isinstance(when, str):
        return [when]
    if isinstance(when, list):
        return [str(item) for item in when if item is not None]
    return [str(when)]


def extract_strings(value: object) -> list[str]:
    """Extract string entries from a scalar string or list value."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def walk_tasks(
    items: object,
    inherited_when: tuple[str, ...] = (),
) -> Iterator[tuple[dict[str, object], tuple[str, ...]]]:
    """Recursively yield tasks and inherited when: clauses."""
    if not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, dict):
            continue
        effective_when = inherited_when + tuple(
            normalize_when(item.get("when"))
        )
        yield item, effective_when
        for key in ("block", "rescue", "always"):
            if key in item:
                yield from walk_tasks(item[key], effective_when)


def load_nginx_vhost_base_vars(
    overrides: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Load roles/nginx host defaults and probe-safe nginx_vhost mapping."""
    raw_defaults = load_yaml(NGINX_DEFAULTS_PATH)
    if not isinstance(raw_defaults, dict):
        raise TypeError(
            f"Expected mapping in {NGINX_DEFAULTS_PATH}, "
            f"got {type(raw_defaults).__name__}"
        )
    vhost_overrides: dict[str, object] = {
        "nginx_certbot_enabled": False,
        "nginx_certbot_email": "",
    }
    if overrides is not None:
        vhost_overrides.update(copy.deepcopy(dict(overrides)))
    vhost = normalize_nginx_vhost(vhost_overrides)
    base_vars: dict[str, object] = {
        key: copy.deepcopy(value)
        for key, value in raw_defaults.items()
        if key not in vhost
    }
    base_vars["nginx_vhost"] = vhost
    return base_vars


def make_nginx_preflight_probe_cases(prefix: str) -> tuple[ProbeCase, ...]:
    """Return shared NGINX preflight-rejection ProbeCases for a role prefix."""
    return (
        ProbeCase(
            "leading_dash_origin_rejected",
            {f"{prefix}_origin_domain": "-bad.example.com"},
            expect_pass=False,
            expected_errors=(f"Invalid {prefix}_origin_domain",),
        ),
        ProbeCase(
            "empty_certbot_email_rejected",
            {
                f"{prefix}_certbot_enabled": True,
                f"{prefix}_certbot_email": "",
            },
            expect_pass=False,
            expected_errors=(f"Invalid {prefix}_certbot_email",),
        ),
        ProbeCase(
            "bad_certbot_webroot_rejected_before_mutation",
            {f"{prefix}_certbot_webroot": "/var/lib/../etc"},
            expect_pass=False,
            expected_errors=(f"Invalid {prefix}_certbot_webroot",),
        ),
        ProbeCase(
            "bad_client_max_body_size_rejected_before_mutation",
            {f"{prefix}_client_max_body_size": "64kb"},
            expect_pass=False,
            expected_errors=(f"Invalid {prefix}_client_max_body_size",),
        ),
        ProbeCase(
            "bad_trusted_proxies_rejected_before_mutation",
            {f"{prefix}_trusted_proxies": ["999.999.999.999/999"]},
            expect_pass=False,
            expected_errors=(f"Invalid {prefix}_trusted_proxies",),
        ),
        ProbeCase(
            "bad_real_ip_header_rejected_before_mutation",
            {f"{prefix}_real_ip_header": "Bad Header"},
            expect_pass=False,
            expected_errors=(f"Invalid {prefix}_real_ip_header",),
        ),
    )


def make_mcp_auth_proxy_probe_cases(
    prefix: str,
    *,
    http_port: int,
) -> tuple[ProbeCase, ...]:
    """Return shared mcp-auth-proxy preflight ProbeCases for a role prefix."""
    return (
        ProbeCase(
            "valid_zero_grace_period",
            {f"{prefix}_auth_proxy_refresh_grace_period": "0"},
            expect_pass=True,
        ),
        ProbeCase(
            "valid_compound_grace_period",
            {f"{prefix}_auth_proxy_refresh_grace_period": "1m30s"},
            expect_pass=True,
        ),
        ProbeCase(
            "valid_fractional_grace_period",
            {f"{prefix}_auth_proxy_refresh_grace_period": "0.5h"},
            expect_pass=True,
        ),
        ProbeCase(
            "valid_ipv6_loopback_hosts",
            {
                f"{prefix}_http_host": "::1",
                f"{prefix}_auth_proxy_host": "::1",
            },
            expect_pass=True,
        ),
        ProbeCase(
            "bracketed_http_host_rejected",
            {f"{prefix}_http_host": "[::1]"},
            expect_pass=False,
            expected_errors=(
                f"Invalid {prefix}_http_host",
                "without brackets or port",
            ),
        ),
        ProbeCase(
            "bracketed_auth_proxy_host_rejected",
            {f"{prefix}_auth_proxy_host": "[2001:db8::1]"},
            expect_pass=False,
            expected_errors=(
                f"Invalid {prefix}_auth_proxy_host",
                "without brackets or port",
            ),
        ),
        ProbeCase(
            "bool_http_port_rejected",
            {f"{prefix}_http_port": True},
            expect_pass=False,
            expected_errors=(f"Invalid {prefix}_http_port",),
        ),
        ProbeCase(
            "bool_auth_proxy_port_rejected",
            {f"{prefix}_auth_proxy_port": False},
            expect_pass=False,
            expected_errors=(f"Invalid {prefix}_auth_proxy_port",),
        ),
        ProbeCase(
            "domain_with_subpath_rejected",
            {f"{prefix}_domain": "https://example.com/sub"},
            expect_pass=False,
            expected_errors=(f"Invalid {prefix}_domain",),
        ),
        ProbeCase(
            "port_collision_rejected",
            {f"{prefix}_auth_proxy_port": http_port},
            expect_pass=False,
            expected_errors=(f"Invalid {prefix}_auth_proxy_port",),
        ),
        ProbeCase(
            "negative_grace_period_rejected",
            {f"{prefix}_auth_proxy_refresh_grace_period": "-5s"},
            expect_pass=False,
            expected_errors=(
                f"Invalid {prefix}_auth_proxy_refresh_grace_period",
            ),
        ),
        ProbeCase(
            "empty_grace_period_rejected",
            {f"{prefix}_auth_proxy_refresh_grace_period": ""},
            expect_pass=False,
            expected_errors=(
                f"Invalid {prefix}_auth_proxy_refresh_grace_period",
            ),
        ),
        ProbeCase(
            "non_string_grace_period_rejected",
            {f"{prefix}_auth_proxy_refresh_grace_period": 60},
            expect_pass=False,
            expected_errors=(
                f"Invalid {prefix}_auth_proxy_refresh_grace_period",
            ),
        ),
        ProbeCase(
            "trusted_proxy_without_cidr_rejected",
            {f"{prefix}_auth_proxy_trusted_proxies": ["127.0.0.1"]},
            expect_pass=False,
            expected_errors=(
                f"Invalid {prefix}_auth_proxy_trusted_proxies",
            ),
        ),
        ProbeCase(
            "trusted_proxy_mapping_rejected",
            {f"{prefix}_auth_proxy_trusted_proxies": {"a": "127.0.0.1/32"}},
            expect_pass=False,
            expected_errors=(
                f"Invalid {prefix}_auth_proxy_trusted_proxies",
            ),
        ),
        ProbeCase(
            "trusted_proxy_invalid_cidr_rejected",
            {
                f"{prefix}_auth_proxy_trusted_proxies": [
                    "999.999.999.999/999"
                ]
            },
            expect_pass=False,
            expected_errors=(
                f"Invalid {prefix}_auth_proxy_trusted_proxies",
            ),
        ),
    )


def assert_disabled_role_skips(
    test_case: unittest.TestCase,
    role_dir: Path,
    *,
    play_name: str | None = None,
    timeout: int = 60,
) -> None:
    """Verify an opt-in role skips configure tasks when disabled by default."""
    test_case.assertIsNotNone(shutil.which("ansible-playbook"))
    effective_name = play_name or f"Probe disabled {role_dir.name} role"
    with tempfile.TemporaryDirectory() as tmp_str:
        pb = Path(tmp_str) / "probe.yml"
        pb.write_text(
            yaml.safe_dump(
                [
                    {
                        "name": effective_name,
                        "hosts": "localhost",
                        "connection": "local",
                        "gather_facts": False,
                        "vars": {"systemd_is_booted": False},
                        "roles": [str(role_dir)],
                    }
                ],
                sort_keys=False,
            ),
            encoding="utf-8",
        )
        res = subprocess.run(
            ["ansible-playbook", "--inventory=localhost,", str(pb)],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    test_case.assertEqual(
        res.returncode,
        0,
        msg=f"stdout={res.stdout}\nstderr={res.stderr}",
    )
    test_case.assertIn("skipping", res.stdout)
    test_case.assertIn("failed=0", res.stdout)


def _collector_expr(host_entries: list[tuple[str, str]]) -> str:
    """Build a Jinja2 expression serializing per-host probe outcomes."""
    parts: list[str] = []
    for host, case_name in host_entries:
        key_lit = json.dumps(case_name)
        host_lit = json.dumps(host)
        entry = (
            f"{key_lit}: {{"
            f"'failed': (hostvars[{host_lit}]._probe_failed"
            f" | default(false) | bool), "
            f"'msg': (hostvars[{host_lit}]._probe_error.msg | default('')"
            f" if (hostvars[{host_lit}]._probe_failed"
            f" | default(false) | bool) else ''), "
            f"'item_msgs': ("
            f"hostvars[{host_lit}]._probe_error.results | default([])"
            f" | selectattr('failed', 'defined')"
            f" | selectattr('failed')"
            f" | selectattr('msg', 'defined')"
            f" | map(attribute='msg') | list"
            f" if (hostvars[{host_lit}]._probe_failed"
            f" | default(false) | bool) else []"
            f")"
            f"}}"
        )
        parts.append(entry)
    return "{{ {" + ", ".join(parts) + "} | to_json }}"


def run_assertion_probe_batch(
    test_case: unittest.TestCase,
    *,
    tasks: Sequence[object],
    base_vars: Mapping[str, object],
    cases: Sequence[ProbeCase],
    timeout: int = 180,
) -> ProbeBatchResult:
    """Run assertion probe cases in one isolated multi-play playbook."""
    if not cases:
        raise ValueError("cases must not be empty")
    seen_names: set[str] = set()
    for case in cases:
        if case.name in seen_names:
            raise ValueError(f"Duplicate probe case name: {case.name!r}")
        seen_names.add(case.name)

    test_case.assertIsNotNone(shutil.which("ansible-playbook"))

    with tempfile.TemporaryDirectory() as tmp_str:
        tmp = Path(tmp_str)
        inventory_path = tmp / "inventory.ini"
        playbook_path = tmp / "probe.yml"
        results_path = tmp / "results.json"

        inv_lines = ["localhost ansible_connection=local"]
        plays: list[dict[str, object]] = []
        host_entries: list[tuple[str, str]] = []

        for idx, case in enumerate(cases):
            host = f"probe_case_{idx}"
            inv_lines.append(f"{host} ansible_connection=local")
            host_entries.append((host, case.name))

            vars_map: dict[str, object] = copy.deepcopy(dict(base_vars))
            vars_map.update(copy.deepcopy(dict(case.overrides)))

            plays.append(
                {
                    "name": f"Probe case {case.name}",
                    "hosts": host,
                    "connection": "local",
                    "gather_facts": False,
                    "vars": vars_map,
                    "tasks": [
                        {
                            "name": f"Execute assertions for {case.name}",
                            "block": copy.deepcopy(list(tasks)),
                            "rescue": [
                                {
                                    "name": f"Record failure for {case.name}",
                                    "ansible.builtin.set_fact": {
                                        "_probe_failed": True,
                                        "_probe_error": (
                                            "{{ ansible_failed_result"
                                            " | default({}) }}"
                                        ),
                                    },
                                    "no_log": True,
                                }
                            ],
                        }
                    ],
                }
            )

        plays.append(
            {
                "name": "Collect batched probe results",
                "hosts": "localhost",
                "connection": "local",
                "gather_facts": False,
                "tasks": [
                    {
                        "name": "Write structured probe results",
                        "ansible.builtin.copy": {
                            "dest": str(results_path),
                            "content": _collector_expr(host_entries),
                        },
                        "no_log": True,
                    }
                ],
            }
        )

        inventory_path.write_text(
            "\n".join(inv_lines) + "\n", encoding="utf-8"
        )
        playbook_path.write_text(
            yaml.safe_dump(plays, sort_keys=False), encoding="utf-8"
        )

        env = dict(os.environ)
        existing_plugins = env.get("ANSIBLE_TEST_PLUGINS", "")
        env["ANSIBLE_TEST_PLUGINS"] = (
            f"{TEST_PLUGINS_DIR}:{existing_plugins}"
            if existing_plugins
            else str(TEST_PLUGINS_DIR)
        )
        existing_filters = env.get("ANSIBLE_FILTER_PLUGINS", "")
        env["ANSIBLE_FILTER_PLUGINS"] = (
            f"{FILTER_PLUGINS_DIR}:{existing_filters}"
            if existing_filters
            else str(FILTER_PLUGINS_DIR)
        )
        existing_roles = env.get("ANSIBLE_ROLES_PATH", "")
        env["ANSIBLE_ROLES_PATH"] = (
            f"{ROLES_DIR}:{existing_roles}"
            if existing_roles
            else str(ROLES_DIR)
        )

        res = subprocess.run(
            [
                "ansible-playbook",
                f"--inventory={inventory_path}",
                str(playbook_path),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )

        test_case.assertEqual(
            res.returncode,
            0,
            msg=(
                "Batched ansible-playbook runner failed unexpectedly:\n"
                f"stdout={res.stdout}\nstderr={res.stderr}"
            ),
        )
        test_case.assertTrue(
            results_path.exists(),
            msg=(
                "Batched probe did not write results.json:\n"
                f"stdout={res.stdout}\nstderr={res.stderr}"
            ),
        )
        raw_results = json.loads(results_path.read_text(encoding="utf-8"))

    case_results: dict[str, ProbeCaseResult] = {}
    for case in cases:
        entry = raw_results[case.name]
        failed = bool(entry["failed"])
        msgs: list[str] = []
        top_msg = str(entry.get("msg", "") or "")
        if top_msg:
            msgs.append(top_msg)
        for item_msg in entry.get("item_msgs", []):
            item_str = str(item_msg)
            if item_str and item_str not in msgs:
                msgs.append(item_str)
        error_text = "\n".join(msgs)
        case_res = ProbeCaseResult(
            name=case.name,
            passed=not failed,
            error_text=error_text,
            messages=tuple(msgs),
        )
        case_results[case.name] = case_res

        if case.expect_pass:
            test_case.assertTrue(
                case_res.passed,
                msg=(
                    f"Probe case {case.name!r} failed unexpectedly:\n"
                    f"error={case_res.error_text}"
                ),
            )
        else:
            test_case.assertFalse(
                case_res.passed,
                msg=f"Probe case {case.name!r} passed unexpectedly",
            )
        for expected in case.expected_errors:
            test_case.assertIn(
                expected,
                case_res.error_text,
                msg=(
                    f"Probe case {case.name!r} missing expected error "
                    f"{expected!r}; got:\n{case_res.error_text}"
                ),
            )
        for forbidden in case.forbidden_errors:
            test_case.assertNotIn(
                forbidden,
                case_res.error_text,
                msg=(
                    f"Probe case {case.name!r} unexpectedly contained "
                    f"{forbidden!r}; got:\n{case_res.error_text}"
                ),
            )

    return ProbeBatchResult(
        cases=case_results,
        stdout=res.stdout,
        stderr=res.stderr,
        returncode=res.returncode,
    )
