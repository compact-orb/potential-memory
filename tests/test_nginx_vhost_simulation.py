#!/usr/bin/env python3
"""Live Ansible probe and multi-play simulation tests for roles/nginx."""

from __future__ import annotations

import copy
import os
import shutil
import subprocess
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path
from typing import TypeVar

import yaml

from tests.ansible_test_helpers import (
    FILTER_PLUGINS_DIR,
    ROLES_DIR,
    TEST_PLUGINS_DIR,
    ProbeCase,
    load_nginx_vhost_base_vars,
    load_yaml,
    run_assertion_probe_batch,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
NGINX_ROLE_DIR = REPO_ROOT / "roles" / "nginx"
NGINX_DEFAULTS_PATH = NGINX_ROLE_DIR / "defaults" / "main.yml"
NGINX_TEMPLATES_DIR = NGINX_ROLE_DIR / "templates"

_T = TypeVar("_T")


def _clone(obj: _T) -> _T:
    """Return a deep copy of an extracted Ansible task dict or clause."""
    return copy.deepcopy(obj)


def _vhost_override(
    base_vars: Mapping[str, object],
    updates: Mapping[str, object],
) -> dict[str, object]:
    """Return a ProbeCase override replacing keys inside nginx_vhost."""
    base_vhost = base_vars["nginx_vhost"]
    assert isinstance(base_vhost, Mapping)
    merged = copy.deepcopy(dict(base_vhost))
    merged.update(copy.deepcopy(dict(updates)))
    return {"nginx_vhost": merged}


def _ansible_filter_env() -> dict[str, str]:
    """Return process env with repo filter_plugins on ANSIBLE_FILTER_PLUGINS."""
    env = dict(os.environ)
    existing = env.get("ANSIBLE_FILTER_PLUGINS", "")
    env["ANSIBLE_FILTER_PLUGINS"] = (
        f"{FILTER_PLUGINS_DIR}:{existing}"
        if existing
        else str(FILTER_PLUGINS_DIR)
    )
    return env


class TestNginxVhostSimulation(unittest.TestCase):
    """Ansible assertion probes and multi-play simulations for roles/nginx."""

    def test_nginx_vhost_ipv6_upstream_assertions(self) -> None:
        validate_tasks = load_yaml(
            NGINX_ROLE_DIR / "tasks" / "validate_vhost.yml"
        )
        assert isinstance(validate_tasks, list)
        base_vars = load_nginx_vhost_base_vars(
            {
                "nginx_vhost_name": "vaultwarden",
                "nginx_cert_domain": "origin.example.com",
                "nginx_server_names": ["origin.example.com"],
                "nginx_upstream": "http://[::1]:8000",
            }
        )
        cases = (
            ProbeCase("valid_bracketed_loopback", {}, expect_pass=True),
            ProbeCase(
                "valid_https_bracketed_with_port_and_path",
                _vhost_override(
                    base_vars,
                    {"nginx_upstream": "https://[2001:db8::1]:8443/api"},
                ),
                expect_pass=True,
            ),
            ProbeCase(
                "unbracketed_ipv6_with_port_rejected",
                _vhost_override(
                    base_vars,
                    {"nginx_upstream": "http://2001:db8::1:8000"},
                ),
                expect_pass=False,
                expected_errors=("Invalid nginx_upstream",),
            ),
            ProbeCase(
                "malformed_bracketed_triple_colon_rejected",
                _vhost_override(
                    base_vars,
                    {"nginx_upstream": "http://[2001:db8:::1]:8000"},
                ),
                expect_pass=False,
                expected_errors=("Invalid nginx_upstream",),
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=validate_tasks,
            base_vars=base_vars,
            cases=cases,
        )

    def test_nginx_vhost_subpath_and_validation_assertions(self) -> None:
        validate_tasks = load_yaml(
            NGINX_ROLE_DIR / "tasks" / "validate_vhost.yml"
        )
        assert isinstance(validate_tasks, list)
        base_vars = load_nginx_vhost_base_vars(
            {
                "nginx_vhost_name": "vaultwarden",
                "nginx_cert_domain": "origin.example.com",
                "nginx_server_names": ["origin.example.com"],
                "nginx_upstream": "http://127.0.0.1:8000",
                "nginx_subpath": "/vault",
            }
        )
        redacted_subpaths = (
            ("subpath_no_slash", "no-slash", "Invalid nginx_subpath"),
            ("subpath_trailing", "/trailing/", "Invalid nginx_subpath"),
            ("subpath_traversal", "/a/../b", "must not contain '..'"),
            ("subpath_semicolon", "/bad;subpath", "Invalid nginx_subpath"),
        )
        subpath_cases = [
            ProbeCase("valid_subpath", {}, expect_pass=True),
            ProbeCase(
                "valid_minimal_nginx_vhost_uses_defaults",
                {
                    "nginx_vhost": {
                        "nginx_vhost_name": "minimal",
                        "nginx_cert_domain": "origin.example.com",
                        "nginx_server_names": ["origin.example.com"],
                        "nginx_upstream": "http://127.0.0.1:8000",
                        "nginx_certbot_enabled": False,
                    }
                },
                expect_pass=True,
            ),
            ProbeCase(
                "non_mapping_nginx_vhost_rejected",
                {"nginx_vhost": ["not-a-mapping"]},
                expect_pass=False,
                expected_errors=("Invalid nginx_vhost",),
            ),
            ProbeCase(
                "explicit_null_trusted_proxies_in_vhost_rejected",
                _vhost_override(base_vars, {"nginx_trusted_proxies": None}),
                expect_pass=False,
                expected_errors=("Invalid nginx_trusted_proxies",),
            ),
            ProbeCase(
                "bad_vhost_name",
                _vhost_override(base_vars, {"nginx_vhost_name": "bad_name"}),
                expect_pass=False,
                expected_errors=("Invalid nginx_vhost_name",),
            ),
            *(
                ProbeCase(
                    case_name,
                    _vhost_override(base_vars, {"nginx_subpath": bad_sub}),
                    expect_pass=False,
                    expected_errors=(expected_msg,),
                    forbidden_errors=(bad_sub,),
                )
                for case_name, bad_sub, expected_msg in redacted_subpaths
            ),
            ProbeCase(
                "subpath_with_upstream_path",
                _vhost_override(
                    base_vars,
                    {
                        "nginx_subpath": "/secret-mcp",
                        "nginx_upstream": "http://127.0.0.1:9000/mcp",
                    },
                ),
                expect_pass=False,
                expected_errors=("nginx_upstream must not include a path",),
                forbidden_errors=("/secret-mcp",),
            ),
            ProbeCase(
                "subpath_with_unix_upstream",
                _vhost_override(
                    base_vars,
                    {
                        "nginx_subpath": "/secret-mcp",
                        "nginx_upstream": (
                            "http://unix:/run/gcm-control/control.sock"
                        ),
                    },
                ),
                expect_pass=False,
                expected_errors=(
                    "nginx_upstream must not include a path",
                    "Unix socket",
                ),
                forbidden_errors=("/secret-mcp",),
            ),
            ProbeCase(
                "bad_upstream_no_scheme",
                _vhost_override(base_vars, {"nginx_upstream": "no-scheme"}),
                expect_pass=False,
                expected_errors=("Invalid nginx_upstream",),
                forbidden_errors=("list object has no element",),
            ),
        ]
        param_cases = [
            ProbeCase(
                "bad_server_names_string",
                _vhost_override(
                    base_vars,
                    {"nginx_server_names": "origin.example.com"},
                ),
                expect_pass=False,
                expected_errors=("Invalid nginx_server_names",),
            ),
            ProbeCase(
                "bad_server_names_mapping",
                _vhost_override(
                    base_vars,
                    {"nginx_server_names": {"host": "origin.example.com"}},
                ),
                expect_pass=False,
                expected_errors=("Invalid nginx_server_names",),
            ),
            ProbeCase(
                "bad_trusted_proxies_mapping",
                _vhost_override(
                    base_vars,
                    {"nginx_trusted_proxies": {"proxy": "10.0.0.0/8"}},
                ),
                expect_pass=False,
                expected_errors=("Invalid nginx_trusted_proxies",),
            ),
            ProbeCase(
                "bad_trusted_proxies_invalid_cidr",
                _vhost_override(
                    base_vars,
                    {"nginx_trusted_proxies": ["999.999.999.999/999"]},
                ),
                expect_pass=False,
                expected_errors=("Invalid nginx_trusted_proxies",),
            ),
            ProbeCase(
                "bad_extra_location_config_mapping",
                _vhost_override(
                    base_vars,
                    {"nginx_extra_location_config": {"directive": "on;"}},
                ),
                expect_pass=False,
                expected_errors=("Invalid nginx_extra_location_config",),
            ),
            ProbeCase(
                "bad_extra_location_config_non_string_item",
                _vhost_override(
                    base_vars,
                    {
                        "nginx_extra_location_config": [
                            "proxy_set_header X 1;",
                            42,
                        ]
                    },
                ),
                expect_pass=False,
                expected_errors=("Invalid nginx_extra_location_config",),
            ),
            ProbeCase(
                "missing_certbot_email",
                _vhost_override(
                    base_vars,
                    {"nginx_certbot_enabled": True, "nginx_certbot_email": ""},
                ),
                expect_pass=False,
                expected_errors=("Invalid nginx_certbot_email",),
            ),
            ProbeCase(
                "bad_client_max_body_size",
                _vhost_override(
                    base_vars, {"nginx_client_max_body_size": "10MB"}
                ),
                expect_pass=False,
                expected_errors=("Invalid nginx_client_max_body_size",),
            ),
            ProbeCase(
                "bad_real_ip_header",
                _vhost_override(
                    base_vars, {"nginx_real_ip_header": "Bad Header"}
                ),
                expect_pass=False,
                expected_errors=("Invalid nginx_real_ip_header",),
            ),
            ProbeCase(
                "bad_proxy_read_timeout",
                _vhost_override(
                    base_vars, {"nginx_proxy_read_timeout": "60ms"}
                ),
                expect_pass=False,
                expected_errors=("Invalid nginx_proxy_read_timeout",),
            ),
            ProbeCase(
                "bool_proxy_read_timeout",
                _vhost_override(base_vars, {"nginx_proxy_read_timeout": True}),
                expect_pass=False,
                expected_errors=("Invalid nginx_proxy_read_timeout",),
            ),
            ProbeCase(
                "bad_upstream_keepalive",
                _vhost_override(base_vars, {"nginx_upstream_keepalive": -1}),
                expect_pass=False,
                expected_errors=("Invalid nginx_upstream_keepalive",),
            ),
            ProbeCase(
                "bool_upstream_keepalive",
                _vhost_override(base_vars, {"nginx_upstream_keepalive": True}),
                expect_pass=False,
                expected_errors=("Invalid nginx_upstream_keepalive",),
            ),
        ]
        subpath_batch = run_assertion_probe_batch(
            self,
            tasks=validate_tasks,
            base_vars=base_vars,
            cases=subpath_cases,
        )
        param_batch = run_assertion_probe_batch(
            self,
            tasks=validate_tasks,
            base_vars=base_vars,
            cases=param_cases,
        )
        combined = subpath_batch.combined_output + param_batch.combined_output
        for _, bad_sub, _ in redacted_subpaths:
            self.assertNotIn(bad_sub, combined)
        self.assertNotIn("/secret-mcp", combined)
        self.assertNotIn("list object has no element", combined)

    def test_multi_role_vhost_restart_state_isolation(self) -> None:
        self.assertIsNotNone(shutil.which("ansible-playbook"))
        vhost_tasks = load_yaml(NGINX_ROLE_DIR / "tasks" / "vhost.yml")
        gcm_tasks = load_yaml(
            REPO_ROOT / "roles" / "gcm_control" / "tasks" / "configure.yml"
        )
        defaults = load_yaml(NGINX_DEFAULTS_PATH)
        assert isinstance(vhost_tasks, list)
        assert isinstance(gcm_tasks, list)
        assert isinstance(defaults, dict)

        reset_task = _clone(
            next(
                t
                for t in vhost_tasks
                if isinstance(t, dict)
                and isinstance(t.get("ansible.builtin.set_fact"), dict)
                and "nginx_vhost_restarted" in t["ansible.builtin.set_fact"]
            )
        )
        block = next(
            t["block"]
            for t in vhost_tasks
            if isinstance(t, dict) and "block" in t
        )
        reload_when = _clone(
            next(
                t["when"]
                for t in block
                if t.get("ansible.builtin.systemd_service", {}).get("state")
                == "reloaded"
            )
        )
        restart_when = _clone(
            next(
                t["when"]
                for t in block
                if t.get("ansible.builtin.systemd_service", {}).get("state")
                == "restarted"
            )
        )
        record_task = _clone(
            next(
                t
                for t in block
                if isinstance(t.get("ansible.builtin.set_fact"), dict)
                and t["ansible.builtin.set_fact"].get("nginx_vhost_restarted")
                is True
            )
        )
        gcm_schedule_when = _clone(
            next(
                t["when"]
                for t in gcm_tasks
                if isinstance(t, dict) and t.get("notify") == "Restart nginx"
            )
        )

        play_tasks: list[dict[str, object]] = [
            # 1. Vaultwarden ACME bootstrap starts NGINX.
            _clone(reset_task),
            {
                "name": "Simulate vaultwarden ACME start",
                "ansible.builtin.set_fact": {
                    "_acme_nginx_start": {"changed": True},
                    "_acme_nginx_restart": {"changed": False},
                },
            },
            _clone(record_task),
            {
                "name": "Assert vaultwarden recorded restart",
                "ansible.builtin.assert": {
                    "that": ["nginx_vhost_restarted | bool"],
                },
            },
            # 2. gcm_control skips ACME block; reset prevents stale skip.
            {
                "name": "Simulate gcm_control group addition",
                "ansible.builtin.set_fact": {
                    "_nginx_gcm_group": {"changed": True},
                },
            },
            _clone(reset_task),
            {
                "name": "Assert reset cleared prior role restart flag",
                "ansible.builtin.assert": {
                    "that": ["not (nginx_vhost_restarted | bool)"],
                },
            },
            {
                "name": "Simulate gcm_control fallback restart check",
                "ansible.builtin.set_fact": {
                    "_gcm_fallback_scheduled": True,
                },
                "when": _clone(gcm_schedule_when),
            },
            {
                "name": "Assert gcm_control still schedules Restart nginx",
                "ansible.builtin.assert": {
                    "that": [
                        "_gcm_fallback_scheduled | default(false) | bool"
                    ],
                },
            },
            # 3. gcm_control runs ACME block with nginx_restart_needed: true.
            _clone(reset_task),
            {
                "name": "Simulate gcm_control ACME state",
                "ansible.builtin.set_fact": {
                    "_acme_vhost_template": {"changed": True},
                    "_acme_nginx_start": {"changed": False},
                    "_acme_nginx_restart": {"changed": True},
                    "_gcm_acme_reloaded": False,
                    "_gcm_acme_restarted": False,
                    "_gcm_dup_scheduled": False,
                },
            },
            {
                "name": "Check gcm_control ACME reload skipped",
                "ansible.builtin.set_fact": {"_gcm_acme_reloaded": True},
                "vars": {"nginx_vhost": {"nginx_restart_needed": True}},
                "when": _clone(reload_when),
            },
            {
                "name": "Check gcm_control ACME restart runs",
                "ansible.builtin.set_fact": {"_gcm_acme_restarted": True},
                "vars": {"nginx_vhost": {"nginx_restart_needed": True}},
                "when": _clone(restart_when),
            },
            _clone(record_task),
            {
                "name": "Check gcm_control skips duplicate handler restart",
                "ansible.builtin.set_fact": {"_gcm_dup_scheduled": True},
                "when": _clone(gcm_schedule_when),
            },
            {
                "name": "Assert gcm_control ACME restarted without duplicate",
                "ansible.builtin.assert": {
                    "that": [
                        "not (_gcm_acme_reloaded | bool)",
                        "_gcm_acme_restarted | bool",
                        "nginx_vhost_restarted | bool",
                        "not (_gcm_dup_scheduled | bool)",
                    ],
                },
            },
            # 4. mail_mcp runs with default nginx_restart_needed: false despite
            #    host-scoped _nginx_gcm_group.changed still being true.
            _clone(reset_task),
            {
                "name": "Initialize mail_mcp ACME check facts",
                "ansible.builtin.set_fact": {
                    "_mail_acme_reloaded": False,
                    "_mail_acme_restarted": False,
                },
            },
            {
                "name": "Check mail_mcp ACME reload runs",
                "ansible.builtin.set_fact": {"_mail_acme_reloaded": True},
                "when": _clone(reload_when),
            },
            {
                "name": "Check mail_mcp ACME restart skipped",
                "ansible.builtin.set_fact": {"_mail_acme_restarted": True},
                "when": _clone(restart_when),
            },
            {
                "name": "Assert mail_mcp ignores leaked _nginx_gcm_group",
                "ansible.builtin.assert": {
                    "that": [
                        "_mail_acme_reloaded | bool",
                        "not (_mail_acme_restarted | bool)",
                        "not (nginx_vhost_restarted | bool)",
                    ],
                },
            },
            # 5. systemd_is_booted: false leaves restart flag false.
            _clone(reset_task),
            {
                "name": "Simulate non-booted host skipped actions",
                "ansible.builtin.set_fact": {
                    "systemd_is_booted": False,
                    "_acme_nginx_start": {"changed": False},
                    "_acme_nginx_restart": {"changed": False},
                    "_non_booted_scheduled": False,
                },
            },
            _clone(record_task),
            {
                "name": "Check gcm_control skips restart when not booted",
                "ansible.builtin.set_fact": {"_non_booted_scheduled": True},
                "when": _clone(gcm_schedule_when),
            },
            {
                "name": "Assert non-booted state stays false",
                "ansible.builtin.assert": {
                    "that": [
                        "not (nginx_vhost_restarted | bool)",
                        "not (_non_booted_scheduled | bool)",
                    ],
                },
            },
        ]

        with tempfile.TemporaryDirectory() as tmp_str:
            pb = Path(tmp_str) / "state_isolation.yml"
            pb.write_text(
                yaml.safe_dump(
                    [
                        {
                            "name": "Verify multi-role vhost state isolation",
                            "hosts": "localhost",
                            "connection": "local",
                            "gather_facts": False,
                            "vars": {
                                "systemd_is_booted": True,
                                "nginx_vhost": {},
                            },
                            "tasks": play_tasks,
                        }
                    ],
                    sort_keys=False,
                ),
                encoding="utf-8",
            )
            res = subprocess.run(
                ["ansible-playbook", "--inventory=localhost,", str(pb)],
                env=_ansible_filter_env(),
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
        self.assertEqual(
            res.returncode,
            0,
            msg=f"stdout={res.stdout}\nstderr={res.stderr}",
        )

    def test_nginx_unix_and_location_path_assertions(self) -> None:
        validate_tasks = load_yaml(
            NGINX_ROLE_DIR / "tasks" / "validate_vhost.yml"
        )
        assert isinstance(validate_tasks, list)
        base_vars = load_nginx_vhost_base_vars(
            {
                "nginx_vhost_name": "gcm-control",
                "nginx_cert_domain": "origin.example.com",
                "nginx_server_names": ["origin.example.com"],
                "nginx_client_max_body_size": "64k",
                "nginx_upstream": (
                    "http://unix:/run/gcm-control/control.sock"
                ),
                "nginx_location_path": "/v1/",
            }
        )
        cases = (
            ProbeCase("valid_unix_default", {}, expect_pass=True),
            ProbeCase(
                "valid_nested_location",
                _vhost_override(base_vars, {"nginx_location_path": "/api/v1/"}),
                expect_pass=True,
            ),
            ProbeCase(
                "unix_traversal",
                _vhost_override(
                    base_vars,
                    {"nginx_upstream": "http://unix:/run/../bad.sock"},
                ),
                expect_pass=False,
            ),
            ProbeCase(
                "location_traversal",
                _vhost_override(
                    base_vars, {"nginx_location_path": "/v1/../v2/"}
                ),
                expect_pass=False,
            ),
            ProbeCase(
                "subpath_and_location_exclusive",
                _vhost_override(
                    base_vars,
                    {"nginx_subpath": "/sub", "nginx_location_path": "/v1/"},
                ),
                expect_pass=False,
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=validate_tasks,
            base_vars=base_vars,
            cases=cases,
        )

    def test_nginx_base_assertions(self) -> None:
        base_tasks = load_yaml(NGINX_ROLE_DIR / "tasks" / "base_setup.yml")
        defaults = load_yaml(NGINX_DEFAULTS_PATH)
        assert isinstance(base_tasks, list)
        assert isinstance(defaults, dict)

        assert_task = next(
            t
            for t in base_tasks
            if isinstance(t, dict) and "ansible.builtin.assert" in t
        )
        base_vars = {
            "nginx_firewall_extra_cidrs": defaults[
                "nginx_firewall_extra_cidrs"
            ],
            "nginx_certbot_webroot": defaults["nginx_certbot_webroot"],
        }
        cases = (
            ProbeCase("valid_defaults", {}, expect_pass=True),
            ProbeCase(
                "valid_ipv4_and_ipv6_cidrs",
                {
                    "nginx_firewall_extra_cidrs": [
                        "203.0.113.10",
                        "203.0.113.0/24",
                        "2001:db8::/32",
                    ],
                },
                expect_pass=True,
            ),
            ProbeCase(
                "mapping_cidrs_rejected",
                {"nginx_firewall_extra_cidrs": {"203.0.113.10": 1}},
                expect_pass=False,
                expected_errors=("Invalid nginx_firewall_extra_cidrs",),
            ),
            ProbeCase(
                "invalid_v4_cidr_rejected",
                {"nginx_firewall_extra_cidrs": ["999.999.999.999/999"]},
                expect_pass=False,
                expected_errors=("Invalid nginx_firewall_extra_cidrs",),
            ),
            ProbeCase(
                "invalid_v6_cidr_rejected",
                {"nginx_firewall_extra_cidrs": [":::::/129"]},
                expect_pass=False,
                expected_errors=("Invalid nginx_firewall_extra_cidrs",),
            ),
            ProbeCase(
                "dots_cidr_rejected",
                {"nginx_firewall_extra_cidrs": ["..."]},
                expect_pass=False,
                expected_errors=("Invalid nginx_firewall_extra_cidrs",),
            ),
            ProbeCase(
                "traversal_webroot_rejected",
                {"nginx_certbot_webroot": "/var/lib/../etc"},
                expect_pass=False,
                expected_errors=("Invalid nginx_certbot_webroot",),
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=[assert_task],
            base_vars=base_vars,
            cases=cases,
        )

    def test_nginx_base_runs_once_per_play_and_in_check_mode(self) -> None:
        self.assertIsNotNone(shutil.which("ansible-playbook"))
        base_entry = load_yaml(NGINX_ROLE_DIR / "tasks" / "base.yml")
        base_setup = load_yaml(NGINX_ROLE_DIR / "tasks" / "base_setup.yml")
        assert isinstance(base_entry, list)
        assert isinstance(base_setup, list)
        self.assertEqual(len(base_entry), 1)
        include_task = base_entry[0]
        self.assertEqual(
            include_task.get("ansible.builtin.include_tasks"),
            "base_setup.yml",
        )
        self.assertIn("_nginx_base_configured", str(include_task.get("when")))

        mark_task = _clone(base_setup[-1])
        self.assertEqual(
            mark_task.get("ansible.builtin.set_fact"),
            {"_nginx_base_configured": True},
        )

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            role_dir = tmp / "roles" / "nginx"
            (role_dir / "defaults").mkdir(parents=True)
            (role_dir / "tasks").mkdir(parents=True)
            shutil.copy2(
                NGINX_DEFAULTS_PATH,
                role_dir / "defaults" / "main.yml",
            )
            shutil.copy2(
                NGINX_ROLE_DIR / "tasks" / "base.yml",
                role_dir / "tasks" / "base.yml",
            )
            (role_dir / "tasks" / "base_setup.yml").write_text(
                yaml.safe_dump(
                    [
                        {
                            "name": "Count base setup executions",
                            "ansible.builtin.set_fact": {
                                "_base_run_count": (
                                    "{{ (_base_run_count | default(0)"
                                    " | int) + 1 }}"
                                ),
                            },
                        },
                        mark_task,
                    ],
                    sort_keys=False,
                ),
                encoding="utf-8",
            )
            pb = tmp / "multi_service.yml"
            pb.write_text(
                yaml.safe_dump(
                    [
                        {
                            "name": "Include nginx base.yml three times",
                            "hosts": "localhost",
                            "connection": "local",
                            "gather_facts": False,
                            "tasks": [
                                *(
                                    {
                                        "name": (
                                            f"Service {idx} includes base"
                                        ),
                                        "ansible.builtin.include_role": {
                                            "name": "nginx",
                                            "tasks_from": "base.yml",
                                        },
                                    }
                                    for idx in (1, 2, 3)
                                ),
                                {
                                    "name": "Assert base_setup ran once",
                                    "ansible.builtin.assert": {
                                        "that": [
                                            "_base_run_count | int == 1",
                                            "_nginx_base_configured | bool",
                                        ],
                                    },
                                },
                            ],
                        }
                    ],
                    sort_keys=False,
                ),
                encoding="utf-8",
            )
            extra_arg_sets: tuple[list[str], ...] = ([], ["--check", "--diff"])
            for extra_args in extra_arg_sets:
                with self.subTest(args=extra_args):
                    res = subprocess.run(
                        [
                            "ansible-playbook",
                            "--inventory=localhost,",
                            *extra_args,
                            str(pb),
                        ],
                        cwd=tmp,
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=60,
                    )
                    self.assertEqual(
                        res.returncode,
                        0,
                        msg=f"stdout={res.stdout}\nstderr={res.stderr}",
                    )
                    self.assertEqual(
                        res.stdout.count("Count base setup executions"),
                        1,
                        msg=res.stdout,
                    )
                    self.assertEqual(
                        res.stdout.count("skipping: [localhost]"),
                        2,
                        msg=res.stdout,
                    )

    def test_vhost_certbot_webroot_and_timer_decoupled_from_order(
        self,
    ) -> None:
        self.assertIsNotNone(shutil.which("ansible-playbook"))
        vhost_tasks = load_yaml(NGINX_ROLE_DIR / "tasks" / "vhost.yml")
        assert isinstance(vhost_tasks, list)

        webroot_task = next(
            t
            for t in vhost_tasks
            if isinstance(t, dict)
            and "nginx_certbot_webroot"
            in str(t.get("ansible.builtin.file", {}).get("path", ""))
        )
        timer_task = next(
            t
            for t in vhost_tasks
            if isinstance(t, dict)
            and t.get("ansible.builtin.systemd_service", {}).get("name")
            == "certbot.timer"
        )
        timer_cfg = timer_task["ansible.builtin.systemd_service"]

        # Execute live Ansible play: first service has Certbot disabled,
        # second service has Certbot enabled with a custom webroot.
        local_webroot_task = _clone(webroot_task)
        local_webroot_task["ansible.builtin.file"].pop("owner", None)
        local_webroot_task["ansible.builtin.file"].pop("group", None)
        timer_when = _clone(timer_task["when"])
        timer_state_expr = timer_cfg["state"]

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            svc1_webroot = tmp / "svc1-webroot"
            svc2_webroot = tmp / "svc2-custom-webroot"
            pb = tmp / "certbot_order.yml"
            pb.write_text(
                yaml.safe_dump(
                    [
                        {
                            "name": "Verify mixed-service Certbot vhost tasks",
                            "hosts": "localhost",
                            "connection": "local",
                            "gather_facts": False,
                            "vars": {"systemd_is_booted": True},
                            "tasks": [
                                {
                                    **_clone(local_webroot_task),
                                    "vars": {
                                        "nginx_vhost": {
                                            "nginx_vhost_name": "svc1",
                                            "nginx_certbot_enabled": False,
                                            "nginx_certbot_webroot": str(
                                                svc1_webroot
                                            ),
                                        },
                                    },
                                },
                                {
                                    "name": "Simulate svc1 certbot.timer",
                                    "ansible.builtin.set_fact": {
                                        "_svc1_timer_state": timer_state_expr,
                                    },
                                    "vars": {
                                        "nginx_vhost": {
                                            "nginx_certbot_enabled": False,
                                        },
                                    },
                                    "when": _clone(timer_when),
                                },
                                {
                                    **_clone(local_webroot_task),
                                    "vars": {
                                        "nginx_vhost": {
                                            "nginx_vhost_name": "svc2",
                                            "nginx_certbot_enabled": True,
                                            "nginx_certbot_webroot": str(
                                                svc2_webroot
                                            ),
                                        },
                                    },
                                },
                                {
                                    "name": "Simulate svc2 certbot.timer",
                                    "ansible.builtin.set_fact": {
                                        "_svc2_timer_state": timer_state_expr,
                                    },
                                    "vars": {
                                        "nginx_vhost": {
                                            "nginx_certbot_enabled": True,
                                        },
                                    },
                                    "when": _clone(timer_when),
                                },
                                {
                                    "name": "Assert svc2 enabled timer",
                                    "ansible.builtin.assert": {
                                        "that": [
                                            "_svc1_timer_state is undefined",
                                            "_svc2_timer_state == 'started'",
                                        ],
                                    },
                                },
                            ],
                        }
                    ],
                    sort_keys=False,
                ),
                encoding="utf-8",
            )
            res = subprocess.run(
                ["ansible-playbook", "--inventory=localhost,", str(pb)],
                env=_ansible_filter_env(),
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            self.assertEqual(
                res.returncode,
                0,
                msg=f"stdout={res.stdout}\nstderr={res.stderr}",
            )
            self.assertFalse(svc1_webroot.exists())
            self.assertTrue(svc2_webroot.is_dir())

    def test_service_vhost_helper_defaults_overrides_and_isolation(
        self,
    ) -> None:
        service_vhost_tasks = load_yaml(
            NGINX_ROLE_DIR / "tasks" / "service_vhost.yml"
        )
        assert isinstance(service_vhost_tasks, list)
        self.assertEqual(len(service_vhost_tasks), 1)
        self.assertNotIn("ansible.builtin.set_fact", service_vhost_tasks[0])
        self.assertEqual(
            list(service_vhost_tasks[0]["vars"].keys()),
            ["nginx_var_prefix", "nginx_vhost"],
        )
        vhost_expr = service_vhost_tasks[0]["vars"]["nginx_vhost"]
        vhost_tmpl = str(NGINX_TEMPLATES_DIR / "vhost.conf.j2")
        vw_vhost = {
            "prefix": "vaultwarden",
            "vhost_name": "vaultwarden",
            "upstream": "http://127.0.0.1:8000",
        }
        gcm_vhost = {
            "prefix": "gcm_control",
            "vhost_name": "gcm-control",
            "upstream": "http://unix:/run/gcm-control/control.sock",
            "location_path": "/v1/",
            "proxy_buffering": False,
        }
        tasks = [
            {
                "name": "Preflight vaultwarden with shared defaults",
                "ansible.builtin.include_role": {
                    "name": "nginx",
                    "tasks_from": "service_vhost.yml",
                },
                "vars": {
                    "nginx_service_vhost": vw_vhost,
                    "nginx_service_validate_only": True,
                },
            },
            {
                "name": "Assert stateless vaultwarden vhost rendering",
                "vars": {
                    "nginx_service_vhost": vw_vhost,
                    "nginx_vhost": vhost_expr,
                },
                "ansible.builtin.assert": {
                    "that": [
                        "(hostvars[inventory_hostname].keys() "
                        "| select('match', '^_nginx_') "
                        "| list | length) == 0",
                        "'server_name origin.example.com vault.example.com;' "
                        f"in lookup('ansible.builtin.template', "
                        f"{vhost_tmpl!r})",
                        "'root /var/lib/certbot/webroot;' in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                        "'location ^~ /vault/ {' in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                    ],
                },
            },
            {
                "name": "Preflight gcm-control without subpath leakage",
                "ansible.builtin.include_role": {
                    "name": "nginx",
                    "tasks_from": "service_vhost.yml",
                },
                "vars": {
                    "nginx_service_vhost": gcm_vhost,
                    "nginx_service_validate_only": True,
                },
            },
            {
                "name": "Assert gcm-control isolated from vaultwarden",
                "vars": {
                    "nginx_service_vhost": gcm_vhost,
                    "nginx_vhost": vhost_expr,
                },
                "ansible.builtin.assert": {
                    "that": [
                        "(hostvars[inventory_hostname].keys() "
                        "| select('match', '^_nginx_') "
                        "| list | length) == 0",
                        "'server_name gcm.example.com;' in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                        "'/vault' not in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                        "'location ^~ /v1/ {' in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                        "'proxy_buffering off;' in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                    ],
                },
            },
        ]
        nginx_defaults = load_yaml(NGINX_DEFAULTS_PATH)
        assert isinstance(nginx_defaults, dict)
        base_vars: dict[str, object] = dict(nginx_defaults)
        base_vars.update(
            {
                "_nginx_tls_ready": True,
                "vaultwarden_domain": "https://vault.example.com:8443/vault",
                "vaultwarden_origin_domain": "origin.example.com",
                "vaultwarden_subpath": "/vault",
                "vaultwarden_certbot_enabled": False,
                "gcm_control_domain": "https://gcm.example.com",
                "gcm_control_origin_domain": "gcm.example.com",
                "gcm_control_certbot_enabled": False,
            }
        )
        cases = (
            ProbeCase("valid_sequential_services", {}, expect_pass=True),
            ProbeCase(
                "explicit_null_trusted_proxies_rejected",
                {"vaultwarden_trusted_proxies": None},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_trusted_proxies",),
            ),
            ProbeCase(
                "invalid_override_webroot_rejected",
                {"gcm_control_certbot_webroot": "/var/lib/../etc"},
                expect_pass=False,
                expected_errors=("Invalid gcm_control_certbot_webroot",),
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=tasks,
            base_vars=base_vars,
            cases=cases,
        )

    def test_vhost_skip_validation_guard(self) -> None:
        defaults = load_yaml(NGINX_DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        self.assertIs(defaults["nginx_skip_validation"], False)

        vhost_tasks = load_yaml(NGINX_ROLE_DIR / "tasks" / "vhost.yml")
        assert isinstance(vhost_tasks, list)
        validate_include = vhost_tasks[0]
        self.assertEqual(
            validate_include.get("ansible.builtin.include_tasks"),
            "validate_vhost.yml",
        )
        self.assertEqual(
            validate_include.get("when"),
            "not (nginx_skip_validation | default(false) | bool)",
        )

        # Live Ansible probe: direct callers validate by default; setting
        # nginx_skip_validation: true skips validate_vhost.yml.
        probe_task = _clone(validate_include)
        probe_task["ansible.builtin.include_tasks"] = str(
            NGINX_ROLE_DIR / "tasks" / "validate_vhost.yml"
        )
        base_vars = load_nginx_vhost_base_vars(
            {
                "nginx_vhost_name": "demo",
                "nginx_cert_domain": "origin.example.com",
                "nginx_server_names": ["origin.example.com"],
                "nginx_upstream": "http://127.0.0.1:8000",
                "nginx_client_max_body_size": "invalid-size",
            }
        )
        cases = (
            ProbeCase(
                "direct_caller_validates_by_default",
                {},
                expect_pass=False,
                expected_errors=("Invalid nginx_client_max_body_size",),
            ),
            ProbeCase(
                "skip_validation_guard_skips_validate_vhost",
                {"nginx_skip_validation": True},
                expect_pass=True,
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=[probe_task],
            base_vars=base_vars,
            cases=cases,
        )

    def test_service_vhost_preflight_single_pass_filter_counts(self) -> None:
        self.assertIsNotNone(shutil.which("ansible-playbook"))
        nginx_defaults = load_yaml(NGINX_DEFAULTS_PATH)
        assert isinstance(nginx_defaults, dict)

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            counts_path = tmp / "filter_counts.log"
            plugin_dir = tmp / "filter_plugins"
            plugin_dir.mkdir()
            (plugin_dir / "pm_filters.py").write_text(
                (
                    "import os, sys\n"
                    f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"
                    "from filter_plugins import pm_filters as _real\n"
                    f"_LOG = {str(counts_path)!r}\n"
                    "def _record(name):\n"
                    "    with open(_LOG, 'a', encoding='utf-8') as fh:\n"
                    "        fh.write(name + '\\n')\n"
                    "_orig_build = _real.build_nginx_vhost_vars\n"
                    "_orig_norm = _real.normalize_nginx_vhost\n"
                    "def _counted_build(*args, **kwargs):\n"
                    "    _record('pm_build_nginx_vhost_vars')\n"
                    "    return _orig_build(*args, **kwargs)\n"
                    "def _counted_norm(*args, **kwargs):\n"
                    "    _record('pm_normalize_nginx_vhost')\n"
                    "    return _orig_norm(*args, **kwargs)\n"
                    "_real.build_nginx_vhost_vars = _counted_build\n"
                    "_real.normalize_nginx_vhost = _counted_norm\n"
                    "class FilterModule:\n"
                    "    def filters(self):\n"
                    "        f = _real.FilterModule().filters()\n"
                    "        f['pm_build_nginx_vhost_vars'] = _counted_build\n"
                    "        f['pm_normalize_nginx_vhost'] = _counted_norm\n"
                    "        return f\n"
                ),
                encoding="utf-8",
            )
            play_vars: dict[str, object] = dict(nginx_defaults)
            play_vars.update(
                {
                    "vaultwarden_domain": "https://vault.example.com",
                    "vaultwarden_origin_domain": "origin.example.com",
                    "vaultwarden_certbot_enabled": False,
                }
            )
            pb = tmp / "preflight_counts.yml"
            pb.write_text(
                yaml.safe_dump(
                    [
                        {
                            "name": "Count filters during service_vhost",
                            "hosts": "localhost",
                            "connection": "local",
                            "gather_facts": False,
                            "vars": play_vars,
                            "tasks": [
                                {
                                    "name": "Preflight vaultwarden vhost",
                                    "ansible.builtin.include_role": {
                                        "name": "nginx",
                                        "tasks_from": "service_vhost.yml",
                                    },
                                    "vars": {
                                        "nginx_service_vhost": {
                                            "prefix": "vaultwarden",
                                            "vhost_name": "vaultwarden",
                                            "upstream": (
                                                "http://127.0.0.1:8000"
                                            ),
                                        },
                                        "nginx_service_validate_only": True,
                                    },
                                }
                            ],
                        }
                    ],
                    sort_keys=False,
                ),
                encoding="utf-8",
            )
            env = dict(os.environ)
            env["ANSIBLE_FILTER_PLUGINS"] = str(plugin_dir)
            env["ANSIBLE_TEST_PLUGINS"] = str(TEST_PLUGINS_DIR)
            env["ANSIBLE_ROLES_PATH"] = str(ROLES_DIR)
            res = subprocess.run(
                ["ansible-playbook", "--inventory=localhost,", str(pb)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            self.assertEqual(
                res.returncode,
                0,
                msg=f"stdout={res.stdout}\nstderr={res.stderr}",
            )
            calls = (
                counts_path.read_text(encoding="utf-8").splitlines()
                if counts_path.exists()
                else []
            )
            build_calls = calls.count("pm_build_nginx_vhost_vars")
            norm_calls = calls.count("pm_normalize_nginx_vhost")
            self.assertGreaterEqual(build_calls, 1, msg=f"calls={calls}")
            self.assertLessEqual(build_calls, 2, msg=f"calls={calls}")
            self.assertGreaterEqual(norm_calls, 1, msg=f"calls={calls}")
            self.assertLessEqual(norm_calls, 2, msg=f"calls={calls}")


if __name__ == "__main__":
    unittest.main()
