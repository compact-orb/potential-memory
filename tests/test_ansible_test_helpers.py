#!/usr/bin/env python3
"""Unit tests for shared helpers in tests/ansible_test_helpers.py."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tests.ansible_test_helpers import (
    NGINX_DEFAULTS_PATH,
    REPO_ROOT,
    assert_handler_boot_guarded,
    assert_owner_group_mode,
    extract_strings,
    find_task_by_dest,
    find_task_by_name,
    find_tasks_by_dest,
    load_nginx_vhost_base_vars,
    load_yaml,
    load_yaml_list,
    make_mcp_auth_proxy_probe_cases,
    make_nginx_preflight_probe_cases,
    normalize_when,
    parse_unit_sections,
    walk_tasks,
)

ROLES_DIR = REPO_ROOT / "roles"


class TestParseUnitSections(unittest.TestCase):
    """Tests for systemd unit parsing with backslash line continuations."""

    def test_joins_continuations_with_equals_and_syscall_filter(self) -> None:
        unit_text = (
            "# Comment line\n"
            "; Another comment\n"
            "[Unit]\n"
            "Description=Demo service\n"
            "\n"
            "[Service]\n"
            "ExecCondition=/usr/local/bin/check.sh \\\n"
            "    --directory=/var/lib/demo \\\n"
            "    --url=https://example.com/repo.git\n"
            "ExecStart=/usr/bin/flock /run/demo.lock \\\n"
            "    /usr/local/sbin/run-demo \\\n"
            "    --key-file=/etc/demo/key.asc\n"
            "SystemCallFilter=@system-service\n"
            "SystemCallFilter=~@clock @mount \\\n"
            "    @raw-io @reboot @swap\n"
            "Type=oneshot\n"
        )
        with tempfile.TemporaryDirectory() as tmp_str:
            unit_path = Path(tmp_str) / "demo.service"
            unit_path.write_text(unit_text, encoding="utf-8")
            sections = parse_unit_sections(unit_path)

        self.assertEqual(list(sections.keys()), ["Unit", "Service"])
        self.assertEqual(
            sections["Unit"],
            [("Description", "Demo service")],
        )

        service_entries = sections["Service"]
        keys = [k for k, _ in service_entries]
        self.assertEqual(
            keys,
            [
                "ExecCondition",
                "ExecStart",
                "SystemCallFilter",
                "SystemCallFilter",
                "Type",
            ],
        )

        by_key: dict[str, list[str]] = {}
        for key, val in service_entries:
            by_key.setdefault(key, []).append(" ".join(val.split()))

        self.assertEqual(
            by_key["ExecCondition"],
            [
                "/usr/local/bin/check.sh "
                "--directory=/var/lib/demo "
                "--url=https://example.com/repo.git"
            ],
        )
        self.assertEqual(
            by_key["ExecStart"],
            [
                "/usr/bin/flock /run/demo.lock "
                "/usr/local/sbin/run-demo "
                "--key-file=/etc/demo/key.asc"
            ],
        )
        self.assertEqual(
            by_key["SystemCallFilter"],
            [
                "@system-service",
                "~@clock @mount @raw-io @reboot @swap",
            ],
        )

    def test_parses_all_static_role_units_without_truncation(self) -> None:
        unit_paths = sorted(
            path
            for suffix in ("*.service", "*.timer", "*.path", "*.socket")
            for path in ROLES_DIR.rglob(suffix)
        )
        self.assertGreaterEqual(len(unit_paths), 8)

        for unit_path in unit_paths:
            with self.subTest(unit=str(unit_path.relative_to(REPO_ROOT))):
                sections = parse_unit_sections(unit_path)
                self.assertTrue(sections)
                for entries in sections.values():
                    for key, val in entries:
                        self.assertFalse(
                            key.startswith(("-", "@")),
                            msg=f"Bogus continuation key {key!r}",
                        )
                        self.assertFalse(
                            val.endswith("\\"),
                            msg=f"Truncated continuation for {key!r}",
                        )

        pull_unit = (
            ROLES_DIR / "ansible_pull" / "files" / "ansible-pull.service"
        )
        pull_service = dict(parse_unit_sections(pull_unit)["Service"])
        self.assertIn(
            "--directory=/var/lib/ansible/potential-memory",
            pull_service["ExecCondition"],
        )
        self.assertIn(
            "--url=https://github.com/compact-orb/potential-memory.git",
            pull_service["ExecStart"],
        )

        boot_unit = (
            ROLES_DIR / "bootloader" / "files" / "update-bootloader.service"
        )
        boot_filters = [
            " ".join(val.split())
            for key, val in parse_unit_sections(boot_unit)["Service"]
            if key == "SystemCallFilter"
        ]
        self.assertEqual(len(boot_filters), 2)
        self.assertIn("@raw-io @reboot @resources @swap", boot_filters[1])


class TestWalkTasksAndNormalization(unittest.TestCase):
    """Tests for walk_tasks, normalize_when, and extract_strings."""

    def test_walk_tasks_inherits_when_across_block_rescue_always(
        self,
    ) -> None:
        tasks = [
            "ignored-scalar",
            {
                "name": "Top task",
                "when": "top_cond",
            },
            {
                "name": "Outer block",
                "when": ["outer_a", "outer_b"],
                "block": [
                    {
                        "name": "Block task",
                        "when": "inner_block",
                    },
                    {
                        "name": "Nested block",
                        "when": False,
                        "block": [{"name": "Deep task"}],
                    },
                ],
                "rescue": [
                    {
                        "name": "Rescue task",
                        "when": "rescue_cond",
                    }
                ],
                "always": [
                    {
                        "name": "Always task",
                    }
                ],
            },
        ]

        visited = [
            (task["name"], when_clauses)
            for task, when_clauses in walk_tasks(tasks)
        ]
        self.assertEqual(
            visited,
            [
                ("Top task", ("top_cond",)),
                ("Outer block", ("outer_a", "outer_b")),
                ("Block task", ("outer_a", "outer_b", "inner_block")),
                ("Nested block", ("outer_a", "outer_b", "False")),
                ("Deep task", ("outer_a", "outer_b", "False")),
                ("Rescue task", ("outer_a", "outer_b", "rescue_cond")),
                ("Always task", ("outer_a", "outer_b")),
            ],
        )

    def test_walk_tasks_handles_non_list_and_string_helpers(self) -> None:
        self.assertEqual(list(walk_tasks(None)), [])
        self.assertEqual(list(walk_tasks({"not": "a list"})), [])
        self.assertEqual(normalize_when(None), [])
        self.assertEqual(normalize_when("a"), ["a"])
        self.assertEqual(normalize_when(["a", None, True]), ["a", "True"])
        self.assertEqual(extract_strings("notify-one"), ["notify-one"])
        self.assertEqual(extract_strings(["a", 1, "b"]), ["a", "b"])
        self.assertEqual(extract_strings(None), [])


class TestLoadNginxVhostBaseVars(unittest.TestCase):
    """Tests for load_nginx_vhost_base_vars helper."""

    def test_loads_role_defaults_with_probe_safe_overrides(self) -> None:
        raw_defaults = load_yaml(NGINX_DEFAULTS_PATH)
        assert isinstance(raw_defaults, dict)

        base_vars = load_nginx_vhost_base_vars(
            {
                "nginx_vhost_name": "demo",
                "nginx_client_max_body_size": "64k",
            }
        )
        vhost = base_vars["nginx_vhost"]
        assert isinstance(vhost, dict)
        for key in raw_defaults:
            self.assertTrue(
                key in vhost or key in base_vars,
                msg=f"Missing default key {key!r}",
            )
        self.assertIs(vhost["nginx_certbot_enabled"], False)
        self.assertEqual(vhost["nginx_certbot_email"], "")
        self.assertEqual(vhost["nginx_vhost_name"], "demo")
        self.assertEqual(vhost["nginx_client_max_body_size"], "64k")
        self.assertNotIn("nginx_vhost_name", base_vars)
        self.assertIs(base_vars["nginx_skip_validation"], False)

    def test_make_nginx_preflight_probe_cases_uses_prefix(self) -> None:
        cases = make_nginx_preflight_probe_cases("demo_svc")
        self.assertEqual(len(cases), 6)
        by_name = {case.name: case for case in cases}
        self.assertEqual(
            set(by_name),
            {
                "leading_dash_origin_rejected",
                "empty_certbot_email_rejected",
                "bad_certbot_webroot_rejected_before_mutation",
                "bad_client_max_body_size_rejected_before_mutation",
                "bad_trusted_proxies_rejected_before_mutation",
                "bad_real_ip_header_rejected_before_mutation",
            },
        )
        for case in cases:
            self.assertFalse(case.expect_pass)
            self.assertTrue(
                all("demo_svc_" in err for err in case.expected_errors)
            )
            self.assertTrue(
                all(key.startswith("demo_svc_") for key in case.overrides)
            )
        email_case = by_name["empty_certbot_email_rejected"]
        self.assertIs(email_case.overrides["demo_svc_certbot_enabled"], True)
        self.assertEqual(email_case.overrides["demo_svc_certbot_email"], "")

    def test_make_mcp_auth_proxy_probe_cases_uses_prefix_and_port(
        self,
    ) -> None:
        cases = make_mcp_auth_proxy_probe_cases("demo_mcp", http_port=8123)
        self.assertEqual(len(cases), 16)
        by_name = {case.name: case for case in cases}
        passing = [case for case in cases if case.expect_pass]
        failing = [case for case in cases if not case.expect_pass]
        self.assertEqual(len(passing), 4)
        self.assertEqual(len(failing), 12)
        for case in cases:
            self.assertTrue(
                all(key.startswith("demo_mcp_") for key in case.overrides)
            )
        for case in failing:
            self.assertTrue(case.expected_errors)
            self.assertTrue(
                any("demo_mcp_" in err for err in case.expected_errors)
            )
        self.assertEqual(
            by_name["port_collision_rejected"].overrides,
            {"demo_mcp_auth_proxy_port": 8123},
        )


class TestRoleInspectionHelpers(unittest.TestCase):
    """Tests for role task/handler inspection helpers."""

    def test_load_yaml_list_validates_structure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            good = Path(tmp_str) / "good.yml"
            good.write_text("- name: Demo\n", encoding="utf-8")
            self.assertEqual(load_yaml_list(good), [{"name": "Demo"}])

            bad_map = Path(tmp_str) / "map.yml"
            bad_map.write_text("key: value\n", encoding="utf-8")
            with self.assertRaises(TypeError):
                load_yaml_list(bad_map)

            bad_item = Path(tmp_str) / "scalar.yml"
            bad_item.write_text("- just-a-string\n", encoding="utf-8")
            with self.assertRaises(TypeError):
                load_yaml_list(bad_item)

    def test_find_task_by_name_handles_nested_missing_and_duplicate(
        self,
    ) -> None:
        tasks = [
            {"name": "Top"},
            {
                "name": "Block",
                "block": [{"name": "Nested"}, {"name": "Dup"}],
                "rescue": [{"name": "Dup"}],
            },
        ]
        self.assertEqual(find_task_by_name(tasks, "Nested")["name"], "Nested")
        with self.assertRaises(AssertionError):
            find_task_by_name(tasks, "Missing")
        with self.assertRaises(AssertionError):
            find_task_by_name(tasks, "Dup")

    def test_find_task_by_dest_supports_dest_path_and_module_filter(
        self,
    ) -> None:
        tasks = [
            {
                "name": "Stat target",
                "ansible.builtin.stat": {"path": "/etc/cron.daily"},
            },
            {
                "name": "Chmod target",
                "ansible.builtin.file": {
                    "path": "/etc/cron.daily",
                    "mode": "0700",
                },
            },
            {
                "name": "Copy config",
                "ansible.builtin.copy": {
                    "src": "demo.conf",
                    "dest": "/etc/demo.conf",
                },
            },
        ]
        all_cron = find_tasks_by_dest(tasks, "/etc/cron.daily")
        self.assertEqual(len(all_cron), 2)
        with self.assertRaises(AssertionError):
            find_task_by_dest(tasks, "/etc/cron.daily")

        chmod_task = find_task_by_dest(
            tasks, "/etc/cron.daily", module="ansible.builtin.file"
        )
        self.assertEqual(chmod_task["name"], "Chmod target")

        copy_task = find_task_by_dest(tasks, "/etc/demo.conf")
        self.assertEqual(copy_task["name"], "Copy config")

        with self.assertRaises(AssertionError):
            find_task_by_dest(tasks, "/etc/nonexistent")

    def test_assert_owner_group_mode(self) -> None:
        cfg = {"owner": "root", "group": "root", "mode": "0644"}
        assert_owner_group_mode(self, cfg, mode="0644")
        with self.assertRaises(AssertionError):
            assert_owner_group_mode(self, cfg, mode="0600")
        with self.assertRaises(AssertionError):
            assert_owner_group_mode(self, cfg, mode="0644", owner="nobody")

    def test_assert_handler_boot_guarded(self) -> None:
        guarded = {
            "name": "Reload demo",
            "when": ["systemd_is_booted", "not skip_reload"],
        }
        clauses = assert_handler_boot_guarded(self, guarded)
        self.assertEqual(clauses, ["systemd_is_booted", "not skip_reload"])

        unguarded = {"name": "Unguarded demo", "when": "other_flag"}
        with self.assertRaises(AssertionError):
            assert_handler_boot_guarded(self, unguarded)

        no_when = {"name": "Always demo"}
        with self.assertRaises(AssertionError):
            assert_handler_boot_guarded(self, no_when)


if __name__ == "__main__":
    unittest.main()
