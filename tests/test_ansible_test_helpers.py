#!/usr/bin/env python3
"""Unit tests for shared helpers in tests/ansible_test_helpers.py."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tests.ansible_test_helpers import (
    NGINX_DEFAULTS_PATH,
    REPO_ROOT,
    extract_strings,
    load_nginx_vhost_base_vars,
    load_yaml,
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
        for key in raw_defaults:
            self.assertIn(key, base_vars)
        self.assertIs(base_vars["nginx_certbot_enabled"], False)
        self.assertEqual(base_vars["nginx_certbot_email"], "")
        self.assertEqual(base_vars["nginx_vhost_name"], "demo")
        self.assertEqual(base_vars["nginx_client_max_body_size"], "64k")


if __name__ == "__main__":
    unittest.main()
