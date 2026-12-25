#!/usr/bin/env python3
"""Offline unit tests for roles/apparmor."""

from __future__ import annotations

import unittest

from tests.ansible_test_helpers import (
    REPO_ROOT,
    assert_handler_boot_guarded,
    assert_owner_group_mode,
    extract_strings,
    find_task_by_dest,
    find_task_by_name,
    load_yaml_list,
    make_jinja_env,
    normalize_when,
)

ROLE_DIR = REPO_ROOT / "roles" / "apparmor"
TASKS_PATH = ROLE_DIR / "tasks" / "main.yml"
HANDLERS_PATH = ROLE_DIR / "handlers" / "main.yml"
FILES_DIR = ROLE_DIR / "files"

EXPECTED_CONFIG_DIRS = [
    "/etc/apparmor",
    "/etc/apparmor/flags.d",
    "/etc/apparmor.d/local",
    "/etc/apparmor.d/abstractions/authentication.d",
    "/etc/apparmor.d/tunables/alias.d",
    "/etc/apparmor.d/tunables/path/core.d",
]


class TestAppArmorRole(unittest.TestCase):
    """Tests for roles/apparmor tasks, handlers, and static files."""

    def setUp(self) -> None:
        self.tasks = load_yaml_list(TASKS_PATH)
        self.handlers = load_yaml_list(HANDLERS_PATH)

    def test_directory_copy_and_stale_override_contracts(self) -> None:
        cache_task = find_task_by_dest(
            self.tasks, "/var/cache/apparmor", module="ansible.builtin.file"
        )
        cache_cfg = cache_task["ansible.builtin.file"]
        assert isinstance(cache_cfg, dict)
        self.assertEqual(cache_cfg.get("state"), "directory")
        assert_owner_group_mode(self, cache_cfg, mode="0700")

        dirs_task = find_task_by_name(
            self.tasks, "Create AppArmor configuration directories"
        )
        dirs_cfg = dirs_task["ansible.builtin.file"]
        assert isinstance(dirs_cfg, dict)
        self.assertEqual(dirs_cfg.get("state"), "directory")
        assert_owner_group_mode(self, dirs_cfg, mode="0755")
        self.assertEqual(dirs_task.get("loop"), EXPECTED_CONFIG_DIRS)

        copy_tasks = [
            task
            for task in self.tasks
            if isinstance(task.get("ansible.builtin.copy"), dict)
        ]
        self.assertGreaterEqual(len(copy_tasks), 8)
        for task in copy_tasks:
            cfg = task["ansible.builtin.copy"]
            assert isinstance(cfg, dict)
            with self.subTest(src=cfg.get("src"), dest=cfg.get("dest")):
                assert_owner_group_mode(self, cfg, mode="0644")
                src = cfg.get("src")
                self.assertIsInstance(src, str)
                assert isinstance(src, str)
                src_path = FILES_DIR / src
                if src.endswith("/"):
                    self.assertTrue(
                        src_path.is_dir(),
                        msg=f"Missing source directory {src_path}",
                    )
                    self.assertTrue(
                        any(src_path.iterdir()),
                        msg=f"Empty source directory {src_path}",
                    )
                else:
                    self.assertTrue(
                        src_path.is_file(),
                        msg=f"Missing source file {src_path}",
                    )

        stale_flag = find_task_by_dest(
            self.tasks,
            "/etc/apparmor/flags.d/10-debian.conf",
            module="ansible.builtin.file",
        )
        stale_flag_cfg = stale_flag["ansible.builtin.file"]
        assert isinstance(stale_flag_cfg, dict)
        self.assertEqual(stale_flag_cfg.get("state"), "absent")

        stale_local = find_task_by_name(
            self.tasks, "Remove old local AppArmor profile overrides"
        )
        stale_local_cfg = stale_local["ansible.builtin.file"]
        assert isinstance(stale_local_cfg, dict)
        self.assertEqual(
            stale_local_cfg.get("path"), "/etc/apparmor.d/local/{{ item }}"
        )
        self.assertEqual(stale_local_cfg.get("state"), "absent")
        self.assertEqual(stale_local.get("loop"), ["aa-install", "aa-mode"])
        self.assertEqual(
            extract_strings(stale_local.get("notify")),
            ["Reload AppArmor profiles"],
        )

    def test_aa_install_changed_when_expression(self) -> None:
        task = find_task_by_name(self.tasks, "Install apparmor.d profiles")
        cmd_cfg = task["ansible.builtin.command"]
        assert isinstance(cmd_cfg, dict)
        self.assertEqual(cmd_cfg.get("cmd"), "aa-install --install --no-reload")
        self.assertEqual(task.get("environment"), {"DISTRIBUTION": "arch"})
        self.assertEqual(task.get("register"), "_apparmor_install")
        self.assertEqual(
            extract_strings(task.get("notify")),
            ["Reload AppArmor profiles"],
        )

        expr_src = task["changed_when"]
        assert isinstance(expr_src, str)
        env = make_jinja_env(ROLE_DIR)
        expr = env.compile_expression(expr_src)

        samples = (
            ("noop", "0 added, 0 updated, 140 unchanged\n", False),
            ("added", "2 added, 0 updated, 138 unchanged\n", True),
            ("updated", "0 added, 1 updated, 139 unchanged\n", True),
            (
                "removed",
                "0 added, 0 updated, 140 unchanged\n Removed  old-profile\n",
                True,
            ),
            ("empty", "", True),
        )
        for label, stdout, expected in samples:
            with self.subTest(case=label):
                result = bool(expr(_apparmor_install={"stdout": stdout}))
                self.assertIs(result, expected)

    def test_reload_handler_and_service_boot_guards(self) -> None:
        auditd = find_task_by_name(
            self.tasks, "Enable and start auditd.service"
        )
        auditd_cfg = auditd["ansible.builtin.systemd_service"]
        assert isinstance(auditd_cfg, dict)
        self.assertEqual(auditd_cfg.get("name"), "auditd.service")
        self.assertIs(auditd_cfg.get("enabled"), True)
        self.assertEqual(
            auditd_cfg.get("state"),
            "{{ 'started' if systemd_is_booted else omit }}",
        )

        enable_aa = find_task_by_name(self.tasks, "Enable apparmor.service")
        enable_aa_cfg = enable_aa["ansible.builtin.systemd_service"]
        assert isinstance(enable_aa_cfg, dict)
        self.assertEqual(enable_aa_cfg.get("name"), "apparmor.service")
        self.assertIs(enable_aa_cfg.get("enabled"), True)

        start_aa = find_task_by_name(self.tasks, "Start apparmor.service")
        start_aa_cfg = start_aa["ansible.builtin.systemd_service"]
        assert isinstance(start_aa_cfg, dict)
        self.assertEqual(start_aa_cfg.get("name"), "apparmor.service")
        self.assertEqual(start_aa_cfg.get("state"), "started")
        self.assertEqual(
            normalize_when(start_aa.get("when")), ["systemd_is_booted"]
        )
        self.assertEqual(start_aa.get("register"), "_apparmor_service_start")

        handler = find_task_by_name(self.handlers, "Reload AppArmor profiles")
        cmd_cfg = handler["ansible.builtin.command"]
        assert isinstance(cmd_cfg, dict)
        self.assertEqual(
            cmd_cfg.get("cmd"), "/usr/share/apparmor/apparmor_load.sh"
        )
        self.assertIs(handler.get("changed_when"), True)

        clauses = assert_handler_boot_guarded(self, handler)
        self.assertEqual(len(clauses), 2)
        env = make_jinja_env(ROLE_DIR)
        skip_expr = env.compile_expression(clauses[1])

        self.assertIs(bool(skip_expr()), True)
        self.assertIs(
            bool(skip_expr(_apparmor_service_start={"changed": False})), True
        )
        self.assertIs(
            bool(skip_expr(_apparmor_service_start={"changed": True})), False
        )

    def test_static_config_directives(self) -> None:
        parser_lines = (
            (FILES_DIR / "parser.conf").read_text(encoding="utf-8").splitlines()
        )
        self.assertIn("Optimize=compress-fast", parser_lines)
        self.assertIn("write-cache", parser_lines)

        modes_lines = (
            (FILES_DIR / "modes").read_text(encoding="utf-8").splitlines()
        )
        self.assertIn("default complain", modes_lines)


if __name__ == "__main__":
    unittest.main()
