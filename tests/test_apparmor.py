#!/usr/bin/env python3
"""Offline unit tests for roles/apparmor."""

from __future__ import annotations

from pathlib import PurePosixPath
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
        dirs_loop = dirs_task.get("loop")
        self.assertIsInstance(dirs_loop, list)
        assert isinstance(dirs_loop, list)
        self.assertGreaterEqual(len(dirs_loop), 1)
        self.assertEqual(len(dirs_loop), len(set(dirs_loop)))
        created_dirs: list[PurePosixPath] = []
        for entry in dirs_loop:
            self.assertIsInstance(entry, str)
            assert isinstance(entry, str)
            p = PurePosixPath(entry)
            self.assertTrue(p.is_absolute(), msg=f"Not absolute: {entry!r}")
            self.assertNotIn("..", p.parts)
            self.assertTrue(
                entry == "/etc/apparmor"
                or entry.startswith(("/etc/apparmor/", "/etc/apparmor.d/")),
                msg=f"Unexpected AppArmor config dir: {entry!r}",
            )
            created_dirs.append(p)

        dirs_idx = self.tasks.index(dirs_task)
        copy_tasks = [
            task
            for task in self.tasks
            if isinstance(task.get("ansible.builtin.copy"), dict)
        ]
        self.assertGreaterEqual(len(copy_tasks), 1)
        for task in copy_tasks:
            self.assertGreater(self.tasks.index(task), dirs_idx)
            cfg = task["ansible.builtin.copy"]
            assert isinstance(cfg, dict)
            with self.subTest(src=cfg.get("src"), dest=cfg.get("dest")):
                assert_owner_group_mode(self, cfg, mode="0644")
                src = cfg.get("src")
                dest = cfg.get("dest")
                self.assertIsInstance(src, str)
                self.assertIsInstance(dest, str)
                assert isinstance(src, str)
                assert isinstance(dest, str)
                target_dir = (
                    PurePosixPath(dest.rstrip("/"))
                    if dest.endswith("/")
                    else PurePosixPath(dest).parent
                )
                self.assertTrue(
                    any(
                        d == target_dir or target_dir in d.parents
                        for d in created_dirs
                    ),
                    msg=(
                        f"Copy dest {dest!r} parent {target_dir} not covered "
                        f"by config dir loop {dirs_loop!r}"
                    ),
                )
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
        stale_loop = stale_local.get("loop")
        self.assertIsInstance(stale_loop, list)
        assert isinstance(stale_loop, list)
        self.assertGreaterEqual(len(stale_loop), 1)
        self.assertEqual(len(stale_loop), len(set(stale_loop)))
        active_locals = {p.name for p in (FILES_DIR / "local").iterdir()}
        for item in stale_loop:
            self.assertIsInstance(item, str)
            assert isinstance(item, str)
            self.assertTrue(item and "/" not in item and ".." not in item)
            self.assertEqual(item, item.strip())
            self.assertNotIn(
                item,
                active_locals,
                msg=f"Stale removal {item!r} collides with active local file",
            )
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
