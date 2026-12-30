#!/usr/bin/env python3
"""Shared table-driven tests for drop-in roles and role test coverage."""

from __future__ import annotations

import unittest
from dataclasses import dataclass

from tests.ansible_test_helpers import (
    REPO_ROOT,
    assert_handler_boot_guarded,
    assert_owner_group_mode,
    extract_strings,
    find_task_by_dest,
    find_task_by_name,
    load_yaml_list,
)

ROLES_DIR = REPO_ROOT / "roles"
TESTS_DIR = REPO_ROOT / "tests"


@dataclass(frozen=True)
class DropinHandlerSpec:
    """Expected role-local systemd handler contract for a drop-in role."""

    name: str
    service: str
    state: str


@dataclass(frozen=True)
class DropinRoleSpec:
    """Declarative contract for a simple directory + config drop-in role."""

    role: str
    directory: str
    src: str
    dest: str
    expected_lines: tuple[str, ...]
    notify: tuple[str, ...]
    handler: DropinHandlerSpec | None = None


DROPIN_ROLE_SPECS: tuple[DropinRoleSpec, ...] = (
    DropinRoleSpec(
        role="logind",
        directory="/etc/systemd/logind.conf.d",
        src="disable-lid-suspend.conf",
        dest="/etc/systemd/logind.conf.d/disable-lid-suspend.conf",
        expected_lines=(
            "[Login]",
            "HandleLidSwitch=ignore",
            "HandleLidSwitchExternalPower=ignore",
            "HandleLidSwitchDocked=ignore",
        ),
        notify=("Reload systemd-logind",),
        handler=DropinHandlerSpec(
            name="Reload systemd-logind",
            service="systemd-logind.service",
            state="reloaded",
        ),
    ),
    DropinRoleSpec(
        role="ntsync",
        directory="/etc/modules-load.d",
        src="ntsync.conf",
        dest="/etc/modules-load.d/ntsync.conf",
        expected_lines=("ntsync",),
        notify=("Restart systemd-modules-load",),
        handler=DropinHandlerSpec(
            name="Restart systemd-modules-load",
            service="systemd-modules-load.service",
            state="restarted",
        ),
    ),
    DropinRoleSpec(
        role="sunshine",
        directory="/etc/systemd/user/app-dev.lizardbyte.app.Sunshine.service.d",
        src="10-boot.conf",
        dest=(
            "/etc/systemd/user/"
            "app-dev.lizardbyte.app.Sunshine.service.d/10-boot.conf"
        ),
        expected_lines=(
            "[Install]",
            "WantedBy=",
            "WantedBy=default.target",
        ),
        notify=(),
        handler=None,
    ),
    DropinRoleSpec(
        role="zram",
        directory="/etc/systemd/zram-generator.conf.d",
        src="zram.conf",
        dest="/etc/systemd/zram-generator.conf.d/zram.conf",
        expected_lines=(
            "[zram0]",
            "compression-algorithm = lz4",
            "zram-size = ram / 2",
        ),
        notify=("Reload systemd manager",),
        handler=None,
    ),
)

# Every role directory under roles/ must map to at least one test module here.
ROLE_TEST_MODULES: dict[str, tuple[str, ...]] = {
    "ansible_pull": (
        "test_ansible_pull_check.py",
        "test_verified_ansible_pull.py",
    ),
    "apparmor": ("test_apparmor.py",),
    "bootloader": ("test_update_bootloader.py",),
    "laughing_octo_spork": ("test_laughing_octo_spork.py",),
    "gcm_control": ("test_gcm_control.py",),
    "logind": ("test_system_dropin_roles.py",),
    "mail_mcp": ("test_mail_mcp.py",),
    "mcp_auth_proxy": ("test_laughing_octo_spork.py", "test_mail_mcp.py"),
    "network": ("test_network.py",),
    "nginx": (
        "test_nginx_edge.py",
        "test_nginx_edge_concurrency.py",
        "test_nginx_vhost.py",
        "test_nginx_vhost_simulation.py",
    ),
    "ntsync": ("test_system_dropin_roles.py",),
    "portage": ("test_portage.py",),
    "security": ("test_security.py",),
    "sunshine": ("test_system_dropin_roles.py",),
    "vaultwarden": ("test_vaultwarden.py",),
    "zram": ("test_system_dropin_roles.py",),
}


class TestSystemDropinRoles(unittest.TestCase):
    """Table-driven contract tests for logind, ntsync, sunshine, and zram."""

    def test_dropin_roles_meet_contract(self) -> None:
        for spec in DROPIN_ROLE_SPECS:
            with self.subTest(role=spec.role):
                role_dir = ROLES_DIR / spec.role
                tasks = load_yaml_list(role_dir / "tasks" / "main.yml")

                dir_task = find_task_by_dest(
                    tasks, spec.directory, module="ansible.builtin.file"
                )
                dir_cfg = dir_task["ansible.builtin.file"]
                assert isinstance(dir_cfg, dict)
                self.assertEqual(dir_cfg.get("state"), "directory")
                assert_owner_group_mode(self, dir_cfg, mode="0755")

                copy_task = find_task_by_dest(
                    tasks, spec.dest, module="ansible.builtin.copy"
                )
                copy_cfg = copy_task["ansible.builtin.copy"]
                assert isinstance(copy_cfg, dict)
                self.assertEqual(copy_cfg.get("src"), spec.src)
                assert_owner_group_mode(self, copy_cfg, mode="0644")
                self.assertEqual(
                    tuple(extract_strings(copy_task.get("notify"))),
                    spec.notify,
                )

                src_path = role_dir / "files" / spec.src
                self.assertTrue(src_path.is_file())
                lines = src_path.read_text(encoding="utf-8").splitlines()
                for expected_line in spec.expected_lines:
                    self.assertIn(expected_line, lines)

                handlers_path = role_dir / "handlers" / "main.yml"
                if spec.handler is None:
                    self.assertFalse(handlers_path.exists())
                else:
                    self.assertTrue(handlers_path.is_file())
                    handlers = load_yaml_list(handlers_path)
                    handler = find_task_by_name(handlers, spec.handler.name)
                    svc_cfg = handler["ansible.builtin.systemd_service"]
                    assert isinstance(svc_cfg, dict)
                    self.assertEqual(svc_cfg.get("name"), spec.handler.service)
                    self.assertEqual(svc_cfg.get("state"), spec.handler.state)
                    assert_handler_boot_guarded(self, handler)


class TestRoleCoverageGuard(unittest.TestCase):
    """Repository-wide guard ensuring every role has a registered test."""

    def test_every_role_has_registered_test_module(self) -> None:
        actual_roles = {
            path.name for path in ROLES_DIR.iterdir() if path.is_dir()
        }
        registered_roles = set(ROLE_TEST_MODULES)
        self.assertEqual(
            registered_roles,
            actual_roles,
            msg=(
                "ROLE_TEST_MODULES in tests/test_system_dropin_roles.py is "
                "out of sync with roles/. "
                f"Missing: {sorted(actual_roles - registered_roles)}, "
                f"Stale: {sorted(registered_roles - actual_roles)}"
            ),
        )
        for role_name, test_files in ROLE_TEST_MODULES.items():
            self.assertTrue(test_files, msg=f"No tests listed for {role_name}")
            for filename in test_files:
                test_path = TESTS_DIR / filename
                self.assertTrue(
                    test_path.is_file(),
                    msg=(
                        f"Mapped test {filename} for {role_name} "
                        "does not exist"
                    ),
                )


if __name__ == "__main__":
    unittest.main()
