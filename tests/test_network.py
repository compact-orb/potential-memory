#!/usr/bin/env python3
"""Offline unit tests for roles/network."""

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
)

ROLE_DIR = REPO_ROOT / "roles" / "network"
TASKS_PATH = ROLE_DIR / "tasks" / "main.yml"
HANDLERS_PATH = ROLE_DIR / "handlers" / "main.yml"
FILES_DIR = ROLE_DIR / "files"

EXPECTED_CONFIG_SPECS = (
    (
        "/etc/sysctl.d",
        "99-bbr.conf",
        "/etc/sysctl.d/99-bbr.conf",
        "Apply network sysctl settings",
        (
            "net.core.default_qdisc = fq",
            "net.ipv4.tcp_congestion_control = bbr",
        ),
    ),
    (
        "/etc/NetworkManager/conf.d",
        "10-unmanaged-vpn.conf",
        "/etc/NetworkManager/conf.d/10-unmanaged-vpn.conf",
        "Reload NetworkManager",
        (
            "[keyfile]",
            "unmanaged-devices=interface-name:utun*",
        ),
    ),
    (
        "/etc/systemd/resolved.conf.d",
        "mdns.conf",
        "/etc/systemd/resolved.conf.d/mdns.conf",
        "Restart systemd-resolved",
        (
            "[Resolve]",
            "MulticastDNS=resolve",
        ),
    ),
)


class TestNetworkRole(unittest.TestCase):
    """Tests for roles/network tasks, handlers, and static config files."""

    def setUp(self) -> None:
        self.tasks = load_yaml_list(TASKS_PATH)
        self.handlers = load_yaml_list(HANDLERS_PATH)

    def test_resolv_conf_symlink_and_systemd_units(self) -> None:
        resolv_task = find_task_by_dest(
            self.tasks, "/etc/resolv.conf", module="ansible.builtin.file"
        )
        resolv_cfg = resolv_task["ansible.builtin.file"]
        assert isinstance(resolv_cfg, dict)
        self.assertEqual(
            resolv_cfg.get("src"), "/run/systemd/resolve/stub-resolv.conf"
        )
        self.assertEqual(resolv_cfg.get("state"), "link")
        self.assertIs(resolv_cfg.get("force"), True)

        networkd_task = find_task_by_name(
            self.tasks, "Disable and stop systemd-networkd services"
        )
        networkd_cfg = networkd_task["ansible.builtin.systemd_service"]
        assert isinstance(networkd_cfg, dict)
        self.assertIs(networkd_cfg.get("enabled"), False)
        self.assertEqual(
            networkd_cfg.get("state"),
            "{{ 'stopped' if systemd_is_booted else omit }}",
        )
        networkd_loop = networkd_task.get("loop")
        self.assertIsInstance(networkd_loop, list)
        assert isinstance(networkd_loop, list)
        self.assertGreaterEqual(len(networkd_loop), 1)
        self.assertEqual(len(networkd_loop), len(set(networkd_loop)))
        self.assertIn("systemd-networkd.service", networkd_loop)
        for unit in networkd_loop:
            self.assertIsInstance(unit, str)
            assert isinstance(unit, str)
            self.assertTrue(
                unit.endswith((".service", ".socket")),
                msg=f"Unexpected disabled unit {unit!r}",
            )

        wait_online = find_task_by_name(
            self.tasks, "Enable NetworkManager-wait-online service"
        )
        wait_cfg = wait_online["ansible.builtin.systemd_service"]
        assert isinstance(wait_cfg, dict)
        self.assertEqual(
            wait_cfg.get("name"), "NetworkManager-wait-online.service"
        )
        self.assertIs(wait_cfg.get("enabled"), True)

        enable_task = find_task_by_name(
            self.tasks, "Enable and start network and SSH services"
        )
        enable_cfg = enable_task["ansible.builtin.systemd_service"]
        assert isinstance(enable_cfg, dict)
        self.assertIs(enable_cfg.get("enabled"), True)
        self.assertEqual(
            enable_cfg.get("state"),
            "{{ 'started' if systemd_is_booted else omit }}",
        )
        enable_loop = enable_task.get("loop")
        self.assertIsInstance(enable_loop, list)
        assert isinstance(enable_loop, list)
        self.assertEqual(len(enable_loop), len(set(enable_loop)))
        for required_svc in (
            "NetworkManager.service",
            "systemd-resolved.service",
            "sshd.service",
        ):
            self.assertIn(required_svc, enable_loop)
        for unit in enable_loop:
            self.assertIsInstance(unit, str)
            assert isinstance(unit, str)
            self.assertTrue(
                unit.endswith(".service"),
                msg=f"Unexpected enabled unit {unit!r}",
            )
        self.assertTrue(
            set(networkd_loop).isdisjoint(enable_loop),
            msg="Disabled and enabled unit loops must not overlap",
        )

    def test_config_files_permissions_content_and_notifications(self) -> None:
        for dir_path, src_name, dest, handler_name, lines in (
            EXPECTED_CONFIG_SPECS
        ):
            with self.subTest(config=src_name):
                dir_task = find_task_by_dest(
                    self.tasks, dir_path, module="ansible.builtin.file"
                )
                dir_cfg = dir_task["ansible.builtin.file"]
                assert isinstance(dir_cfg, dict)
                self.assertEqual(dir_cfg.get("state"), "directory")
                assert_owner_group_mode(self, dir_cfg, mode="0755")

                copy_task = find_task_by_dest(
                    self.tasks, dest, module="ansible.builtin.copy"
                )
                copy_cfg = copy_task["ansible.builtin.copy"]
                assert isinstance(copy_cfg, dict)
                self.assertEqual(copy_cfg.get("src"), src_name)
                assert_owner_group_mode(self, copy_cfg, mode="0644")
                self.assertEqual(
                    extract_strings(copy_task.get("notify")),
                    [handler_name],
                )

                src_file = FILES_DIR / src_name
                self.assertTrue(src_file.is_file())
                file_lines = src_file.read_text(encoding="utf-8").splitlines()
                for expected_line in lines:
                    self.assertIn(expected_line, file_lines)

    def test_all_handlers_are_boot_guarded(self) -> None:
        self.assertGreaterEqual(len(self.handlers), 1)
        for handler in self.handlers:
            with self.subTest(handler=handler.get("name")):
                assert_handler_boot_guarded(self, handler)

        sysctl = find_task_by_name(
            self.handlers, "Apply network sysctl settings"
        )
        sysctl_cmd = sysctl["ansible.builtin.command"]
        assert isinstance(sysctl_cmd, dict)
        self.assertEqual(
            sysctl_cmd.get("cmd"),
            "/usr/lib/systemd/systemd-sysctl /etc/sysctl.d/99-bbr.conf",
        )
        self.assertIs(sysctl.get("changed_when"), True)

        reload_nm = find_task_by_name(self.handlers, "Reload NetworkManager")
        nm_cfg = reload_nm["ansible.builtin.systemd_service"]
        assert isinstance(nm_cfg, dict)
        self.assertEqual(nm_cfg.get("name"), "NetworkManager.service")
        self.assertEqual(nm_cfg.get("state"), "reloaded")

        restart_res = find_task_by_name(
            self.handlers, "Restart systemd-resolved"
        )
        res_cfg = restart_res["ansible.builtin.systemd_service"]
        assert isinstance(res_cfg, dict)
        self.assertEqual(res_cfg.get("name"), "systemd-resolved.service")
        self.assertEqual(res_cfg.get("state"), "restarted")


if __name__ == "__main__":
    unittest.main()
