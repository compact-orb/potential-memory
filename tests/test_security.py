#!/usr/bin/env python3
"""Offline unit tests for roles/security."""

from __future__ import annotations

import re
import unittest

from tests.ansible_test_helpers import (
    REPO_ROOT,
    assert_handler_boot_guarded,
    assert_owner_group_mode,
    extract_strings,
    find_task_by_dest,
    find_task_by_name,
    load_yaml,
    load_yaml_list,
    make_jinja_env,
    normalize_when,
)

ROLE_DIR = REPO_ROOT / "roles" / "security"
TASKS_PATH = ROLE_DIR / "tasks" / "main.yml"
HANDLERS_PATH = ROLE_DIR / "handlers" / "main.yml"
DEFAULTS_PATH = ROLE_DIR / "defaults" / "main.yml"
FILES_DIR = ROLE_DIR / "files"

EXPECTED_0755_DIRS = (
    "/etc/security/limits.d",
    "/etc/systemd/coredump.conf.d",
    "/etc/systemd/system.conf.d",
    "/etc/modprobe.d",
    "/etc/sysctl.d",
    "/etc/environment.d",
)

EXPECTED_STATIC_COPIES = (
    (
        "disable-coredump-limits.conf",
        "/etc/security/limits.d/10-disable-coredump.conf",
    ),
    (
        "disable-coredump-systemd.conf",
        "/etc/systemd/coredump.conf.d/disable-coredump.conf",
    ),
    (
        "disable-coredump-system.conf",
        "/etc/systemd/system.conf.d/disable-coredump.conf",
    ),
    ("security-blacklist.conf", "/etc/modprobe.d/security-blacklist.conf"),
    ("pam-sudo", "/etc/pam.d/sudo"),
    ("10-admin.rules", "/etc/polkit-1/rules.d/10-admin.rules"),
    ("99-security.conf", "/etc/sysctl.d/99-security.conf"),
    ("10-ssh-auth-sock.conf", "/etc/environment.d/10-ssh-auth-sock.conf"),
)

EXPECTED_SYSCTL_SETTINGS = (
    "dev.tty.ldisc_autoload = 0",
    "fs.protected_fifos = 2",
    "fs.protected_regular = 2",
    "fs.suid_dumpable = 0",
    "kernel.kptr_restrict = 2",
    "kernel.sysrq = 0",
    "kernel.unprivileged_bpf_disabled = 1",
    "net.core.bpf_jit_harden = 2",
    "net.ipv4.conf.all.accept_redirects = 0",
    "net.ipv4.conf.all.log_martians = 1",
    "net.ipv4.conf.all.rp_filter = 1",
    "net.ipv4.conf.all.send_redirects = 0",
    "net.ipv4.conf.default.accept_redirects = 0",
    "net.ipv4.conf.default.log_martians = 1",
    "net.ipv4.conf.default.rp_filter = 1",
    "net.ipv4.conf.default.send_redirects = 0",
    "net.ipv6.conf.all.accept_redirects = 0",
    "net.ipv6.conf.default.accept_redirects = 0",
)


class TestSecurityRole(unittest.TestCase):
    """Tests for roles/security tasks, defaults, handlers, and files."""

    def setUp(self) -> None:
        self.tasks = load_yaml_list(TASKS_PATH)
        self.handlers = load_yaml_list(HANDLERS_PATH)

    def test_directory_and_file_permissions(self) -> None:
        for directory in EXPECTED_0755_DIRS:
            with self.subTest(directory=directory):
                task = find_task_by_dest(
                    self.tasks, directory, module="ansible.builtin.file"
                )
                cfg = task["ansible.builtin.file"]
                assert isinstance(cfg, dict)
                self.assertEqual(cfg.get("state"), "directory")
                assert_owner_group_mode(self, cfg, mode="0755")

        sudoers_dir = find_task_by_dest(
            self.tasks, "/etc/sudoers.d", module="ansible.builtin.file"
        )
        sudoers_dir_cfg = sudoers_dir["ansible.builtin.file"]
        assert isinstance(sudoers_dir_cfg, dict)
        self.assertEqual(sudoers_dir_cfg.get("state"), "directory")
        assert_owner_group_mode(self, sudoers_dir_cfg, mode="0750")

        polkit_dir = find_task_by_dest(
            self.tasks, "/etc/polkit-1/rules.d", module="ansible.builtin.file"
        )
        polkit_dir_cfg = polkit_dir["ansible.builtin.file"]
        assert isinstance(polkit_dir_cfg, dict)
        self.assertEqual(polkit_dir_cfg.get("state"), "directory")
        assert_owner_group_mode(
            self, polkit_dir_cfg, owner="polkitd", group="polkitd", mode="0700"
        )

        wheel_task = find_task_by_dest(
            self.tasks, "/etc/sudoers.d/wheel", module="ansible.builtin.copy"
        )
        wheel_cfg = wheel_task["ansible.builtin.copy"]
        assert isinstance(wheel_cfg, dict)
        assert_owner_group_mode(self, wheel_cfg, mode="0440")
        self.assertEqual(
            wheel_cfg.get("validate"),
            "/usr/sbin/visudo --check --file=%s",
        )
        content = str(wheel_cfg.get("content", ""))
        self.assertIn('Defaults env_keep += "SSH_AUTH_SOCK"', content)
        self.assertIn("%wheel ALL=(ALL:ALL) ALL", content)

        for src_name, dest in EXPECTED_STATIC_COPIES:
            with self.subTest(src=src_name, dest=dest):
                self.assertTrue((FILES_DIR / src_name).is_file())
                task = find_task_by_dest(
                    self.tasks, dest, module="ansible.builtin.copy"
                )
                cfg = task["ansible.builtin.copy"]
                assert isinstance(cfg, dict)
                self.assertEqual(cfg.get("src"), src_name)
                assert_owner_group_mode(self, cfg, mode="0644")

    def test_cron_daily_stat_gated_permissions(self) -> None:
        stat_task = find_task_by_dest(
            self.tasks, "/etc/cron.daily", module="ansible.builtin.stat"
        )
        self.assertEqual(stat_task.get("register"), "cron_daily_stat")

        file_task = find_task_by_dest(
            self.tasks, "/etc/cron.daily", module="ansible.builtin.file"
        )
        file_cfg = file_task["ansible.builtin.file"]
        assert isinstance(file_cfg, dict)
        assert_owner_group_mode(self, file_cfg, mode="0700")
        self.assertEqual(
            normalize_when(file_task.get("when")),
            ["cron_daily_stat.stat.exists"],
        )

    def test_authorized_keys_inline_jinja_expression(self) -> None:
        defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        default_keys = defaults["sudo_ssh_authorized_keys"]
        self.assertIsInstance(default_keys, list)
        assert isinstance(default_keys, list)
        self.assertGreaterEqual(len(default_keys), 1)
        self.assertTrue(
            all(
                isinstance(k, str) and k.startswith("ssh-")
                for k in default_keys
            )
        )

        task = find_task_by_dest(
            self.tasks,
            "/etc/security/authorized_keys",
            module="ansible.builtin.copy",
        )
        cfg = task["ansible.builtin.copy"]
        assert isinstance(cfg, dict)
        assert_owner_group_mode(self, cfg, mode="0644")
        expr = cfg["content"]
        assert isinstance(expr, str)

        env = make_jinja_env(ROLE_DIR)
        template = env.from_string(expr)

        single = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey1 user@host"
        second = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey2 other@host"

        self.assertEqual(
            template.render(sudo_ssh_authorized_keys=default_keys),
            "\n".join(default_keys) + "\n",
        )
        self.assertEqual(
            template.render(sudo_ssh_authorized_keys=[single]),
            f"{single}\n",
        )
        self.assertEqual(
            template.render(sudo_ssh_authorized_keys=[single, second]),
            f"{single}\n{second}\n",
        )
        self.assertEqual(
            template.render(sudo_ssh_authorized_keys=[]),
            "",
        )

    def test_login_defs_lineinfile_regexes(self) -> None:
        cases = (
            (
                "Set SHA_CRYPT_MAX_ROUNDS to 50000 in /etc/login.defs",
                "SHA_CRYPT_MAX_ROUNDS",
                "SHA_CRYPT_MIN_ROUNDS",
            ),
            (
                "Set SHA_CRYPT_MIN_ROUNDS to 50000 in /etc/login.defs",
                "SHA_CRYPT_MIN_ROUNDS",
                "SHA_CRYPT_MAX_ROUNDS",
            ),
        )
        for task_name, key_name, other_key in cases:
            with self.subTest(key=key_name):
                task = find_task_by_name(self.tasks, task_name)
                cfg = task["ansible.builtin.lineinfile"]
                assert isinstance(cfg, dict)
                self.assertEqual(cfg.get("path"), "/etc/login.defs")
                self.assertEqual(cfg.get("line"), f"{key_name} 50000")
                self.assertEqual(cfg.get("state"), "present")
                pattern = cfg["regexp"]
                assert isinstance(pattern, str)
                regex = re.compile(pattern)

                matching_samples = (
                    f"#{key_name} 5000",
                    f"# {key_name} 5000",
                    f"#\t{key_name}\t5000",
                    f"{key_name} 50000",
                    f"{key_name} 10000",
                    f"{key_name} 999999",
                )
                for sample in matching_samples:
                    self.assertIsNotNone(
                        regex.search(sample),
                        msg=f"{pattern!r} should match {sample!r}",
                    )
                    self.assertEqual(
                        regex.sub(f"{key_name} 50000", sample),
                        f"{key_name} 50000",
                    )

                non_matching_samples = (
                    "ENCRYPT_METHOD SHA512",
                    f"{other_key} 5000",
                    f"#{other_key} 50000",
                    f"# note about {key_name} 5000",
                )
                for sample in non_matching_samples:
                    self.assertIsNone(
                        regex.search(sample),
                        msg=f"{pattern!r} should not match {sample!r}",
                    )

    def test_static_files_and_sysctl_handler(self) -> None:
        pam_sudo = (FILES_DIR / "pam-sudo").read_text(encoding="utf-8")
        self.assertIn(
            "pam_ssh_agent_auth.so file=/etc/security/authorized_keys",
            pam_sudo,
        )
        self.assertIn("include    system-auth", pam_sudo)

        polkit_admin = (FILES_DIR / "10-admin.rules").read_text(
            encoding="utf-8"
        )
        self.assertEqual(
            polkit_admin,
            "polkit.addAdminRule(function(action, subject) {\n"
            '    return ["unix-group:wheel"];\n'
            "});\n",
        )

        sysctl_lines = set(
            (FILES_DIR / "99-security.conf")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        for setting in EXPECTED_SYSCTL_SETTINGS:
            self.assertIn(setting, sysctl_lines)

        blacklist = (FILES_DIR / "security-blacklist.conf").read_text(
            encoding="utf-8"
        )
        for mod in ("dccp", "firewire-core", "rds", "sctp", "tipc"):
            self.assertIn(f"install {mod} /bin/true", blacklist)

        sysctl_task = find_task_by_dest(
            self.tasks,
            "/etc/sysctl.d/99-security.conf",
            module="ansible.builtin.copy",
        )
        self.assertEqual(
            extract_strings(sysctl_task.get("notify")),
            ["Apply security sysctl settings"],
        )

        handler = find_task_by_name(
            self.handlers, "Apply security sysctl settings"
        )
        cmd_cfg = handler["ansible.builtin.command"]
        assert isinstance(cmd_cfg, dict)
        self.assertEqual(
            cmd_cfg.get("cmd"),
            "/usr/lib/systemd/systemd-sysctl /etc/sysctl.d/99-security.conf",
        )
        self.assertIs(handler.get("changed_when"), True)
        assert_handler_boot_guarded(self, handler)


if __name__ == "__main__":
    unittest.main()
