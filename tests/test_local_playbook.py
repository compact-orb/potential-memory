#!/usr/bin/env python3
"""Unit tests for local.yml host-local variable override loading."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

from tests.ansible_test_helpers import load_yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
LOCAL_PLAYBOOK_PATH = REPO_ROOT / "local.yml"
SECURITY_DEFAULTS_PATH = (
    REPO_ROOT / "roles" / "security" / "defaults" / "main.yml"
)
ANSIBLE_PULL_TASKS_PATH = (
    REPO_ROOT / "roles" / "ansible_pull" / "tasks" / "main.yml"
)
APPARMOR_PROFILE_PATH = (
    REPO_ROOT / "roles" / "apparmor" / "files" / "profiles"
    / "verified-ansible-pull"
)
LOCAL_VARS_PATH = "/etc/ansible/local-vars.yml"


def _rewrite_local_vars_path(obj: object, replacement: str) -> object:
    if isinstance(obj, str):
        return obj.replace(LOCAL_VARS_PATH, replacement)
    if isinstance(obj, list):
        return [_rewrite_local_vars_path(item, replacement) for item in obj]
    if isinstance(obj, dict):
        return {
            key: _rewrite_local_vars_path(val, replacement)
            for key, val in obj.items()
        }
    return obj


class TestLocalPlaybookOverrides(unittest.TestCase):
    """Tests for /etc/ansible/local-vars.yml override hook in local.yml."""

    def test_pre_tasks_stat_and_include_local_vars(self) -> None:
        plays = load_yaml(LOCAL_PLAYBOOK_PATH)
        self.assertIsInstance(plays, list)
        assert isinstance(plays, list)
        self.assertEqual(len(plays), 1)
        play = plays[0]
        self.assertIsInstance(play, dict)
        assert isinstance(play, dict)

        pre_tasks = play.get("pre_tasks")
        self.assertIsInstance(pre_tasks, list)
        assert isinstance(pre_tasks, list)

        stat_tasks = [
            task
            for task in pre_tasks
            if isinstance(task, dict) and "ansible.builtin.stat" in task
        ]
        self.assertEqual(len(stat_tasks), 1)
        stat_task = stat_tasks[0]
        self.assertEqual(
            stat_task["ansible.builtin.stat"],
            {"path": LOCAL_VARS_PATH},
        )
        self.assertIs(stat_task.get("check_mode"), False)
        registered_var = stat_task.get("register")
        self.assertIsInstance(registered_var, str)
        assert isinstance(registered_var, str)

        include_tasks = [
            task
            for task in pre_tasks
            if isinstance(task, dict)
            and "ansible.builtin.include_vars" in task
        ]
        self.assertEqual(len(include_tasks), 1)
        include_task = include_tasks[0]
        self.assertEqual(
            include_task["ansible.builtin.include_vars"],
            {"file": LOCAL_VARS_PATH},
        )
        self.assertEqual(
            include_task.get("when"),
            f"{registered_var}.stat.exists",
        )
        self.assertLess(
            pre_tasks.index(stat_task),
            pre_tasks.index(include_task),
        )

    def test_ansible_pull_and_apparmor_preserve_local_vars(self) -> None:
        tasks = load_yaml(ANSIBLE_PULL_TASKS_PATH)
        self.assertIsInstance(tasks, list)
        assert isinstance(tasks, list)

        etc_ansible_dir_created = False
        for task in tasks:
            if not isinstance(task, dict):
                continue
            file_cfg = task.get("ansible.builtin.file")
            if (
                isinstance(file_cfg, dict)
                and file_cfg.get("path") == "/etc/ansible"
                and file_cfg.get("state") == "directory"
            ):
                etc_ansible_dir_created = True
                self.assertEqual(file_cfg.get("owner"), "root")
                self.assertEqual(file_cfg.get("group"), "root")
                self.assertEqual(file_cfg.get("mode"), "0755")
            for module_cfg in task.values():
                if isinstance(module_cfg, dict):
                    self.assertNotEqual(
                        module_cfg.get("dest"),
                        LOCAL_VARS_PATH,
                    )
                    self.assertNotEqual(
                        module_cfg.get("path"),
                        LOCAL_VARS_PATH,
                    )
        self.assertTrue(etc_ansible_dir_created)

        profile = APPARMOR_PROFILE_PATH.read_text(encoding="utf-8")
        self.assertIn("allow all,", profile)

    def _run_override_probe(
        self,
        local_vars_content: str | None,
        extra_args: list[str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], list[str], str | None]:
        self.assertIsNotNone(
            shutil.which("ansible-playbook"),
            msg="ansible-playbook is required to test local.yml overrides",
        )
        plays = load_yaml(LOCAL_PLAYBOOK_PATH)
        assert isinstance(plays, list)
        base_play = copy.deepcopy(plays[0])
        assert isinstance(base_play, dict)

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            local_vars_file = tmp / "local-vars.yml"
            if local_vars_content is not None:
                local_vars_file.write_text(
                    local_vars_content,
                    encoding="utf-8",
                )

            probe_role = tmp / "roles" / "probe"
            (probe_role / "defaults").mkdir(parents=True)
            (probe_role / "tasks").mkdir(parents=True)
            shutil.copy2(
                SECURITY_DEFAULTS_PATH,
                probe_role / "defaults" / "main.yml",
            )
            (probe_role / "tasks" / "main.yml").write_text(
                "---\n"
                "- name: Emit effective sudo_ssh_authorized_keys\n"
                "  ansible.builtin.debug:\n"
                '    msg: "RESULT={{ sudo_ssh_authorized_keys | to_json }}"'
                "\n",
                encoding="utf-8",
            )

            pre_tasks = _rewrite_local_vars_path(
                base_play["pre_tasks"],
                str(local_vars_file),
            )
            probe_play = {
                "name": "Probe host-local variable overrides",
                "hosts": "localhost",
                "connection": "local",
                "gather_facts": False,
                "vars_files": [str(REPO_ROOT / "vars" / "main.yml")],
                "pre_tasks": pre_tasks,
                "roles": ["probe"],
            }
            playbook_path = tmp / "probe.yml"
            playbook_path.write_text(
                yaml.safe_dump([probe_play], sort_keys=False),
                encoding="utf-8",
            )

            cmd = [
                "ansible-playbook",
                "--inventory=localhost,",
                str(playbook_path),
            ]
            if extra_args:
                cmd.extend(extra_args)

            result = subprocess.run(
                cmd,
                cwd=tmp,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )

            after_content = (
                local_vars_file.read_text(encoding="utf-8")
                if local_vars_file.exists()
                else None
            )

        parsed: list[str] = []
        for line in result.stdout.splitlines():
            if "RESULT=" in line:
                raw_json = line.split("RESULT=", 1)[1].rstrip('", ')
                raw_json = raw_json.replace('\\"', '"')
                decoded = json.loads(raw_json)
                self.assertIsInstance(decoded, list)
                parsed = decoded
                break
        return result, parsed, after_content

    def test_absent_local_vars_uses_role_defaults(self) -> None:
        defaults = load_yaml(SECURITY_DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        expected = defaults["sudo_ssh_authorized_keys"]

        arg_sets: tuple[list[str], ...] = ([], ["--check", "--diff"])
        for args in arg_sets:
            with self.subTest(args=args):
                res, keys, after = self._run_override_probe(None, args)
                self.assertEqual(
                    res.returncode,
                    0,
                    msg=f"stdout={res.stdout}\nstderr={res.stderr}",
                )
                self.assertEqual(keys, expected)
                self.assertIsNone(after)

    def test_present_local_vars_overrides_defaults_and_in_check_mode(
        self,
    ) -> None:
        cases: tuple[tuple[str, list[str]], ...] = (
            ("---\nsudo_ssh_authorized_keys: []\n", []),
            (
                "---\nsudo_ssh_authorized_keys:\n"
                "  - ssh-ed25519 AAAA_LOCAL_OVERRIDE op@host\n",
                ["ssh-ed25519 AAAA_LOCAL_OVERRIDE op@host"],
            ),
        )
        arg_sets: tuple[list[str], ...] = ([], ["--check", "--diff"])
        for content, expected in cases:
            for args in arg_sets:
                with self.subTest(expected=expected, args=args):
                    res, keys, after = self._run_override_probe(content, args)
                    self.assertEqual(
                        res.returncode,
                        0,
                        msg=f"stdout={res.stdout}\nstderr={res.stderr}",
                    )
                    self.assertEqual(keys, expected)
                    self.assertEqual(after, content)

    def test_extra_vars_override_local_vars_and_defaults(self) -> None:
        content = (
            "---\nsudo_ssh_authorized_keys:\n"
            "  - ssh-ed25519 AAAA_LOCAL_OVERRIDE op@host\n"
        )
        cli_keys = ["ssh-ed25519 AAAA_CLI_OVERRIDE cli@host"]
        res, keys, after = self._run_override_probe(
            content,
            ["-e", json.dumps({"sudo_ssh_authorized_keys": cli_keys})],
        )
        self.assertEqual(
            res.returncode,
            0,
            msg=f"stdout={res.stdout}\nstderr={res.stderr}",
        )
        self.assertEqual(keys, cli_keys)
        self.assertEqual(after, content)


if __name__ == "__main__":
    unittest.main()
