#!/usr/bin/env python3
"""Unit tests for roles/ansible_pull/files/ansible-pull-check.sh."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = (
    REPO_ROOT / "roles" / "ansible_pull" / "files" / "ansible-pull-check.sh"
)
SERVICE_PATH = (
    REPO_ROOT / "roles" / "ansible_pull" / "files" / "ansible-pull.service"
)


def _git_env() -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_EMAIL": "author@example.test",
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_COMMITTER_EMAIL": "author@example.test",
            "GIT_COMMITTER_NAME": "Test Author",
        }
    )
    return env


def _commit_file(repo_dir: Path, filename: str, content: str) -> str:
    env = _git_env()
    (repo_dir / filename).write_text(content, encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(repo_dir), "add", filename],
        check=True,
        env=env,
    )
    subprocess.run(
        [
            "git",
            "-C",
            str(repo_dir),
            "commit",
            "--message",
            f"update {filename}",
            "--no-gpg-sign",
            "--quiet",
        ],
        check=True,
        env=env,
    )
    return subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        capture_output=True,
        check=True,
        env=env,
        text=True,
    ).stdout.strip()


class TestAnsiblePullCheck(unittest.TestCase):
    """Tests for ansible-pull-check.sh pre-check logic."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="apc-test-"))
        self.remote_dir = self.tmp / "remote"
        self.remote_dir.mkdir()
        subprocess.run(
            ["git", "-C", str(self.remote_dir), "init", "--quiet"],
            check=True,
            env=_git_env(),
        )
        self.initial_commit = _commit_file(self.remote_dir, "file.txt", "v1\n")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_check(
        self,
        *args: str,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [str(SCRIPT_PATH), *args],
            capture_output=True,
            check=False,
            env=env,
            text=True,
        )

    def _clone_local(self) -> Path:
        local_dir = self.tmp / "local"
        subprocess.run(
            [
                "git",
                "clone",
                "--quiet",
                f"file://{self.remote_dir}",
                str(local_dir),
            ],
            check=True,
            env=_git_env(),
        )
        return local_dir

    def test_help_prints_usage_and_exits_zero(self) -> None:
        res = self._run_check("--help")
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("Usage: ansible-pull-check.sh", res.stdout)
        self.assertIn("ExecCondition=", res.stdout)

    def test_help_with_trailing_arguments_exits_two(self) -> None:
        for args in (("--help", "--extra"), ("-h", "extra")):
            with self.subTest(args=args):
                res = self._run_check(*args)
                self.assertEqual(res.returncode, 2)
                self.assertEqual(res.stdout, "")
                self.assertIn("Unexpected argument", res.stderr)
                self.assertIn("Usage: ansible-pull-check.sh", res.stderr)

    def test_unknown_argument_exits_two(self) -> None:
        res = self._run_check("--bogus=1")
        self.assertEqual(res.returncode, 2)
        self.assertIn("Unknown argument", res.stderr)
        self.assertIn("Usage: ansible-pull-check.sh", res.stderr)

    def test_invalid_option_values_exit_two(self) -> None:
        bad_args = (
            "--directory=",
            "--directory=-bad",
            "--url=",
            "--url=-bad",
        )
        for arg in bad_args:
            with self.subTest(arg=arg):
                res = self._run_check(arg)
                self.assertEqual(res.returncode, 2)
                self.assertEqual(res.stdout, "")
                self.assertIn("ERROR: Invalid", res.stderr)
                self.assertIn("Usage: ansible-pull-check.sh", res.stderr)

    def test_missing_directory_exits_zero(self) -> None:
        missing = self.tmp / "does-not-exist"
        res = self._run_check(
            f"--directory={missing}",
            f"--url=file://{self.remote_dir}",
        )
        self.assertEqual(res.returncode, 0)

    def test_matching_head_with_applied_stamp_exits_one(self) -> None:
        local_dir = self._clone_local()
        stamp = local_dir / ".git" / "verified-ansible-pull-applied"
        stamp.write_text(f"{self.initial_commit}\n", encoding="utf-8")

        res = self._run_check(
            f"--directory={local_dir}",
            f"--url=file://{self.remote_dir}",
        )
        self.assertEqual(res.returncode, 1)

    def test_matching_head_without_stamp_exits_zero(self) -> None:
        local_dir = self._clone_local()
        res = self._run_check(
            f"--directory={local_dir}",
            f"--url=file://{self.remote_dir}",
        )
        self.assertEqual(res.returncode, 0)

    def test_differing_remote_head_exits_zero(self) -> None:
        local_dir = self._clone_local()
        stamp = local_dir / ".git" / "verified-ansible-pull-applied"
        stamp.write_text(f"{self.initial_commit}\n", encoding="utf-8")
        _commit_file(self.remote_dir, "file.txt", "v2\n")

        res = self._run_check(
            f"--directory={local_dir}",
            f"--url=file://{self.remote_dir}",
        )
        self.assertEqual(res.returncode, 0)

    def test_ls_remote_timeout_fails_open_with_exit_zero(self) -> None:
        local_dir = self._clone_local()
        stamp = local_dir / ".git" / "verified-ansible-pull-applied"
        stamp.write_text(f"{self.initial_commit}\n", encoding="utf-8")

        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        timeout_log = self.tmp / "timeout.log"
        fake_timeout = bin_dir / "timeout"
        fake_timeout.write_text(
            "#!/usr/bin/env bash\n"
            f'printf "GIT_TERMINAL_PROMPT=%s\\n%s\\n" '
            f'"${{GIT_TERMINAL_PROMPT:-}}" "$*" > "{timeout_log}"\n'
            "exit 124\n",
            encoding="utf-8",
        )
        fake_timeout.chmod(0o755)

        res = self._run_check(
            f"--directory={local_dir}",
            f"--url=file://{self.remote_dir}",
            extra_env={"PATH": f"{bin_dir}:{os.environ['PATH']}"},
        )
        self.assertEqual(res.returncode, 0)
        logged = timeout_log.read_text(encoding="utf-8")
        self.assertIn("GIT_TERMINAL_PROMPT=0", logged)
        self.assertIn("-c http.lowSpeedLimit=1000", logged)
        self.assertIn("-c http.lowSpeedTime=30", logged)
        self.assertIn("ls-remote", logged)

    def test_service_unit_sets_timeout_start_sec(self) -> None:
        lines = SERVICE_PATH.read_text(encoding="utf-8").splitlines()
        in_service = False
        service_keys: list[str] = []
        service_lines: list[str] = []
        for line in lines:
            stripped = line.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                in_service = stripped == "[Service]"
                continue
            if in_service and "=" in line and not line.startswith(" "):
                service_lines.append(line)
                service_keys.append(line.split("=", 1)[0])

        self.assertIn("TimeoutStartSec=30min", service_lines)
        self.assertEqual(service_keys, sorted(service_keys))


if __name__ == "__main__":
    unittest.main()
