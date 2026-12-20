#!/usr/bin/env python3
"""Unit tests for roles/ansible_pull/files/verified-ansible-pull."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CHECK_SCRIPT_PATH = (
    REPO_ROOT / "roles" / "ansible_pull" / "files" / "ansible-pull-check.sh"
)
SCRIPT_PATH = (
    REPO_ROOT / "roles" / "ansible_pull" / "files" / "verified-ansible-pull"
)


def _generate_keypair(gnupg_dir: Path, uid: str) -> tuple[str, Path]:
    """Generate a test GPG keypair in gnupg_dir and export its public key."""
    gnupg_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    env = os.environ.copy()
    env["GNUPGHOME"] = str(gnupg_dir)
    subprocess.run(
        [
            "gpg",
            "--batch",
            "--passphrase",
            "",
            "--quick-generate-key",
            uid,
            "default",
            "default",
            "never",
        ],
        check=True,
        env=env,
        stderr=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    colons = subprocess.run(
        ["gpg", "--batch", "--list-keys", "--with-colons"],
        check=True,
        env=env,
        stderr=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ).stdout
    fpr = ""
    for line in colons.splitlines():
        if line.startswith("fpr:"):
            fpr = line.split(":")[9]
            break
    if not fpr:
        raise AssertionError("Failed to extract primary fingerprint")

    pub_file = gnupg_dir.parent / f"{gnupg_dir.name}.asc"
    pub_armored = subprocess.run(
        ["gpg", "--armor", "--batch", "--export", fpr],
        check=True,
        env=env,
        stderr=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ).stdout
    pub_file.write_text(pub_armored, encoding="utf-8")
    return fpr, pub_file


def _kill_gpg(gnupg_dir: Path) -> None:
    subprocess.run(
        ["gpgconf", "--homedir", str(gnupg_dir), "--kill", "all"],
        check=False,
        stderr=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )


def _create_git_repo(
    repo_dir: Path,
    sign_key: tuple[str, Path] | None = None,
) -> str:
    """Create a local git repo with an unsigned or GPG-signed HEAD commit."""
    repo_dir.mkdir(parents=True, exist_ok=True)
    env = {
        **os.environ,
        "GIT_AUTHOR_EMAIL": "author@example.test",
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_COMMITTER_EMAIL": "author@example.test",
        "GIT_COMMITTER_NAME": "Test Author",
    }
    if sign_key is not None:
        env["GNUPGHOME"] = str(sign_key[1])
    else:
        env.pop("GNUPGHOME", None)

    subprocess.run(
        ["git", "-C", str(repo_dir), "init", "--quiet"],
        check=True,
        env=env,
    )
    (repo_dir / "local.yml").write_text(
        "---\n- hosts: localhost\n  tasks: []\n",
        encoding="utf-8",
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "add", "local.yml"],
        check=True,
        env=env,
    )
    commit_cmd = [
        "git",
        "-C",
        str(repo_dir),
        "commit",
        "--message",
        "test commit",
        "--quiet",
    ]
    if sign_key is not None:
        commit_cmd.append(f"--gpg-sign={sign_key[0]}")
    else:
        commit_cmd.append("--no-gpg-sign")
    subprocess.run(commit_cmd, check=True, env=env)
    return subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        capture_output=True,
        check=True,
        env=env,
        text=True,
    ).stdout.strip()


class TestVerifiedAnsiblePull(unittest.TestCase):
    """Tests for verified-ansible-pull helpers and commit verification."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._cls_tmp = Path(tempfile.mkdtemp(prefix="vap-cls-"))
        cls.trusted_home = cls._cls_tmp / "trusted"
        cls.untrusted_home = cls._cls_tmp / "untrusted"
        cls.trusted_fpr, cls.trusted_pub = _generate_keypair(
            cls.trusted_home, "Trusted Signer <trusted@example.test>"
        )
        cls.untrusted_fpr, cls.untrusted_pub = _generate_keypair(
            cls.untrusted_home, "Untrusted Signer <untrusted@example.test>"
        )

    @classmethod
    def tearDownClass(cls) -> None:
        for gnupg_dir in (cls.trusted_home, cls.untrusted_home):
            _kill_gpg(gnupg_dir)
        shutil.rmtree(cls._cls_tmp, ignore_errors=True)

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="vap-test-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_bash(
        self,
        snippet: str,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["TMPDIR"] = str(self.tmp)
        env.pop("GNUPGHOME", None)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", "-c", snippet],
            capture_output=True,
            check=False,
            env=env,
            text=True,
        )

    def _write_mock_ansible(self, log_file: Path) -> Path:
        mock = self.tmp / "mock-ansible-playbook"
        mock.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            f'printf "%s\\n" "$*" >> "{log_file}"\n',
            encoding="utf-8",
        )
        mock.chmod(0o755)
        return mock

    def test_sourcing_loads_helpers_without_running_main(self) -> None:
        snippet = (
            f'source "{SCRIPT_PATH}"\n'
            "declare -F extract_primary_fingerprints >/dev/null\n"
            "declare -F check_validsig_fingerprint >/dev/null\n"
            "declare -F is_github_https_url >/dev/null\n"
        )
        res = self._run_bash(snippet)
        self.assertEqual(res.returncode, 0, msg=res.stderr)

    def test_extract_primary_fingerprints(self) -> None:
        gnupg_dir = self.tmp / "gnupg"
        gnupg_dir.mkdir(mode=0o700)
        snippet = (
            f'source "{SCRIPT_PATH}"\n'
            f'extract_primary_fingerprints "{gnupg_dir}" "{self.trusted_pub}"\n'
        )
        res = self._run_bash(snippet)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(res.stdout.strip().splitlines(), [self.trusted_fpr])

    def test_check_validsig_fingerprint_matches_primary_and_subkey(
        self,
    ) -> None:
        sub_fpr = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        pri_fpr = self.trusted_fpr
        cases = [
            (
                "primary_in_field_12",
                f"[GNUPG:] VALIDSIG {sub_fpr} 2026-01-01 1767225600 0 4 0 1 8 "
                f"00 {pri_fpr}",
                0,
                "1767225600",
            ),
            (
                "primary_in_field_3_only",
                f"[GNUPG:] VALIDSIG {pri_fpr} 2026-01-01 1767225601",
                0,
                "1767225601",
            ),
            (
                "untrusted_fingerprint",
                f"[GNUPG:] VALIDSIG {self.untrusted_fpr} 2026-01-01 "
                f"1767225602 0 4 0 1 8 00 {self.untrusted_fpr}",
                1,
                "",
            ),
            (
                "missing_timestamp",
                f"[GNUPG:] VALIDSIG {pri_fpr} 2026-01-01 not-a-ts 0 4 0 1 8 "
                f"00 {pri_fpr}",
                2,
                "",
            ),
        ]
        for label, status_line, expected_rc, expected_ts in cases:
            with self.subTest(case=label):
                snippet = (
                    f'source "{SCRIPT_PATH}"\n'
                    'check_validsig_fingerprint "${STATUS_LINE}" '
                    '"${EXPECTED_FPRS}"\n'
                )
                res = self._run_bash(
                    snippet,
                    extra_env={
                        "EXPECTED_FPRS": pri_fpr,
                        "STATUS_LINE": status_line,
                    },
                )
                self.assertEqual(res.returncode, expected_rc, msg=res.stderr)
                self.assertEqual(res.stdout.strip(), expected_ts)

    def test_check_validsig_fingerprint_rejects_empty_expected(self) -> None:
        snippet = (
            f'source "{SCRIPT_PATH}"\n'
            'check_validsig_fingerprint "[GNUPG:] VALIDSIG ABC 2026-01-01 1" '
            '""\n'
        )
        res = self._run_bash(snippet)
        self.assertEqual(res.returncode, 1)

    def test_is_github_https_url(self) -> None:
        valid_urls = [
            "https://github.com/compact-orb/potential-memory.git",
            "https://github.com/owner/repo",
            "https://github.com/owner/repo/",
        ]
        invalid_urls = [
            "",
            "http://github.com/owner/repo",
            "https://evil.example/owner/repo",
            "file:///tmp/repo",
            "https://github.com/owner/repo/extra",
            "https://github.com/owner/repo?foo=bar",
            "https://user@github.com/owner/repo",
        ]
        for url in valid_urls:
            with self.subTest(valid_url=url):
                res = self._run_bash(
                    f'source "{SCRIPT_PATH}"\nis_github_https_url "${{URL}}"\n',
                    extra_env={"URL": url},
                )
                self.assertEqual(res.returncode, 0)
        for url in invalid_urls:
            with self.subTest(invalid_url=url):
                res = self._run_bash(
                    f'source "{SCRIPT_PATH}"\nis_github_https_url "${{URL}}"\n',
                    extra_env={"URL": url},
                )
                self.assertNotEqual(res.returncode, 0)

    def test_rejects_unsigned_commit(self) -> None:
        remote_dir = self.tmp / "unsigned-remote"
        _create_git_repo(remote_dir, sign_key=None)
        work_dir = self.tmp / "work"
        log_file = self.tmp / "ansible.log"
        mock_ansible = self._write_mock_ansible(log_file)

        res = subprocess.run(
            [
                str(SCRIPT_PATH),
                f"--ansible-playbook={mock_ansible}",
                f"--directory={work_dir}",
                f"--key-file={self.trusted_pub}",
                f"--url=file://{remote_dir}",
            ],
            capture_output=True,
            check=False,
            text=True,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(log_file.exists())

    def test_rejects_untrusted_signed_commit(self) -> None:
        remote_dir = self.tmp / "untrusted-remote"
        _create_git_repo(
            remote_dir, sign_key=(self.untrusted_fpr, self.untrusted_home)
        )
        work_dir = self.tmp / "work"
        log_file = self.tmp / "ansible.log"
        mock_ansible = self._write_mock_ansible(log_file)

        res = subprocess.run(
            [
                str(SCRIPT_PATH),
                f"--ansible-playbook={mock_ansible}",
                f"--directory={work_dir}",
                f"--key-file={self.trusted_pub}",
                f"--url=file://{remote_dir}",
            ],
            capture_output=True,
            check=False,
            text=True,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(log_file.exists())

    def test_accepts_trusted_signed_commit_and_skips_repeat_run(self) -> None:
        remote_dir = self.tmp / "signed-remote"
        expected_commit = _create_git_repo(
            remote_dir, sign_key=(self.trusted_fpr, self.trusted_home)
        )
        work_dir = self.tmp / "work"
        log_file = self.tmp / "ansible.log"
        mock_ansible = self._write_mock_ansible(log_file)

        cmd = [
            str(SCRIPT_PATH),
            f"--ansible-playbook={mock_ansible}",
            f"--directory={work_dir}",
            f"--key-file={self.trusted_pub}",
            f"--url=file://{remote_dir}",
        ]
        first = subprocess.run(cmd, capture_output=True, check=False, text=True)
        self.assertEqual(first.returncode, 0, msg=first.stderr)
        self.assertTrue(log_file.exists())
        runs = log_file.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(runs), 1)
        self.assertIn("-- local.yml", runs[0])

        stamp = (work_dir / ".git" / "verified-ansible-pull-applied").read_text(
            encoding="utf-8"
        ).strip()
        self.assertEqual(stamp, expected_commit)

        second = subprocess.run(
            cmd, capture_output=True, check=False, text=True
        )
        self.assertEqual(second.returncode, 0, msg=second.stderr)
        self.assertIn("skipping run", second.stdout)
        self.assertEqual(
            len(log_file.read_text(encoding="utf-8").splitlines()), 1
        )

    def test_help_prints_usage_and_exits_zero(self) -> None:
        res = subprocess.run(
            [str(SCRIPT_PATH), "--help"],
            capture_output=True,
            check=False,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("Usage: verified-ansible-pull", res.stdout)
        self.assertIn("--key-file=PATH", res.stdout)
        self.assertIn("Exit codes:", res.stdout)

    def test_rollback_error_includes_stamp_repo_and_recovery(self) -> None:
        remote_dir = self.tmp / "rollback-remote"
        _create_git_repo(
            remote_dir, sign_key=(self.trusted_fpr, self.trusted_home)
        )
        work_dir = self.tmp / "rollback-work"
        log_file = self.tmp / "ansible.log"
        mock_ansible = self._write_mock_ansible(log_file)

        cmd = [
            str(SCRIPT_PATH),
            f"--ansible-playbook={mock_ansible}",
            f"--directory={work_dir}",
            f"--key-file={self.trusted_pub}",
            f"--url=file://{remote_dir}",
        ]
        first = subprocess.run(cmd, capture_output=True, check=False, text=True)
        self.assertEqual(first.returncode, 0, msg=first.stderr)

        ts_stamp = work_dir / ".git" / "verified-ansible-pull-applied-ts"
        ts_stamp.write_text("9999999999\n", encoding="utf-8")

        second = subprocess.run(
            cmd, capture_output=True, check=False, text=True
        )
        self.assertEqual(second.returncode, 1)
        self.assertIn(str(ts_stamp), second.stderr)
        self.assertIn(str(work_dir), second.stderr)
        self.assertIn("remove", second.stderr)

    def test_non_fast_forward_error_includes_repo_and_recovery(self) -> None:
        remote_dir = self.tmp / "nff-remote"
        _create_git_repo(
            remote_dir, sign_key=(self.trusted_fpr, self.trusted_home)
        )
        work_dir = self.tmp / "nff-work"
        log_file = self.tmp / "ansible.log"
        mock_ansible = self._write_mock_ansible(log_file)

        cmd = [
            str(SCRIPT_PATH),
            f"--ansible-playbook={mock_ansible}",
            f"--directory={work_dir}",
            f"--key-file={self.trusted_pub}",
            f"--url=file://{remote_dir}",
        ]
        first = subprocess.run(cmd, capture_output=True, check=False, text=True)
        self.assertEqual(first.returncode, 0, msg=first.stderr)

        shutil.rmtree(remote_dir)
        _create_git_repo(
            remote_dir, sign_key=(self.trusted_fpr, self.trusted_home)
        )
        (remote_dir / "diverged.txt").write_text("diverged\n", encoding="utf-8")
        git_env = {
            **os.environ,
            "GIT_AUTHOR_EMAIL": "author@example.test",
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_COMMITTER_EMAIL": "author@example.test",
            "GIT_COMMITTER_NAME": "Test Author",
            "GNUPGHOME": str(self.trusted_home),
        }
        subprocess.run(
            ["git", "-C", str(remote_dir), "add", "diverged.txt"],
            check=True,
            env=git_env,
        )
        subprocess.run(
            [
                "git",
                "-C",
                str(remote_dir),
                "commit",
                "--amend",
                f"--gpg-sign={self.trusted_fpr}",
                "--message",
                "diverged history",
                "--quiet",
            ],
            check=True,
            env=git_env,
        )

        second = subprocess.run(
            cmd, capture_output=True, check=False, text=True
        )
        self.assertEqual(second.returncode, 1)
        self.assertIn("non-fast-forward", second.stderr)
        self.assertIn(str(work_dir), second.stderr)
        self.assertIn("re-clone", second.stderr)

    def test_fetch_timeout_exits_one(self) -> None:
        work_dir = self.tmp / "timeout-work"
        log_file = self.tmp / "ansible.log"
        mock_ansible = self._write_mock_ansible(log_file)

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

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env['PATH']}"
        res = subprocess.run(
            [
                str(SCRIPT_PATH),
                f"--ansible-playbook={mock_ansible}",
                f"--directory={work_dir}",
                f"--key-file={self.trusted_pub}",
                "--url=https://example.test/repo.git",
            ],
            capture_output=True,
            check=False,
            env=env,
            text=True,
        )
        self.assertEqual(res.returncode, 1)
        self.assertIn("Failed to fetch", res.stderr)
        self.assertFalse(log_file.exists())

        logged = timeout_log.read_text(encoding="utf-8")
        self.assertIn("GIT_TERMINAL_PROMPT=0", logged)
        self.assertIn("-c http.lowSpeedLimit=1000", logged)
        self.assertIn("-c http.lowSpeedTime=30", logged)
        self.assertIn("fetch", logged)

    def test_write_stamp_atomic_replaces_file_and_cleans_up_on_failure(
        self,
    ) -> None:
        stamp_dir = self.tmp / "stamps"
        stamp_dir.mkdir()
        stamp_file = stamp_dir / "verified-ansible-pull-applied-ts"

        snippet = (
            f'source "{SCRIPT_PATH}"\n'
            f'write_stamp_atomic "{stamp_file}" "1700000000"\n'
            f'write_stamp_atomic "{stamp_file}" "1700000001"\n'
        )
        res = self._run_bash(snippet)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(
            stamp_file.read_text(encoding="utf-8"),
            "1700000001\n",
        )
        self.assertEqual(
            [p.name for p in stamp_dir.iterdir()],
            [stamp_file.name],
        )

        bin_dir = self.tmp / "fail-mv-bin"
        bin_dir.mkdir()
        fake_mv = bin_dir / "mv"
        fake_mv.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
        fake_mv.chmod(0o755)

        fail_snippet = (
            f'source "{SCRIPT_PATH}"\n'
            f'write_stamp_atomic "{stamp_file}" "1700000002"\n'
        )
        fail_res = self._run_bash(
            fail_snippet,
            extra_env={"PATH": f"{bin_dir}:{os.environ['PATH']}"},
        )
        self.assertNotEqual(fail_res.returncode, 0)
        self.assertEqual(
            stamp_file.read_text(encoding="utf-8"),
            "1700000001\n",
        )
        self.assertEqual(
            [p.name for p in stamp_dir.iterdir()],
            [stamp_file.name],
        )

    def test_exit_trap_cleans_up_gnupghome_and_tmp_stamp_preserving_exit_code(
        self,
    ) -> None:
        gnupg_dir = self.tmp / "trap-gnupg"
        gnupg_dir.mkdir(mode=0o700)
        tmp_stamp = self.tmp / ".stamp.XXXXXX"
        tmp_stamp.write_text("partial\n", encoding="utf-8")

        snippet = (
            f'source "{SCRIPT_PATH}"\n'
            f'active_gnupghome="{gnupg_dir}"\n'
            f'active_tmp_stamp="{tmp_stamp}"\n'
            "exit 42\n"
        )
        res = self._run_bash(snippet)
        self.assertEqual(res.returncode, 42)
        self.assertFalse(gnupg_dir.exists())
        self.assertFalse(tmp_stamp.exists())

    def test_applied_stamp_contract_with_ansible_pull_check(self) -> None:
        remote_dir = self.tmp / "integration-remote"
        _create_git_repo(
            remote_dir, sign_key=(self.trusted_fpr, self.trusted_home)
        )
        work_dir = self.tmp / "integration-work"
        log_file = self.tmp / "ansible.log"
        mock_ansible = self._write_mock_ansible(log_file)

        pull_res = subprocess.run(
            [
                str(SCRIPT_PATH),
                f"--ansible-playbook={mock_ansible}",
                f"--directory={work_dir}",
                f"--key-file={self.trusted_pub}",
                f"--url=file://{remote_dir}",
            ],
            capture_output=True,
            check=False,
            text=True,
        )
        self.assertEqual(pull_res.returncode, 0, msg=pull_res.stderr)
        self.assertEqual(
            len(log_file.read_text(encoding="utf-8").splitlines()), 1
        )

        check_cmd = [
            str(CHECK_SCRIPT_PATH),
            f"--directory={work_dir}",
            f"--url=file://{remote_dir}",
        ]
        skip_res = subprocess.run(
            check_cmd, capture_output=True, check=False, text=True
        )
        self.assertEqual(skip_res.returncode, 1, msg=skip_res.stderr)

        (remote_dir / "local.yml").write_text(
            "---\n- hosts: localhost\n  tasks: []\n# update\n",
            encoding="utf-8",
        )
        git_env = {
            **os.environ,
            "GIT_AUTHOR_EMAIL": "author@example.test",
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_COMMITTER_EMAIL": "author@example.test",
            "GIT_COMMITTER_NAME": "Test Author",
            "GNUPGHOME": str(self.trusted_home),
        }
        subprocess.run(
            ["git", "-C", str(remote_dir), "add", "local.yml"],
            check=True,
            env=git_env,
        )
        subprocess.run(
            [
                "git",
                "-C",
                str(remote_dir),
                "commit",
                f"--gpg-sign={self.trusted_fpr}",
                "--message",
                "second signed commit",
                "--quiet",
            ],
            check=True,
            env=git_env,
        )

        proceed_res = subprocess.run(
            check_cmd, capture_output=True, check=False, text=True
        )
        self.assertEqual(proceed_res.returncode, 0, msg=proceed_res.stderr)


if __name__ == "__main__":
    unittest.main()
