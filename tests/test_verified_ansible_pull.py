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

    _cls_tmp: Path
    trusted_home: Path
    untrusted_home: Path
    trusted_fpr: str
    trusted_pub: Path
    untrusted_fpr: str
    untrusted_pub: Path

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
            "declare -F repo_git >/dev/null\n"
            "declare -F extract_primary_fingerprints >/dev/null\n"
            "declare -F import_pinned_key >/dev/null\n"
            "declare -F collect_expected_fingerprints >/dev/null\n"
            "declare -F verify_commit_in_gnupghome >/dev/null\n"
            "declare -F check_validsig_fingerprint >/dev/null\n"
            "declare -F is_github_https_url >/dev/null\n"
            "declare -F fetch_target_commit >/dev/null\n"
            "declare -F check_signature_timestamp_rollback >/dev/null\n"
            "declare -F check_idempotency_and_backfill >/dev/null\n"
            "declare -F check_fast_forward_update >/dev/null\n"
            "declare -F checkout_and_run_playbook >/dev/null\n"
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

    def test_help_with_extra_arguments_exits_two(self) -> None:
        cases = (
            (("--help", "--extra"), "Unexpected argument: --extra"),
            (("-h", "extra"), "Unexpected argument: extra"),
            (
                ("--directory=/tmp/repo", "--help"),
                "Unexpected argument: --help",
            ),
        )
        for args, expected_err in cases:
            with self.subTest(args=args):
                res = subprocess.run(
                    [str(SCRIPT_PATH), *args],
                    capture_output=True,
                    check=False,
                    text=True,
                )
                self.assertEqual(res.returncode, 2)
                self.assertEqual(res.stdout, "")
                self.assertIn(expected_err, res.stderr)
                self.assertIn("Usage: verified-ansible-pull", res.stderr)

    def test_unknown_argument_exits_two(self) -> None:
        res = subprocess.run(
            [str(SCRIPT_PATH), "--bogus=1"],
            capture_output=True,
            check=False,
            text=True,
        )
        self.assertEqual(res.returncode, 2)
        self.assertEqual(res.stdout, "")
        self.assertIn("Unknown argument: --bogus=1", res.stderr)
        self.assertIn("Usage: verified-ansible-pull", res.stderr)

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

    def test_github_https_dual_key_verification_and_cleanup(self) -> None:
        repo_dir = self.tmp / "github-signed-repo"
        commit = _create_git_repo(
            repo_dir, sign_key=(self.untrusted_fpr, self.untrusted_home)
        )

        accept_snippet = (
            f'source "{SCRIPT_PATH}"\n'
            f'repo_dir="{repo_dir}"\n'
            'repo_url="https://github.com/compact-orb/potential-memory.git"\n'
            f'key_file="{self.trusted_pub}"\n'
            f'github_key_file="{self.untrusted_pub}"\n'
            f'verify_fetched_commit "{commit}"\n'
            'printf "ts=%s home=%s\\n" "${verified_sig_ts}" '
            '"${active_gnupghome}"\n'
        )
        res = self._run_bash(accept_snippet)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertRegex(res.stdout.strip(), r"^ts=[0-9]+ home=$")
        self.assertEqual(list(self.tmp.glob("verified-ansible-pull-gpg.*")), [])

        reject_non_github = (
            f'source "{SCRIPT_PATH}"\n'
            f'repo_dir="{repo_dir}"\n'
            f'repo_url="file://{repo_dir}"\n'
            f'key_file="{self.trusted_pub}"\n'
            f'github_key_file="{self.untrusted_pub}"\n'
            f'verify_fetched_commit "{commit}"\n'
        )
        non_gh_res = self._run_bash(reject_non_github)
        self.assertEqual(non_gh_res.returncode, 1)
        self.assertEqual(list(self.tmp.glob("verified-ansible-pull-gpg.*")), [])

    def test_missing_github_key_file_fails_and_cleans_up(self) -> None:
        repo_dir = self.tmp / "missing-gh-key-repo"
        commit = _create_git_repo(
            repo_dir, sign_key=(self.trusted_fpr, self.trusted_home)
        )
        missing_key = self.tmp / "does-not-exist.asc"

        snippet = (
            f'source "{SCRIPT_PATH}"\n'
            f'repo_dir="{repo_dir}"\n'
            'repo_url="https://github.com/compact-orb/potential-memory.git"\n'
            f'key_file="{self.trusted_pub}"\n'
            f'github_key_file="{missing_key}"\n'
            f'verify_fetched_commit "{commit}"\n'
        )
        res = self._run_bash(snippet)
        self.assertEqual(res.returncode, 1)
        self.assertIn("GitHub OpenPGP key file not found", res.stderr)
        self.assertEqual(list(self.tmp.glob("verified-ansible-pull-gpg.*")), [])

    def test_unshallow_fetch_on_shallow_clone(self) -> None:
        remote_dir = self.tmp / "shallow-remote"
        _create_git_repo(
            remote_dir, sign_key=(self.trusted_fpr, self.trusted_home)
        )
        git_env = {
            **os.environ,
            "GIT_AUTHOR_EMAIL": "author@example.test",
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_COMMITTER_EMAIL": "author@example.test",
            "GIT_COMMITTER_NAME": "Test Author",
            "GNUPGHOME": str(self.trusted_home),
        }
        (remote_dir / "second.txt").write_text("second\n", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(remote_dir), "add", "second.txt"],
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

        work_dir = self.tmp / "shallow-work"
        subprocess.run(
            [
                "git",
                "clone",
                "--depth=1",
                "--no-local",
                "--quiet",
                f"file://{remote_dir}",
                str(work_dir),
            ],
            check=True,
        )
        shallow_marker = work_dir / ".git" / "shallow"
        self.assertTrue(shallow_marker.exists())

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
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertFalse(shallow_marker.exists())
        count = subprocess.run(
            ["git", "-C", str(work_dir), "rev-list", "--count", "HEAD"],
            capture_output=True,
            check=True,
            text=True,
        ).stdout.strip()
        self.assertEqual(count, "2")

    def test_invalid_ts_stamp_file_exits_one(self) -> None:
        remote_dir = self.tmp / "bad-ts-remote"
        _create_git_repo(
            remote_dir, sign_key=(self.trusted_fpr, self.trusted_home)
        )
        work_dir = self.tmp / "bad-ts-work"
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
        ts_stamp.write_text("corrupted-ts\n", encoding="utf-8")

        second = subprocess.run(
            cmd, capture_output=True, check=False, text=True
        )
        self.assertEqual(second.returncode, 1)
        self.assertIn("Invalid applied signature timestamp", second.stderr)
        self.assertEqual(
            len(log_file.read_text(encoding="utf-8").splitlines()), 1
        )

    def test_timestamp_stamp_backfill_on_unchanged_commit(self) -> None:
        remote_dir = self.tmp / "backfill-remote"
        _create_git_repo(
            remote_dir, sign_key=(self.trusted_fpr, self.trusted_home)
        )
        work_dir = self.tmp / "backfill-work"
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
        ts_stamp.unlink()
        self.assertFalse(ts_stamp.exists())

        second = subprocess.run(
            cmd, capture_output=True, check=False, text=True
        )
        self.assertEqual(second.returncode, 0, msg=second.stderr)
        self.assertIn("skipping run", second.stdout)
        self.assertTrue(ts_stamp.exists())
        self.assertRegex(
            ts_stamp.read_text(encoding="utf-8").strip(), r"^[0-9]+$"
        )
        self.assertEqual(
            len(log_file.read_text(encoding="utf-8").splitlines()), 1
        )

    def test_validate_inputs_rejects_invalid_args_before_git_or_gpg(
        self,
    ) -> None:
        log_file = self.tmp / "ansible.log"
        mock_ansible = self._write_mock_ansible(log_file)
        non_exec = self.tmp / "non-exec-ansible"
        non_exec.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
        non_exec.chmod(0o644)
        bin_dir = self.tmp / "dir-as-bin"
        bin_dir.mkdir()

        cases = [
            ("empty_dir", ["--directory="], 2),
            ("hyphen_dir", ["--directory=-bad"], 2),
            ("empty_url", ["--url="], 2),
            ("hyphen_url", ["--url=-bad"], 2),
            ("empty_ref", ["--ref="], 2),
            ("hyphen_ref", ["--ref=-bad"], 2),
            ("empty_playbook", ["--playbook="], 2),
            ("hyphen_playbook", ["--playbook=-bad"], 2),
            ("abs_playbook", ["--playbook=/etc/local.yml"], 2),
            ("parent_playbook", ["--playbook=../local.yml"], 2),
            ("empty_gh_key", ["--github-key-file="], 2),
            ("hyphen_gh_key", ["--github-key-file=-bad"], 2),
            ("empty_key_file", ["--key-file="], 2),
            ("hyphen_key_file", ["--key-file=-bad"], 2),
            ("missing_key_file", [f"--key-file={self.tmp}/missing.asc"], 1),
            ("empty_ansible_bin", ["--ansible-playbook="], 2),
            ("hyphen_ansible_bin", ["--ansible-playbook=-bad"], 2),
            (
                "missing_ansible_bin",
                [f"--ansible-playbook={self.tmp}/no-such-ansible"],
                1,
            ),
            ("non_exec_ansible_bin", [f"--ansible-playbook={non_exec}"], 1),
            ("dir_ansible_bin", [f"--ansible-playbook={bin_dir}"], 1),
            (
                "unresolvable_bare_ansible_bin",
                ["--ansible-playbook=no-such-ansible-cmd-xyz"],
                1,
            ),
        ]
        for label, extra_args, expected_rc in cases:
            with self.subTest(case=label):
                work_dir = self.tmp / f"work-{label}"
                cmd = [
                    str(SCRIPT_PATH),
                    f"--ansible-playbook={mock_ansible}",
                    f"--directory={work_dir}",
                    f"--key-file={self.trusted_pub}",
                    "--url=file:///nonexistent-remote",
                    *extra_args,
                ]
                res = subprocess.run(
                    cmd, capture_output=True, check=False, text=True
                )
                self.assertEqual(res.returncode, expected_rc, msg=res.stderr)
                self.assertFalse(work_dir.exists())

    def test_playbook_failure_leaves_stamps_unchanged(self) -> None:
        remote_dir = self.tmp / "fail-pb-remote"
        first_commit = _create_git_repo(
            remote_dir, sign_key=(self.trusted_fpr, self.trusted_home)
        )
        work_dir = self.tmp / "fail-pb-work"
        fail_flag = self.tmp / "should-fail"
        log_file = self.tmp / "ansible.log"
        mock_ansible = self.tmp / "toggle-ansible"
        mock_ansible.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            f'printf "%s\\n" "$*" >> "{log_file}"\n'
            f'if [[ -f "{fail_flag}" ]]; then exit 1; fi\n',
            encoding="utf-8",
        )
        mock_ansible.chmod(0o755)

        cmd = [
            str(SCRIPT_PATH),
            f"--ansible-playbook={mock_ansible}",
            f"--directory={work_dir}",
            f"--key-file={self.trusted_pub}",
            f"--url=file://{remote_dir}",
        ]

        # Initial run fails: neither stamp file should be written.
        fail_flag.write_text("1\n", encoding="utf-8")
        initial_fail = subprocess.run(
            cmd, capture_output=True, check=False, text=True
        )
        self.assertEqual(initial_fail.returncode, 1)
        stamp_file = work_dir / ".git" / "verified-ansible-pull-applied"
        ts_stamp_file = work_dir / ".git" / "verified-ansible-pull-applied-ts"
        self.assertFalse(stamp_file.exists())
        self.assertFalse(ts_stamp_file.exists())

        # Successful run records both stamps for first_commit.
        fail_flag.unlink()
        ok_run = subprocess.run(
            cmd, capture_output=True, check=False, text=True
        )
        self.assertEqual(ok_run.returncode, 0, msg=ok_run.stderr)
        initial_stamp = stamp_file.read_text(encoding="utf-8").strip()
        initial_ts = ts_stamp_file.read_text(encoding="utf-8").strip()
        self.assertEqual(initial_stamp, first_commit)
        self.assertRegex(initial_ts, r"^[0-9]+$")

        # New signed commit where playbook fails leaves both stamps unchanged.
        git_env = {
            **os.environ,
            "GIT_AUTHOR_EMAIL": "author@example.test",
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_COMMITTER_EMAIL": "author@example.test",
            "GIT_COMMITTER_NAME": "Test Author",
            "GNUPGHOME": str(self.trusted_home),
        }
        (remote_dir / "update.txt").write_text("update\n", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(remote_dir), "add", "update.txt"],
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
                "second commit",
                "--quiet",
            ],
            check=True,
            env=git_env,
        )

        fail_flag.write_text("1\n", encoding="utf-8")
        update_fail = subprocess.run(
            cmd, capture_output=True, check=False, text=True
        )
        self.assertEqual(update_fail.returncode, 1)
        self.assertEqual(
            stamp_file.read_text(encoding="utf-8").strip(), initial_stamp
        )
        self.assertEqual(
            ts_stamp_file.read_text(encoding="utf-8").strip(), initial_ts
        )

    def test_relative_ansible_bin_and_env_repo_git_timeout_isolation(
        self,
    ) -> None:
        remote_dir = self.tmp / "rel-bin-remote"
        _create_git_repo(
            remote_dir, sign_key=(self.trusted_fpr, self.trusted_home)
        )
        work_dir = self.tmp / "rel-bin-work"
        log_file = self.tmp / "ansible.log"
        bin_dir = self.tmp / "rel-bin"
        bin_dir.mkdir()
        mock_ansible = bin_dir / "mock-ansible-playbook"
        mock_ansible.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            f'printf "%s\\n" "$*" >> "{log_file}"\n',
            encoding="utf-8",
        )
        mock_ansible.chmod(0o755)

        env = {**os.environ, "repo_git_timeout": "invalid-duration"}
        res = subprocess.run(
            [
                str(SCRIPT_PATH),
                "--ansible-playbook=rel-bin/mock-ansible-playbook",
                f"--directory={work_dir}",
                f"--key-file={self.trusted_pub}",
                f"--url=file://{remote_dir}",
            ],
            capture_output=True,
            check=False,
            cwd=str(self.tmp),
            env=env,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(
            len(log_file.read_text(encoding="utf-8").splitlines()), 1
        )


if __name__ == "__main__":
    unittest.main()
