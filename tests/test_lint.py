#!/usr/bin/env python3
"""Unit tests for lint.sh CLI, workflow YAML, systemd, and Python checks."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "lint.sh"


def _run_lint_func(
    func_name: str,
    cwd: Path,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "bash",
            "-c",
            f'set -euo pipefail; source "$1"; {func_name}',
            "_",
            str(SCRIPT_PATH),
        ],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _discover_repo_systemd_units() -> list[Path]:
    units: list[Path] = []
    for ext in ("*.service", "*.timer", "*.path", "*.socket"):
        units.extend((REPO_ROOT / "roles").rglob(ext))
    return sorted(units, key=lambda p: str(p.relative_to(REPO_ROOT)))


def _copy_systemd_units(dest_root: Path) -> None:
    for src in _discover_repo_systemd_units():
        rel = src.relative_to(REPO_ROOT)
        dst = dest_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


class TestLintCli(unittest.TestCase):
    """Tests for lint.sh help output and invalid CLI argument handling."""

    def _run_lint(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(SCRIPT_PATH), *args],
            cwd=REPO_ROOT,
            capture_output=True,
            check=False,
            text=True,
            timeout=10,
        )

    def test_help_prints_usage_and_exits_zero(self) -> None:
        for flag in ("-h", "--help"):
            with self.subTest(flag=flag):
                res = self._run_lint(flag)
                self.assertEqual(res.returncode, 0, msg=res.stderr)
                self.assertEqual(res.stderr, "")
                self.assertIn("Usage: lint.sh", res.stdout)
                self.assertIn("--lint-only", res.stdout)
                self.assertIn("--tests-only", res.stdout)

    def test_unknown_argument_prints_error_and_exits_two(self) -> None:
        res = self._run_lint("--bogus")
        self.assertEqual(res.returncode, 2)
        self.assertEqual(res.stdout, "")
        self.assertIn("Unknown argument: --bogus", res.stderr)
        self.assertIn("Usage: lint.sh", res.stderr)

    def test_extra_and_combined_arguments_exit_two(self) -> None:
        cases = (
            ("--lint-only", "--tests-only"),
            ("--tests-only", "--lint-only"),
            ("--lint-only", "--extra"),
            ("--tests-only", "--extra"),
            ("--help", "--extra"),
            ("-h", "--extra"),
        )
        for args in cases:
            with self.subTest(args=args):
                res = self._run_lint(*args)
                self.assertEqual(res.returncode, 2)
                self.assertEqual(res.stdout, "")
                self.assertIn(f"Unexpected argument: {args[1]}", res.stderr)
                self.assertIn("Usage: lint.sh", res.stderr)

    def test_mode_specific_completion_output(self) -> None:
        cases = (
            ((), "All checks passed.", True, True),
            (("--lint-only",), "Lint checks passed.", True, False),
            (("--tests-only",), "Unit tests passed.", False, True),
        )
        stubs = (
            'set -euo pipefail; source "$1"; shift; '
            'check_shell_scripts() { echo "RAN_LINT"; }; '
            "check_python_tests() { :; }; "
            "check_workflow_yaml() { :; }; "
            "check_systemd_units() { :; }; "
            "check_ansible() { :; }; "
            'run_unit_tests() { echo "RAN_TESTS"; }; '
            'main "$@"'
        )
        for args, expected_msg, expect_lint, expect_tests in cases:
            with self.subTest(args=args):
                res = subprocess.run(
                    ["bash", "-c", stubs, "_", str(SCRIPT_PATH), *args],
                    cwd=REPO_ROOT,
                    capture_output=True,
                    check=False,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(res.returncode, 0, msg=res.stderr)
                self.assertEqual(res.stderr, "")
                lines = res.stdout.splitlines()
                self.assertEqual(lines[-1], expected_msg)
                self.assertEqual("RAN_LINT" in lines, expect_lint)
                self.assertEqual("RAN_TESTS" in lines, expect_tests)


class TestLintWorkflowAndSystemdChecks(unittest.TestCase):
    """Regression tests for lint.sh workflow YAML and systemd checks."""

    def test_check_workflow_yaml_accepts_repo_workflows(self) -> None:
        result = _run_lint_func("check_workflow_yaml", REPO_ROOT)
        self.assertEqual(
            result.returncode,
            0,
            msg=f"stdout={result.stdout}\nstderr={result.stderr}",
        )

    def test_check_workflow_yaml_rejects_duplicate_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            workflows = tmp / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "dup.yml").write_text(
                "---\nname: CI\nname: Duplicate\n",
                encoding="utf-8",
            )
            result = _run_lint_func("check_workflow_yaml", tmp)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate key", result.stderr)

    def test_check_workflow_yaml_validates_yaml_extension(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            workflows = tmp / ".github" / "workflows"
            workflows.mkdir(parents=True)
            workflow_file = workflows / "extra.yaml"
            workflow_file.write_text(
                "---\nname: Extra\non:\n  push:\njobs: {}\n",
                encoding="utf-8",
            )
            ok_res = _run_lint_func("check_workflow_yaml", tmp)
            self.assertEqual(
                ok_res.returncode,
                0,
                msg=f"stdout={ok_res.stdout}\nstderr={ok_res.stderr}",
            )

            workflow_file.write_text(
                "---\nname: Extra\njobs:\n  a: {}\n  a: {}\n",
                encoding="utf-8",
            )
            bad_res = _run_lint_func("check_workflow_yaml", tmp)
        self.assertNotEqual(bad_res.returncode, 0)
        self.assertIn("duplicate key", bad_res.stderr)

    def test_check_systemd_units_accepts_repo_units(self) -> None:
        expected_count = len(_discover_repo_systemd_units())
        self.assertGreater(expected_count, 0)
        result = _run_lint_func("check_systemd_units", REPO_ROOT)
        self.assertEqual(
            result.returncode,
            0,
            msg=f"stdout={result.stdout}\nstderr={result.stderr}",
        )
        self.assertIn(
            f"Verified {expected_count} systemd unit files.",
            result.stdout,
        )

    def test_check_systemd_units_rejects_exec_strat_typo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            _copy_systemd_units(tmp)
            unit = (
                tmp
                / "roles"
                / "bootloader"
                / "files"
                / "update-bootloader.service"
            )
            content = unit.read_text(encoding="utf-8")
            self.assertIn("ExecStart=", content)
            unit.write_text(
                content.replace("ExecStart=", "ExecStrat=", 1),
                encoding="utf-8",
            )
            result = _run_lint_func("check_systemd_units", tmp)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ExecStrat", result.stderr)

    def test_check_systemd_units_rejects_on_boot_second_typo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            _copy_systemd_units(tmp)
            unit = (
                tmp
                / "roles"
                / "ansible_pull"
                / "files"
                / "ansible-pull.timer"
            )
            content = unit.read_text(encoding="utf-8")
            self.assertIn("OnBootSec=", content)
            unit.write_text(
                content.replace("OnBootSec=", "OnBootSecond=", 1),
                encoding="utf-8",
            )
            result = _run_lint_func("check_systemd_units", tmp)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("OnBootSecond", result.stderr)

    def test_check_systemd_units_rejects_typoed_exec_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            _copy_systemd_units(tmp)
            unit = (
                tmp
                / "roles"
                / "bootloader"
                / "files"
                / "update-bootloader.service"
            )
            content = unit.read_text(encoding="utf-8")
            self.assertIn("update-bootloader.sh", content)
            unit.write_text(
                content.replace(
                    "update-bootloader.sh",
                    "update-bootlaoder.sh",
                    1,
                ),
                encoding="utf-8",
            )
            result = _run_lint_func("check_systemd_units", tmp)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("update-bootlaoder.sh", result.stderr)

    def test_check_systemd_units_rejects_usr_bin_nft(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            _copy_systemd_units(tmp)
            unit = (
                tmp
                / "roles"
                / "nginx"
                / "files"
                / "nginx-edge-firewall.service"
            )
            content = unit.read_text(encoding="utf-8")
            self.assertIn("/usr/sbin/nft", content)
            unit.write_text(
                content.replace("/usr/sbin/nft", "/usr/bin/nft"),
                encoding="utf-8",
            )
            result = _run_lint_func("check_systemd_units", tmp)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("/usr/bin/nft", result.stderr)

    def test_check_systemd_units_passes_recursive_errors_no(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            _copy_systemd_units(tmp)
            args_log = tmp / "systemd-analyze.args"
            fake_bin = tmp / "bin"
            fake_bin.mkdir()
            fake_sa = fake_bin / "systemd-analyze"
            fake_sa.write_text(
                "#!/usr/bin/env bash\n"
                f'printf "%s\\n" "$@" > "{args_log}"\n'
                'echo "ansible-pull.service: Command '
                "/usr/local/bin/ansible-pull-check.sh "
                'is not executable: No such file or directory" >&2\n'
                "exit 1\n",
                encoding="utf-8",
            )
            fake_sa.chmod(fake_sa.stat().st_mode | stat.S_IXUSR)

            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
            result = _run_lint_func("check_systemd_units", tmp, env=env)
            recorded = args_log.read_text(encoding="utf-8").splitlines()

        self.assertEqual(
            result.returncode,
            0,
            msg=f"stdout={result.stdout}\nstderr={result.stderr}",
        )
        self.assertEqual(
            recorded[:3],
            ["verify", "--man=no", "--recursive-errors=no"],
        )
        expected_units = [
            str(p.relative_to(REPO_ROOT))
            for p in _discover_repo_systemd_units()
        ]
        self.assertEqual(recorded[3:], expected_units)

    def test_recursive_errors_no_ignores_unrelated_host_units(self) -> None:
        if shutil.which("systemd-analyze") is None:
            self.skipTest("systemd-analyze is not installed")
        with tempfile.TemporaryDirectory() as tmp_str:
            root = Path(tmp_str)
            sysdir = root / "usr" / "lib" / "systemd" / "system"
            etcdir = root / "etc" / "systemd" / "system"
            sysdir.mkdir(parents=True)
            etcdir.mkdir(parents=True)

            targets = (
                "sysinit.target",
                "basic.target",
                "timers.target",
                "multi-user.target",
                "network-online.target",
                "shutdown.target",
                "slices.target",
                "system.slice",
                "-.slice",
            )
            for name in targets:
                (sysdir / name).write_text(
                    f"[Unit]\nDescription={name}\n",
                    encoding="utf-8",
                )

            wants = sysdir / "timers.target.wants"
            wants.mkdir()
            (sysdir / "xfs_scrub_all.timer").write_text(
                "[Unit]\nDescription=XFS scrub timer\n"
                "[Timer]\nOnCalendar=weekly\n",
                encoding="utf-8",
            )
            (sysdir / "xfs_scrub_all.service").write_text(
                "[Unit]\nDescription=XFS scrub\n"
                "[Service]\nSlice=system-xfs_scrub.slice\n"
                "RemovedHostOption=yes\nExecStart=/bin/true\n",
                encoding="utf-8",
            )
            (sysdir / "system-xfs_scrub.slice").write_text(
                "[Unit]\nDescription=XFS scrub slice\n"
                "[Slice]\nRemovedSliceOption=yes\n",
                encoding="utf-8",
            )
            (wants / "xfs_scrub_all.timer").symlink_to(
                "../xfs_scrub_all.timer"
            )

            bin_dir = root / "usr" / "bin"
            bin_dir.mkdir(parents=True)
            (root / "bin").symlink_to("usr/bin")
            for prog in ("true", "flock"):
                prog_path = bin_dir / prog
                prog_path.write_text("#!/bin/sh\n", encoding="utf-8")
                prog_path.chmod(prog_path.stat().st_mode | stat.S_IXUSR)

            unit_names: list[str] = []
            for ext in ("*.service", "*.timer", "*.path", "*.socket"):
                for src in sorted((REPO_ROOT / "roles").rglob(ext)):
                    shutil.copy2(src, etcdir / src.name)
                    unit_names.append(src.name)

            with_rec = subprocess.run(
                [
                    "systemd-analyze",
                    "verify",
                    "--man=no",
                    f"--root={root}",
                    *unit_names,
                ],
                capture_output=True,
                check=False,
                text=True,
            )
            without_rec = subprocess.run(
                [
                    "systemd-analyze",
                    "verify",
                    "--man=no",
                    "--recursive-errors=no",
                    f"--root={root}",
                    *unit_names,
                ],
                capture_output=True,
                check=False,
                text=True,
            )

        with_rec_out = with_rec.stdout + with_rec.stderr
        without_rec_out = without_rec.stdout + without_rec.stderr
        self.assertIn("xfs_scrub_all.service", with_rec_out)
        self.assertIn("system-xfs_scrub.slice", with_rec_out)
        self.assertNotIn("xfs_scrub_all.service", without_rec_out)
        self.assertNotIn("system-xfs_scrub.slice", without_rec_out)

    def test_find_test_python_skips_yaml_only_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            fake_bin = tmp / "bin"
            fake_bin.mkdir()
            fake_py = fake_bin / "python3"
            fake_py.write_text(
                "#!/usr/bin/env bash\n"
                'if [[ "${1:-}" == "-c" && "${2:-}" == "import yaml" ]]; '
                "then\n"
                "    exit 0\n"
                "fi\n"
                "exit 1\n",
                encoding="utf-8",
            )
            fake_py.chmod(fake_py.stat().st_mode | stat.S_IXUSR)

            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"

            yaml_res = _run_lint_func("find_yaml_python", tmp, env=env)
            self.assertEqual(yaml_res.returncode, 0, msg=yaml_res.stderr)
            self.assertEqual(yaml_res.stdout.strip(), "python3")

            sys_has_both = (
                subprocess.run(
                    ["/usr/bin/python3", "-c", "import jinja2, yaml"],
                    env=env,
                    capture_output=True,
                    check=False,
                ).returncode
                == 0
            )
            test_res = _run_lint_func("find_test_python", tmp, env=env)
            if sys_has_both:
                self.assertEqual(test_res.returncode, 0, msg=test_res.stderr)
                self.assertEqual(test_res.stdout.strip(), "/usr/bin/python3")
            else:
                self.assertNotEqual(test_res.returncode, 0)
                self.assertIn("python3-yaml", test_res.stderr)
                self.assertIn("python3-jinja2", test_res.stderr)

    def test_check_python_tests_rejects_unused_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            (tmp / "tests").mkdir()
            (tmp / "roles").mkdir()
            (tmp / "tests" / "test_unused.py").write_text(
                "import os\n",
                encoding="utf-8",
            )
            result = _run_lint_func("check_python_tests", tmp)
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("F401", output)

    def test_check_python_tests_rejects_type_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            (tmp / "tests").mkdir()
            (tmp / "roles").mkdir()
            (tmp / "tests" / "test_type_err.py").write_text(
                'x: int = "not-an-int"\n',
                encoding="utf-8",
            )
            result = _run_lint_func("check_python_tests", tmp)
            cache_exists = (tmp / ".mypy_cache").exists()
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Incompatible types", output)
        self.assertFalse(cache_exists)

    def test_check_python_tests_rejects_untyped_function(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            (tmp / "tests").mkdir()
            (tmp / "roles").mkdir()
            (tmp / "tests" / "test_untyped.py").write_text(
                "def add_one(x):\n    return x + 1\n",
                encoding="utf-8",
            )
            result = _run_lint_func("check_python_tests", tmp)
            cache_exists = (tmp / ".mypy_cache").exists()
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no-untyped-def", output)
        self.assertFalse(cache_exists)

    def test_check_python_tests_clean_fixture_leaves_no_mypy_cache(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            (tmp / "tests").mkdir()
            (tmp / "roles").mkdir()
            (tmp / "tests" / "test_clean.py").write_text(
                "x: int = 1\n",
                encoding="utf-8",
            )
            result = _run_lint_func("check_python_tests", tmp)
            cache_exists = (tmp / ".mypy_cache").exists()
        self.assertEqual(
            result.returncode,
            0,
            msg=f"stdout={result.stdout}\nstderr={result.stderr}",
        )
        self.assertFalse(cache_exists)

    def test_check_python_tests_reports_missing_flake8_or_mypy(self) -> None:
        bash_bin = shutil.which("bash")
        self.assertIsNotNone(bash_bin)
        assert bash_bin is not None
        for missing_tool in ("flake8", "mypy"):
            with self.subTest(missing_tool=missing_tool):
                with tempfile.TemporaryDirectory() as tmp_str:
                    tmp = Path(tmp_str)
                    fake_bin = tmp / "bin"
                    fake_bin.mkdir()
                    (fake_bin / "bash").symlink_to(bash_bin)
                    other_tool = (
                        "mypy" if missing_tool == "flake8" else "flake8"
                    )
                    stub = fake_bin / other_tool
                    stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                    stub.chmod(stub.stat().st_mode | stat.S_IXUSR)

                    env = os.environ.copy()
                    env["PATH"] = str(fake_bin)
                    result = _run_lint_func(
                        "check_python_tests",
                        tmp,
                        env=env,
                    )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(missing_tool, result.stderr)

    def test_run_unit_tests_invokes_parallel_runner_and_forwards_jobs(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            fake_bin = tmp / "bin"
            fake_bin.mkdir()
            record_file = tmp / "invocations.log"
            fake_py = fake_bin / "python3"
            fake_py.write_text(
                "#!/usr/bin/env bash\n"
                'if [[ "${1:-}" == "-c" ]]; then\n'
                "    exit 0\n"
                "fi\n"
                f'printf "PYTHONDONTWRITEBYTECODE=%s\\n" '
                f'"${{PYTHONDONTWRITEBYTECODE:-}}" > "{record_file}"\n'
                f'printf "%s\\n" "$@" >> "{record_file}"\n',
                encoding="utf-8",
            )
            fake_py.chmod(fake_py.stat().st_mode | stat.S_IXUSR)

            base_env = os.environ.copy()
            base_env["PATH"] = f"{fake_bin}:{base_env.get('PATH', '')}"
            base_env.pop("TEST_JOBS", None)

            default_res = _run_lint_func("run_unit_tests", tmp, env=base_env)
            default_lines = record_file.read_text(
                encoding="utf-8"
            ).splitlines()

            jobs_env = base_env.copy()
            jobs_env["TEST_JOBS"] = "3"
            jobs_res = _run_lint_func("run_unit_tests", tmp, env=jobs_env)
            jobs_lines = record_file.read_text(encoding="utf-8").splitlines()

        self.assertEqual(default_res.returncode, 0, msg=default_res.stderr)
        self.assertEqual(
            default_lines,
            ["PYTHONDONTWRITEBYTECODE=1", "tests/run_tests.py"],
        )
        self.assertEqual(jobs_res.returncode, 0, msg=jobs_res.stderr)
        self.assertEqual(
            jobs_lines,
            [
                "PYTHONDONTWRITEBYTECODE=1",
                "tests/run_tests.py",
                "--jobs",
                "3",
            ],
        )


if __name__ == "__main__":
    unittest.main()
