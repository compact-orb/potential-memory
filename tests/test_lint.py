#!/usr/bin/env python3
"""Unit tests for lint.sh CLI argument parsing and help output."""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "lint.sh"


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


if __name__ == "__main__":
    unittest.main()
