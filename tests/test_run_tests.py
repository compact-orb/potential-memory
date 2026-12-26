#!/usr/bin/env python3
"""Unit tests for tests/run_tests.py parallel unittest runner."""

from __future__ import annotations

import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests import run_tests


def _write_test_module(
    tests_dir: Path,
    filename: str,
    body: str,
) -> Path:
    path = tests_dir / filename
    path.write_text(body, encoding="utf-8")
    return path


class TestDiscoverModules(unittest.TestCase):
    """Tests for module discovery and largest-first ordering."""

    def test_orders_by_descending_size_then_ascending_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tests_dir = Path(tmp_str)
            _write_test_module(tests_dir, "test_small.py", "x = 1\n")
            _write_test_module(tests_dir, "test_large.py", "x = 1\n" * 40)
            _write_test_module(tests_dir, "test_tie_b.py", "x = 1\n" * 10)
            _write_test_module(tests_dir, "test_tie_a.py", "x = 1\n" * 10)
            _write_test_module(tests_dir, "helper.py", "x = 1\n" * 100)
            _write_test_module(tests_dir, "run_tests.py", "x = 1\n" * 100)

            modules = run_tests.discover_modules(tests_dir)

        self.assertEqual(
            modules,
            [
                "tests.test_large",
                "tests.test_tie_a",
                "tests.test_tie_b",
                "tests.test_small",
            ],
        )

    def test_returns_empty_list_when_no_test_modules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tests_dir = Path(tmp_str)
            _write_test_module(tests_dir, "helper.py", "x = 1\n")
            self.assertEqual(run_tests.discover_modules(tests_dir), [])


class TestResolveJobs(unittest.TestCase):
    """Tests for --jobs and TEST_JOBS validation and precedence."""

    def test_cli_jobs_overrides_test_jobs_env(self) -> None:
        self.assertEqual(
            run_tests.resolve_jobs("3", {"TEST_JOBS": "7"}),
            3,
        )

    def test_uses_test_jobs_env_when_cli_omitted(self) -> None:
        self.assertEqual(
            run_tests.resolve_jobs(None, {"TEST_JOBS": "2"}),
            2,
        )

    def test_defaults_to_cpu_count_when_unset_or_empty(self) -> None:
        with mock.patch.object(os, "cpu_count", return_value=4):
            self.assertEqual(run_tests.resolve_jobs(None, {}), 4)
            self.assertEqual(
                run_tests.resolve_jobs(None, {"TEST_JOBS": ""}),
                4,
            )
        with mock.patch.object(os, "cpu_count", return_value=None):
            self.assertEqual(run_tests.resolve_jobs(None, {}), 1)

    def test_rejects_invalid_cli_jobs(self) -> None:
        for bad in ("0", "-1", "-5", "abc", "1.5", ""):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, "--jobs"):
                    run_tests.resolve_jobs(bad, {})

    def test_rejects_invalid_test_jobs_env(self) -> None:
        for bad in ("0", "-1", "abc", "2.5"):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, "TEST_JOBS"):
                    run_tests.resolve_jobs(None, {"TEST_JOBS": bad})


class TestRunModuleIsolation(unittest.TestCase):
    """Tests for per-worker TMPDIR, bytecode, and GNUPGHOME isolation."""

    def test_isolates_tmpdir_sets_bytecode_and_strips_gnupghome(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            repo_root = Path(tmp_str)
            tests_dir = repo_root / "tests"
            tests_dir.mkdir()
            (tests_dir / "__init__.py").write_text("", encoding="utf-8")
            _write_test_module(
                tests_dir,
                "test_env.py",
                "import os\n"
                "import unittest\n"
                "from pathlib import Path\n\n"
                "class TestEnv(unittest.TestCase):\n"
                "    def test_env(self):\n"
                '        tmpdir = os.environ["TMPDIR"]\n'
                "        self.assertTrue(Path(tmpdir).is_dir())\n"
                '        self.assertEqual(\n'
                '            os.environ.get("ANSIBLE_LOCAL_TEMP"), tmpdir\n'
                "        )\n"
                '        self.assertEqual(\n'
                '            os.environ.get("PYTHONDONTWRITEBYTECODE"), "1"\n'
                "        )\n"
                '        self.assertNotIn("GNUPGHOME", os.environ)\n'
                '        print(f"TMPDIR={tmpdir}")\n',
            )

            with mock.patch.dict(
                os.environ,
                {"GNUPGHOME": "/tmp/leaked-gnupg"},
                clear=False,
            ):
                res1 = run_tests.run_module(
                    "tests.test_env",
                    repo_root=repo_root,
                )
                res2 = run_tests.run_module(
                    "tests.test_env",
                    repo_root=repo_root,
                )

        self.assertEqual(res1.returncode, 0, msg=res1.stderr)
        self.assertEqual(res2.returncode, 0, msg=res2.stderr)
        self.assertEqual(res1.test_count, 1)
        self.assertEqual(res2.test_count, 1)
        dir1 = res1.stdout.strip().removeprefix("TMPDIR=")
        dir2 = res2.stdout.strip().removeprefix("TMPDIR=")
        self.assertNotEqual(dir1, dir2)
        self.assertFalse(Path(dir1).exists())
        self.assertFalse(Path(dir2).exists())


class TestRunnerMain(unittest.TestCase):
    """End-to-end tests for main() summary, failure replay, and errors."""

    def test_success_summary_and_worker_clamping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            repo_root = Path(tmp_str)
            tests_dir = repo_root / "tests"
            tests_dir.mkdir()
            (tests_dir / "__init__.py").write_text("", encoding="utf-8")
            _write_test_module(
                tests_dir,
                "test_one.py",
                "import unittest\n"
                "class T1(unittest.TestCase):\n"
                "    def test_a(self): pass\n"
                "    def test_b(self): pass\n",
            )
            _write_test_module(
                tests_dir,
                "test_two.py",
                "import unittest\n"
                "class T2(unittest.TestCase):\n"
                "    def test_c(self): pass\n",
            )

            stdout = io.StringIO()
            stderr = io.StringIO()
            with (
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
            ):
                rc = run_tests.main(
                    ["--jobs", "8"],
                    tests_dir=tests_dir,
                    repo_root=repo_root,
                )

        self.assertEqual(rc, 0, msg=stderr.getvalue())
        self.assertEqual(stderr.getvalue(), "")
        out = stdout.getvalue().strip()
        self.assertIn("Ran 3 tests across 2 modules in ", out)
        self.assertIn("(2 workers) - OK", out)

    def test_failure_replays_in_alphabetical_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            repo_root = Path(tmp_str)
            tests_dir = repo_root / "tests"
            tests_dir.mkdir()
            (tests_dir / "__init__.py").write_text("", encoding="utf-8")
            _write_test_module(
                tests_dir,
                "test_zeta.py",
                "import unittest\n"
                "class TZ(unittest.TestCase):\n"
                "    def test_fail_z(self):\n"
                '        print("ZETA_STDOUT")\n'
                '        self.fail("ZETA_FAILURE")\n',
            )
            _write_test_module(
                tests_dir,
                "test_alpha.py",
                "import time\n"
                "import unittest\n"
                "class TA(unittest.TestCase):\n"
                "    def test_fail_a(self):\n"
                "        time.sleep(0.05)\n"
                '        print("ALPHA_STDOUT")\n'
                '        self.fail("ALPHA_FAILURE")\n',
            )

            stdout = io.StringIO()
            stderr = io.StringIO()
            with (
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
            ):
                rc = run_tests.main(
                    ["--jobs", "2"],
                    tests_dir=tests_dir,
                    repo_root=repo_root,
                )

        self.assertEqual(rc, 1)
        err = stderr.getvalue()
        alpha_hdr = err.index("--- FAILED: tests.test_alpha ")
        zeta_hdr = err.index("--- FAILED: tests.test_zeta ")
        self.assertLess(alpha_hdr, zeta_hdr)
        self.assertIn("ALPHA_STDOUT", err)
        self.assertIn("ALPHA_FAILURE", err)
        self.assertIn("ZETA_STDOUT", err)
        self.assertIn("ZETA_FAILURE", err)
        self.assertIn(
            "tests.test_alpha, tests.test_zeta",
            err,
        )

    def test_zero_modules_exits_nonzero_with_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            repo_root = Path(tmp_str)
            tests_dir = repo_root / "tests"
            tests_dir.mkdir()

            stdout = io.StringIO()
            stderr = io.StringIO()
            with (
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
            ):
                rc = run_tests.main(
                    [],
                    tests_dir=tests_dir,
                    repo_root=repo_root,
                )

        self.assertEqual(rc, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("No test_*.py modules found", stderr.getvalue())

    def test_invalid_jobs_exits_nonzero_with_error(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            rc = run_tests.main(["--jobs", "0"])

        self.assertEqual(rc, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("Invalid --jobs value", stderr.getvalue())

    def test_invalid_test_jobs_env_exits_nonzero_with_error(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"TEST_JOBS": "nope"}, clear=False),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            rc = run_tests.main([])

        self.assertEqual(rc, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("Invalid TEST_JOBS value", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
