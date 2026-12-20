#!/usr/bin/env python3
"""Regression tests for .github/workflows/ci.yml."""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"
LINT_SCRIPT_PATH = REPO_ROOT / "lint.sh"


def _load_ci_workflow() -> dict[object, object]:
    with CI_WORKFLOW_PATH.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    assert isinstance(data, dict)
    return data


class TestCiWorkflow(unittest.TestCase):
    """Tests for GitHub Actions CI trigger and concurrency configuration."""

    def test_push_trigger_is_restricted_to_main(self) -> None:
        workflow = _load_ci_workflow()
        # PyYAML (YAML 1.1) parses an unquoted `on:` key as boolean True.
        triggers = workflow["on"] if "on" in workflow else workflow[True]
        self.assertIsInstance(triggers, dict)
        assert isinstance(triggers, dict)

        self.assertIn("pull_request", triggers)
        self.assertIn("push", triggers)
        push_config = triggers["push"]
        self.assertIsInstance(push_config, dict)
        assert isinstance(push_config, dict)
        self.assertEqual(push_config.get("branches"), ["main"])

    def test_concurrency_cancels_only_pull_request_runs(self) -> None:
        workflow = _load_ci_workflow()
        self.assertIn("concurrency", workflow)
        concurrency = workflow["concurrency"]
        self.assertIsInstance(concurrency, dict)
        assert isinstance(concurrency, dict)

        self.assertEqual(
            concurrency.get("group"),
            "${{ github.workflow }}-"
            "${{ github.event.pull_request.number || github.ref }}",
        )
        self.assertEqual(
            concurrency.get("cancel-in-progress"),
            "${{ github.event_name == 'pull_request' }}",
        )

    def test_all_execution_jobs_declare_timeout_minutes(self) -> None:
        workflow = _load_ci_workflow()
        jobs = workflow.get("jobs")
        self.assertIsInstance(jobs, dict)
        assert isinstance(jobs, dict)

        exec_jobs = 0
        for job_id, job in jobs.items():
            self.assertIsInstance(job, dict)
            assert isinstance(job, dict)
            if "uses" in job:
                continue
            exec_jobs += 1
            timeout = job.get("timeout-minutes")
            self.assertIsInstance(
                timeout,
                int,
                msg=f"Job {job_id} must declare integer timeout-minutes",
            )
            self.assertNotIsInstance(timeout, bool)
            assert isinstance(timeout, int)
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, 60)
        self.assertGreater(exec_jobs, 0)

    def test_apt_steps_configure_retries_and_noninteractive(self) -> None:
        workflow = _load_ci_workflow()
        jobs = workflow.get("jobs")
        self.assertIsInstance(jobs, dict)
        assert isinstance(jobs, dict)

        required_tokens = (
            "Acquire::Retries=5",
            "Acquire::http::Timeout=30",
            "Acquire::https::Timeout=30",
            "DPkg::Lock::Timeout=60",
            "DEBIAN_FRONTEND=noninteractive",
        )
        apt_steps = 0
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                continue
            steps = job.get("steps", [])
            if not isinstance(steps, list):
                continue
            for step in steps:
                if not isinstance(step, dict):
                    continue
                run_cmd = step.get("run")
                if not isinstance(run_cmd, str) or "apt-get" not in run_cmd:
                    continue
                apt_steps += 1
                for token in required_tokens:
                    self.assertIn(
                        token,
                        run_cmd,
                        msg=(
                            f"Job {job_id} apt-get step must configure "
                            f"{token}"
                        ),
                    )
        self.assertGreater(apt_steps, 0)

    def test_unit_test_step_uses_lint_sh_tests_only(self) -> None:
        workflow = _load_ci_workflow()
        jobs = workflow.get("jobs")
        self.assertIsInstance(jobs, dict)
        assert isinstance(jobs, dict)

        ci_job = jobs.get("ci")
        self.assertIsInstance(ci_job, dict)
        assert isinstance(ci_job, dict)
        steps = ci_job.get("steps")
        self.assertIsInstance(steps, list)
        assert isinstance(steps, list)

        run_commands = [
            step.get("run", "").strip()
            for step in steps
            if isinstance(step, dict) and isinstance(step.get("run"), str)
        ]
        self.assertIn("./lint.sh --lint-only", run_commands)
        self.assertIn("./lint.sh --tests-only", run_commands)
        for cmd in run_commands:
            self.assertNotIn("python3 -m unittest", cmd)

    def test_lint_sh_rejects_unknown_and_combined_flags(self) -> None:
        invalid_arg_sets = (
            ("--unknown",),
            ("--lint-only", "--tests-only"),
            ("--tests-only", "--lint-only"),
            ("--lint-only", "--extra"),
            ("--tests-only", "--extra"),
        )
        for args in invalid_arg_sets:
            with self.subTest(args=args):
                res = subprocess.run(
                    [str(LINT_SCRIPT_PATH), *args],
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                self.assertEqual(res.returncode, 2)
                self.assertIn("Usage:", res.stderr)


if __name__ == "__main__":
    unittest.main()
