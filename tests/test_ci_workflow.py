#!/usr/bin/env python3
"""Regression tests for .github/workflows/ci.yml."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"
README_PATH = REPO_ROOT / "README.md"


def _load_ci_workflow() -> dict[object, object]:
    with CI_WORKFLOW_PATH.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    assert isinstance(data, dict)
    return data


def _extract_apt_install_packages(run_cmd: str) -> list[str]:
    joined = re.sub(r"\\\n", " ", run_cmd)
    packages: list[str] = []
    for line in joined.splitlines():
        tokens = shlex.split(line, comments=True)
        for idx, token in enumerate(tokens):
            if token != "apt-get":
                continue
            scan = idx + 1
            while scan < len(tokens) and (
                tokens[scan].startswith("-") or "$" in tokens[scan]
            ):
                scan += 1
            if scan >= len(tokens) or tokens[scan] != "install":
                continue
            for arg in tokens[scan + 1:]:
                if arg in ("&&", "||", ";", "|", "&"):
                    break
                if arg.startswith("-") or "$" in arg or "=" in arg:
                    continue
                packages.append(arg)
    return packages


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
        self.assertIn("schedule", triggers)
        self.assertIn("workflow_dispatch", triggers)
        push_config = triggers["push"]
        self.assertIsInstance(push_config, dict)
        assert isinstance(push_config, dict)
        self.assertEqual(push_config.get("branches"), ["main"])

        schedule_config = triggers["schedule"]
        self.assertIsInstance(schedule_config, list)
        assert isinstance(schedule_config, list)
        self.assertEqual(schedule_config, [{"cron": "0 6 * * *"}])

    def test_ci_job_skips_schedule_events(self) -> None:
        workflow = _load_ci_workflow()
        jobs = workflow.get("jobs")
        self.assertIsInstance(jobs, dict)
        assert isinstance(jobs, dict)

        ci_job = jobs.get("ci")
        self.assertIsInstance(ci_job, dict)
        assert isinstance(ci_job, dict)
        self.assertEqual(
            ci_job.get("if"),
            "${{ github.event_name != 'schedule' }}",
        )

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

    def test_apt_steps_declare_python_test_packages(self) -> None:
        workflow = _load_ci_workflow()
        jobs = workflow.get("jobs")
        self.assertIsInstance(jobs, dict)
        assert isinstance(jobs, dict)

        ci_job = jobs.get("ci")
        self.assertIsInstance(ci_job, dict)
        assert isinstance(ci_job, dict)
        steps = ci_job.get("steps", [])
        self.assertIsInstance(steps, list)
        assert isinstance(steps, list)

        required_packages = (
            "python3-jinja2",
            "python3-yaml",
        )
        apt_install_steps = 0
        for step in steps:
            if not isinstance(step, dict):
                continue
            run_cmd = step.get("run")
            if (
                not isinstance(run_cmd, str)
                or "apt-get install" not in run_cmd
            ):
                continue
            apt_install_steps += 1
            for pkg in required_packages:
                self.assertIn(
                    pkg,
                    run_cmd,
                    msg=f"Job ci apt-get step must declare {pkg}",
                )
        self.assertGreater(apt_install_steps, 0)

    def test_apt_steps_declare_python_lint_packages(self) -> None:
        workflow = _load_ci_workflow()
        jobs = workflow.get("jobs")
        self.assertIsInstance(jobs, dict)
        assert isinstance(jobs, dict)

        ci_job = jobs.get("ci")
        self.assertIsInstance(ci_job, dict)
        assert isinstance(ci_job, dict)
        steps = ci_job.get("steps", [])
        self.assertIsInstance(steps, list)
        assert isinstance(steps, list)

        required_packages = (
            "flake8",
            "mypy",
        )
        apt_install_steps = 0
        for step in steps:
            if not isinstance(step, dict):
                continue
            run_cmd = step.get("run")
            if (
                not isinstance(run_cmd, str)
                or "apt-get install" not in run_cmd
            ):
                continue
            apt_install_steps += 1
            for pkg in required_packages:
                self.assertIn(
                    pkg,
                    run_cmd,
                    msg=f"Job ci apt-get step must declare {pkg}",
                )
        self.assertGreater(apt_install_steps, 0)

    def test_readme_validation_lists_all_ci_apt_packages(self) -> None:
        workflow = _load_ci_workflow()
        jobs = workflow.get("jobs")
        self.assertIsInstance(jobs, dict)
        assert isinstance(jobs, dict)

        ci_job = jobs.get("ci")
        self.assertIsInstance(ci_job, dict)
        assert isinstance(ci_job, dict)
        steps = ci_job.get("steps", [])
        self.assertIsInstance(steps, list)
        assert isinstance(steps, list)

        ci_packages: list[str] = []
        for step in steps:
            if not isinstance(step, dict):
                continue
            run_cmd = step.get("run")
            if isinstance(run_cmd, str) and "apt-get" in run_cmd:
                ci_packages.extend(_extract_apt_install_packages(run_cmd))
        self.assertGreater(len(ci_packages), 0)

        readme_text = README_PATH.read_text(encoding="utf-8")
        match = re.search(
            r"^## Validation\n(.*?)(?=^## |\Z)",
            readme_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(match, msg="README.md must have ## Validation")
        assert match is not None
        validation_section = match.group(1)

        for pkg in ci_packages:
            self.assertIn(
                f"`{pkg}`",
                validation_section,
                msg=(
                    f"README.md ## Validation must list CI package {pkg}"
                ),
            )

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

    def test_lint_and_unit_test_steps_share_usr_bin_path(self) -> None:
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

        workflow_env = workflow.get("env")
        job_env = ci_job.get("env")
        target_cmds = ("./lint.sh --lint-only", "./lint.sh --tests-only")
        effective_paths: dict[str, str] = {}
        for step in steps:
            if not isinstance(step, dict):
                continue
            run_cmd = step.get("run")
            if not isinstance(run_cmd, str):
                continue
            cmd = run_cmd.strip()
            if cmd not in target_cmds:
                continue
            step_env = step.get("env")
            resolved_path: object = None
            for env_map in (step_env, job_env, workflow_env):
                if isinstance(env_map, dict) and "PATH" in env_map:
                    resolved_path = env_map["PATH"]
                    break
            self.assertIsInstance(
                resolved_path,
                str,
                msg=f"Step {cmd!r} must resolve a string PATH",
            )
            assert isinstance(resolved_path, str)
            effective_paths[cmd] = resolved_path

        self.assertEqual(set(effective_paths), set(target_cmds))
        lint_path = effective_paths["./lint.sh --lint-only"]
        test_path = effective_paths["./lint.sh --tests-only"]
        self.assertEqual(lint_path, test_path)

        entries = lint_path.split(":")
        self.assertEqual(entries[0], "/usr/bin")
        for entry in entries:
            self.assertNotIn("/opt/pipx", entry)

    def test_ci_job_excludes_cross_repo_drift_check(self) -> None:
        workflow = _load_ci_workflow()
        jobs = workflow.get("jobs")
        assert isinstance(jobs, dict)
        ci_job = jobs.get("ci")
        assert isinstance(ci_job, dict)
        steps = ci_job.get("steps")
        assert isinstance(steps, list)

        for step in steps:
            if not isinstance(step, dict):
                continue
            run_cmd = step.get("run")
            if isinstance(run_cmd, str):
                self.assertNotIn("check_overlay_allowlist.py", run_cmd)
            step_with = step.get("with")
            if isinstance(step_with, dict):
                self.assertNotIn(
                    step_with.get("repository"),
                    (
                        "compact-orb/fluffy-couscous",
                        "compact-orb/solid-octo-couscous",
                    ),
                )

    def test_ansible_pull_parity_job_is_isolated_and_checks_shared_files(
        self,
    ) -> None:
        workflow = _load_ci_workflow()
        jobs = workflow.get("jobs")
        assert isinstance(jobs, dict)
        parity_job = jobs.get("ansible-pull-parity")
        self.assertIsInstance(parity_job, dict)
        assert isinstance(parity_job, dict)

        self.assertEqual(parity_job.get("timeout-minutes"), 10)
        self.assertEqual(
            parity_job.get("continue-on-error"),
            "${{ github.event_name == 'pull_request' }}",
        )
        self.assertNotIn("if", parity_job)

        steps = parity_job.get("steps")
        self.assertIsInstance(steps, list)
        assert isinstance(steps, list)

        self_checkout_idx = -1
        cross_checkout_idx = -1
        parity_idx = -1
        cross_checkout_step: dict[object, object] | None = None
        parity_step: dict[object, object] | None = None
        parity_cmd = ""

        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            step_with = step.get("with")
            if step.get("uses") == "actions/checkout@v7":
                if (
                    isinstance(step_with, dict)
                    and step_with.get("repository")
                    == "compact-orb/solid-octo-couscous"
                ):
                    cross_checkout_idx = idx
                    cross_checkout_step = step
                else:
                    self_checkout_idx = idx
            run_cmd = step.get("run")
            if isinstance(run_cmd, str) and "diff --unified" in run_cmd:
                parity_idx = idx
                parity_step = step
                parity_cmd = run_cmd

        self.assertGreaterEqual(self_checkout_idx, 0)
        self.assertIsNotNone(cross_checkout_step)
        assert cross_checkout_step is not None
        step_with = cross_checkout_step.get("with")
        assert isinstance(step_with, dict)
        self.assertEqual(step_with.get("fetch-depth"), 1)
        self.assertIs(step_with.get("persist-credentials"), False)
        checkout_path = step_with.get("path")
        self.assertEqual(checkout_path, "solid-octo-couscous")

        self.assertGreater(cross_checkout_idx, self_checkout_idx)
        self.assertGreater(parity_idx, cross_checkout_idx)

        self.assertIsNotNone(parity_step)
        assert parity_step is not None
        parity_env = parity_step.get("env")
        self.assertIsInstance(parity_env, dict)
        assert isinstance(parity_env, dict)
        self.assertEqual(
            parity_env.get("EVENT_NAME"),
            "${{ github.event_name }}",
        )

        for shared_file in (
            "repo.asc",
            "github.asc",
            "ansible-pull-check.sh",
            "verified-ansible-pull",
        ):
            self.assertIn(shared_file, parity_cmd)
        self.assertIn(
            f"{checkout_path}/roles/ansible_pull/files/",
            parity_cmd,
        )

    def test_ansible_pull_parity_script_warns_on_pr_and_fails_on_push(
        self,
    ) -> None:
        workflow = _load_ci_workflow()
        jobs = workflow.get("jobs")
        assert isinstance(jobs, dict)
        parity_job = jobs.get("ansible-pull-parity")
        assert isinstance(parity_job, dict)
        steps = parity_job.get("steps")
        assert isinstance(steps, list)

        parity_cmd = next(
            step["run"]
            for step in steps
            if isinstance(step, dict)
            and isinstance(step.get("run"), str)
            and "diff --unified" in step["run"]
        )
        shared_files = (
            "repo.asc",
            "github.asc",
            "ansible-pull-check.sh",
            "verified-ansible-pull",
        )

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            local_dir = tmp / "roles" / "ansible_pull" / "files"
            peer_dir = (
                tmp / "solid-octo-couscous" / "roles" / "ansible_pull" / "files"
            )
            local_dir.mkdir(parents=True)
            peer_dir.mkdir(parents=True)
            for name in shared_files:
                (local_dir / name).write_text("same\n", encoding="utf-8")
                (peer_dir / name).write_text("same\n", encoding="utf-8")

            env = os.environ.copy()
            env["EVENT_NAME"] = "push"
            clean = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", parity_cmd],
                cwd=tmp,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(clean.returncode, 0, msg=clean.stderr)
            self.assertNotIn("::warning::", clean.stdout)
            self.assertNotIn("::error::", clean.stdout)

            (peer_dir / "ansible-pull-check.sh").write_text(
                "drifted\n",
                encoding="utf-8",
            )

            env["EVENT_NAME"] = "pull_request"
            pr_drift = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", parity_cmd],
                cwd=tmp,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(pr_drift.returncode, 0, msg=pr_drift.stderr)
            self.assertIn("::warning::", pr_drift.stdout)
            self.assertNotIn("::error::", pr_drift.stdout)

            env["EVENT_NAME"] = "push"
            push_drift = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", parity_cmd],
                cwd=tmp,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(push_drift.returncode, 1, msg=push_drift.stderr)
            self.assertIn("::error::", push_drift.stdout)
            self.assertNotIn("::warning::", push_drift.stdout)

    def test_overlay_drift_job_is_isolated_and_uses_canonical_script(
        self,
    ) -> None:
        workflow = _load_ci_workflow()
        jobs = workflow.get("jobs")
        assert isinstance(jobs, dict)
        drift_job = jobs.get("overlay-allowlist-drift")
        self.assertIsInstance(drift_job, dict)
        assert isinstance(drift_job, dict)

        self.assertEqual(drift_job.get("timeout-minutes"), 10)
        self.assertEqual(
            drift_job.get("continue-on-error"),
            "${{ github.event_name == 'pull_request' }}",
        )
        self.assertNotIn("if", drift_job)

        steps = drift_job.get("steps")
        self.assertIsInstance(steps, list)
        assert isinstance(steps, list)

        self_checkout_idx = -1
        cross_checkout_idx = -1
        pyyaml_idx = -1
        drift_idx = -1
        cross_checkout_step: dict[object, object] | None = None
        drift_step: dict[object, object] | None = None
        drift_cmd = ""

        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            step_with = step.get("with")
            if step.get("uses") == "actions/checkout@v7":
                if (
                    isinstance(step_with, dict)
                    and step_with.get("repository")
                    == "compact-orb/fluffy-couscous"
                ):
                    cross_checkout_idx = idx
                    cross_checkout_step = step
                else:
                    self_checkout_idx = idx
            run_cmd = step.get("run")
            if isinstance(run_cmd, str):
                if "python3-yaml" in run_cmd and "apt-get install" in run_cmd:
                    pyyaml_idx = idx
                if "check_overlay_allowlist.py" in run_cmd:
                    drift_idx = idx
                    drift_step = step
                    drift_cmd = run_cmd

        self.assertGreaterEqual(self_checkout_idx, 0)
        self.assertIsNotNone(cross_checkout_step)
        assert cross_checkout_step is not None
        step_with = cross_checkout_step.get("with")
        assert isinstance(step_with, dict)
        self.assertEqual(step_with.get("fetch-depth"), 1)
        self.assertIs(step_with.get("persist-credentials"), False)
        checkout_path = step_with.get("path")
        self.assertEqual(checkout_path, "fluffy-couscous")

        self.assertGreater(cross_checkout_idx, self_checkout_idx)
        self.assertGreater(pyyaml_idx, -1)
        self.assertGreater(drift_idx, cross_checkout_idx)
        self.assertGreater(drift_idx, pyyaml_idx)

        self.assertIsNotNone(drift_step)
        assert drift_step is not None
        drift_env = drift_step.get("env")
        self.assertIsInstance(drift_env, dict)
        assert isinstance(drift_env, dict)
        self.assertEqual(
            drift_env.get("EVENT_NAME"),
            "${{ github.event_name }}",
        )

        self.assertIn("PYTHONDONTWRITEBYTECODE=1 python3", drift_cmd)
        self.assertIn(
            f"{checkout_path}/lib/check_overlay_allowlist.py",
            drift_cmd,
        )
        self.assertIn(
            "--defaults-file roles/portage/defaults/main.yml",
            drift_cmd,
        )
        self.assertIn(
            f"--mask-file {checkout_path}"
            "/portage/stage3/package.mask/overlays",
            drift_cmd,
        )
        self.assertIn(
            f"--unmask-file {checkout_path}"
            "/portage/stage3/package.unmask/overlays",
            drift_cmd,
        )
        self.assertIn("pull_request", drift_cmd)
        self.assertIn("--warn-only", drift_cmd)


if __name__ == "__main__":
    unittest.main()
