#!/usr/bin/env python3
"""Regression tests for .github/workflows/ci.yml."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"
LINT_SCRIPT_PATH = REPO_ROOT / "lint.sh"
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
            str(LINT_SCRIPT_PATH),
        ],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _copy_systemd_units(dest_root: Path) -> None:
    for ext in ("*.service", "*.timer", "*.path", "*.socket"):
        for src in (REPO_ROOT / "roles").rglob(ext):
            rel = src.relative_to(REPO_ROOT)
            dst = dest_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)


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
        result = _run_lint_func("check_systemd_units", REPO_ROOT)
        self.assertEqual(
            result.returncode,
            0,
            msg=f"stdout={result.stdout}\nstderr={result.stderr}",
        )
        self.assertIn("Verified 9 systemd unit files.", result.stdout)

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
        self.assertEqual(len(recorded), 12)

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


if __name__ == "__main__":
    unittest.main()
