#!/usr/bin/env python3
"""Stdlib-only parallel runner for offline Python unittest modules."""

from __future__ import annotations

import argparse
import concurrent.futures
import os
import re
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = Path(__file__).resolve().parent
RAN_RE = re.compile(r"^Ran (\d+) tests? in ", re.MULTILINE)


@dataclass(frozen=True)
class ModuleResult:
    """Captured execution outcome for a single unittest module."""

    module: str
    returncode: int
    duration: float
    test_count: int
    stdout: str
    stderr: str


def discover_modules(tests_dir: Path = TESTS_DIR) -> list[str]:
    """Return discovered tests.test_* module names ordered largest first."""
    paths = sorted(
        tests_dir.glob("test_*.py"),
        key=lambda p: (-p.stat().st_size, p.name),
    )
    return [f"tests.{path.stem}" for path in paths]


def _parse_positive_int(raw: str, source: str) -> int:
    """Parse a strictly positive integer or raise ValueError."""
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(
            f"Invalid {source} value {raw!r}: must be a positive integer"
        ) from exc
    if value <= 0:
        raise ValueError(
            f"Invalid {source} value {raw!r}: must be a positive integer"
        )
    return value


def resolve_jobs(
    cli_jobs: str | None,
    env: Mapping[str, str] | None = None,
) -> int:
    """Resolve requested worker count from --jobs, TEST_JOBS, or CPU count."""
    if cli_jobs is not None:
        return _parse_positive_int(cli_jobs, "--jobs")
    environ = os.environ if env is None else env
    env_jobs = environ.get("TEST_JOBS")
    if env_jobs:
        return _parse_positive_int(env_jobs, "TEST_JOBS")
    return os.cpu_count() or 1


def run_module(
    module: str,
    repo_root: Path = REPO_ROOT,
) -> ModuleResult:
    """Execute one unittest module in an isolated temp and GPG environment."""
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="pm-") as tmp_dir:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["TMPDIR"] = tmp_dir
        env["ANSIBLE_LOCAL_TEMP"] = tmp_dir
        env.pop("GNUPGHOME", None)
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", module],
            capture_output=True,
            check=False,
            cwd=repo_root,
            env=env,
            text=True,
        )
    elapsed = time.monotonic() - start
    match = RAN_RE.search(proc.stderr)
    count = int(match.group(1)) if match else 0
    return ModuleResult(
        module=module,
        returncode=proc.returncode,
        duration=elapsed,
        test_count=count,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the parallel test runner."""
    parser = argparse.ArgumentParser(
        description="Run tests/test_*.py modules in parallel using stdlib."
    )
    parser.add_argument(
        "-j",
        "--jobs",
        default=None,
        help="Worker process count (default: TEST_JOBS or CPU count).",
        metavar="N",
        type=str,
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Print per-module completion timings.",
    )
    return parser.parse_args(argv)


def _report_failures(
    failures: list[ModuleResult],
    total_modules: int,
    total_tests: int,
    elapsed: float,
    workers: int,
) -> None:
    """Replay failing module output in alphabetical order to stderr."""
    for res in failures:
        print(
            f"\n--- FAILED: {res.module} (exit {res.returncode}, "
            f"{res.duration:.2f}s) ---",
            file=sys.stderr,
        )
        if res.stdout:
            print(res.stdout, end="", file=sys.stderr)
        if res.stderr:
            print(res.stderr, end="", file=sys.stderr)
    failed_names = ", ".join(r.module for r in failures)
    print(
        f"\nFAILED: {len(failures)}/{total_modules} modules failed "
        f"({total_tests} tests in {elapsed:.2f}s, {workers} workers): "
        f"{failed_names}",
        file=sys.stderr,
    )


def main(
    argv: list[str] | None = None,
    tests_dir: Path = TESTS_DIR,
    repo_root: Path = REPO_ROOT,
) -> int:
    """Discover and execute all offline Python unittest modules in parallel."""
    args = parse_args(argv)
    try:
        requested_workers = resolve_jobs(args.jobs)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    modules = discover_modules(tests_dir)
    if not modules:
        print("ERROR: No test_*.py modules found under tests/", file=sys.stderr)
        return 1

    workers = min(requested_workers, len(modules))

    start = time.monotonic()
    results: list[ModuleResult] = []
    with concurrent.futures.ThreadPoolExecutor(
        max_workers=workers
    ) as executor:
        futures = {
            executor.submit(run_module, mod, repo_root): mod
            for mod in modules
        }
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            results.append(res)
            if args.verbose:
                status = "OK" if res.returncode == 0 else "FAIL"
                print(
                    f"[{status}] {res.module} "
                    f"({res.test_count} tests, {res.duration:.2f}s)"
                )

    elapsed = time.monotonic() - start
    total_tests = sum(r.test_count for r in results)
    failures = sorted(
        (r for r in results if r.returncode != 0),
        key=lambda r: r.module,
    )

    if failures:
        _report_failures(failures, len(results), total_tests, elapsed, workers)
        return 1

    print(
        f"Ran {total_tests} tests across {len(results)} modules "
        f"in {elapsed:.2f}s ({workers} workers) - OK"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
