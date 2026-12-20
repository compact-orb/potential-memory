#!/usr/bin/env python3
"""Regression tests for .github/workflows/ci.yml."""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"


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


if __name__ == "__main__":
    unittest.main()
