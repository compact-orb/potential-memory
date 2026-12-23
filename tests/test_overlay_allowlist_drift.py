#!/usr/bin/env python3
"""Offline unit tests for scripts/check_overlay_allowlist.py."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "check_overlay_allowlist.py"
DEFAULTS_PATH = REPO_ROOT / "roles" / "portage" / "defaults" / "main.yml"

SAMPLE_DEFAULTS = """\
---
portage_ebuild_repositories:
  - name: gentoo
    sync_uri: https://example.test/gentoo.git
  - name: automatic-journey
    sync_uri: https://example.test/automatic-journey.git
  - name: guru
    sync_uri: https://example.test/guru.git
    community_overlay: true
    unmask_packages:
      - dev-libs/nanopb
      - dev-python/icoextract
  - name: steam-overlay
    sync_uri: https://example.test/steam-overlay.git
    community_overlay: true
    unmask_packages:
      - games-util/steam-launcher
"""

SAMPLE_OVERLAYS = """\
# Header comment
# ::guru
dev-python/icoextract::guru
dev-libs/nanopb::guru  # inline comment

# ::steam-overlay
games-util/steam-launcher::steam-overlay
"""


def _load_script_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "check_overlay_allowlist", SCRIPT_PATH
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MOD = _load_script_module()


class TestOverlayAllowlistDrift(unittest.TestCase):
    """Offline tests for overlay allowlist parsing and drift detection."""

    def _run_cli(
        self, defaults: Path, overlays: Path
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                "--defaults",
                str(defaults),
                "--overlays",
                str(overlays),
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            check=False,
            text=True,
            timeout=10,
        )

    def test_matching_lists_ignore_order_and_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            defaults = tmp / "defaults.yml"
            overlays = tmp / "overlays"
            defaults.write_text(SAMPLE_DEFAULTS, encoding="utf-8")
            overlays.write_text(SAMPLE_OVERLAYS, encoding="utf-8")

            res = self._run_cli(defaults, overlays)

        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(res.stderr, "")
        self.assertIn(
            "OK: 2 community overlays and 3 unmasked atoms", res.stdout
        )

    def test_missing_atom_fails_with_clear_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            defaults = tmp / "defaults.yml"
            overlays = tmp / "overlays"
            defaults.write_text(SAMPLE_DEFAULTS, encoding="utf-8")
            overlays.write_text(
                SAMPLE_OVERLAYS + "games-util/chiaki-ng::guru\n",
                encoding="utf-8",
            )

            res = self._run_cli(defaults, overlays)

        self.assertEqual(res.returncode, 1)
        self.assertIn("Missing unmasked atoms", res.stderr)
        self.assertIn("  - games-util/chiaki-ng::guru", res.stderr)
        self.assertNotIn("Extra unmasked atoms", res.stderr)

    def test_extra_atom_fails_with_clear_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            defaults = tmp / "defaults.yml"
            overlays = tmp / "overlays"
            defaults.write_text(SAMPLE_DEFAULTS, encoding="utf-8")
            overlays.write_text(
                "# ::guru\n"
                "dev-python/icoextract::guru\n"
                "# ::steam-overlay\n"
                "games-util/steam-launcher::steam-overlay\n",
                encoding="utf-8",
            )

            res = self._run_cli(defaults, overlays)

        self.assertEqual(res.returncode, 1)
        self.assertIn("Extra unmasked atoms", res.stderr)
        self.assertIn("  + dev-libs/nanopb::guru", res.stderr)
        self.assertNotIn("Missing unmasked atoms", res.stderr)

    def test_missing_overlay_in_defaults_fails_with_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            defaults = tmp / "defaults.yml"
            overlays = tmp / "overlays"
            defaults.write_text(SAMPLE_DEFAULTS, encoding="utf-8")
            overlays.write_text(
                SAMPLE_OVERLAYS + "app-editors/antigravity::gentoo-zh\n",
                encoding="utf-8",
            )

            res = self._run_cli(defaults, overlays)

        self.assertEqual(res.returncode, 1)
        self.assertIn("Missing community overlays", res.stderr)
        self.assertIn("  - gentoo-zh", res.stderr)
        self.assertIn("  - app-editors/antigravity::gentoo-zh", res.stderr)

    def test_extra_overlay_in_defaults_fails_with_diff(self) -> None:
        extra_defaults = (
            SAMPLE_DEFAULTS
            + "  - name: extra-overlay\n"
            + "    sync_uri: https://example.test/extra.git\n"
            + "    community_overlay: true\n"
        )
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            defaults = tmp / "defaults.yml"
            overlays = tmp / "overlays"
            defaults.write_text(extra_defaults, encoding="utf-8")
            overlays.write_text(SAMPLE_OVERLAYS, encoding="utf-8")

            res = self._run_cli(defaults, overlays)

        self.assertEqual(res.returncode, 1)
        self.assertIn("Extra community overlays", res.stderr)
        self.assertIn("  + extra-overlay", res.stderr)

    def test_malformed_overlay_atom_returns_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            defaults = tmp / "defaults.yml"
            overlays = tmp / "overlays"
            defaults.write_text(SAMPLE_DEFAULTS, encoding="utf-8")
            overlays.write_text("dev-libs/nanopb\n", encoding="utf-8")

            res = self._run_cli(defaults, overlays)

        self.assertEqual(res.returncode, 1)
        self.assertIn("expected category/package::repo", res.stderr)

    def test_missing_overlays_file_returns_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            defaults = tmp / "defaults.yml"
            defaults.write_text(SAMPLE_DEFAULTS, encoding="utf-8")

            res = self._run_cli(defaults, tmp / "nonexistent")

        self.assertEqual(res.returncode, 1)
        self.assertIn("ERROR:", res.stderr)

    def test_repo_defaults_matches_expected_allowlist_fixture(self) -> None:
        fixture = (
            "# ::guru\n"
            "dev-python/icoextract::guru\n"
            "dev-libs/nanopb::guru\n"
            "dev-vcs/fvs2::guru\n"
            "games-util/bottles::guru\n"
            "games-util/chiaki-ng::guru\n"
            "games-util/umu-launcher::guru\n"
            "media-gfx/vkbasalt-cli::guru\n"
            "\n"
            "# ::steam-overlay\n"
            "games-util/steam-launcher::steam-overlay\n"
            "\n"
            "# ::gentoo-zh\n"
            "app-editors/antigravity::gentoo-zh\n"
            "app-editors/antigravity-ide::gentoo-zh\n"
            "dev-util/antigravity-cli::gentoo-zh\n"
        )
        with tempfile.TemporaryDirectory() as tmp_str:
            overlays = Path(tmp_str) / "overlays"
            overlays.write_text(fixture, encoding="utf-8")

            defaults_overlays, defaults_atoms = MOD.parse_defaults(
                DEFAULTS_PATH
            )
            overlays_repos, overlays_atoms = MOD.parse_overlays_file(overlays)
            diff = MOD.format_drift_report(
                defaults_overlays,
                defaults_atoms,
                overlays_repos,
                overlays_atoms,
            )

        self.assertEqual(diff, [])
        self.assertEqual(
            defaults_overlays, {"guru", "steam-overlay", "gentoo-zh"}
        )
        self.assertIn("dev-libs/nanopb::guru", defaults_atoms)
        self.assertIn("games-util/chiaki-ng::guru", defaults_atoms)


if __name__ == "__main__":
    unittest.main()
