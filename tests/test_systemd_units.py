#!/usr/bin/env python3
"""Unit validation tests for ansible-pull and ansible-apply systemd units."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_TIMEOUT = "30min"
EXPECTED_FLOCK_PREFIX = "/usr/bin/flock /run/ansible-local.lock "


def _parse_systemd_unit(path: Path) -> dict[str, list[tuple[str, str]]]:
    """Parse a systemd unit file with backslash line continuations."""
    sections: dict[str, list[tuple[str, str]]] = {}
    current_section: str | None = None
    pending_line = ""

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not pending_line and (not stripped or stripped[0] in ("#", ";")):
            continue

        if raw_line.endswith("\\"):
            chunk = raw_line[:-1].strip() if pending_line else raw_line[:-1]
            pending_line = f"{pending_line} {chunk}" if pending_line else chunk
            continue

        if pending_line:
            line = f"{pending_line} {raw_line.strip()}"
            pending_line = ""
        else:
            line = raw_line

        if line.startswith("[") and line.endswith("]"):
            current_section = line[1:-1]
            sections.setdefault(current_section, [])
            continue

        if "=" in line and current_section is not None:
            key, value = line.split("=", 1)
            sections[current_section].append((key.strip(), value.strip()))

    return sections


def _validate_ansible_service_unit(path: Path) -> list[str]:
    """Validate lock, timeout, key ordering, and newline on a service unit."""
    errors: list[str] = []
    content = path.read_text(encoding="utf-8")
    if not content.endswith("\n") or content.endswith("\n\n"):
        errors.append(f"{path.name}: must end with a single trailing newline")

    sections = _parse_systemd_unit(path)
    for section, entries in sections.items():
        keys = [key for key, _ in entries]
        if keys != sorted(keys):
            errors.append(
                f"{path.name}: [{section}] keys are not in alphabetical order"
            )

    service = sections.get("Service", [])
    timeouts = [val for key, val in service if key == "TimeoutStartSec"]
    if timeouts != [EXPECTED_TIMEOUT]:
        errors.append(
            f"{path.name}: expected TimeoutStartSec={EXPECTED_TIMEOUT}, "
            f"got {timeouts!r}"
        )

    exec_starts = [val for key, val in service if key == "ExecStart"]
    if not exec_starts:
        errors.append(f"{path.name}: missing ExecStart")
    else:
        for cmd in exec_starts:
            normalized = " ".join(cmd.split())
            if not normalized.startswith(EXPECTED_FLOCK_PREFIX):
                errors.append(
                    f"{path.name}: ExecStart must start with "
                    f"{EXPECTED_FLOCK_PREFIX!r}, got {normalized!r}"
                )

    return errors


def _discover_ansible_service_units(root: Path) -> list[Path]:
    """Find all ansible-pull* and ansible-apply* service units under roles/."""
    roles_dir = root / "roles"
    units = sorted(
        {
            *roles_dir.rglob("ansible-pull*.service"),
            *roles_dir.rglob("ansible-apply*.service"),
        }
    )
    return units


class TestAnsibleSystemdUnits(unittest.TestCase):
    """Policy checks for ansible-pull and ansible-apply service units."""

    def test_ansible_service_units_enforce_flock_and_timeout(self) -> None:
        units = _discover_ansible_service_units(REPO_ROOT)
        self.assertGreaterEqual(
            len(units),
            1,
            msg="Expected at least one ansible-pull/ansible-apply service",
        )
        for unit in units:
            with self.subTest(unit=unit.name):
                self.assertEqual(_validate_ansible_service_unit(unit), [])

    def test_validator_rejects_missing_timeout_and_flock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            unit = Path(tmp_str) / "ansible-pull.service"
            unit.write_text(
                "[Unit]\n"
                "Description=Test\n"
                "\n"
                "[Service]\n"
                "ExecStart=/usr/local/sbin/verified-ansible-pull\n"
                "Type=oneshot\n",
                encoding="utf-8",
            )
            errors = _validate_ansible_service_unit(unit)
        self.assertTrue(
            any("TimeoutStartSec" in err for err in errors),
            msg=f"Expected TimeoutStartSec error, got {errors!r}",
        )
        self.assertTrue(
            any("ExecStart" in err for err in errors),
            msg=f"Expected ExecStart flock error, got {errors!r}",
        )


if __name__ == "__main__":
    unittest.main()
