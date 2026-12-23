#!/usr/bin/env python3
"""Check overlay allowlist parity between defaults/main.yml and overlays."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DEFAULTS_PATH = (
    REPO_ROOT / "roles" / "portage" / "defaults" / "main.yml"
)


def _validate_package_name(pkg: str, context: str) -> None:
    if (
        not pkg
        or "/" not in pkg
        or "::" in pkg
        or any(ch.isspace() for ch in pkg)
    ):
        raise ValueError(f"Invalid package atom {pkg!r} in {context}")


def _validate_overlay_name(repo: str, context: str) -> None:
    if not repo or "::" in repo or any(ch.isspace() for ch in repo):
        raise ValueError(f"Invalid overlay name {repo!r} in {context}")


def parse_defaults(path: Path) -> tuple[set[str], set[str]]:
    """Return (community_overlays, unmasked_atoms) from defaults/main.yml."""
    with path.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle)

    if not isinstance(data, dict):
        raise ValueError(f"{path} must parse to a YAML mapping")

    repos = data.get("portage_ebuild_repositories")
    if not isinstance(repos, list):
        raise ValueError(
            f"{path} must define a list for portage_ebuild_repositories"
        )

    overlays: set[str] = set()
    atoms: set[str] = set()

    for idx, repo in enumerate(repos):
        if not isinstance(repo, dict):
            raise ValueError(
                f"{path}: portage_ebuild_repositories[{idx}] must be a mapping"
            )
        if not repo.get("community_overlay", False):
            continue

        name = repo.get("name")
        if not isinstance(name, str):
            raise ValueError(
                f"{path}: portage_ebuild_repositories[{idx}].name must be str"
            )
        _validate_overlay_name(name, str(path))
        overlays.add(name)

        unmask = repo.get("unmask_packages")
        if unmask is None:
            continue
        if not isinstance(unmask, list):
            raise ValueError(
                f"{path}: {name}.unmask_packages must be a list"
            )
        for pkg in unmask:
            if not isinstance(pkg, str):
                raise ValueError(
                    f"{path}: {name}.unmask_packages entries must be strings"
                )
            _validate_package_name(pkg, f"{path} ({name})")
            atoms.add(f"{pkg}::{name}")

    return overlays, atoms


def parse_overlays_file(path: Path) -> tuple[set[str], set[str]]:
    """Return (overlays, atoms) from a package.unmask/overlays file."""
    overlays: set[str] = set()
    atoms: set[str] = set()

    with path.open(encoding="utf-8") as handle:
        for lineno, raw_line in enumerate(handle, start=1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split("::")
            if len(parts) != 2:
                raise ValueError(
                    f"{path}:{lineno}: expected category/package::repo, "
                    f"got {line!r}"
                )
            pkg, repo = parts
            context = f"{path}:{lineno}"
            _validate_package_name(pkg, context)
            _validate_overlay_name(repo, context)
            overlays.add(repo)
            atoms.add(f"{pkg}::{repo}")

    return overlays, atoms


def format_drift_report(
    defaults_overlays: set[str],
    defaults_atoms: set[str],
    overlays_repos: set[str],
    overlays_atoms: set[str],
) -> list[str]:
    """Return human-readable diff lines describing any overlay/atom drift."""
    lines: list[str] = []

    missing_overlays = sorted(overlays_repos - defaults_overlays)
    extra_overlays = sorted(defaults_overlays - overlays_repos)
    missing_atoms = sorted(overlays_atoms - defaults_atoms)
    extra_atoms = sorted(defaults_atoms - overlays_atoms)

    if missing_overlays:
        lines.append("Missing community overlays in defaults/main.yml:")
        for repo in missing_overlays:
            lines.append(f"  - {repo}")
    if extra_overlays:
        lines.append("Extra community overlays in defaults/main.yml:")
        for repo in extra_overlays:
            lines.append(f"  + {repo}")
    if missing_atoms:
        lines.append("Missing unmasked atoms in defaults/main.yml:")
        for atom in missing_atoms:
            lines.append(f"  - {atom}")
    if extra_atoms:
        lines.append("Extra unmasked atoms in defaults/main.yml:")
        for atom in extra_atoms:
            lines.append(f"  + {atom}")

    return lines


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Compare community overlays and unmasked atoms between "
            "roles/portage/defaults/main.yml and a fluffy-couscous "
            "package.unmask/overlays file."
        )
    )
    parser.add_argument(
        "--defaults",
        default=DEFAULT_DEFAULTS_PATH,
        help="Path to roles/portage/defaults/main.yml",
        type=Path,
    )
    parser.add_argument(
        "--overlays",
        help="Path to fluffy-couscous package.unmask/overlays file",
        required=True,
        type=Path,
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        defaults_overlays, defaults_atoms = parse_defaults(args.defaults)
        overlays_repos, overlays_atoms = parse_overlays_file(args.overlays)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    diff_lines = format_drift_report(
        defaults_overlays,
        defaults_atoms,
        overlays_repos,
        overlays_atoms,
    )
    if diff_lines:
        print(
            f"ERROR: Overlay allowlist drift detected between "
            f"{args.defaults} and {args.overlays}:",
            file=sys.stderr,
        )
        for line in diff_lines:
            print(line, file=sys.stderr)
        return 1

    print(
        f"OK: {len(defaults_overlays)} community overlays and "
        f"{len(defaults_atoms)} unmasked atoms match."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
