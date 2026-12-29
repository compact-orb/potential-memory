#!/usr/bin/env python3
"""Unit tests for the Portage role trust script and overlay defaults."""

from __future__ import annotations

import copy
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

import jinja2

from tests.ansible_test_helpers import load_yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
PORTAGE_ROLE = REPO_ROOT / "roles" / "portage"
SCRIPT_PATH = PORTAGE_ROLE / "files" / "trust-binpkg-key.sh"
BINPKG_KEY_PATH = PORTAGE_ROLE / "files" / "binpkg.asc"
DEFAULTS_PATH = PORTAGE_ROLE / "defaults" / "main.yml"
TASKS_PATH = PORTAGE_ROLE / "tasks" / "main.yml"

_OVERLAY_NAME_RE = re.compile(r"\A[A-Za-z0-9_][A-Za-z0-9_-]*\Z", re.ASCII)
_PORTAGE_ATOM_RE = re.compile(
    r"\A[A-Za-z0-9_][A-Za-z0-9+._-]*/[A-Za-z0-9_][A-Za-z0-9+_-]*\Z",
    re.ASCII,
)


def _validate_portage_overlay_defaults(defaults: object) -> list[str]:
    """Validate overlay names, community flags, and unmask package atoms."""
    if not isinstance(defaults, dict):
        return ["defaults must be a YAML mapping"]
    repos = defaults.get("portage_ebuild_repositories")
    if not isinstance(repos, list) or not repos:
        return ["portage_ebuild_repositories must be a non-empty list"]

    errors: list[str] = []
    seen_names: set[str] = set()
    community_count = 0

    for idx, repo in enumerate(repos):
        if not isinstance(repo, dict):
            errors.append(f"repo[{idx}]: expected a mapping")
            continue
        name = repo.get("name")
        if not isinstance(name, str) or not _OVERLAY_NAME_RE.match(name):
            errors.append(f"repo[{idx}]: invalid overlay name {name!r}")
            continue
        if name in seen_names:
            errors.append(f"duplicate overlay name {name!r}")
        seen_names.add(name)

        if repo.get("community_overlay"):
            community_count += 1

        if "unmask_packages" not in repo:
            continue
        pkgs = repo.get("unmask_packages")
        if not isinstance(pkgs, list):
            errors.append(f"{name}: unmask_packages must be a list")
            continue
        seen_pkgs: set[str] = set()
        for pkg in pkgs:
            if not isinstance(pkg, str) or not _PORTAGE_ATOM_RE.match(pkg):
                errors.append(
                    f"{name}: invalid category/package atom {pkg!r}"
                )
                continue
            if pkg in seen_pkgs:
                errors.append(f"{name}: duplicate unmask package {pkg!r}")
            seen_pkgs.add(pkg)

    if community_count == 0:
        errors.append("expected at least one community_overlay repository")
    return errors


def _find_copy_task_content(tasks: list[dict[str, object]], dest: str) -> str:
    for task in tasks:
        copy_cfg = task.get("ansible.builtin.copy")
        if isinstance(copy_cfg, dict) and copy_cfg.get("dest") == dest:
            content = copy_cfg.get("content")
            assert isinstance(content, str)
            return content
    raise AssertionError(f"Copy task for {dest} not found")


def _render_ansible_template(
    template_str: str, context: dict[str, object]
) -> str:
    env = jinja2.Environment(
        keep_trailing_newline=True,
        trim_blocks=True,
    )
    rendered = env.from_string(template_str).render(**context)
    assert isinstance(rendered, str)
    return rendered


def _extract_key_fingerprints(key_path: Path) -> tuple[list[str], list[str]]:
    """Return (primary_pub_fprs, sub_fprs) from an OpenPGP key file."""
    colons = subprocess.run(
        [
            "gpg",
            "--batch",
            "--show-keys",
            "--with-colons",
            "--",
            str(key_path),
        ],
        capture_output=True,
        check=True,
        text=True,
    ).stdout
    pub_fprs: list[str] = []
    sub_fprs: list[str] = []
    record_kind = ""
    for line in colons.splitlines():
        fields = line.split(":")
        if fields[0] in ("pub", "sub"):
            record_kind = fields[0]
        elif fields[0] == "fpr" and len(fields) > 9:
            if record_kind == "pub":
                pub_fprs.append(fields[9])
                record_kind = ""
            elif record_kind == "sub":
                sub_fprs.append(fields[9])
                record_kind = ""
    return pub_fprs, sub_fprs


class TestTrustBinpkgKey(unittest.TestCase):
    """Tests for roles/portage/files/trust-binpkg-key.sh."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="portage-trust-test-"))
        self.gnupg_dir = self.tmp / "gnupg"
        self.gnupg_dir.mkdir(mode=0o700)
        self.mock_bin = self.tmp / "bin"
        self.mock_bin.mkdir()

    def tearDown(self) -> None:
        subprocess.run(
            ["gpgconf", "--homedir", str(self.gnupg_dir), "--kill", "all"],
            check=False,
            stderr=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
        )
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_script(
        self,
        args: list[str],
        extra_path: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        if extra_path is not None:
            env["PATH"] = f"{extra_path}:{env.get('PATH', '')}"
        return subprocess.run(
            [str(SCRIPT_PATH), *args],
            capture_output=True,
            check=False,
            env=env,
            text=True,
        )

    def _install_gpgconf_spy(self) -> Path:
        real_gpgconf = shutil.which("gpgconf")
        assert real_gpgconf is not None
        log_file = self.tmp / "gpgconf.log"
        spy = self.mock_bin / "gpgconf"
        spy.write_text(
            "#!/usr/bin/env bash\n"
            f'printf "%s\\n" "$*" >> "{log_file}"\n'
            f'exec "{real_gpgconf}" "$@"\n',
            encoding="utf-8",
        )
        spy.chmod(0o755)
        return log_file

    def test_help_prints_usage_and_exits_zero(self) -> None:
        res = self._run_script(["--help"])
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("Usage: trust-binpkg-key.sh", res.stdout)
        self.assertIn("--homedir=DIR", res.stdout)
        self.assertIn("--key-file=PATH", res.stdout)

    def test_help_with_trailing_arguments_exits_two(self) -> None:
        for args in (["--help", "--extra"], ["-h", "extra"]):
            with self.subTest(args=args):
                res = self._run_script(args)
                self.assertEqual(res.returncode, 2)
                self.assertEqual(res.stdout, "")
                self.assertIn("Unexpected argument", res.stderr)
                self.assertIn("Usage: trust-binpkg-key.sh", res.stderr)

    def test_unknown_argument_exits_two(self) -> None:
        res = self._run_script(["--bogus"])
        self.assertEqual(res.returncode, 2)
        self.assertIn("Unknown argument", res.stderr)

    def test_invalid_option_values_exit_two(self) -> None:
        bad_args = (
            "--homedir=",
            "--homedir=-bad",
            "--key-file=",
            "--key-file=-x",
        )
        for arg in bad_args:
            with self.subTest(arg=arg):
                res = self._run_script([arg])
                self.assertEqual(res.returncode, 2)

    def test_missing_homedir_or_key_file_exits_one(self) -> None:
        missing_dir = self.tmp / "no-such-gnupg"
        res = self._run_script(
            [
                f"--homedir={missing_dir}",
                f"--key-file={BINPKG_KEY_PATH}",
            ]
        )
        self.assertEqual(res.returncode, 1)
        self.assertIn("GnuPG home directory not found", res.stderr)

        missing_key = self.tmp / "no-such-key.asc"
        res = self._run_script(
            [
                f"--homedir={self.gnupg_dir}",
                f"--key-file={missing_key}",
            ]
        )
        self.assertEqual(res.returncode, 1)
        self.assertIn("Key file not found", res.stderr)

    def test_imports_key_trusts_only_primary_pub_and_is_idempotent(
        self,
    ) -> None:
        pub_fprs, sub_fprs = _extract_key_fingerprints(BINPKG_KEY_PATH)
        self.assertTrue(pub_fprs, msg="Expected primary pub key in binpkg.asc")
        self.assertTrue(sub_fprs, msg="Expected subkey in binpkg.asc")

        first = self._run_script(
            [
                f"--homedir={self.gnupg_dir}",
                f"--key-file={BINPKG_KEY_PATH}",
            ]
        )
        self.assertEqual(first.returncode, 0, msg=first.stderr)
        self.assertIn("CHANGED", first.stdout)

        ownertrust = subprocess.run(
            [
                "gpg",
                "--batch",
                "--export-ownertrust",
                "--homedir",
                str(self.gnupg_dir),
            ],
            capture_output=True,
            check=True,
            text=True,
        ).stdout
        for fpr in pub_fprs:
            self.assertIn(f"{fpr}:6:", ownertrust)
        for fpr in sub_fprs:
            self.assertNotIn(f"{fpr}:6:", ownertrust)

        trustdb = self.gnupg_dir / "trustdb.gpg"
        self.assertTrue(trustdb.exists())
        mode = stat.S_IMODE(trustdb.stat().st_mode)
        self.assertEqual(mode & 0o444, 0o444)

        second = self._run_script(
            [
                f"--homedir={self.gnupg_dir}",
                f"--key-file={BINPKG_KEY_PATH}",
            ]
        )
        self.assertEqual(second.returncode, 0, msg=second.stderr)
        self.assertNotIn("CHANGED", second.stdout)

    def test_sets_trust_when_key_imported_without_ownertrust(self) -> None:
        subprocess.run(
            [
                "gpg",
                "--batch",
                "--homedir",
                str(self.gnupg_dir),
                "--import",
                "--",
                str(BINPKG_KEY_PATH),
            ],
            capture_output=True,
            check=True,
        )
        subprocess.run(
            ["gpgconf", "--homedir", str(self.gnupg_dir), "--kill", "all"],
            check=False,
        )

        res = self._run_script(
            [
                f"--homedir={self.gnupg_dir}",
                f"--key-file={BINPKG_KEY_PATH}",
            ]
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("CHANGED", res.stdout)

        rerun = self._run_script(
            [
                f"--homedir={self.gnupg_dir}",
                f"--key-file={BINPKG_KEY_PATH}",
            ]
        )
        self.assertEqual(rerun.returncode, 0, msg=rerun.stderr)
        self.assertNotIn("CHANGED", rerun.stdout)

    def test_pub_vs_sub_parsing_skips_subkey_fingerprints(self) -> None:
        key_file = self.tmp / "fake.asc"
        key_file.write_text("dummy", encoding="utf-8")
        imported_trust = self.tmp / "imported-trust.txt"
        gpg_mock = self.mock_bin / "gpg"
        gpg_mock.write_text(
            "#!/usr/bin/env bash\n"
            'case " $* " in\n'
            '  *" --import "*)\n'
            '    printf "gpg: Total number processed: 1\\n" >&2\n'
            '    printf "gpg:               imported: 1\\n" >&2\n'
            "    ;;\n"
            '  *" --show-keys "*)\n'
            '    printf "sub:-:255:22:0000::::::s:::::ed25519::\\n"\n'
            '    printf "fpr:::::::::SUBBEFORE0000000000000001:\\n"\n'
            '    printf "pub:-:255:22:1111::::::cSC:::::ed25519::\\n"\n'
            '    printf "fpr:::::::::PRIMARY111111111111111111:\\n"\n'
            '    printf "sub:-:255:22:2222::::::s:::::ed25519::\\n"\n'
            '    printf "fpr:::::::::SUBAFTER22222222222222222:\\n"\n'
            '    printf "pub:-:255:22:3333::::::cSC:::::ed25519::\\n"\n'
            '    printf "fpr:::::::::PRIMARY333333333333333333:\\n"\n'
            "    ;;\n"
            '  *" --export-ownertrust "*)\n'
            "    ;;\n"
            '  *" --import-ownertrust "*)\n'
            f'    cat > "{imported_trust}"\n'
            "    ;;\n"
            '  *" --check-trustdb "*)\n'
            f'    touch "{self.gnupg_dir}/trustdb.gpg"\n'
            "    ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        gpg_mock.chmod(0o755)

        res = self._run_script(
            [
                f"--homedir={self.gnupg_dir}",
                f"--key-file={key_file}",
            ],
            extra_path=self.mock_bin,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("CHANGED", res.stdout)
        trust_lines = imported_trust.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            trust_lines,
            [
                "PRIMARY111111111111111111:6:",
                "PRIMARY333333333333333333:6:",
            ],
        )

    def test_invalid_key_file_fails_and_kills_gpg_agent(self) -> None:
        log_file = self._install_gpgconf_spy()
        bad_key = self.tmp / "invalid.asc"
        bad_key.write_text("not an openpgp key\n", encoding="utf-8")

        res = self._run_script(
            [
                f"--homedir={self.gnupg_dir}",
                f"--key-file={bad_key}",
            ],
            extra_path=self.mock_bin,
        )
        self.assertEqual(res.returncode, 1)
        self.assertEqual(res.stdout, "")
        self.assertIn("gpg:", res.stderr)
        self.assertIn("Failed to import OpenPGP key", res.stderr)
        log_text = log_file.read_text(encoding="utf-8")
        self.assertIn(
            f"--homedir {self.gnupg_dir} --kill all",
            log_text,
        )

    def test_gpg_import_failure_with_empty_output_exits_one(self) -> None:
        log_file = self._install_gpgconf_spy()
        key_file = self.tmp / "fake.asc"
        key_file.write_text("dummy\n", encoding="utf-8")
        gpg_mock = self.mock_bin / "gpg"
        gpg_mock.write_text(
            "#!/usr/bin/env bash\n"
            "exit 2\n",
            encoding="utf-8",
        )
        gpg_mock.chmod(0o755)

        res = self._run_script(
            [
                f"--homedir={self.gnupg_dir}",
                f"--key-file={key_file}",
            ],
            extra_path=self.mock_bin,
        )
        self.assertEqual(res.returncode, 1)
        self.assertEqual(res.stdout, "")
        self.assertIn("ERROR: Failed to import OpenPGP key", res.stderr)
        log_text = log_file.read_text(encoding="utf-8")
        self.assertIn(
            f"--homedir {self.gnupg_dir} --kill all",
            log_text,
        )

    def test_gpg_agent_killed_on_both_initial_and_idempotent_runs(
        self,
    ) -> None:
        log_file = self._install_gpgconf_spy()
        args = [
            f"--homedir={self.gnupg_dir}",
            f"--key-file={BINPKG_KEY_PATH}",
        ]

        first = self._run_script(args, extra_path=self.mock_bin)
        self.assertEqual(first.returncode, 0, msg=first.stderr)

        second = self._run_script(args, extra_path=self.mock_bin)
        self.assertEqual(second.returncode, 0, msg=second.stderr)

        kill_lines = [
            line
            for line in log_file.read_text(encoding="utf-8").splitlines()
            if line == f"--homedir {self.gnupg_dir} --kill all"
        ]
        self.assertEqual(len(kill_lines), 2)


class TestPortageOverlays(unittest.TestCase):
    """Tests for Portage overlay defaults and mask/unmask derivation."""

    def test_tasks_have_no_inline_shell_or_hardcoded_overlays(self) -> None:
        tasks = load_yaml(TASKS_PATH)
        assert isinstance(tasks, list)

        for task in tasks:
            self.assertNotIn("ansible.builtin.shell", task)
            self.assertNotIn("shell", task)

        script_tasks = [
            task for task in tasks if "ansible.builtin.script" in task
        ]
        self.assertEqual(len(script_tasks), 1)
        script_cfg = script_tasks[0]["ansible.builtin.script"]
        assert isinstance(script_cfg, dict)
        self.assertIn("trust-binpkg-key.sh", str(script_cfg.get("cmd", "")))

        defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        repos = defaults.get("portage_ebuild_repositories")
        assert isinstance(repos, list)
        community_names = [
            repo["name"]
            for repo in repos
            if isinstance(repo, dict) and repo.get("community_overlay")
        ]
        self.assertGreaterEqual(len(community_names), 1)

        mask_tpl = _find_copy_task_content(
            tasks, "/etc/portage/package.mask/overlays"
        )
        unmask_tpl = _find_copy_task_content(
            tasks, "/etc/portage/package.unmask/overlays"
        )
        for overlay in community_names:
            self.assertNotIn(overlay, mask_tpl)
            self.assertNotIn(overlay, unmask_tpl)

    def test_rendered_overlays_preserve_existing_masks_and_allowlist(
        self,
    ) -> None:
        defaults = load_yaml(DEFAULTS_PATH)
        tasks = load_yaml(TASKS_PATH)
        assert isinstance(defaults, dict)
        assert isinstance(tasks, list)

        self.assertEqual(_validate_portage_overlay_defaults(defaults), [])

        repos = defaults["portage_ebuild_repositories"]
        assert isinstance(repos, list)
        community_repos = [
            repo for repo in repos if repo.get("community_overlay")
        ]
        non_community_names = [
            repo["name"]
            for repo in repos
            if not repo.get("community_overlay")
        ]

        mask_tpl = _find_copy_task_content(
            tasks, "/etc/portage/package.mask/overlays"
        )
        unmask_tpl = _find_copy_task_content(
            tasks, "/etc/portage/package.unmask/overlays"
        )

        rendered_mask = _render_ansible_template(mask_tpl, defaults)
        self.assertIn(
            "# Default-deny all packages from unverified community overlays.",
            rendered_mask,
        )
        self.assertIn(
            "# Explicit allowlist entries live in package.unmask/overlays.",
            rendered_mask,
        )
        mask_entries = [
            line
            for line in rendered_mask.splitlines()
            if line and not line.startswith("#")
        ]
        expected_mask_entries = [
            f"*/*::{repo['name']}" for repo in community_repos
        ]
        self.assertEqual(mask_entries, expected_mask_entries)
        self.assertEqual(len(mask_entries), len(set(mask_entries)))
        for name in non_community_names:
            self.assertNotIn(f"::{name}\n", rendered_mask)

        rendered_unmask = _render_ansible_template(unmask_tpl, defaults)
        self.assertIn(
            "# Explicit allowlist of community overlay packages",
            rendered_unmask,
        )
        self.assertIn(
            "fluffy-couscous/portage/stage3/package.unmask/overlays.",
            rendered_unmask,
        )

        rendered_sections: list[tuple[str, list[str]]] = []
        current_overlay: str | None = None
        seen_atoms: set[str] = set()
        for line in rendered_unmask.splitlines():
            if not line:
                continue
            if line.startswith("# ::"):
                current_overlay = line.removeprefix("# ::")
                self.assertRegex(current_overlay, _OVERLAY_NAME_RE)
                rendered_sections.append((current_overlay, []))
                continue
            if line.startswith("#"):
                continue
            self.assertIsNotNone(
                current_overlay,
                msg=f"Unmask atom {line!r} appeared before any section header",
            )
            self.assertNotIn("*", line)
            self.assertIn("::", line)
            atom, overlay = line.split("::", 1)
            self.assertRegex(atom, _PORTAGE_ATOM_RE)
            self.assertEqual(overlay, current_overlay)
            self.assertNotIn(line, seen_atoms)
            seen_atoms.add(line)
            rendered_sections[-1][1].append(atom)

        expected_sections = [
            (repo["name"], list(repo.get("unmask_packages", [])))
            for repo in community_repos
            if repo.get("unmask_packages")
        ]
        self.assertEqual(rendered_sections, expected_sections)
        for name in non_community_names:
            self.assertNotIn(f"::{name}\n", rendered_unmask)

    def test_overlay_templates_render_golden_format_for_synthetic_fixture(
        self,
    ) -> None:
        tasks = load_yaml(TASKS_PATH)
        assert isinstance(tasks, list)
        mask_tpl = _find_copy_task_content(
            tasks, "/etc/portage/package.mask/overlays"
        )
        unmask_tpl = _find_copy_task_content(
            tasks, "/etc/portage/package.unmask/overlays"
        )
        fixture: dict[str, object] = {
            "portage_ebuild_repositories": [
                {"name": "first-party"},
                {
                    "name": "alpha-overlay",
                    "community_overlay": True,
                    "unmask_packages": [
                        "app-misc/foo",
                        "dev-libs/bar",
                    ],
                },
                {
                    "name": "empty-overlay",
                    "community_overlay": True,
                },
                {
                    "name": "beta-overlay",
                    "community_overlay": True,
                    "unmask_packages": ["sys-apps/baz"],
                },
            ]
        }
        self.assertEqual(_validate_portage_overlay_defaults(fixture), [])

        self.assertEqual(
            _render_ansible_template(mask_tpl, fixture),
            (
                "# Default-deny all packages from unverified community "
                "overlays.\n"
                "# Explicit allowlist entries live in "
                "package.unmask/overlays.\n"
                "*/*::alpha-overlay\n"
                "*/*::empty-overlay\n"
                "*/*::beta-overlay\n"
            ),
        )
        self.assertEqual(
            _render_ansible_template(unmask_tpl, fixture),
            (
                "# Explicit allowlist of community overlay packages and "
                "transitive\n"
                "# dependencies required by config/packages/* and "
                "automatic-journey\n"
                "# profiles. Keep synchronized with\n"
                "# fluffy-couscous/portage/stage3/package.unmask/overlays.\n"
                "\n"
                "# ::alpha-overlay\n"
                "app-misc/foo::alpha-overlay\n"
                "dev-libs/bar::alpha-overlay\n"
                "\n"
                "# ::beta-overlay\n"
                "sys-apps/baz::beta-overlay\n"
            ),
        )

    def test_overlay_defaults_validator_rejects_bad_atoms_wildcards_dups(
        self,
    ) -> None:
        defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)

        # Routine addition of a valid atom passes without test edits.
        valid_addition = copy.deepcopy(defaults)
        repos = valid_addition["portage_ebuild_repositories"]
        assert isinstance(repos, list)
        first_community = next(
            r
            for r in repos
            if isinstance(r, dict) and r.get("community_overlay")
        )
        first_community["unmask_packages"].append("app-misc/routine-example")
        self.assertEqual(_validate_portage_overlay_defaults(valid_addition), [])

        bad_cases: tuple[tuple[str, dict[str, object]], ...] = (
            (
                "wildcard_all",
                {
                    "portage_ebuild_repositories": [
                        {
                            "name": "demo",
                            "community_overlay": True,
                            "unmask_packages": ["*/*"],
                        }
                    ]
                },
            ),
            (
                "wildcard_pkg",
                {
                    "portage_ebuild_repositories": [
                        {
                            "name": "demo",
                            "community_overlay": True,
                            "unmask_packages": ["dev-libs/*"],
                        }
                    ]
                },
            ),
            (
                "malformed_atom",
                {
                    "portage_ebuild_repositories": [
                        {
                            "name": "demo",
                            "community_overlay": True,
                            "unmask_packages": ["no-category"],
                        }
                    ]
                },
            ),
            (
                "duplicate_atom",
                {
                    "portage_ebuild_repositories": [
                        {
                            "name": "demo",
                            "community_overlay": True,
                            "unmask_packages": [
                                "app-misc/dup",
                                "app-misc/dup",
                            ],
                        }
                    ]
                },
            ),
            (
                "duplicate_overlay",
                {
                    "portage_ebuild_repositories": [
                        {"name": "demo", "community_overlay": True},
                        {"name": "demo", "community_overlay": True},
                    ]
                },
            ),
            (
                "bad_overlay_name",
                {
                    "portage_ebuild_repositories": [
                        {"name": "bad::name", "community_overlay": True},
                    ]
                },
            ),
            (
                "no_community_overlays",
                {
                    "portage_ebuild_repositories": [
                        {"name": "gentoo"},
                    ]
                },
            ),
        )
        for label, payload in bad_cases:
            with self.subTest(case=label):
                self.assertTrue(
                    _validate_portage_overlay_defaults(payload),
                    msg=f"Expected validation errors for {label}",
                )

    def test_adding_community_overlay_in_defaults_masks_automatically(
        self,
    ) -> None:
        defaults = load_yaml(DEFAULTS_PATH)
        tasks = load_yaml(TASKS_PATH)
        assert isinstance(defaults, dict)
        assert isinstance(tasks, list)

        updated = copy.deepcopy(defaults)
        repos = updated["portage_ebuild_repositories"]
        assert isinstance(repos, list)
        repos.append(
            {
                "name": "new-community",
                "sync_uri": "https://example.test/new-community.git",
                "sync_openpgp_key_path": "/etc/portage/keys/overlay.asc",
                "community_overlay": True,
            }
        )
        repos.append(
            {
                "name": "allowlisted-overlay",
                "sync_uri": "https://example.test/allowlisted.git",
                "sync_openpgp_key_path": "/etc/portage/keys/overlay.asc",
                "community_overlay": True,
                "unmask_packages": ["app-misc/example"],
            }
        )
        repos.append(
            {
                "name": "first-party",
                "sync_uri": "https://example.test/first-party.git",
                "sync_openpgp_key_path": "/etc/portage/keys/first.asc",
            }
        )

        mask_tpl = _find_copy_task_content(
            tasks, "/etc/portage/package.mask/overlays"
        )
        unmask_tpl = _find_copy_task_content(
            tasks, "/etc/portage/package.unmask/overlays"
        )

        rendered_mask = _render_ansible_template(mask_tpl, updated)
        self.assertIn("*/*::new-community\n", rendered_mask)
        self.assertIn("*/*::allowlisted-overlay\n", rendered_mask)
        self.assertNotIn("first-party", rendered_mask)
        self.assertNotIn("gentoo\n", rendered_mask)
        self.assertNotIn("automatic-journey", rendered_mask)

        rendered_unmask = _render_ansible_template(unmask_tpl, updated)
        self.assertNotIn("new-community", rendered_unmask)
        self.assertIn(
            "\n# ::allowlisted-overlay\n"
            "app-misc/example::allowlisted-overlay\n",
            rendered_unmask,
        )
        self.assertNotIn("first-party", rendered_unmask)


if __name__ == "__main__":
    unittest.main()
