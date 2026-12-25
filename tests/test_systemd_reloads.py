#!/usr/bin/env python3
"""Repository-wide guards for systemd daemon_reload and handler hygiene."""

from __future__ import annotations

import re
import tempfile
import unittest
from collections.abc import Iterator
from pathlib import Path

from tests.ansible_test_helpers import load_yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
ROLES_DIR = REPO_ROOT / "roles"
LOCAL_PLAYBOOK_PATH = REPO_ROOT / "local.yml"

SYSTEMD_MODULES = frozenset(
    {
        "ansible.builtin.systemd_service",
        "ansible.builtin.systemd",
        "systemd_service",
        "systemd",
    }
)
RELOAD_HANDLER_NAME = "Reload systemd manager"

_BOOTED_RE = re.compile(r"\bsystemd_is_booted\b")
_CHANGED_VAR_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)(?:\.changed\b|\s+is\s+changed\b)"
)


def _normalize_when(when: object) -> list[str]:
    if isinstance(when, str):
        return [when]
    if isinstance(when, list):
        return [str(item) for item in when]
    return []


def _extract_strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _walk_tasks(
    items: object,
    inherited_when: tuple[str, ...] = (),
) -> Iterator[tuple[dict[str, object], tuple[str, ...]]]:
    if not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, dict):
            continue
        effective_when = inherited_when + tuple(
            _normalize_when(item.get("when"))
        )
        yield item, effective_when
        for key in ("block", "rescue", "always"):
            if key in item:
                yield from _walk_tasks(item[key], effective_when)


def _systemd_cfg(task: dict[str, object]) -> dict[str, object] | None:
    for mod in SYSTEMD_MODULES:
        cfg = task.get(mod)
        if isinstance(cfg, dict):
            return cfg
    return None


def validate_roles_systemd_reloads(roles_dir: Path) -> list[str]:
    """Validate daemon_reload and handler invariants for all roles."""
    violations: list[str] = []
    role_dirs = sorted(
        path for path in roles_dir.iterdir() if path.is_dir()
    )

    all_notifies: set[str] = set()
    role_notifies: dict[str, set[str]] = {}

    for role_dir in role_dirs:
        role_name = role_dir.name
        notified: set[str] = set()
        inline_reloads: list[tuple[str, str, set[str]]] = []
        notifying_registered: dict[str, str] = {}

        tasks_dir = role_dir / "tasks"
        if tasks_dir.is_dir():
            for task_file in sorted(tasks_dir.glob("*.yml")):
                data = load_yaml(task_file)
                registered_so_far: set[str] = set()
                for task, when_clauses in _walk_tasks(data):
                    task_name = str(task.get("name", "<unnamed>"))
                    notifies = _extract_strings(task.get("notify"))
                    notified.update(notifies)

                    reg = task.get("register")
                    if isinstance(reg, str) and reg:
                        registered_so_far.add(reg)
                        if RELOAD_HANDLER_NAME in notifies:
                            notifying_registered[reg] = task_name

                    cfg = _systemd_cfg(task)
                    if cfg is None or "daemon_reload" not in cfg:
                        continue
                    reload_val = cfg["daemon_reload"]
                    if reload_val is False:
                        continue

                    loc = f"{role_name}/tasks/{task_file.name}: {task_name}"
                    if "name" in cfg:
                        violations.append(
                            f"{loc}: combines daemon_reload with unit "
                            f"name={cfg['name']!r}; use a dedicated "
                            "change-gated reload task"
                        )

                    when_text = " ".join(when_clauses)
                    has_booted = bool(_BOOTED_RE.search(when_text))
                    changed_vars = set(_CHANGED_VAR_RE.findall(when_text))

                    if not has_booted:
                        violations.append(
                            f"{loc}: daemon_reload task must be gated on "
                            "systemd_is_booted"
                        )
                    if not changed_vars:
                        violations.append(
                            f"{loc}: unconditional daemon_reload (must be "
                            "gated on a registered <var>.changed condition)"
                        )
                    else:
                        unregistered = changed_vars - registered_so_far
                        if unregistered:
                            violations.append(
                                f"{loc}: daemon_reload references "
                                f"unregistered variable(s): "
                                f"{sorted(unregistered)}"
                            )

                    inline_reloads.append(
                        (task_file.name, task_name, changed_vars)
                    )

        role_notifies[role_name] = notified
        all_notifies.update(notified)

        for task_file_name, task_name, changed_vars in inline_reloads:
            overlap = sorted(changed_vars & set(notifying_registered))
            if overlap:
                violations.append(
                    f"{role_name}/tasks/{task_file_name}: {task_name}: "
                    "mixes inline daemon_reload with "
                    f"notify: {RELOAD_HANDLER_NAME!r} on {overlap}"
                )

        if inline_reloads and RELOAD_HANDLER_NAME in notified:
            violations.append(
                f"{role_name}: mixes inline daemon_reload with "
                f"notify: {RELOAD_HANDLER_NAME!r}"
            )

    for role_dir in role_dirs:
        role_name = role_dir.name
        handlers_dir = role_dir / "handlers"
        if not handlers_dir.is_dir():
            continue
        for handler_file in sorted(handlers_dir.glob("*.yml")):
            data = load_yaml(handler_file)
            for handler, _ in _walk_tasks(data):
                triggers: set[str] = set()
                name = handler.get("name")
                if isinstance(name, str) and name:
                    triggers.add(name)
                triggers.update(_extract_strings(handler.get("listen")))
                if RELOAD_HANDLER_NAME in triggers:
                    violations.append(
                        f"{role_name}/handlers/{handler_file.name}: "
                        f"role-level {RELOAD_HANDLER_NAME!r} handler is "
                        "forbidden; use the play-level handler in local.yml"
                    )
                if triggers and not (triggers & all_notifies):
                    violations.append(
                        f"{role_name}/handlers/{handler_file.name}: "
                        f"unnotified handler {name!r}"
                    )

    return violations


def validate_playbook_systemd_reload(playbook_path: Path) -> list[str]:
    """Validate centralized Reload systemd manager handler in a playbook."""
    violations: list[str] = []
    plays = load_yaml(playbook_path)
    if not isinstance(plays, list):
        return [f"{playbook_path.name}: expected a list of plays"]

    matches: list[tuple[dict[str, object], tuple[str, ...]]] = []
    for play in plays:
        if not isinstance(play, dict):
            continue
        for handler, when_clauses in _walk_tasks(play.get("handlers")):
            triggers: set[str] = set()
            name = handler.get("name")
            if isinstance(name, str) and name:
                triggers.add(name)
            triggers.update(_extract_strings(handler.get("listen")))
            if RELOAD_HANDLER_NAME in triggers:
                matches.append((handler, when_clauses))

    if len(matches) != 1:
        violations.append(
            f"{playbook_path.name}: expected exactly 1 play-level "
            f"{RELOAD_HANDLER_NAME!r} handler, found {len(matches)}"
        )
        return violations

    handler, when_clauses = matches[0]
    cfg = _systemd_cfg(handler)
    if cfg is None or cfg.get("daemon_reload") is not True:
        violations.append(
            f"{playbook_path.name}: {RELOAD_HANDLER_NAME!r} handler must "
            "use a systemd module with daemon_reload: true"
        )
    elif "name" in cfg:
        violations.append(
            f"{playbook_path.name}: {RELOAD_HANDLER_NAME!r} handler must "
            f"not target a specific unit (name={cfg['name']!r})"
        )

    when_text = " ".join(when_clauses)
    if not _BOOTED_RE.search(when_text):
        violations.append(
            f"{playbook_path.name}: {RELOAD_HANDLER_NAME!r} handler must "
            "be gated on systemd_is_booted"
        )

    return violations


class TestSystemdReloads(unittest.TestCase):
    """Repository-wide and synthetic tests for systemd daemon_reload hygiene."""

    def test_all_roles_pass_systemd_reload_and_handler_guards(self) -> None:
        violations = validate_roles_systemd_reloads(ROLES_DIR)
        self.assertEqual(
            violations,
            [],
            msg="Systemd reload / handler violations:\n"
            + "\n".join(violations),
        )

    def test_local_playbook_defines_centralized_reload_handler(self) -> None:
        violations = validate_playbook_systemd_reload(LOCAL_PLAYBOOK_PATH)
        self.assertEqual(
            violations,
            [],
            msg="Playbook systemd reload handler violations:\n"
            + "\n".join(violations),
        )

    def test_vaultwarden_unifies_reloads_and_zram_has_no_handlers(
        self,
    ) -> None:
        self.assertFalse(
            (ROLES_DIR / "zram" / "handlers" / "main.yml").exists(),
            msg="roles/zram/handlers/main.yml must be removed",
        )
        tasks = load_yaml(ROLES_DIR / "vaultwarden" / "tasks" / "configure.yml")
        self.assertIsInstance(tasks, list)
        assert isinstance(tasks, list)

        dropin_idx: int | None = None
        dropin_reload_idx: int | None = None
        start_idx: int | None = None
        dropin_reg: str | None = None

        for idx, task in enumerate(tasks):
            if not isinstance(task, dict):
                continue
            self.assertNotEqual(
                task.get("ansible.builtin.meta"),
                "flush_handlers",
                msg="vaultwarden must not use meta: flush_handlers",
            )
            notifies = _extract_strings(task.get("notify"))
            self.assertNotIn(RELOAD_HANDLER_NAME, notifies)

            copy_cfg = task.get("ansible.builtin.copy")
            if (
                isinstance(copy_cfg, dict)
                and copy_cfg.get("src") == "10-secrets.conf"
            ):
                dropin_idx = idx
                reg = task.get("register")
                self.assertIsInstance(reg, str)
                assert isinstance(reg, str)
                dropin_reg = reg
                self.assertEqual(notifies, ["Restart vaultwarden"])

            cfg = _systemd_cfg(task)
            if cfg is None:
                continue
            if (
                cfg.get("daemon_reload") is True
                and dropin_reg is not None
                and dropin_reload_idx is None
            ):
                when_text = " ".join(_normalize_when(task.get("when")))
                if f"{dropin_reg}.changed" in when_text:
                    dropin_reload_idx = idx
                    self.assertIn("systemd_is_booted", when_text)
            if cfg.get("name") == "vaultwarden.service":
                start_idx = idx

        self.assertIsNotNone(dropin_idx)
        self.assertIsNotNone(dropin_reload_idx)
        self.assertIsNotNone(start_idx)
        assert dropin_idx is not None
        assert dropin_reload_idx is not None
        assert start_idx is not None
        self.assertLess(dropin_idx, dropin_reload_idx)
        self.assertLess(dropin_reload_idx, start_idx)

    def test_ansible_pull_and_bootloader_use_change_gated_reloads(
        self,
    ) -> None:
        expected_units = {
            "ansible_pull": (
                ["ansible-pull.service", "ansible-pull.timer"],
                "ansible-pull.timer",
            ),
            "bootloader": (
                ["update-bootloader.service", "update-bootloader.path"],
                "update-bootloader.path",
            ),
        }
        for role_name, (copied_units, enabled_unit) in expected_units.items():
            with self.subTest(role=role_name):
                role_dir = ROLES_DIR / role_name
                self.assertFalse(
                    (role_dir / "handlers" / "main.yml").exists(),
                    msg=f"{role_name}/handlers/main.yml must be removed",
                )
                tasks = load_yaml(role_dir / "tasks" / "main.yml")
                self.assertIsInstance(tasks, list)
                assert isinstance(tasks, list)

                copy_idx: int | None = None
                reload_idx: int | None = None
                enable_idx: int | None = None
                reg_var: str | None = None

                for idx, task in enumerate(tasks):
                    if not isinstance(task, dict):
                        continue
                    self.assertNotEqual(
                        task.get("ansible.builtin.meta"),
                        "flush_handlers",
                        msg=f"{role_name} must not use meta: flush_handlers",
                    )
                    notifies = _extract_strings(task.get("notify"))
                    self.assertNotIn(RELOAD_HANDLER_NAME, notifies)

                    if (
                        isinstance(task.get("ansible.builtin.copy"), dict)
                        and task.get("loop") == copied_units
                    ):
                        copy_idx = idx
                        reg = task.get("register")
                        self.assertIsInstance(reg, str)
                        assert isinstance(reg, str)
                        reg_var = reg

                    cfg = _systemd_cfg(task)
                    if cfg is None:
                        continue
                    if cfg.get("daemon_reload") is True:
                        reload_idx = idx
                        self.assertNotIn("name", cfg)
                        when_text = " ".join(
                            _normalize_when(task.get("when"))
                        )
                        self.assertIn("systemd_is_booted", when_text)
                        self.assertIsNotNone(reg_var)
                        self.assertIn(f"{reg_var}.changed", when_text)
                    if cfg.get("name") == enabled_unit:
                        enable_idx = idx
                        self.assertNotIn("daemon_reload", cfg)
                        self.assertEqual(
                            cfg.get("state"),
                            "{{ 'started' if systemd_is_booted else omit }}",
                        )

                self.assertIsNotNone(copy_idx)
                self.assertIsNotNone(reload_idx)
                self.assertIsNotNone(enable_idx)
                assert copy_idx is not None
                assert reload_idx is not None
                assert enable_idx is not None
                self.assertLess(copy_idx, reload_idx)
                self.assertLess(reload_idx, enable_idx)

    def _validate_synthetic_role(
        self,
        tasks_yaml: str,
        handlers_yaml: str | None = None,
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp_str:
            role_dir = Path(tmp_str) / "sample"
            (role_dir / "tasks").mkdir(parents=True)
            (role_dir / "tasks" / "main.yml").write_text(
                tasks_yaml, encoding="utf-8"
            )
            if handlers_yaml is not None:
                (role_dir / "handlers").mkdir(parents=True)
                (role_dir / "handlers" / "main.yml").write_text(
                    handlers_yaml, encoding="utf-8"
                )
            return validate_roles_systemd_reloads(Path(tmp_str))

    def test_synthetic_valid_change_gated_reload_passes(self) -> None:
        violations = self._validate_synthetic_role(
            "---\n"
            "- name: Install unit\n"
            "  ansible.builtin.copy:\n"
            "    src: foo.service\n"
            "    dest: /etc/systemd/system/foo.service\n"
            "  register: _foo_unit\n"
            "- name: Reload systemd manager\n"
            "  ansible.builtin.systemd_service:\n"
            "    daemon_reload: true\n"
            "  when:\n"
            "    - systemd_is_booted\n"
            "    - _foo_unit.changed\n"
            "- name: Enable unit\n"
            "  ansible.builtin.systemd_service:\n"
            "    name: foo.service\n"
            "    enabled: true\n"
        )
        self.assertEqual(violations, [])

    def test_synthetic_rejects_unconditional_daemon_reload(self) -> None:
        violations = self._validate_synthetic_role(
            "---\n"
            "- name: Enable unit\n"
            "  ansible.builtin.systemd_service:\n"
            "    name: foo.service\n"
            '    daemon_reload: "{{ systemd_is_booted | bool }}"\n'
            "    enabled: true\n"
        )
        self.assertTrue(
            any("unconditional daemon_reload" in v for v in violations),
            msg=violations,
        )
        self.assertTrue(
            any("combines daemon_reload with unit" in v for v in violations),
            msg=violations,
        )

    def test_synthetic_rejects_missing_booted_guard(self) -> None:
        violations = self._validate_synthetic_role(
            "---\n"
            "- name: Install unit\n"
            "  ansible.builtin.copy:\n"
            "    src: foo.service\n"
            "    dest: /etc/systemd/system/foo.service\n"
            "  register: _foo_unit\n"
            "- name: Reload systemd manager\n"
            "  ansible.builtin.systemd_service:\n"
            "    daemon_reload: true\n"
            "  when: _foo_unit.changed\n"
        )
        self.assertTrue(
            any("systemd_is_booted" in v for v in violations),
            msg=violations,
        )

    def test_synthetic_rejects_mixed_inline_and_handler_reload(self) -> None:
        violations = self._validate_synthetic_role(
            "---\n"
            "- name: Install unit\n"
            "  ansible.builtin.copy:\n"
            "    src: foo.service\n"
            "    dest: /etc/systemd/system/foo.service\n"
            "  register: _foo_unit\n"
            "  notify: Reload systemd manager\n"
            "- name: Reload systemd manager\n"
            "  ansible.builtin.systemd_service:\n"
            "    daemon_reload: true\n"
            "  when:\n"
            "    - systemd_is_booted\n"
            "    - _foo_unit.changed\n",
            handlers_yaml=(
                "---\n"
                "- name: Reload systemd manager\n"
                "  ansible.builtin.systemd_service:\n"
                "    daemon_reload: true\n"
                "  when: systemd_is_booted\n"
            ),
        )
        self.assertTrue(
            any("mixes inline daemon_reload" in v for v in violations),
            msg=violations,
        )

    def test_synthetic_rejects_unnotified_handler(self) -> None:
        violations = self._validate_synthetic_role(
            "---\n"
            "- name: Install file\n"
            "  ansible.builtin.copy:\n"
            "    src: foo.conf\n"
            "    dest: /etc/foo.conf\n",
            handlers_yaml=(
                "---\n"
                "- name: Reload systemd manager\n"
                "  ansible.builtin.systemd_service:\n"
                "    daemon_reload: true\n"
                "  when: systemd_is_booted\n"
            ),
        )
        self.assertTrue(
            any("unnotified handler" in v for v in violations),
            msg=violations,
        )

    def test_synthetic_accepts_handler_notified_via_listen(self) -> None:
        violations = self._validate_synthetic_role(
            "---\n"
            "- name: Install config\n"
            "  ansible.builtin.copy:\n"
            "    src: foo.conf\n"
            "    dest: /etc/foo.conf\n"
            "  notify: Reload foo\n",
            handlers_yaml=(
                "---\n"
                "- name: Validate foo config\n"
                "  ansible.builtin.command:\n"
                "    cmd: /bin/true\n"
                "  listen: Reload foo\n"
                "- name: Reload foo\n"
                "  ansible.builtin.systemd_service:\n"
                "    name: foo.service\n"
                "    state: reloaded\n"
                "  when: systemd_is_booted\n"
            ),
        )
        self.assertEqual(violations, [])

    def test_synthetic_rejects_role_level_reload_handler(self) -> None:
        violations = self._validate_synthetic_role(
            "---\n"
            "- name: Install config\n"
            "  ansible.builtin.copy:\n"
            "    src: foo.conf\n"
            "    dest: /etc/systemd/system.conf.d/foo.conf\n"
            "  notify: Reload systemd manager\n",
            handlers_yaml=(
                "---\n"
                "- name: Reload systemd manager\n"
                "  ansible.builtin.systemd_service:\n"
                "    daemon_reload: true\n"
                "  when: systemd_is_booted\n"
            ),
        )
        self.assertTrue(
            any("forbidden" in v for v in violations),
            msg=violations,
        )

    def _validate_synthetic_playbook(self, playbook_yaml: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp_str:
            playbook_path = Path(tmp_str) / "local.yml"
            playbook_path.write_text(playbook_yaml, encoding="utf-8")
            return validate_playbook_systemd_reload(playbook_path)

    def test_synthetic_playbook_reload_handler_validation(self) -> None:
        valid = (
            "---\n"
            "- name: Test play\n"
            "  hosts: localhost\n"
            "  handlers:\n"
            "    - name: Reload systemd manager\n"
            "      ansible.builtin.systemd_service:\n"
            "        daemon_reload: true\n"
            "      when: systemd_is_booted\n"
        )
        self.assertEqual(self._validate_synthetic_playbook(valid), [])

        missing = "---\n- name: Test play\n  hosts: localhost\n"
        missing_v = self._validate_synthetic_playbook(missing)
        self.assertTrue(
            any("expected exactly 1" in v for v in missing_v),
            msg=missing_v,
        )

        duplicate = (
            "---\n"
            "- name: Test play\n"
            "  hosts: localhost\n"
            "  handlers:\n"
            "    - name: Reload systemd manager\n"
            "      ansible.builtin.systemd_service:\n"
            "        daemon_reload: true\n"
            "      when: systemd_is_booted\n"
            "    - name: Reload systemd manager\n"
            "      ansible.builtin.systemd_service:\n"
            "        daemon_reload: true\n"
            "      when: systemd_is_booted\n"
        )
        dup_v = self._validate_synthetic_playbook(duplicate)
        self.assertTrue(
            any("found 2" in v for v in dup_v),
            msg=dup_v,
        )

        unguarded = (
            "---\n"
            "- name: Test play\n"
            "  hosts: localhost\n"
            "  handlers:\n"
            "    - name: Reload systemd manager\n"
            "      ansible.builtin.systemd_service:\n"
            "        daemon_reload: true\n"
        )
        unguarded_v = self._validate_synthetic_playbook(unguarded)
        self.assertTrue(
            any("systemd_is_booted" in v for v in unguarded_v),
            msg=unguarded_v,
        )


if __name__ == "__main__":
    unittest.main()
