# AGENTS.md

Local Ansible (`ansible-pull`) playbook configuring Gentoo Linux hosts with
verified `ansible-pull`, bootloader updates, NetworkManager, Portage
repositories, host hardening, AppArmor, zram, logind, ntsync, Sunshine, and
opt-in Vaultwarden, `gcm-control`, `mail-mcp`, and `laughing-octo-spork`
services.

## Related Repositories

Sibling checkouts may exist at `../<repo>`:

- https://github.com/compact-orb/solid-octo-couscous — Co-hosted `gcm-control`
  playbook that shares the `ansible_pull` role files on the same host.
- https://github.com/compact-orb/fluffy-couscous — Installer and image builder
  that invokes `potential-memory` and shares the Portage overlay allowlist.
- https://github.com/compact-orb/automatic-journey — Gentoo overlay providing
  target profiles, optimization layer, and custom ebuilds.

## Invariants & Conventions

- **Verified `ansible-pull` parity with `solid-octo-couscous`:** Keep the four
  shared files under `roles/ansible_pull/files/` (`repo.asc`, `github.asc`,
  `ansible-pull-check.sh`, and `verified-ansible-pull`) byte-identical to
  `solid-octo-couscous/roles/ansible_pull/files/`. Both repositories install
  these four files to the same paths on co-hosted machines
  (`/etc/ansible/repo.asc`, `/etc/ansible/github.asc`,
  `/usr/local/bin/ansible-pull-check.sh`, and
  `/usr/local/sbin/verified-ansible-pull`), and `solid-octo-couscous` inherits
  `potential-memory`'s AppArmor profile. `solid-octo-couscous` CI fails
  deterministically on any diff against `potential-memory` `main`, so any change
  to these four files must be synced to `compact-orb/solid-octo-couscous` (along
  with matching unit tests in `tests/test_ansible_pull_check.py` and
  `tests/test_verified_ansible_pull.py` when applicable).
- **Overlay allowlist parity with `fluffy-couscous`:** Keep community overlay
  entries in `roles/portage/defaults/main.yml` aligned with
  `fluffy-couscous/portage/stage3/package.{mask,unmask}/overlays`.
- **Line length & linting:** Keep all repository shell scripts (`*.sh` and
  bash-shebang files) and Python files under `tests/`, `test_plugins/`,
  `filter_plugins/`, `plugin_utils/`, and `roles/` (plus `scripts/` when
  present) within the 80-column limit enforced by `./lint.sh`, and keep YAML
  files within `yamllint`'s 80-column limit.
- **GitHub Actions conventions:** Workflows pin `actions/checkout@v7` to its
  major tag with `persist-credentials: false`, and declare integer
  `timeout-minutes` on every execution job.

## Verification

`./lint.sh` runs `bash -n`, `shellcheck`, 80-column checks on shell and Python
files, `flake8`, `mypy`, workflow YAML validation, `systemd-analyze verify`,
`yamllint`, `ansible-lint`, `ansible-playbook --syntax-check local.yml`, and
parallel unit tests via `tests/run_tests.py` (override worker count with
`TEST_JOBS`, e.g. `TEST_JOBS=1` for serial execution). Pass `--lint-only` or
`--tests-only` to run only lint checks or only unit tests.

Before finishing any change that touches `roles/ansible_pull/files/`, verify
byte-identical parity against a sibling `../solid-octo-couscous` checkout:

```bash
./lint.sh
for f in repo.asc github.asc ansible-pull-check.sh verified-ansible-pull; do
  diff --unified \
    "roles/ansible_pull/files/${f}" \
    "../solid-octo-couscous/roles/ansible_pull/files/${f}"
done
```
