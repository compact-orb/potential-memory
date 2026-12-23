# potential-memory

Local Ansible playbook (`local.yml`) for configuring Gentoo Linux hosts with
verified `ansible-pull`, bootloader updates, NetworkManager, Portage
repositories, host hardening, AppArmor, zram, logind, ntsync, and Sunshine.

> **Security Warning:** `roles/security/defaults/main.yml` hardcodes a personal
> SSH public key in `sudo_ssh_authorized_keys`. The `security` role writes this
> list to `/etc/security/authorized_keys` and configures `/etc/pam.d/sudo` to
> accept it via `pam_ssh_agent_auth`.
>
> Passing `-e '{"sudo_ssh_authorized_keys": []}'` on the command line is
> **ephemeral** when `ansible-pull.timer` is enabled: the hourly
> `ansible-pull.service` invokes `verified-ansible-pull` without `-e` flags and
> will silently restore the upstream default key on the next run.
>
> Before running `local.yml` on any host you do not share with that key holder,
> create a persistent host-local override file at `/etc/ansible/local-vars.yml`
> owned by `root:root` with `0600` permissions (unprivileged write access would
> allow privilege escalation via `sudo_ssh_authorized_keys`):
>
> ```bash
> sudo install -d -o root -g root -m 0755 /etc/ansible
> sudo install -o root -g root -m 0600 /dev/null /etc/ansible/local-vars.yml
> sudo tee /etc/ansible/local-vars.yml >/dev/null <<'EOF'
> ---
> sudo_ssh_authorized_keys: []
> EOF
> ```
>
> Also review the host-wide service changes below: the `network` role disables
> and stops `systemd-networkd` in favor of NetworkManager, and the `bootloader`
> role masks `systemd-boot-update.service`.

## Stack Integration

This repository is part of a three-repository Gentoo stack:

- **[`compact-orb/fluffy-couscous`][fluffy-couscous]**: Invokes this repository
  via `ansible-pull` inside `bin/install.sh`, `bin/build-gce.sh`,
  `bin/build-oci.sh`, and `bin/build-ps4.sh` to finish system configuration
  during bare-metal installs and cloud/PS4 image builds.
- **[`compact-orb/automatic-journey`][automatic-journey]**: Gentoo overlay
  providing the target profiles, optimization layer, and custom ebuilds
  (including `sec-policy/apparmor-d`).
- **[`compact-orb/potential-memory`][potential-memory]** (this repository):
  Declarative host configuration applied at install time and kept up to date by
  `ansible-pull.timer`.

[fluffy-couscous]: https://github.com/compact-orb/fluffy-couscous
[automatic-journey]: https://github.com/compact-orb/automatic-journey
[potential-memory]: https://github.com/compact-orb/potential-memory

## Prerequisites

Ensure the target Gentoo host satisfies these prerequisites before running
`local.yml`:

1. **`getuto` installed**: `roles/portage/tasks/main.yml` runs `getuto` to
   initialize `/etc/portage/gnupg/trustdb.gpg` before importing `binpkg.asc`.
2. **Valid `/etc/portage/make.profile` symlink**: `roles/portage/tasks/main.yml`
   asserts that `/etc/portage/make.profile` is a symlink whose target contains
   `/profiles/`. It parses the repository and profile path from that symlink to
   generate `/etc/portage/binrepos.conf/<repo>.conf`.
3. **`aa-install` installed (`sec-policy/apparmor-d`)**:
   `roles/apparmor/tasks/main.yml` runs
   `DISTRIBUTION=arch aa-install --install --no-reload` to install AppArmor
   profiles.
4. **User lingering for Sunshine (`loginctl enable-linger`)**:
   `roles/sunshine/files/10-boot.conf` starts Sunshine under `default.target`
   for `systemd --user` at boot, which requires `loginctl enable-linger <user>`
   on the target user account.
5. **`sys-boot/shim` or `systemd-boot` EFI binaries**:
   `roles/bootloader/files/update-bootloader.sh` exits with an error if neither
   `/usr/share/shim/BOOT<ARCH>.EFI` nor
   `/usr/lib/systemd/boot/efi/systemd-boot<arch>.efi[.signed]` is installed.
6. **`/usr/sbin/visudo` (`app-admin/sudo`)**: `roles/security/tasks/main.yml`
   validates `/etc/sudoers.d/wheel` with `/usr/sbin/visudo --check --file=%s`.
7. **`pam_ssh_agent_auth` (`sys-auth/pam_ssh_agent_auth`)**:
   `roles/security/files/pam-sudo` configures `/etc/pam.d/sudo` to authenticate
   with `pam_ssh_agent_auth.so`.
8. **`gpg` and `gpgconf` (`app-crypt/gnupg`)**:
   `roles/portage/files/trust-binpkg-key.sh` runs `gpg` and `gpgconf` to import
   and trust `binpkg.asc` in `/etc/portage/gnupg`.
9. **`auditd.service` (`sys-process/audit`) and `apparmor.service`
   (`sys-apps/apparmor`)**: `roles/apparmor/tasks/main.yml` enables and starts
   both services.
10. **`NetworkManager` (`net-misc/networkmanager`) and `sshd.service`
    (`net-misc/openssh`)**: `roles/network/tasks/main.yml` enables
    `NetworkManager-wait-online.service` and enables/starts
    `NetworkManager.service` and `sshd.service`.

## Usage

`local.yml` targets `localhost` with `connection: local` and
`gather_facts: false`. Its `pre_tasks` check `systemctl is-system-running` to
set `systemd_is_booted` (allowing the playbook to run both on booted systems
and inside chroots) and load `/etc/ansible/local-vars.yml` when present.

For persistent host-local overrides across both manual runs and hourly
`ansible-pull.timer` runs, create `/etc/ansible/local-vars.yml` owned by
`root:root` with mode `0600` (do not grant non-root write access, since
modifying `sudo_ssh_authorized_keys` grants `sudo` privilege escalation):

```bash
sudo install -d -o root -g root -m 0755 /etc/ansible
sudo install -o root -g root -m 0600 /dev/null /etc/ansible/local-vars.yml
sudo tee /etc/ansible/local-vars.yml >/dev/null <<'EOF'
---
sudo_ssh_authorized_keys:
  - "ssh-ed25519 AAAA... you@host"
EOF
```

`local.yml` never creates, modifies, or removes `/etc/ansible/local-vars.yml`.
Once it is in place, run `local.yml` directly:

```bash
# Dry run first
sudo ansible-playbook local.yml --check --diff

# Apply configuration
sudo ansible-playbook local.yml
```

To run directly from Git via `ansible-pull`:

```bash
sudo ansible-pull \
  -U https://github.com/compact-orb/potential-memory.git \
  local.yml
```

You can still pass `-e` flags for one-off runs (extra variables take precedence
over both `/etc/ansible/local-vars.yml` and role defaults), but remember that
`-e` overrides are ephemeral and will be overwritten on the next hourly
`ansible-pull.timer` run unless persisted in `/etc/ansible/local-vars.yml`:

```bash
sudo ansible-playbook local.yml --check --diff \
  -e '{"sudo_ssh_authorized_keys": []}'
```

## Variables

- **`/etc/ansible/local-vars.yml`** (optional, operator-managed, `root:root`
  `0600`): Loaded in `local.yml` `pre_tasks` via `ansible.builtin.include_vars`
  when present. Overrides `vars/main.yml` and role defaults persistently across
  hourly `ansible-pull.timer` runs, while still allowing `-e` extra variables to
  override values for one-off runs.
- **`vars/main.yml`**:
  - `binpkg_repositories`: Maps Portage repository names to binary package base
    URLs. Currently defines `binpkg_repositories.automatic-journey` pointing to
    `https://lively-flower-f91a.compact-orb.workers.dev/binpkgs`.
- **`roles/portage/defaults/main.yml`**:
  - `portage_ebuild_repositories`: List of five Git-synced Portage repositories
    written to `/etc/portage/repos.conf/` (`gentoo`, `automatic-journey`,
    `guru`, `steam-overlay`, and `gentoo-zh`), each with
    `sync-git-verify-commit-signature = yes` and an explicit OpenPGP key path.
    Community overlay entries (`guru`, `steam-overlay`, and `gentoo-zh`) also
    set `community_overlay: true` and `unmask_packages`, which
    `roles/portage/tasks/main.yml` uses to generate
    `/etc/portage/package.mask/overlays` and
    `/etc/portage/package.unmask/overlays`.
- **`roles/security/defaults/main.yml`**:
  - `sudo_ssh_authorized_keys`: List of SSH public keys written to
    `/etc/security/authorized_keys` for `pam_ssh_agent_auth`. **Contains a
    hardcoded personal key by default; always override it.**

## Roles

`local.yml` applies ten roles in the following order:

1. **`ansible_pull`**: Installs `/etc/ansible/repo.asc`,
   `/etc/ansible/github.asc`, `/usr/local/bin/ansible-pull-check.sh`, and
   `/usr/local/sbin/verified-ansible-pull`. Installs `ansible-pull.service` and
   enables/starts `ansible-pull.timer` (10 minutes after boot, then hourly) to
   pull GPG-verified updates from this repository.
2. **`bootloader`**: Installs `/usr/local/bin/update-bootloader.sh`,
   `update-bootloader.service`, and enables/starts `update-bootloader.path` to
   watch shim and `systemd-boot` EFI binaries. Masks
   `systemd-boot-update.service`, asserts the host architecture is one of
   `aarch64`, `arm64`, `x86_64`, or `amd64`, and runs `update-bootloader.sh` if
   `/boot/EFI/BOOT/grubx64.efi` (or `grubaa64.efi`) is missing.
3. **`network`**: Force-links `/etc/resolv.conf` to
   `/run/systemd/resolve/stub-resolv.conf`. Disables and stops
   `systemd-networkd.service` and `systemd-networkd-wait-online.service`.
   Enables `NetworkManager-wait-online.service` and enables/starts
   `NetworkManager.service`, `systemd-resolved.service`, and `sshd.service`.
   Installs `/etc/sysctl.d/99-bbr.conf` (`fq` + `bbr`),
   `/etc/NetworkManager/conf.d/10-unmanaged-vpn.conf`, and
   `/etc/systemd/resolved.conf.d/mdns.conf`.
4. **`portage`**: Copies `binpkg.asc`, `automatic-journey-repo.asc`, and
   `compact-orb-overlay.asc` into `/etc/portage/keys/`. Runs `getuto`, imports
   and sets ultimate trust on `binpkg.asc` in `/etc/portage/gnupg`, writes
   `/etc/portage/repos.conf/*.conf`, masks all packages from `guru`,
   `steam-overlay`, and `gentoo-zh` in `/etc/portage/package.mask/overlays`
   with an allowlist in `/etc/portage/package.unmask/overlays`, and generates
   `/etc/portage/binrepos.conf/<repo>.conf` from `/etc/portage/make.profile`.
5. **`security`**: Disables core dumps via
   `/etc/security/limits.d/10-disable-coredump.conf`,
   `/etc/systemd/coredump.conf.d/disable-coredump.conf`, and
   `/etc/systemd/system.conf.d/disable-coredump.conf`. Tightens
   `/etc/cron.daily` to `0700`, sets `SHA_CRYPT_MIN_ROUNDS` and
   `SHA_CRYPT_MAX_ROUNDS` to `50000` in `/etc/login.defs`, installs
   `/etc/modprobe.d/security-blacklist.conf` and
   `/etc/sysctl.d/99-security.conf`, configures `/etc/sudoers.d/wheel` (with
   `SSH_AUTH_SOCK` preserved), writes `/etc/security/authorized_keys` and
   `/etc/pam.d/sudo` for `pam_ssh_agent_auth`, and adds
   `/etc/environment.d/10-ssh-auth-sock.conf`.
6. **`apparmor`**: Creates `/var/cache/apparmor` (`0700`), installs AppArmor
   modes, `flags.d/`, `parser.conf`, Gentoo PAM abstractions and binary/pager
   tunables, the `verified-ansible-pull` profile, and `/etc/apparmor.d/local/`
   overrides. Enables/starts `auditd.service`, runs
   `DISTRIBUTION=arch aa-install --install --no-reload`, and enables/starts
   `apparmor.service`.
7. **`zram`**: Installs `/etc/systemd/zram-generator.conf.d/zram.conf`
   configuring `zram0` with `lz4` compression and `zram-size = ram / 2`.
8. **`logind`**: Installs `/etc/systemd/logind.conf.d/disable-lid-suspend.conf`
   to ignore laptop lid switch events on battery, external power, and dock.
9. **`ntsync`**: Installs `/etc/modules-load.d/ntsync.conf` and restarts
   `systemd-modules-load` to load the `ntsync` kernel module at boot.
10. **`sunshine`**: Installs
    `/etc/systemd/user/app-dev.lizardbyte.app.Sunshine.service.d/10-boot.conf`
    so the Sunshine user unit starts under `default.target` instead of waiting
    for `graphical-session.target`.

## Validation

Local validation uses the same packages installed by `.github/workflows/ci.yml`:
`ansible-core`, `ansible-lint`, `python3-jinja2`, `python3-yaml`, `shellcheck`,
`systemd` (for `systemd-analyze`), and `yamllint`.

Run all lint checks and unit tests together:

```bash
./lint.sh
```

Or run lint checks and unit tests separately:

```bash
./lint.sh --lint-only
./lint.sh --tests-only
```

To verify overlay allowlist parity against a local checkout of
`compact-orb/fluffy-couscous`:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 \
  /path/to/fluffy-couscous/lib/check_overlay_allowlist.py \
  --defaults-file roles/portage/defaults/main.yml \
  --mask-file /path/to/fluffy-couscous/portage/stage3/package.mask/overlays \
  --unmask-file \
  /path/to/fluffy-couscous/portage/stage3/package.unmask/overlays
```

Pass `--warn-only` to emit a GitHub Actions warning annotation and exit `0`
on allowlist drift (parse and I/O errors still exit `2`).
