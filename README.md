# potential-memory

Local Ansible playbook (`local.yml`) for configuring Gentoo Linux hosts with
verified `ansible-pull`, bootloader updates, NetworkManager, Portage
repositories, host hardening, AppArmor, zram, logind, ntsync, and Sunshine.

> **Security Warning:** `roles/security/defaults/main.yml` hardcodes a personal
> SSH public key in `sudo_ssh_authorized_keys`. The `security` role writes this
> list to `/etc/security/authorized_keys` and configures `/etc/pam.d/sudo` to
> accept it via `pam_ssh_agent_auth`.
>
> Before running `local.yml` on any host you do not share with that key holder,
> override `sudo_ssh_authorized_keys` with your own key(s) or an empty list:
>
> ```bash
> sudo ansible-playbook local.yml \
>   -e '{"sudo_ssh_authorized_keys": []}'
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

## Usage

`local.yml` targets `localhost` with `connection: local` and
`gather_facts: false`. A `pre_tasks` check runs `systemctl is-system-running`
and sets `systemd_is_booted`, allowing the playbook to run both on booted
systems and inside chroots (skipping live service starts/reloads when systemd
is not booted).

Run locally with an explicit `sudo_ssh_authorized_keys` override:

```bash
# Dry run first
sudo ansible-playbook local.yml --check --diff \
  -e '{"sudo_ssh_authorized_keys": ["ssh-ed25519 AAAA... you@host"]}'

# Apply configuration
sudo ansible-playbook local.yml \
  -e '{"sudo_ssh_authorized_keys": ["ssh-ed25519 AAAA... you@host"]}'
```

To run directly from Git via `ansible-pull`:

```bash
sudo ansible-pull \
  -U https://github.com/compact-orb/potential-memory.git \
  -e '{"sudo_ssh_authorized_keys": []}' \
  local.yml
```

## Variables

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

Run all lint checks and unit tests together:

```bash
./lint.sh
```

Or run lint checks and unit tests separately:

```bash
./lint.sh --lint-only
./lint.sh --tests-only
```
