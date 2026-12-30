# potential-memory

Local Ansible playbook (`local.yml`) for configuring Gentoo Linux hosts with
verified `ansible-pull`, bootloader updates, NetworkManager, Portage
repositories, host hardening, AppArmor, zram, logind, ntsync, Sunshine, and
opt-in Vaultwarden, `gcm-control`, `mail-mcp`, and `laughing-octo-spork` (with
shared NGINX/Certbot and `mcp-auth-proxy` helpers and encrypted Vaultwarden S3
backups).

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
8. **`polkit` (`sys-auth/polkit`)**: `roles/security/tasks/main.yml` creates
   `/etc/polkit-1/rules.d` owned by `polkitd:polkitd` (`0700`) and installs
   `10-admin.rules`.
9. **`gpg` and `gpgconf` (`app-crypt/gnupg`)**:
   `roles/portage/files/trust-binpkg-key.sh` runs `gpg` and `gpgconf` to import
   and trust `binpkg.asc` in `/etc/portage/gnupg`.
10. **`auditd.service` (`sys-process/audit`) and `apparmor.service`
    (`sys-apps/apparmor`)**: `roles/apparmor/tasks/main.yml` enables and starts
    both services.
11. **`NetworkManager` (`net-misc/networkmanager`) and `sshd.service`
    (`net-misc/openssh`)**: `roles/network/tasks/main.yml` enables
    `NetworkManager-wait-online.service` and enables/starts
    `NetworkManager.service` and `sshd.service`.
12. **Vaultwarden, `gcm-control`, `mail-mcp`, `laughing-octo-spork`, NGINX, and
    Certbot (opt-in)**: `www-servers/nginx`, `app-crypt/certbot`
    (`certbot.timer`), `net-firewall/nftables` (when
    `nginx_firewall_enabled: true`), plus `app-admin/vaultwarden` (+ `sqlite3`,
    `tar`, `gpg`/`gpgconf`, `net-misc/rclone`),
    `net-vpn/glowing-computing-machine`,
    `net-mail/mail-mcp` + `net-proxy/mcp-auth-proxy`, or
    `net-misc/laughing-octo-spork` + `net-proxy/mcp-auth-proxy` for each
    enabled role.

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
- **`roles/gcm_control/defaults/main.yml`**:
  - `gcm_dns_domain`: Lowercase non-`.local` RFC-1123 domain (up to 253
    characters; both bare `local` and `*.local` are rejected, while
    `local.internal` is valid), defaulting to `gcm.internal`.
  - `gcm_dns_upstreams`: Non-empty list of `ip@port#sni` strings (port
    `1..65535`, up to 256 characters) rendered into
    `/etc/gcm-control/config.env`. **Defaults to four DoT endpoints on a
    personal Cloudflare Gateway hostname; override it in
    `/etc/ansible/local-vars.yml` when enabling `gcm_control`.**

## Roles

`local.yml` applies fourteen roles in the following order (with internal
task-scoped helper roles `roles/nginx` and `roles/mcp_auth_proxy` included by
the opt-in service roles rather than listed as top-level roles):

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
   `/etc/pam.d/sudo` for `pam_ssh_agent_auth`, installs
   `/etc/polkit-1/rules.d/10-admin.rules` for `wheel` polkit admin rules, and
   adds `/etc/environment.d/10-ssh-auth-sock.conf`.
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
11. **`vaultwarden`**: Opt-in (`vaultwarden_enabled: false` by default). When
    enabled in `/etc/ansible/local-vars.yml`, renders
    `/etc/vaultwarden/vaultwarden.conf`, installs a `10-secrets.conf` drop-in
    reading optional `/etc/vaultwarden/secrets.env` (`root:root`, `0600`),
    delegates reverse-proxy and Certbot TLS setup to the shared `nginx` helper
    role (`roles/nginx/{tasks/base.yml,tasks/service_vhost.yml}` with catch-all
    `default_server` rejection and per-service `/etc/nginx/conf.d/*.conf`
    vhosts shared with `gcm-control`, `mail-mcp`, and `laughing-octo-spork`),
    and installs daily encrypted SQLite-to-S3 backups via
    `vaultwarden-backup.timer` (configured via `/etc/vaultwarden/backup.env`,
    `root:root`, `0600`).
12. **`gcm_control`**: Opt-in (`gcm_control_enabled: false` by default).
    Renders non-secret `/etc/gcm-control/config.env` (`root:root`, `0600`),
    adds `nginx` to the `gcm-control` group (`Restart nginx`), proxies `/v1/`
    over `http://unix:/run/gcm-control/control.sock` with SSE buffering disabled
    and `64k` body limit, and starts `gcm-control.service` only when both
    host-managed `/etc/gcm-control/{bootstrap,control}.secret` exist.
13. **`mail_mcp`**: Opt-in (`mail_mcp_enabled: false` by default). Renders
    non-secret `/etc/mail-mcp/mail-mcp.env` (`127.0.0.1:8001/mcp`) and
    `/etc/mcp-auth-proxy/mcp-auth-proxy.env` (`127.0.0.1:8002` targeting
    `http://127.0.0.1:8001` without `/mcp`), proxies NGINX only to
    `127.0.0.1:8002` with SSE buffering disabled and `25M` body limit, and
    starts each unit only when its host-managed secret file exists
    (`/etc/mail-mcp/config.toml` or `/etc/mcp-auth-proxy/secrets.env`).
14. **`laughing_octo_spork`**: Opt-in (`laughing_octo_spork_enabled: false`
    by default). Renders non-secret `/etc/laughing-octo-spork.env`
    (`127.0.0.1:8003`, isolated from `/etc/laughing-octo-spork` for
    `LoadCredential=`) and `/etc/mcp-auth-proxy/laughing-octo-spork.env`
    (`127.0.0.1:8004` targeting `http://127.0.0.1:8003` without `/mcp`),
    proxies NGINX to `127.0.0.1:8004` with SSE buffering disabled, `1M` body
    limit, `720s` timeout (60s margin over the broker's 660s timeout), and
    `X-Request-ID`, and starts `laughing-octo-spork.service` only when
    `/etc/laughing-octo-spork/colab_adc.json` is a regular file and
    `mcp-auth-proxy@laughing-octo-spork.service` only when
    `/etc/mcp-auth-proxy/secrets.env` exists (shared via a systemd drop-in).

### Shared `nginx` Helper Role

Services such as `vaultwarden`, `gcm-control`, `mail-mcp`, and
`laughing-octo-spork` share `roles/nginx/` instead of owning
`/etc/nginx/nginx.conf`:

- `tasks_from: base.yml` runs at most once per host per play and installs
  `/etc/nginx/nginx.conf` (with catch-all `default_server` rejection: HTTP
  `444` and HTTPS `ssl_reject_handshake on`, plus
  `geo $realip_remote_addr $nginx_edge_allowed`), `reload-nginx.sh`,
  `nginx.service`, and optional Bunny CDN IP sync (`update-bunny-ips.timer`)
  and `nftables` port-443 firewall (`nginx-edge-firewall.service`).
- `tasks_from: service_vhost.yml` is the entrypoint used by opt-in service
  roles (`vaultwarden`, `gcm_control`, `mail_mcp`, and `laughing_octo_spork`).
  It accepts
  a required `nginx_service_vhost` mapping (`prefix`, `vhost_name`, `upstream`,
  plus optional per-service defaults for any per-vhost option key derived from
  `roles/nginx/defaults/main.yml` via `pm_nginx_vhost_option_keys`) and
  optional invocation-scoped control flags: `nginx_service_validate_only`
  (default `false`; dispatches to `validate_vhost.yml` instead of `vhost.yml`
  for fail-fast preflight checks), `nginx_service_restart_needed` (when
  defined, sets `restart_needed` directly to request a full NGINX restart
  during ACME bootstrap without looking up `<prefix>_restart_needed`), and
  `nginx_skip_validation` (default `false`; passed through to `vhost.yml` to
  skip repeating preflight validation after a `nginx_service_validate_only`
  pass). It reads `<prefix>_domain` and `<prefix>_origin_domain` to build
  `nginx_cert_domain` and `nginx_server_names`, resolves `restart_needed` as
  `nginx_service_restart_needed` -> `nginx_service_vhost.restart_needed` ->
  `nginx_restart_needed`, and resolves the other 14 per-vhost option keys
  (`certbot_enabled`, `certbot_email`, `certbot_webroot`,
  `client_max_body_size`, `trusted_proxies`, `real_ip_header`,
  `proxy_buffering`, `proxy_request_buffering`, `proxy_read_timeout`,
  `upstream_keepalive`, `subpath`, `location_path`, `allow_edge_only`,
  `extra_location_config`) as `<prefix>_<opt>` -> `nginx_service_vhost.<opt>`
  -> `nginx_<opt>`. It then passes the resolved config through
  `pm_build_nginx_vhost_vars` into a stateless, task-scoped `nginx_vhost` dict
  (avoiding host-scoped fact leakage across services) and forwards
  `nginx_var_prefix` (`nginx_service_vhost.prefix`) so `validate_vhost.yml`
  reports caller-prefixed variable names (such as `<prefix>_origin_domain` and
  `<prefix>_certbot_email`) on validation failure.
- `tasks_from: validate_vhost.yml` runs a single `ansible.builtin.assert`
  calling `pm_validate_nginx_vhost`, which verifies `nginx_vhost` is a mapping,
  normalizes canonical per-vhost defaults from `roles/nginx/defaults/main.yml`
  (preserving explicit `null` overrides), validates all vhost fields in one
  Python pass (vhost naming, hostnames, paths, body size, proxy/keepalive
  options, `subpath`/`location_path` mutual exclusivity, and Certbot email
  requirements), and formats failure messages with `nginx_var_prefix` (default
  `nginx`).
- `tasks_from: vhost.yml` runs `validate_vhost.yml` (unless
  `nginx_skip_validation: true`), creates `nginx_certbot_webroot` and
  enables/starts `certbot.timer` when `nginx_certbot_enabled` is `true`,
  bootstraps an HTTP-only ACME webroot vhost to issue a Certbot cert when
  `fullchain.pem`/`privkey.pem` are missing, and renders
  `/etc/nginx/conf.d/<nginx_vhost_name>.conf`. It requires the task-scoped
  `nginx_vhost` dict (supplied by `service_vhost.yml` or directly by callers)
  and applies canonical per-vhost defaults via `pm_normalize_nginx_vhost`.
- Host-wide shared defaults: `vaultwarden`, `gcm_control`, `mail_mcp`, and
  `laughing_octo_spork` omit the six shared NGINX/Certbot defaults
  (`nginx_certbot_email`, `nginx_certbot_enabled`, `nginx_certbot_webroot`,
  `nginx_allow_edge_only`, `nginx_trusted_proxies`, and
  `nginx_real_ip_header`) from their role defaults. Operators can set these
  once in `/etc/ansible/local-vars.yml` and override them per service via
  `<prefix>_<opt>` (for example, `vaultwarden_certbot_email` or
  `gcm_control_allow_edge_only`).
- Required keys in `nginx_vhost` for direct `vhost.yml` / `validate_vhost.yml`
  calls: `nginx_vhost_name`, `nginx_cert_domain`, `nginx_server_names`,
  `nginx_upstream`, and `nginx_certbot_email` (when
  `nginx_certbot_enabled: true`).
- Key optional variables (defaults in `roles/nginx/defaults/main.yml`):
  `nginx_proxy_buffering` (default `true`; set `false` for SSE services like
  `mail-mcp` and `laughing-octo-spork`, which also sets `gzip off;` and raises
  `proxy_read_timeout`/`proxy_send_timeout` to `3600s` unless overridden, such
  as `laughing-octo-spork`'s `720s` with a 60s margin over the 660s broker
  timeout),
  `nginx_proxy_request_buffering` (default `true`; set `false` for
  large/streaming uploads), `nginx_proxy_read_timeout`,
  `nginx_client_max_body_size`, `nginx_trusted_proxies`,
  `nginx_real_ip_header`, `nginx_upstream_keepalive` (supports both
  `http(s)://` TCP and `http://unix:/abs/path.sock` upstreams),
  `nginx_subpath` (optional end-to-end subpath like `"/vault"`, no trailing
  slash; drops non-matching HTTPS requests with `444`, enables `no_log` on vhost
  template tasks, and requires `nginx_upstream` to have no path or trailing
  slash and not be a Unix socket (`http://unix:...`)), `nginx_location_path`
  (optional prefix like `"/v1/"` starting and ending with `/`; returns `404` on
  `/`; mutually exclusive with `nginx_subpath`),
  `nginx_bunny_cdn_enabled` (auto-syncs Bunny CDN IPv4/IPv6 edge lists every
  6 hours), `nginx_firewall_enabled` (manages `table inet nginx_edge_filter`
  restricting TCP/443 before TLS), `nginx_firewall_allow_bunny` (default
  `true`; when `nginx_firewall_enabled` is `true`, also enables
  `update-bunny-ips.timer` and allows Bunny CDN IPs unless explicitly set to
  `false`), `nginx_firewall_extra_cidrs` (extra IPs/CIDRs allowed in both
  `nftables` and NGINX `$nginx_edge_allowed`), `nginx_allow_edge_only`
  (per-vhost `444` unless `$nginx_edge_allowed` is `1`, and includes
  `/etc/nginx/bunny-realip.conf` only when Bunny CDN IP sync is enabled via
  `nginx_bunny_cdn_enabled` or `nginx_firewall_enabled` +
  `nginx_firewall_allow_bunny`), `nginx_extra_location_config`, and
  `nginx_restart_needed` (default `false`; requests a full NGINX restart
  instead of a reload during ACME bootstrap, e.g. to pick up new supplementary
  groups). Set `nginx_bunny_cdn_enabled` and `nginx_firewall_*` host-wide in
  `/etc/ansible/local-vars.yml` (do not override them inside individual
  roles' `include_role` calls to `base.yml`).
- Output fact set by `vhost.yml`: `nginx_vhost_restarted` is reset to `false`
  on each invocation and set to `true` when ACME bootstrap starts or restarts
  NGINX, so callers like `roles/gcm_control/tasks/configure.yml` can skip a
  duplicate `Restart nginx` handler.

### Shared `mcp_auth_proxy` Helper Role

MCP service roles (`mail_mcp` and `laughing_octo_spork`) share
`roles/mcp_auth_proxy/` to validate and configure `mcp-auth-proxy` units and
their NGINX virtual hosts:

- `tasks_from: service.yml` is the single entrypoint. It validates upfront that
  `mcp_auth_proxy_service` is a mapping containing all four required non-empty
  string keys before dispatching to `validate.yml` or `apply.yml`:
  - `prefix`: caller variable prefix (e.g. `mail_mcp`, `laughing_octo_spork`).
  - `vhost_name`: unique NGINX vhost slug for `/etc/nginx/conf.d/<name>.conf`.
  - `env_path`: rendered non-secret env file path under `/etc/mcp-auth-proxy/`.
  - `service_name`: systemd unit name (e.g. `mcp-auth-proxy.service`,
    `mcp-auth-proxy@laughing-octo-spork.service`).
- Shared secrets: all `mcp-auth-proxy` instances share host-managed
  `/etc/mcp-auth-proxy/secrets.env` (`root:root`, `0600`). For templated `@`
  units, `apply.yml` installs
  `/etc/systemd/system/mcp-auth-proxy@.service.d/10-secrets.conf` to override
  the upstream unit's `%i.secrets.env` with `/etc/mcp-auth-proxy/secrets.env`.
- Optional invocation-scoped control flags:
  - `mcp_auth_proxy_validate_only` (default `false`): runs `validate.yml` only
    for fail-fast preflight checks before any host mutation.
  - `mcp_auth_proxy_skip_validation` (default `false`): skips repeating
    `validate.yml` inside `apply.yml` after a preflight pass.
- Expected caller variables (resolved via `<prefix>_*`):
  `<prefix>_domain`, `<prefix>_http_host`, `<prefix>_http_port`,
  `<prefix>_auth_proxy_host`, `<prefix>_auth_proxy_port`,
  `<prefix>_auth_proxy_data_path`, `<prefix>_auth_proxy_refresh_grace_period`,
  and `<prefix>_auth_proxy_trusted_proxies`.
- Delegated NGINX vhost behavior: `service.yml` constructs a task-scoped
  `nginx_service_vhost` targeting `http://<auth_proxy_host>:<auth_proxy_port>`
  (IPv6 hosts bracketed) with `proxy_buffering: false` and delegates preflight
  and rendering to `roles/nginx/tasks/base.yml` and `service_vhost.yml`.
- Handler flushing: `apply.yml` runs `meta: flush_handlers` before enabling and
  starting the proxy unit so a subsequent MCP role cannot overwrite shared
  `_mcp_auth_proxy_*` host facts before the first service restarts.

### Opt-in Vaultwarden Configuration (No Secrets in Git)

Add non-secret settings to `/etc/ansible/local-vars.yml` on the Vaultwarden
host:

```yaml
vaultwarden_enabled: true
vaultwarden_domain: "https://vault.example.com"
vaultwarden_origin_domain: "origin.example.com"
vaultwarden_certbot_email: "admin@example.com"
# Optional for non-Bunny reverse proxies (or without allow_edge_only):
vaultwarden_trusted_proxies:
  - "1.2.3.0/24"
vaultwarden_real_ip_header: "X-Forwarded-For"
```

- **`vaultwarden_domain` vs `vaultwarden_origin_domain`:** `vaultwarden_domain`
  is the public URL clients use; `vaultwarden_origin_domain` must resolve
  directly (unproxied) to this host so Certbot HTTP-01 webroot validation can
  issue and renew its TLS cert (the cert only covers
  `vaultwarden_origin_domain`, so point your CDN's origin TLS verification at
  it). Both hostnames are added to `server_name`. When using Bunny CDN or
  another external proxy, leave port `80` reachable for HTTP-01 challenges and
  restrict port `443` in your firewall/security group to the proxy's egress IPs
  so direct clients cannot bypass CDN controls by sending `Host: <public-host>`
  to the origin SNI.
- **Subpath (optional, end-to-end):** Set `vaultwarden_subpath` (e.g.
  `"/vault"`, no trailing slash) matching `vaultwarden_domain`. NGINX
  redirects `= /vault` to `/vault/`, forwards `/vault/` verbatim, and drops
  requests outside it with `444`. Test mobile/desktop clients after enabling,
  since official Bitwarden mobile apps have historically had quirks with
  subpaths.
- **Bunny CDN & `nftables` edge allowlist (optional):** Set
  `nginx_bunny_cdn_enabled: true`, `nginx_firewall_enabled: true`, and
  `vaultwarden_allow_edge_only: true` in `/etc/ansible/local-vars.yml` (add
  your own IP/CIDRs to `nginx_firewall_extra_cidrs` for direct testing).
  `update-bunny-ips.timer` refreshes Bunny IPv4/IPv6 lists into NGINX (`geo
  $realip_remote_addr` + `bunny-realip.conf`) and `table inet
  nginx_edge_filter` (TCP/443 only; port `80` stays open for HTTP-01).
  `/etc/nginx/bunny-realip.conf` is only included on vhosts with
  `*_allow_edge_only: true`, so `vaultwarden_trusted_proxies` is only needed
  for non-Bunny proxies or vhosts without `allow_edge_only`.
- **Web Vault (`www-apps/vaultwarden-web`):** `vaultwarden_web_vault_enabled`
  defaults to `true` and `vaultwarden_web_vault_folder` defaults to
  `/usr/share/webapps/vaultwarden-web` (matching Gentoo's
  `app-admin/vaultwarden[web]` package). Set
  `vaultwarden_web_vault_enabled: false` in `/etc/ansible/local-vars.yml` if
  you serve the Web Vault separately (e.g. Bunny Storage behind Bunny CDN).
- **WebSockets (`ENABLE_WEBSOCKET`):** `vaultwarden_websocket_enabled` defaults
  to `false`. Set it to `true` in `/etc/ansible/local-vars.yml` if needed.
- **Operator-managed secret files (`root:root`, `0600`):**
  - `/etc/vaultwarden/secrets.env`: Vaultwarden secrets (for example
    `ADMIN_TOKEN=...`, `PUSH_INSTALLATION_ID=...`, `PUSH_INSTALLATION_KEY=...`).
    Loaded via `EnvironmentFile=-/etc/vaultwarden/secrets.env`; missing files
    are ignored silently, and manual edits require
    `systemctl restart vaultwarden.service`.
  - `/etc/vaultwarden/backup.env`: Backup credentials (`S3_BUCKET`,
    `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `BACKUP_ENCRYPTION_KEY`, plus
    optional `S3_ENDPOINT` (empty for AWS S3), `S3_REGION=auto`,
    `S3_PROVIDER=Other`, `S3_PREFIX=vaultwarden`, `BACKUP_RETENTION_DAYS=30`,
    and `VAULTWARDEN_DATA_DIR=/var/lib/vaultwarden`).
    `vaultwarden-backup.service` runs as `User=vaultwarden` and receives
    `backup.env` via `LoadCredential=` (parsed strictly as `KEY=VAL` with no
    shell expansion, no `export`, and no spaces around `=`). Test manually with
    `sudo systemctl start vaultwarden-backup.service`; the unit skips silently
    via `ConditionPathExists` when `backup.env` is absent.

### Restoring from an Encrypted Backup

Download the archive from
`<S3_BUCKET>/<S3_PREFIX>/vaultwarden-<timestamp>.tar.gz.gpg` and use
`BACKUP_ENCRYPTION_KEY` from `backup.env` as the GPG passphrase. Decrypt inside
a `0700` temp dir (`umask 077`) so `gpg` verifies the integrity check (MDC)
before extracting into `/var/lib/vaultwarden`:

```bash
umask 077
sudo systemctl stop vaultwarden-backup.timer vaultwarden.service
restore_dir="$(mktemp -d)"
gpg --decrypt --output "${restore_dir}/vw-restore.tar.gz" \
  vaultwarden-<timestamp>.tar.gz.gpg
sudo tar --extract --gzip --file="${restore_dir}/vw-restore.tar.gz" \
  --directory=/var/lib/vaultwarden
rm -rf "${restore_dir}"
sudo rm -f /var/lib/vaultwarden/db.sqlite3-wal \
  /var/lib/vaultwarden/db.sqlite3-shm
sudo chown -R vaultwarden:vaultwarden /var/lib/vaultwarden
sudo systemctl start vaultwarden.service vaultwarden-backup.timer
```

### Opt-in `gcm-control` Configuration (No Secrets in Git)

Add non-secret settings to `/etc/ansible/local-vars.yml`:

```yaml
gcm_control_enabled: true
gcm_control_domain: "https://gcm.example.com"
gcm_control_origin_domain: "gcm-origin.example.com"
gcm_control_certbot_email: "admin@example.com"
# Override the default personal Cloudflare Gateway DoT upstreams
# (non-empty YAML list of ip@port#sni strings, port 1..65535, <=256 chars):
# gcm_dns_upstreams:
#   - "1.1.1.1@853#cloudflare-dns.com"
#   - "1.0.0.1@853#cloudflare-dns.com"
# Optional: lowercase non-.local RFC-1123 domain (<=253 chars; bare
# "local" and "*.local" are rejected, while "local.internal" is valid):
# gcm_dns_domain: "gcm.internal"
# Optional: restrict HTTPS to Bunny CDN + nginx_firewall_extra_cidrs
gcm_control_allow_edge_only: false
```

`gcm_dns_domain` defaults to `gcm.internal` (must be a lowercase non-`.local`
RFC-1123 domain up to 253 characters; both bare `local` and `*.local` are
rejected, while `local.internal` is valid) and `gcm_p2p_port` defaults to `0`.
`gcm_dns_upstreams` defaults to four DoT endpoints on a personal Cloudflare
Gateway hostname (`uzy7bzhftf.cloudflare-gateway.com`); override it in
`/etc/ansible/local-vars.yml` with a non-empty YAML list of `ip@port#sni`
strings (port `1..65535`, up to 256 characters). Place host-managed
`/etc/gcm-control/bootstrap.secret` and `/etc/gcm-control/control.secret`
(`root:root`, `0600`) on the host; Ansible never writes them and only starts
`gcm-control.service` once both exist.

### Opt-in `mail-mcp` + `mcp-auth-proxy` Configuration (No Secrets in Git)

Add non-secret settings to `/etc/ansible/local-vars.yml`:

```yaml
mail_mcp_enabled: true
mail_mcp_domain: "https://mail.example.com"
mail_mcp_origin_domain: "mail-origin.example.com"
mail_mcp_certbot_email: "admin@example.com"
# Optional: restrict HTTPS to Bunny CDN + nginx_firewall_extra_cidrs
mail_mcp_allow_edge_only: false
```

`mail_mcp_domain` must be an `https://` origin URL without a path (required by
`mcp-auth-proxy` `EXTERNAL_URL`). NGINX proxies only to `mcp-auth-proxy`
(`127.0.0.1:8002`), never directly to `mail-mcp` (`127.0.0.1:8001/mcp`).
`MCP_AUTH_PROXY_TARGET` omits `/mcp` because `mcp-auth-proxy` `v2.11.5` joins
request paths onto the target URL. `mail_mcp_auth_proxy_trusted_proxies`
defaults to `["127.0.0.1/32"]` (CIDR notation is required).

Host-managed files (`root:root`, `0600`, never written by Ansible):

- `/etc/mail-mcp/config.toml`: Loaded via `LoadCredential=` by
  `mail-mcp.service` (`--config %d/config.toml`). The unit skips starting via
  `ConditionPathExists` and Ansible checks existence before starting it.
- `/etc/mcp-auth-proxy/secrets.env`: Shared across all `mcp-auth-proxy`
  instances; must contain `PASSWORD_HASH=<bcrypt>` (loaded via optional
  `EnvironmentFile=-`, never on argv). `mcp-auth-proxy.service` enforces
  `ConditionPathExists` on this file alongside Ansible startup checks.

### Opt-in `laughing-octo-spork` + `mcp-auth-proxy` (No Secrets in Git)

Install packages from `automatic-journey` first (`--getbinpkg=n` if building
from source before binary packages exist):

```bash
sudo emaint sync -r automatic-journey
sudo emerge --getbinpkg=n --oneshot \
  net-misc/laughing-octo-spork '>=net-proxy/mcp-auth-proxy-2.11.5-r5'
```

Point DNS for `laughing_octo_spork_origin_domain` at the host (for Certbot
HTTP-01) and `laughing_octo_spork_domain` at your public/CDN endpoint, then add
non-secret settings to `/etc/ansible/local-vars.yml`:

```yaml
laughing_octo_spork_enabled: true
laughing_octo_spork_domain: "https://colab.example.com"
laughing_octo_spork_origin_domain: "colab-origin.example.com"
laughing_octo_spork_certbot_email: "admin@example.com"
# Optional: restrict HTTPS to Bunny CDN + nginx_firewall_extra_cidrs
laughing_octo_spork_allow_edge_only: false
```

`laughing_octo_spork_domain` must be an `https://` origin URL without a path
(required by `mcp-auth-proxy` `EXTERNAL_URL`). NGINX proxies only to
`mcp-auth-proxy@laughing-octo-spork` (`127.0.0.1:8004`) with SSE buffering
disabled, `1M` body limit, `720s` read/send timeouts (60s margin over the
broker's 660s timeout), and `X-Request-ID`, never directly to
`laughing-octo-spork` (`127.0.0.1:8003`). `MCP_AUTH_PROXY_TARGET` omits `/mcp`
because `mcp-auth-proxy` joins request paths onto the target URL and
`laughing-octo-spork` serves `/mcp` directly.
`laughing_octo_spork_auth_proxy_trusted_proxies` defaults to `["127.0.0.1/32"]`
(CIDR notation is required).

Host-managed files (`root:root`, `0600`, regular files — systemd
`LoadCredential=` ignores symlinks; never written by Ansible):

- `/etc/laughing-octo-spork/colab_adc.json`: Required OAuth ADC credentials
  (must include `quota_project_id`). Loaded via `LoadCredential=` by
  `laughing-octo-spork.service`, which enforces `ConditionPathExists` alongside
  Ansible startup checks.
- `/etc/laughing-octo-spork/{gcp_sa.json,github_app.json,github_app.pem}`
  and `/etc/laughing-octo-spork/s3.json`: Optional provider credentials.
  See the upstream `laughing-octo-spork` README for step-by-step creation.
- `/etc/mcp-auth-proxy/secrets.env`: Shared with `mail-mcp` and any other
  `mcp-auth-proxy` service; must contain `PASSWORD_HASH=<bcrypt>` (for example
  from `htpasswd -nbBC 10 "" '<password>' | cut -d: -f2`). Loaded via optional
  `EnvironmentFile=-`, never on argv.
  `mcp-auth-proxy@laughing-octo-spork.service` enforces `ConditionPathExists`
  on both its env file and this shared secrets file via the drop-in below,
  alongside Ansible startup checks.

Ansible-managed files (`root:root`, overwritten on each Ansible run; `0600`
unless noted):

- `/etc/laughing-octo-spork.env`: Rendered from `laughing-octo-spork.env.j2`
  by `roles/laughing_octo_spork/tasks/configure.yml` (outside
  `/etc/laughing-octo-spork/` so `LoadCredential=` only reads host-managed
  credentials).
- `/etc/mcp-auth-proxy/laughing-octo-spork.env`: Rendered by the shared
  `mcp_auth_proxy` helper role (`mcp-auth-proxy.env.j2`).
- `/etc/systemd/system/mcp-auth-proxy@.service.d/10-secrets.conf` (`0644`):
  Installed by `roles/mcp_auth_proxy` so templated instances share
  `/etc/mcp-auth-proxy/secrets.env`.
- `/etc/nginx/conf.d/laughing-octo-spork.conf`: Rendered by the shared `nginx`
  helper role (`vhost.conf.j2`).

After running `sudo /usr/local/sbin/verified-ansible-pull`, verify:

```bash
curl --fail http://127.0.0.1:8003/healthz
systemctl is-active laughing-octo-spork.service \
  mcp-auth-proxy@laughing-octo-spork.service
```

If `mail_mcp_enabled` is `true` on the same host, also check `mail-mcp.service`
and `mcp-auth-proxy.service`.

Connect `<laughing_octo_spork_domain>/mcp` (for example,
`https://colab.example.com/mcp`, since `laughing_octo_spork_domain` already
includes `https://`) in `gemini.google.com`, log in through `mcp-auth-proxy`,
and run one GCP or GitHub token mint to verify `MemoryDenyWriteExecute=yes` and
`PrivateUsers=yes` under live CPython + `dev-python/cryptography`.

## Validation

Local validation uses the same packages installed by `.github/workflows/ci.yml`:
`ansible-core`, `ansible-lint`, `flake8`, `gnupg`, `mypy`, `python3-jinja2`,
`python3-yaml`, `shellcheck`, `sqlite3`, `systemd` (for `systemd-analyze`), and
`yamllint`.

Run all lint checks and unit tests together:

```bash
./lint.sh
```

Or run lint checks and unit tests separately (set `TEST_JOBS=1` to run unit
tests serially):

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
