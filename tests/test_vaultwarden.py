#!/usr/bin/env python3
"""Unit and offline integration tests for roles/vaultwarden."""

from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

import jinja2
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
ROLE_DIR = REPO_ROOT / "roles" / "vaultwarden"
NGINX_ROLE_DIR = REPO_ROOT / "roles" / "nginx"
DEFAULTS_PATH = ROLE_DIR / "defaults" / "main.yml"
NGINX_DEFAULTS_PATH = NGINX_ROLE_DIR / "defaults" / "main.yml"
FILES_DIR = ROLE_DIR / "files"
TEMPLATES_DIR = ROLE_DIR / "templates"
NGINX_TEMPLATES_DIR = NGINX_ROLE_DIR / "templates"
BACKUP_SCRIPT = FILES_DIR / "vaultwarden-backup.sh"


def _load_defaults(path: Path = DEFAULTS_PATH) -> dict[str, object]:
    with path.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    assert isinstance(data, dict)
    return data


def _make_jinja_env(
    templates_dir: Path = TEMPLATES_DIR,
) -> jinja2.Environment:
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(templates_dir)),
        undefined=jinja2.StrictUndefined,
        keep_trailing_newline=True,
    )
    env.filters["bool"] = lambda val: bool(val)
    env.filters["dictsort"] = lambda val: sorted(val.items())
    env.filters["unique"] = lambda seq: list(dict.fromkeys(seq))
    return env


def _parse_unit_sections(path: Path) -> dict[str, list[tuple[str, str]]]:
    sections: dict[str, list[tuple[str, str]]] = {}
    current: str | None = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line[0] in ("#", ";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            sections.setdefault(current, [])
        elif "=" in line and current is not None:
            key, val = line.split("=", 1)
            sections[current].append((key.strip(), val.strip()))
    return sections


class TestVaultwardenRole(unittest.TestCase):
    """Tests for opt-in Vaultwarden role, templates, units, and backups."""

    def test_disabled_by_default_skips_configure(self) -> None:
        self.assertIsNotNone(shutil.which("ansible-playbook"))
        defaults = _load_defaults()
        self.assertIs(defaults["vaultwarden_enabled"], False)

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            playbook = tmp / "probe.yml"
            playbook.write_text(
                yaml.safe_dump(
                    [
                        {
                            "name": "Probe disabled vaultwarden role",
                            "hosts": "localhost",
                            "connection": "local",
                            "gather_facts": False,
                            "vars": {"systemd_is_booted": False},
                            "roles": [str(ROLE_DIR)],
                        }
                    ],
                    sort_keys=False,
                ),
                encoding="utf-8",
            )
            res = subprocess.run(
                [
                    "ansible-playbook",
                    "--inventory=localhost,",
                    str(playbook),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
        self.assertEqual(
            res.returncode,
            0,
            msg=f"stdout={res.stdout}\nstderr={res.stderr}",
        )
        self.assertIn("skipping", res.stdout)
        self.assertIn("failed=0", res.stdout)

    def test_vaultwarden_conf_template_non_secret(self) -> None:
        env = _make_jinja_env()
        ctx = dict(_load_defaults())
        ctx.update(
            {
                "vaultwarden_domain": "https://vault.example.com",
                "vaultwarden_extra_env": {
                    "SMTP_PORT": "587",
                    "ORG_CREATION_USERS": "none",
                },
            }
        )
        rendered = env.get_template("vaultwarden.conf.j2").render(ctx)
        self.assertIn("DATA_FOLDER=/var/lib/vaultwarden", rendered)
        self.assertIn("TMP_FOLDER=/var/cache/vaultwarden/tmp", rendered)
        self.assertIn("DOMAIN=https://vault.example.com", rendered)
        self.assertIn("WEB_VAULT_ENABLED=true", rendered)
        self.assertIn(
            "WEB_VAULT_FOLDER=/usr/share/webapps/vaultwarden-web",
            rendered,
        )
        self.assertIn("ENABLE_WEBSOCKET=false", rendered)
        self.assertIn("SIGNUPS_ALLOWED=false", rendered)
        self.assertIn("INVITATIONS_ALLOWED=false", rendered)
        self.assertIn("PUSH_ENABLED=false", rendered)
        self.assertIn("ROCKET_ADDRESS=127.0.0.1", rendered)
        self.assertIn("ROCKET_PORT=8000", rendered)
        self.assertNotIn("ADMIN_TOKEN=", rendered)
        self.assertNotIn("DATABASE_URL=", rendered)
        org_pos = rendered.index("ORG_CREATION_USERS=none")
        smtp_pos = rendered.index("SMTP_PORT=587")
        self.assertLess(org_pos, smtp_pos)

        ctx["vaultwarden_web_vault_enabled"] = False
        ctx["vaultwarden_websocket_enabled"] = True
        disabled = env.get_template("vaultwarden.conf.j2").render(ctx)
        self.assertIn("WEB_VAULT_ENABLED=false", disabled)
        self.assertIn(
            "WEB_VAULT_FOLDER=/usr/share/webapps/vaultwarden-web",
            disabled,
        )
        self.assertIn("ENABLE_WEBSOCKET=true", disabled)

    def test_vaultwarden_web_vault_folder_assertions(self) -> None:
        cfg_tasks = yaml.safe_load(
            (ROLE_DIR / "tasks" / "configure.yml").read_text(encoding="utf-8")
        )
        assert_task = cfg_tasks[0]
        base_vars = dict(_load_defaults())
        base_vars.update(
            {
                "vaultwarden_domain": "https://vault.example.com",
                "vaultwarden_origin_domain": "origin.example.com",
                "vaultwarden_certbot_enabled": False,
            }
        )
        with tempfile.TemporaryDirectory() as tmp_str:
            pb = Path(tmp_str) / "probe.yml"

            def _run(overrides: dict[str, object]) -> int:
                vars_map = dict(base_vars)
                vars_map.update(overrides)
                pb.write_text(
                    yaml.safe_dump(
                        [
                            {
                                "name": "Probe vaultwarden assertions",
                                "hosts": "localhost",
                                "connection": "local",
                                "gather_facts": False,
                                "vars": vars_map,
                                "tasks": [assert_task],
                            }
                        ]
                    ),
                    encoding="utf-8",
                )
                res = subprocess.run(
                    ["ansible-playbook", "--inventory=localhost,", str(pb)],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                return res.returncode

            self.assertEqual(_run({}), 0)
            self.assertEqual(
                _run({"vaultwarden_web_vault_folder": "/opt/vw-web/dist"}),
                0,
            )
            self.assertNotEqual(
                _run({"vaultwarden_web_vault_folder": ""}),
                0,
            )
            self.assertNotEqual(
                _run({"vaultwarden_web_vault_folder": "web-vault"}),
                0,
            )
            self.assertNotEqual(
                _run({"vaultwarden_web_vault_folder": "/usr/share/../etc"}),
                0,
            )
            self.assertNotEqual(
                _run({"vaultwarden_web_vault_folder": "/usr/share/bad;path"}),
                0,
            )
            self.assertNotEqual(
                _run({"vaultwarden_web_vault_folder": "/usr/share/bad\npath"}),
                0,
            )

    def test_shared_nginx_conf_catch_all(self) -> None:
        conf = (NGINX_ROLE_DIR / "files" / "nginx.conf").read_text(
            encoding="utf-8"
        )
        self.assertIn("worker_connections 1024;", conf)
        self.assertIn("listen 80 default_server;", conf)
        self.assertIn("return 444;", conf)
        self.assertIn("listen 443 ssl default_server;", conf)
        self.assertIn("ssl_reject_handshake on;", conf)
        self.assertEqual(conf.count("return 444;"), 2)
        self.assertIn("ssl_protocols TLSv1.2 TLSv1.3;", conf)
        self.assertIn("ssl_session_cache shared:SSL:10m;", conf)
        self.assertIn("gzip on;", conf)
        self.assertIn("gzip_proxied any;", conf)
        self.assertIn("'' '';", conf)
        self.assertIn("geo $realip_remote_addr $nginx_edge_allowed {", conf)
        self.assertIn("include /etc/nginx/edge-allowlist-geo.conf;", conf)
        self.assertIn("include /etc/nginx/conf.d/*.conf;", conf)

    def test_nginx_vhost_template_modes_and_multi_host(self) -> None:
        env = _make_jinja_env(NGINX_TEMPLATES_DIR)
        ctx = dict(_load_defaults(NGINX_DEFAULTS_PATH))
        ctx.update(
            {
                "nginx_vhost_name": "vaultwarden",
                "nginx_cert_domain": "origin.example.com",
                "nginx_server_names": [
                    "origin.example.com",
                    "vault.example.com",
                    "origin.example.com",
                ],
                "nginx_upstream": "http://127.0.0.1:8000",
                "nginx_client_max_body_size": "525M",
                "nginx_trusted_proxies": ["10.0.0.0/8", "192.0.2.1"],
            }
        )

        ctx["_nginx_tls_ready"] = False
        bootstrap = env.get_template("vhost.conf.j2").render(ctx)
        self.assertIn("listen 80;", bootstrap)
        self.assertNotIn("default_server", bootstrap)
        self.assertIn(
            "server_name origin.example.com vault.example.com;",
            bootstrap,
        )
        self.assertIn("/.well-known/acme-challenge/", bootstrap)
        self.assertIn("return 404;", bootstrap)
        self.assertNotIn("listen 443", bootstrap)
        self.assertNotIn("ssl_certificate", bootstrap)

        ctx["_nginx_tls_ready"] = True
        tls = env.get_template("vhost.conf.j2").render(ctx)
        self.assertIn("return 301 https://$host$request_uri;", tls)
        self.assertIn("listen 443 ssl;", tls)
        self.assertNotIn("default_server", tls)
        self.assertIn("http2 on;", tls)
        self.assertIn(
            "/etc/letsencrypt/live/origin.example.com/fullchain.pem",
            tls,
        )
        self.assertIn(
            'add_header Strict-Transport-Security "max-age=31536000" always;',
            tls,
        )
        self.assertNotIn("ssl_session_cache", tls)
        self.assertIn("upstream vaultwarden_backend {", tls)
        self.assertIn("server 127.0.0.1:8000;", tls)
        self.assertIn("keepalive 16;", tls)
        self.assertIn("proxy_pass http://vaultwarden_backend;", tls)
        self.assertNotIn("proxy_ssl_name", tls)
        self.assertIn("proxy_set_header Upgrade $http_upgrade;", tls)
        self.assertIn("proxy_set_header Connection $connection_upgrade;", tls)
        self.assertIn("proxy_set_header Host $host;", tls)
        self.assertIn("proxy_set_header X-Forwarded-For $remote_addr;", tls)
        self.assertNotIn("$proxy_add_x_forwarded_for", tls)
        self.assertIn("set_real_ip_from 10.0.0.0/8;", tls)
        self.assertIn("set_real_ip_from 192.0.2.1;", tls)
        self.assertIn("real_ip_header X-Forwarded-For;", tls)
        self.assertIn("real_ip_recursive on;", tls)
        self.assertNotIn("proxy_buffering off;", tls)

        ctx["nginx_proxy_buffering"] = False
        ctx["nginx_proxy_request_buffering"] = False
        ctx["nginx_extra_location_config"] = ["proxy_set_header X-Test 1;"]
        sse = env.get_template("vhost.conf.j2").render(ctx)
        self.assertIn("gzip off;", sse)
        self.assertIn("proxy_buffering off;", sse)
        self.assertIn("proxy_request_buffering off;", sse)
        self.assertIn("proxy_read_timeout 3600s;", sse)
        self.assertIn("proxy_send_timeout 3600s;", sse)
        self.assertIn("proxy_set_header X-Test 1;", sse)

        ctx["nginx_vhost_name"] = "mail-mcp"
        ctx["nginx_upstream"] = "http://127.0.0.1:9000/mcp"
        mcp = env.get_template("vhost.conf.j2").render(ctx)
        self.assertIn("upstream mail_mcp_backend {", mcp)
        self.assertIn("server 127.0.0.1:9000;", mcp)
        self.assertIn("proxy_pass http://mail_mcp_backend/mcp;", mcp)

        ctx["nginx_vhost_name"] = "secure-app"
        ctx["nginx_upstream"] = "https://backend.internal"
        ctx["nginx_real_ip_header"] = "x-forwarded-for"
        https_up = env.get_template("vhost.conf.j2").render(ctx)
        self.assertIn("server backend.internal:443;", https_up)
        self.assertIn("proxy_pass https://secure_app_backend;", https_up)
        self.assertIn("proxy_ssl_verify on;", https_up)
        self.assertIn("proxy_ssl_server_name on;", https_up)
        self.assertIn("proxy_ssl_name backend.internal;", https_up)
        self.assertIn("real_ip_recursive on;", https_up)

        ctx["nginx_upstream"] = "https://backend.internal:8443"
        https_port = env.get_template("vhost.conf.j2").render(ctx)
        self.assertIn("server backend.internal:8443;", https_port)
        self.assertIn("proxy_ssl_name backend.internal;", https_port)

        ctx["nginx_upstream"] = "https://[2001:db8::1]:8443"
        https_v6_port = env.get_template("vhost.conf.j2").render(ctx)
        self.assertIn("server [2001:db8::1]:8443;", https_v6_port)
        self.assertIn("proxy_ssl_name 2001:db8::1;", https_v6_port)

        ctx["nginx_upstream"] = "https://[2001:db8::1]"
        https_v6 = env.get_template("vhost.conf.j2").render(ctx)
        self.assertIn("server [2001:db8::1]:443;", https_v6)
        self.assertIn("proxy_ssl_name 2001:db8::1;", https_v6)

    def test_nginx_vhost_subpath_edge_only_and_validation(self) -> None:
        env = _make_jinja_env(NGINX_TEMPLATES_DIR)
        base_ctx = dict(_load_defaults(NGINX_DEFAULTS_PATH))
        base_ctx.update(
            {
                "nginx_vhost_name": "vaultwarden",
                "nginx_cert_domain": "origin.example.com",
                "nginx_server_names": ["origin.example.com"],
                "nginx_upstream": "http://127.0.0.1:8000",
                "_nginx_tls_ready": True,
            }
        )

        # End-to-end subpath + Bunny CDN edge-only enforcement
        ctx = dict(base_ctx)
        ctx.update(
            {
                "nginx_subpath": "/vault",
                "nginx_bunny_cdn_enabled": True,
                "nginx_allow_edge_only": True,
            }
        )
        rendered = env.get_template("vhost.conf.j2").render(ctx)
        self.assertIn("if ($nginx_edge_allowed = 0) {", rendered)
        self.assertIn("include /etc/nginx/bunny-realip.conf;", rendered)
        self.assertIn("real_ip_header X-Forwarded-For;", rendered)
        self.assertIn("real_ip_recursive on;", rendered)
        self.assertIn("location / {\n        return 444;\n    }", rendered)
        self.assertIn(
            "location = /vault {\n"
            "        return 301 https://$host/vault/;\n"
            "    }",
            rendered,
        )
        self.assertIn("location ^~ /vault/ {", rendered)
        self.assertIn("proxy_pass http://vaultwarden_backend;", rendered)
        self.assertNotIn("proxy_pass http://vaultwarden_backend/;", rendered)
        self.assertIn("proxy_set_header X-Forwarded-Prefix /vault;", rendered)

        # keepalive=0 preserves literal upstream without trailing slash
        ctx["nginx_upstream_keepalive"] = 0
        no_ka = env.get_template("vhost.conf.j2").render(ctx)
        self.assertIn("proxy_pass http://127.0.0.1:8000;", no_ka)
        self.assertNotIn("upstream ", no_ka)

        # Verify no_log and 0600 mode on both template tasks in vhost.yml
        vhost_tasks = yaml.safe_load(
            (NGINX_ROLE_DIR / "tasks" / "vhost.yml").read_text(
                encoding="utf-8"
            )
        )
        template_tasks: list[dict[str, object]] = []
        for task in vhost_tasks:
            if "ansible.builtin.template" in task:
                template_tasks.append(task)
            for inner in task.get("block", []):
                if "ansible.builtin.template" in inner:
                    template_tasks.append(inner)
        self.assertEqual(len(template_tasks), 2)
        for task in template_tasks:
            self.assertEqual(
                task.get("no_log"),
                "{{ (nginx_subpath | length > 0) | bool }}",
            )
            template_args = task["ansible.builtin.template"]
            assert isinstance(template_args, dict)
            self.assertEqual(template_args.get("mode"), "0600")

        # Live Ansible assertion checks for valid/invalid subpath inputs
        assert_task = vhost_tasks[0]
        base_vars = {
            "nginx_vhost_name": "vaultwarden",
            "nginx_cert_domain": "origin.example.com",
            "nginx_server_names": ["origin.example.com"],
            "nginx_certbot_webroot": "/var/lib/certbot/webroot",
            "nginx_client_max_body_size": "10M",
            "nginx_trusted_proxies": [],
            "nginx_real_ip_header": "X-Forwarded-For",
            "nginx_proxy_read_timeout": "",
            "nginx_extra_location_config": [],
            "nginx_upstream": "http://127.0.0.1:8000",
            "nginx_upstream_keepalive": 16,
            "nginx_subpath": "/vault",
            "nginx_certbot_enabled": False,
            "nginx_certbot_email": "",
        }
        with tempfile.TemporaryDirectory() as tmp_str:
            pb = Path(tmp_str) / "probe.yml"

            def _run(
                overrides: dict[str, object],
            ) -> subprocess.CompletedProcess[str]:
                vars_map = dict(base_vars)
                vars_map.update(overrides)
                pb.write_text(
                    yaml.safe_dump(
                        [
                            {
                                "name": "Probe vhost assertions",
                                "hosts": "localhost",
                                "connection": "local",
                                "gather_facts": False,
                                "vars": vars_map,
                                "tasks": [assert_task],
                            }
                        ]
                    ),
                    encoding="utf-8",
                )
                return subprocess.run(
                    ["ansible-playbook", "--inventory=localhost,", str(pb)],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )

            self.assertEqual(_run({}).returncode, 0)

            bad_name = _run({"nginx_vhost_name": "bad_name"})
            self.assertNotEqual(bad_name.returncode, 0)
            self.assertIn(
                "Invalid nginx_vhost_name",
                bad_name.stdout + bad_name.stderr,
            )

            for bad_sub, expected_msg in (
                ("no-slash", "Invalid nginx_subpath"),
                ("/trailing/", "Invalid nginx_subpath"),
                ("/a/../b", "must not contain '..'"),
                ("/bad;subpath", "Invalid nginx_subpath"),
            ):
                res = _run({"nginx_subpath": bad_sub})
                out = res.stdout + res.stderr
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(expected_msg, out)
                self.assertNotIn(bad_sub, out)

            bad_combo = _run(
                {
                    "nginx_subpath": "/secret-mcp",
                    "nginx_upstream": "http://127.0.0.1:9000/mcp",
                }
            )
            combo_out = bad_combo.stdout + bad_combo.stderr
            self.assertNotEqual(bad_combo.returncode, 0)
            self.assertIn("nginx_upstream must not include a path", combo_out)
            self.assertNotIn("/secret-mcp", combo_out)

            bad_upstream = _run({"nginx_upstream": "no-scheme"})
            up_out = bad_upstream.stdout + bad_upstream.stderr
            self.assertNotEqual(bad_upstream.returncode, 0)
            self.assertIn("Invalid nginx_upstream", up_out)
            self.assertNotIn("list object has no element", up_out)

            bad_names = _run({"nginx_server_names": "origin.example.com"})
            self.assertNotEqual(bad_names.returncode, 0)
            self.assertIn(
                "Invalid nginx_server_names",
                bad_names.stdout + bad_names.stderr,
            )

            bad_email = _run(
                {"nginx_certbot_enabled": True, "nginx_certbot_email": ""}
            )
            self.assertNotEqual(bad_email.returncode, 0)
            self.assertIn(
                "Invalid nginx_certbot_email",
                bad_email.stdout + bad_email.stderr,
            )

    def test_backup_systemd_units_ordering_and_hardening(self) -> None:
        for name in ("vaultwarden-backup.service", "vaultwarden-backup.timer"):
            path = FILES_DIR / name
            text = path.read_text(encoding="utf-8")
            self.assertTrue(
                text.endswith("\n") and not text.endswith("\n\n"),
                msg=f"{name} must end with single trailing newline",
            )
            sections = _parse_unit_sections(path)
            for section, entries in sections.items():
                keys = [k for k, _ in entries]
                self.assertEqual(
                    keys,
                    sorted(keys),
                    msg=f"{name} [{section}] keys are not sorted",
                )

        svc = _parse_unit_sections(FILES_DIR / "vaultwarden-backup.service")
        unit_map = dict(svc["Unit"])
        svc_map = dict(svc["Service"])
        self.assertEqual(
            unit_map["ConditionPathExists"],
            "/etc/vaultwarden/backup.env",
        )
        self.assertEqual(
            svc_map["LoadCredential"],
            "backup.env:/etc/vaultwarden/backup.env",
        )
        self.assertEqual(svc_map["CacheDirectory"], "vaultwarden-backup")
        self.assertEqual(svc_map["CacheDirectoryMode"], "0700")
        self.assertEqual(
            svc_map["Environment"],
            "TMPDIR=%C/vaultwarden-backup",
        )
        self.assertEqual(
            svc_map["ExecStart"],
            "/usr/local/sbin/vaultwarden-backup.sh",
        )
        self.assertEqual(svc_map["User"], "vaultwarden")
        self.assertEqual(svc_map["Group"], "vaultwarden")
        self.assertEqual(svc_map["CapabilityBoundingSet"], "")
        self.assertEqual(svc_map["IOSchedulingClass"], "best-effort")
        self.assertEqual(svc_map["IOSchedulingPriority"], "7")
        self.assertEqual(svc_map["Nice"], "15")
        self.assertEqual(svc_map["NoNewPrivileges"], "yes")
        self.assertEqual(svc_map["PrivateTmp"], "yes")
        self.assertNotIn("ProcSubset", svc_map)
        self.assertEqual(svc_map["ProtectProc"], "invisible")
        self.assertEqual(svc_map["ProtectSystem"], "strict")
        self.assertEqual(svc_map["ReadWritePaths"], "/var/lib/vaultwarden")
        self.assertEqual(svc_map["TimeoutStartSec"], "30m")
        self.assertEqual(svc_map["UMask"], "0077")

        dropin = (FILES_DIR / "10-secrets.conf").read_text(encoding="utf-8")
        self.assertIn("LimitNPROC=512", dropin)
        self.assertIn("CapabilityBoundingSet=", dropin)
        self.assertIn("NoNewPrivileges=yes", dropin)
        self.assertNotIn("ProcSubset", dropin)
        self.assertIn("ProtectProc=invisible", dropin)

    def test_bootstrap_uses_guarded_nginx_actions_without_flush(self) -> None:
        vhost_path = NGINX_ROLE_DIR / "tasks" / "vhost.yml"
        with vhost_path.open(encoding="utf-8") as handle:
            tasks = yaml.safe_load(handle)
        assert isinstance(tasks, list)
        blocks = [
            t["block"]
            for t in tasks
            if isinstance(t, dict) and "block" in t
        ]
        self.assertEqual(len(blocks), 1)
        block = blocks[0]

        self.assertFalse(
            any(
                t.get("ansible.builtin.meta") == "flush_handlers"
                for t in block
            ),
            msg="ACME bootstrap block must not use meta: flush_handlers",
        )

        tmpl_idx, tmpl_task = next(
            (i, t)
            for i, t in enumerate(block)
            if isinstance(t.get("ansible.builtin.template"), dict)
        )
        self.assertEqual(tmpl_task.get("register"), "_acme_vhost_template")
        self.assertNotIn("notify", tmpl_task)

        validate_idx = next(
            i
            for i, t in enumerate(block)
            if t.get("ansible.builtin.command", {}).get("argv")
            == ["nginx", "-t"]
        )
        start_idx, start_task = next(
            (i, t)
            for i, t in enumerate(block)
            if t.get("ansible.builtin.systemd_service", {}).get("name")
            == "nginx.service"
            and t.get("ansible.builtin.systemd_service", {}).get("state")
            == "started"
        )
        self.assertEqual(start_task.get("register"), "_acme_nginx_start")

        reload_idx, reload_task = next(
            (i, t)
            for i, t in enumerate(block)
            if t.get("ansible.builtin.systemd_service", {}).get("name")
            == "nginx.service"
            and t.get("ansible.builtin.systemd_service", {}).get("state")
            == "reloaded"
        )
        reload_when = str(reload_task.get("when", ""))
        self.assertIn("_acme_vhost_template.changed", reload_when)
        self.assertIn("not _acme_nginx_start.changed", reload_when)
        self.assertIn("_nginx_gcm_group", reload_when)

        restart_idx, restart_task = next(
            (i, t)
            for i, t in enumerate(block)
            if t.get("ansible.builtin.systemd_service", {}).get("name")
            == "nginx.service"
            and t.get("ansible.builtin.systemd_service", {}).get("state")
            == "restarted"
        )
        self.assertEqual(
            restart_task.get("register"), "_acme_nginx_group_restart"
        )
        restart_when = str(restart_task.get("when", ""))
        self.assertIn("_nginx_gcm_group", restart_when)
        self.assertIn("not _acme_nginx_start.changed", restart_when)

        self.assertLess(tmpl_idx, validate_idx)
        self.assertLess(validate_idx, start_idx)
        self.assertLess(start_idx, reload_idx)
        self.assertLess(reload_idx, restart_idx)

        base_path = NGINX_ROLE_DIR / "tasks" / "base.yml"
        with base_path.open(encoding="utf-8") as handle:
            base_tasks = yaml.safe_load(handle)
        assert isinstance(base_tasks, list)
        self.assertFalse(
            any(
                isinstance(t, dict)
                and t.get("ansible.builtin.meta") == "flush_handlers"
                for t in base_tasks
            ),
            msg="roles/nginx/tasks/base.yml must not use meta: flush_handlers",
        )
        daemon_reloads = [
            t
            for t in base_tasks
            if isinstance(t, dict)
            and t.get("ansible.builtin.systemd_service", {}).get(
                "daemon_reload"
            )
            is True
        ]
        self.assertEqual(len(daemon_reloads), 1)
        self.assertIn("systemd_is_booted", str(daemon_reloads[0].get("when")))
        self.assertIn(
            "_nginx_edge_units.changed", str(daemon_reloads[0].get("when"))
        )

    def test_no_conditional_flush_handlers_in_roles(self) -> None:
        roles_dir = REPO_ROOT / "roles"
        violations: list[str] = []

        def _walk(
            items: object, path: Path, inherited_when: bool
        ) -> None:
            if not isinstance(items, list):
                return
            for task in items:
                if not isinstance(task, dict):
                    continue
                has_when = inherited_when or ("when" in task)
                meta_val = task.get(
                    "ansible.builtin.meta", task.get("meta")
                )
                if meta_val == "flush_handlers" and has_when:
                    violations.append(
                        f"{path.relative_to(REPO_ROOT)}: {task.get('name')}"
                    )
                for key in ("block", "rescue", "always"):
                    if key in task:
                        _walk(task[key], path, has_when)

        for yml_path in sorted(roles_dir.glob("*/tasks/*.yml")):
            with yml_path.open(encoding="utf-8") as handle:
                loaded = yaml.safe_load(handle)
            _walk(loaded, yml_path, inherited_when=False)

        self.assertEqual(
            violations,
            [],
            msg=(
                "meta: flush_handlers must not carry a when: clause "
                f"(direct or enclosing block): {violations}"
            ),
        )

    def test_vaultwarden_includes_shared_nginx_role(self) -> None:
        cfg_path = ROLE_DIR / "tasks" / "configure.yml"
        with cfg_path.open(encoding="utf-8") as handle:
            tasks = yaml.safe_load(handle)
        assert isinstance(tasks, list)
        includes = [
            t["ansible.builtin.include_role"]
            for t in tasks
            if isinstance(t, dict) and "ansible.builtin.include_role" in t
        ]
        self.assertEqual(
            includes,
            [
                {"name": "nginx", "tasks_from": "base.yml"},
                {"name": "nginx", "tasks_from": "vhost.yml"},
            ],
        )

    def test_backup_script_help_and_validation_errors(self) -> None:
        help_res = subprocess.run(
            [str(BACKUP_SCRIPT), "--help"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(help_res.returncode, 0)
        self.assertIn("Usage: vaultwarden-backup.sh", help_res.stdout)
        self.assertIn("Exit codes:", help_res.stdout)

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            stub = bin_dir / "rclone"
            stub.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            stub.chmod(0o755)

            bad_env = {
                "PATH": (
                    f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}"
                ),
            }
            missing_res = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=bad_env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertNotEqual(missing_res.returncode, 0)
            self.assertIn("S3_BUCKET", missing_res.stderr)

            env = dict(bad_env)
            env.update(
                {
                    "S3_BUCKET": "my-bucket",
                    "S3_ACCESS_KEY_ID": "ak",
                    "S3_SECRET_ACCESS_KEY": "sk",
                    "BACKUP_ENCRYPTION_KEY": "pw",
                    "VAULTWARDEN_DATA_DIR": tmp_str,
                }
            )
            no_db = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertNotEqual(no_db.returncode, 0)
            self.assertIn("db.sqlite3", no_db.stderr)

            env["S3_ENDPOINT"] = "http://insecure.example.com"
            bad_ep = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertNotEqual(bad_ep.returncode, 0)
            self.assertIn("https://", bad_ep.stderr)

            env.pop("S3_ENDPOINT")
            env["S3_BUCKET"] = "my-bucket/sub"
            bad_bucket = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertNotEqual(bad_bucket.returncode, 0)
            self.assertIn("S3_BUCKET", bad_bucket.stderr)

            env["S3_BUCKET"] = "my-bucket"
            env["S3_PREFIX"] = "a/../b"
            bad_prefix = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertNotEqual(bad_prefix.returncode, 0)
            self.assertIn("S3_PREFIX", bad_prefix.stderr)

            env.pop("S3_PREFIX")
            env["BACKUP_RETENTION_DAYS"] = "abc"
            bad_ret = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertNotEqual(bad_ret.returncode, 0)
            self.assertIn("BACKUP_RETENTION_DAYS", bad_ret.stderr)

    def test_backup_script_end_to_end_encrypted_sqlite_and_rclone(self) -> None:
        for tool in ("sqlite3", "gpg", "tar"):
            self.assertIsNotNone(shutil.which(tool), msg=f"missing {tool}")

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            data_dir = tmp / "data"
            data_dir.mkdir()
            (data_dir / "attachments").mkdir()
            (data_dir / "sends").mkdir()
            (data_dir / "icon_cache").mkdir()
            (data_dir / "tmp").mkdir()

            db_path = data_dir / "db.sqlite3"
            conn = sqlite3.connect(db_path)
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("CREATE TABLE ciphers (id INTEGER, name TEXT);")
            conn.execute(
                "INSERT INTO ciphers VALUES (1, 'recovery-entry');"
            )
            conn.commit()
            conn.close()

            (data_dir / "config.json").write_text('{"a":1}\n', encoding="utf-8")
            (data_dir / "rsa_key.pem").write_text("KEYDATA\n", encoding="utf-8")
            (data_dir / "attachments" / "sample.bin").write_bytes(b"secretbin")
            (data_dir / "sends" / "s1").write_bytes(b"senddata")
            (data_dir / "icon_cache" / "skip.png").write_bytes(b"skip")
            (data_dir / "tmp" / "skip.tmp").write_bytes(b"skip")

            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            out_dir = tmp / "uploaded"
            out_dir.mkdir()
            log_path = tmp / "rclone.log"
            mock_rclone = bin_dir / "rclone"
            mock_rclone.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'printf "CMD=%s\\n" "$*" >> "$MOCK_LOG"\n'
                'printf "TYPE=%s\\n" "${RCLONE_CONFIG_BACKUP_TYPE:-}" '
                '>> "$MOCK_LOG"\n'
                'printf "ENDPOINT=%s\\n" "${RCLONE_CONFIG_BACKUP_ENDPOINT:-}" '
                '>> "$MOCK_LOG"\n'
                'printf "REGION=%s\\n" "${RCLONE_CONFIG_BACKUP_REGION:-}" '
                '>> "$MOCK_LOG"\n'
                'if [[ "$3" == "copyto" ]]; then\n'
                '  cp "$4" "$MOCK_OUT/$(basename "$5")"\n'
                "fi\n",
                encoding="utf-8",
            )
            mock_rclone.chmod(0o755)

            passphrase = "test-passphrase-for-backup"
            env = {
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "MOCK_LOG": str(log_path),
                "MOCK_OUT": str(out_dir),
                "S3_BUCKET": "vw-backups",
                "S3_ACCESS_KEY_ID": "test-ak",
                "S3_SECRET_ACCESS_KEY": "test-sk",
                "S3_ENDPOINT": "https://s3.example.com",
                "S3_REGION": "us-ashburn-1",
                "S3_PREFIX": "/daily/",
                "BACKUP_ENCRYPTION_KEY": passphrase,
                "BACKUP_RETENTION_DAYS": "08",
                "VAULTWARDEN_DATA_DIR": str(data_dir),
            }
            res = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(
                res.returncode,
                0,
                msg=f"stdout={res.stdout}\nstderr={res.stderr}",
            )

            uploaded = list(out_dir.glob("vaultwarden-*.tar.gz.gpg"))
            self.assertEqual(len(uploaded), 1)
            log_text = log_path.read_text(encoding="utf-8")
            self.assertIn("TYPE=s3", log_text)
            self.assertIn("ENDPOINT=https://s3.example.com", log_text)
            self.assertIn("REGION=us-ashburn-1", log_text)
            self.assertIn("backup:vw-backups/daily/vaultwarden-", log_text)
            self.assertIn("--min-age 8d", log_text)
            self.assertIn("delete --include vaultwarden-*.tar.gz.gpg", log_text)

            gnupg_home = tmp / "dec-gnupg"
            gnupg_home.mkdir(mode=0o700)
            decrypted_tar = tmp / "decrypted.tar.gz"
            dec = subprocess.run(
                [
                    "gpg",
                    "--batch",
                    "--homedir",
                    str(gnupg_home),
                    "--no-options",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase-fd",
                    "0",
                    "--decrypt",
                    "--output",
                    str(decrypted_tar),
                    str(uploaded[0]),
                ],
                input=passphrase,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(dec.returncode, 0, msg=dec.stderr)

            extract_dir = tmp / "extracted"
            extract_dir.mkdir()
            with tarfile.open(decrypted_tar, "r:gz") as tf:
                names = set(tf.getnames())
                tf.extractall(extract_dir)

            self.assertIn("./db.sqlite3", names)
            self.assertIn("./config.json", names)
            self.assertIn("./rsa_key.pem", names)
            self.assertIn("attachments/sample.bin", names)
            self.assertIn("sends/s1", names)
            self.assertFalse(any("icon_cache" in n for n in names))
            self.assertFalse(any("skip.tmp" in n for n in names))

            restored = sqlite3.connect(extract_dir / "db.sqlite3")
            rows = restored.execute("SELECT id, name FROM ciphers").fetchall()
            restored.close()
            self.assertEqual(rows, [(1, "recovery-entry")])

    def test_backup_script_rejects_symlink_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            stub = bin_dir / "rclone"
            stub.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            stub.chmod(0o755)
            creds_dir = tmp / "creds"
            creds_dir.mkdir()
            (creds_dir / "backup.env").write_text(
                "S3_BUCKET=vw-backups\n"
                "S3_ACCESS_KEY_ID=ak\n"
                "S3_SECRET_ACCESS_KEY=sk\n"
                "BACKUP_ENCRYPTION_KEY=pw\n",
                encoding="utf-8",
            )
            data_dir = tmp / "data"
            data_dir.mkdir()
            secret = tmp / "secret.txt"
            secret.write_text("SECRET", encoding="utf-8")
            db_path = data_dir / "db.sqlite3"
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE t (x INTEGER);")
            conn.close()
            (data_dir / "config.json").symlink_to(secret)
            env = {
                "PATH": (
                    f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}"
                ),
                "CREDENTIALS_DIRECTORY": str(creds_dir),
                "VAULTWARDEN_DATA_DIR": str(data_dir),
            }
            res = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("symlink", res.stderr)

    def test_backup_env_parser_disallows_shell_exec_and_unknown_keys(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            stub = bin_dir / "rclone"
            stub.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            stub.chmod(0o755)
            marker = tmp / "pwned"
            creds_dir = tmp / "creds"
            creds_dir.mkdir()
            data_dir = tmp / "data"
            data_dir.mkdir()
            (creds_dir / "backup.env").write_text(
                "   \n"
                "  # comment line\n"
                "S3_BUCKET=vw-backups\n"
                "S3_ACCESS_KEY_ID=ak\n"
                "S3_SECRET_ACCESS_KEY=sk\n"
                f"BACKUP_ENCRYPTION_KEY=$(touch {marker})\n",
                encoding="utf-8",
            )
            env = {
                "PATH": (
                    f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}"
                ),
                "CREDENTIALS_DIRECTORY": str(creds_dir),
                "VAULTWARDEN_DATA_DIR": str(data_dir),
            }
            res = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertFalse(marker.exists())
            self.assertIn("db.sqlite3", res.stderr)

            (creds_dir / "backup.env").write_text(
                "EVIL_KEY=1\n", encoding="utf-8"
            )
            bad_res = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertNotEqual(bad_res.returncode, 0)
            self.assertIn("Disallowed key", bad_res.stderr)
            self.assertIn("backup.env:1", bad_res.stderr)

            (creds_dir / "backup.env").write_text(
                "\n"
                "# comment\n"
                "S3_BUCKET=vw-backups\n"
                "EVIL_KEY=1\n",
                encoding="utf-8",
            )
            bad_key_res = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertNotEqual(bad_key_res.returncode, 0)
            self.assertIn("Disallowed key", bad_key_res.stderr)
            self.assertIn("backup.env:4", bad_key_res.stderr)

            (creds_dir / "backup.env").write_text(
                "\n"
                "# comment\n"
                "MISSING_EQUALS\n",
                encoding="utf-8",
            )
            bad_eq_res = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertNotEqual(bad_eq_res.returncode, 0)
            self.assertIn("missing '='", bad_eq_res.stderr)
            self.assertIn("backup.env:3", bad_eq_res.stderr)

    def test_configure_no_log_and_assertions(self) -> None:
        cfg_tasks = yaml.safe_load(
            (ROLE_DIR / "tasks" / "configure.yml").read_text(encoding="utf-8")
        )
        assert isinstance(cfg_tasks, list)
        render_tasks = [
            t
            for t in cfg_tasks
            if isinstance(t, dict)
            and t.get("name") == "Render /etc/vaultwarden/vaultwarden.conf"
        ]
        self.assertEqual(len(render_tasks), 1)
        self.assertEqual(
            render_tasks[0].get("no_log"),
            "{{ (vaultwarden_subpath | length > 0) | bool }}",
        )

        assert_task = cfg_tasks[0]
        base_vars = {
            "vaultwarden_domain": "https://vault.example.com",
            "vaultwarden_origin_domain": "origin.example.com",
            "vaultwarden_subpath": "",
            "vaultwarden_certbot_enabled": True,
            "vaultwarden_certbot_email": "ops@example.com",
            "vaultwarden_web_vault_folder": (
                "/usr/share/webapps/vaultwarden-web"
            ),
            "vaultwarden_extra_env": {"SMTP_PORT": "587"},
        }
        with tempfile.TemporaryDirectory() as tmp_str:
            pb = Path(tmp_str) / "probe.yml"

            def _run(overrides: dict[str, object]) -> int:
                vars_map = dict(base_vars)
                vars_map.update(overrides)
                pb.write_text(
                    yaml.safe_dump(
                        [
                            {
                                "name": "Probe configure.yml assertions",
                                "hosts": "localhost",
                                "connection": "local",
                                "gather_facts": False,
                                "vars": vars_map,
                                "tasks": [assert_task],
                            }
                        ]
                    ),
                    encoding="utf-8",
                )
                res = subprocess.run(
                    ["ansible-playbook", "--inventory=localhost,", str(pb)],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                return res.returncode

            self.assertEqual(_run({}), 0)
            self.assertEqual(
                _run(
                    {
                        "vaultwarden_domain": (
                            "https://vault.example.com:8443/secret"
                        ),
                        "vaultwarden_subpath": "/secret",
                    }
                ),
                0,
            )
            self.assertNotEqual(
                _run({"vaultwarden_domain": "http://vault.example.com"}), 0
            )
            self.assertNotEqual(
                _run({"vaultwarden_origin_domain": "-bad.example.com"}), 0
            )
            self.assertNotEqual(
                _run({"vaultwarden_subpath": "/mismatch"}), 0
            )
            self.assertNotEqual(
                _run({"vaultwarden_extra_env": {"bad_key": "1"}}), 0
            )
            self.assertNotEqual(
                _run({"vaultwarden_extra_env": {"GOOD_KEY": "a\nb"}}), 0
            )
            self.assertNotEqual(
                _run({"vaultwarden_certbot_email": ""}), 0
            )
            self.assertNotEqual(
                _run({"vaultwarden_certbot_email": "-bad@example.com"}), 0
            )

    def test_configure_public_host_extraction_and_vhost_compat(self) -> None:
        cfg_tasks = yaml.safe_load(
            (ROLE_DIR / "tasks" / "configure.yml").read_text(encoding="utf-8")
        )
        vhost_tasks = yaml.safe_load(
            (NGINX_ROLE_DIR / "tasks" / "vhost.yml").read_text(
                encoding="utf-8"
            )
        )
        derive_task = next(
            t
            for t in cfg_tasks
            if isinstance(t, dict)
            and t.get("name")
            == "Derive public hostname from vaultwarden_domain"
        )
        vhost_assert_task = vhost_tasks[0]

        with tempfile.TemporaryDirectory() as tmp_str:
            pb = Path(tmp_str) / "probe.yml"
            for domain, subpath in (
                ("https://vault.example.com", ""),
                ("https://vault.example.com:8443/secret", "/secret"),
            ):
                pb.write_text(
                    yaml.safe_dump(
                        [
                            {
                                "name": "Probe public host and vhost assert",
                                "hosts": "localhost",
                                "connection": "local",
                                "gather_facts": False,
                                "vars": {
                                    "vaultwarden_domain": domain,
                                    "vaultwarden_origin_domain": (
                                        "origin.example.com"
                                    ),
                                    "nginx_vhost_name": "vaultwarden",
                                    "nginx_cert_domain": "origin.example.com",
                                    "nginx_server_names": (
                                        "{{ [vaultwarden_origin_domain, "
                                        "_vaultwarden_public_host] | unique }}"
                                    ),
                                    "nginx_certbot_webroot": (
                                        "/var/lib/certbot/webroot"
                                    ),
                                    "nginx_client_max_body_size": "525M",
                                    "nginx_trusted_proxies": [],
                                    "nginx_real_ip_header": "X-Forwarded-For",
                                    "nginx_proxy_read_timeout": "",
                                    "nginx_extra_location_config": [],
                                    "nginx_upstream": "http://127.0.0.1:8000",
                                    "nginx_upstream_keepalive": 16,
                                    "nginx_subpath": subpath,
                                    "nginx_certbot_enabled": False,
                                    "nginx_certbot_email": "",
                                },
                                "tasks": [
                                    derive_task,
                                    {
                                        "name": "Verify extracted hostname",
                                        "ansible.builtin.assert": {
                                            "that": [
                                                "_vaultwarden_public_host == "
                                                "'vault.example.com'"
                                            ]
                                        },
                                    },
                                    vhost_assert_task,
                                ],
                            }
                        ]
                    ),
                    encoding="utf-8",
                )
                res = subprocess.run(
                    ["ansible-playbook", "--inventory=localhost,", str(pb)],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                self.assertEqual(
                    res.returncode,
                    0,
                    msg=(
                        f"domain={domain}\n"
                        f"stdout={res.stdout}\nstderr={res.stderr}"
                    ),
                )


if __name__ == "__main__":
    unittest.main()
