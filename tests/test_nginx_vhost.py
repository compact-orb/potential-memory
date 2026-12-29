#!/usr/bin/env python3
"""Static config, template rendering, and task-guard tests for roles/nginx."""

from __future__ import annotations

import unittest
from pathlib import Path

from tests.ansible_test_helpers import (
    load_yaml,
    make_jinja_env,
    walk_tasks,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
NGINX_ROLE_DIR = REPO_ROOT / "roles" / "nginx"
NGINX_DEFAULTS_PATH = NGINX_ROLE_DIR / "defaults" / "main.yml"
NGINX_TEMPLATES_DIR = NGINX_ROLE_DIR / "templates"


class TestNginxVhostRole(unittest.TestCase):
    """Tests for shared roles/nginx configuration, vhost template, and tasks."""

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
        self.assertIn("proxy_buffer_size 16k;", conf)
        self.assertIn("proxy_buffers 8 16k;", conf)
        self.assertIn("proxy_busy_buffers_size 32k;", conf)
        self.assertIn("'' '';", conf)
        self.assertIn("geo $realip_remote_addr $nginx_edge_allowed {", conf)
        self.assertIn("include /etc/nginx/edge-allowlist-geo.conf;", conf)
        self.assertIn("include /etc/nginx/conf.d/*.conf;", conf)

    def test_nginx_vhost_template_modes_and_multi_host(self) -> None:
        env = make_jinja_env(NGINX_TEMPLATES_DIR)
        vhost: dict[str, object] = {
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
        ctx: dict[str, object] = {
            "nginx_vhost": vhost,
            "nginx_bunny_cdn_enabled": False,
            "nginx_firewall_enabled": False,
            "nginx_firewall_allow_bunny": True,
        }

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

        vhost["nginx_proxy_buffering"] = False
        vhost["nginx_proxy_request_buffering"] = False
        vhost["nginx_extra_location_config"] = ["proxy_set_header X-Test 1;"]
        sse = env.get_template("vhost.conf.j2").render(ctx)
        self.assertIn("gzip off;", sse)
        self.assertIn("proxy_buffering off;", sse)
        self.assertIn("proxy_request_buffering off;", sse)
        self.assertIn("proxy_read_timeout 3600s;", sse)
        self.assertIn("proxy_send_timeout 3600s;", sse)
        self.assertIn("proxy_set_header X-Test 1;", sse)

        vhost["nginx_vhost_name"] = "mail-mcp"
        vhost["nginx_upstream"] = "http://127.0.0.1:9000/mcp"
        mcp = env.get_template("vhost.conf.j2").render(ctx)
        self.assertIn("upstream mail_mcp_backend {", mcp)
        self.assertIn("server 127.0.0.1:9000;", mcp)
        self.assertIn("proxy_pass http://mail_mcp_backend/mcp;", mcp)

        vhost["nginx_vhost_name"] = "secure-app"
        vhost["nginx_upstream"] = "https://backend.internal"
        vhost["nginx_real_ip_header"] = "x-forwarded-for"
        https_up = env.get_template("vhost.conf.j2").render(ctx)
        self.assertIn("server backend.internal:443;", https_up)
        self.assertIn("proxy_pass https://secure_app_backend;", https_up)
        self.assertIn("proxy_ssl_verify on;", https_up)
        self.assertIn("proxy_ssl_server_name on;", https_up)
        self.assertIn("proxy_ssl_name backend.internal;", https_up)
        self.assertIn("real_ip_recursive on;", https_up)

        vhost["nginx_upstream"] = "https://backend.internal:8443"
        https_port = env.get_template("vhost.conf.j2").render(ctx)
        self.assertIn("server backend.internal:8443;", https_port)
        self.assertIn("proxy_ssl_name backend.internal;", https_port)

        vhost["nginx_upstream"] = "https://[2001:db8::1]:8443"
        https_v6_port = env.get_template("vhost.conf.j2").render(ctx)
        self.assertIn("server [2001:db8::1]:8443;", https_v6_port)
        self.assertIn("proxy_ssl_name 2001:db8::1;", https_v6_port)

        vhost["nginx_upstream"] = "https://[2001:db8::1]"
        https_v6 = env.get_template("vhost.conf.j2").render(ctx)
        self.assertIn("server [2001:db8::1]:443;", https_v6)
        self.assertIn("proxy_ssl_name 2001:db8::1;", https_v6)

    def test_nginx_vhost_ipv6_upstream_rendering(self) -> None:
        env = make_jinja_env(NGINX_TEMPLATES_DIR)
        base_vhost: dict[str, object] = {
            "nginx_vhost_name": "vaultwarden",
            "nginx_cert_domain": "origin.example.com",
            "nginx_server_names": ["origin.example.com"],
        }

        for upstream, expected_server in (
            ("http://[::1]:8000", "[::1]:8000"),
            ("http://[2001:db8::1]:8000", "[2001:db8::1]:8000"),
            ("http://[::ffff:127.0.0.1]:8000", "[::ffff:127.0.0.1]:8000"),
            ("https://[2001:db8::1]:8443", "[2001:db8::1]:8443"),
            ("https://[2001:db8::1]", "[2001:db8::1]:443"),
        ):
            vhost = dict(base_vhost)
            vhost["nginx_upstream"] = upstream
            vhost["nginx_upstream_keepalive"] = 16
            ctx: dict[str, object] = {
                "nginx_vhost": vhost,
                "nginx_bunny_cdn_enabled": False,
                "nginx_firewall_enabled": False,
                "nginx_firewall_allow_bunny": True,
                "_nginx_tls_ready": True,
            }
            rendered = env.get_template("vhost.conf.j2").render(ctx)
            self.assertIn(f"server {expected_server};", rendered)
            self.assertIn("keepalive 16;", rendered)

            vhost["nginx_upstream_keepalive"] = 0
            no_ka = env.get_template("vhost.conf.j2").render(ctx)
            self.assertNotIn("upstream ", no_ka)
            self.assertIn(f"proxy_pass {upstream};", no_ka)

    def test_nginx_vhost_subpath_edge_only_rendering_and_guards(self) -> None:
        env = make_jinja_env(NGINX_TEMPLATES_DIR)
        vhost: dict[str, object] = {
            "nginx_vhost_name": "vaultwarden",
            "nginx_cert_domain": "origin.example.com",
            "nginx_server_names": ["origin.example.com"],
            "nginx_upstream": "http://127.0.0.1:8000",
            "nginx_subpath": "/vault",
            "nginx_allow_edge_only": True,
        }
        ctx: dict[str, object] = {
            "nginx_vhost": vhost,
            "nginx_bunny_cdn_enabled": True,
            "nginx_firewall_enabled": False,
            "nginx_firewall_allow_bunny": True,
            "_nginx_tls_ready": True,
        }

        # End-to-end subpath + Bunny CDN edge-only enforcement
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
        vhost["nginx_upstream_keepalive"] = 0
        no_ka = env.get_template("vhost.conf.j2").render(ctx)
        self.assertIn("proxy_pass http://127.0.0.1:8000;", no_ka)
        self.assertNotIn("upstream ", no_ka)

        # Verify no_log and 0600 mode on both template tasks in vhost.yml
        vhost_tasks = load_yaml(NGINX_ROLE_DIR / "tasks" / "vhost.yml")
        assert isinstance(vhost_tasks, list)
        template_tasks: list[dict[str, object]] = []
        for task in vhost_tasks:
            if "ansible.builtin.template" in task:
                template_tasks.append(task)
            for inner in task.get("block", []):
                if "ansible.builtin.template" in inner:
                    template_tasks.append(inner)
        self.assertEqual(len(template_tasks), 2)
        for task in template_tasks:
            no_log_expr = str(task.get("no_log", ""))
            self.assertIn("nginx_subpath", no_log_expr)
            self.assertIn("length > 0", no_log_expr)
            self.assertIn("| bool", no_log_expr)
            template_args = task["ansible.builtin.template"]
            assert isinstance(template_args, dict)
            self.assertEqual(template_args.get("mode"), "0600")

        # Verify vhost.yml delegates validation to validate_vhost.yml with
        # zero inline regex assertions or dual-path fallbacks in any file.
        vhost_text = (NGINX_ROLE_DIR / "tasks" / "vhost.yml").read_text(
            encoding="utf-8"
        )
        validate_text = (
            NGINX_ROLE_DIR / "tasks" / "validate_vhost.yml"
        ).read_text(encoding="utf-8")
        tmpl_text = (NGINX_TEMPLATES_DIR / "vhost.conf.j2").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("is match(", vhost_text)
        self.assertNotIn("is match(", validate_text)
        for label, text in (
            ("vhost.yml", vhost_text),
            ("validate_vhost.yml", validate_text),
            ("vhost.conf.j2", tmpl_text),
        ):
            self.assertNotIn("if 'nginx_", text, msg=label)
            self.assertNotIn("if ('nginx_", text, msg=label)
            self.assertNotIn("if (nginx_vhost is defined", text, msg=label)
        self.assertEqual(
            vhost_tasks[0].get("ansible.builtin.include_tasks"),
            "validate_vhost.yml",
        )

    def test_bootstrap_uses_guarded_nginx_actions_without_flush(self) -> None:
        defaults = load_yaml(NGINX_DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        self.assertIs(defaults["nginx_restart_needed"], False)

        vhost_path = NGINX_ROLE_DIR / "tasks" / "vhost.yml"
        self.assertNotIn(
            "_nginx_gcm_group", vhost_path.read_text(encoding="utf-8")
        )
        tasks = load_yaml(vhost_path)
        assert isinstance(tasks, list)
        blocks = [
            (i, t["block"])
            for i, t in enumerate(tasks)
            if isinstance(t, dict) and "block" in t
        ]
        self.assertEqual(len(blocks), 1)
        block_idx, block = blocks[0]

        reset_idx, reset_task = next(
            (i, t)
            for i, t in enumerate(tasks)
            if isinstance(t, dict)
            and isinstance(t.get("ansible.builtin.set_fact"), dict)
            and "nginx_vhost_restarted" in t["ansible.builtin.set_fact"]
        )
        self.assertLess(reset_idx, block_idx)
        self.assertIs(
            reset_task["ansible.builtin.set_fact"]["nginx_vhost_restarted"],
            False,
        )
        self.assertNotIn("when", reset_task)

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
        self.assertIn("nginx_restart_needed", reload_when)
        self.assertNotIn("_nginx_gcm_group", reload_when)

        restart_idx, restart_task = next(
            (i, t)
            for i, t in enumerate(block)
            if t.get("ansible.builtin.systemd_service", {}).get("name")
            == "nginx.service"
            and t.get("ansible.builtin.systemd_service", {}).get("state")
            == "restarted"
        )
        self.assertEqual(restart_task.get("register"), "_acme_nginx_restart")
        restart_when = str(restart_task.get("when", ""))
        self.assertIn("nginx_restart_needed", restart_when)
        self.assertIn("not _acme_nginx_start.changed", restart_when)
        self.assertNotIn("_nginx_gcm_group", restart_when)

        record_idx, record_task = next(
            (i, t)
            for i, t in enumerate(block)
            if isinstance(t.get("ansible.builtin.set_fact"), dict)
            and t["ansible.builtin.set_fact"].get("nginx_vhost_restarted")
            is True
        )
        record_when = str(record_task.get("when", ""))
        self.assertIn("_acme_nginx_start.changed", record_when)
        self.assertIn("_acme_nginx_restart.changed", record_when)

        self.assertLess(tmpl_idx, validate_idx)
        self.assertLess(validate_idx, start_idx)
        self.assertLess(start_idx, reload_idx)
        self.assertLess(reload_idx, restart_idx)
        self.assertLess(restart_idx, record_idx)

        base_entry_tasks = load_yaml(NGINX_ROLE_DIR / "tasks" / "base.yml")
        base_tasks = load_yaml(NGINX_ROLE_DIR / "tasks" / "base_setup.yml")
        assert isinstance(base_entry_tasks, list)
        assert isinstance(base_tasks, list)
        for label, task_list in (
            ("base.yml", base_entry_tasks),
            ("base_setup.yml", base_tasks),
        ):
            self.assertFalse(
                any(
                    isinstance(t, dict)
                    and t.get("ansible.builtin.meta")
                    in ("flush_handlers", "end_host")
                    for t in task_list
                ),
                msg=(
                    f"roles/nginx/tasks/{label} must not use "
                    "meta: flush_handlers or meta: end_host"
                ),
            )
            for task in task_list:
                if not isinstance(task, dict):
                    continue
                notify = task.get("notify")
                if isinstance(notify, str):
                    self.assertNotEqual(notify, "Reload systemd manager")
                elif isinstance(notify, list):
                    self.assertNotIn("Reload systemd manager", notify)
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

        nginx_handlers = load_yaml(NGINX_ROLE_DIR / "handlers" / "main.yml")
        assert isinstance(nginx_handlers, list)
        handler_names = {
            h["name"]
            for h in nginx_handlers
            if isinstance(h, dict) and isinstance(h.get("name"), str)
        }
        self.assertNotIn("Reload systemd manager", handler_names)

    def test_no_conditional_flush_handlers_in_roles(self) -> None:
        roles_dir = REPO_ROOT / "roles"
        violations: list[str] = []

        for yml_path in sorted(roles_dir.glob("*/tasks/*.yml")):
            for task, when_clauses in walk_tasks(load_yaml(yml_path)):
                meta_val = task.get(
                    "ansible.builtin.meta", task.get("meta")
                )
                if meta_val == "flush_handlers" and when_clauses:
                    rel = yml_path.relative_to(REPO_ROOT)
                    violations.append(f"{rel}: {task.get('name')}")

        self.assertEqual(
            violations,
            [],
            msg=(
                "meta: flush_handlers must not carry a when: clause "
                f"(direct or enclosing block): {violations}"
            ),
        )

    def test_nginx_unix_upstream_and_location_path_rendering(self) -> None:
        env = make_jinja_env(NGINX_TEMPLATES_DIR)
        vhost: dict[str, object] = {
            "nginx_vhost_name": "gcm-control",
            "nginx_cert_domain": "origin.example.com",
            "nginx_server_names": [
                "origin.example.com",
                "gcm.example.com",
            ],
            "nginx_upstream": "http://unix:/run/gcm-control/control.sock",
            "nginx_location_path": "/v1/",
            "nginx_client_max_body_size": "64k",
            "nginx_proxy_buffering": False,
            "nginx_allow_edge_only": False,
        }
        ctx: dict[str, object] = {
            "nginx_vhost": vhost,
            "nginx_bunny_cdn_enabled": False,
            "nginx_firewall_enabled": False,
            "nginx_firewall_allow_bunny": True,
            "_nginx_tls_ready": True,
        }
        rendered = env.get_template("vhost.conf.j2").render(ctx)
        self.assertIn("upstream gcm_control_backend {", rendered)
        self.assertIn("server unix:/run/gcm-control/control.sock;", rendered)
        self.assertIn("keepalive 16;", rendered)
        self.assertIn("location / {\n        return 404;\n    }", rendered)
        self.assertIn("location ^~ /v1/ {", rendered)
        self.assertIn("proxy_pass http://gcm_control_backend;", rendered)
        self.assertIn("client_max_body_size 64k;", rendered)
        self.assertIn("proxy_buffering off;", rendered)
        self.assertIn("proxy_read_timeout 3600s;", rendered)
        self.assertNotIn("if ($nginx_edge_allowed = 0)", rendered)

        vhost["nginx_upstream_keepalive"] = 0
        no_ka = env.get_template("vhost.conf.j2").render(ctx)
        self.assertNotIn("upstream ", no_ka)
        self.assertIn(
            "proxy_pass http://unix:/run/gcm-control/control.sock;", no_ka
        )

    def test_nginx_base_setup_task_ordering(self) -> None:
        base_tasks = load_yaml(NGINX_ROLE_DIR / "tasks" / "base_setup.yml")
        assert isinstance(base_tasks, list)

        assert_idx = next(
            i
            for i, t in enumerate(base_tasks)
            if isinstance(t, dict) and "ansible.builtin.assert" in t
        )
        mkdir_idx = next(
            i
            for i, t in enumerate(base_tasks)
            if isinstance(t, dict)
            and t.get("ansible.builtin.file", {}).get("state") == "directory"
        )
        self.assertLess(assert_idx, mkdir_idx)

        mkdir_loop = base_tasks[mkdir_idx].get("loop", [])
        self.assertNotIn("{{ nginx_certbot_webroot }}", mkdir_loop)
        self.assertFalse(
            any(
                isinstance(t, dict)
                and t.get("ansible.builtin.systemd_service", {}).get("name")
                == "certbot.timer"
                for t in base_tasks
            ),
            msg="base_setup.yml must not manage certbot.timer",
        )
        self.assertEqual(
            base_tasks[-1].get("ansible.builtin.set_fact"),
            {"_nginx_base_configured": True},
        )

    def test_vhost_certbot_webroot_and_timer_task_ordering(self) -> None:
        vhost_tasks = load_yaml(NGINX_ROLE_DIR / "tasks" / "vhost.yml")
        assert isinstance(vhost_tasks, list)

        block_idx = next(
            i
            for i, t in enumerate(vhost_tasks)
            if isinstance(t, dict) and "block" in t
        )
        webroot_idx, webroot_task = next(
            (i, t)
            for i, t in enumerate(vhost_tasks)
            if isinstance(t, dict)
            and "nginx_certbot_webroot"
            in str(t.get("ansible.builtin.file", {}).get("path", ""))
        )
        self.assertGreater(webroot_idx, 0)
        self.assertLess(webroot_idx, block_idx)
        webroot_cfg = webroot_task["ansible.builtin.file"]
        self.assertEqual(webroot_cfg["state"], "directory")
        self.assertEqual(webroot_cfg["owner"], "root")
        self.assertEqual(webroot_cfg["group"], "root")
        self.assertEqual(webroot_cfg["mode"], "0755")
        self.assertIn("nginx_certbot_enabled", str(webroot_task.get("when")))
        self.assertIn("| bool", str(webroot_task.get("when")))

        timer_task = next(
            t
            for t in vhost_tasks
            if isinstance(t, dict)
            and t.get("ansible.builtin.systemd_service", {}).get("name")
            == "certbot.timer"
        )
        timer_cfg = timer_task["ansible.builtin.systemd_service"]
        self.assertIs(timer_cfg["enabled"], True)
        self.assertEqual(
            timer_cfg["state"],
            "{{ 'started' if systemd_is_booted else omit }}",
        )
        self.assertIn("nginx_certbot_enabled", str(timer_task.get("when")))
        self.assertIn("| bool", str(timer_task.get("when")))


if __name__ == "__main__":
    unittest.main()
