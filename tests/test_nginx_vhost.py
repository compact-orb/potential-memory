#!/usr/bin/env python3
"""Unit and offline integration tests for shared roles/nginx vhosts."""

from __future__ import annotations

import copy
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

from tests.ansible_test_helpers import (
    ProbeCase,
    load_nginx_vhost_base_vars,
    load_yaml,
    make_jinja_env,
    run_assertion_probe_batch,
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
        self.assertIn("'' '';", conf)
        self.assertIn("geo $realip_remote_addr $nginx_edge_allowed {", conf)
        self.assertIn("include /etc/nginx/edge-allowlist-geo.conf;", conf)
        self.assertIn("include /etc/nginx/conf.d/*.conf;", conf)

    def test_nginx_vhost_template_modes_and_multi_host(self) -> None:
        env = make_jinja_env(NGINX_TEMPLATES_DIR)
        base_ctx = load_yaml(NGINX_DEFAULTS_PATH)
        assert isinstance(base_ctx, dict)
        ctx = dict(base_ctx)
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

    def test_nginx_vhost_ipv6_upstream_rendering_and_assertions(self) -> None:
        env = make_jinja_env(NGINX_TEMPLATES_DIR)
        raw_defaults = load_yaml(NGINX_DEFAULTS_PATH)
        assert isinstance(raw_defaults, dict)
        base_ctx = dict(raw_defaults)
        base_ctx.update(
            {
                "nginx_vhost_name": "vaultwarden",
                "nginx_cert_domain": "origin.example.com",
                "nginx_server_names": ["origin.example.com"],
                "_nginx_tls_ready": True,
            }
        )

        for upstream, expected_server in (
            ("http://[::1]:8000", "[::1]:8000"),
            ("http://[2001:db8::1]:8000", "[2001:db8::1]:8000"),
            ("http://[::ffff:127.0.0.1]:8000", "[::ffff:127.0.0.1]:8000"),
            ("https://[2001:db8::1]:8443", "[2001:db8::1]:8443"),
            ("https://[2001:db8::1]", "[2001:db8::1]:443"),
        ):
            ctx = dict(base_ctx)
            ctx["nginx_upstream"] = upstream
            ctx["nginx_upstream_keepalive"] = 16
            rendered = env.get_template("vhost.conf.j2").render(ctx)
            self.assertIn(f"server {expected_server};", rendered)
            self.assertIn("keepalive 16;", rendered)

            ctx["nginx_upstream_keepalive"] = 0
            no_ka = env.get_template("vhost.conf.j2").render(ctx)
            self.assertNotIn("upstream ", no_ka)
            self.assertIn(f"proxy_pass {upstream};", no_ka)

        validate_tasks = load_yaml(
            NGINX_ROLE_DIR / "tasks" / "validate_vhost.yml"
        )
        assert isinstance(validate_tasks, list)
        assert_task = validate_tasks[0]
        base_vars = load_nginx_vhost_base_vars(
            {
                "nginx_vhost_name": "vaultwarden",
                "nginx_cert_domain": "origin.example.com",
                "nginx_server_names": ["origin.example.com"],
                "nginx_upstream": "http://[::1]:8000",
            }
        )
        cases = (
            ProbeCase("valid_bracketed_loopback", {}, expect_pass=True),
            ProbeCase(
                "valid_https_bracketed_with_port_and_path",
                {"nginx_upstream": "https://[2001:db8::1]:8443/api"},
                expect_pass=True,
            ),
            ProbeCase(
                "unbracketed_ipv6_with_port_rejected",
                {"nginx_upstream": "http://2001:db8::1:8000"},
                expect_pass=False,
                expected_errors=("Invalid nginx_upstream",),
            ),
            ProbeCase(
                "malformed_bracketed_triple_colon_rejected",
                {"nginx_upstream": "http://[2001:db8:::1]:8000"},
                expect_pass=False,
                expected_errors=("Invalid nginx_upstream",),
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=[assert_task],
            base_vars=base_vars,
            cases=cases,
        )

    def test_nginx_vhost_subpath_edge_only_and_validation(self) -> None:
        env = make_jinja_env(NGINX_TEMPLATES_DIR)
        raw_defaults = load_yaml(NGINX_DEFAULTS_PATH)
        assert isinstance(raw_defaults, dict)
        base_ctx = dict(raw_defaults)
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
        # zero inline regex assertions in either file.
        vhost_text = (NGINX_ROLE_DIR / "tasks" / "vhost.yml").read_text(
            encoding="utf-8"
        )
        validate_text = (
            NGINX_ROLE_DIR / "tasks" / "validate_vhost.yml"
        ).read_text(encoding="utf-8")
        self.assertNotIn("is match(", vhost_text)
        self.assertNotIn("is match(", validate_text)
        self.assertEqual(
            vhost_tasks[0].get("ansible.builtin.include_tasks"),
            "validate_vhost.yml",
        )

        # Live Ansible assertion checks for valid/invalid subpath and vhost
        validate_tasks = load_yaml(
            NGINX_ROLE_DIR / "tasks" / "validate_vhost.yml"
        )
        assert isinstance(validate_tasks, list)
        assert_task = validate_tasks[0]
        base_vars = load_nginx_vhost_base_vars(
            {
                "nginx_vhost_name": "vaultwarden",
                "nginx_cert_domain": "origin.example.com",
                "nginx_server_names": ["origin.example.com"],
                "nginx_upstream": "http://127.0.0.1:8000",
                "nginx_subpath": "/vault",
            }
        )
        redacted_subpaths = (
            ("subpath_no_slash", "no-slash", "Invalid nginx_subpath"),
            ("subpath_trailing", "/trailing/", "Invalid nginx_subpath"),
            ("subpath_traversal", "/a/../b", "must not contain '..'"),
            ("subpath_semicolon", "/bad;subpath", "Invalid nginx_subpath"),
        )
        cases = [
            ProbeCase("valid_subpath", {}, expect_pass=True),
            ProbeCase(
                "bad_vhost_name",
                {"nginx_vhost_name": "bad_name"},
                expect_pass=False,
                expected_errors=("Invalid nginx_vhost_name",),
            ),
            *(
                ProbeCase(
                    case_name,
                    {"nginx_subpath": bad_sub},
                    expect_pass=False,
                    expected_errors=(expected_msg,),
                    forbidden_errors=(bad_sub,),
                )
                for case_name, bad_sub, expected_msg in redacted_subpaths
            ),
            ProbeCase(
                "subpath_with_upstream_path",
                {
                    "nginx_subpath": "/secret-mcp",
                    "nginx_upstream": "http://127.0.0.1:9000/mcp",
                },
                expect_pass=False,
                expected_errors=("nginx_upstream must not include a path",),
                forbidden_errors=("/secret-mcp",),
            ),
            ProbeCase(
                "subpath_with_unix_upstream",
                {
                    "nginx_subpath": "/secret-mcp",
                    "nginx_upstream": (
                        "http://unix:/run/gcm-control/control.sock"
                    ),
                },
                expect_pass=False,
                expected_errors=(
                    "nginx_upstream must not include a path",
                    "Unix socket",
                ),
                forbidden_errors=("/secret-mcp",),
            ),
            ProbeCase(
                "bad_upstream_no_scheme",
                {"nginx_upstream": "no-scheme"},
                expect_pass=False,
                expected_errors=("Invalid nginx_upstream",),
                forbidden_errors=("list object has no element",),
            ),
            ProbeCase(
                "bad_server_names_string",
                {"nginx_server_names": "origin.example.com"},
                expect_pass=False,
                expected_errors=("Invalid nginx_server_names",),
            ),
            ProbeCase(
                "bad_server_names_mapping",
                {"nginx_server_names": {"host": "origin.example.com"}},
                expect_pass=False,
                expected_errors=("Invalid nginx_server_names",),
            ),
            ProbeCase(
                "bad_trusted_proxies_mapping",
                {"nginx_trusted_proxies": {"proxy": "10.0.0.0/8"}},
                expect_pass=False,
                expected_errors=("Invalid nginx_trusted_proxies",),
            ),
            ProbeCase(
                "bad_trusted_proxies_invalid_cidr",
                {"nginx_trusted_proxies": ["999.999.999.999/999"]},
                expect_pass=False,
                expected_errors=("Invalid nginx_trusted_proxies",),
            ),
            ProbeCase(
                "bad_extra_location_config_mapping",
                {"nginx_extra_location_config": {"directive": "on;"}},
                expect_pass=False,
                expected_errors=("Invalid nginx_extra_location_config",),
            ),
            ProbeCase(
                "bad_extra_location_config_non_string_item",
                {"nginx_extra_location_config": ["proxy_set_header X 1;", 42]},
                expect_pass=False,
                expected_errors=("Invalid nginx_extra_location_config",),
            ),
            ProbeCase(
                "missing_certbot_email",
                {"nginx_certbot_enabled": True, "nginx_certbot_email": ""},
                expect_pass=False,
                expected_errors=("Invalid nginx_certbot_email",),
            ),
            ProbeCase(
                "bad_client_max_body_size",
                {"nginx_client_max_body_size": "10MB"},
                expect_pass=False,
                expected_errors=("Invalid nginx_client_max_body_size",),
            ),
            ProbeCase(
                "bad_real_ip_header",
                {"nginx_real_ip_header": "Bad Header"},
                expect_pass=False,
                expected_errors=("Invalid nginx_real_ip_header",),
            ),
            ProbeCase(
                "bad_proxy_read_timeout",
                {"nginx_proxy_read_timeout": "60ms"},
                expect_pass=False,
                expected_errors=("Invalid nginx_proxy_read_timeout",),
            ),
            ProbeCase(
                "bool_proxy_read_timeout",
                {"nginx_proxy_read_timeout": True},
                expect_pass=False,
                expected_errors=("Invalid nginx_proxy_read_timeout",),
            ),
            ProbeCase(
                "bad_upstream_keepalive",
                {"nginx_upstream_keepalive": -1},
                expect_pass=False,
                expected_errors=("Invalid nginx_upstream_keepalive",),
            ),
            ProbeCase(
                "bool_upstream_keepalive",
                {"nginx_upstream_keepalive": True},
                expect_pass=False,
                expected_errors=("Invalid nginx_upstream_keepalive",),
            ),
        ]
        batch = run_assertion_probe_batch(
            self,
            tasks=[assert_task],
            base_vars=base_vars,
            cases=cases,
        )
        combined = batch.combined_output
        for _, bad_sub, _ in redacted_subpaths:
            self.assertNotIn(bad_sub, combined)
        self.assertNotIn("/secret-mcp", combined)
        self.assertNotIn("list object has no element", combined)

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

    def test_multi_role_vhost_restart_state_isolation(self) -> None:
        self.assertIsNotNone(shutil.which("ansible-playbook"))
        vhost_tasks = load_yaml(NGINX_ROLE_DIR / "tasks" / "vhost.yml")
        gcm_tasks = load_yaml(
            REPO_ROOT / "roles" / "gcm_control" / "tasks" / "configure.yml"
        )
        defaults = load_yaml(NGINX_DEFAULTS_PATH)
        assert isinstance(vhost_tasks, list)
        assert isinstance(gcm_tasks, list)
        assert isinstance(defaults, dict)

        reset_task = copy.deepcopy(
            next(
                t
                for t in vhost_tasks
                if isinstance(t, dict)
                and isinstance(t.get("ansible.builtin.set_fact"), dict)
                and "nginx_vhost_restarted" in t["ansible.builtin.set_fact"]
            )
        )
        block = next(
            t["block"]
            for t in vhost_tasks
            if isinstance(t, dict) and "block" in t
        )
        reload_when = copy.deepcopy(
            next(
                t["when"]
                for t in block
                if t.get("ansible.builtin.systemd_service", {}).get("state")
                == "reloaded"
            )
        )
        restart_when = copy.deepcopy(
            next(
                t["when"]
                for t in block
                if t.get("ansible.builtin.systemd_service", {}).get("state")
                == "restarted"
            )
        )
        record_task = copy.deepcopy(
            next(
                t
                for t in block
                if isinstance(t.get("ansible.builtin.set_fact"), dict)
                and t["ansible.builtin.set_fact"].get("nginx_vhost_restarted")
                is True
            )
        )
        gcm_schedule_when = copy.deepcopy(
            next(
                t["when"]
                for t in gcm_tasks
                if isinstance(t, dict) and t.get("notify") == "Restart nginx"
            )
        )

        play_tasks: list[dict[str, object]] = [
            # 1. Vaultwarden ACME bootstrap starts NGINX.
            copy.deepcopy(reset_task),
            {
                "name": "Simulate vaultwarden ACME start",
                "ansible.builtin.set_fact": {
                    "_acme_nginx_start": {"changed": True},
                    "_acme_nginx_restart": {"changed": False},
                },
            },
            copy.deepcopy(record_task),
            {
                "name": "Assert vaultwarden recorded restart",
                "ansible.builtin.assert": {
                    "that": ["nginx_vhost_restarted | bool"],
                },
            },
            # 2. gcm_control skips ACME block; reset prevents stale skip.
            {
                "name": "Simulate gcm_control group addition",
                "ansible.builtin.set_fact": {
                    "_nginx_gcm_group": {"changed": True},
                },
            },
            copy.deepcopy(reset_task),
            {
                "name": "Assert reset cleared prior role restart flag",
                "ansible.builtin.assert": {
                    "that": ["not (nginx_vhost_restarted | bool)"],
                },
            },
            {
                "name": "Simulate gcm_control fallback restart check",
                "ansible.builtin.set_fact": {
                    "_gcm_fallback_scheduled": True,
                },
                "when": copy.deepcopy(gcm_schedule_when),
            },
            {
                "name": "Assert gcm_control still schedules Restart nginx",
                "ansible.builtin.assert": {
                    "that": [
                        "_gcm_fallback_scheduled | default(false) | bool"
                    ],
                },
            },
            # 3. gcm_control runs ACME block with nginx_restart_needed: true.
            copy.deepcopy(reset_task),
            {
                "name": "Simulate gcm_control ACME state",
                "ansible.builtin.set_fact": {
                    "_acme_vhost_template": {"changed": True},
                    "_acme_nginx_start": {"changed": False},
                    "_acme_nginx_restart": {"changed": True},
                    "_gcm_acme_reloaded": False,
                    "_gcm_acme_restarted": False,
                    "_gcm_dup_scheduled": False,
                },
            },
            {
                "name": "Check gcm_control ACME reload skipped",
                "ansible.builtin.set_fact": {"_gcm_acme_reloaded": True},
                "vars": {"nginx_restart_needed": True},
                "when": copy.deepcopy(reload_when),
            },
            {
                "name": "Check gcm_control ACME restart runs",
                "ansible.builtin.set_fact": {"_gcm_acme_restarted": True},
                "vars": {"nginx_restart_needed": True},
                "when": copy.deepcopy(restart_when),
            },
            copy.deepcopy(record_task),
            {
                "name": "Check gcm_control skips duplicate handler restart",
                "ansible.builtin.set_fact": {"_gcm_dup_scheduled": True},
                "when": copy.deepcopy(gcm_schedule_when),
            },
            {
                "name": "Assert gcm_control ACME restarted without duplicate",
                "ansible.builtin.assert": {
                    "that": [
                        "not (_gcm_acme_reloaded | bool)",
                        "_gcm_acme_restarted | bool",
                        "nginx_vhost_restarted | bool",
                        "not (_gcm_dup_scheduled | bool)",
                    ],
                },
            },
            # 4. mail_mcp runs with default nginx_restart_needed: false despite
            #    host-scoped _nginx_gcm_group.changed still being true.
            copy.deepcopy(reset_task),
            {
                "name": "Initialize mail_mcp ACME check facts",
                "ansible.builtin.set_fact": {
                    "_mail_acme_reloaded": False,
                    "_mail_acme_restarted": False,
                },
            },
            {
                "name": "Check mail_mcp ACME reload runs",
                "ansible.builtin.set_fact": {"_mail_acme_reloaded": True},
                "when": copy.deepcopy(reload_when),
            },
            {
                "name": "Check mail_mcp ACME restart skipped",
                "ansible.builtin.set_fact": {"_mail_acme_restarted": True},
                "when": copy.deepcopy(restart_when),
            },
            {
                "name": "Assert mail_mcp ignores leaked _nginx_gcm_group",
                "ansible.builtin.assert": {
                    "that": [
                        "_mail_acme_reloaded | bool",
                        "not (_mail_acme_restarted | bool)",
                        "not (nginx_vhost_restarted | bool)",
                    ],
                },
            },
            # 5. systemd_is_booted: false leaves restart flag false.
            copy.deepcopy(reset_task),
            {
                "name": "Simulate non-booted host skipped actions",
                "ansible.builtin.set_fact": {
                    "systemd_is_booted": False,
                    "_acme_nginx_start": {"changed": False},
                    "_acme_nginx_restart": {"changed": False},
                    "_non_booted_scheduled": False,
                },
            },
            copy.deepcopy(record_task),
            {
                "name": "Check gcm_control skips restart when not booted",
                "ansible.builtin.set_fact": {"_non_booted_scheduled": True},
                "when": copy.deepcopy(gcm_schedule_when),
            },
            {
                "name": "Assert non-booted state stays false",
                "ansible.builtin.assert": {
                    "that": [
                        "not (nginx_vhost_restarted | bool)",
                        "not (_non_booted_scheduled | bool)",
                    ],
                },
            },
        ]

        with tempfile.TemporaryDirectory() as tmp_str:
            pb = Path(tmp_str) / "state_isolation.yml"
            pb.write_text(
                yaml.safe_dump(
                    [
                        {
                            "name": "Verify multi-role vhost state isolation",
                            "hosts": "localhost",
                            "connection": "local",
                            "gather_facts": False,
                            "vars": {
                                "systemd_is_booted": True,
                                "nginx_restart_needed": defaults[
                                    "nginx_restart_needed"
                                ],
                            },
                            "tasks": play_tasks,
                        }
                    ],
                    sort_keys=False,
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
            msg=f"stdout={res.stdout}\nstderr={res.stderr}",
        )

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
        base_ctx = load_yaml(NGINX_DEFAULTS_PATH)
        assert isinstance(base_ctx, dict)
        ctx = dict(base_ctx)
        ctx.update(
            {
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
                "_nginx_tls_ready": True,
            }
        )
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

        ctx["nginx_upstream_keepalive"] = 0
        no_ka = env.get_template("vhost.conf.j2").render(ctx)
        self.assertNotIn("upstream ", no_ka)
        self.assertIn(
            "proxy_pass http://unix:/run/gcm-control/control.sock;", no_ka
        )

    def test_nginx_unix_and_location_path_assertions(self) -> None:
        validate_tasks = load_yaml(
            NGINX_ROLE_DIR / "tasks" / "validate_vhost.yml"
        )
        assert isinstance(validate_tasks, list)
        assert_task = validate_tasks[0]
        base_vars = load_nginx_vhost_base_vars(
            {
                "nginx_vhost_name": "gcm-control",
                "nginx_cert_domain": "origin.example.com",
                "nginx_server_names": ["origin.example.com"],
                "nginx_client_max_body_size": "64k",
                "nginx_upstream": (
                    "http://unix:/run/gcm-control/control.sock"
                ),
                "nginx_location_path": "/v1/",
            }
        )
        cases = (
            ProbeCase("valid_unix_default", {}, expect_pass=True),
            ProbeCase(
                "valid_nested_location",
                {"nginx_location_path": "/api/v1/"},
                expect_pass=True,
            ),
            ProbeCase(
                "unix_traversal",
                {"nginx_upstream": "http://unix:/run/../bad.sock"},
                expect_pass=False,
            ),
            ProbeCase(
                "location_traversal",
                {"nginx_location_path": "/v1/../v2/"},
                expect_pass=False,
            ),
            ProbeCase(
                "subpath_and_location_exclusive",
                {"nginx_subpath": "/sub", "nginx_location_path": "/v1/"},
                expect_pass=False,
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=[assert_task],
            base_vars=base_vars,
            cases=cases,
        )

    def test_nginx_base_assertions(self) -> None:
        base_tasks = load_yaml(NGINX_ROLE_DIR / "tasks" / "base_setup.yml")
        defaults = load_yaml(NGINX_DEFAULTS_PATH)
        assert isinstance(base_tasks, list)
        assert isinstance(defaults, dict)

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

        assert_task = base_tasks[assert_idx]
        base_vars = {
            "nginx_firewall_extra_cidrs": defaults[
                "nginx_firewall_extra_cidrs"
            ],
            "nginx_certbot_webroot": defaults["nginx_certbot_webroot"],
        }
        cases = (
            ProbeCase("valid_defaults", {}, expect_pass=True),
            ProbeCase(
                "valid_ipv4_and_ipv6_cidrs",
                {
                    "nginx_firewall_extra_cidrs": [
                        "203.0.113.10",
                        "203.0.113.0/24",
                        "2001:db8::/32",
                    ],
                },
                expect_pass=True,
            ),
            ProbeCase(
                "mapping_cidrs_rejected",
                {"nginx_firewall_extra_cidrs": {"203.0.113.10": 1}},
                expect_pass=False,
                expected_errors=("Invalid nginx_firewall_extra_cidrs",),
            ),
            ProbeCase(
                "invalid_v4_cidr_rejected",
                {"nginx_firewall_extra_cidrs": ["999.999.999.999/999"]},
                expect_pass=False,
                expected_errors=("Invalid nginx_firewall_extra_cidrs",),
            ),
            ProbeCase(
                "invalid_v6_cidr_rejected",
                {"nginx_firewall_extra_cidrs": [":::::/129"]},
                expect_pass=False,
                expected_errors=("Invalid nginx_firewall_extra_cidrs",),
            ),
            ProbeCase(
                "dots_cidr_rejected",
                {"nginx_firewall_extra_cidrs": ["..."]},
                expect_pass=False,
                expected_errors=("Invalid nginx_firewall_extra_cidrs",),
            ),
            ProbeCase(
                "traversal_webroot_rejected",
                {"nginx_certbot_webroot": "/var/lib/../etc"},
                expect_pass=False,
                expected_errors=("Invalid nginx_certbot_webroot",),
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=[assert_task],
            base_vars=base_vars,
            cases=cases,
        )

    def test_nginx_base_runs_once_per_play_and_in_check_mode(self) -> None:
        self.assertIsNotNone(shutil.which("ansible-playbook"))
        base_entry = load_yaml(NGINX_ROLE_DIR / "tasks" / "base.yml")
        base_setup = load_yaml(NGINX_ROLE_DIR / "tasks" / "base_setup.yml")
        assert isinstance(base_entry, list)
        assert isinstance(base_setup, list)
        self.assertEqual(len(base_entry), 1)
        include_task = base_entry[0]
        self.assertEqual(
            include_task.get("ansible.builtin.include_tasks"),
            "base_setup.yml",
        )
        self.assertIn("_nginx_base_configured", str(include_task.get("when")))

        mark_task = copy.deepcopy(base_setup[-1])
        self.assertEqual(
            mark_task.get("ansible.builtin.set_fact"),
            {"_nginx_base_configured": True},
        )

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            role_dir = tmp / "roles" / "nginx"
            (role_dir / "defaults").mkdir(parents=True)
            (role_dir / "tasks").mkdir(parents=True)
            shutil.copy2(
                NGINX_DEFAULTS_PATH,
                role_dir / "defaults" / "main.yml",
            )
            shutil.copy2(
                NGINX_ROLE_DIR / "tasks" / "base.yml",
                role_dir / "tasks" / "base.yml",
            )
            (role_dir / "tasks" / "base_setup.yml").write_text(
                yaml.safe_dump(
                    [
                        {
                            "name": "Count base setup executions",
                            "ansible.builtin.set_fact": {
                                "_base_run_count": (
                                    "{{ (_base_run_count | default(0)"
                                    " | int) + 1 }}"
                                ),
                            },
                        },
                        mark_task,
                    ],
                    sort_keys=False,
                ),
                encoding="utf-8",
            )
            pb = tmp / "multi_service.yml"
            pb.write_text(
                yaml.safe_dump(
                    [
                        {
                            "name": "Include nginx base.yml three times",
                            "hosts": "localhost",
                            "connection": "local",
                            "gather_facts": False,
                            "tasks": [
                                {
                                    "name": "First service includes base",
                                    "ansible.builtin.include_role": {
                                        "name": "nginx",
                                        "tasks_from": "base.yml",
                                    },
                                },
                                {
                                    "name": "Second service includes base",
                                    "ansible.builtin.include_role": {
                                        "name": "nginx",
                                        "tasks_from": "base.yml",
                                    },
                                },
                                {
                                    "name": "Third service includes base",
                                    "ansible.builtin.include_role": {
                                        "name": "nginx",
                                        "tasks_from": "base.yml",
                                    },
                                },
                                {
                                    "name": "Assert base_setup ran once",
                                    "ansible.builtin.assert": {
                                        "that": [
                                            "_base_run_count | int == 1",
                                            "_nginx_base_configured | bool",
                                        ],
                                    },
                                },
                            ],
                        }
                    ],
                    sort_keys=False,
                ),
                encoding="utf-8",
            )
            extra_arg_sets: tuple[list[str], ...] = ([], ["--check", "--diff"])
            for extra_args in extra_arg_sets:
                with self.subTest(args=extra_args):
                    res = subprocess.run(
                        [
                            "ansible-playbook",
                            "--inventory=localhost,",
                            *extra_args,
                            str(pb),
                        ],
                        cwd=tmp,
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
                    self.assertEqual(
                        res.stdout.count("Count base setup executions"),
                        1,
                        msg=res.stdout,
                    )
                    self.assertEqual(
                        res.stdout.count("skipping: [localhost]"),
                        2,
                        msg=res.stdout,
                    )

    def test_vhost_certbot_webroot_and_timer_decoupled_from_order(
        self,
    ) -> None:
        self.assertIsNotNone(shutil.which("ansible-playbook"))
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

        # Execute live Ansible play: first service has Certbot disabled,
        # second service has Certbot enabled with a custom webroot.
        local_webroot_task = copy.deepcopy(webroot_task)
        local_webroot_task["ansible.builtin.file"].pop("owner", None)
        local_webroot_task["ansible.builtin.file"].pop("group", None)
        timer_when = copy.deepcopy(timer_task["when"])
        timer_state_expr = timer_cfg["state"]

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            svc1_webroot = tmp / "svc1-webroot"
            svc2_webroot = tmp / "svc2-custom-webroot"
            pb = tmp / "certbot_order.yml"
            pb.write_text(
                yaml.safe_dump(
                    [
                        {
                            "name": "Verify mixed-service Certbot vhost tasks",
                            "hosts": "localhost",
                            "connection": "local",
                            "gather_facts": False,
                            "vars": {"systemd_is_booted": True},
                            "tasks": [
                                {
                                    **copy.deepcopy(local_webroot_task),
                                    "vars": {
                                        "nginx_vhost_name": "svc1",
                                        "nginx_certbot_enabled": False,
                                        "nginx_certbot_webroot": str(
                                            svc1_webroot
                                        ),
                                    },
                                },
                                {
                                    "name": "Simulate svc1 certbot.timer",
                                    "ansible.builtin.set_fact": {
                                        "_svc1_timer_state": timer_state_expr,
                                    },
                                    "vars": {"nginx_certbot_enabled": False},
                                    "when": copy.deepcopy(timer_when),
                                },
                                {
                                    **copy.deepcopy(local_webroot_task),
                                    "vars": {
                                        "nginx_vhost_name": "svc2",
                                        "nginx_certbot_enabled": True,
                                        "nginx_certbot_webroot": str(
                                            svc2_webroot
                                        ),
                                    },
                                },
                                {
                                    "name": "Simulate svc2 certbot.timer",
                                    "ansible.builtin.set_fact": {
                                        "_svc2_timer_state": timer_state_expr,
                                    },
                                    "vars": {"nginx_certbot_enabled": True},
                                    "when": copy.deepcopy(timer_when),
                                },
                                {
                                    "name": "Assert svc2 enabled timer",
                                    "ansible.builtin.assert": {
                                        "that": [
                                            "_svc1_timer_state is undefined",
                                            "_svc2_timer_state == 'started'",
                                        ],
                                    },
                                },
                            ],
                        }
                    ],
                    sort_keys=False,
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
                msg=f"stdout={res.stdout}\nstderr={res.stderr}",
            )
            self.assertFalse(svc1_webroot.exists())
            self.assertTrue(svc2_webroot.is_dir())

    def test_service_vhost_helper_defaults_overrides_and_isolation(
        self,
    ) -> None:
        service_vhost_tasks = load_yaml(
            NGINX_ROLE_DIR / "tasks" / "service_vhost.yml"
        )
        assert isinstance(service_vhost_tasks, list)
        self.assertEqual(len(service_vhost_tasks), 1)
        self.assertNotIn("ansible.builtin.set_fact", service_vhost_tasks[0])
        self.assertEqual(
            list(service_vhost_tasks[0]["vars"].keys()),
            ["nginx_var_prefix", "nginx_vhost"],
        )
        vhost_expr = service_vhost_tasks[0]["vars"]["nginx_vhost"]
        vhost_tmpl = str(NGINX_TEMPLATES_DIR / "vhost.conf.j2")
        vw_vhost = {
            "prefix": "vaultwarden",
            "vhost_name": "vaultwarden",
            "upstream": "http://127.0.0.1:8000",
        }
        gcm_vhost = {
            "prefix": "gcm_control",
            "vhost_name": "gcm-control",
            "upstream": "http://unix:/run/gcm-control/control.sock",
            "location_path": "/v1/",
            "proxy_buffering": False,
        }
        tasks = [
            {
                "name": "Preflight vaultwarden with shared defaults",
                "ansible.builtin.include_role": {
                    "name": "nginx",
                    "tasks_from": "service_vhost.yml",
                },
                "vars": {
                    "nginx_service_vhost": vw_vhost,
                    "nginx_service_validate_only": True,
                },
            },
            {
                "name": "Assert stateless vaultwarden vhost rendering",
                "vars": {
                    "nginx_service_vhost": vw_vhost,
                    "nginx_vhost": vhost_expr,
                },
                "ansible.builtin.assert": {
                    "that": [
                        "(hostvars[inventory_hostname].keys() "
                        "| select('match', '^_nginx_') "
                        "| list | length) == 0",
                        "'server_name origin.example.com vault.example.com;' "
                        f"in lookup('ansible.builtin.template', "
                        f"{vhost_tmpl!r})",
                        "'root /var/lib/certbot/webroot;' in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                        "'location ^~ /vault/ {' in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                    ],
                },
            },
            {
                "name": "Preflight gcm-control without subpath leakage",
                "ansible.builtin.include_role": {
                    "name": "nginx",
                    "tasks_from": "service_vhost.yml",
                },
                "vars": {
                    "nginx_service_vhost": gcm_vhost,
                    "nginx_service_validate_only": True,
                },
            },
            {
                "name": "Assert gcm-control isolated from vaultwarden",
                "vars": {
                    "nginx_service_vhost": gcm_vhost,
                    "nginx_vhost": vhost_expr,
                },
                "ansible.builtin.assert": {
                    "that": [
                        "(hostvars[inventory_hostname].keys() "
                        "| select('match', '^_nginx_') "
                        "| list | length) == 0",
                        "'server_name gcm.example.com;' in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                        "'/vault' not in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                        "'location ^~ /v1/ {' in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                        "'proxy_buffering off;' in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                    ],
                },
            },
        ]
        nginx_defaults = load_yaml(NGINX_DEFAULTS_PATH)
        assert isinstance(nginx_defaults, dict)
        base_vars: dict[str, object] = dict(nginx_defaults)
        base_vars.update(
            {
                "_nginx_tls_ready": True,
                "vaultwarden_domain": "https://vault.example.com:8443/vault",
                "vaultwarden_origin_domain": "origin.example.com",
                "vaultwarden_subpath": "/vault",
                "vaultwarden_certbot_enabled": False,
                "gcm_control_domain": "https://gcm.example.com",
                "gcm_control_origin_domain": "gcm.example.com",
                "gcm_control_certbot_enabled": False,
            }
        )
        cases = (
            ProbeCase("valid_sequential_services", {}, expect_pass=True),
            ProbeCase(
                "explicit_null_trusted_proxies_rejected",
                {"vaultwarden_trusted_proxies": None},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_trusted_proxies",),
            ),
            ProbeCase(
                "invalid_override_webroot_rejected",
                {"gcm_control_certbot_webroot": "/var/lib/../etc"},
                expect_pass=False,
                expected_errors=("Invalid gcm_control_certbot_webroot",),
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=tasks,
            base_vars=base_vars,
            cases=cases,
        )

    def test_vhost_skip_validation_guard(self) -> None:
        defaults = load_yaml(NGINX_DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        self.assertIs(defaults["nginx_skip_validation"], False)

        vhost_tasks = load_yaml(NGINX_ROLE_DIR / "tasks" / "vhost.yml")
        assert isinstance(vhost_tasks, list)
        validate_include = vhost_tasks[0]
        self.assertEqual(
            validate_include.get("ansible.builtin.include_tasks"),
            "validate_vhost.yml",
        )
        self.assertEqual(
            validate_include.get("when"),
            "not (nginx_skip_validation | default(false) | bool)",
        )

        # Live Ansible probe: direct callers validate by default; setting
        # nginx_skip_validation: true skips validate_vhost.yml.
        probe_task = copy.deepcopy(validate_include)
        probe_task["ansible.builtin.include_tasks"] = str(
            NGINX_ROLE_DIR / "tasks" / "validate_vhost.yml"
        )
        base_vars = load_nginx_vhost_base_vars(
            {
                "nginx_vhost_name": "demo",
                "nginx_cert_domain": "origin.example.com",
                "nginx_server_names": ["origin.example.com"],
                "nginx_upstream": "http://127.0.0.1:8000",
                "nginx_client_max_body_size": "invalid-size",
            }
        )
        cases = (
            ProbeCase(
                "direct_caller_validates_by_default",
                {},
                expect_pass=False,
                expected_errors=("Invalid nginx_client_max_body_size",),
            ),
            ProbeCase(
                "skip_validation_guard_skips_validate_vhost",
                {"nginx_skip_validation": True},
                expect_pass=True,
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=[probe_task],
            base_vars=base_vars,
            cases=cases,
        )


if __name__ == "__main__":
    unittest.main()
