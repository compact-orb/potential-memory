#!/usr/bin/env python3
"""Unit and offline integration tests for roles/mail_mcp."""

from __future__ import annotations

import unittest
from pathlib import Path

from tests.ansible_test_helpers import (
    ProbeCase,
    assert_disabled_role_skips,
    load_yaml,
    make_jinja_env,
    run_assertion_probe_batch,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
ROLE_DIR = REPO_ROOT / "roles" / "mail_mcp"
DEFAULTS_PATH = ROLE_DIR / "defaults" / "main.yml"
TEMPLATES_DIR = ROLE_DIR / "templates"


class TestMailMcpRole(unittest.TestCase):
    """Tests for opt-in mail_mcp + mcp-auth-proxy role."""

    def test_disabled_by_default_skips_configure(self) -> None:
        defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        self.assertIs(defaults["mail_mcp_enabled"], False)
        self.assertEqual(defaults["mail_mcp_http_port"], 8001)
        self.assertEqual(defaults["mail_mcp_auth_proxy_port"], 8002)
        self.assertIs(defaults["mail_mcp_allow_edge_only"], False)
        self.assertEqual(
            defaults["mail_mcp_auth_proxy_trusted_proxies"], ["127.0.0.1/32"]
        )
        assert_disabled_role_skips(self, ROLE_DIR)

    def test_templates_match_unit_contracts_and_no_secrets(self) -> None:
        defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        ctx = dict(defaults)
        ctx["mail_mcp_domain"] = "https://mail.example.com"
        env = make_jinja_env(TEMPLATES_DIR)

        mail_env = env.get_template("mail-mcp.env.j2").render(ctx)
        self.assertIn("MAIL_MCP_TRANSPORT=http", mail_env)
        self.assertIn("MAIL_MCP_HTTP_HOST=127.0.0.1", mail_env)
        self.assertIn("MAIL_MCP_HTTP_PORT=8001", mail_env)
        self.assertIn("MAIL_MCP_HTTP_PATH=/mcp", mail_env)
        self.assertIn("MAIL_UPDATE_CHECK=false", mail_env)
        self.assertNotIn("REFRESH_TOKEN", mail_env)
        self.assertNotIn("CLIENT_SECRET", mail_env)

        proxy_env = env.get_template("mcp-auth-proxy.env.j2").render(ctx)
        self.assertIn("DATA_PATH=/var/lib/mcp-auth-proxy", proxy_env)
        self.assertIn("EXTERNAL_URL=https://mail.example.com", proxy_env)
        self.assertIn("LISTEN=127.0.0.1:8002", proxy_env)
        # Critical v2.11.5 contract: NO /mcp suffix on target URL.
        self.assertIn(
            "MCP_AUTH_PROXY_TARGET=http://127.0.0.1:8001\n", proxy_env
        )
        self.assertNotIn("MCP_AUTH_PROXY_TARGET=http://127.0.0.1:8001/mcp",
                         proxy_env)
        self.assertIn("NO_AUTO_TLS=true", proxy_env)
        self.assertIn("REFRESH_TOKEN_GRACE_PERIOD=60s", proxy_env)
        self.assertIn("TRUSTED_PROXIES=127.0.0.1/32", proxy_env)
        self.assertNotIn("PASSWORD_HASH", proxy_env)
        self.assertNotIn("AUTH_HMAC_SECRET", proxy_env)

    def test_templates_ipv6_bare_and_bracketed_rendering(self) -> None:
        defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        env = make_jinja_env(TEMPLATES_DIR)

        for v6_host in (
            "::1",
            "::",
            "2001:db8::",
            "2001:db8::1",
            "::ffff:127.0.0.1",
        ):
            ctx = dict(defaults)
            ctx.update(
                {
                    "mail_mcp_domain": "https://mail.example.com",
                    "mail_mcp_http_host": v6_host,
                    "mail_mcp_auth_proxy_host": v6_host,
                }
            )
            mail_env = env.get_template("mail-mcp.env.j2").render(ctx)
            self.assertIn(f"MAIL_MCP_HTTP_HOST={v6_host}\n", mail_env)
            self.assertNotIn(f"MAIL_MCP_HTTP_HOST=[{v6_host}]", mail_env)

            proxy_env = env.get_template("mcp-auth-proxy.env.j2").render(ctx)
            self.assertIn(f"LISTEN=[{v6_host}]:8002\n", proxy_env)
            self.assertIn(
                f"MCP_AUTH_PROXY_TARGET=http://[{v6_host}]:8001\n",
                proxy_env,
            )

    def test_configure_contract_and_host_managed_secrets(self) -> None:
        tasks = load_yaml(ROLE_DIR / "tasks" / "configure.yml")
        assert isinstance(tasks, list)

        for task in tasks:
            if not isinstance(task, dict):
                continue
            for mod in ("ansible.builtin.copy", "ansible.builtin.template"):
                cfg = task.get(mod)
                if isinstance(cfg, dict):
                    dest = str(cfg.get("dest", ""))
                    self.assertNotIn("config.toml", dest)
                    self.assertNotIn("secrets.env", dest)

        includes = [
            t
            for t in tasks
            if isinstance(t, dict) and "ansible.builtin.include_role" in t
        ]
        self.assertEqual(
            [t["ansible.builtin.include_role"] for t in includes],
            [
                {"name": "nginx", "tasks_from": "base.yml"},
                {"name": "nginx", "tasks_from": "vhost.yml"},
            ],
        )
        vhost_vars = includes[1]["vars"]
        self.assertEqual(vhost_vars["nginx_vhost_name"], "mail-mcp")
        self.assertIn("mail_mcp_auth_proxy_port", vhost_vars["nginx_upstream"])
        self.assertNotIn("mail_mcp_http_port", vhost_vars["nginx_upstream"])
        self.assertIs(vhost_vars["nginx_proxy_buffering"], False)
        self.assertEqual(
            vhost_vars["nginx_client_max_body_size"],
            "{{ mail_mcp_client_max_body_size }}",
        )
        self.assertEqual(
            vhost_vars["nginx_allow_edge_only"],
            "{{ mail_mcp_allow_edge_only }}",
        )
        self.assertNotIn("nginx_subpath", vhost_vars)

        svcs = {
            t["ansible.builtin.systemd_service"]["name"]: t[
                "ansible.builtin.systemd_service"
            ]
            for t in tasks
            if isinstance(t, dict)
            and "ansible.builtin.systemd_service" in t
        }
        self.assertIn("_mail_mcp_config_ready", str(svcs["mail-mcp.service"]))
        self.assertIn(
            "_mcp_auth_proxy_secrets_ready",
            str(svcs["mcp-auth-proxy.service"]),
        )

    def test_configure_assertions(self) -> None:
        tasks = load_yaml(ROLE_DIR / "tasks" / "configure.yml")
        assert isinstance(tasks, list)
        assert_task = tasks[0]
        raw_defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(raw_defaults, dict)
        base_vars = dict(raw_defaults)
        base_vars.update(
            {
                "mail_mcp_domain": "https://mail.example.com",
                "mail_mcp_origin_domain": "origin.example.com",
                "mail_mcp_certbot_enabled": False,
            }
        )
        certbot_email_err = (
            "Invalid mail_mcp_certbot_email: required when "
            "mail_mcp_certbot_enabled is true, must contain no "
            "whitespace, and must not start with '-'."
        )
        cases = (
            ProbeCase("valid_defaults", {}, expect_pass=True),
            ProbeCase(
                "valid_zero_grace_period",
                {"mail_mcp_auth_proxy_refresh_grace_period": "0"},
                expect_pass=True,
            ),
            ProbeCase(
                "valid_compound_grace_period",
                {"mail_mcp_auth_proxy_refresh_grace_period": "2m30s"},
                expect_pass=True,
            ),
            ProbeCase(
                "valid_ipv6_loopback_hosts",
                {
                    "mail_mcp_http_host": "::1",
                    "mail_mcp_auth_proxy_host": "::1",
                },
                expect_pass=True,
            ),
            ProbeCase(
                "valid_ipv6_unspecified_and_trailing_colon_hosts",
                {
                    "mail_mcp_http_host": "::",
                    "mail_mcp_auth_proxy_host": "2001:db8::",
                },
                expect_pass=True,
            ),
            ProbeCase(
                "valid_ipv6_compressed_and_v4_mapped_hosts",
                {
                    "mail_mcp_http_host": "2001:db8::1",
                    "mail_mcp_auth_proxy_host": "::ffff:127.0.0.1",
                },
                expect_pass=True,
            ),
            ProbeCase(
                "bracketed_http_host_rejected",
                {"mail_mcp_http_host": "[::1]"},
                expect_pass=False,
                expected_errors=(
                    "Invalid mail_mcp_http_host",
                    "without brackets or port",
                ),
            ),
            ProbeCase(
                "bracketed_auth_proxy_host_rejected",
                {"mail_mcp_auth_proxy_host": "[2001:db8::1]"},
                expect_pass=False,
                expected_errors=(
                    "Invalid mail_mcp_auth_proxy_host",
                    "without brackets or port",
                ),
            ),
            ProbeCase(
                "http_host_with_port_rejected",
                {"mail_mcp_http_host": "127.0.0.1:8001"},
                expect_pass=False,
                expected_errors=("Invalid mail_mcp_http_host",),
            ),
            ProbeCase(
                "auth_proxy_host_with_port_rejected",
                {"mail_mcp_auth_proxy_host": "localhost:8002"},
                expect_pass=False,
                expected_errors=("Invalid mail_mcp_auth_proxy_host",),
            ),
            ProbeCase(
                "malformed_ipv6_http_host_rejected",
                {"mail_mcp_http_host": "2001:db8:::1"},
                expect_pass=False,
                expected_errors=("Invalid mail_mcp_http_host",),
            ),
            ProbeCase(
                "malformed_ipv6_auth_proxy_host_rejected",
                {"mail_mcp_auth_proxy_host": "2001:db8::1::2"},
                expect_pass=False,
                expected_errors=("Invalid mail_mcp_auth_proxy_host",),
            ),
            ProbeCase(
                "bad_ipv4_mapped_http_host_rejected",
                {"mail_mcp_http_host": "::ffff:999.0.0.1"},
                expect_pass=False,
                expected_errors=("Invalid mail_mcp_http_host",),
            ),
            ProbeCase(
                "domain_with_subpath_rejected",
                {"mail_mcp_domain": "https://mail.example.com/sub"},
                expect_pass=False,
            ),
            ProbeCase(
                "port_collision_rejected",
                {"mail_mcp_auth_proxy_port": 8001},
                expect_pass=False,
            ),
            ProbeCase(
                "negative_grace_period_rejected",
                {"mail_mcp_auth_proxy_refresh_grace_period": "-5s"},
                expect_pass=False,
            ),
            ProbeCase(
                "trusted_proxy_without_cidr_rejected",
                {"mail_mcp_auth_proxy_trusted_proxies": ["127.0.0.1"]},
                expect_pass=False,
            ),
            ProbeCase(
                "empty_certbot_email_rejected",
                {
                    "mail_mcp_certbot_enabled": True,
                    "mail_mcp_certbot_email": "",
                },
                expect_pass=False,
                expected_errors=(certbot_email_err,),
            ),
            ProbeCase(
                "leading_dash_certbot_email_rejected",
                {
                    "mail_mcp_certbot_enabled": True,
                    "mail_mcp_certbot_email": "-bad@example.com",
                },
                expect_pass=False,
                expected_errors=(certbot_email_err,),
            ),
            ProbeCase(
                "whitespace_certbot_email_rejected",
                {
                    "mail_mcp_certbot_enabled": True,
                    "mail_mcp_certbot_email": "a b@example.com",
                },
                expect_pass=False,
                expected_errors=(certbot_email_err,),
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=[assert_task],
            base_vars=base_vars,
            cases=cases,
        )

    def test_configure_ipv6_upstream_formatting_and_vhost_compat(
        self,
    ) -> None:
        cfg_tasks = load_yaml(ROLE_DIR / "tasks" / "configure.yml")
        vhost_tasks = load_yaml(
            REPO_ROOT / "roles" / "nginx" / "tasks" / "vhost.yml"
        )
        assert isinstance(cfg_tasks, list)
        assert isinstance(vhost_tasks, list)
        vhost_include = next(
            t
            for t in cfg_tasks
            if isinstance(t, dict)
            and t.get("ansible.builtin.include_role")
            == {"name": "nginx", "tasks_from": "vhost.yml"}
        )
        upstream_expr = vhost_include["vars"]["nginx_upstream"]
        vhost_assert_task = vhost_tasks[0]
        base_vars = {
            "mail_mcp_auth_proxy_port": 8002,
            "nginx_vhost_name": "mail-mcp",
            "nginx_cert_domain": "origin.example.com",
            "nginx_server_names": ["origin.example.com"],
            "nginx_certbot_webroot": "/var/lib/certbot/webroot",
            "nginx_client_max_body_size": "25M",
            "nginx_trusted_proxies": [],
            "nginx_real_ip_header": "X-Forwarded-For",
            "nginx_proxy_read_timeout": "",
            "nginx_extra_location_config": [],
            "nginx_upstream_keepalive": 16,
            "nginx_subpath": "",
            "nginx_certbot_enabled": False,
            "nginx_certbot_email": "",
        }
        tasks = [
            {
                "name": "Compute mail-mcp nginx_upstream",
                "ansible.builtin.set_fact": {
                    "nginx_upstream": upstream_expr,
                },
            },
            {
                "name": "Verify formatted nginx_upstream",
                "ansible.builtin.assert": {
                    "that": ["nginx_upstream == expected_upstream"]
                },
            },
            vhost_assert_task,
        ]
        cases = (
            ProbeCase(
                "ipv4_unbracketed",
                {
                    "mail_mcp_auth_proxy_host": "127.0.0.1",
                    "expected_upstream": "http://127.0.0.1:8002",
                },
                expect_pass=True,
            ),
            ProbeCase(
                "ipv6_loopback_bracketed",
                {
                    "mail_mcp_auth_proxy_host": "::1",
                    "expected_upstream": "http://[::1]:8002",
                },
                expect_pass=True,
            ),
            ProbeCase(
                "ipv6_compressed_bracketed",
                {
                    "mail_mcp_auth_proxy_host": "2001:db8::1",
                    "expected_upstream": "http://[2001:db8::1]:8002",
                },
                expect_pass=True,
            ),
            ProbeCase(
                "ipv6_v4_mapped_bracketed",
                {
                    "mail_mcp_auth_proxy_host": "::ffff:127.0.0.1",
                    "expected_upstream": "http://[::ffff:127.0.0.1]:8002",
                },
                expect_pass=True,
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=tasks,
            base_vars=base_vars,
            cases=cases,
        )


if __name__ == "__main__":
    unittest.main()
