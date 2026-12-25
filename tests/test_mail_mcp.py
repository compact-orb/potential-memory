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
        for shared_key in (
            "mail_mcp_certbot_enabled",
            "mail_mcp_certbot_email",
            "mail_mcp_certbot_webroot",
            "mail_mcp_allow_edge_only",
            "mail_mcp_trusted_proxies",
            "mail_mcp_real_ip_header",
        ):
            self.assertNotIn(shared_key, defaults)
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
            (i, t)
            for i, t in enumerate(tasks)
            if isinstance(t, dict) and "ansible.builtin.include_role" in t
        ]
        self.assertEqual(
            [t["ansible.builtin.include_role"] for _, t in includes],
            [
                {"name": "nginx", "tasks_from": "service_vhost.yml"},
                {"name": "nginx", "tasks_from": "base.yml"},
                {"name": "nginx", "tasks_from": "service_vhost.yml"},
            ],
        )
        preflight_idx, preflight_include = includes[0]
        self.assertIs(
            preflight_include["vars"].get("nginx_service_validate_only"),
            True,
        )
        first_mutating_idx = next(
            i
            for i, t in enumerate(tasks)
            if isinstance(t, dict)
            and any(
                mod in t
                for mod in (
                    "ansible.builtin.file",
                    "ansible.builtin.template",
                    "ansible.builtin.systemd_service",
                )
            )
        )
        self.assertLess(preflight_idx, first_mutating_idx)
        _, base_include = includes[1]
        self.assertNotIn("vars", base_include)
        _, vhost_include = includes[2]
        vhost_vars = vhost_include["vars"]
        self.assertNotIn("nginx_service_validate_only", vhost_vars)
        self.assertIs(vhost_vars.get("nginx_skip_validation"), True)
        self.assertEqual(
            preflight_include["vars"]["nginx_service_vhost"],
            vhost_vars["nginx_service_vhost"],
        )
        service_vhost = vhost_vars["nginx_service_vhost"]
        self.assertEqual(service_vhost["prefix"], "mail_mcp")
        self.assertEqual(service_vhost["vhost_name"], "mail-mcp")
        self.assertIn(
            "mail_mcp_auth_proxy_port", service_vhost["upstream"]
        )
        self.assertNotIn("mail_mcp_http_port", service_vhost["upstream"])
        self.assertIs(service_vhost["proxy_buffering"], False)
        self.assertNotIn("subpath", service_vhost)
        configure_text = (ROLE_DIR / "tasks" / "configure.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("&mail_mcp_nginx_vhost", configure_text)
        self.assertIn("*mail_mcp_nginx_vhost", configure_text)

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
        preflight_tasks = [tasks[0], tasks[1]]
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
        cases = (
            ProbeCase("valid_defaults", {}, expect_pass=True),
            ProbeCase(
                "valid_zero_grace_period",
                {"mail_mcp_auth_proxy_refresh_grace_period": "0"},
                expect_pass=True,
            ),
            ProbeCase(
                "valid_compound_grace_period",
                {"mail_mcp_auth_proxy_refresh_grace_period": "1m30s"},
                expect_pass=True,
            ),
            ProbeCase(
                "valid_fractional_grace_period",
                {"mail_mcp_auth_proxy_refresh_grace_period": "0.5h"},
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
                "bool_http_port_rejected",
                {"mail_mcp_http_port": True},
                expect_pass=False,
                expected_errors=("Invalid mail_mcp_http_port",),
            ),
            ProbeCase(
                "bool_auth_proxy_port_rejected",
                {"mail_mcp_auth_proxy_port": False},
                expect_pass=False,
                expected_errors=("Invalid mail_mcp_auth_proxy_port",),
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
                expected_errors=(
                    "Invalid mail_mcp_auth_proxy_refresh_grace_period",
                ),
            ),
            ProbeCase(
                "empty_grace_period_rejected",
                {"mail_mcp_auth_proxy_refresh_grace_period": ""},
                expect_pass=False,
                expected_errors=(
                    "Invalid mail_mcp_auth_proxy_refresh_grace_period",
                ),
            ),
            ProbeCase(
                "non_string_grace_period_rejected",
                {"mail_mcp_auth_proxy_refresh_grace_period": 60},
                expect_pass=False,
                expected_errors=(
                    "Invalid mail_mcp_auth_proxy_refresh_grace_period",
                ),
            ),
            ProbeCase(
                "trusted_proxy_without_cidr_rejected",
                {"mail_mcp_auth_proxy_trusted_proxies": ["127.0.0.1"]},
                expect_pass=False,
            ),
            ProbeCase(
                "trusted_proxy_mapping_rejected",
                {"mail_mcp_auth_proxy_trusted_proxies": {"a": "127.0.0.1/32"}},
                expect_pass=False,
                expected_errors=(
                    "Invalid mail_mcp_auth_proxy_trusted_proxies",
                ),
            ),
            ProbeCase(
                "trusted_proxy_invalid_cidr_rejected",
                {
                    "mail_mcp_auth_proxy_trusted_proxies": [
                        "999.999.999.999/999"
                    ]
                },
                expect_pass=False,
                expected_errors=(
                    "Invalid mail_mcp_auth_proxy_trusted_proxies",
                ),
            ),
            ProbeCase(
                "empty_certbot_email_rejected",
                {
                    "mail_mcp_certbot_enabled": True,
                    "mail_mcp_certbot_email": "",
                },
                expect_pass=False,
                expected_errors=("Invalid mail_mcp_certbot_email",),
            ),
            ProbeCase(
                "leading_dash_origin_rejected",
                {"mail_mcp_origin_domain": "-bad.example.com"},
                expect_pass=False,
                expected_errors=("Invalid mail_mcp_origin_domain",),
            ),
            ProbeCase(
                "bad_certbot_webroot_rejected_before_mutation",
                {"mail_mcp_certbot_webroot": "/var/lib/../etc"},
                expect_pass=False,
                expected_errors=("Invalid mail_mcp_certbot_webroot",),
            ),
            ProbeCase(
                "bad_client_max_body_size_rejected_before_mutation",
                {"mail_mcp_client_max_body_size": "25MB"},
                expect_pass=False,
                expected_errors=("Invalid mail_mcp_client_max_body_size",),
            ),
            ProbeCase(
                "bad_trusted_proxies_rejected_before_mutation",
                {"mail_mcp_trusted_proxies": ["999.999.999.999/999"]},
                expect_pass=False,
                expected_errors=("Invalid mail_mcp_trusted_proxies",),
            ),
            ProbeCase(
                "bad_real_ip_header_rejected_before_mutation",
                {"mail_mcp_real_ip_header": "Bad Header"},
                expect_pass=False,
                expected_errors=("Invalid mail_mcp_real_ip_header",),
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=preflight_tasks,
            base_vars=base_vars,
            cases=cases,
        )

    def test_configure_ipv6_upstream_formatting_and_vhost_compat(
        self,
    ) -> None:
        cfg_tasks = load_yaml(ROLE_DIR / "tasks" / "configure.yml")
        assert isinstance(cfg_tasks, list)
        preflight_task = cfg_tasks[1]
        service_vhost_tasks = load_yaml(
            REPO_ROOT / "roles" / "nginx" / "tasks" / "service_vhost.yml"
        )
        assert isinstance(service_vhost_tasks, list)
        vhost_expr = service_vhost_tasks[0]["vars"]["nginx_vhost"]
        nginx_defaults = load_yaml(
            REPO_ROOT / "roles" / "nginx" / "defaults" / "main.yml"
        )
        assert isinstance(nginx_defaults, dict)
        defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        base_vars = dict(nginx_defaults)
        base_vars.update(defaults)
        base_vars.update(
            {
                "mail_mcp_domain": "https://mail.example.com",
                "mail_mcp_origin_domain": "origin.example.com",
                "mail_mcp_certbot_enabled": False,
                "mail_mcp_auth_proxy_port": 8002,
                "_nginx_tls_ready": True,
            }
        )
        vhost_tmpl = str(
            REPO_ROOT / "roles" / "nginx" / "templates" / "vhost.conf.j2"
        )
        tasks = [
            preflight_task,
            {
                "name": "Verify stateless preflight and rendered upstream",
                "vars": {
                    "nginx_service_vhost": preflight_task["vars"][
                        "nginx_service_vhost"
                    ],
                    "nginx_vhost": vhost_expr,
                },
                "ansible.builtin.assert": {
                    "that": [
                        "(hostvars[inventory_hostname].keys() "
                        "| select('match', '^_nginx_') "
                        "| list | length) == 0",
                        "expected_upstream_server in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                        "'proxy_buffering off;' in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                    ]
                },
            },
        ]
        cases = (
            ProbeCase(
                "ipv4_unbracketed",
                {
                    "mail_mcp_auth_proxy_host": "127.0.0.1",
                    "expected_upstream_server": "server 127.0.0.1:8002;",
                },
                expect_pass=True,
            ),
            ProbeCase(
                "ipv6_loopback_bracketed",
                {
                    "mail_mcp_auth_proxy_host": "::1",
                    "expected_upstream_server": "server [::1]:8002;",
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
