#!/usr/bin/env python3
"""Unit and offline integration tests for roles/colab_mcp."""

from __future__ import annotations

import unittest
from pathlib import Path

from tests.ansible_test_helpers import (
    ProbeCase,
    assert_disabled_role_skips,
    load_yaml,
    make_jinja_env,
    make_nginx_preflight_probe_cases,
    run_assertion_probe_batch,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
ROLE_DIR = REPO_ROOT / "roles" / "colab_mcp"
DEFAULTS_PATH = ROLE_DIR / "defaults" / "main.yml"
TEMPLATES_DIR = ROLE_DIR / "templates"


class TestColabMcpRole(unittest.TestCase):
    """Tests for opt-in colab_mcp + mcp-auth-proxy@colab-mcp role."""

    def test_disabled_by_default_skips_configure(self) -> None:
        defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        self.assertIs(defaults["colab_mcp_enabled"], False)
        self.assertEqual(defaults["colab_mcp_http_port"], 8003)
        self.assertEqual(defaults["colab_mcp_auth_proxy_port"], 8004)
        self.assertEqual(defaults["colab_mcp_proxy_read_timeout"], "660s")
        self.assertIs(defaults["colab_mcp_proxy_buffering"], False)
        self.assertEqual(
            defaults["colab_mcp_extra_location_config"],
            ["proxy_set_header X-Request-ID $request_id;"],
        )
        for shared_key in (
            "colab_mcp_certbot_enabled",
            "colab_mcp_certbot_email",
            "colab_mcp_certbot_webroot",
            "colab_mcp_allow_edge_only",
            "colab_mcp_trusted_proxies",
            "colab_mcp_real_ip_header",
        ):
            self.assertNotIn(shared_key, defaults)
        self.assertEqual(
            defaults["colab_mcp_auth_proxy_trusted_proxies"],
            ["127.0.0.1/32"],
        )
        assert_disabled_role_skips(self, ROLE_DIR)

    def test_templates_match_unit_contracts_and_no_secrets(self) -> None:
        defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        ctx = dict(defaults)
        ctx["colab_mcp_domain"] = "https://colab.example.com"
        env = make_jinja_env(TEMPLATES_DIR)

        broker_env = env.get_template("colab-mcp.env.j2").render(ctx)
        self.assertIn("COLAB_MCP_HOST=127.0.0.1", broker_env)
        self.assertIn("COLAB_MCP_PORT=8003", broker_env)
        self.assertIn("COLAB_MCP_STATE_DIR=/var/lib/colab-mcp", broker_env)
        self.assertNotIn("REFRESH_TOKEN", broker_env)
        self.assertNotIn("CLIENT_SECRET", broker_env)
        self.assertNotIn("PRIVATE_KEY", broker_env)

        proxy_env = env.get_template(
            "mcp-auth-proxy-colab-mcp.env.j2"
        ).render(ctx)
        self.assertIn("DATA_PATH=/var/lib/mcp-auth-proxy/colab-mcp", proxy_env)
        self.assertIn("EXTERNAL_URL=https://colab.example.com", proxy_env)
        self.assertIn("LISTEN=127.0.0.1:8004", proxy_env)
        # Critical v2.11.5 contract: NO /mcp suffix on target URL.
        self.assertIn(
            "MCP_AUTH_PROXY_TARGET=http://127.0.0.1:8003\n", proxy_env
        )
        self.assertNotIn(
            "MCP_AUTH_PROXY_TARGET=http://127.0.0.1:8003/mcp", proxy_env
        )
        self.assertIn("NO_AUTO_TLS=true", proxy_env)
        self.assertIn("REFRESH_TOKEN_GRACE_PERIOD=60s", proxy_env)
        self.assertIn("TRUSTED_PROXIES=127.0.0.1/32", proxy_env)
        self.assertNotIn("PASSWORD_HASH", proxy_env)
        self.assertNotIn("AUTH_HMAC_SECRET", proxy_env)

    def test_templates_ipv6_bare_and_bracketed_rendering(self) -> None:
        defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        env = make_jinja_env(TEMPLATES_DIR)

        for v6_host in ("::1", "2001:db8::1"):
            ctx = dict(defaults)
            ctx.update(
                {
                    "colab_mcp_domain": "https://colab.example.com",
                    "colab_mcp_http_host": v6_host,
                    "colab_mcp_auth_proxy_host": v6_host,
                }
            )
            broker_env = env.get_template("colab-mcp.env.j2").render(ctx)
            self.assertIn(f"COLAB_MCP_HOST={v6_host}\n", broker_env)
            self.assertNotIn(f"COLAB_MCP_HOST=[{v6_host}]", broker_env)

            proxy_env = env.get_template(
                "mcp-auth-proxy-colab-mcp.env.j2"
            ).render(ctx)
            self.assertIn(f"LISTEN=[{v6_host}]:8004\n", proxy_env)
            self.assertIn(
                f"MCP_AUTH_PROXY_TARGET=http://[{v6_host}]:8003\n",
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
                    for forbidden in (
                        "colab_adc.json",
                        "gcp_sa.json",
                        "github_app.json",
                        "github_app.pem",
                        "bunny_s3.json",
                        "secrets.env",
                    ):
                        self.assertNotIn(forbidden, dest)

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
        _, vhost_include = includes[2]
        vhost_vars = vhost_include["vars"]
        self.assertIs(vhost_vars.get("nginx_skip_validation"), True)
        self.assertEqual(
            preflight_include["vars"]["nginx_service_vhost"],
            vhost_vars["nginx_service_vhost"],
        )
        service_vhost = vhost_vars["nginx_service_vhost"]
        self.assertEqual(service_vhost["prefix"], "colab_mcp")
        self.assertEqual(service_vhost["vhost_name"], "colab-mcp")
        self.assertIn(
            "colab_mcp_auth_proxy_port", service_vhost["upstream"]
        )
        self.assertNotIn("colab_mcp_http_port", service_vhost["upstream"])
        configure_text = (ROLE_DIR / "tasks" / "configure.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("&colab_mcp_nginx_vhost", configure_text)
        self.assertIn("*colab_mcp_nginx_vhost", configure_text)

        svcs = {
            t["ansible.builtin.systemd_service"]["name"]: t[
                "ansible.builtin.systemd_service"
            ]
            for t in tasks
            if isinstance(t, dict)
            and "ansible.builtin.systemd_service" in t
        }
        self.assertIn(
            "_colab_mcp_adc_ready", str(svcs["colab-mcp.service"])
        )
        self.assertIn(
            "_colab_mcp_auth_proxy_secrets_ready",
            str(svcs["mcp-auth-proxy@colab-mcp.service"]),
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
                "colab_mcp_domain": "https://colab.example.com",
                "colab_mcp_origin_domain": "origin.example.com",
                "colab_mcp_certbot_enabled": False,
            }
        )
        cases = (
            ProbeCase("valid_defaults", {}, expect_pass=True),
            ProbeCase(
                "valid_ipv6_loopback_hosts",
                {
                    "colab_mcp_http_host": "::1",
                    "colab_mcp_auth_proxy_host": "::1",
                },
                expect_pass=True,
            ),
            ProbeCase(
                "bad_proxy_read_timeout_rejected",
                {"colab_mcp_proxy_read_timeout": "not-a-duration"},
                expect_pass=False,
                expected_errors=("Invalid colab_mcp_proxy_read_timeout",),
            ),
            ProbeCase(
                "bad_extra_location_config_rejected",
                {"colab_mcp_extra_location_config": "single-string"},
                expect_pass=False,
                expected_errors=("Invalid colab_mcp_extra_location_config",),
            ),
            ProbeCase(
                "port_collision_rejected",
                {"colab_mcp_auth_proxy_port": 8003},
                expect_pass=False,
            ),
            ProbeCase(
                "domain_with_subpath_rejected",
                {"colab_mcp_domain": "https://colab.example.com/sub"},
                expect_pass=False,
            ),
            *make_nginx_preflight_probe_cases("colab_mcp"),
        )
        run_assertion_probe_batch(
            self,
            tasks=preflight_tasks,
            base_vars=base_vars,
            cases=cases,
        )

    def test_rendered_nginx_vhost_timeouts_and_request_id(self) -> None:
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
                "colab_mcp_domain": "https://colab.example.com",
                "colab_mcp_origin_domain": "origin.example.com",
                "colab_mcp_certbot_enabled": False,
                "_nginx_tls_ready": True,
            }
        )
        vhost_tmpl = str(
            REPO_ROOT / "roles" / "nginx" / "templates" / "vhost.conf.j2"
        )
        tasks = [
            preflight_task,
            {
                "name": "Verify rendered vhost directives",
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
                        "'proxy_read_timeout 660s;' in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                        "'proxy_send_timeout 660s;' in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                        "'proxy_set_header X-Request-ID $request_id;' in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                    ]
                },
            },
        ]
        cases = (
            ProbeCase(
                "ipv4_unbracketed",
                {
                    "colab_mcp_auth_proxy_host": "127.0.0.1",
                    "expected_upstream_server": "server 127.0.0.1:8004;",
                },
                expect_pass=True,
            ),
            ProbeCase(
                "ipv6_loopback_bracketed",
                {
                    "colab_mcp_auth_proxy_host": "::1",
                    "expected_upstream_server": "server [::1]:8004;",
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
