#!/usr/bin/env python3
"""Unit and offline integration tests for roles/mail_mcp."""

from __future__ import annotations

import unittest
from pathlib import Path

from tests.ansible_test_helpers import (
    ProbeCase,
    assert_disabled_role_skips,
    assert_owner_group_mode,
    find_task_by_dest,
    load_yaml,
    make_jinja_env,
    make_mcp_auth_proxy_probe_cases,
    make_nginx_preflight_probe_cases,
    run_assertion_probe_batch,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
ROLE_DIR = REPO_ROOT / "roles" / "mail_mcp"
PROXY_ROLE_DIR = REPO_ROOT / "roles" / "mcp_auth_proxy"
DEFAULTS_PATH = ROLE_DIR / "defaults" / "main.yml"
TEMPLATES_DIR = ROLE_DIR / "templates"
PROXY_TEMPLATES_DIR = PROXY_ROLE_DIR / "templates"


def _proxy_template_ctx(defaults: dict[str, object]) -> dict[str, object]:
    return {
        "mcp_auth_proxy_service": {
            "prefix": "mail_mcp",
            "vhost_name": "mail-mcp",
            "env_path": "/etc/mcp-auth-proxy/mcp-auth-proxy.env",
            "secrets_path": "/etc/mcp-auth-proxy/secrets.env",
            "service_name": "mcp-auth-proxy.service",
        },
        "mcp_auth_proxy_domain": defaults["mail_mcp_domain"],
        "mcp_auth_proxy_http_host": defaults["mail_mcp_http_host"],
        "mcp_auth_proxy_http_port": defaults["mail_mcp_http_port"],
        "mcp_auth_proxy_host": defaults["mail_mcp_auth_proxy_host"],
        "mcp_auth_proxy_port": defaults["mail_mcp_auth_proxy_port"],
        "mcp_auth_proxy_data_path": defaults["mail_mcp_auth_proxy_data_path"],
        "mcp_auth_proxy_refresh_grace_period": defaults[
            "mail_mcp_auth_proxy_refresh_grace_period"
        ],
        "mcp_auth_proxy_trusted_proxies": defaults[
            "mail_mcp_auth_proxy_trusted_proxies"
        ],
    }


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
        proxy_jinja = make_jinja_env(PROXY_TEMPLATES_DIR)

        mail_env = env.get_template("mail-mcp.env.j2").render(ctx)
        self.assertIn("MAIL_MCP_TRANSPORT=http", mail_env)
        self.assertIn("MAIL_MCP_HTTP_HOST=127.0.0.1", mail_env)
        self.assertIn("MAIL_MCP_HTTP_PORT=8001", mail_env)
        self.assertIn("MAIL_MCP_HTTP_PATH=/mcp", mail_env)
        self.assertIn("MAIL_UPDATE_CHECK=false", mail_env)
        self.assertNotIn("REFRESH_TOKEN", mail_env)
        self.assertNotIn("CLIENT_SECRET", mail_env)

        proxy_env = proxy_jinja.get_template("mcp-auth-proxy.env.j2").render(
            _proxy_template_ctx(ctx)
        )
        self.assertIn("DATA_PATH=/var/lib/mcp-auth-proxy", proxy_env)
        self.assertIn("EXTERNAL_URL=https://mail.example.com", proxy_env)
        self.assertIn("LISTEN=127.0.0.1:8002", proxy_env)
        # Critical v2.11.5 contract: NO /mcp suffix on target URL.
        self.assertIn(
            "MCP_AUTH_PROXY_TARGET=http://127.0.0.1:8001\n", proxy_env
        )
        self.assertNotIn(
            "MCP_AUTH_PROXY_TARGET=http://127.0.0.1:8001/mcp", proxy_env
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
        proxy_jinja = make_jinja_env(PROXY_TEMPLATES_DIR)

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

            proxy_env = proxy_jinja.get_template(
                "mcp-auth-proxy.env.j2"
            ).render(_proxy_template_ctx(ctx))
            self.assertIn(f"LISTEN=[{v6_host}]:8002\n", proxy_env)
            self.assertIn(
                f"MCP_AUTH_PROXY_TARGET=http://[{v6_host}]:8001\n",
                proxy_env,
            )

    def test_configure_contract_and_host_managed_secrets(self) -> None:
        tasks = load_yaml(ROLE_DIR / "tasks" / "configure.yml")
        assert isinstance(tasks, list)
        proxy_apply_tasks = load_yaml(PROXY_ROLE_DIR / "tasks" / "apply.yml")
        assert isinstance(proxy_apply_tasks, list)

        for task in [*tasks, *proxy_apply_tasks]:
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
                {"name": "mcp_auth_proxy", "tasks_from": "service.yml"},
                {"name": "mcp_auth_proxy", "tasks_from": "service.yml"},
            ],
        )
        preflight_idx, preflight_include = includes[0]
        self.assertIs(
            preflight_include["vars"].get("mcp_auth_proxy_validate_only"),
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

        _, apply_include = includes[1]
        apply_vars = apply_include["vars"]
        self.assertNotIn("mcp_auth_proxy_validate_only", apply_vars)
        self.assertIs(apply_vars.get("mcp_auth_proxy_skip_validation"), True)
        self.assertEqual(
            preflight_include["vars"]["mcp_auth_proxy_service"],
            apply_vars["mcp_auth_proxy_service"],
        )
        proxy_service = apply_vars["mcp_auth_proxy_service"]
        self.assertEqual(proxy_service["prefix"], "mail_mcp")
        self.assertEqual(proxy_service["vhost_name"], "mail-mcp")
        self.assertEqual(
            proxy_service["env_path"],
            "/etc/mcp-auth-proxy/mcp-auth-proxy.env",
        )
        self.assertEqual(
            proxy_service["secrets_path"], "/etc/mcp-auth-proxy/secrets.env"
        )
        self.assertEqual(
            proxy_service["service_name"], "mcp-auth-proxy.service"
        )

        configure_text = (ROLE_DIR / "tasks" / "configure.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("&mail_mcp_auth_proxy", configure_text)
        self.assertIn("*mail_mcp_auth_proxy", configure_text)

        dir_task = find_task_by_dest(
            tasks, "/etc/mail-mcp", module="ansible.builtin.file"
        )
        dir_cfg = dir_task["ansible.builtin.file"]
        assert isinstance(dir_cfg, dict)
        assert_owner_group_mode(self, dir_cfg, mode="0700")

        svcs = {
            t["ansible.builtin.systemd_service"]["name"]: t[
                "ansible.builtin.systemd_service"
            ]
            for t in tasks
            if isinstance(t, dict)
            and "ansible.builtin.systemd_service" in t
        }
        self.assertIn("_mail_mcp_config_ready", str(svcs["mail-mcp.service"]))

        proxy_nginx_includes = [
            t["ansible.builtin.include_role"]
            for t in proxy_apply_tasks
            if isinstance(t, dict) and "ansible.builtin.include_role" in t
        ]
        self.assertEqual(
            proxy_nginx_includes,
            [
                {"name": "nginx", "tasks_from": "base.yml"},
                {"name": "nginx", "tasks_from": "service_vhost.yml"},
            ],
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
                "bad_http_path_rejected",
                {"mail_mcp_http_path": "mcp"},
                expect_pass=False,
                expected_errors=("Invalid mail_mcp_http_path",),
            ),
            *make_mcp_auth_proxy_probe_cases("mail_mcp", http_port=8001),
            *make_nginx_preflight_probe_cases("mail_mcp"),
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
        proxy_service_tasks = load_yaml(
            PROXY_ROLE_DIR / "tasks" / "service.yml"
        )
        assert isinstance(proxy_service_tasks, list)
        proxy_include_task = next(
            t
            for t in proxy_service_tasks
            if isinstance(t, dict) and "ansible.builtin.include_tasks" in t
        )
        proxy_service_vars = proxy_include_task["vars"]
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
                    "mcp_auth_proxy_service": preflight_task["vars"][
                        "mcp_auth_proxy_service"
                    ],
                    "_mcp_p": proxy_service_vars["_mcp_p"],
                    "nginx_service_vhost": proxy_service_vars[
                        "_mcp_nginx_service_vhost"
                    ],
                    "nginx_vhost": vhost_expr,
                },
                "ansible.builtin.assert": {
                    "that": [
                        "(hostvars[inventory_hostname].keys() "
                        "| select('match', '^_(nginx|mcp_auth_proxy)_') "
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
