#!/usr/bin/env python3
"""Unit and offline integration tests for roles/colab_mcp."""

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
ROLE_DIR = REPO_ROOT / "roles" / "colab_mcp"
PROXY_ROLE_DIR = REPO_ROOT / "roles" / "mcp_auth_proxy"
DEFAULTS_PATH = ROLE_DIR / "defaults" / "main.yml"
TEMPLATES_DIR = ROLE_DIR / "templates"
PROXY_TEMPLATES_DIR = PROXY_ROLE_DIR / "templates"


def _proxy_template_ctx(defaults: dict[str, object]) -> dict[str, object]:
    return {
        "mcp_auth_proxy_service": {
            "prefix": "colab_mcp",
            "vhost_name": "colab-mcp",
            "env_path": "/etc/mcp-auth-proxy/colab-mcp.env",
            "secrets_path": "/etc/mcp-auth-proxy/colab-mcp.secrets.env",
            "service_name": "mcp-auth-proxy@colab-mcp.service",
        },
        "mcp_auth_proxy_domain": defaults["colab_mcp_domain"],
        "mcp_auth_proxy_http_host": defaults["colab_mcp_http_host"],
        "mcp_auth_proxy_http_port": defaults["colab_mcp_http_port"],
        "mcp_auth_proxy_host": defaults["colab_mcp_auth_proxy_host"],
        "mcp_auth_proxy_port": defaults["colab_mcp_auth_proxy_port"],
        "mcp_auth_proxy_data_path": defaults["colab_mcp_auth_proxy_data_path"],
        "mcp_auth_proxy_refresh_grace_period": defaults[
            "colab_mcp_auth_proxy_refresh_grace_period"
        ],
        "mcp_auth_proxy_trusted_proxies": defaults[
            "colab_mcp_auth_proxy_trusted_proxies"
        ],
    }


class TestColabMcpRole(unittest.TestCase):
    """Tests for opt-in colab_mcp + mcp-auth-proxy@colab-mcp role."""

    def test_disabled_by_default_skips_configure(self) -> None:
        defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        self.assertIs(defaults["colab_mcp_enabled"], False)
        self.assertEqual(defaults["colab_mcp_client_max_body_size"], "1M")
        self.assertEqual(defaults["colab_mcp_http_port"], 8003)
        self.assertEqual(defaults["colab_mcp_auth_proxy_port"], 8004)
        self.assertNotIn("colab_mcp_http_path", defaults)
        self.assertEqual(defaults["colab_mcp_proxy_read_timeout"], "720s")
        self.assertNotIn("colab_mcp_proxy_buffering", defaults)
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
        proxy_jinja = make_jinja_env(PROXY_TEMPLATES_DIR)

        broker_env = env.get_template("colab-mcp.env.j2").render(ctx)
        self.assertIn("COLAB_MCP_HOST=127.0.0.1", broker_env)
        self.assertIn("COLAB_MCP_PORT=8003", broker_env)
        self.assertIn("COLAB_MCP_STATE_DIR=/var/lib/colab-mcp", broker_env)
        self.assertNotIn("COLAB_MCP_CREDENTIALS_DIR", broker_env)
        self.assertNotIn("REFRESH_TOKEN", broker_env)
        self.assertNotIn("CLIENT_SECRET", broker_env)
        self.assertNotIn("PRIVATE_KEY", broker_env)

        proxy_env = proxy_jinja.get_template("mcp-auth-proxy.env.j2").render(
            _proxy_template_ctx(ctx)
        )
        self.assertIn("DATA_PATH=/var/lib/mcp-auth-proxy-colab-mcp", proxy_env)
        self.assertIn("EXTERNAL_URL=https://colab.example.com", proxy_env)
        self.assertIn("LISTEN=127.0.0.1:8004", proxy_env)
        # Critical v2.11.5 contract: NO /mcp suffix on target URL.
        self.assertIn(
            "MCP_AUTH_PROXY_TARGET=http://127.0.0.1:8003\n", proxy_env
        )
        self.assertNotIn(
            "MCP_AUTH_PROXY_TARGET=http://127.0.0.1:8003/mcp", proxy_env
        )
        self.assertNotIn("colab_mcp_http_path", proxy_env)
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

            proxy_env = proxy_jinja.get_template(
                "mcp-auth-proxy.env.j2"
            ).render(_proxy_template_ctx(ctx))
            self.assertIn(f"LISTEN=[{v6_host}]:8004\n", proxy_env)
            self.assertIn(
                f"MCP_AUTH_PROXY_TARGET=http://[{v6_host}]:8003\n",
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
        self.assertIs(apply_vars.get("mcp_auth_proxy_skip_validation"), True)
        self.assertEqual(
            preflight_include["vars"]["mcp_auth_proxy_service"],
            apply_vars["mcp_auth_proxy_service"],
        )
        proxy_service = apply_vars["mcp_auth_proxy_service"]
        self.assertEqual(proxy_service["prefix"], "colab_mcp")
        self.assertEqual(proxy_service["vhost_name"], "colab-mcp")
        self.assertEqual(
            proxy_service["env_path"], "/etc/mcp-auth-proxy/colab-mcp.env"
        )
        self.assertEqual(
            proxy_service["secrets_path"],
            "/etc/mcp-auth-proxy/colab-mcp.secrets.env",
        )
        self.assertEqual(
            proxy_service["service_name"], "mcp-auth-proxy@colab-mcp.service"
        )
        for redundant_key in (
            "proxy_buffering",
            "proxy_read_timeout",
            "extra_location_config",
        ):
            self.assertNotIn(redundant_key, proxy_service)

        configure_text = (ROLE_DIR / "tasks" / "configure.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("&colab_mcp_auth_proxy", configure_text)
        self.assertIn("*colab_mcp_auth_proxy", configure_text)
        self.assertNotIn("colab_mcp_http_path", configure_text)
        self.assertNotIn("pm_nginx_proxy_read_timeout", configure_text)
        self.assertNotIn("pm_list_of('string')", configure_text)

        dir_task = find_task_by_dest(
            tasks, "/etc/colab-mcp", module="ansible.builtin.file"
        )
        dir_cfg = dir_task["ansible.builtin.file"]
        assert isinstance(dir_cfg, dict)
        assert_owner_group_mode(self, dir_cfg, mode="0700")
        env_task = find_task_by_dest(
            tasks, "/etc/colab-mcp.env", module="ansible.builtin.template"
        )
        env_cfg = env_task["ansible.builtin.template"]
        assert isinstance(env_cfg, dict)
        assert_owner_group_mode(self, env_cfg, mode="0600")
        stale_env_task = find_task_by_dest(
            tasks,
            "/etc/colab-mcp/colab-mcp.env",
            module="ansible.builtin.file",
        )
        stale_env_cfg = stale_env_task["ansible.builtin.file"]
        assert isinstance(stale_env_cfg, dict)
        self.assertEqual(stale_env_cfg.get("state"), "absent")
        for task in tasks:
            if not isinstance(task, dict):
                continue
            for mod in ("ansible.builtin.copy", "ansible.builtin.template"):
                cfg = task.get(mod)
                if isinstance(cfg, dict):
                    self.assertFalse(
                        str(cfg.get("dest", "")).startswith("/etc/colab-mcp/")
                    )
        proxy_dir_task = find_task_by_dest(
            proxy_apply_tasks,
            "/etc/mcp-auth-proxy",
            module="ansible.builtin.file",
        )
        proxy_dir_cfg = proxy_dir_task["ansible.builtin.file"]
        assert isinstance(proxy_dir_cfg, dict)
        assert_owner_group_mode(self, proxy_dir_cfg, mode="0750")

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
        proxy_svcs = [
            t["ansible.builtin.systemd_service"]
            for t in proxy_apply_tasks
            if isinstance(t, dict)
            and "ansible.builtin.systemd_service" in t
        ]
        self.assertEqual(len(proxy_svcs), 1)
        self.assertIn("_mcp_auth_proxy_secrets_ready", str(proxy_svcs[0]))

    def test_configure_assertions(self) -> None:
        tasks = load_yaml(ROLE_DIR / "tasks" / "configure.yml")
        assert isinstance(tasks, list)
        preflight_tasks = [tasks[0]]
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
                "empty_proxy_read_timeout_accepted",
                {"colab_mcp_proxy_read_timeout": ""},
                expect_pass=True,
            ),
            ProbeCase(
                "bad_proxy_read_timeout_rejected",
                {"colab_mcp_proxy_read_timeout": "not-a-duration"},
                expect_pass=False,
                expected_errors=(
                    "Invalid colab_mcp_proxy_read_timeout",
                    "must be empty or match",
                ),
            ),
            ProbeCase(
                "bad_extra_location_config_rejected",
                {"colab_mcp_extra_location_config": "single-string"},
                expect_pass=False,
                expected_errors=("Invalid colab_mcp_extra_location_config",),
            ),
            ProbeCase(
                "bad_data_path_charset_rejected",
                {"colab_mcp_auth_proxy_data_path": "/var/lib/bad path"},
                expect_pass=False,
                expected_errors=(
                    "Invalid colab_mcp_auth_proxy_data_path",
                    "([A-Za-z0-9._/-]+)",
                ),
            ),
            *make_mcp_auth_proxy_probe_cases("colab_mcp", http_port=8003),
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
        preflight_task = cfg_tasks[0]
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
                        "'client_max_body_size 1M;' in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                        "'proxy_buffering off;' in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                        "'proxy_read_timeout 720s;' in "
                        f"lookup('ansible.builtin.template', {vhost_tmpl!r})",
                        "'proxy_send_timeout 720s;' in "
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

    def test_mcp_auth_proxy_service_contract_guards(self) -> None:
        valid_service: dict[str, object] = {
            "prefix": "colab_mcp",
            "vhost_name": "colab-mcp",
            "env_path": "/etc/mcp-auth-proxy/colab-mcp.env",
            "secrets_path": "/etc/mcp-auth-proxy/colab-mcp.secrets.env",
            "service_name": "mcp-auth-proxy@colab-mcp.service",
        }
        raw_defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(raw_defaults, dict)
        base_vars = dict(raw_defaults)
        base_vars.update(
            {
                "colab_mcp_domain": "https://colab.example.com",
                "colab_mcp_origin_domain": "origin.example.com",
                "colab_mcp_certbot_enabled": False,
                "mcp_auth_proxy_validate_only": True,
            }
        )
        tasks = [
            {
                "name": "Invoke mcp_auth_proxy service.yml",
                "ansible.builtin.include_role": {
                    "name": "mcp_auth_proxy",
                    "tasks_from": "service.yml",
                },
            }
        ]
        missing_secrets = dict(valid_service)
        del missing_secrets["secrets_path"]
        empty_vhost = dict(valid_service)
        empty_vhost["vhost_name"] = "   "
        non_string_prefix = dict(valid_service)
        non_string_prefix["prefix"] = 123
        cases = (
            ProbeCase(
                "missing_service_mapping_rejected",
                {},
                expect_pass=False,
                expected_errors=("Invalid mcp_auth_proxy_service",),
            ),
            ProbeCase(
                "non_mapping_service_rejected",
                {"mcp_auth_proxy_service": "not-a-mapping"},
                expect_pass=False,
                expected_errors=("Invalid mcp_auth_proxy_service",),
            ),
            ProbeCase(
                "missing_required_key_rejected",
                {"mcp_auth_proxy_service": missing_secrets},
                expect_pass=False,
                expected_errors=(
                    "Invalid mcp_auth_proxy_service.secrets_path",
                ),
            ),
            ProbeCase(
                "empty_required_key_rejected",
                {"mcp_auth_proxy_service": empty_vhost},
                expect_pass=False,
                expected_errors=("Invalid mcp_auth_proxy_service.vhost_name",),
            ),
            ProbeCase(
                "non_string_required_key_rejected",
                {"mcp_auth_proxy_service": non_string_prefix},
                expect_pass=False,
                expected_errors=("Invalid mcp_auth_proxy_service.prefix",),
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
