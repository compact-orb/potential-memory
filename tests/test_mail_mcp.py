#!/usr/bin/env python3
"""Unit and offline integration tests for roles/mail_mcp."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import jinja2
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
ROLE_DIR = REPO_ROOT / "roles" / "mail_mcp"
DEFAULTS_PATH = ROLE_DIR / "defaults" / "main.yml"
TEMPLATES_DIR = ROLE_DIR / "templates"


def _load_yaml(path: Path) -> object:
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def _make_jinja_env(templates_dir: Path) -> jinja2.Environment:
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(templates_dir)),
        undefined=jinja2.StrictUndefined,
        keep_trailing_newline=True,
    )
    env.filters["bool"] = lambda val: bool(val)
    return env


class TestMailMcpRole(unittest.TestCase):
    """Tests for opt-in mail_mcp + mcp-auth-proxy role."""

    def test_disabled_by_default_skips_configure(self) -> None:
        self.assertIsNotNone(shutil.which("ansible-playbook"))
        defaults = _load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        self.assertIs(defaults["mail_mcp_enabled"], False)
        self.assertEqual(defaults["mail_mcp_http_port"], 8001)
        self.assertEqual(defaults["mail_mcp_auth_proxy_port"], 8002)
        self.assertIs(defaults["mail_mcp_allow_edge_only"], False)
        self.assertEqual(
            defaults["mail_mcp_auth_proxy_trusted_proxies"], ["127.0.0.1/32"]
        )

        with tempfile.TemporaryDirectory() as tmp_str:
            pb = Path(tmp_str) / "probe.yml"
            pb.write_text(
                yaml.safe_dump(
                    [
                        {
                            "name": "Probe disabled mail_mcp role",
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
                ["ansible-playbook", "--inventory=localhost,", str(pb)],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
        self.assertEqual(
            res.returncode, 0, msg=f"stdout={res.stdout}\nstderr={res.stderr}"
        )
        self.assertIn("skipping", res.stdout)
        self.assertIn("failed=0", res.stdout)

    def test_templates_match_unit_contracts_and_no_secrets(self) -> None:
        defaults = _load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        ctx = dict(defaults)
        ctx["mail_mcp_domain"] = "https://mail.example.com"
        env = _make_jinja_env(TEMPLATES_DIR)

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

    def test_configure_contract_and_host_managed_secrets(self) -> None:
        tasks = _load_yaml(ROLE_DIR / "tasks" / "configure.yml")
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
        tasks = _load_yaml(ROLE_DIR / "tasks" / "configure.yml")
        assert isinstance(tasks, list)
        assert_task = tasks[0]
        base_vars = _load_yaml(DEFAULTS_PATH)
        assert isinstance(base_vars, dict)
        base_vars = dict(base_vars)
        base_vars.update(
            {
                "mail_mcp_domain": "https://mail.example.com",
                "mail_mcp_origin_domain": "origin.example.com",
                "mail_mcp_certbot_enabled": False,
            }
        )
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
                                "name": "Probe mail_mcp assertions",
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
            self.assertEqual(
                _run({"mail_mcp_auth_proxy_refresh_grace_period": "0"})
                .returncode,
                0,
            )
            self.assertEqual(
                _run({"mail_mcp_auth_proxy_refresh_grace_period": "2m30s"})
                .returncode,
                0,
            )
            self.assertNotEqual(
                _run({"mail_mcp_domain": "https://mail.example.com/sub"})
                .returncode,
                0,
            )
            self.assertNotEqual(
                _run({"mail_mcp_auth_proxy_port": 8001}).returncode, 0
            )
            self.assertNotEqual(
                _run({"mail_mcp_auth_proxy_refresh_grace_period": "-5s"})
                .returncode,
                0,
            )
            self.assertNotEqual(
                _run({"mail_mcp_auth_proxy_trusted_proxies": ["127.0.0.1"]})
                .returncode,
                0,
            )
            for bad_email in ("", "-bad@example.com", "a b@example.com"):
                res = _run(
                    {
                        "mail_mcp_certbot_enabled": True,
                        "mail_mcp_certbot_email": bad_email,
                    }
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(
                    "Invalid mail_mcp_certbot_email: required when "
                    "mail_mcp_certbot_enabled is true, must contain no "
                    "whitespace, and must not start with '-'.",
                    res.stdout + res.stderr,
                )


if __name__ == "__main__":
    unittest.main()
