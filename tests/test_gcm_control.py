#!/usr/bin/env python3
"""Unit and offline integration tests for roles/gcm_control."""

from __future__ import annotations

import unittest
from pathlib import Path

from tests.ansible_test_helpers import (
    assert_disabled_role_skips,
    load_yaml,
    make_jinja_env,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
ROLE_DIR = REPO_ROOT / "roles" / "gcm_control"
DEFAULTS_PATH = ROLE_DIR / "defaults" / "main.yml"
TEMPLATES_DIR = ROLE_DIR / "templates"

EXPECTED_DNS_UPSTREAMS = [
    "162.159.36.5@853#uzy7bzhftf.cloudflare-gateway.com",
    "162.159.36.20@853#uzy7bzhftf.cloudflare-gateway.com",
    "2606:4700:54::a29f:2407@853#uzy7bzhftf.cloudflare-gateway.com",
    "2606:4700:5c::a29f:2e07@853#uzy7bzhftf.cloudflare-gateway.com",
]


class TestGcmControlRole(unittest.TestCase):
    """Tests for opt-in gcm_control role defaults, templates, and tasks."""

    def test_disabled_by_default_skips_configure(self) -> None:
        defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        self.assertIs(defaults["gcm_control_enabled"], False)
        self.assertEqual(defaults["gcm_dns_domain"], "gcm.internal")
        self.assertEqual(defaults["gcm_dns_upstreams"], EXPECTED_DNS_UPSTREAMS)
        self.assertEqual(defaults["gcm_p2p_port"], 0)
        self.assertIs(defaults["gcm_control_allow_edge_only"], False)
        assert_disabled_role_skips(self, ROLE_DIR)

    def test_config_env_template_non_secret(self) -> None:
        defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        env = make_jinja_env(TEMPLATES_DIR)
        rendered = env.get_template("config.env.j2").render(defaults)
        self.assertIn("DNS_DOMAIN=gcm.internal", rendered)
        self.assertIn(
            f"DNS_UPSTREAMS={','.join(EXPECTED_DNS_UPSTREAMS)}", rendered
        )
        self.assertIn("P2P_PORT=0", rendered)
        self.assertNotIn("BOOTSTRAP_SECRET", rendered)
        self.assertNotIn("CONTROL_SECRET", rendered)

    def test_configure_contract_and_host_managed_secrets(self) -> None:
        tasks = load_yaml(ROLE_DIR / "tasks" / "configure.yml")
        assert isinstance(tasks, list)

        # Secrets must only be stat'd, never written or templated.
        for task in tasks:
            if not isinstance(task, dict):
                continue
            for mod in ("ansible.builtin.copy", "ansible.builtin.template"):
                cfg = task.get(mod)
                if isinstance(cfg, dict):
                    dest = str(cfg.get("dest", ""))
                    self.assertNotIn("bootstrap.secret", dest)
                    self.assertNotIn("control.secret", dest)

        tmpl = next(
            t["ansible.builtin.template"]
            for t in tasks
            if isinstance(t, dict)
            and t.get("name") == "Render /etc/gcm-control/config.env"
        )
        self.assertEqual(tmpl["owner"], "root")
        self.assertEqual(tmpl["group"], "root")
        self.assertEqual(tmpl["mode"], "0600")

        user_task = next(
            t
            for t in tasks
            if isinstance(t, dict) and "ansible.builtin.user" in t
        )
        self.assertEqual(user_task["ansible.builtin.user"]["name"], "nginx")
        self.assertEqual(
            user_task["ansible.builtin.user"]["groups"], "gcm-control"
        )
        self.assertIs(user_task["ansible.builtin.user"]["append"], True)
        self.assertEqual(user_task.get("notify"), "Restart nginx")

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
        self.assertEqual(vhost_vars["nginx_vhost_name"], "gcm-control")
        self.assertEqual(
            vhost_vars["nginx_upstream"],
            "http://unix:{{ gcm_control_socket_path }}",
        )
        self.assertEqual(vhost_vars["nginx_location_path"], "/v1/")
        self.assertEqual(
            vhost_vars["nginx_client_max_body_size"],
            "{{ gcm_control_client_max_body_size }}",
        )
        self.assertIs(vhost_vars["nginx_proxy_buffering"], False)
        self.assertEqual(
            vhost_vars["nginx_allow_edge_only"],
            "{{ gcm_control_allow_edge_only }}",
        )

        start_task = next(
            t["ansible.builtin.systemd_service"]
            for t in tasks
            if isinstance(t, dict)
            and "ansible.builtin.systemd_service" in t
        )
        self.assertEqual(start_task["name"], "gcm-control.service")
        self.assertIn("_gcm_secrets_ready", str(start_task["state"]))


if __name__ == "__main__":
    unittest.main()
