#!/usr/bin/env python3
"""Unit and offline integration tests for roles/gcm_control."""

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
ROLE_DIR = REPO_ROOT / "roles" / "gcm_control"
NGINX_ROLE_DIR = REPO_ROOT / "roles" / "nginx"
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
        self.assertEqual(user_task.get("register"), "_nginx_gcm_group")
        self.assertNotIn("notify", user_task)

        includes = [
            (i, t)
            for i, t in enumerate(tasks)
            if isinstance(t, dict) and "ansible.builtin.include_role" in t
        ]
        self.assertEqual(
            [t["ansible.builtin.include_role"] for _, t in includes],
            [
                {"name": "nginx", "tasks_from": "base.yml"},
                {"name": "nginx", "tasks_from": "vhost.yml"},
            ],
        )
        vhost_idx, vhost_include = includes[1]
        vhost_vars = vhost_include["vars"]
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
        self.assertIn(
            "_nginx_gcm_group", str(vhost_vars["nginx_restart_needed"])
        )

        restart_idx, restart_task = next(
            (i, t)
            for i, t in enumerate(tasks)
            if isinstance(t, dict) and t.get("notify") == "Restart nginx"
        )
        self.assertGreater(restart_idx, vhost_idx)
        self.assertIs(restart_task.get("changed_when"), True)
        restart_when = str(restart_task.get("when", ""))
        self.assertIn("systemd_is_booted", restart_when)
        self.assertIn("_nginx_gcm_group", restart_when)
        self.assertIn("nginx_vhost_restarted", restart_when)
        self.assertNotIn("_acme_nginx_start", restart_when)
        self.assertNotIn("_acme_nginx_group_restart", restart_when)

        start_task = next(
            t["ansible.builtin.systemd_service"]
            for t in tasks
            if isinstance(t, dict)
            and "ansible.builtin.systemd_service" in t
        )
        self.assertEqual(start_task["name"], "gcm-control.service")
        self.assertIn("_gcm_secrets_ready", str(start_task["state"]))

    def test_configure_assertions(self) -> None:
        tasks = load_yaml(ROLE_DIR / "tasks" / "configure.yml")
        assert isinstance(tasks, list)
        assert_task = tasks[0]
        raw_defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(raw_defaults, dict)
        base_vars = dict(raw_defaults)
        base_vars.update(
            {
                "gcm_control_domain": "https://gcm.example.com",
                "gcm_control_origin_domain": "origin.example.com",
                "gcm_control_certbot_enabled": False,
            }
        )
        cases = (
            ProbeCase("valid_defaults", {}, expect_pass=True),
            ProbeCase(
                "valid_certbot_and_string_port",
                {
                    "gcm_control_certbot_enabled": True,
                    "gcm_control_certbot_email": "ops@example.com",
                    "gcm_dns_domain": "internal",
                    "gcm_p2p_port": "41234",
                },
                expect_pass=True,
            ),
            ProbeCase(
                "valid_local_prefix_and_ipv6_upstreams",
                {
                    "gcm_dns_domain": "local.internal",
                    "gcm_dns_upstreams": [
                        "1.1.1.1@1#a.example.com",
                        "2606:4700:54::a29f:2407@65535#b.example.com",
                        "[2606:4700:54::a29f:2407]@853#c.example.com",
                    ],
                    "gcm_p2p_port": 65535,
                },
                expect_pass=True,
            ),
            ProbeCase(
                "valid_max_length_domain_and_zero_port",
                {
                    "gcm_dns_domain": ("a" * 63 + ".") * 3 + "a" * 61,
                    "gcm_p2p_port": "0",
                },
                expect_pass=True,
            ),
            ProbeCase(
                "http_domain_rejected",
                {"gcm_control_domain": "http://gcm.example.com"},
                expect_pass=False,
                expected_errors=("Invalid gcm_control_domain",),
            ),
            ProbeCase(
                "leading_dash_origin_rejected",
                {"gcm_control_origin_domain": "-bad.example.com"},
                expect_pass=False,
                expected_errors=("Invalid gcm_control_origin_domain",),
            ),
            ProbeCase(
                "empty_certbot_email_rejected",
                {
                    "gcm_control_certbot_enabled": True,
                    "gcm_control_certbot_email": "",
                },
                expect_pass=False,
                expected_errors=(
                    "Invalid gcm_control_certbot_email: required when "
                    "gcm_control_certbot_enabled is true, must contain no "
                    "whitespace, and must not start with '-'.",
                ),
            ),
            ProbeCase(
                "leading_dash_certbot_email_rejected",
                {
                    "gcm_control_certbot_enabled": True,
                    "gcm_control_certbot_email": "-bad@example.com",
                },
                expect_pass=False,
                expected_errors=("must not start with '-'",),
            ),
            ProbeCase(
                "whitespace_certbot_email_rejected",
                {
                    "gcm_control_certbot_enabled": True,
                    "gcm_control_certbot_email": "a b@example.com",
                },
                expect_pass=False,
                expected_errors=("must contain no whitespace",),
            ),
            ProbeCase(
                "socket_traversal_rejected",
                {"gcm_control_socket_path": "/run/../bad.sock"},
                expect_pass=False,
                expected_errors=("Invalid gcm_control_socket_path",),
            ),
            ProbeCase(
                "uppercase_dns_domain_rejected",
                {"gcm_dns_domain": "GCM.internal"},
                expect_pass=False,
                expected_errors=("Invalid gcm_dns_domain",),
            ),
            ProbeCase(
                "dot_local_dns_domain_rejected",
                {"gcm_dns_domain": "gcm.local"},
                expect_pass=False,
                expected_errors=("Invalid gcm_dns_domain",),
            ),
            ProbeCase(
                "bare_local_dns_domain_rejected",
                {"gcm_dns_domain": "local"},
                expect_pass=False,
                expected_errors=("Invalid gcm_dns_domain",),
            ),
            ProbeCase(
                "long_label_dns_domain_rejected",
                {"gcm_dns_domain": "a" * 64 + ".internal"},
                expect_pass=False,
                expected_errors=("Invalid gcm_dns_domain",),
            ),
            ProbeCase(
                "overlong_dns_domain_rejected",
                {"gcm_dns_domain": ("a" * 63 + ".") * 3 + "a" * 62},
                expect_pass=False,
                expected_errors=("Invalid gcm_dns_domain",),
            ),
            ProbeCase(
                "mapping_upstreams_rejected",
                {"gcm_dns_upstreams": {"a": "1.1.1.1@853#a.com"}},
                expect_pass=False,
                expected_errors=("Invalid gcm_dns_upstreams",),
            ),
            ProbeCase(
                "overlong_upstream_item_rejected",
                {"gcm_dns_upstreams": ["1.1.1.1@853#" + "a" * 250]},
                expect_pass=False,
                expected_errors=("Invalid gcm_dns_upstreams",),
            ),
            ProbeCase(
                "zero_port_upstream_rejected",
                {"gcm_dns_upstreams": ["1.1.1.1@0#a.com"]},
                expect_pass=False,
                expected_errors=("Invalid gcm_dns_upstreams",),
            ),
            ProbeCase(
                "port_overflow_upstream_rejected",
                {"gcm_dns_upstreams": ["1.1.1.1@65536#a.com"]},
                expect_pass=False,
                expected_errors=("Invalid gcm_dns_upstreams",),
            ),
            ProbeCase(
                "missing_sni_upstream_rejected",
                {"gcm_dns_upstreams": ["1.1.1.1@853"]},
                expect_pass=False,
                expected_errors=("Invalid gcm_dns_upstreams",),
            ),
            ProbeCase(
                "non_string_upstream_item_rejected",
                {"gcm_dns_upstreams": [123]},
                expect_pass=False,
                expected_errors=("Invalid gcm_dns_upstreams",),
            ),
            ProbeCase(
                "bool_true_p2p_port_rejected",
                {"gcm_p2p_port": True},
                expect_pass=False,
                expected_errors=("Invalid gcm_p2p_port",),
            ),
            ProbeCase(
                "bool_false_p2p_port_rejected",
                {"gcm_p2p_port": False},
                expect_pass=False,
                expected_errors=("Invalid gcm_p2p_port",),
            ),
            ProbeCase(
                "float_p2p_port_rejected",
                {"gcm_p2p_port": 12.5},
                expect_pass=False,
                expected_errors=("Invalid gcm_p2p_port",),
            ),
            ProbeCase(
                "overflow_p2p_port_rejected",
                {"gcm_p2p_port": 65536},
                expect_pass=False,
                expected_errors=("Invalid gcm_p2p_port",),
            ),
            ProbeCase(
                "non_digit_p2p_port_rejected",
                {"gcm_p2p_port": "41234a"},
                expect_pass=False,
                expected_errors=("Invalid gcm_p2p_port",),
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=[assert_task],
            base_vars=base_vars,
            cases=cases,
        )

    def test_roles_define_only_notified_handlers(self) -> None:
        def _collect_notifies(role_dir: Path) -> set[str]:
            notified: set[str] = set()

            def _walk(items: object) -> None:
                if not isinstance(items, list):
                    return
                for task in items:
                    if not isinstance(task, dict):
                        continue
                    notify = task.get("notify")
                    if isinstance(notify, str):
                        notified.add(notify)
                    elif isinstance(notify, list):
                        notified.update(
                            item for item in notify if isinstance(item, str)
                        )
                    for key in ("block", "rescue", "always"):
                        if key in task:
                            _walk(task[key])

            for task_file in sorted((role_dir / "tasks").glob("*.yml")):
                _walk(load_yaml(task_file))
            return notified

        for role_name in ("gcm_control", "mail_mcp"):
            role_dir = REPO_ROOT / "roles" / role_name
            handlers = load_yaml(role_dir / "handlers" / "main.yml")
            assert isinstance(handlers, list)
            defined = {
                h["name"]
                for h in handlers
                if isinstance(h, dict) and isinstance(h.get("name"), str)
            }
            notified = _collect_notifies(role_dir)
            self.assertNotIn("Reload systemd manager", defined)
            self.assertEqual(
                defined - notified,
                set(),
                msg=f"{role_name} defines unnotified handlers: "
                f"{defined - notified}",
            )

        nginx_handlers = load_yaml(NGINX_ROLE_DIR / "handlers" / "main.yml")
        assert isinstance(nginx_handlers, list)
        nginx_names = {
            h["name"]
            for h in nginx_handlers
            if isinstance(h, dict) and isinstance(h.get("name"), str)
        }
        self.assertNotIn("Reload systemd manager", nginx_names)
        self.assertNotIn(
            "Reload systemd manager", _collect_notifies(NGINX_ROLE_DIR)
        )

if __name__ == "__main__":
    unittest.main()
