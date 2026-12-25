#!/usr/bin/env python3
"""Unit and offline integration tests for roles/gcm_control."""

from __future__ import annotations

import unittest
from pathlib import Path

from tests.ansible_test_helpers import (
    ProbeCase,
    assert_disabled_role_skips,
    extract_strings,
    load_yaml,
    make_jinja_env,
    run_assertion_probe_batch,
    walk_tasks,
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
        for shared_key in (
            "gcm_control_certbot_enabled",
            "gcm_control_certbot_email",
            "gcm_control_certbot_webroot",
            "gcm_control_allow_edge_only",
            "gcm_control_trusted_proxies",
            "gcm_control_real_ip_header",
        ):
            self.assertNotIn(shared_key, defaults)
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
                    "ansible.builtin.user",
                    "ansible.builtin.systemd_service",
                )
            )
        )
        self.assertLess(preflight_idx, first_mutating_idx)
        _, base_include = includes[1]
        self.assertNotIn("vars", base_include)
        vhost_idx, vhost_include = includes[2]
        vhost_vars = vhost_include["vars"]
        self.assertNotIn("nginx_service_validate_only", vhost_vars)
        self.assertIs(vhost_vars.get("nginx_skip_validation"), True)
        self.assertEqual(
            preflight_include["vars"]["nginx_service_vhost"],
            vhost_vars["nginx_service_vhost"],
        )
        service_vhost = vhost_vars["nginx_service_vhost"]
        self.assertEqual(service_vhost["prefix"], "gcm_control")
        self.assertEqual(service_vhost["vhost_name"], "gcm-control")
        self.assertEqual(
            service_vhost["upstream"],
            "http://unix:{{ gcm_control_socket_path }}",
        )
        self.assertEqual(service_vhost["location_path"], "/v1/")
        self.assertIs(service_vhost["proxy_buffering"], False)
        self.assertIn(
            "_nginx_gcm_group", str(vhost_vars["nginx_service_restart_needed"])
        )
        configure_text = (ROLE_DIR / "tasks" / "configure.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("&gcm_control_nginx_vhost", configure_text)
        self.assertIn("*gcm_control_nginx_vhost", configure_text)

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
        preflight_tasks = [tasks[0], tasks[1]]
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
                expected_errors=("Invalid gcm_control_certbot_email",),
            ),
            ProbeCase(
                "bad_certbot_webroot_rejected_before_mutation",
                {"gcm_control_certbot_webroot": "/var/lib/../etc"},
                expect_pass=False,
                expected_errors=("Invalid gcm_control_certbot_webroot",),
            ),
            ProbeCase(
                "bad_client_max_body_size_rejected_before_mutation",
                {"gcm_control_client_max_body_size": "64kb"},
                expect_pass=False,
                expected_errors=("Invalid gcm_control_client_max_body_size",),
            ),
            ProbeCase(
                "bad_trusted_proxies_rejected_before_mutation",
                {"gcm_control_trusted_proxies": ["999.999.999.999/999"]},
                expect_pass=False,
                expected_errors=("Invalid gcm_control_trusted_proxies",),
            ),
            ProbeCase(
                "bad_real_ip_header_rejected_before_mutation",
                {"gcm_control_real_ip_header": "Bad Header"},
                expect_pass=False,
                expected_errors=("Invalid gcm_control_real_ip_header",),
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
                "mapping_upstreams_rejected",
                {"gcm_dns_upstreams": {"a": "1.1.1.1@853#a.com"}},
                expect_pass=False,
                expected_errors=("Invalid gcm_dns_upstreams",),
            ),
            ProbeCase(
                "malformed_ipv6_upstream_rejected",
                {"gcm_dns_upstreams": ["[[[:::@853#dns.example"]},
                expect_pass=False,
                expected_errors=("Invalid gcm_dns_upstreams",),
            ),
            ProbeCase(
                "bool_true_p2p_port_rejected",
                {"gcm_p2p_port": True},
                expect_pass=False,
                expected_errors=("Invalid gcm_p2p_port",),
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=preflight_tasks,
            base_vars=base_vars,
            cases=cases,
        )

    def test_roles_forbid_reload_systemd_manager_handler(self) -> None:
        for role_name in ("gcm_control", "mail_mcp", "nginx"):
            role_dir = REPO_ROOT / "roles" / role_name
            handlers = load_yaml(role_dir / "handlers" / "main.yml")
            assert isinstance(handlers, list)
            triggers: set[str] = set()
            for handler, _ in walk_tasks(handlers):
                name = handler.get("name")
                if isinstance(name, str) and name:
                    triggers.add(name)
                triggers.update(extract_strings(handler.get("listen")))
            self.assertNotIn("Reload systemd manager", triggers)

            notified: set[str] = set()
            for task_file in sorted((role_dir / "tasks").glob("*.yml")):
                for task, _ in walk_tasks(load_yaml(task_file)):
                    notified.update(extract_strings(task.get("notify")))
            self.assertNotIn("Reload systemd manager", notified)


if __name__ == "__main__":
    unittest.main()
