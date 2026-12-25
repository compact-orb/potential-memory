#!/usr/bin/env python3
"""Unit and offline integration tests for roles/gcm_control and nginx unix."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import jinja2
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
ROLE_DIR = REPO_ROOT / "roles" / "gcm_control"
NGINX_ROLE_DIR = REPO_ROOT / "roles" / "nginx"
DEFAULTS_PATH = ROLE_DIR / "defaults" / "main.yml"
NGINX_DEFAULTS_PATH = NGINX_ROLE_DIR / "defaults" / "main.yml"
TEMPLATES_DIR = ROLE_DIR / "templates"
NGINX_TEMPLATES_DIR = NGINX_ROLE_DIR / "templates"

EXPECTED_DNS_UPSTREAMS = [
    "162.159.36.5@853#uzy7bzhftf.cloudflare-gateway.com",
    "162.159.36.20@853#uzy7bzhftf.cloudflare-gateway.com",
    "2606:4700:54::a29f:2407@853#uzy7bzhftf.cloudflare-gateway.com",
    "2606:4700:5c::a29f:2e07@853#uzy7bzhftf.cloudflare-gateway.com",
]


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
    env.filters["unique"] = lambda seq: list(dict.fromkeys(seq))
    return env


class TestGcmControlRole(unittest.TestCase):
    """Tests for opt-in gcm_control role and NGINX unix/location support."""

    def test_disabled_by_default_skips_configure(self) -> None:
        self.assertIsNotNone(shutil.which("ansible-playbook"))
        defaults = _load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        self.assertIs(defaults["gcm_control_enabled"], False)
        self.assertEqual(defaults["gcm_dns_domain"], "gcm.internal")
        self.assertEqual(defaults["gcm_dns_upstreams"], EXPECTED_DNS_UPSTREAMS)
        self.assertEqual(defaults["gcm_p2p_port"], 0)
        self.assertIs(defaults["gcm_control_allow_edge_only"], False)

        with tempfile.TemporaryDirectory() as tmp_str:
            pb = Path(tmp_str) / "probe.yml"
            pb.write_text(
                yaml.safe_dump(
                    [
                        {
                            "name": "Probe disabled gcm_control role",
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

    def test_config_env_template_non_secret(self) -> None:
        defaults = _load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        env = _make_jinja_env(TEMPLATES_DIR)
        rendered = env.get_template("config.env.j2").render(defaults)
        self.assertIn("DNS_DOMAIN=gcm.internal", rendered)
        self.assertIn(
            f"DNS_UPSTREAMS={','.join(EXPECTED_DNS_UPSTREAMS)}", rendered
        )
        self.assertIn("P2P_PORT=0", rendered)
        self.assertNotIn("BOOTSTRAP_SECRET", rendered)
        self.assertNotIn("CONTROL_SECRET", rendered)

    def test_configure_contract_and_host_managed_secrets(self) -> None:
        tasks = _load_yaml(ROLE_DIR / "tasks" / "configure.yml")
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

    def test_nginx_unix_upstream_and_location_path_rendering(self) -> None:
        env = _make_jinja_env(NGINX_TEMPLATES_DIR)
        base_ctx = _load_yaml(NGINX_DEFAULTS_PATH)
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
        vhost_tasks = _load_yaml(NGINX_ROLE_DIR / "tasks" / "vhost.yml")
        assert isinstance(vhost_tasks, list)
        assert_task = vhost_tasks[0]
        base_vars = {
            "nginx_vhost_name": "gcm-control",
            "nginx_cert_domain": "origin.example.com",
            "nginx_server_names": ["origin.example.com"],
            "nginx_certbot_webroot": "/var/lib/certbot/webroot",
            "nginx_client_max_body_size": "64k",
            "nginx_trusted_proxies": [],
            "nginx_real_ip_header": "X-Forwarded-For",
            "nginx_proxy_read_timeout": "",
            "nginx_extra_location_config": [],
            "nginx_upstream": "http://unix:/run/gcm-control/control.sock",
            "nginx_upstream_keepalive": 16,
            "nginx_subpath": "",
            "nginx_location_path": "/v1/",
            "nginx_certbot_enabled": False,
            "nginx_certbot_email": "",
        }
        with tempfile.TemporaryDirectory() as tmp_str:
            pb = Path(tmp_str) / "probe.yml"

            def _run(overrides: dict[str, object]) -> int:
                vars_map = dict(base_vars)
                vars_map.update(overrides)
                pb.write_text(
                    yaml.safe_dump(
                        [
                            {
                                "name": "Probe nginx unix assertions",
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
                res = subprocess.run(
                    ["ansible-playbook", "--inventory=localhost,", str(pb)],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                return res.returncode

            self.assertEqual(_run({}), 0)
            self.assertEqual(_run({"nginx_location_path": "/api/v1/"}), 0)
            self.assertNotEqual(
                _run({"nginx_upstream": "http://unix:/run/../bad.sock"}), 0
            )
            self.assertNotEqual(
                _run({"nginx_upstream": "http://unix:relative.sock"}), 0
            )
            self.assertNotEqual(
                _run({"nginx_upstream": "http://unix:/run/dir/"}), 0
            )
            self.assertNotEqual(_run({"nginx_location_path": "/"}), 0)
            self.assertNotEqual(_run({"nginx_location_path": "/v1"}), 0)
            self.assertNotEqual(_run({"nginx_location_path": "v1/"}), 0)
            self.assertNotEqual(
                _run({"nginx_location_path": "/v1/../v2/"}), 0
            )
            self.assertNotEqual(
                _run({"nginx_location_path": "/v1//"}), 0
            )
            self.assertNotEqual(
                _run({"nginx_subpath": "/sub", "nginx_location_path": "/v1/"}),
                0,
            )


if __name__ == "__main__":
    unittest.main()
