#!/usr/bin/env python3
"""Unit and offline integration tests for roles/laughing_octo_spork."""

from __future__ import annotations

import unittest
from pathlib import Path

from tests.ansible_test_helpers import (
    ProbeCase,
    assert_disabled_role_skips,
    assert_owner_group_mode,
    extract_strings,
    find_task_by_dest,
    find_task_by_name,
    load_yaml,
    make_jinja_env,
    make_mcp_auth_proxy_probe_cases,
    make_nginx_preflight_probe_cases,
    normalize_when,
    parse_unit_sections,
    run_assertion_probe_batch,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
ROLE_DIR = REPO_ROOT / "roles" / "laughing_octo_spork"
PROXY_ROLE_DIR = REPO_ROOT / "roles" / "mcp_auth_proxy"
DEFAULTS_PATH = ROLE_DIR / "defaults" / "main.yml"
TEMPLATES_DIR = ROLE_DIR / "templates"
PROXY_TEMPLATES_DIR = PROXY_ROLE_DIR / "templates"
PREFIX = "laughing_octo_spork"
SLUG = "laughing-octo-spork"


def _proxy_template_ctx(defaults: dict[str, object]) -> dict[str, object]:
    return {
        "mcp_auth_proxy_service": {
            "prefix": PREFIX,
            "vhost_name": SLUG,
            "env_path": f"/etc/mcp-auth-proxy/{SLUG}.env",
            "service_name": f"mcp-auth-proxy@{SLUG}.service",
        },
        "mcp_auth_proxy_domain": defaults[f"{PREFIX}_domain"],
        "mcp_auth_proxy_http_host": defaults[f"{PREFIX}_http_host"],
        "mcp_auth_proxy_http_port": defaults[f"{PREFIX}_http_port"],
        "mcp_auth_proxy_host": defaults[f"{PREFIX}_auth_proxy_host"],
        "mcp_auth_proxy_port": defaults[f"{PREFIX}_auth_proxy_port"],
        "mcp_auth_proxy_data_path": defaults[
            f"{PREFIX}_auth_proxy_data_path"
        ],
        "mcp_auth_proxy_refresh_grace_period": defaults[
            f"{PREFIX}_auth_proxy_refresh_grace_period"
        ],
        "mcp_auth_proxy_trusted_proxies": defaults[
            f"{PREFIX}_auth_proxy_trusted_proxies"
        ],
    }


class TestLaughingOctoSporkRole(unittest.TestCase):
    """Tests for opt-in laughing_octo_spork + mcp-auth-proxy role."""

    def test_disabled_by_default_skips_configure(self) -> None:
        defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        self.assertIs(defaults[f"{PREFIX}_enabled"], False)
        self.assertEqual(defaults[f"{PREFIX}_client_max_body_size"], "1M")
        self.assertEqual(defaults[f"{PREFIX}_http_port"], 8003)
        self.assertEqual(defaults[f"{PREFIX}_auth_proxy_port"], 8004)
        self.assertNotIn(f"{PREFIX}_http_path", defaults)
        self.assertEqual(defaults[f"{PREFIX}_proxy_read_timeout"], "720s")
        self.assertNotIn(f"{PREFIX}_proxy_buffering", defaults)
        self.assertEqual(
            defaults[f"{PREFIX}_extra_location_config"],
            ["proxy_set_header X-Request-ID $request_id;"],
        )
        for shared_key in (
            f"{PREFIX}_certbot_enabled",
            f"{PREFIX}_certbot_email",
            f"{PREFIX}_certbot_webroot",
            f"{PREFIX}_allow_edge_only",
            f"{PREFIX}_trusted_proxies",
            f"{PREFIX}_real_ip_header",
        ):
            self.assertNotIn(shared_key, defaults)
        self.assertEqual(
            defaults[f"{PREFIX}_auth_proxy_trusted_proxies"],
            ["127.0.0.1/32"],
        )
        assert_disabled_role_skips(self, ROLE_DIR)

    def test_templates_match_unit_contracts_and_no_secrets(self) -> None:
        defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        ctx = dict(defaults)
        ctx[f"{PREFIX}_domain"] = "https://colab.example.com"
        env = make_jinja_env(TEMPLATES_DIR)
        proxy_jinja = make_jinja_env(PROXY_TEMPLATES_DIR)

        broker_env = env.get_template(f"{SLUG}.env.j2").render(ctx)
        broker_lines = broker_env.splitlines()
        self.assertIn("LAUGHING_OCTO_SPORK_HOST=127.0.0.1", broker_lines)
        self.assertIn("LAUGHING_OCTO_SPORK_PORT=8003", broker_lines)
        self.assertIn(
            f"LAUGHING_OCTO_SPORK_STATE_DIR=/var/lib/{SLUG}", broker_lines
        )
        self.assertNotIn("LAUGHING_OCTO_SPORK_CREDENTIALS_DIR", broker_env)
        self.assertNotIn("REFRESH_TOKEN", broker_env)
        self.assertNotIn("CLIENT_SECRET", broker_env)
        self.assertNotIn("PRIVATE_KEY", broker_env)

        proxy_env = proxy_jinja.get_template("mcp-auth-proxy.env.j2").render(
            _proxy_template_ctx(ctx)
        )
        self.assertIn(f"DATA_PATH=/var/lib/mcp-auth-proxy-{SLUG}", proxy_env)
        self.assertIn("EXTERNAL_URL=https://colab.example.com", proxy_env)
        self.assertIn("LISTEN=127.0.0.1:8004", proxy_env)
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
        proxy_jinja = make_jinja_env(PROXY_TEMPLATES_DIR)

        for v6_host in ("::1", "2001:db8::1"):
            ctx = dict(defaults)
            ctx.update(
                {
                    f"{PREFIX}_domain": "https://colab.example.com",
                    f"{PREFIX}_http_host": v6_host,
                    f"{PREFIX}_auth_proxy_host": v6_host,
                }
            )
            broker_env = env.get_template(f"{SLUG}.env.j2").render(ctx)
            self.assertIn(f"LAUGHING_OCTO_SPORK_HOST={v6_host}\n", broker_env)
            self.assertNotIn(
                f"LAUGHING_OCTO_SPORK_HOST=[{v6_host}]", broker_env
            )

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
                        "s3.json",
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
        self.assertEqual(proxy_service["prefix"], PREFIX)
        self.assertEqual(proxy_service["vhost_name"], SLUG)
        self.assertEqual(
            proxy_service["env_path"], f"/etc/mcp-auth-proxy/{SLUG}.env"
        )
        self.assertNotIn("secrets_path", proxy_service)
        self.assertEqual(
            proxy_service["service_name"], f"mcp-auth-proxy@{SLUG}.service"
        )

        # Shared secrets contract in roles/mcp_auth_proxy.
        secrets_stat = find_task_by_dest(
            proxy_apply_tasks,
            "/etc/mcp-auth-proxy/secrets.env",
            module="ansible.builtin.stat",
        )
        self.assertIs(secrets_stat.get("check_mode"), False)

        dropin_dir_path = "/etc/systemd/system/mcp-auth-proxy@.service.d"
        dropin_file_path = f"{dropin_dir_path}/10-secrets.conf"
        dropin_dir_task = find_task_by_dest(
            proxy_apply_tasks,
            dropin_dir_path,
            module="ansible.builtin.file",
        )
        dropin_dir_cfg = dropin_dir_task["ansible.builtin.file"]
        assert isinstance(dropin_dir_cfg, dict)
        self.assertEqual(dropin_dir_cfg.get("state"), "directory")
        assert_owner_group_mode(self, dropin_dir_cfg, mode="0755")
        self.assertIn(
            "'@' in mcp_auth_proxy_service.service_name",
            " ".join(normalize_when(dropin_dir_task.get("when"))),
        )

        dropin_task = find_task_by_dest(
            proxy_apply_tasks,
            dropin_file_path,
            module="ansible.builtin.copy",
        )
        dropin_cfg = dropin_task["ansible.builtin.copy"]
        assert isinstance(dropin_cfg, dict)
        self.assertEqual(dropin_cfg.get("src"), "10-secrets.conf")
        assert_owner_group_mode(self, dropin_cfg, mode="0644")
        self.assertEqual(
            extract_strings(dropin_task.get("notify")),
            ["Restart mcp-auth-proxy service"],
        )
        self.assertIn(
            "'@' in mcp_auth_proxy_service.service_name",
            " ".join(normalize_when(dropin_task.get("when"))),
        )
        dropin_reg = dropin_task.get("register")
        self.assertIsInstance(dropin_reg, str)
        assert isinstance(dropin_reg, str)

        reload_task = find_task_by_name(
            proxy_apply_tasks,
            "Reload systemd for mcp-auth-proxy@ drop-in",
        )
        reload_cfg = reload_task["ansible.builtin.systemd_service"]
        assert isinstance(reload_cfg, dict)
        self.assertIs(reload_cfg.get("daemon_reload"), True)
        self.assertNotIn("name", reload_cfg)
        reload_when = normalize_when(reload_task.get("when"))
        self.assertIn("systemd_is_booted", reload_when)
        self.assertIn(f"{dropin_reg}.changed", reload_when)

        flush_idx = next(
            i
            for i, t in enumerate(proxy_apply_tasks)
            if isinstance(t, dict)
            and t.get("ansible.builtin.meta") == "flush_handlers"
        )
        start_idx = next(
            i
            for i, t in enumerate(proxy_apply_tasks)
            if isinstance(t, dict)
            and "ansible.builtin.systemd_service" in t
            and t["ansible.builtin.systemd_service"].get("name")
            == "{{ mcp_auth_proxy_service.service_name }}"
        )
        reload_idx = proxy_apply_tasks.index(reload_task)
        dropin_idx = proxy_apply_tasks.index(dropin_task)
        self.assertLess(dropin_idx, reload_idx)
        self.assertLess(reload_idx, flush_idx)
        self.assertLess(flush_idx, start_idx)

        dropin_path = PROXY_ROLE_DIR / "files" / "10-secrets.conf"
        dropin_text = dropin_path.read_text(encoding="utf-8")
        self.assertNotIn("%i.secrets.env", dropin_text)
        sections = parse_unit_sections(dropin_path)
        self.assertEqual(
            sections["Unit"],
            [
                ("ConditionPathExists", ""),
                ("ConditionPathExists", "/etc/mcp-auth-proxy/%i.env"),
                ("ConditionPathExists", "/etc/mcp-auth-proxy/secrets.env"),
            ],
        )
        self.assertEqual(
            sections["Service"],
            [
                ("EnvironmentFile", ""),
                ("EnvironmentFile", "-/etc/mcp-auth-proxy/%i.env"),
                ("EnvironmentFile", "-/etc/mcp-auth-proxy/secrets.env"),
            ],
        )

        configure_text = (ROLE_DIR / "tasks" / "configure.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(f"&{PREFIX}_auth_proxy", configure_text)
        self.assertIn(f"*{PREFIX}_auth_proxy", configure_text)

        dir_task = find_task_by_dest(
            tasks, f"/etc/{SLUG}", module="ansible.builtin.file"
        )
        dir_cfg = dir_task["ansible.builtin.file"]
        assert isinstance(dir_cfg, dict)
        assert_owner_group_mode(self, dir_cfg, mode="0700")
        env_task = find_task_by_dest(
            tasks, f"/etc/{SLUG}.env", module="ansible.builtin.template"
        )
        env_cfg = env_task["ansible.builtin.template"]
        assert isinstance(env_cfg, dict)
        assert_owner_group_mode(self, env_cfg, mode="0600")
        for task in tasks:
            if not isinstance(task, dict):
                continue
            for mod in ("ansible.builtin.copy", "ansible.builtin.template"):
                cfg = task.get(mod)
                if isinstance(cfg, dict):
                    self.assertFalse(
                        str(cfg.get("dest", "")).startswith(f"/etc/{SLUG}/")
                    )

        stat_tasks = [
            t
            for t in tasks
            if isinstance(t, dict) and "ansible.builtin.stat" in t
        ]
        self.assertEqual(len(stat_tasks), 1)
        adc_stat = stat_tasks[0]["ansible.builtin.stat"]
        assert isinstance(adc_stat, dict)
        self.assertEqual(adc_stat["path"], f"/etc/{SLUG}/colab_adc.json")
        self.assertIs(adc_stat.get("follow"), False)
        self.assertIs(stat_tasks[0].get("check_mode"), False)

        fact_tasks = [
            t
            for t in tasks
            if isinstance(t, dict) and "ansible.builtin.set_fact" in t
        ]
        self.assertEqual(len(fact_tasks), 1)
        ready_expr = str(
            fact_tasks[0]["ansible.builtin.set_fact"][f"_{PREFIX}_adc_ready"]
        )
        self.assertIn("stat.isreg", ready_expr)
        self.assertNotIn("stat.exists", ready_expr)

        svcs = {
            t["ansible.builtin.systemd_service"]["name"]: t[
                "ansible.builtin.systemd_service"
            ]
            for t in tasks
            if isinstance(t, dict)
            and "ansible.builtin.systemd_service" in t
        }
        broker_svc = svcs[f"{SLUG}.service"]
        self.assertIs(broker_svc.get("enabled"), True)
        self.assertIn("systemd_is_booted", str(broker_svc.get("state")))
        self.assertIn(f"_{PREFIX}_adc_ready", str(broker_svc.get("state")))

        handlers = load_yaml(ROLE_DIR / "handlers" / "main.yml")
        assert isinstance(handlers, list)
        self.assertEqual(len(handlers), 1)
        handler = handlers[0]
        assert isinstance(handler, dict)
        self.assertEqual(handler.get("name"), env_task.get("notify"))
        h_svc = handler["ansible.builtin.systemd_service"]
        assert isinstance(h_svc, dict)
        self.assertEqual(h_svc.get("name"), f"{SLUG}.service")
        self.assertEqual(h_svc.get("state"), "restarted")
        h_when = handler.get("when")
        assert isinstance(h_when, list)
        self.assertIn("systemd_is_booted", h_when)
        self.assertIn(
            f"_{PREFIX}_adc_ready | default(false) | bool", h_when
        )

    def test_configure_assertions(self) -> None:
        tasks = load_yaml(ROLE_DIR / "tasks" / "configure.yml")
        assert isinstance(tasks, list)
        preflight_tasks = [tasks[0]]
        raw_defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(raw_defaults, dict)
        base_vars = dict(raw_defaults)
        base_vars.update(
            {
                f"{PREFIX}_domain": "https://colab.example.com",
                f"{PREFIX}_origin_domain": "origin.example.com",
                f"{PREFIX}_certbot_enabled": False,
            }
        )
        cases = (
            ProbeCase("valid_defaults", {}, expect_pass=True),
            ProbeCase(
                "empty_proxy_read_timeout_accepted",
                {f"{PREFIX}_proxy_read_timeout": ""},
                expect_pass=True,
            ),
            ProbeCase(
                "bad_proxy_read_timeout_rejected",
                {f"{PREFIX}_proxy_read_timeout": "not-a-duration"},
                expect_pass=False,
                expected_errors=(
                    f"Invalid {PREFIX}_proxy_read_timeout",
                    "must be empty or match",
                ),
            ),
            ProbeCase(
                "bad_extra_location_config_rejected",
                {f"{PREFIX}_extra_location_config": "single-string"},
                expect_pass=False,
                expected_errors=(f"Invalid {PREFIX}_extra_location_config",),
            ),
            ProbeCase(
                "bad_data_path_charset_rejected",
                {f"{PREFIX}_auth_proxy_data_path": "/var/lib/bad path"},
                expect_pass=False,
                expected_errors=(
                    f"Invalid {PREFIX}_auth_proxy_data_path",
                    "([A-Za-z0-9._/-]+)",
                ),
            ),
            *make_mcp_auth_proxy_probe_cases(PREFIX, http_port=8003),
            *make_nginx_preflight_probe_cases(PREFIX),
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
                f"{PREFIX}_domain": "https://colab.example.com",
                f"{PREFIX}_origin_domain": "origin.example.com",
                f"{PREFIX}_certbot_enabled": False,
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
                    f"{PREFIX}_auth_proxy_host": "127.0.0.1",
                    "expected_upstream_server": "server 127.0.0.1:8004;",
                },
                expect_pass=True,
            ),
            ProbeCase(
                "ipv6_loopback_bracketed",
                {
                    f"{PREFIX}_auth_proxy_host": "::1",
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
            "prefix": PREFIX,
            "vhost_name": SLUG,
            "env_path": f"/etc/mcp-auth-proxy/{SLUG}.env",
            "service_name": f"mcp-auth-proxy@{SLUG}.service",
        }
        raw_defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(raw_defaults, dict)
        base_vars = dict(raw_defaults)
        base_vars.update(
            {
                f"{PREFIX}_domain": "https://colab.example.com",
                f"{PREFIX}_origin_domain": "origin.example.com",
                f"{PREFIX}_certbot_enabled": False,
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
        missing_env_path = dict(valid_service)
        del missing_env_path["env_path"]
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
                {"mcp_auth_proxy_service": missing_env_path},
                expect_pass=False,
                expected_errors=(
                    "Invalid mcp_auth_proxy_service.env_path",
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

    def test_docs_and_role_comments_match_role_contracts(self) -> None:
        readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        service_yml_text = (
            PROXY_ROLE_DIR / "tasks" / "service.yml"
        ).read_text(encoding="utf-8")

        service_names: set[str] = set()
        for role_dir in (ROLE_DIR, REPO_ROOT / "roles" / "mail_mcp"):
            role_tasks = load_yaml(role_dir / "tasks" / "configure.yml")
            assert isinstance(role_tasks, list)
            for task in role_tasks:
                if not isinstance(task, dict):
                    continue
                inc = task.get("ansible.builtin.include_role")
                if not (
                    isinstance(inc, dict)
                    and inc.get("name") == "mcp_auth_proxy"
                ):
                    continue
                task_vars = task.get("vars")
                if not isinstance(task_vars, dict):
                    continue
                svc = task_vars.get("mcp_auth_proxy_service")
                if isinstance(svc, dict) and isinstance(
                    svc.get("service_name"), str
                ):
                    service_names.add(svc["service_name"])

        self.assertEqual(
            service_names,
            {
                "mcp-auth-proxy.service",
                f"mcp-auth-proxy@{SLUG}.service",
            },
        )
        for doc_text in (readme_text, service_yml_text):
            self.assertNotIn("mcp-auth-proxy@mail-mcp.service", doc_text)
            for unit_name in service_names:
                self.assertIn(unit_name, doc_text)

        self.assertNotIn(f"https://<{PREFIX}_domain>", readme_text)
        self.assertNotIn(f"{SLUG}.secrets.env", readme_text)

        section_header = f"### Opt-in `{SLUG}`"
        self.assertIn(section_header, readme_text)
        section = readme_text.split(section_header, 1)[1].split(
            "\n## ", 1
        )[0]
        self.assertIn(f"<{PREFIX}_domain>/mcp", section)

        host_managed_after = section.split("Host-managed files", 1)[1]
        host_managed_block = "\n\n".join(
            host_managed_after.split("\n\n")[:2]
        )

        role_tasks = load_yaml(ROLE_DIR / "tasks" / "configure.yml")
        assert isinstance(role_tasks, list)
        managed_templates: list[tuple[str, str]] = []
        for task in role_tasks:
            if not isinstance(task, dict):
                continue
            tmpl = task.get("ansible.builtin.template")
            if isinstance(tmpl, dict):
                managed_templates.append(
                    (str(tmpl["src"]), str(tmpl["dest"]))
                )
        self.assertTrue(managed_templates)
        for tmpl_src, tmpl_dest in managed_templates:
            self.assertNotIn(tmpl_dest, host_managed_block)
            self.assertIn(tmpl_dest, section)
            self.assertIn(tmpl_src, section)

        self.assertNotIn(
            "Ansible-managed files (`root:root`, `0600`",
            section,
        )
        ansible_managed_after = section.split("Ansible-managed files", 1)[1]
        ansible_managed_block = "\n\n".join(
            ansible_managed_after.split("\n\n")[:2]
        )
        dropin_dest = (
            "/etc/systemd/system/mcp-auth-proxy@.service.d/10-secrets.conf"
        )
        self.assertIn(f"`{dropin_dest}` (`0644`)", ansible_managed_block)

        apply_yml_path = PROXY_ROLE_DIR / "tasks" / "apply.yml"
        apply_yml_text = apply_yml_path.read_text(encoding="utf-8")
        self.assertNotIn(
            "ConditionPathExists= on secrets files;",
            apply_yml_text,
        )
        self.assertIn(
            "ConditionPathExists= on /etc/mcp-auth-proxy/secrets.env;",
            apply_yml_text,
        )


if __name__ == "__main__":
    unittest.main()
