#!/usr/bin/env python3
"""Direct unit tests for filter_plugins/pm_filters.py."""

from __future__ import annotations

import unittest

from filter_plugins import pm_filters as pf


class TestPmFilters(unittest.TestCase):
    """Unit tests for centralized Ansible filter plugin helpers."""

    def test_plugin_exports_expected_jinja_filters(self) -> None:
        exported = pf.FilterModule().filters()
        expected_names = {
            "pm_bracket_ipv6_host",
            "pm_nginx_sync_bunny",
            "pm_parse_nginx_upstream",
        }
        self.assertEqual(set(exported.keys()), expected_names)
        for name, fn in exported.items():
            self.assertTrue(callable(fn), msg=f"{name} must be callable")

    def test_bracket_ipv6_host(self) -> None:
        cases = (
            ("127.0.0.1", "127.0.0.1"),
            ("localhost", "localhost"),
            ("vault-backend.internal", "vault-backend.internal"),
            ("::1", "[::1]"),
            ("::", "[::]"),
            ("2001:db8::", "[2001:db8::]"),
            ("2001:db8::1", "[2001:db8::1]"),
            ("::ffff:127.0.0.1", "[::ffff:127.0.0.1]"),
            ("[::1]", "[::1]"),
            ("[2001:db8::1]", "[2001:db8::1]"),
        )
        for raw, expected in cases:
            with self.subTest(host=raw):
                self.assertEqual(pf.bracket_ipv6_host(raw), expected)

        for bad in (None, 123, ["127.0.0.1"]):
            with self.subTest(bad=bad):
                with self.assertRaises(TypeError):
                    pf.bracket_ipv6_host(bad)

    def test_nginx_sync_bunny(self) -> None:
        cases = (
            (False, False, True, False),
            (False, False, False, False),
            (True, False, False, True),
            (True, False, True, True),
            (False, True, True, True),
            (False, True, False, False),
            (True, True, True, True),
            ("true", "false", "false", True),
            ("false", "yes", "yes", True),
            ("false", "yes", "no", False),
            ("0", "1", "1", True),
            ("0", "1", "0", False),
            ("off", "off", "on", False),
        )
        for cdn, fw, allow, expected in cases:
            with self.subTest(cdn=cdn, fw=fw, allow=allow):
                self.assertIs(pf.nginx_sync_bunny(cdn, fw, allow), expected)

    def test_parse_nginx_upstream_http_and_https(self) -> None:
        parsed_http = pf.parse_nginx_upstream(
            "http://127.0.0.1:8000",
            vhost_name="vaultwarden",
            keepalive=16,
        )
        self.assertEqual(
            parsed_http,
            {
                "is_unix": False,
                "scheme": "http",
                "host": "127.0.0.1",
                "hostport": "127.0.0.1:8000",
                "path": "",
                "server": "127.0.0.1:8000",
                "name": "vaultwarden_backend",
                "base": "http://vaultwarden_backend",
            },
        )

        parsed_no_ka = pf.parse_nginx_upstream(
            "http://127.0.0.1:9000/mcp",
            vhost_name="mail-mcp",
            keepalive=0,
        )
        self.assertEqual(
            parsed_no_ka,
            {
                "is_unix": False,
                "scheme": "http",
                "host": "127.0.0.1",
                "hostport": "127.0.0.1:9000",
                "path": "/mcp",
                "server": "127.0.0.1:9000",
                "name": "mail_mcp_backend",
                "base": "http://127.0.0.1:9000",
            },
        )

        parsed_https = pf.parse_nginx_upstream(
            "https://backend.internal",
            vhost_name="app.prod-1",
            keepalive="16",
        )
        self.assertEqual(
            parsed_https,
            {
                "is_unix": False,
                "scheme": "https",
                "host": "backend.internal",
                "hostport": "backend.internal",
                "path": "",
                "server": "backend.internal:443",
                "name": "app_prod_1_backend",
                "base": "https://app_prod_1_backend",
            },
        )

        parsed_https_port = pf.parse_nginx_upstream(
            "https://backend.internal:8443/api",
            vhost_name="secure-app",
            keepalive=16,
        )
        self.assertEqual(parsed_https_port["server"], "backend.internal:8443")
        self.assertEqual(parsed_https_port["host"], "backend.internal")
        self.assertEqual(parsed_https_port["path"], "/api")

        parsed_v6 = pf.parse_nginx_upstream(
            "https://[2001:db8::1]",
            vhost_name="v6-app",
            keepalive=16,
        )
        self.assertEqual(parsed_v6["host"], "2001:db8::1")
        self.assertEqual(parsed_v6["server"], "[2001:db8::1]:443")
        self.assertEqual(parsed_v6["base"], "https://v6_app_backend")

        parsed_v6_port = pf.parse_nginx_upstream(
            "https://[2001:db8::1]:8443/v1",
            vhost_name="v6-app",
            keepalive=0,
        )
        self.assertEqual(parsed_v6_port["host"], "2001:db8::1")
        self.assertEqual(parsed_v6_port["server"], "[2001:db8::1]:8443")
        self.assertEqual(parsed_v6_port["path"], "/v1")
        self.assertEqual(parsed_v6_port["base"], "https://[2001:db8::1]:8443")

    def test_parse_nginx_upstream_unix_socket(self) -> None:
        parsed_ka = pf.parse_nginx_upstream(
            "http://unix:/run/gcm-control/control.sock",
            vhost_name="gcm-control",
            keepalive=16,
        )
        self.assertEqual(
            parsed_ka,
            {
                "is_unix": True,
                "scheme": "http",
                "host": "",
                "hostport": "unix:/run/gcm-control/control.sock",
                "path": "",
                "server": "unix:/run/gcm-control/control.sock",
                "name": "gcm_control_backend",
                "base": "http://gcm_control_backend",
            },
        )

        parsed_direct = pf.parse_nginx_upstream(
            "http://unix:/run/gcm-control/control.sock",
            vhost_name="gcm-control",
            keepalive=0,
        )
        self.assertEqual(
            parsed_direct["base"],
            "http://unix:/run/gcm-control/control.sock",
        )

    def test_parse_nginx_upstream_rejects_invalid_inputs(self) -> None:
        for bad in (
            None,
            123,
            "",
            "no-scheme",
            "ftp://127.0.0.1:21",
            "http://",
            "http:///only-path",
            "http://[::1",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    pf.parse_nginx_upstream(bad)

        with self.assertRaises(TypeError):
            pf.parse_nginx_upstream("http://127.0.0.1:8000", keepalive=True)
        with self.assertRaises(TypeError):
            pf.parse_nginx_upstream(
                "http://127.0.0.1:8000",
                vhost_name=123,  # type: ignore[arg-type]
            )


if __name__ == "__main__":
    unittest.main()
