#!/usr/bin/env python3
"""Direct unit tests for test_plugins/pm_validators.py."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from plugin_utils import pm_upstream, pm_validation
from test_plugins import pm_validators as pv


class TestPmValidators(unittest.TestCase):
    """Exhaustive unit tests for centralized Ansible test plugin validators."""

    def test_plugin_exports_expected_jinja_tests(self) -> None:
        exported = pv.TestModule().tests()
        expected_names = {
            "pm_hostname",
            "pm_bare_host_or_ip",
            "pm_ip_or_cidr",
            "pm_cidr",
            "pm_port",
            "pm_abs_path",
            "pm_certbot_email",
            "pm_https_url",
            "pm_https_origin_url",
            "pm_nginx_upstream",
            "pm_go_duration",
            "pm_gcm_dns_upstream",
            "pm_gcm_dns_domain",
            "pm_subpath",
            "pm_nginx_location_path",
            "pm_nginx_vhost_name",
            "pm_nginx_client_max_body_size",
            "pm_nginx_real_ip_header",
            "pm_nginx_proxy_read_timeout",
            "pm_nginx_upstream_keepalive",
            "pm_env_map",
            "pm_http_redirect_code",
            "pm_sequence",
            "pm_list_of",
        }
        self.assertEqual(set(exported.keys()), expected_names)
        for name, fn in exported.items():
            self.assertTrue(callable(fn), msg=f"{name} must be callable")

    def test_validators_share_plugin_utils_identity(self) -> None:
        shared_names = (
            "is_ipv4",
            "is_ipv6",
            "is_ip_or_cidr",
            "is_hostname",
            "is_port",
            "is_abs_path",
            "is_certbot_email",
            "is_subpath",
            "is_nginx_location_path",
            "is_nginx_vhost_name",
            "is_nginx_client_max_body_size",
            "is_nginx_real_ip_header",
            "is_nginx_proxy_read_timeout",
            "is_nginx_upstream_keepalive",
            "is_sequence",
        )
        for name in shared_names:
            with self.subTest(validator=name):
                self.assertIs(
                    getattr(pv, name), getattr(pm_validation, name)
                )
        self.assertIs(pm_upstream.is_ipv6, pm_validation.is_ipv6)
        self.assertIs(pm_upstream.is_hostname, pm_validation.is_hostname)
        self.assertIs(pm_upstream.is_port, pm_validation.is_port)
        self.assertIs(pm_upstream.is_abs_path, pm_validation.is_abs_path)
        exported = pv.TestModule().tests()
        self.assertIs(exported["pm_hostname"], pm_validation.is_hostname)
        self.assertIs(exported["pm_port"], pm_validation.is_port)
        self.assertIs(exported["pm_abs_path"], pm_validation.is_abs_path)

    def test_standalone_plugin_loads_without_repo_on_sys_path(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        plugin_path = repo_root / "test_plugins" / "pm_validators.py"
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        script = (
            "import importlib.util, sys\n"
            f"repo_root = {str(repo_root)!r}\n"
            f"plugin_path = {str(plugin_path)!r}\n"
            "assert repo_root not in sys.path, sys.path\n"
            "spec = importlib.util.spec_from_file_location(\n"
            "    'standalone_pm_validators', plugin_path\n"
            ")\n"
            "assert spec is not None and spec.loader is not None\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            "assert sys.path[-1] == repo_root, sys.path\n"
            "tests = mod.TestModule().tests()\n"
            "assert mod.is_hostname('example.com') is True\n"
            "assert tests['pm_nginx_upstream']('http://127.0.0.1:8000')\n"
            "assert not mod.is_nginx_upstream('http://127.0.0.1:000080')\n"
        )
        res = subprocess.run(
            [sys.executable, "-c", script],
            cwd=tempfile.gettempdir(),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            res.returncode,
            0,
            msg=f"stdout={res.stdout}\nstderr={res.stderr}",
        )

    def test_is_hostname(self) -> None:
        valid = (
            "a",
            "localhost",
            "origin.example.com",
            "vault-backend.internal",
            "127.0.0.1",
            "123.example.com",
            ("a" * 63 + ".") * 3 + "a" * 61,
        )
        for val in valid:
            with self.subTest(valid=val):
                self.assertTrue(pv.is_hostname(val))

        invalid: tuple[object, ...] = (
            "",
            None,
            123,
            "-bad.example.com",
            "bad-.example.com",
            "a..b",
            "...",
            "a.-b.com",
            "999.999.999.999",
            "1.2.3",
            "host:8000",
            "bad host",
            "bad\nhost",
            "::1",
            "a" * 64,
            "a" * 64 + ".example.com",
            ("a" * 63 + ".") * 3 + "a" * 62,
        )
        for bad in invalid:
            with self.subTest(invalid=bad):
                self.assertFalse(pv.is_hostname(bad))

    def test_is_bare_host_or_ip(self) -> None:
        valid = (
            "localhost",
            "vault-backend.internal",
            "127.0.0.1",
            "::1",
            "::",
            "2001:db8::",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
        )
        for val in valid:
            with self.subTest(valid=val):
                self.assertTrue(pv.is_bare_host_or_ip(val))

        invalid: tuple[object, ...] = (
            "",
            None,
            127,
            "-bad.host",
            "127.0.0.1\nEVIL=1",
            "127.0.0.1/path",
            "127.0.0.1:8000",
            "localhost:8000",
            "999.999.999.999",
            "...",
            "[::1]",
            "[2001:db8::1]",
            ":::",
            "2001:db8:::1",
            "2001:db8::1::2",
            "2001:db8:g::1",
            "1:2:3:4:5:6:7:8:9",
            "::ffff:999.0.0.1",
            "fe80::1%eth0",
        )
        for bad in invalid:
            with self.subTest(invalid=bad):
                self.assertFalse(pv.is_bare_host_or_ip(bad))

    def test_is_ip_or_cidr_and_strict_cidr(self) -> None:
        valid_ips = ("127.0.0.1", "203.0.113.10", "::1", "2001:db8::1")
        valid_cidrs = (
            "10.0.0.0/8",
            "10.0.0.1/24",
            "127.0.0.1/32",
            "2001:db8::/32",
            "::1/128",
        )
        for val in valid_ips:
            with self.subTest(ip=val):
                self.assertTrue(pv.is_ip_or_cidr(val))
                self.assertFalse(pv.is_cidr(val))
        for val in valid_cidrs:
            with self.subTest(cidr=val):
                self.assertTrue(pv.is_ip_or_cidr(val))
                self.assertTrue(pv.is_cidr(val))

        invalid: tuple[object, ...] = (
            "",
            None,
            12345,
            True,
            "...",
            "999.999.999.999",
            "999.999.999.999/999",
            "10.0.0.0/33",
            ":::::/129",
            "2001:db8::/129",
            "127.0.0.1/255.255.255.0",
            "fe80::1%eth0",
            "fe80::1%eth0/64",
            "203.0.113.10; bad",
            " 127.0.0.1/32",
            "127.0.0.1/-1",
            "/24",
        )
        for bad in invalid:
            with self.subTest(invalid=bad):
                self.assertFalse(pv.is_ip_or_cidr(bad))
                self.assertFalse(pv.is_cidr(bad))

    def test_is_port(self) -> None:
        for val in (1, 80, 8000, 65535, "1", "8000", "65535"):
            with self.subTest(valid=val):
                self.assertTrue(pv.is_port(val))
        self.assertFalse(pv.is_port(0))
        self.assertFalse(pv.is_port("0"))
        self.assertTrue(pv.is_port(0, min_port=0))
        self.assertTrue(pv.is_port("0", min_port=0))
        self.assertTrue(pv.is_port(65535, min_port=0))

        invalid: tuple[object, ...] = (
            True,
            False,
            -1,
            "-1",
            65536,
            "65536",
            8000.5,
            8000.0,
            "8000a",
            " 80",
            "+80",
            "",
            None,
            [80],
            {"port": 80},
        )
        for bad in invalid:
            with self.subTest(invalid=bad):
                self.assertFalse(pv.is_port(bad))
                self.assertFalse(pv.is_port(bad, min_port=0))

    def test_is_abs_path(self) -> None:
        self.assertTrue(pv.is_abs_path("/var/lib/certbot/webroot"))
        self.assertTrue(pv.is_abs_path("/opt/vw-web/dist/"))
        self.assertFalse(
            pv.is_abs_path("/run/gcm-control/", allow_trailing_slash=False)
        )
        self.assertTrue(
            pv.is_abs_path(
                "/run/gcm-control/control.sock", allow_trailing_slash=False
            )
        )

        invalid: tuple[object, ...] = (
            "",
            None,
            123,
            "/",
            "relative/path",
            "/var/lib/../etc",
            "/..",
            "/var/lib/web root",
            "/usr/share/bad;path",
            "/var/lib/webroot\n",
        )
        for val in invalid:
            with self.subTest(invalid=val):
                self.assertFalse(pv.is_abs_path(val))
                self.assertFalse(
                    pv.is_abs_path(val, allow_trailing_slash=False)
                )

    def test_is_certbot_email(self) -> None:
        self.assertTrue(pv.is_certbot_email("ops@example.com"))
        for val in ("", None, 123, "-bad@example.com", "a b@example.com", " "):
            with self.subTest(invalid=val):
                self.assertFalse(pv.is_certbot_email(val))

    def test_is_https_url_and_origin_url(self) -> None:
        for val in (
            "https://vault.example.com",
            "https://vault.example.com/",
            "https://vault.example.com:8443",
        ):
            with self.subTest(origin=val):
                self.assertTrue(pv.is_https_url(val))
                self.assertTrue(pv.is_https_origin_url(val))

        non_origin = (
            "https://vault.example.com:8443/secret",
            "https://mail.example.com/sub",
            "https://mail.example.com?a=1",
            "https://mail.example.com#frag",
        )
        for val in non_origin:
            with self.subTest(non_origin=val):
                self.assertTrue(pv.is_https_url(val))
                self.assertFalse(pv.is_https_origin_url(val))

        invalid: tuple[object, ...] = (
            "",
            None,
            123,
            "http://vault.example.com",
            "https://",
            "https://-bad.example.com",
            "https://vault.example.com:0",
            "https://vault.example.com:65536",
            "https://vault.example.com:",
            "https://user:pass@vault.example.com",
            "https://vault.example.com/a b",
            "https://999.999.999.999",
        )
        for bad in invalid:
            with self.subTest(invalid=bad):
                self.assertFalse(pv.is_https_url(bad))
                self.assertFalse(pv.is_https_origin_url(bad))

    def test_is_nginx_upstream(self) -> None:
        valid = (
            "http://127.0.0.1:8000",
            "http://127.0.0.1:9000/mcp",
            "https://backend.internal",
            "https://backend.internal:8443/api",
            "http://[::1]:8000",
            "http://[::]:8000",
            "http://[2001:db8::]:8000",
            "http://[2001:db8::1]:8000",
            "http://[::ffff:127.0.0.1]:8000/mcp",
            "https://[2001:db8::1]",
            "https://[2001:db8::1]:8443/api",
            "http://unix:/run/gcm-control/control.sock",
        )
        for val in valid:
            with self.subTest(valid=val):
                self.assertTrue(pv.is_nginx_upstream(val))

        invalid: tuple[object, ...] = (
            "",
            None,
            123,
            "no-scheme",
            "ftp://127.0.0.1:21",
            "http://",
            "http://2001:db8::1:8000",
            "http://::1:8000",
            "http://2001:db8::1",
            "https://::1",
            "http://[::1",
            "http://[::1]foo",
            "http://[]",
            "http://[2001:db8:::1]:8000",
            "http://[2001:db8::1::2]:8000",
            "http://[127.0.0.1]:8000",
            "http://[fe80::1%eth0]:8000",
            "http://[::1]:0",
            "http://[::1]:65536",
            "http://127.0.0.1:0",
            "http://127.0.0.1:65536",
            "http://999.999.999.999:8000",
            "http://127.0.0.1:8000/bad;path",
            "http://unix:relative.sock",
            "http://unix:/run/../bad.sock",
            "http://unix:/run/dir/",
        )
        for bad in invalid:
            with self.subTest(invalid=bad):
                self.assertFalse(pv.is_nginx_upstream(bad))

    def test_is_go_duration(self) -> None:
        valid = (
            "0",
            "60s",
            "1m30s",
            "0.5h",
            "100ms",
            "250us",
            "10ns",
            "2h45m10.5s",
        )
        for val in valid:
            with self.subTest(valid=val):
                self.assertTrue(pv.is_go_duration(val))

        invalid: tuple[object, ...] = (
            "",
            None,
            0,
            60,
            True,
            False,
            ["60s"],
            "-5s",
            "60",
            "60d",
            "60s\n",
            " 60s",
            ".5s",
            "1.s",
        )
        for bad in invalid:
            with self.subTest(invalid=bad):
                self.assertFalse(pv.is_go_duration(bad))

    def test_is_gcm_dns_upstream(self) -> None:
        valid = (
            "1.1.1.1@1#a.example.com",
            "162.159.36.5@853#uzy7bzhftf.cloudflare-gateway.com",
            "2606:4700:54::a29f:2407@65535#b.example.com",
            "[2606:4700:54::a29f:2407]@853#c.example.com",
        )
        for val in valid:
            with self.subTest(valid=val):
                self.assertTrue(pv.is_gcm_dns_upstream(val))

        invalid: tuple[object, ...] = (
            "",
            None,
            123,
            "[[[:::@853#dns.example",
            "999.999.999.999@853#dns.example",
            ":::::@853#dns.example",
            "...@853#dns.example",
            "[1.1.1.1]@853#a.com",
            "fe80::1%eth0@853#a.com",
            "1.1.1.1@0#a.com",
            "1.1.1.1@0853#a.com",
            "1.1.1.1@65536#a.com",
            "1.1.1.1@853",
            "1.1.1.1@853#",
            "1.1.1.1@853#-bad.com",
            "1.1.1.1@853#" + "a" * 250,
        )
        for bad in invalid:
            with self.subTest(invalid=bad):
                self.assertFalse(pv.is_gcm_dns_upstream(bad))

    def test_is_sequence_and_is_list_of(self) -> None:
        self.assertTrue(pv.is_sequence([]))
        self.assertTrue(pv.is_sequence(["a"]))
        self.assertFalse(pv.is_sequence([], allow_empty=False))
        for bad in ("string", b"bytes", {"a": 1}, {}, 123, None, True):
            with self.subTest(bad_seq=bad):
                self.assertFalse(pv.is_sequence(bad))
                self.assertFalse(pv.is_list_of(bad, "hostname"))

        self.assertTrue(pv.is_list_of([], "string"))
        self.assertTrue(pv.is_list_of(["proxy_set_header X-Test 1;"], "string"))
        self.assertFalse(pv.is_list_of([], "string", allow_empty=False))
        self.assertFalse(pv.is_list_of([123], "string"))
        self.assertFalse(pv.is_list_of([{"directive": "on;"}], "string"))
        self.assertTrue(
            pv.is_list_of(["origin.example.com"], "hostname", allow_empty=False)
        )
        self.assertFalse(pv.is_list_of([], "hostname", allow_empty=False))
        self.assertFalse(pv.is_list_of([123], "hostname"))
        self.assertTrue(
            pv.is_list_of(["10.0.0.0/8", "192.0.2.1"], "ip_or_cidr")
        )
        self.assertFalse(pv.is_list_of(["999.999.999.999/999"], "ip_or_cidr"))
        self.assertTrue(pv.is_list_of(["127.0.0.1/32"], "cidr"))
        self.assertFalse(pv.is_list_of(["127.0.0.1"], "cidr"))
        self.assertFalse(pv.is_list_of({"127.0.0.1/32": 1}, "cidr"))
        with self.assertRaises(ValueError):
            pv.is_list_of(["a"], "unknown_validator")

    def test_is_gcm_dns_domain(self) -> None:
        valid = (
            "gcm.internal",
            "internal",
            "local.internal",
            "a-1.b-2.example",
            ("a" * 63 + ".") * 3 + "a" * 61,
        )
        for val in valid:
            with self.subTest(valid=val):
                self.assertTrue(pv.is_gcm_dns_domain(val))

        invalid: tuple[object, ...] = (
            "",
            None,
            123,
            "local",
            "gcm.local",
            "GCM.internal",
            "-bad.internal",
            "bad-.internal",
            "a..b",
            "a" * 64,
            "a" * 64 + ".internal",
            ("a" * 63 + ".") * 3 + "a" * 62,
        )
        for bad in invalid:
            with self.subTest(invalid=bad):
                self.assertFalse(pv.is_gcm_dns_domain(bad))

    def test_is_subpath(self) -> None:
        for val in ("/mcp", "/vault", "/a/b-c_1.~2"):
            with self.subTest(valid=val):
                self.assertTrue(pv.is_subpath(val))
                self.assertTrue(pv.is_subpath(val, allow_empty=True))

        self.assertFalse(pv.is_subpath(""))
        self.assertTrue(pv.is_subpath("", allow_empty=True))

        invalid: tuple[object, ...] = (
            None,
            123,
            "/",
            "no-slash",
            "/trailing/",
            "/a//b",
            "/a/../b",
            "/..",
            "/bad;subpath",
            "/has space",
        )
        for bad in invalid:
            with self.subTest(invalid=bad):
                self.assertFalse(pv.is_subpath(bad))
                self.assertFalse(pv.is_subpath(bad, allow_empty=True))

    def test_is_nginx_location_path(self) -> None:
        for val in ("", "/v1/", "/api/v1/", "/a-b_1.~2/"):
            with self.subTest(valid=val):
                self.assertTrue(pv.is_nginx_location_path(val))
        self.assertFalse(pv.is_nginx_location_path("", allow_empty=False))

        invalid: tuple[object, ...] = (
            None,
            123,
            "/",
            "v1/",
            "/v1",
            "/v1//v2/",
            "/v1/../v2/",
            "/../",
            "/bad;path/",
        )
        for bad in invalid:
            with self.subTest(invalid=bad):
                self.assertFalse(pv.is_nginx_location_path(bad))

    def test_is_nginx_vhost_name(self) -> None:
        for val in ("a", "vaultwarden", "gcm-control", "mail-mcp", "app-01"):
            with self.subTest(valid=val):
                self.assertTrue(pv.is_nginx_vhost_name(val))

        invalid: tuple[object, ...] = (
            "",
            None,
            123,
            "BadName",
            "bad_name",
            "-leading-dash",
            "bad.name",
            "bad name",
            "bad\nname",
        )
        for bad in invalid:
            with self.subTest(invalid=bad):
                self.assertFalse(pv.is_nginx_vhost_name(bad))

    def test_is_nginx_client_max_body_size(self) -> None:
        for val in ("0", "64k", "64K", "10m", "25M", "525M", "1g", "2G"):
            with self.subTest(valid=val):
                self.assertTrue(pv.is_nginx_client_max_body_size(val))

        invalid: tuple[object, ...] = (
            "",
            None,
            10,
            True,
            "-10M",
            "10MB",
            "10t",
            " 10M",
            "10M;",
            "10M\n",
            "M",
        )
        for bad in invalid:
            with self.subTest(invalid=bad):
                self.assertFalse(pv.is_nginx_client_max_body_size(bad))

    def test_is_nginx_real_ip_header(self) -> None:
        for val in (
            "X-Forwarded-For",
            "x-forwarded-for",
            "CF-Connecting-IP",
            "X-Real-IP",
            "Header123",
        ):
            with self.subTest(valid=val):
                self.assertTrue(pv.is_nginx_real_ip_header(val))

        invalid: tuple[object, ...] = (
            "",
            None,
            123,
            "X_Forwarded_For",
            "Bad Header",
            "X-Real-IP;",
            "X-Real-IP\n",
        )
        for bad in invalid:
            with self.subTest(invalid=bad):
                self.assertFalse(pv.is_nginx_real_ip_header(bad))

    def test_is_nginx_proxy_read_timeout(self) -> None:
        for val in ("", 0, 60, "0", "60", "3600s", "5m", "1h", "2d"):
            with self.subTest(valid=val):
                self.assertTrue(pv.is_nginx_proxy_read_timeout(val))
        self.assertFalse(
            pv.is_nginx_proxy_read_timeout("", allow_empty=False)
        )

        invalid: tuple[object, ...] = (
            None,
            True,
            False,
            -1,
            60.5,
            "-5s",
            "60S",
            "60ms",
            "60x",
            " 60s",
            "60s;",
            "60s\n",
            ["60s"],
        )
        for bad in invalid:
            with self.subTest(invalid=bad):
                self.assertFalse(pv.is_nginx_proxy_read_timeout(bad))

    def test_is_nginx_upstream_keepalive(self) -> None:
        for val in (0, 1, 16, "0", "16"):
            with self.subTest(valid=val):
                self.assertTrue(pv.is_nginx_upstream_keepalive(val))

        invalid: tuple[object, ...] = (
            None,
            True,
            False,
            -1,
            "-1",
            16.0,
            "",
            " 16",
            "16a",
            "16\n",
            [16],
        )
        for bad in invalid:
            with self.subTest(invalid=bad):
                self.assertFalse(pv.is_nginx_upstream_keepalive(bad))

    def test_is_env_map(self) -> None:
        for val in (
            {},
            {"SMTP_PORT": "587", "ORG_CREATION_USERS": "none"},
            {"_LEADING_UNDERSCORE": 123, "BOOL_VAL": True},
        ):
            with self.subTest(valid=val):
                self.assertTrue(pv.is_env_map(val))

        invalid: tuple[object, ...] = (
            None,
            "SMTP_PORT=587",
            ["SMTP_PORT=587"],
            {"bad_key": "1"},
            {"1BAD": "1"},
            {123: "1"},
            {"GOOD_KEY": "a\nb"},
            {"GOOD_KEY": "a\rb"},
        )
        for bad in invalid:
            with self.subTest(invalid=bad):
                self.assertFalse(pv.is_env_map(bad))

    def test_is_http_redirect_code(self) -> None:
        for val in (301, 302, 307, 308, "301", "302", "307", "308"):
            with self.subTest(valid=val):
                self.assertTrue(pv.is_http_redirect_code(val))

        invalid: tuple[object, ...] = (
            True,
            False,
            200,
            303,
            "303",
            " 302",
            "302a",
            302.0,
            "",
            None,
            [302],
        )
        for bad in invalid:
            with self.subTest(invalid=bad):
                self.assertFalse(pv.is_http_redirect_code(bad))


if __name__ == "__main__":
    unittest.main()
