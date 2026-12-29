#!/usr/bin/env python3
"""Direct unit tests for filter_plugins/pm_filters.py."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import overload

import jinja2

from filter_plugins import pm_filters as pf
from plugin_utils import pm_upstream
from tests.ansible_test_helpers import NGINX_DEFAULTS_PATH, load_yaml


class _NoDeepcopyMapping(Mapping[object, object]):
    """Custom Mapping test double that forbids copy.deepcopy."""

    def __init__(self, data: dict[object, object]) -> None:
        self._data = data

    def __getitem__(self, key: object) -> object:
        return self._data[key]

    def __iter__(self) -> Iterator[object]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def __deepcopy__(self, memo: object) -> object:
        raise AssertionError("copy.deepcopy should not be called on Mapping")


class _NoDeepcopySequence(Sequence[object]):
    """Custom Sequence test double that forbids copy.deepcopy."""

    def __init__(self, items: list[object]) -> None:
        self._items = items

    @overload
    def __getitem__(self, index: int) -> object: ...

    @overload
    def __getitem__(self, index: slice) -> Sequence[object]: ...

    def __getitem__(
        self, index: int | slice
    ) -> object | Sequence[object]:
        return self._items[index]

    def __len__(self) -> int:
        return len(self._items)

    def __deepcopy__(self, memo: object) -> object:
        raise AssertionError("copy.deepcopy should not be called on Sequence")


class TestPmFilters(unittest.TestCase):
    """Unit tests for centralized Ansible filter plugin helpers."""

    def test_plugin_exports_expected_jinja_filters(self) -> None:
        exported = pf.FilterModule().filters()
        expected_names = {
            "pm_bracket_ipv6_host",
            "pm_build_nginx_vhost_vars",
            "pm_nginx_sync_bunny",
            "pm_nginx_vhost_option_keys",
            "pm_normalize_nginx_vhost",
            "pm_parse_nginx_upstream",
            "pm_url_path",
            "pm_validate_nginx_vhost",
        }
        self.assertEqual(set(exported.keys()), expected_names)
        for name, fn in exported.items():
            self.assertTrue(callable(fn), msg=f"{name} must be callable")

    def test_parse_nginx_upstream_shares_plugin_utils_identity(self) -> None:
        self.assertIs(
            pf.parse_nginx_upstream, pm_upstream.parse_nginx_upstream
        )
        exported = pf.FilterModule().filters()
        self.assertIs(
            exported["pm_parse_nginx_upstream"],
            pm_upstream.parse_nginx_upstream,
        )

    def test_standalone_plugin_loads_without_repo_on_sys_path(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        plugin_path = repo_root / "filter_plugins" / "pm_filters.py"
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        script = (
            "import importlib.util, sys\n"
            f"repo_root = {str(repo_root)!r}\n"
            f"plugin_path = {str(plugin_path)!r}\n"
            "assert repo_root not in sys.path, sys.path\n"
            "spec = importlib.util.spec_from_file_location(\n"
            "    'standalone_pm_filters', plugin_path\n"
            ")\n"
            "assert spec is not None and spec.loader is not None\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            "assert sys.path[-1] == repo_root, sys.path\n"
            "filters = mod.FilterModule().filters()\n"
            "parsed = filters['pm_parse_nginx_upstream'](\n"
            "    'http://127.0.0.1:8000'\n"
            ")\n"
            "assert parsed['host'] == '127.0.0.1'\n"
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

    def test_nginx_vhost_option_keys_derived_from_defaults(self) -> None:
        raw_defaults = load_yaml(NGINX_DEFAULTS_PATH)
        assert isinstance(raw_defaults, dict)
        non_vhost = {
            "nginx_bunny_cdn_enabled",
            "nginx_firewall_enabled",
            "nginx_firewall_allow_bunny",
            "nginx_firewall_extra_cidrs",
            "nginx_skip_validation",
        }
        expected = [
            key.removeprefix("nginx_")
            for key in raw_defaults
            if key.startswith("nginx_") and key not in non_vhost
        ]
        self.assertEqual(pf.nginx_vhost_option_keys(), expected)
        self.assertEqual(pf.nginx_vhost_option_keys("ignored"), expected)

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

        parsed_dotted = pf.parse_nginx_upstream(
            "http://127.0.0.1:8000/v1.0/api",
            vhost_name="dotted-app",
            keepalive=0,
        )
        self.assertEqual(parsed_dotted["path"], "/v1.0/api")

        parsed_double_dot_name = pf.parse_nginx_upstream(
            "https://backend.internal/a..b",
            vhost_name="dotted-app",
            keepalive=0,
        )
        self.assertEqual(parsed_double_dot_name["path"], "/a..b")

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
            "http://2001:db8::1:8000",
            "http://::1:8000",
            "http://2001:db8::1",
            "https://::1",
            "http://[::1",
            "http://[::1]foo",
            "http://[::1]:",
            "http://[]",
            "http://[2001:db8:::1]:8000",
            "http://[2001:db8::1::2]:8000",
            "http://[127.0.0.1]:8000",
            "http://[fe80::1%eth0]:8000",
            "http://[::1]:0",
            "http://[::1]:65536",
            "http://127.0.0.1:0",
            "http://127.0.0.1:65536",
            "http://127.0.0.1:000080",
            "http://127.0.0.1:99999",
            "http://127.0.0.1:abc",
            "http://127.0.0.1:",
            "http://999.999.999.999:8000",
            "http://-bad.example.com:8000",
            "http://127.0.0.1:8000/bad;path",
            "http://127.0.0.1:8000/a/../b",
            "https://example.com/../secret",
            "http://127.0.0.1:8000/..",
            "http://127.0.0.1:8000/../",
            "https://[2001:db8::1]:8443/a/../b",
            "http://[::1]:8000/..",
            "http://unix:relative.sock",
            "http://unix:/run/../bad.sock",
            "http://unix:/run/dir/",
            "http://unix:/",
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

    def test_url_path(self) -> None:
        cases = (
            ("https://vault.example.com", ""),
            ("https://vault.example.com/", ""),
            ("https://vault.example.com///", ""),
            ("https://vault.example.com/secret", "/secret"),
            ("https://vault.example.com/secret/", "/secret"),
            ("https://vault.example.com:8443/a/b/", "/a/b"),
            ("https://vault.example.com/secret?foo=bar", "/secret"),
            ("https://vault.example.com/secret/?foo=bar#frag", "/secret"),
            ("https://vault.example.com/secret#frag", "/secret"),
            ("https://vault.example.com?foo=bar#frag", ""),
            ("https://vault.example.com/#frag", ""),
        )
        for raw, expected in cases:
            with self.subTest(url=raw):
                self.assertEqual(pf.url_path(raw), expected)

        for bad in (None, 123, ["https://vault.example.com"]):
            with self.subTest(bad=bad):
                with self.assertRaises(TypeError):
                    pf.url_path(bad)

    def test_build_nginx_vhost_vars_derives_host_and_dedups(
        self,
    ) -> None:
        built = pf.build_nginx_vhost_vars(
            {
                "vhost_name": "vaultwarden",
                "domain": "https://vault.example.com:8443/secret",
                "origin_domain": "origin.example.com",
                "upstream": "http://127.0.0.1:8000",
                "certbot_enabled": True,
                "certbot_webroot": "/var/lib/certbot/webroot",
                "client_max_body_size": "525M",
                "trusted_proxies": [],
                "real_ip_header": "X-Forwarded-For",
                "proxy_request_buffering": False,
                "subpath": "/secret",
                "allow_edge_only": False,
            }
        )
        self.assertEqual(built["nginx_vhost_name"], "vaultwarden")
        self.assertEqual(built["nginx_cert_domain"], "origin.example.com")
        self.assertEqual(
            built["nginx_server_names"],
            ["origin.example.com", "vault.example.com"],
        )
        self.assertEqual(built["nginx_upstream"], "http://127.0.0.1:8000")
        self.assertEqual(built["nginx_client_max_body_size"], "525M")
        self.assertIs(built["nginx_proxy_request_buffering"], False)
        self.assertEqual(built["nginx_subpath"], "/secret")
        self.assertIs(built["nginx_certbot_enabled"], True)
        self.assertEqual(
            built["nginx_certbot_webroot"], "/var/lib/certbot/webroot"
        )
        self.assertEqual(built["nginx_real_ip_header"], "X-Forwarded-For")
        self.assertEqual(built["nginx_trusted_proxies"], [])
        self.assertIs(built["nginx_allow_edge_only"], False)
        self.assertNotIn("nginx_location_path", built)

        deduped = pf.build_nginx_vhost_vars(
            {
                "vhost_name": "mail-mcp",
                "domain": "https://mail.example.com",
                "origin_domain": "mail.example.com",
                "upstream": "http://127.0.0.1:8002",
            }
        )
        self.assertEqual(deduped["nginx_server_names"], ["mail.example.com"])

    def test_build_nginx_vhost_vars_preserves_explicit_none_and_rejects_bad(
        self,
    ) -> None:
        built = pf.build_nginx_vhost_vars(
            {
                "vhost_name": "gcm-control",
                "domain": "https://gcm.example.com",
                "origin_domain": "origin.example.com",
                "upstream": "http://unix:/run/gcm-control/control.sock",
                "trusted_proxies": None,
            }
        )
        self.assertIsNone(built["nginx_trusted_proxies"])

        with self.assertRaises(TypeError):
            pf.build_nginx_vhost_vars(["not-a-mapping"])
        with self.assertRaises(TypeError):
            pf.build_nginx_vhost_vars(
                {},
                nginx_defaults={},  # type: ignore[call-arg]
            )

    def test_normalize_nginx_vhost_merges_defaults_and_preserves_none(
        self,
    ) -> None:
        raw_defaults = load_yaml(NGINX_DEFAULTS_PATH)
        assert isinstance(raw_defaults, dict)
        normalized = pf.normalize_nginx_vhost(
            {
                "nginx_vhost_name": "demo",
                "nginx_cert_domain": "origin.example.com",
                "nginx_server_names": ["origin.example.com"],
                "nginx_upstream": "http://127.0.0.1:8000",
                "nginx_client_max_body_size": "64k",
                "nginx_trusted_proxies": None,
            }
        )
        self.assertEqual(normalized["nginx_vhost_name"], "demo")
        self.assertEqual(normalized["nginx_client_max_body_size"], "64k")
        self.assertIsNone(normalized["nginx_trusted_proxies"])
        self.assertEqual(
            normalized["nginx_certbot_email"],
            raw_defaults["nginx_certbot_email"],
        )
        self.assertEqual(
            normalized["nginx_certbot_webroot"],
            raw_defaults["nginx_certbot_webroot"],
        )
        self.assertEqual(
            normalized["nginx_proxy_read_timeout"],
            raw_defaults["nginx_proxy_read_timeout"],
        )
        self.assertEqual(
            normalized["nginx_location_path"],
            raw_defaults["nginx_location_path"],
        )
        self.assertIs(
            normalized["nginx_restart_needed"],
            raw_defaults["nginx_restart_needed"],
        )
        self.assertNotIn("nginx_skip_validation", normalized)
        self.assertNotIn("nginx_bunny_cdn_enabled", normalized)

        # Mutating returned mutable defaults must not leak across calls.
        first = pf.normalize_nginx_vhost({})
        second = pf.normalize_nginx_vhost({})
        assert isinstance(first["nginx_extra_location_config"], list)
        first["nginx_extra_location_config"].append("add_header X-Test 1;")
        self.assertEqual(second["nginx_extra_location_config"], [])

        # Mutating caller-supplied containers must not affect normalized output.
        caller_proxies = ["10.0.0.0/8"]
        copied = pf.normalize_nginx_vhost(
            {"nginx_trusted_proxies": caller_proxies}
        )
        caller_proxies.append("192.0.2.0/24")
        self.assertEqual(copied["nginx_trusted_proxies"], ["10.0.0.0/8"])

        for bad in (None, "not-a-mapping", ["nginx_vhost_name"]):
            with self.subTest(bad=bad):
                with self.assertRaises(TypeError):
                    pf.normalize_nginx_vhost(bad)

    def test_normalize_nginx_vhost_isolates_nested_containers(self) -> None:
        inner_list = ["a"]
        inner_dict: dict[str, object] = {"nested": inner_list}
        inner_set = {"x", "y"}
        inner_frozenset = frozenset({"p", "q"})
        inner_tuple = (["t1"], {"k": "v"})
        vhost: dict[str, object] = {
            "nginx_nested_dict": inner_dict,
            "nginx_nested_set": inner_set,
            "nginx_nested_frozenset": inner_frozenset,
            "nginx_nested_tuple": inner_tuple,
        }

        normalized = pf.normalize_nginx_vhost(vhost)

        # Mutate caller-owned nested containers.
        inner_list.append("b")
        inner_dict["added"] = True
        inner_set.add("z")
        inner_tuple[0].append("t2")
        inner_tuple[1]["k"] = "changed"

        copied_dict = normalized["nginx_nested_dict"]
        copied_set = normalized["nginx_nested_set"]
        copied_frozenset = normalized["nginx_nested_frozenset"]
        copied_tuple = normalized["nginx_nested_tuple"]

        self.assertIs(type(copied_dict), dict)
        self.assertEqual(copied_dict, {"nested": ["a"]})
        self.assertIs(type(copied_set), set)
        self.assertEqual(copied_set, {"x", "y"})
        self.assertIs(type(copied_frozenset), frozenset)
        self.assertEqual(copied_frozenset, frozenset({"p", "q"}))
        self.assertIs(type(copied_tuple), tuple)
        self.assertEqual(copied_tuple, (["t1"], {"k": "v"}))

    def test_normalize_nginx_vhost_avoids_deepcopy_for_custom_containers(
        self,
    ) -> None:
        backing_list: list[object] = [
            "origin.example.com",
            _NoDeepcopyMapping({"header": "X-Test"}),
        ]
        backing_nested: dict[object, object] = {
            "items": _NoDeepcopySequence(["one", "two"]),
        }
        lazy_vhost = _NoDeepcopyMapping(
            {
                "nginx_vhost_name": "demo",
                "nginx_server_names": _NoDeepcopySequence(backing_list),
                "nginx_nested": _NoDeepcopyMapping(backing_nested),
                123: "numeric-key",
            }
        )

        normalized = pf.normalize_nginx_vhost(lazy_vhost)

        self.assertIs(type(normalized), dict)
        self.assertEqual(normalized["nginx_vhost_name"], "demo")
        self.assertEqual(normalized["123"], "numeric-key")

        server_names = normalized["nginx_server_names"]
        self.assertIs(type(server_names), list)
        assert isinstance(server_names, list)
        self.assertEqual(
            server_names, ["origin.example.com", {"header": "X-Test"}]
        )
        self.assertIs(type(server_names[1]), dict)

        nested = normalized["nginx_nested"]
        self.assertIs(type(nested), dict)
        assert isinstance(nested, dict)
        self.assertIs(type(nested["items"]), list)
        self.assertEqual(nested["items"], ["one", "two"])

        backing_list.append("mutated.example.com")
        backing_nested["extra"] = True
        self.assertEqual(
            normalized["nginx_server_names"],
            ["origin.example.com", {"header": "X-Test"}],
        )
        self.assertEqual(normalized["nginx_nested"], {"items": ["one", "two"]})

    def test_normalize_nginx_vhost_handles_scalars_bytes_and_bytearray(
        self,
    ) -> None:
        raw_bytes = b"hello"
        raw_bytearray = bytearray(b"world")
        normalized = pf.normalize_nginx_vhost(
            {
                "nginx_none": None,
                "nginx_str": "text",
                "nginx_int": 42,
                "nginx_float": 3.5,
                "nginx_bool": True,
                "nginx_bytes": raw_bytes,
                "nginx_bytearray": raw_bytearray,
            }
        )

        self.assertIsNone(normalized["nginx_none"])
        self.assertEqual(normalized["nginx_str"], "text")
        self.assertIs(type(normalized["nginx_str"]), str)
        self.assertEqual(normalized["nginx_int"], 42)
        self.assertEqual(normalized["nginx_float"], 3.5)
        self.assertIs(normalized["nginx_bool"], True)
        self.assertIs(normalized["nginx_bytes"], raw_bytes)
        self.assertIs(type(normalized["nginx_bytearray"]), bytearray)
        self.assertEqual(normalized["nginx_bytearray"], bytearray(b"world"))

        raw_bytearray.extend(b"!")
        self.assertEqual(normalized["nginx_bytearray"], bytearray(b"world"))

        for bad in (b"bytes", bytearray(b"bytearray"), ("a", "b")):
            with self.subTest(bad=bad):
                with self.assertRaises(TypeError):
                    pf.normalize_nginx_vhost(bad)

    def test_validate_nginx_vhost_valid_and_non_mapping(self) -> None:
        minimal: dict[str, object] = {
            "nginx_vhost_name": "demo",
            "nginx_cert_domain": "origin.example.com",
            "nginx_server_names": ["origin.example.com", "app.example.com"],
            "nginx_upstream": "http://127.0.0.1:8000",
            "nginx_certbot_enabled": False,
        }
        self.assertEqual(
            pf.validate_nginx_vhost(minimal),
            {"ok": True, "fail_msg": ""},
        )

        full: dict[str, object] = {
            **minimal,
            "nginx_upstream": "https://[2001:db8::1]:8443",
            "nginx_subpath": "/vault",
            "nginx_trusted_proxies": ["10.0.0.0/8", "2001:db8::/32"],
            "nginx_proxy_read_timeout": "300s",
            "nginx_extra_location_config": ["add_header X-Test 1;"],
            "nginx_certbot_enabled": True,
            "nginx_certbot_email": "ops@example.com",
        }
        self.assertEqual(
            pf.validate_nginx_vhost(full, "vaultwarden"),
            {"ok": True, "fail_msg": ""},
        )

        unix_vhost: dict[str, object] = {
            **minimal,
            "nginx_upstream": "http://unix:/run/gcm-control/control.sock",
            "nginx_location_path": "/v1/",
        }
        self.assertEqual(
            pf.validate_nginx_vhost(unix_vhost, "gcm_control"),
            {"ok": True, "fail_msg": ""},
        )

        expected_mapping_err = (
            "Invalid nginx_vhost: must be a mapping of NGINX vhost parameters."
        )
        for bad in (
            None,
            jinja2.Undefined(name="nginx_vhost"),
            "not-a-mapping",
            ["not-a-mapping"],
            42,
        ):
            with self.subTest(bad=bad):
                self.assertEqual(
                    pf.validate_nginx_vhost(bad),
                    {"ok": False, "fail_msg": expected_mapping_err},
                )

    def test_validate_nginx_vhost_prefix_and_check_ordering(self) -> None:
        base: dict[str, object] = {
            "nginx_vhost_name": "demo",
            "nginx_cert_domain": "origin.example.com",
            "nginx_server_names": ["origin.example.com"],
            "nginx_upstream": "http://127.0.0.1:8000",
            "nginx_certbot_enabled": True,
            "nginx_certbot_email": "ops@example.com",
        }

        # Default and empty/None prefix use nginx_cert_domain; custom prefix
        # uses <prefix>_origin_domain and <prefix>_<option>.
        bad_cert = {**base, "nginx_cert_domain": "bad host"}
        for prefix in ("nginx", "", None):
            with self.subTest(prefix=prefix):
                res = pf.validate_nginx_vhost(bad_cert, prefix)
                self.assertIs(res["ok"], False)
                self.assertEqual(
                    res["fail_msg"],
                    "Invalid nginx_cert_domain: must be a valid hostname.",
                )

        res_custom = pf.validate_nginx_vhost(bad_cert, "vaultwarden")
        self.assertEqual(
            res_custom,
            {
                "ok": False,
                "fail_msg": (
                    "Invalid vaultwarden_origin_domain: "
                    "must be a valid hostname."
                ),
            },
        )

        # Verify ordering: earlier check failures win over later ones.
        ordered_failures: tuple[tuple[dict[str, object], str], ...] = (
            (
                {
                    "nginx_vhost_name": "BAD",
                    "nginx_cert_domain": "bad host",
                },
                "Invalid nginx_vhost_name:",
            ),
            (
                {
                    "nginx_cert_domain": "bad host",
                    "nginx_server_names": [],
                },
                "Invalid svc_origin_domain:",
            ),
            (
                {
                    "nginx_server_names": [],
                    "nginx_certbot_webroot": "relative/path",
                },
                "Invalid nginx_server_names:",
            ),
            (
                {
                    "nginx_certbot_webroot": "/var/../etc",
                    "nginx_client_max_body_size": "10MB",
                },
                "Invalid svc_certbot_webroot:",
            ),
            (
                {
                    "nginx_client_max_body_size": "10MB",
                    "nginx_trusted_proxies": ["bad"],
                },
                "Invalid svc_client_max_body_size:",
            ),
            (
                {
                    "nginx_trusted_proxies": None,
                    "nginx_real_ip_header": "Bad Header",
                },
                "Invalid svc_trusted_proxies:",
            ),
            (
                {
                    "nginx_real_ip_header": "Bad Header",
                    "nginx_proxy_read_timeout": "60ms",
                },
                "Invalid svc_real_ip_header:",
            ),
            (
                {
                    "nginx_proxy_read_timeout": True,
                    "nginx_extra_location_config": "not-a-list",
                },
                "Invalid svc_proxy_read_timeout:",
            ),
            (
                {
                    "nginx_extra_location_config": [42],
                    "nginx_upstream": "no-scheme",
                },
                "Invalid svc_extra_location_config:",
            ),
            (
                {
                    "nginx_upstream": "no-scheme",
                    "nginx_upstream_keepalive": -1,
                },
                "Invalid nginx_upstream:",
            ),
            (
                {
                    "nginx_upstream_keepalive": True,
                    "nginx_subpath": "no-slash",
                },
                "Invalid svc_upstream_keepalive:",
            ),
            (
                {
                    "nginx_subpath": "/trailing/",
                    "nginx_upstream": "http://127.0.0.1:8000/path",
                },
                "Invalid svc_subpath:",
            ),
            (
                {
                    "nginx_subpath": "/secret",
                    "nginx_upstream": "http://127.0.0.1:8000/path",
                    "nginx_location_path": "bad",
                },
                "Invalid nginx_upstream with svc_subpath:",
            ),
            (
                {
                    "nginx_location_path": "/no-trailing",
                    "nginx_subpath": "/secret",
                },
                "Invalid svc_location_path:",
            ),
            (
                {
                    "nginx_location_path": "/v1/",
                    "nginx_subpath": "/secret",
                    "nginx_certbot_email": "",
                },
                "svc_location_path and svc_subpath are mutually exclusive.",
            ),
            (
                {"nginx_certbot_email": "-bad@example.com"},
                "Invalid svc_certbot_email:",
            ),
        )
        for overrides, expected_prefix in ordered_failures:
            with self.subTest(expected=expected_prefix):
                res = pf.validate_nginx_vhost({**base, **overrides}, "svc")
                self.assertIs(res["ok"], False)
                self.assertTrue(
                    str(res["fail_msg"]).startswith(expected_prefix),
                    msg=f"got {res['fail_msg']!r}",
                )

    def test_validate_nginx_vhost_redacts_secrets_and_upstream(self) -> None:
        base: dict[str, object] = {
            "nginx_vhost_name": "demo",
            "nginx_cert_domain": "origin.example.com",
            "nginx_server_names": ["origin.example.com"],
            "nginx_upstream": "http://127.0.0.1:8000",
            "nginx_certbot_enabled": False,
        }
        secret_subpath = "/top-secret-token-path"
        raw_bad_upstream = "http://user:pass@bad;host:99999/secret"

        res_bad_up = pf.validate_nginx_vhost(
            {
                **base,
                "nginx_upstream": raw_bad_upstream,
                "nginx_subpath": secret_subpath,
            },
            "mail_mcp",
        )
        self.assertIs(res_bad_up["ok"], False)
        self.assertNotIn(secret_subpath, str(res_bad_up["fail_msg"]))
        self.assertNotIn(raw_bad_upstream, str(res_bad_up["fail_msg"]))

        res_bad_sub = pf.validate_nginx_vhost(
            {**base, "nginx_subpath": "/secret;token"},
            "mail_mcp",
        )
        self.assertIs(res_bad_sub["ok"], False)
        self.assertNotIn("/secret;token", str(res_bad_sub["fail_msg"]))

        res_up_path = pf.validate_nginx_vhost(
            {
                **base,
                "nginx_subpath": secret_subpath,
                "nginx_upstream": "http://127.0.0.1:8000/backend-secret",
            },
            "mail_mcp",
        )
        self.assertIs(res_up_path["ok"], False)
        self.assertNotIn(secret_subpath, str(res_up_path["fail_msg"]))
        self.assertNotIn("backend-secret", str(res_up_path["fail_msg"]))


if __name__ == "__main__":
    unittest.main()
