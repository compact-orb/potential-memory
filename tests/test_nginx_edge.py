#!/usr/bin/env python3
"""Unit tests for roles/nginx Bunny CDN allowlist and nftables edge units."""

from __future__ import annotations

import contextlib
import http.client
import io
import ipaddress
import os
import subprocess
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Literal
from unittest import mock

from tests.ansible_test_helpers import parse_unit_sections
from tests.nginx_edge_test_helpers import (
    NGINX_FILES,
    RELOAD_SCRIPT_PATH,
    SCRIPT_PATH,
    load_update_bunny_ips_module,
    write_edge_config,
)


class TestNginxEdgeUnitsAndReload(unittest.TestCase):
    """Tests for reload-nginx.sh CLI behavior and edge systemd units."""

    def test_reload_nginx_help_and_argument_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            for tool in ("systemctl", "nginx"):
                stub = bin_dir / tool
                stub.write_text(
                    "#!/usr/bin/env bash\nexit 99\n", encoding="utf-8"
                )
                stub.chmod(0o755)
            env = {
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}"
            }

            for flag in ("--help", "-h"):
                res = subprocess.run(
                    [str(RELOAD_SCRIPT_PATH), flag],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                self.assertEqual(res.returncode, 0, msg=res.stderr)
                self.assertIn("Usage: reload-nginx.sh", res.stdout)
                self.assertIn("Options:", res.stdout)
                self.assertIn("Exit codes:", res.stdout)

            bad = subprocess.run(
                [str(RELOAD_SCRIPT_PATH), "--bogus"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(bad.returncode, 2)
            self.assertIn("Unknown argument", bad.stderr)

            extra = subprocess.run(
                [str(RELOAD_SCRIPT_PATH), "--help", "extra"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(extra.returncode, 2)
            self.assertIn("Unexpected argument", extra.stderr)

            log_path = tmp / "calls.log"
            for tool in ("systemctl", "nginx"):
                stub = bin_dir / tool
                stub.write_text(
                    "#!/usr/bin/env bash\n"
                    f'printf "{tool} %s\\n" "$*" >> "$MOCK_LOG"\n'
                    "exit 0\n",
                    encoding="utf-8",
                )
                stub.chmod(0o755)
            env["MOCK_LOG"] = str(log_path)
            ok = subprocess.run(
                [str(RELOAD_SCRIPT_PATH)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(ok.returncode, 0, msg=ok.stderr)
            calls = log_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                calls,
                [
                    "systemctl is-active --quiet nginx.service",
                    "nginx -t",
                    "systemctl reload nginx.service",
                ],
            )

    def test_edge_systemd_units_ordering_and_hardening(self) -> None:
        for name in (
            "update-bunny-ips.service",
            "update-bunny-ips.timer",
            "nginx-edge-firewall.service",
        ):
            path = NGINX_FILES / name
            text = path.read_text(encoding="utf-8")
            self.assertTrue(
                text.endswith("\n") and not text.endswith("\n\n"),
                msg=f"{name} must end with single trailing newline",
            )
            sections = parse_unit_sections(path)
            for section, entries in sections.items():
                keys = [k for k, _ in entries]
                self.assertEqual(
                    keys,
                    sorted(keys),
                    msg=f"{name} [{section}] keys are not sorted",
                )

        svc = parse_unit_sections(NGINX_FILES / "update-bunny-ips.service")
        svc_map = dict(svc["Service"])
        self.assertEqual(svc_map["CapabilityBoundingSet"], "CAP_NET_ADMIN")
        self.assertEqual(svc_map["NoNewPrivileges"], "yes")
        self.assertEqual(svc_map["ProtectSystem"], "strict")

        fw = parse_unit_sections(NGINX_FILES / "nginx-edge-firewall.service")
        fw_unit = dict(fw["Unit"])
        fw_svc = dict(fw["Service"])
        self.assertIn("nginx.service", fw_unit["Before"])
        self.assertEqual(
            fw_svc["ExecStart"],
            "/usr/sbin/nft -f /etc/nftables.d/nginx-edge-filter.nft",
        )
        self.assertEqual(
            fw_svc["ExecStop"],
            "-/usr/sbin/nft delete table inet nginx_edge_filter",
        )
        self.assertEqual(fw_svc["CapabilityBoundingSet"], "CAP_NET_ADMIN")
        self.assertEqual(fw_svc["NoNewPrivileges"], "yes")
        self.assertEqual(fw_svc["ProtectSystem"], "strict")
        self.assertTrue(os.access(SCRIPT_PATH, os.X_OK))


class TestUpdateBunnyIpsCore(unittest.TestCase):
    """Core config parsing, fetch diagnostics, and nftables updater tests."""

    def test_config_parser_and_https_validation(self) -> None:
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            cfg_path = Path(tmp_str) / "edge.conf"
            cfg_path.write_text(
                "# comment\n"
                "  \n"
                "BUNNY_ENABLED=true\n"
                'EXTRA_CIDRS="203.0.113.10, 2001:db8::/32"\n',
                encoding="utf-8",
            )
            cfg = mod.load_config(cfg_path)
            self.assertEqual(cfg["BUNNY_ENABLED"], "true")
            self.assertEqual(cfg["EXTRA_CIDRS"], "203.0.113.10, 2001:db8::/32")

            cfg_path.write_text("EVIL_KEY=1\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                mod.load_config(cfg_path)

        with self.assertRaises(ValueError):
            mod.fetch_json_list("http://insecure.example.com/list")

        handler = mod._HttpsOnlyRedirectHandler()
        with self.assertRaises(ValueError):
            handler.redirect_request(
                None, None, 302, "Found", {}, "http://downgrade.example.com/"
            )

    def test_render_nft_ruleset_omits_empty_elements(self) -> None:
        mod = load_update_bunny_ips_module()
        v4 = [ipaddress.IPv4Network("203.0.113.0/24")]
        v6_only = [ipaddress.IPv6Network("2001:db8::/32")]

        only_v4 = mod.render_nft_ruleset(v4, [])
        self.assertIn("elements = { 203.0.113.0/24 }", only_v4)
        self.assertEqual(only_v4.count("elements = {"), 1)
        self.assertIn("tcp dport 443 drop", only_v4)
        self.assertIn("policy accept;", only_v4)

        only_v6 = mod.render_nft_ruleset([], v6_only)
        self.assertIn("elements = { 2001:db8::/32 }", only_v6)
        self.assertEqual(only_v6.count("elements = {"), 1)

        with self.assertRaisesRegex(
            ValueError,
            "EXTRA_CIDRS.*FIREWALL_ALLOW_BUNNY.*NGINX_BUNNY_GEO",
        ):
            mod.render_nft_ruleset([], [])

    def test_parse_bool_and_fetch_size_limit_diagnostics(self) -> None:
        mod = load_update_bunny_ips_module()
        with self.assertRaises(ValueError) as ctx:
            mod.parse_bool("maybe", "BUNNY_ENABLED")
        msg = str(ctx.exception)
        for token in ("true", "1", "yes", "false", "0", "no"):
            self.assertIn(token, msg)

        class _FakeResp:
            def __enter__(self) -> _FakeResp:
                return self

            def __exit__(self, *_args: object) -> Literal[False]:
                return False

            def read(self, size: int = -1) -> bytes:
                return b"x" * size

        class _FakeOpener:
            def open(self, _req: object, timeout: int = 30) -> _FakeResp:
                return _FakeResp()

        with mock.patch.object(
            mod.urllib.request, "build_opener", return_value=_FakeOpener()
        ):
            with self.assertRaises(ValueError) as size_ctx:
                mod.fetch_json_list("https://api.bunny.net/oversized")
        size_msg = str(size_ctx.exception)
        self.assertIn(str(mod.MAX_RESPONSE_BYTES), size_msg)
        self.assertIn("2 MiB", size_msg)

    def test_fetch_json_list_retries_transient_http_exceptions(self) -> None:
        mod = load_update_bunny_ips_module()
        cases: list[tuple[str, Exception, bool]] = [
            (
                "incomplete_read",
                http.client.IncompleteRead(b"partial", 10),
                True,
            ),
            (
                "bad_status_line",
                http.client.BadStatusLine("HTTP/1.1 bad"),
                False,
            ),
        ]
        for label, exc, fail_on_read in cases:
            with self.subTest(case=label):
                attempts = 0
                sleeps: list[float] = []

                class _FakeResp:
                    def __enter__(self) -> _FakeResp:
                        return self

                    def __exit__(self, *_args: object) -> Literal[False]:
                        return False

                    def read(self, _size: int = -1) -> bytes:
                        if fail_on_read and attempts < 3:
                            raise exc
                        return b'["89.187.188.1"]'

                class _FakeOpener:
                    def open(
                        self, _req: object, timeout: int = 30
                    ) -> _FakeResp:
                        nonlocal attempts
                        attempts += 1
                        if not fail_on_read and attempts < 3:
                            raise exc
                        return _FakeResp()

                with (
                    mock.patch.object(
                        mod.urllib.request,
                        "build_opener",
                        return_value=_FakeOpener(),
                    ),
                    mock.patch.object(mod.time, "sleep", sleeps.append),
                ):
                    result = mod.fetch_json_list(
                        "https://api.bunny.net/transient", retries=3
                    )

                self.assertEqual(result, ["89.187.188.1"])
                self.assertEqual(attempts, 3)
                self.assertEqual(sleeps, [2.0, 4.0])

    def test_fetch_json_list_exhausted_http_and_value_error(self) -> None:
        mod = load_update_bunny_ips_module()
        http_cases: list[tuple[str, Exception, bool]] = [
            (
                "incomplete_read",
                http.client.IncompleteRead(b"partial", 10),
                True,
            ),
            (
                "bad_status_line",
                http.client.BadStatusLine("HTTP/1.1 bad"),
                False,
            ),
        ]
        for label, exc, fail_on_read in http_cases:
            with self.subTest(case=label):
                attempts = 0
                sleeps: list[float] = []

                class _FailResp:
                    def __enter__(self) -> _FailResp:
                        return self

                    def __exit__(self, *_args: object) -> Literal[False]:
                        return False

                    def read(self, _size: int = -1) -> bytes:
                        if fail_on_read:
                            raise exc
                        return b"[]"

                class _FailOpener:
                    def open(
                        self, _req: object, timeout: int = 30
                    ) -> _FailResp:
                        nonlocal attempts
                        attempts += 1
                        if not fail_on_read:
                            raise exc
                        return _FailResp()

                url = f"https://api.bunny.net/exhausted-{label}"
                with (
                    mock.patch.object(
                        mod.urllib.request,
                        "build_opener",
                        return_value=_FailOpener(),
                    ),
                    mock.patch.object(mod.time, "sleep", sleeps.append),
                ):
                    with self.assertRaises(RuntimeError) as ctx:
                        mod.fetch_json_list(url, retries=3)

                self.assertIn(url, str(ctx.exception))
                self.assertEqual(attempts, 3)
                self.assertEqual(sleeps, [2.0, 4.0])

        val_attempts = 0
        val_sleeps: list[float] = []

        class _BadJsonResp:
            def __enter__(self) -> _BadJsonResp:
                return self

            def __exit__(self, *_args: object) -> Literal[False]:
                return False

            def read(self, _size: int = -1) -> bytes:
                return b"not-json"

        class _BadJsonOpener:
            def open(
                self, _req: object, timeout: int = 30
            ) -> _BadJsonResp:
                nonlocal val_attempts
                val_attempts += 1
                return _BadJsonResp()

        with (
            mock.patch.object(
                mod.urllib.request,
                "build_opener",
                return_value=_BadJsonOpener(),
            ),
            mock.patch.object(mod.time, "sleep", val_sleeps.append),
        ):
            with self.assertRaises(ValueError):
                mod.fetch_json_list("https://api.bunny.net/bad-json", retries=3)

        self.assertEqual(val_attempts, 1)
        self.assertEqual(val_sleeps, [])

    def test_main_updates_nginx_and_nft_and_collapses_cidrs(self) -> None:
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            cfg = tmp / "edge.conf"
            write_edge_config(
                cfg,
                geo=geo,
                realip=realip,
                nft=nft,
                extra_cidrs="203.0.113.10, 203.0.113.0/24",
                min_ipv4_count=2,
                min_ipv6_count=1,
            )

            def _fake_fetch(url: str) -> list[str]:
                if "IPv6" in url:
                    return ["2400:52e0:1500::1", "2400:52e0:1500::2"]
                return ["89.187.188.1", "89.187.188.1", "89.187.188.2"]

            calls: list[list[str]] = []

            def _fake_run(
                cmd: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                calls.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with (
                mock.patch.object(mod, "fetch_json_list", _fake_fetch),
                mock.patch.object(mod.subprocess, "run", _fake_run),
            ):
                rc = mod.main(["--config", str(cfg)])

            self.assertEqual(rc, 0)
            geo_txt = geo.read_text(encoding="utf-8")
            self.assertIn("89.187.188.1/32 1;", geo_txt)
            self.assertIn("89.187.188.2/32 1;", geo_txt)
            self.assertIn("2400:52e0:1500::1/128 1;", geo_txt)
            realip_txt = realip.read_text(encoding="utf-8")
            self.assertIn("set_real_ip_from 89.187.188.1/32;", realip_txt)
            nft_txt = nft.read_text(encoding="utf-8")
            self.assertIn("203.0.113.0/24", nft_txt)
            self.assertNotIn("203.0.113.10/32", nft_txt)
            self.assertIn("table inet nginx_edge_filter", nft_txt)
            self.assertIn("delete table inet nginx_edge_filter", nft_txt)
            self.assertTrue(
                any(c[:2] == ["nginx", "-t"] for c in calls)
            )
            self.assertTrue(
                any(
                    c[:3] == ["systemctl", "reload", "nginx.service"]
                    for c in calls
                )
            )
            self.assertTrue(
                any(c[:3] == ["nft", "-c", "-f"] for c in calls)
            )
            self.assertTrue(
                any(c[:2] == ["nft", "-f"] for c in calls)
            )

    def test_sanity_floor_failure_leaves_existing_files_untouched(self) -> None:
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            geo.write_text("OLD GEO\n", encoding="utf-8")
            realip.write_text("OLD REALIP\n", encoding="utf-8")
            nft.write_text("OLD NFT\n", encoding="utf-8")
            cfg = tmp / "edge.conf"
            write_edge_config(
                cfg,
                geo=geo,
                realip=realip,
                nft=nft,
                firewall_allow_bunny=None,
                min_ipv4_count=50,
                min_ipv6_count=10,
            )

            def _few_ips(url: str) -> list[str]:
                if "IPv6" in url:
                    return ["2400:52e0:1500::1"]
                return ["89.187.188.1"]

            with mock.patch.object(mod, "fetch_json_list", _few_ips):
                with self.assertRaisesRegex(RuntimeError, "sanity floor"):
                    mod.main(["--config", str(cfg)])
            self.assertEqual(geo.read_text(encoding="utf-8"), "OLD GEO\n")
            self.assertEqual(
                realip.read_text(encoding="utf-8"), "OLD REALIP\n"
            )
            self.assertEqual(nft.read_text(encoding="utf-8"), "OLD NFT\n")

    def test_skip_fetch_rebuilds_nft_from_cached_geo(self) -> None:
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            geo.write_text(
                "# cached\n89.187.188.1/32 1;\n", encoding="utf-8"
            )
            cfg = tmp / "edge.conf"
            write_edge_config(
                cfg,
                geo=geo,
                realip=realip,
                nft=nft,
                extra_cidrs="198.51.100.7",
                min_ipv4_count=None,
                min_ipv6_count=None,
            )
            with (
                mock.patch.object(
                    mod,
                    "fetch_json_list",
                    side_effect=AssertionError("must not fetch"),
                ),
                mock.patch.object(
                    mod.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, "", ""),
                ),
            ):
                rc = mod.main(["--config", str(cfg), "--skip-fetch"])
            self.assertEqual(rc, 0)
            nft_txt = nft.read_text(encoding="utf-8")
            self.assertIn("89.187.188.1", nft_txt)
            self.assertIn("198.51.100.7", nft_txt)

    def test_update_nftables_idempotent_and_preserves_on_apply_fail(
        self,
    ) -> None:
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            nft = Path(tmp_str) / "edge.nft"
            nft.write_text("OLD RULES\n", encoding="utf-8")

            with mock.patch.object(
                mod.subprocess,
                "run",
                side_effect=AssertionError("must not call nft when unchanged"),
            ):
                changed = mod.update_nftables(nft, "OLD RULES\n")
            self.assertFalse(changed)

            def _fail_apply(
                cmd: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                if cmd[:3] == ["nft", "-c", "-f"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:2] == ["nft", "-f"]:
                    return subprocess.CompletedProcess(cmd, 1, "", "boom")
                raise AssertionError(f"unexpected cmd: {cmd}")

            with mock.patch.object(mod.subprocess, "run", _fail_apply):
                with self.assertRaisesRegex(RuntimeError, "nft -f failed"):
                    mod.update_nftables(nft, "NEW RULES\n")
            self.assertEqual(nft.read_text(encoding="utf-8"), "OLD RULES\n")


class TestNginxRollbackRecovery(unittest.TestCase):
    """NGINX config write, test, and reload rollback recovery tests."""

    def test_nginx_test_failure_rolls_back_files(self) -> None:
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            geo.write_text("GOOD GEO\n", encoding="utf-8")
            realip.write_text("GOOD REALIP\n", encoding="utf-8")

            def _fake_run(
                cmd: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["systemctl", "is-active"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:2] == ["nginx", "-t"]:
                    return subprocess.CompletedProcess(cmd, 1, "", "bad cfg")
                raise AssertionError(f"unexpected cmd: {cmd}")

            with mock.patch.object(mod.subprocess, "run", _fake_run):
                with self.assertRaises(RuntimeError):
                    mod.update_nginx_files(
                        geo, realip, "NEW GEO\n", "NEW REALIP\n"
                    )
            self.assertEqual(geo.read_text(encoding="utf-8"), "GOOD GEO\n")
            self.assertEqual(
                realip.read_text(encoding="utf-8"), "GOOD REALIP\n"
            )

    def test_update_nginx_files_rolls_back_on_second_write_oserror(
        self,
    ) -> None:
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            geo.write_text("OLD GEO\n", encoding="utf-8")
            realip.write_text("OLD REALIP\n", encoding="utf-8")

            real_atomic = mod.atomic_write

            def _fail_realip(
                path: Path, content: str, mode: int = 0o644
            ) -> None:
                if path == realip and content == "NEW REALIP\n":
                    raise OSError("simulated disk full")
                real_atomic(path, content, mode)

            with mock.patch.object(mod, "atomic_write", _fail_realip):
                with self.assertRaises(OSError):
                    mod.update_nginx_files(
                        geo, realip, "NEW GEO\n", "NEW REALIP\n"
                    )
            self.assertEqual(geo.read_text(encoding="utf-8"), "OLD GEO\n")
            self.assertEqual(
                realip.read_text(encoding="utf-8"), "OLD REALIP\n"
            )

            # When neither file existed beforehand, rollback unlinks geo_path.
            geo.unlink()
            realip.unlink()
            with mock.patch.object(mod, "atomic_write", _fail_realip):
                with self.assertRaises(OSError):
                    mod.update_nginx_files(
                        geo, realip, "NEW GEO\n", "NEW REALIP\n"
                    )
            self.assertFalse(geo.exists())
            self.assertFalse(realip.exists())

    def test_nginx_reload_failure_rolls_back_and_recovers(self) -> None:
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            geo.write_text("GOOD GEO\n", encoding="utf-8")
            realip.write_text("GOOD REALIP\n", encoding="utf-8")

            reload_rc = 1
            calls: list[list[str]] = []

            def _fake_run(
                cmd: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                calls.append(list(cmd))
                if cmd[:2] == ["systemctl", "is-active"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:2] == ["nginx", "-t"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:3] == ["systemctl", "reload", "nginx.service"]:
                    stderr = "reload failed" if reload_rc else ""
                    return subprocess.CompletedProcess(
                        cmd, reload_rc, "", stderr
                    )
                raise AssertionError(f"unexpected cmd: {cmd}")

            with mock.patch.object(mod.subprocess, "run", _fake_run):
                with self.assertRaisesRegex(RuntimeError, "reload failed"):
                    mod.update_nginx_files(
                        geo, realip, "NEW GEO\n", "NEW REALIP\n"
                    )
            self.assertEqual(geo.read_text(encoding="utf-8"), "GOOD GEO\n")
            self.assertEqual(
                realip.read_text(encoding="utf-8"), "GOOD REALIP\n"
            )

            calls.clear()
            reload_rc = 0
            with mock.patch.object(mod.subprocess, "run", _fake_run):
                changed = mod.update_nginx_files(
                    geo, realip, "NEW GEO\n", "NEW REALIP\n"
                )
            self.assertTrue(changed)
            self.assertEqual(geo.read_text(encoding="utf-8"), "NEW GEO\n")
            self.assertEqual(
                realip.read_text(encoding="utf-8"), "NEW REALIP\n"
            )
            self.assertIn(["nginx", "-t"], calls)
            self.assertIn(["systemctl", "reload", "nginx.service"], calls)

    def test_nginx_reload_oserror_rolls_back_files(self) -> None:
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            geo.write_text("GOOD GEO\n", encoding="utf-8")
            realip.write_text("GOOD REALIP\n", encoding="utf-8")

            def _fake_run(
                cmd: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["systemctl", "is-active"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:2] == ["nginx", "-t"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:3] == ["systemctl", "reload", "nginx.service"]:
                    raise OSError("systemctl unavailable")
                raise AssertionError(f"unexpected cmd: {cmd}")

            with mock.patch.object(mod.subprocess, "run", _fake_run):
                with self.assertRaisesRegex(OSError, "systemctl unavailable"):
                    mod.update_nginx_files(
                        geo, realip, "NEW GEO\n", "NEW REALIP\n"
                    )
            self.assertEqual(geo.read_text(encoding="utf-8"), "GOOD GEO\n")
            self.assertEqual(
                realip.read_text(encoding="utf-8"), "GOOD REALIP\n"
            )

    def test_nginx_reload_failure_unlinks_new_files_on_first_run(
        self,
    ) -> None:
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"

            reload_rc = 1

            def _fake_run(
                cmd: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["systemctl", "is-active"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:2] == ["nginx", "-t"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:3] == ["systemctl", "reload", "nginx.service"]:
                    stderr = "reload boom" if reload_rc else ""
                    return subprocess.CompletedProcess(
                        cmd, reload_rc, "", stderr
                    )
                raise AssertionError(f"unexpected cmd: {cmd}")

            with mock.patch.object(mod.subprocess, "run", _fake_run):
                with self.assertRaisesRegex(RuntimeError, "reload boom"):
                    mod.update_nginx_files(
                        geo, realip, "NEW GEO\n", "NEW REALIP\n"
                    )
            self.assertFalse(geo.exists())
            self.assertFalse(realip.exists())

            reload_rc = 0
            with mock.patch.object(mod.subprocess, "run", _fake_run):
                changed = mod.update_nginx_files(
                    geo, realip, "NEW GEO\n", "NEW REALIP\n"
                )
            self.assertTrue(changed)
            self.assertEqual(geo.read_text(encoding="utf-8"), "NEW GEO\n")
            self.assertEqual(
                realip.read_text(encoding="utf-8"), "NEW REALIP\n"
            )

    def test_nginx_reload_rollback_attempts_second_file_on_oserror(
        self,
    ) -> None:
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            geo.write_text("GOOD GEO\n", encoding="utf-8")
            realip.write_text("GOOD REALIP\n", encoding="utf-8")

            real_restore = mod._restore_file

            def _flaky_restore(path: Path, old_content: str | None) -> None:
                if path == geo:
                    raise OSError("geo restore failed")
                real_restore(path, old_content)

            def _fake_run(
                cmd: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["systemctl", "is-active"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:2] == ["nginx", "-t"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:3] == ["systemctl", "reload", "nginx.service"]:
                    return subprocess.CompletedProcess(
                        cmd, 1, "", "reload failed"
                    )
                raise AssertionError(f"unexpected cmd: {cmd}")

            with (
                mock.patch.object(mod.subprocess, "run", _fake_run),
                mock.patch.object(mod, "_restore_file", _flaky_restore),
            ):
                with self.assertRaisesRegex(RuntimeError, "reload failed"):
                    mod.update_nginx_files(
                        geo, realip, "NEW GEO\n", "NEW REALIP\n"
                    )
            self.assertEqual(
                realip.read_text(encoding="utf-8"), "GOOD REALIP\n"
            )

    def test_nginx_test_oserror_rolls_back_files(self) -> None:
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            geo.write_text("GOOD GEO\n", encoding="utf-8")
            realip.write_text("GOOD REALIP\n", encoding="utf-8")

            def _fake_run(
                cmd: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["systemctl", "is-active"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:2] == ["nginx", "-t"]:
                    raise FileNotFoundError("nginx binary missing")
                raise AssertionError(f"unexpected cmd: {cmd}")

            with mock.patch.object(mod.subprocess, "run", _fake_run):
                with self.assertRaisesRegex(
                    FileNotFoundError, "nginx binary missing"
                ):
                    mod.update_nginx_files(
                        geo, realip, "NEW GEO\n", "NEW REALIP\n"
                    )
            self.assertEqual(geo.read_text(encoding="utf-8"), "GOOD GEO\n")
            self.assertEqual(
                realip.read_text(encoding="utf-8"), "GOOD REALIP\n"
            )

            geo.unlink()
            realip.unlink()
            with mock.patch.object(mod.subprocess, "run", _fake_run):
                with self.assertRaisesRegex(
                    FileNotFoundError, "nginx binary missing"
                ):
                    mod.update_nginx_files(
                        geo, realip, "NEW GEO\n", "NEW REALIP\n"
                    )
            self.assertFalse(geo.exists())
            self.assertFalse(realip.exists())

    def test_nginx_is_active_oserror_rolls_back_files(self) -> None:
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            geo.write_text("GOOD GEO\n", encoding="utf-8")
            realip.write_text("GOOD REALIP\n", encoding="utf-8")

            def _fake_run(
                cmd: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["systemctl", "is-active"]:
                    raise FileNotFoundError("systemctl binary missing")
                raise AssertionError(f"unexpected cmd: {cmd}")

            with mock.patch.object(mod.subprocess, "run", _fake_run):
                with self.assertRaisesRegex(
                    FileNotFoundError, "systemctl binary missing"
                ):
                    mod.update_nginx_files(
                        geo, realip, "NEW GEO\n", "NEW REALIP\n"
                    )
            self.assertEqual(geo.read_text(encoding="utf-8"), "GOOD GEO\n")
            self.assertEqual(
                realip.read_text(encoding="utf-8"), "GOOD REALIP\n"
            )

            geo.unlink()
            realip.unlink()
            with mock.patch.object(mod.subprocess, "run", _fake_run):
                with self.assertRaisesRegex(
                    FileNotFoundError, "systemctl binary missing"
                ):
                    mod.update_nginx_files(
                        geo, realip, "NEW GEO\n", "NEW REALIP\n"
                    )
            self.assertFalse(geo.exists())
            self.assertFalse(realip.exists())

    def test_nginx_rollback_failure_logs_warning_and_reports_incomplete(
        self,
    ) -> None:
        mod = load_update_bunny_ips_module()
        for fail_stage in ("nginx_test", "reload", "nginx_test_oserror"):
            with self.subTest(fail_stage=fail_stage):
                with tempfile.TemporaryDirectory() as tmp_str:
                    tmp = Path(tmp_str)
                    geo = tmp / "bunny-geo.conf"
                    realip = tmp / "bunny-realip.conf"
                    geo.write_text("GOOD GEO\n", encoding="utf-8")
                    realip.write_text("GOOD REALIP\n", encoding="utf-8")

                    real_restore = mod._restore_file

                    def _flaky_restore(
                        path: Path,
                        old_content: str | None,
                        target: Path = geo,
                        restore_fn: Callable[
                            [Path, str | None], None
                        ] = real_restore,
                    ) -> None:
                        if path == target:
                            raise OSError("geo restore failed")
                        restore_fn(path, old_content)

                    def _fake_run(
                        cmd: list[str],
                        stage: str = fail_stage,
                        **_kwargs: object,
                    ) -> subprocess.CompletedProcess[str]:
                        if cmd[:2] == ["systemctl", "is-active"]:
                            return subprocess.CompletedProcess(cmd, 0, "", "")
                        if cmd[:2] == ["nginx", "-t"]:
                            if stage == "nginx_test":
                                return subprocess.CompletedProcess(
                                    cmd, 1, "", "bad cfg"
                                )
                            if stage == "nginx_test_oserror":
                                raise FileNotFoundError("nginx missing")
                            return subprocess.CompletedProcess(cmd, 0, "", "")
                        if cmd[:3] == ["systemctl", "reload", "nginx.service"]:
                            return subprocess.CompletedProcess(
                                cmd, 1, "", "reload failed"
                            )
                        raise AssertionError(f"unexpected cmd: {cmd}")

                    stderr_buf = io.StringIO()
                    with (
                        mock.patch.object(mod.subprocess, "run", _fake_run),
                        mock.patch.object(mod, "_restore_file", _flaky_restore),
                        contextlib.redirect_stderr(stderr_buf),
                    ):
                        if fail_stage == "nginx_test_oserror":
                            with self.assertRaisesRegex(
                                FileNotFoundError, "nginx missing"
                            ):
                                mod.update_nginx_files(
                                    geo, realip, "NEW GEO\n", "NEW REALIP\n"
                                )
                        else:
                            with self.assertRaises(RuntimeError) as ctx:
                                mod.update_nginx_files(
                                    geo, realip, "NEW GEO\n", "NEW REALIP\n"
                                )
                            err_msg = str(ctx.exception)
                            self.assertIn("rollback incomplete", err_msg)
                            self.assertNotIn("rolled back", err_msg)
                            self.assertIn(str(geo), err_msg)

                    stderr_out = stderr_buf.getvalue()
                    self.assertIn("WARNING", stderr_out)
                    self.assertIn(str(geo), stderr_out)
                    self.assertIn("geo restore failed", stderr_out)
                    self.assertEqual(
                        realip.read_text(encoding="utf-8"), "GOOD REALIP\n"
                    )

        # Clean rollback reports "rolled back" and writes no stderr warning.
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            geo.write_text("GOOD GEO\n", encoding="utf-8")
            realip.write_text("GOOD REALIP\n", encoding="utf-8")

            def _fail_test(
                cmd: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["systemctl", "is-active"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:2] == ["nginx", "-t"]:
                    return subprocess.CompletedProcess(cmd, 1, "", "bad cfg")
                raise AssertionError(f"unexpected cmd: {cmd}")

            stderr_buf = io.StringIO()
            with (
                mock.patch.object(mod.subprocess, "run", _fail_test),
                contextlib.redirect_stderr(stderr_buf),
            ):
                with self.assertRaises(RuntimeError) as ctx:
                    mod.update_nginx_files(
                        geo, realip, "NEW GEO\n", "NEW REALIP\n"
                    )
            self.assertIn("rolled back", str(ctx.exception))
            self.assertNotIn("rollback incomplete", str(ctx.exception))
            self.assertEqual(stderr_buf.getvalue(), "")


class TestCidrValidationAndCacheRoundtrips(unittest.TestCase):
    """CIDR validation, poisoned feed fail-closed, and cache roundtrip tests."""

    def test_parse_bunny_networks_rejects_invalid_and_non_public_cidrs(
        self,
    ) -> None:
        mod = load_update_bunny_ips_module()
        v4_bad = [
            "0.0.0.0/0",
            "0.0.0.0/32",
            "1.0.0.0/8",
            "89.187.188.0/23",
            "1.2.3.4/24",
            "185.93.2.1/24",
            "10.0.0.0/8",
            "10.0.0.1/32",
            "172.16.0.0/24",
            "192.168.1.0/24",
            "100.64.0.0/24",
            "127.0.0.1/32",
            "169.254.1.1/32",
            "224.0.0.1/32",
            "240.0.0.1/32",
            "198.51.100.1",
            "2400:52e0:1500::1",
            "not-an-ip",
            "999.999.999.999",
        ]
        for bad in v4_bad:
            with self.subTest(family=4, entry=bad):
                with self.assertRaises(ValueError) as ctx:
                    mod.parse_bunny_networks([bad], family=4)
                self.assertIn(bad, str(ctx.exception))

        v6_bad = [
            "::/0",
            "::/128",
            "2a02:6ea0::/47",
            "2a02:6ea0::1/48",
            "fc00::/7",
            "fd00::1/128",
            "::1/128",
            "fe80::1/128",
            "ff02::1/128",
            "2001:db8::1",
            "89.187.188.1",
            "not-an-ipv6",
        ]
        for bad in v6_bad:
            with self.subTest(family=6, entry=bad):
                with self.assertRaises(ValueError) as ctx:
                    mod.parse_bunny_networks([bad], family=6)
                self.assertIn(bad, str(ctx.exception))

        v4_ok, v6_empty = mod.parse_bunny_networks(
            ["89.187.188.1", "89.187.189.0/24"], family=4
        )
        self.assertEqual(
            v4_ok,
            [
                ipaddress.IPv4Network("89.187.188.1/32"),
                ipaddress.IPv4Network("89.187.189.0/24"),
            ],
        )
        self.assertEqual(v6_empty, [])

        v4_empty, v6_ok = mod.parse_bunny_networks(
            ["2400:52e0:1500::1", "2a02:6ea0::/48"], family=6
        )
        self.assertEqual(v4_empty, [])
        self.assertEqual(
            v6_ok,
            [
                ipaddress.IPv6Network("2400:52e0:1500::1/128"),
                ipaddress.IPv6Network("2a02:6ea0::/48"),
            ],
        )

    def test_poisoned_remote_feed_fails_closed_without_modifying_files(
        self,
    ) -> None:
        mod = load_update_bunny_ips_module()
        bad_cases = [
            (4, "0.0.0.0/0"),
            (4, "1.0.0.0/8"),
            (4, "89.187.188.0/23"),
            (4, "1.2.3.4/24"),
            (4, "10.0.0.0/8"),
            (4, "127.0.0.1/32"),
            (4, "169.254.1.1/32"),
            (4, "224.0.0.1/32"),
            (4, "240.0.0.1/32"),
            (6, "::/0"),
            (6, "2a02:6ea0::/47"),
            (6, "fc00::/7"),
            (6, "::1/128"),
            (6, "fe80::1/128"),
            (6, "ff02::1/128"),
        ]
        for family, bad_entry in bad_cases:
            with self.subTest(family=family, bad_entry=bad_entry):
                with tempfile.TemporaryDirectory() as tmp_str:
                    tmp = Path(tmp_str)
                    geo = tmp / "bunny-geo.conf"
                    realip = tmp / "bunny-realip.conf"
                    nft = tmp / "edge.nft"
                    geo.write_text("OLD GEO\n", encoding="utf-8")
                    realip.write_text("OLD REALIP\n", encoding="utf-8")
                    nft.write_text("OLD NFT\n", encoding="utf-8")
                    cfg = tmp / "edge.conf"
                    write_edge_config(
                        cfg,
                        geo=geo,
                        realip=realip,
                        nft=nft,
                        min_ipv4_count=2,
                        min_ipv6_count=2,
                    )

                    def _poisoned_fetch(
                        url: str,
                        bad_fam: int = family,
                        bad_val: str = bad_entry,
                    ) -> list[str]:
                        if "IPv6" in url:
                            ips = [
                                "2400:52e0:1500::1",
                                "2400:52e0:1500::2",
                            ]
                            if bad_fam == 6:
                                ips.append(bad_val)
                            return ips
                        ips = ["89.187.188.1", "89.187.188.2"]
                        if bad_fam == 4:
                            ips.append(bad_val)
                        return ips

                    with (
                        mock.patch.object(
                            mod, "fetch_json_list", _poisoned_fetch
                        ),
                        mock.patch.object(
                            mod.subprocess,
                            "run",
                            side_effect=AssertionError(
                                "must fail closed before nginx/nft commands"
                            ),
                        ),
                    ):
                        with self.assertRaises(ValueError) as ctx:
                            mod.main(["--config", str(cfg)])
                    self.assertIn(bad_entry, str(ctx.exception))
                    self.assertEqual(
                        geo.read_text(encoding="utf-8"), "OLD GEO\n"
                    )
                    self.assertEqual(
                        realip.read_text(encoding="utf-8"), "OLD REALIP\n"
                    )
                    self.assertEqual(
                        nft.read_text(encoding="utf-8"), "OLD NFT\n"
                    )

    def test_skip_fetch_rejects_invalid_cached_geo_and_preserves_nft(
        self,
    ) -> None:
        mod = load_update_bunny_ips_module()
        bad_cached_entries = [
            "0.0.0.0/0",
            "1.2.3.4/24",
            "10.0.0.1/32",
            "127.0.0.1/32",
            "240.0.0.1/32",
            "::/0",
            "fc00::/7",
            "fe80::1/128",
            "not-an-ip",
        ]
        for bad_entry in bad_cached_entries:
            with self.subTest(bad_entry=bad_entry):
                with tempfile.TemporaryDirectory() as tmp_str:
                    tmp = Path(tmp_str)
                    geo = tmp / "bunny-geo.conf"
                    realip = tmp / "bunny-realip.conf"
                    nft = tmp / "edge.nft"
                    geo.write_text(
                        "# cached\n"
                        "89.187.188.1/32 1;\n"
                        f"{bad_entry} 1;\n",
                        encoding="utf-8",
                    )
                    nft.write_text("OLD NFT\n", encoding="utf-8")
                    cfg = tmp / "edge.conf"
                    write_edge_config(
                        cfg,
                        geo=geo,
                        realip=realip,
                        nft=nft,
                        min_ipv4_count=None,
                        min_ipv6_count=None,
                    )
                    with (
                        mock.patch.object(
                            mod,
                            "fetch_json_list",
                            side_effect=AssertionError("must not fetch"),
                        ),
                        mock.patch.object(
                            mod.subprocess,
                            "run",
                            side_effect=AssertionError(
                                "must not run nft on bad cache"
                            ),
                        ),
                    ):
                        with self.assertRaises(ValueError) as ctx:
                            mod.main(["--config", str(cfg), "--skip-fetch"])
                    self.assertIn(bad_entry, str(ctx.exception))
                    self.assertEqual(
                        nft.read_text(encoding="utf-8"), "OLD NFT\n"
                    )

    def test_fetch_cache_skip_fetch_roundtrip_with_collapsed_cidrs(
        self,
    ) -> None:
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            cfg = tmp / "edge.conf"
            write_edge_config(
                cfg,
                geo=geo,
                realip=realip,
                nft=nft,
                extra_cidrs="198.51.100.7",
            )

            def _adjacent_fetch(url: str) -> list[str]:
                if "IPv6" in url:
                    return ["2a02:6ea0::/48", "2a02:6ea0:1::/48"]
                return ["89.187.188.0/24", "89.187.189.0/24"]

            with (
                mock.patch.object(mod, "fetch_json_list", _adjacent_fetch),
                mock.patch.object(
                    mod.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, "", ""),
                ),
            ):
                rc = mod.main(["--config", str(cfg)])

            self.assertEqual(rc, 0)
            geo_txt = geo.read_text(encoding="utf-8")
            self.assertIn("89.187.188.0/23 1;", geo_txt)
            self.assertIn("2a02:6ea0::/47 1;", geo_txt)
            nft_txt = nft.read_text(encoding="utf-8")
            self.assertIn("89.187.188.0/23", nft_txt)
            self.assertIn("2a02:6ea0::/47", nft_txt)
            self.assertIn("198.51.100.7/32", nft_txt)

            write_edge_config(
                cfg,
                geo=geo,
                realip=realip,
                nft=nft,
                extra_cidrs="198.51.100.8",
            )
            with (
                mock.patch.object(
                    mod,
                    "fetch_json_list",
                    side_effect=AssertionError("must not fetch"),
                ),
                mock.patch.object(
                    mod.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, "", ""),
                ),
            ):
                rc = mod.main(["--config", str(cfg), "--skip-fetch"])

            self.assertEqual(rc, 0)
            rebuilt_nft = nft.read_text(encoding="utf-8")
            self.assertIn("89.187.188.0/23", rebuilt_nft)
            self.assertIn("2a02:6ea0::/47", rebuilt_nft)
            self.assertIn("198.51.100.8/32", rebuilt_nft)
            self.assertNotIn("198.51.100.7/32", rebuilt_nft)

    def test_extra_cidrs_allows_private_and_lan_cidrs(self) -> None:
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            cfg = tmp / "edge.conf"
            write_edge_config(
                cfg,
                geo=geo,
                realip=realip,
                nft=nft,
                extra_cidrs="10.0.0.0/8, 192.168.1.10, fd00::/48",
            )

            def _public_fetch(url: str) -> list[str]:
                if "IPv6" in url:
                    return ["2400:52e0:1500::1"]
                return ["89.187.188.1"]

            with (
                mock.patch.object(mod, "fetch_json_list", _public_fetch),
                mock.patch.object(
                    mod.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, "", ""),
                ),
            ):
                rc = mod.main(["--config", str(cfg)])

            self.assertEqual(rc, 0)
            nft_txt = nft.read_text(encoding="utf-8")
            self.assertIn("10.0.0.0/8", nft_txt)
            self.assertIn("192.168.1.10/32", nft_txt)
            self.assertIn("fd00::/48", nft_txt)
            self.assertIn("89.187.188.1/32", nft_txt)
            self.assertIn("2400:52e0:1500::1/128", nft_txt)


if __name__ == "__main__":
    unittest.main()
