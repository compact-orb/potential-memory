#!/usr/bin/env python3
"""Unit tests for roles/nginx Bunny CDN allowlist and nftables edge units."""

from __future__ import annotations

import contextlib
import fcntl
import importlib.util
import io
import ipaddress
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from tests.ansible_test_helpers import parse_unit_sections

REPO_ROOT = Path(__file__).resolve().parent.parent
NGINX_FILES = REPO_ROOT / "roles" / "nginx" / "files"
SCRIPT_PATH = NGINX_FILES / "update-bunny-ips.py"
RELOAD_SCRIPT_PATH = NGINX_FILES / "reload-nginx.sh"


def _load_module():
    spec = importlib.util.spec_from_file_location(
        "update_bunny_ips", SCRIPT_PATH
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestUpdateBunnyIps(unittest.TestCase):
    """Offline tests for Bunny CDN IP updater and nftables generator."""

    def test_config_parser_and_https_validation(self) -> None:
        mod = _load_module()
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
        mod = _load_module()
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
        mod = _load_module()
        with self.assertRaises(ValueError) as ctx:
            mod.parse_bool("maybe", "BUNNY_ENABLED")
        msg = str(ctx.exception)
        for token in ("true", "1", "yes", "false", "0", "no"):
            self.assertIn(token, msg)

        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self, size: int = -1) -> bytes:
                return b"x" * size

        class _FakeOpener:
            def open(self, _req, timeout: int = 30):
                return _FakeResp()

        with mock.patch.object(
            mod.urllib.request, "build_opener", return_value=_FakeOpener()
        ):
            with self.assertRaises(ValueError) as size_ctx:
                mod.fetch_json_list("https://api.bunny.net/oversized")
        size_msg = str(size_ctx.exception)
        self.assertIn(str(mod.MAX_RESPONSE_BYTES), size_msg)
        self.assertIn("2 MiB", size_msg)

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

    def test_main_updates_nginx_and_nft_and_collapses_cidrs(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            cfg = tmp / "edge.conf"
            cfg.write_text(
                "BUNNY_ENABLED=true\n"
                "FIREWALL_ENABLED=true\n"
                "FIREWALL_ALLOW_BUNNY=true\n"
                "EXTRA_CIDRS=203.0.113.10, 203.0.113.0/24\n"
                "MIN_IPV4_COUNT=2\n"
                "MIN_IPV6_COUNT=1\n"
                f"NGINX_BUNNY_GEO={geo}\n"
                f"NGINX_BUNNY_REALIP={realip}\n"
                f"NFT_RULESET={nft}\n",
                encoding="utf-8",
            )

            def _fake_fetch(url: str) -> list[str]:
                if "IPv6" in url:
                    return ["2400:52e0:1500::1", "2400:52e0:1500::2"]
                return ["89.187.188.1", "89.187.188.1", "89.187.188.2"]

            calls: list[list[str]] = []

            def _fake_run(cmd, **_kwargs):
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
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            geo.write_text("OLD GEO\n", encoding="utf-8")
            realip.write_text("OLD REALIP\n", encoding="utf-8")
            nft.write_text("OLD NFT\n", encoding="utf-8")
            cfg = tmp / "edge.conf"
            cfg.write_text(
                "BUNNY_ENABLED=true\n"
                "FIREWALL_ENABLED=true\n"
                "MIN_IPV4_COUNT=50\n"
                "MIN_IPV6_COUNT=10\n"
                f"NGINX_BUNNY_GEO={geo}\n"
                f"NGINX_BUNNY_REALIP={realip}\n"
                f"NFT_RULESET={nft}\n",
                encoding="utf-8",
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

    def test_nginx_test_failure_rolls_back_files(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            geo.write_text("GOOD GEO\n", encoding="utf-8")
            realip.write_text("GOOD REALIP\n", encoding="utf-8")

            def _fake_run(cmd, **_kwargs):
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

    def test_skip_fetch_rebuilds_nft_from_cached_geo(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            geo.write_text(
                "# cached\n89.187.188.1/32 1;\n", encoding="utf-8"
            )
            cfg = tmp / "edge.conf"
            cfg.write_text(
                "BUNNY_ENABLED=true\n"
                "FIREWALL_ENABLED=true\n"
                "FIREWALL_ALLOW_BUNNY=true\n"
                "EXTRA_CIDRS=198.51.100.7\n"
                f"NGINX_BUNNY_GEO={geo}\n"
                f"NGINX_BUNNY_REALIP={realip}\n"
                f"NFT_RULESET={nft}\n",
                encoding="utf-8",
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
        mod = _load_module()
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

            def _fail_apply(cmd, **_kwargs):
                if cmd[:3] == ["nft", "-c", "-f"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:2] == ["nft", "-f"]:
                    return subprocess.CompletedProcess(cmd, 1, "", "boom")
                raise AssertionError(f"unexpected cmd: {cmd}")

            with mock.patch.object(mod.subprocess, "run", _fail_apply):
                with self.assertRaisesRegex(RuntimeError, "nft -f failed"):
                    mod.update_nftables(nft, "NEW RULES\n")
            self.assertEqual(nft.read_text(encoding="utf-8"), "OLD RULES\n")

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

    def test_update_nginx_files_rolls_back_on_second_write_oserror(
        self,
    ) -> None:
        mod = _load_module()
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
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            geo.write_text("GOOD GEO\n", encoding="utf-8")
            realip.write_text("GOOD REALIP\n", encoding="utf-8")

            reload_rc = 1
            calls: list[list[str]] = []

            def _fake_run(cmd, **_kwargs):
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
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            geo.write_text("GOOD GEO\n", encoding="utf-8")
            realip.write_text("GOOD REALIP\n", encoding="utf-8")

            def _fake_run(cmd, **_kwargs):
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
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"

            reload_rc = 1

            def _fake_run(cmd, **_kwargs):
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
        mod = _load_module()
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

            def _fake_run(cmd, **_kwargs):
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
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            geo.write_text("GOOD GEO\n", encoding="utf-8")
            realip.write_text("GOOD REALIP\n", encoding="utf-8")

            def _fake_run(cmd, **_kwargs):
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
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            geo.write_text("GOOD GEO\n", encoding="utf-8")
            realip.write_text("GOOD REALIP\n", encoding="utf-8")

            def _fake_run(cmd, **_kwargs):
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
        mod = _load_module()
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
                        restore_fn=real_restore,
                    ) -> None:
                        if path == target:
                            raise OSError("geo restore failed")
                        restore_fn(path, old_content)

                    def _fake_run(cmd, stage: str = fail_stage, **_kwargs):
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

            def _fail_test(cmd, **_kwargs):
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

    def test_main_acquires_exclusive_flock_and_waits_on_contention(
        self,
    ) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            lock_file = tmp / ".update-bunny-ips.lock"
            cfg = tmp / "edge.conf"
            cfg.write_text(
                "BUNNY_ENABLED=false\n"
                "FIREWALL_ENABLED=false\n"
                f"NGINX_BUNNY_GEO={geo}\n"
                f"NGINX_BUNNY_REALIP={realip}\n"
                f"NFT_RULESET={nft}\n",
                encoding="utf-8",
            )

            done = threading.Event()
            errors: list[BaseException] = []
            result: list[int] = []

            def _worker() -> None:
                try:
                    result.append(mod.main(["--config", str(cfg)]))
                except BaseException as exc:
                    errors.append(exc)
                finally:
                    done.set()

            with lock_file.open("a+", encoding="utf-8") as holder:
                fcntl.flock(holder.fileno(), fcntl.LOCK_EX)
                worker = threading.Thread(target=_worker)
                worker.start()
                self.assertFalse(done.wait(timeout=0.2))
                fcntl.flock(holder.fileno(), fcntl.LOCK_UN)
                worker.join(timeout=5.0)

            self.assertFalse(worker.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(result, [0])

            # Lock must be released after main() completes.
            with lock_file.open("a+", encoding="utf-8") as check_handle:
                fcntl.flock(
                    check_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB
                )
                fcntl.flock(check_handle.fileno(), fcntl.LOCK_UN)

    def test_main_acquires_lock_after_fetch_allowing_concurrent_skip_fetch(
        self,
    ) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            lock_file = tmp / ".update-bunny-ips.lock"
            cfg = tmp / "edge.conf"
            geo.write_text(
                "# Managed by update-bunny-ips.py.\n"
                "89.187.188.0/24 1;\n"
                "2a02:6ea0::/48 1;\n",
                encoding="utf-8",
            )
            cfg.write_text(
                "BUNNY_ENABLED=true\n"
                "FIREWALL_ENABLED=true\n"
                "FIREWALL_ALLOW_BUNNY=true\n"
                "MIN_IPV4_COUNT=1\n"
                "MIN_IPV6_COUNT=1\n"
                f"NGINX_BUNNY_GEO={geo}\n"
                f"NGINX_BUNNY_REALIP={realip}\n"
                f"NFT_RULESET={nft}\n"
                f"LOCK_FILE={lock_file}\n",
                encoding="utf-8",
            )

            fetch_started = threading.Event()
            release_fetch = threading.Event()
            probe_succeeded: list[bool] = []
            fetch_errors: list[BaseException] = []
            fetch_result: list[int] = []
            skip_errors: list[BaseException] = []
            skip_result: list[int] = []
            skip_done = threading.Event()
            nginx_updates: list[Path] = []
            nft_updates: list[Path] = []

            def _mock_fetch(url: str) -> list[str]:
                with lock_file.open("a+", encoding="utf-8") as probe_handle:
                    fcntl.flock(
                        probe_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB
                    )
                    probe_succeeded.append(True)
                    fcntl.flock(probe_handle.fileno(), fcntl.LOCK_UN)
                fetch_started.set()
                release_fetch.wait(timeout=5.0)
                if url == mod.DEFAULT_V6_URL:
                    return ["2a02:6ea0::/48"]
                return ["89.187.188.0/24"]

            def _mock_update_nginx(
                g_path: Path,
                _r_path: Path,
                _geo_txt: str,
                _realip_txt: str,
            ) -> bool:
                nginx_updates.append(g_path)
                return True

            def _mock_update_nft(n_path: Path, _ruleset: str) -> bool:
                nft_updates.append(n_path)
                return True

            def _fetch_worker() -> None:
                try:
                    fetch_result.append(mod.main(["--config", str(cfg)]))
                except BaseException as exc:
                    fetch_errors.append(exc)
                finally:
                    fetch_started.set()

            def _skip_worker() -> None:
                try:
                    skip_result.append(
                        mod.main(["--config", str(cfg), "--skip-fetch"])
                    )
                except BaseException as exc:
                    skip_errors.append(exc)
                finally:
                    skip_done.set()

            with (
                mock.patch.object(mod, "fetch_json_list", _mock_fetch),
                mock.patch.object(
                    mod, "update_nginx_files", _mock_update_nginx
                ),
                mock.patch.object(mod, "update_nftables", _mock_update_nft),
            ):
                fetch_thread = threading.Thread(target=_fetch_worker)
                fetch_thread.start()
                self.assertTrue(fetch_started.wait(timeout=5.0))
                try:
                    skip_thread = threading.Thread(target=_skip_worker)
                    skip_thread.start()
                    self.assertTrue(skip_done.wait(timeout=2.0))
                    skip_thread.join(timeout=5.0)
                finally:
                    release_fetch.set()
                fetch_thread.join(timeout=5.0)

            self.assertFalse(fetch_thread.is_alive())
            self.assertEqual(fetch_errors, [])
            self.assertEqual(fetch_result, [0])
            self.assertEqual(skip_errors, [])
            self.assertEqual(skip_result, [0])
            self.assertEqual(probe_succeeded, [True, True])
            self.assertEqual(nginx_updates, [geo])
            self.assertEqual(nft_updates, [nft, nft])

    def test_main_reloads_updated_extra_cidrs_after_fetch(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            cfg = tmp / "edge.conf"
            geo.write_text(
                "# Managed by update-bunny-ips.py.\n"
                "89.187.188.0/24 1;\n"
                "2a02:6ea0::/48 1;\n",
                encoding="utf-8",
            )

            def _write_cfg(extra_cidr: str) -> None:
                cfg.write_text(
                    "BUNNY_ENABLED=true\n"
                    "FIREWALL_ENABLED=true\n"
                    "FIREWALL_ALLOW_BUNNY=true\n"
                    f"EXTRA_CIDRS={extra_cidr}\n"
                    "MIN_IPV4_COUNT=1\n"
                    "MIN_IPV6_COUNT=1\n"
                    f"NGINX_BUNNY_GEO={geo}\n"
                    f"NGINX_BUNNY_REALIP={realip}\n"
                    f"NFT_RULESET={nft}\n",
                    encoding="utf-8",
                )

            _write_cfg("198.51.100.1")

            fetch_started = threading.Event()
            release_fetch = threading.Event()
            errors: list[BaseException] = []
            results: list[int] = []

            def _mock_fetch(url: str) -> list[str]:
                fetch_started.set()
                release_fetch.wait(timeout=5.0)
                if url == mod.DEFAULT_V6_URL:
                    return ["2a02:6ea0::/48"]
                return ["89.187.188.0/24"]

            def _worker() -> None:
                try:
                    results.append(mod.main(["--config", str(cfg)]))
                except BaseException as exc:
                    errors.append(exc)
                finally:
                    fetch_started.set()

            with (
                mock.patch.object(mod, "fetch_json_list", _mock_fetch),
                mock.patch.object(
                    mod.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, "", ""),
                ),
            ):
                worker = threading.Thread(target=_worker)
                worker.start()
                self.assertTrue(fetch_started.wait(timeout=5.0))
                try:
                    _write_cfg("203.0.113.9")
                    skip_rc = mod.main(
                        ["--config", str(cfg), "--skip-fetch"]
                    )
                    self.assertEqual(skip_rc, 0)
                finally:
                    release_fetch.set()
                worker.join(timeout=5.0)

            self.assertFalse(worker.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(results, [0])
            nft_txt = nft.read_text(encoding="utf-8")
            self.assertIn("203.0.113.9/32", nft_txt)
            self.assertNotIn("198.51.100.1/32", nft_txt)
            self.assertIn("89.187.188.0/24", nft_txt)
            self.assertIn("2a02:6ea0::/48", nft_txt)

    def test_main_reloads_firewall_disabled_after_fetch(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            cfg = tmp / "edge.conf"
            nft.write_text("OLD NFT\n", encoding="utf-8")

            def _write_cfg(fw_enabled: str) -> None:
                cfg.write_text(
                    "BUNNY_ENABLED=true\n"
                    f"FIREWALL_ENABLED={fw_enabled}\n"
                    "FIREWALL_ALLOW_BUNNY=true\n"
                    "MIN_IPV4_COUNT=1\n"
                    "MIN_IPV6_COUNT=1\n"
                    f"NGINX_BUNNY_GEO={geo}\n"
                    f"NGINX_BUNNY_REALIP={realip}\n"
                    f"NFT_RULESET={nft}\n",
                    encoding="utf-8",
                )

            _write_cfg("true")

            fetch_started = threading.Event()
            release_fetch = threading.Event()
            errors: list[BaseException] = []
            results: list[int] = []

            def _mock_fetch(url: str) -> list[str]:
                fetch_started.set()
                release_fetch.wait(timeout=5.0)
                if url == mod.DEFAULT_V6_URL:
                    return ["2a02:6ea0::/48"]
                return ["89.187.188.0/24"]

            def _worker() -> None:
                try:
                    results.append(mod.main(["--config", str(cfg)]))
                except BaseException as exc:
                    errors.append(exc)
                finally:
                    fetch_started.set()

            with (
                mock.patch.object(mod, "fetch_json_list", _mock_fetch),
                mock.patch.object(
                    mod,
                    "update_nftables",
                    side_effect=AssertionError(
                        "must not update nft when firewall disabled"
                    ),
                ),
                mock.patch.object(
                    mod.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, "", ""),
                ),
            ):
                worker = threading.Thread(target=_worker)
                worker.start()
                self.assertTrue(fetch_started.wait(timeout=5.0))
                try:
                    _write_cfg("false")
                    nft.unlink()
                finally:
                    release_fetch.set()
                worker.join(timeout=5.0)

            self.assertFalse(worker.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(results, [0])
            self.assertFalse(nft.exists())
            self.assertIn("89.187.188.0/24 1;", geo.read_text(encoding="utf-8"))
            self.assertIn(
                "set_real_ip_from 89.187.188.0/24;",
                realip.read_text(encoding="utf-8"),
            )

    def test_main_reloads_bunny_disabled_after_fetch(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            cfg = tmp / "edge.conf"
            geo.write_text(
                "# cached\n89.187.189.0/24 1;\n", encoding="utf-8"
            )
            realip.write_text("OLD REALIP\n", encoding="utf-8")

            def _write_cfg(bunny_enabled: str, extra_cidr: str) -> None:
                cfg.write_text(
                    f"BUNNY_ENABLED={bunny_enabled}\n"
                    "FIREWALL_ENABLED=true\n"
                    "FIREWALL_ALLOW_BUNNY=true\n"
                    f"EXTRA_CIDRS={extra_cidr}\n"
                    "MIN_IPV4_COUNT=1\n"
                    "MIN_IPV6_COUNT=1\n"
                    f"NGINX_BUNNY_GEO={geo}\n"
                    f"NGINX_BUNNY_REALIP={realip}\n"
                    f"NFT_RULESET={nft}\n",
                    encoding="utf-8",
                )

            _write_cfg("true", "198.51.100.1")

            fetch_started = threading.Event()
            release_fetch = threading.Event()
            errors: list[BaseException] = []
            results: list[int] = []

            def _mock_fetch(url: str) -> list[str]:
                fetch_started.set()
                release_fetch.wait(timeout=5.0)
                if url == mod.DEFAULT_V6_URL:
                    return ["2a02:6ea0::/48"]
                return ["89.187.188.0/24"]

            def _worker() -> None:
                try:
                    results.append(mod.main(["--config", str(cfg)]))
                except BaseException as exc:
                    errors.append(exc)
                finally:
                    fetch_started.set()

            with (
                mock.patch.object(mod, "fetch_json_list", _mock_fetch),
                mock.patch.object(
                    mod,
                    "update_nginx_files",
                    side_effect=AssertionError(
                        "must not update nginx when BUNNY_ENABLED=false"
                    ),
                ),
                mock.patch.object(
                    mod.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, "", ""),
                ),
            ):
                worker = threading.Thread(target=_worker)
                worker.start()
                self.assertTrue(fetch_started.wait(timeout=5.0))
                try:
                    _write_cfg("false", "203.0.113.7")
                finally:
                    release_fetch.set()
                worker.join(timeout=5.0)

            self.assertFalse(worker.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(results, [0])
            self.assertEqual(
                geo.read_text(encoding="utf-8"),
                "# cached\n89.187.189.0/24 1;\n",
            )
            self.assertEqual(realip.read_text(encoding="utf-8"), "OLD REALIP\n")
            nft_txt = nft.read_text(encoding="utf-8")
            self.assertIn("203.0.113.7/32", nft_txt)
            self.assertIn("89.187.189.0/24", nft_txt)
            self.assertNotIn("89.187.188.0/24", nft_txt)
            self.assertNotIn("198.51.100.1/32", nft_txt)

    def test_main_reloads_firewall_allow_bunny_toggled_after_fetch(
        self,
    ) -> None:
        mod = _load_module()
        for initial, updated, expect_bunny in (
            ("true", "false", False),
            ("false", "true", True),
        ):
            with self.subTest(initial=initial, updated=updated):
                with tempfile.TemporaryDirectory() as tmp_str:
                    tmp = Path(tmp_str)
                    geo = tmp / "bunny-geo.conf"
                    realip = tmp / "bunny-realip.conf"
                    nft = tmp / "edge.nft"
                    cfg = tmp / "edge.conf"

                    def _write_cfg(allow_bunny: str) -> None:
                        cfg.write_text(
                            "BUNNY_ENABLED=true\n"
                            "FIREWALL_ENABLED=true\n"
                            f"FIREWALL_ALLOW_BUNNY={allow_bunny}\n"
                            "EXTRA_CIDRS=198.51.100.5\n"
                            "MIN_IPV4_COUNT=1\n"
                            "MIN_IPV6_COUNT=1\n"
                            f"NGINX_BUNNY_GEO={geo}\n"
                            f"NGINX_BUNNY_REALIP={realip}\n"
                            f"NFT_RULESET={nft}\n",
                            encoding="utf-8",
                        )

                    _write_cfg(initial)

                    fetch_started = threading.Event()
                    release_fetch = threading.Event()
                    errors: list[BaseException] = []
                    results: list[int] = []

                    def _mock_fetch(url: str) -> list[str]:
                        fetch_started.set()
                        release_fetch.wait(timeout=5.0)
                        if url == mod.DEFAULT_V6_URL:
                            return ["2a02:6ea0::/48"]
                        return ["89.187.188.0/24"]

                    def _worker() -> None:
                        try:
                            results.append(mod.main(["--config", str(cfg)]))
                        except BaseException as exc:
                            errors.append(exc)
                        finally:
                            fetch_started.set()

                    with (
                        mock.patch.object(mod, "fetch_json_list", _mock_fetch),
                        mock.patch.object(
                            mod.subprocess,
                            "run",
                            return_value=subprocess.CompletedProcess(
                                [], 0, "", ""
                            ),
                        ),
                    ):
                        worker = threading.Thread(target=_worker)
                        worker.start()
                        self.assertTrue(fetch_started.wait(timeout=5.0))
                        try:
                            _write_cfg(updated)
                        finally:
                            release_fetch.set()
                        worker.join(timeout=5.0)

                    self.assertFalse(worker.is_alive())
                    self.assertEqual(errors, [])
                    self.assertEqual(results, [0])
                    nft_txt = nft.read_text(encoding="utf-8")
                    self.assertIn("198.51.100.5/32", nft_txt)
                    if expect_bunny:
                        self.assertIn("89.187.188.0/24", nft_txt)
                        self.assertIn("2a02:6ea0::/48", nft_txt)
                    else:
                        self.assertNotIn("89.187.188.0/24", nft_txt)
                        self.assertNotIn("2a02:6ea0::/48", nft_txt)

    def test_main_reloads_changed_output_and_lock_paths_after_fetch(
        self,
    ) -> None:
        mod = _load_module()
        for explicit_lock in (False, True):
            with self.subTest(explicit_lock=explicit_lock):
                with tempfile.TemporaryDirectory() as tmp_str:
                    tmp = Path(tmp_str)
                    old_dir = tmp / "old"
                    new_dir = tmp / "new"
                    old_dir.mkdir()
                    new_dir.mkdir()
                    old_geo = old_dir / "bunny-geo.conf"
                    old_realip = old_dir / "bunny-realip.conf"
                    old_nft = old_dir / "edge.nft"
                    new_geo = new_dir / "bunny-geo.conf"
                    new_realip = new_dir / "bunny-realip.conf"
                    new_nft = new_dir / "edge.nft"
                    old_lock = (
                        tmp / "old.lock"
                        if explicit_lock
                        else old_dir / ".update-bunny-ips.lock"
                    )
                    new_lock = (
                        tmp / "new.lock"
                        if explicit_lock
                        else new_dir / ".update-bunny-ips.lock"
                    )
                    cfg = tmp / "edge.conf"

                    def _write_cfg(
                        g: Path,
                        r: Path,
                        n: Path,
                        lock_p: Path | None,
                    ) -> None:
                        lines = [
                            "BUNNY_ENABLED=true",
                            "FIREWALL_ENABLED=true",
                            "FIREWALL_ALLOW_BUNNY=true",
                            "MIN_IPV4_COUNT=1",
                            "MIN_IPV6_COUNT=1",
                            f"NGINX_BUNNY_GEO={g}",
                            f"NGINX_BUNNY_REALIP={r}",
                            f"NFT_RULESET={n}",
                        ]
                        if lock_p is not None:
                            lines.append(f"LOCK_FILE={lock_p}")
                        cfg.write_text(
                            "\n".join(lines) + "\n", encoding="utf-8"
                        )

                    _write_cfg(
                        old_geo,
                        old_realip,
                        old_nft,
                        old_lock if explicit_lock else None,
                    )

                    fetch_started = threading.Event()
                    release_fetch = threading.Event()
                    worker_done = threading.Event()
                    errors: list[BaseException] = []
                    results: list[int] = []

                    def _mock_fetch(url: str) -> list[str]:
                        fetch_started.set()
                        release_fetch.wait(timeout=5.0)
                        if url == mod.DEFAULT_V6_URL:
                            return ["2a02:6ea0::/48"]
                        return ["89.187.188.0/24"]

                    def _worker() -> None:
                        try:
                            results.append(mod.main(["--config", str(cfg)]))
                        except BaseException as exc:
                            errors.append(exc)
                        finally:
                            fetch_started.set()
                            worker_done.set()

                    with (
                        mock.patch.object(mod, "fetch_json_list", _mock_fetch),
                        mock.patch.object(
                            mod.subprocess,
                            "run",
                            return_value=subprocess.CompletedProcess(
                                [], 0, "", ""
                            ),
                        ),
                    ):
                        with new_lock.open("a+", encoding="utf-8") as holder:
                            fcntl.flock(holder.fileno(), fcntl.LOCK_EX)
                            worker = threading.Thread(target=_worker)
                            worker.start()
                            self.assertTrue(fetch_started.wait(timeout=5.0))
                            try:
                                _write_cfg(
                                    new_geo,
                                    new_realip,
                                    new_nft,
                                    new_lock if explicit_lock else None,
                                )
                            finally:
                                release_fetch.set()
                            # Worker must release old lock and wait on new lock.
                            self.assertFalse(worker_done.wait(timeout=0.2))
                            with old_lock.open("a+", encoding="utf-8") as probe:
                                fcntl.flock(
                                    probe.fileno(),
                                    fcntl.LOCK_EX | fcntl.LOCK_NB,
                                )
                                fcntl.flock(probe.fileno(), fcntl.LOCK_UN)
                            fcntl.flock(holder.fileno(), fcntl.LOCK_UN)
                            worker.join(timeout=5.0)

                    self.assertFalse(worker.is_alive())
                    self.assertEqual(errors, [])
                    self.assertEqual(results, [0])
                    self.assertFalse(old_geo.exists())
                    self.assertFalse(old_realip.exists())
                    self.assertFalse(old_nft.exists())
                    self.assertTrue(new_geo.is_file())
                    self.assertTrue(new_realip.is_file())
                    self.assertTrue(new_nft.is_file())
                    self.assertIn(
                        "89.187.188.0/24", new_nft.read_text(encoding="utf-8")
                    )

    def test_main_handles_deleted_config_during_fetch_vs_before_fetch(
        self,
    ) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            missing_cfg = tmp / "missing.conf"
            with self.assertRaises(FileNotFoundError):
                mod.main(["--config", str(missing_cfg)])

            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            cfg = tmp / "edge.conf"
            cfg.write_text(
                "BUNNY_ENABLED=true\n"
                "FIREWALL_ENABLED=true\n"
                "FIREWALL_ALLOW_BUNNY=true\n"
                "MIN_IPV4_COUNT=1\n"
                "MIN_IPV6_COUNT=1\n"
                f"NGINX_BUNNY_GEO={geo}\n"
                f"NGINX_BUNNY_REALIP={realip}\n"
                f"NFT_RULESET={nft}\n",
                encoding="utf-8",
            )

            fetch_started = threading.Event()
            release_fetch = threading.Event()
            errors: list[BaseException] = []
            results: list[int] = []
            stderr_buf = io.StringIO()

            def _mock_fetch(url: str) -> list[str]:
                fetch_started.set()
                release_fetch.wait(timeout=5.0)
                if url == mod.DEFAULT_V6_URL:
                    return ["2a02:6ea0::/48"]
                return ["89.187.188.0/24"]

            def _worker() -> None:
                try:
                    with contextlib.redirect_stderr(stderr_buf):
                        results.append(mod.main(["--config", str(cfg)]))
                except BaseException as exc:
                    errors.append(exc)
                finally:
                    fetch_started.set()

            with (
                mock.patch.object(mod, "fetch_json_list", _mock_fetch),
                mock.patch.object(
                    mod,
                    "update_nginx_files",
                    side_effect=AssertionError("must not write nginx"),
                ),
                mock.patch.object(
                    mod,
                    "update_nftables",
                    side_effect=AssertionError("must not write nft"),
                ),
            ):
                worker = threading.Thread(target=_worker)
                worker.start()
                self.assertTrue(fetch_started.wait(timeout=5.0))
                try:
                    cfg.unlink()
                finally:
                    release_fetch.set()
                worker.join(timeout=5.0)

            self.assertFalse(worker.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(results, [0])
            self.assertIn("WARNING", stderr_buf.getvalue())
            self.assertIn(str(cfg), stderr_buf.getvalue())
            self.assertFalse(geo.exists())
            self.assertFalse(realip.exists())
            self.assertFalse(nft.exists())

    def test_main_rechecks_sanity_floor_under_lock_after_fetch(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            cfg = tmp / "edge.conf"
            geo.write_text("OLD GEO\n", encoding="utf-8")
            realip.write_text("OLD REALIP\n", encoding="utf-8")
            nft.write_text("OLD NFT\n", encoding="utf-8")

            def _write_cfg(min_v4: int) -> None:
                cfg.write_text(
                    "BUNNY_ENABLED=true\n"
                    "FIREWALL_ENABLED=true\n"
                    "FIREWALL_ALLOW_BUNNY=true\n"
                    f"MIN_IPV4_COUNT={min_v4}\n"
                    "MIN_IPV6_COUNT=1\n"
                    f"NGINX_BUNNY_GEO={geo}\n"
                    f"NGINX_BUNNY_REALIP={realip}\n"
                    f"NFT_RULESET={nft}\n",
                    encoding="utf-8",
                )

            _write_cfg(1)

            fetch_started = threading.Event()
            release_fetch = threading.Event()
            errors: list[BaseException] = []

            def _mock_fetch(url: str) -> list[str]:
                fetch_started.set()
                release_fetch.wait(timeout=5.0)
                if url == mod.DEFAULT_V6_URL:
                    return ["2a02:6ea0::/48"]
                return ["89.187.188.0/24"]

            def _worker() -> None:
                try:
                    mod.main(["--config", str(cfg)])
                except BaseException as exc:
                    errors.append(exc)
                finally:
                    fetch_started.set()

            with (
                mock.patch.object(mod, "fetch_json_list", _mock_fetch),
                mock.patch.object(
                    mod,
                    "update_nginx_files",
                    side_effect=AssertionError("must fail closed"),
                ),
                mock.patch.object(
                    mod,
                    "update_nftables",
                    side_effect=AssertionError("must fail closed"),
                ),
            ):
                worker = threading.Thread(target=_worker)
                worker.start()
                self.assertTrue(fetch_started.wait(timeout=5.0))
                try:
                    _write_cfg(5)
                finally:
                    release_fetch.set()
                worker.join(timeout=5.0)

            self.assertFalse(worker.is_alive())
            self.assertEqual(len(errors), 1)
            self.assertIsInstance(errors[0], RuntimeError)
            self.assertIn("sanity floor", str(errors[0]))
            self.assertEqual(geo.read_text(encoding="utf-8"), "OLD GEO\n")
            self.assertEqual(realip.read_text(encoding="utf-8"), "OLD REALIP\n")
            self.assertEqual(nft.read_text(encoding="utf-8"), "OLD NFT\n")

    def test_main_unfetched_run_with_bunny_flipped_true_uses_cached_geo(
        self,
    ) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            lock_file = tmp / ".update-bunny-ips.lock"
            cfg = tmp / "edge.conf"
            geo.write_text(
                "# cached\n89.187.188.0/24 1;\n2a02:6ea0::/48 1;\n",
                encoding="utf-8",
            )
            realip.write_text("CACHED REALIP\n", encoding="utf-8")

            def _write_cfg(bunny_enabled: str, extra_cidr: str) -> None:
                cfg.write_text(
                    f"BUNNY_ENABLED={bunny_enabled}\n"
                    "FIREWALL_ENABLED=true\n"
                    "FIREWALL_ALLOW_BUNNY=true\n"
                    f"EXTRA_CIDRS={extra_cidr}\n"
                    f"NGINX_BUNNY_GEO={geo}\n"
                    f"NGINX_BUNNY_REALIP={realip}\n"
                    f"NFT_RULESET={nft}\n",
                    encoding="utf-8",
                )

            _write_cfg("false", "198.51.100.1")

            done = threading.Event()
            errors: list[BaseException] = []
            results: list[int] = []

            def _worker() -> None:
                try:
                    results.append(mod.main(["--config", str(cfg)]))
                except BaseException as exc:
                    errors.append(exc)
                finally:
                    done.set()

            with (
                mock.patch.object(
                    mod,
                    "fetch_json_list",
                    side_effect=AssertionError("must not fetch"),
                ),
                mock.patch.object(
                    mod,
                    "update_nginx_files",
                    side_effect=AssertionError(
                        "must not overwrite nginx on unfetched run"
                    ),
                ),
                mock.patch.object(
                    mod.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, "", ""),
                ),
            ):
                with lock_file.open("a+", encoding="utf-8") as holder:
                    fcntl.flock(holder.fileno(), fcntl.LOCK_EX)
                    worker = threading.Thread(target=_worker)
                    worker.start()
                    self.assertFalse(done.wait(timeout=0.2))
                    _write_cfg("true", "203.0.113.4")
                    fcntl.flock(holder.fileno(), fcntl.LOCK_UN)
                    worker.join(timeout=5.0)

            self.assertFalse(worker.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(results, [0])
            self.assertEqual(
                realip.read_text(encoding="utf-8"), "CACHED REALIP\n"
            )
            nft_txt = nft.read_text(encoding="utf-8")
            self.assertIn("203.0.113.4/32", nft_txt)
            self.assertNotIn("198.51.100.1/32", nft_txt)
            self.assertIn("89.187.188.0/24", nft_txt)
            self.assertIn("2a02:6ea0::/48", nft_txt)

    def test_parse_bunny_networks_rejects_invalid_and_non_public_cidrs(
        self,
    ) -> None:
        mod = _load_module()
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
        mod = _load_module()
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
                    cfg.write_text(
                        "BUNNY_ENABLED=true\n"
                        "FIREWALL_ENABLED=true\n"
                        "FIREWALL_ALLOW_BUNNY=true\n"
                        "MIN_IPV4_COUNT=2\n"
                        "MIN_IPV6_COUNT=2\n"
                        f"NGINX_BUNNY_GEO={geo}\n"
                        f"NGINX_BUNNY_REALIP={realip}\n"
                        f"NFT_RULESET={nft}\n",
                        encoding="utf-8",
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
        mod = _load_module()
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
                    cfg.write_text(
                        "BUNNY_ENABLED=true\n"
                        "FIREWALL_ENABLED=true\n"
                        "FIREWALL_ALLOW_BUNNY=true\n"
                        f"NGINX_BUNNY_GEO={geo}\n"
                        f"NGINX_BUNNY_REALIP={realip}\n"
                        f"NFT_RULESET={nft}\n",
                        encoding="utf-8",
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
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            cfg = tmp / "edge.conf"

            def _write_cfg(extra_cidr: str) -> None:
                cfg.write_text(
                    "BUNNY_ENABLED=true\n"
                    "FIREWALL_ENABLED=true\n"
                    "FIREWALL_ALLOW_BUNNY=true\n"
                    f"EXTRA_CIDRS={extra_cidr}\n"
                    "MIN_IPV4_COUNT=1\n"
                    "MIN_IPV6_COUNT=1\n"
                    f"NGINX_BUNNY_GEO={geo}\n"
                    f"NGINX_BUNNY_REALIP={realip}\n"
                    f"NFT_RULESET={nft}\n",
                    encoding="utf-8",
                )

            _write_cfg("198.51.100.7")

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

            _write_cfg("198.51.100.8")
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
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            cfg = tmp / "edge.conf"
            cfg.write_text(
                "BUNNY_ENABLED=true\n"
                "FIREWALL_ENABLED=true\n"
                "FIREWALL_ALLOW_BUNNY=true\n"
                "EXTRA_CIDRS=10.0.0.0/8, 192.168.1.10, fd00::/48\n"
                "MIN_IPV4_COUNT=1\n"
                "MIN_IPV6_COUNT=1\n"
                f"NGINX_BUNNY_GEO={geo}\n"
                f"NGINX_BUNNY_REALIP={realip}\n"
                f"NFT_RULESET={nft}\n",
                encoding="utf-8",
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
