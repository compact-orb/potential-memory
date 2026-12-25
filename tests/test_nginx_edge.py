#!/usr/bin/env python3
"""Unit tests for roles/nginx Bunny CDN allowlist and nftables edge units."""

from __future__ import annotations

import fcntl
import importlib.util
import ipaddress
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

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


def _parse_unit_sections(path: Path) -> dict[str, list[tuple[str, str]]]:
    sections: dict[str, list[tuple[str, str]]] = {}
    current: str | None = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line[0] in ("#", ";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            sections.setdefault(current, [])
        elif "=" in line and current is not None:
            key, val = line.split("=", 1)
            sections[current].append((key.strip(), val.strip()))
    return sections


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
                return ["2001:db8::1"] if "IPv6" in url else ["198.51.100.1"]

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
            sections = _parse_unit_sections(path)
            for section, entries in sections.items():
                keys = [k for k, _ in entries]
                self.assertEqual(
                    keys,
                    sorted(keys),
                    msg=f"{name} [{section}] keys are not sorted",
                )

        svc = _parse_unit_sections(NGINX_FILES / "update-bunny-ips.service")
        svc_map = dict(svc["Service"])
        self.assertEqual(svc_map["CapabilityBoundingSet"], "CAP_NET_ADMIN")
        self.assertEqual(svc_map["NoNewPrivileges"], "yes")
        self.assertEqual(svc_map["ProtectSystem"], "strict")

        fw = _parse_unit_sections(NGINX_FILES / "nginx-edge-firewall.service")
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


if __name__ == "__main__":
    unittest.main()
