#!/usr/bin/env python3
"""Concurrency and locking tests for roles/nginx/files/update-bunny-ips.py."""

from __future__ import annotations

import fcntl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from tests.nginx_edge_test_helpers import (
    PausedFetchSession,
    load_update_bunny_ips_module,
    write_edge_config,
)


class TestUpdateBunnyIpsLocking(unittest.TestCase):
    """Exclusive flock contention and post-fetch locking behavior."""

    def test_main_acquires_exclusive_flock_and_waits_on_contention(
        self,
    ) -> None:
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            lock_file = tmp / ".update-bunny-ips.lock"
            cfg = tmp / "edge.conf"
            write_edge_config(
                cfg,
                geo=geo,
                realip=realip,
                nft=nft,
                bunny_enabled=False,
                firewall_enabled=False,
                firewall_allow_bunny=None,
                min_ipv4_count=None,
                min_ipv6_count=None,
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
                try:
                    self.assertFalse(done.wait(timeout=0.2))
                finally:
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
        mod = load_update_bunny_ips_module()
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
            write_edge_config(
                cfg,
                geo=geo,
                realip=realip,
                nft=nft,
                lock_file=lock_file,
            )

            probe_succeeded: list[bool] = []
            skip_errors: list[BaseException] = []
            skip_result: list[int] = []
            skip_done = threading.Event()
            nginx_updates: list[Path] = []
            nft_updates: list[Path] = []

            def _probe_lock(_url: str) -> None:
                with lock_file.open("a+", encoding="utf-8") as probe_handle:
                    fcntl.flock(
                        probe_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB
                    )
                    probe_succeeded.append(True)
                    fcntl.flock(probe_handle.fileno(), fcntl.LOCK_UN)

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
                mock.patch.object(
                    mod, "update_nginx_files", _mock_update_nginx
                ),
                mock.patch.object(mod, "update_nftables", _mock_update_nft),
                PausedFetchSession(
                    mod, cfg, on_fetch=_probe_lock
                ) as session,
            ):
                skip_thread = threading.Thread(target=_skip_worker)
                skip_thread.start()
                try:
                    self.assertTrue(skip_done.wait(timeout=2.0))
                finally:
                    skip_thread.join(timeout=5.0)

            assert session.worker is not None
            self.assertFalse(session.worker.is_alive())
            self.assertEqual(session.errors, [])
            self.assertEqual(session.results, [0])
            self.assertEqual(skip_errors, [])
            self.assertEqual(skip_result, [0])
            self.assertEqual(probe_succeeded, [True, True])
            self.assertEqual(nginx_updates, [geo])
            self.assertEqual(nft_updates, [nft, nft])


class TestUpdateBunnyIpsPostFetchReload(unittest.TestCase):
    """Post-fetch and post-lock config reload concurrency behavior."""

    def test_main_reloads_updated_extra_cidrs_after_fetch(self) -> None:
        mod = load_update_bunny_ips_module()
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
            write_edge_config(
                cfg,
                geo=geo,
                realip=realip,
                nft=nft,
                extra_cidrs="198.51.100.1",
            )

            with (
                mock.patch.object(
                    mod.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, "", ""),
                ),
                PausedFetchSession(mod, cfg) as session,
            ):
                write_edge_config(
                    cfg,
                    geo=geo,
                    realip=realip,
                    nft=nft,
                    extra_cidrs="203.0.113.9",
                )
                skip_rc = mod.main(["--config", str(cfg), "--skip-fetch"])
                self.assertEqual(skip_rc, 0)

            assert session.worker is not None
            self.assertFalse(session.worker.is_alive())
            self.assertEqual(session.errors, [])
            self.assertEqual(session.results, [0])
            nft_txt = nft.read_text(encoding="utf-8")
            self.assertIn("203.0.113.9/32", nft_txt)
            self.assertNotIn("198.51.100.1/32", nft_txt)
            self.assertIn("89.187.188.0/24", nft_txt)
            self.assertIn("2a02:6ea0::/48", nft_txt)

    def test_main_reloads_firewall_disabled_after_fetch(self) -> None:
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            cfg = tmp / "edge.conf"
            nft.write_text("OLD NFT\n", encoding="utf-8")
            write_edge_config(
                cfg,
                geo=geo,
                realip=realip,
                nft=nft,
                firewall_enabled=True,
            )

            with (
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
                PausedFetchSession(mod, cfg) as session,
            ):
                write_edge_config(
                    cfg,
                    geo=geo,
                    realip=realip,
                    nft=nft,
                    firewall_enabled=False,
                )
                nft.unlink()

            assert session.worker is not None
            self.assertFalse(session.worker.is_alive())
            self.assertEqual(session.errors, [])
            self.assertEqual(session.results, [0])
            self.assertFalse(nft.exists())
            self.assertIn("89.187.188.0/24 1;", geo.read_text(encoding="utf-8"))
            self.assertIn(
                "set_real_ip_from 89.187.188.0/24;",
                realip.read_text(encoding="utf-8"),
            )

    def test_main_reloads_bunny_disabled_after_fetch(self) -> None:
        mod = load_update_bunny_ips_module()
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
            write_edge_config(
                cfg,
                geo=geo,
                realip=realip,
                nft=nft,
                bunny_enabled=True,
                extra_cidrs="198.51.100.1",
            )

            with (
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
                PausedFetchSession(mod, cfg) as session,
            ):
                write_edge_config(
                    cfg,
                    geo=geo,
                    realip=realip,
                    nft=nft,
                    bunny_enabled=False,
                    extra_cidrs="203.0.113.7",
                )

            assert session.worker is not None
            self.assertFalse(session.worker.is_alive())
            self.assertEqual(session.errors, [])
            self.assertEqual(session.results, [0])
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
        mod = load_update_bunny_ips_module()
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
                    write_edge_config(
                        cfg,
                        geo=geo,
                        realip=realip,
                        nft=nft,
                        firewall_allow_bunny=initial,
                        extra_cidrs="198.51.100.5",
                    )

                    with (
                        mock.patch.object(
                            mod.subprocess,
                            "run",
                            return_value=subprocess.CompletedProcess(
                                [], 0, "", ""
                            ),
                        ),
                        PausedFetchSession(mod, cfg) as session,
                    ):
                        write_edge_config(
                            cfg,
                            geo=geo,
                            realip=realip,
                            nft=nft,
                            firewall_allow_bunny=updated,
                            extra_cidrs="198.51.100.5",
                        )

                    assert session.worker is not None
                    self.assertFalse(session.worker.is_alive())
                    self.assertEqual(session.errors, [])
                    self.assertEqual(session.results, [0])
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
        mod = load_update_bunny_ips_module()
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
                    write_edge_config(
                        cfg,
                        geo=old_geo,
                        realip=old_realip,
                        nft=old_nft,
                        lock_file=old_lock if explicit_lock else None,
                    )

                    with (
                        mock.patch.object(
                            mod.subprocess,
                            "run",
                            return_value=subprocess.CompletedProcess(
                                [], 0, "", ""
                            ),
                        ),
                        PausedFetchSession(mod, cfg) as session,
                    ):
                        with new_lock.open("a+", encoding="utf-8") as holder:
                            fcntl.flock(holder.fileno(), fcntl.LOCK_EX)
                            try:
                                write_edge_config(
                                    cfg,
                                    geo=new_geo,
                                    realip=new_realip,
                                    nft=new_nft,
                                    lock_file=(
                                        new_lock if explicit_lock else None
                                    ),
                                )
                                session.release()
                                # Worker must release old lock and wait on
                                # new lock.
                                self.assertFalse(
                                    session.worker_done.wait(timeout=0.2)
                                )
                                with old_lock.open(
                                    "a+", encoding="utf-8"
                                ) as probe:
                                    fcntl.flock(
                                        probe.fileno(),
                                        fcntl.LOCK_EX | fcntl.LOCK_NB,
                                    )
                                    fcntl.flock(probe.fileno(), fcntl.LOCK_UN)
                            finally:
                                fcntl.flock(holder.fileno(), fcntl.LOCK_UN)

                    assert session.worker is not None
                    self.assertFalse(session.worker.is_alive())
                    self.assertEqual(session.errors, [])
                    self.assertEqual(session.results, [0])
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
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            missing_cfg = tmp / "missing.conf"
            with self.assertRaises(FileNotFoundError):
                mod.main(["--config", str(missing_cfg)])

            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            cfg = tmp / "edge.conf"
            write_edge_config(cfg, geo=geo, realip=realip, nft=nft)

            with (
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
                PausedFetchSession(mod, cfg, capture_stderr=True) as session,
            ):
                cfg.unlink()

            assert session.worker is not None
            self.assertFalse(session.worker.is_alive())
            self.assertEqual(session.errors, [])
            self.assertEqual(session.results, [0])
            self.assertIn("WARNING", session.stderr)
            self.assertIn(str(cfg), session.stderr)
            self.assertFalse(geo.exists())
            self.assertFalse(realip.exists())
            self.assertFalse(nft.exists())

    def test_main_rechecks_sanity_floor_under_lock_after_fetch(self) -> None:
        mod = load_update_bunny_ips_module()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            geo = tmp / "bunny-geo.conf"
            realip = tmp / "bunny-realip.conf"
            nft = tmp / "edge.nft"
            cfg = tmp / "edge.conf"
            geo.write_text("OLD GEO\n", encoding="utf-8")
            realip.write_text("OLD REALIP\n", encoding="utf-8")
            nft.write_text("OLD NFT\n", encoding="utf-8")
            write_edge_config(
                cfg, geo=geo, realip=realip, nft=nft, min_ipv4_count=1
            )

            with (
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
                PausedFetchSession(mod, cfg) as session,
            ):
                write_edge_config(
                    cfg, geo=geo, realip=realip, nft=nft, min_ipv4_count=5
                )

            assert session.worker is not None
            self.assertFalse(session.worker.is_alive())
            self.assertEqual(len(session.errors), 1)
            self.assertIsInstance(session.errors[0], RuntimeError)
            self.assertIn("sanity floor", str(session.errors[0]))
            self.assertEqual(geo.read_text(encoding="utf-8"), "OLD GEO\n")
            self.assertEqual(realip.read_text(encoding="utf-8"), "OLD REALIP\n")
            self.assertEqual(nft.read_text(encoding="utf-8"), "OLD NFT\n")

    def test_main_unfetched_run_with_bunny_flipped_true_uses_cached_geo(
        self,
    ) -> None:
        mod = load_update_bunny_ips_module()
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
            write_edge_config(
                cfg,
                geo=geo,
                realip=realip,
                nft=nft,
                bunny_enabled=False,
                extra_cidrs="198.51.100.1",
                min_ipv4_count=None,
                min_ipv6_count=None,
            )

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
                    try:
                        self.assertFalse(done.wait(timeout=0.2))
                        write_edge_config(
                            cfg,
                            geo=geo,
                            realip=realip,
                            nft=nft,
                            bunny_enabled=True,
                            extra_cidrs="203.0.113.4",
                            min_ipv4_count=None,
                            min_ipv6_count=None,
                        )
                    finally:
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


if __name__ == "__main__":
    unittest.main()
