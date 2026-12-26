#!/usr/bin/env python3
"""Shared helpers for roles/nginx edge IP updater and nftables unit tests."""

from __future__ import annotations

import contextlib
import functools
import importlib.util
import io
import threading
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
NGINX_FILES = REPO_ROOT / "roles" / "nginx" / "files"
SCRIPT_PATH = NGINX_FILES / "update-bunny-ips.py"
RELOAD_SCRIPT_PATH = NGINX_FILES / "reload-nginx.sh"


@functools.lru_cache(maxsize=1)
def load_update_bunny_ips_module() -> Any:
    """Load roles/nginx/files/update-bunny-ips.py once per process."""
    spec = importlib.util.spec_from_file_location(
        "update_bunny_ips", SCRIPT_PATH
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _format_bool(value: bool | str) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return value


def write_edge_config(
    cfg_path: Path,
    *,
    geo: Path,
    realip: Path,
    nft: Path,
    bunny_enabled: bool | str = True,
    firewall_enabled: bool | str = True,
    firewall_allow_bunny: bool | str | None = True,
    extra_cidrs: str | None = None,
    min_ipv4_count: int | None = 1,
    min_ipv6_count: int | None = 1,
    lock_file: Path | None = None,
) -> None:
    """Write an update-bunny-ips.py config file with the given parameters."""
    lines = [
        f"BUNNY_ENABLED={_format_bool(bunny_enabled)}",
        f"FIREWALL_ENABLED={_format_bool(firewall_enabled)}",
    ]
    if firewall_allow_bunny is not None:
        lines.append(
            f"FIREWALL_ALLOW_BUNNY={_format_bool(firewall_allow_bunny)}"
        )
    if extra_cidrs is not None:
        lines.append(f"EXTRA_CIDRS={extra_cidrs}")
    if min_ipv4_count is not None:
        lines.append(f"MIN_IPV4_COUNT={min_ipv4_count}")
    if min_ipv6_count is not None:
        lines.append(f"MIN_IPV6_COUNT={min_ipv6_count}")
    lines.extend(
        [
            f"NGINX_BUNNY_GEO={geo}",
            f"NGINX_BUNNY_REALIP={realip}",
            f"NFT_RULESET={nft}",
        ]
    )
    if lock_file is not None:
        lines.append(f"LOCK_FILE={lock_file}")
    cfg_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class PausedFetchSession:
    """Run update-bunny-ips.py in a worker thread paused during remote fetch.

    Entering the context manager starts the worker and waits until it reaches
    ``fetch_json_list``. Exiting always releases the fetch barrier, joins the
    worker with a bounded timeout, and stops the ``fetch_json_list`` patch so
    failing assertions never hang CI or leak patches.
    """

    def __init__(
        self,
        mod: Any,
        cfg: Path,
        *,
        v4_ips: Sequence[str] = ("89.187.188.0/24",),
        v6_ips: Sequence[str] = ("2a02:6ea0::/48",),
        on_fetch: Callable[[str], None] | None = None,
        capture_stderr: bool = False,
        extra_args: Sequence[str] = (),
        timeout: float = 5.0,
    ) -> None:
        self._mod = mod
        self._cfg = cfg
        self._v4_ips = tuple(v4_ips)
        self._v6_ips = tuple(v6_ips)
        self._on_fetch = on_fetch
        self._capture_stderr = capture_stderr
        self._extra_args = tuple(extra_args)
        self._timeout = timeout

        self.fetch_started = threading.Event()
        self.release_fetch = threading.Event()
        self.worker_done = threading.Event()
        self.errors: list[BaseException] = []
        self.results: list[int] = []
        self._stderr_buf = io.StringIO()
        self._patcher: Any = None
        self.worker: threading.Thread | None = None

    @property
    def stderr(self) -> str:
        """Return stderr captured from the worker when capture_stderr=True."""
        return self._stderr_buf.getvalue()

    def release(self) -> None:
        """Allow the paused mock fetch to continue."""
        self.release_fetch.set()

    def _mock_fetch(self, url: str) -> list[str]:
        if self._on_fetch is not None:
            self._on_fetch(url)
        self.fetch_started.set()
        self.release_fetch.wait(timeout=self._timeout)
        if url == self._mod.DEFAULT_V6_URL:
            return list(self._v6_ips)
        return list(self._v4_ips)

    def _run_worker(self) -> None:
        args = ["--config", str(self._cfg), *self._extra_args]
        try:
            if self._capture_stderr:
                with contextlib.redirect_stderr(self._stderr_buf):
                    self.results.append(self._mod.main(args))
            else:
                self.results.append(self._mod.main(args))
        except BaseException as exc:
            self.errors.append(exc)
        finally:
            self.fetch_started.set()
            self.worker_done.set()

    def _cleanup(self) -> None:
        try:
            self.release_fetch.set()
            if self.worker is not None:
                self.worker.join(timeout=self._timeout)
        finally:
            if self._patcher is not None:
                self._patcher.stop()
                self._patcher = None

    def __enter__(self) -> PausedFetchSession:
        self._patcher = mock.patch.object(
            self._mod, "fetch_json_list", self._mock_fetch
        )
        self._patcher.start()
        self.worker = threading.Thread(target=self._run_worker)
        self.worker.start()
        if not self.fetch_started.wait(timeout=self._timeout):
            self._cleanup()
            raise AssertionError(
                "worker did not reach fetch_json_list before timeout"
            )
        return self

    def __exit__(self, *_exc_info: object) -> None:
        self._cleanup()
