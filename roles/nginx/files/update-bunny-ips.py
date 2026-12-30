#!/usr/bin/env python3
"""Sync Bunny CDN edge IPs and extra CIDRs into NGINX and nftables."""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import ipaddress
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from http.client import HTTPException, HTTPMessage
from pathlib import Path
from typing import IO, NamedTuple

DEFAULT_CONFIG = Path("/etc/nginx/edge-firewall.conf")
DEFAULT_V4_URL = "https://api.bunny.net/system/edgeserverlist"
DEFAULT_V6_URL = "https://api.bunny.net/system/edgeserverlist/IPv6"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MIN_BUNNY_IPV4_PREFIX = 24
MIN_BUNNY_IPV6_PREFIX = 48

ALLOWED_KEYS = frozenset(
    {
        "BUNNY_ENABLED",
        "FIREWALL_ENABLED",
        "FIREWALL_ALLOW_BUNNY",
        "EXTRA_CIDRS",
        "LOCK_FILE",
        "BUNNY_IPV4_URL",
        "BUNNY_IPV6_URL",
        "MIN_IPV4_COUNT",
        "MIN_IPV6_COUNT",
        "NGINX_BUNNY_GEO",
        "NGINX_BUNNY_REALIP",
        "NFT_RULESET",
    }
)


def parse_bool(value: str, key: str) -> bool:
    low = value.strip().lower()
    if low in ("true", "1", "yes"):
        return True
    if low in ("false", "0", "no"):
        return False
    raise ValueError(
        f"Invalid boolean for {key}: {value!r} "
        "(expected one of: true, 1, yes, false, 0, no)"
    )


def parse_nonneg_int(value: str, key: str) -> int:
    raw = value.strip()
    if not raw.isdigit():
        raise ValueError(f"Invalid non-negative integer for {key}: {value!r}")
    return int(raw)


def load_config(path: Path) -> dict[str, str]:
    cfg: dict[str, str] = {}
    for lineno, raw in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f"{path}:{lineno}: missing '='")
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if key not in ALLOWED_KEYS:
            raise ValueError(f"{path}:{lineno}: disallowed key {key!r}")
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        cfg[key] = val
    return cfg


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        if not newurl.startswith("https://"):
            raise ValueError(f"Refusing non-HTTPS redirect: {newurl!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_json_list(
    url: str, *, retries: int = 3, timeout: int = 30
) -> list[str]:
    if not url.startswith("https://"):
        raise ValueError(f"Refusing non-HTTPS URL: {url!r}")
    opener = urllib.request.build_opener(_HttpsOnlyRedirectHandler())
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    delay = 2.0
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            with opener.open(req, timeout=timeout) as resp:
                body = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(body) > MAX_RESPONSE_BYTES:
                raise ValueError(
                    f"Response from {url} exceeds {MAX_RESPONSE_BYTES} "
                    "byte (2 MiB) limit"
                )
            data = json.loads(body.decode("utf-8"))
            if not isinstance(data, list) or not all(
                isinstance(item, str) for item in data
            ):
                raise ValueError(f"Expected JSON string list from {url}")
            return data
        except (
            HTTPException,
            urllib.error.URLError,
            TimeoutError,
            OSError,
            ValueError,
        ) as e:
            last_err = e
            if isinstance(e, ValueError):
                raise
            if attempt < retries:
                time.sleep(delay)
                delay *= 2
    raise RuntimeError(f"Failed to fetch {url}: {last_err}")


def _parse_network_list(
    entries: list[str],
    *,
    family: int | None = None,
    strict: bool = False,
    validator: Callable[
        [ipaddress.IPv4Network | ipaddress.IPv6Network, str], None
    ]
    | None = None,
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for raw in entries:
        item = raw.strip()
        if not item:
            continue
        net = ipaddress.ip_network(item, strict=strict)
        if family is not None and net.version != family:
            raise ValueError(
                f"Expected IPv{family} address/CIDR, got {item!r}"
            )
        if validator is not None:
            validator(net, item)
        if isinstance(net, ipaddress.IPv4Network):
            v4.append(net)
        else:
            v6.append(net)
    return (
        list(ipaddress.collapse_addresses(v4)),
        list(ipaddress.collapse_addresses(v6)),
    )


def parse_networks(
    entries: list[str], *, family: int | None = None
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    return _parse_network_list(entries, family=family, strict=False)


def _validate_bunny_network(
    net: ipaddress.IPv4Network | ipaddress.IPv6Network,
    raw_item: str,
    *,
    enforce_min_prefix: bool = True,
) -> None:
    if net.prefixlen == 0:
        raise ValueError(
            f"Bunny feed IPv{net.version} CIDR prefix too broad "
            f"(/0): {raw_item!r}"
        )
    if enforce_min_prefix:
        min_prefix = (
            MIN_BUNNY_IPV4_PREFIX
            if isinstance(net, ipaddress.IPv4Network)
            else MIN_BUNNY_IPV6_PREFIX
        )
        if net.prefixlen < min_prefix:
            raise ValueError(
                f"Bunny feed IPv{net.version} CIDR prefix too broad "
                f"(< /{min_prefix}): {raw_item!r}"
            )
    if (
        not net.is_global
        or net.is_private
        or net.is_loopback
        or net.is_link_local
        or net.is_multicast
        or net.is_reserved
        or net.is_unspecified
    ):
        raise ValueError(
            f"Bunny feed CIDR is not a public global network: {raw_item!r}"
        )


def parse_bunny_networks(
    entries: list[str],
    *,
    family: int | None = None,
    enforce_min_prefix: bool = True,
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    def _validate(
        net: ipaddress.IPv4Network | ipaddress.IPv6Network,
        raw_item: str,
    ) -> None:
        _validate_bunny_network(
            net, raw_item, enforce_min_prefix=enforce_min_prefix
        )

    return _parse_network_list(
        entries, family=family, strict=True, validator=_validate
    )


def read_cached_geo(
    geo_path: Path,
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    if not geo_path.is_file():
        return [], []
    entries: list[str] = []
    for raw in geo_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        token = line.split()[0]
        entries.append(token)
    # Cached entries are written after ipaddress.collapse_addresses merges
    # adjacent ranges, so they can be broader than MIN_BUNNY_IPV4_PREFIX or
    # MIN_BUNNY_IPV6_PREFIX. Strict CIDR syntax and _validate_bunny_network
    # (/0 rejection and public global network checks) still apply.
    return parse_bunny_networks(entries, enforce_min_prefix=False)


def render_bunny_geo(
    v4: list[ipaddress.IPv4Network], v6: list[ipaddress.IPv6Network]
) -> str:
    lines = ["# Managed by update-bunny-ips.py."]
    lines.extend(f"{net} 1;" for net in v4)
    lines.extend(f"{net} 1;" for net in v6)
    return "\n".join(lines) + "\n"


def render_bunny_realip(
    v4: list[ipaddress.IPv4Network], v6: list[ipaddress.IPv6Network]
) -> str:
    lines = ["# Managed by update-bunny-ips.py."]
    lines.extend(f"set_real_ip_from {net};" for net in v4)
    lines.extend(f"set_real_ip_from {net};" for net in v6)
    return "\n".join(lines) + "\n"


def render_nft_ruleset(
    v4: list[ipaddress.IPv4Network], v6: list[ipaddress.IPv6Network]
) -> str:
    if not v4 and not v6:
        raise ValueError(
            "Refusing to render empty port-443 nftables ruleset; "
            "configure EXTRA_CIDRS or enable FIREWALL_ALLOW_BUNNY "
            "with a populated NGINX_BUNNY_GEO cache"
        )
    lines = [
        "# Managed by update-bunny-ips.py.",
        # Declare the table before deleting it so `nft -f` is idempotent on
        # first load and replaces the ruleset atomically on reload.
        "table inet nginx_edge_filter",
        "delete table inet nginx_edge_filter",
        "table inet nginx_edge_filter {",
        "    set allowed_v4 {",
        "        type ipv4_addr",
        "        flags interval",
    ]
    if v4:
        elems = ", ".join(str(net) for net in v4)
        lines.append(f"        elements = {{ {elems} }}")
    lines.extend(
        [
            "    }",
            "    set allowed_v6 {",
            "        type ipv6_addr",
            "        flags interval",
        ]
    )
    if v6:
        elems = ", ".join(str(net) for net in v6)
        lines.append(f"        elements = {{ {elems} }}")
    lines.extend(
        [
            "    }",
            "    chain input {",
            "        type filter hook input priority filter; policy accept;",
            '        iifname "lo" accept',
            "        ct state established,related accept",
            "        tcp dport 443 ip saddr @allowed_v4 accept",
            "        tcp dport 443 ip6 saddr @allowed_v6 accept",
            "        tcp dport 443 drop",
            "    }",
            "}",
        ]
    )
    return "\n".join(lines) + "\n"


@contextlib.contextmanager
def _staged_temp_file(
    path: Path, content: str, mode: int = 0o644
) -> Iterator[str]:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, mode)
        yield tmp_name
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def atomic_write(path: Path, content: str, mode: int = 0o644) -> None:
    with _staged_temp_file(path, content, mode=mode) as tmp_name:
        os.replace(tmp_name, path)


def _nginx_is_active() -> bool:
    res = subprocess.run(
        ["systemctl", "is-active", "--quiet", "nginx.service"],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return res.returncode == 0


def _restore_file(path: Path, old_content: str | None) -> None:
    if old_content is not None:
        atomic_write(path, old_content)
    else:
        path.unlink(missing_ok=True)


def _rollback_nginx_files(
    geo_path: Path,
    old_geo: str | None,
    realip_path: Path,
    old_realip: str | None,
) -> list[tuple[Path, OSError]]:
    failures: list[tuple[Path, OSError]] = []
    for path, old_content in (
        (geo_path, old_geo),
        (realip_path, old_realip),
    ):
        try:
            _restore_file(path, old_content)
        except OSError as exc:
            failures.append((path, exc))
            print(
                f"WARNING: failed to restore {path} during rollback: {exc}",
                file=sys.stderr,
            )
    return failures


def _format_nginx_rollback_error(
    action: str, stderr: str, failures: list[tuple[Path, OSError]]
) -> str:
    if not failures:
        return f"{action}; rolled back:\n{stderr}"
    failed_paths = ", ".join(str(path) for path, _ in failures)
    return (
        f"{action}; rollback incomplete "
        f"(failed to restore: {failed_paths}):\n{stderr}"
    )


def update_nginx_files(
    geo_path: Path, realip_path: Path, geo_text: str, realip_text: str
) -> bool:
    old_geo = (
        geo_path.read_text(encoding="utf-8") if geo_path.exists() else None
    )
    old_realip = (
        realip_path.read_text(encoding="utf-8")
        if realip_path.exists()
        else None
    )
    if old_geo == geo_text and old_realip == realip_text:
        return False

    try:
        atomic_write(geo_path, geo_text)
        atomic_write(realip_path, realip_text)
        if _nginx_is_active():
            test = subprocess.run(
                ["nginx", "-t"],
                capture_output=True,
                text=True,
                check=False,
            )
            if test.returncode != 0:
                failures = _rollback_nginx_files(
                    geo_path, old_geo, realip_path, old_realip
                )
                raise RuntimeError(
                    _format_nginx_rollback_error(
                        "nginx -t failed", test.stderr, failures
                    )
                )
            reload_res = subprocess.run(
                ["systemctl", "reload", "nginx.service"],
                capture_output=True,
                text=True,
                check=False,
            )
            if reload_res.returncode != 0:
                failures = _rollback_nginx_files(
                    geo_path, old_geo, realip_path, old_realip
                )
                raise RuntimeError(
                    _format_nginx_rollback_error(
                        "systemctl reload nginx.service failed",
                        reload_res.stderr,
                        failures,
                    )
                )
    except OSError:
        _rollback_nginx_files(geo_path, old_geo, realip_path, old_realip)
        raise
    return True


def update_nftables(nft_path: Path, ruleset_text: str) -> bool:
    if nft_path.exists():
        old_text = nft_path.read_text(encoding="utf-8")
        if old_text == ruleset_text:
            return False

    with _staged_temp_file(nft_path, ruleset_text, mode=0o644) as tmp_name:
        check = subprocess.run(
            ["nft", "-c", "-f", tmp_name],
            capture_output=True,
            text=True,
            check=False,
        )
        if check.returncode != 0:
            raise RuntimeError(f"nft -c failed:\n{check.stderr}")
        apply_res = subprocess.run(
            ["nft", "-f", tmp_name],
            capture_output=True,
            text=True,
            check=False,
        )
        if apply_res.returncode != 0:
            raise RuntimeError(f"nft -f failed:\n{apply_res.stderr}")
        os.replace(tmp_name, nft_path)
    return True


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="update-bunny-ips.py",
        description=(
            "Fetch Bunny CDN edge IPs, combine with extra CIDRs, and "
            "atomically update NGINX allowlists and nftables port-443 rules."
        ),
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG,
        help=f"Config file path (default: {DEFAULT_CONFIG})",
    )
    parser.add_argument(
        "--lock-file",
        type=Path,
        default=None,
        help=(
            "Exclusive lock file path "
            "(default: .update-bunny-ips.lock beside NGINX_BUNNY_GEO)"
        ),
    )
    parser.add_argument(
        "--skip-fetch",
        action="store_true",
        help=(
            "Skip network fetch and read cached Bunny geo file when "
            "firewall allows Bunny IPs"
        ),
    )
    return parser.parse_args(argv)


class EdgeConfig(NamedTuple):
    bunny_enabled: bool
    fw_enabled: bool
    fw_allow_bunny: bool
    v4_url: str
    v6_url: str
    min_v4: int
    min_v6: int
    geo_path: Path
    realip_path: Path
    nft_path: Path
    lock_path: Path
    extra_v4: list[ipaddress.IPv4Network]
    extra_v6: list[ipaddress.IPv6Network]


def parse_config(
    path: Path, lock_file: Path | None = None
) -> EdgeConfig:
    cfg = load_config(path)
    bunny_enabled = parse_bool(
        cfg.get("BUNNY_ENABLED", "false"), "BUNNY_ENABLED"
    )
    fw_enabled = parse_bool(
        cfg.get("FIREWALL_ENABLED", "false"), "FIREWALL_ENABLED"
    )
    fw_allow_bunny = parse_bool(
        cfg.get("FIREWALL_ALLOW_BUNNY", "true"), "FIREWALL_ALLOW_BUNNY"
    )
    v4_url = cfg.get("BUNNY_IPV4_URL", DEFAULT_V4_URL)
    v6_url = cfg.get("BUNNY_IPV6_URL", DEFAULT_V6_URL)
    min_v4 = parse_nonneg_int(
        cfg.get("MIN_IPV4_COUNT", "50"), "MIN_IPV4_COUNT"
    )
    min_v6 = parse_nonneg_int(
        cfg.get("MIN_IPV6_COUNT", "10"), "MIN_IPV6_COUNT"
    )
    geo_path = Path(cfg.get("NGINX_BUNNY_GEO", "/etc/nginx/bunny-geo.conf"))
    realip_path = Path(
        cfg.get("NGINX_BUNNY_REALIP", "/etc/nginx/bunny-realip.conf")
    )
    nft_path = Path(
        cfg.get("NFT_RULESET", "/etc/nftables.d/nginx-edge-filter.nft")
    )
    if lock_file is not None:
        lock_path = lock_file
    elif cfg.get("LOCK_FILE"):
        lock_path = Path(cfg["LOCK_FILE"])
    else:
        lock_path = geo_path.parent / ".update-bunny-ips.lock"
    extra_raw = [
        item.strip()
        for item in cfg.get("EXTRA_CIDRS", "").split(",")
        if item.strip()
    ]
    extra_v4, extra_v6 = parse_networks(extra_raw)
    return EdgeConfig(
        bunny_enabled=bunny_enabled,
        fw_enabled=fw_enabled,
        fw_allow_bunny=fw_allow_bunny,
        v4_url=v4_url,
        v6_url=v6_url,
        min_v4=min_v4,
        min_v6=min_v6,
        geo_path=geo_path,
        realip_path=realip_path,
        nft_path=nft_path,
        lock_path=lock_path,
        extra_v4=extra_v4,
        extra_v6=extra_v6,
    )


def _check_bunny_sanity_floor(
    bunny_v4: list[ipaddress.IPv4Network],
    bunny_v6: list[ipaddress.IPv6Network],
    min_v4: int,
    min_v6: int,
) -> None:
    if len(bunny_v4) < min_v4 or len(bunny_v6) < min_v6:
        raise RuntimeError(
            f"Bunny IP sanity floor failed: "
            f"v4={len(bunny_v4)} (min {min_v4}), "
            f"v6={len(bunny_v6)} (min {min_v6})"
        )


@contextlib.contextmanager
def _exclusive_lock(lock_path: Path) -> Iterator[None]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as lock_handle:
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)


def _apply_config(
    cfg: EdgeConfig,
    *,
    fetched_bunny: bool,
    bunny_v4: list[ipaddress.IPv4Network],
    bunny_v6: list[ipaddress.IPv6Network],
) -> None:
    effective_v4 = bunny_v4
    effective_v6 = bunny_v6
    if fetched_bunny and cfg.bunny_enabled:
        _check_bunny_sanity_floor(
            effective_v4, effective_v6, cfg.min_v4, cfg.min_v6
        )
        update_nginx_files(
            cfg.geo_path,
            cfg.realip_path,
            render_bunny_geo(effective_v4, effective_v6),
            render_bunny_realip(effective_v4, effective_v6),
        )
    elif cfg.fw_enabled and cfg.fw_allow_bunny:
        effective_v4, effective_v6 = read_cached_geo(cfg.geo_path)

    if cfg.fw_enabled:
        combined_v4 = list(cfg.extra_v4)
        combined_v6 = list(cfg.extra_v6)
        if cfg.fw_allow_bunny:
            combined_v4.extend(effective_v4)
            combined_v6.extend(effective_v6)
        collapsed_v4 = list(ipaddress.collapse_addresses(combined_v4))
        collapsed_v6 = list(ipaddress.collapse_addresses(combined_v6))
        ruleset = render_nft_ruleset(collapsed_v4, collapsed_v6)
        update_nftables(cfg.nft_path, ruleset)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    initial_cfg = parse_config(args.config, args.lock_file)

    fetched_bunny = False
    bunny_v4: list[ipaddress.IPv4Network] = []
    bunny_v6: list[ipaddress.IPv6Network] = []
    # Defer fcntl.flock acquisition until after HTTP fetches and sanity-floor
    # checks so slow network fetches do not block concurrent --skip-fetch runs
    # (such as Ansible runs from roles/nginx/tasks/base_setup.yml or manual
    # operator invocations).
    if initial_cfg.bunny_enabled and not args.skip_fetch:
        raw_v4 = fetch_json_list(initial_cfg.v4_url)
        raw_v6 = fetch_json_list(initial_cfg.v6_url)
        bunny_v4, _ = parse_bunny_networks(raw_v4, family=4)
        _, bunny_v6 = parse_bunny_networks(raw_v6, family=6)
        _check_bunny_sanity_floor(
            bunny_v4, bunny_v6, initial_cfg.min_v4, initial_cfg.min_v6
        )
        fetched_bunny = True

    # Re-parse args.config under _exclusive_lock so stale pre-fetch settings do
    # not overwrite concurrent edits. Retry once on the second attempt if
    # live_cfg.lock_path changed during the fetch so we lock the updated path.
    lock_path = initial_cfg.lock_path
    for attempt in range(2):
        with _exclusive_lock(lock_path):
            try:
                live_cfg = parse_config(args.config, args.lock_file)
            except FileNotFoundError:
                print(
                    f"WARNING: config file {args.config} disappeared; "
                    "skipping update",
                    file=sys.stderr,
                )
                return 0

            if (
                args.lock_file is None
                and attempt == 0
                and live_cfg.lock_path != lock_path
            ):
                lock_path = live_cfg.lock_path
                continue

            _apply_config(
                live_cfg,
                fetched_bunny=fetched_bunny,
                bunny_v4=bunny_v4,
                bunny_v6=bunny_v6,
            )
            return 0

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
