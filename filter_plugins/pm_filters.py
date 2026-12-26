"""Playbook-adjacent Ansible filter plugin for potential-memory."""

from __future__ import annotations

import copy
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from urllib.parse import urlsplit

import yaml

# Ansible loads playbook-adjacent plugins without adding the repository root to
# sys.path, so standard imports from plugin_utils fail unless it is appended.
_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.append(_REPO_ROOT)

from plugin_utils.pm_upstream import parse_nginx_upstream  # noqa: E402

_TRUE_STRINGS = frozenset({"1", "on", "t", "true", "y", "yes"})
_FALSE_STRINGS = frozenset({"", "0", "f", "false", "n", "no", "off"})
_NGINX_DEFAULTS_PATH = (
    Path(__file__).resolve().parent.parent
    / "roles"
    / "nginx"
    / "defaults"
    / "main.yml"
)
_NGINX_NON_VHOST_OPTION_KEYS = frozenset(
    {
        "nginx_bunny_cdn_enabled",
        "nginx_firewall_enabled",
        "nginx_firewall_allow_bunny",
        "nginx_firewall_extra_cidrs",
        "nginx_skip_validation",
    }
)


def _load_nginx_vhost_defaults() -> dict[str, object]:
    """Load canonical per-vhost defaults from roles/nginx/defaults/main.yml."""
    with _NGINX_DEFAULTS_PATH.open(encoding="utf-8") as handle:
        raw = yaml.safe_load(handle)
    if not isinstance(raw, Mapping):
        raise ValueError(f"Expected YAML mapping in {_NGINX_DEFAULTS_PATH}")
    return {
        key: value
        for key, value in raw.items()
        if isinstance(key, str)
        and key.startswith("nginx_")
        and key not in _NGINX_NON_VHOST_OPTION_KEYS
    }


_NGINX_VHOST_DEFAULTS = _load_nginx_vhost_defaults()
_NGINX_VHOST_OPTION_KEYS = tuple(
    key.removeprefix("nginx_") for key in _NGINX_VHOST_DEFAULTS
)


def nginx_vhost_option_keys(_unused: object = None) -> list[str]:
    """Return authoritative per-vhost option keys from nginx defaults."""
    return list(_NGINX_VHOST_OPTION_KEYS)


_IMMUTABLE_SCALAR_TYPES = (str, int, float, bool, bytes)


def _copy_vhost_value(value: object) -> object:
    """Return scalars as-is and copy containers into plain Python types."""
    if value is None or isinstance(value, _IMMUTABLE_SCALAR_TYPES):
        return value
    if isinstance(value, Mapping):
        return {
            _copy_vhost_value(k): _copy_vhost_value(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_copy_vhost_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_copy_vhost_value(item) for item in value)
    if isinstance(value, set):
        return {_copy_vhost_value(item) for item in value}
    if isinstance(value, frozenset):
        return frozenset(_copy_vhost_value(item) for item in value)
    if isinstance(value, Sequence) and not isinstance(
        value, (str, bytes, bytearray)
    ):
        return [_copy_vhost_value(item) for item in value]
    return copy.deepcopy(value)


def normalize_nginx_vhost(vhost: object) -> dict[str, object]:
    """Merge canonical per-vhost defaults into *vhost*, preserving None."""
    if not isinstance(vhost, Mapping):
        raise TypeError(
            f"Expected nginx_vhost mapping, got {type(vhost).__name__}"
        )
    normalized: dict[str, object] = {
        key: _copy_vhost_value(value)
        for key, value in _NGINX_VHOST_DEFAULTS.items()
    }
    for key, value in vhost.items():
        normalized[str(key)] = _copy_vhost_value(value)
    return normalized


def _as_bool(value: object) -> bool:
    """Coerce *value* to bool using Ansible-compatible string semantics."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in _TRUE_STRINGS:
            return True
        if lowered in _FALSE_STRINGS:
            return False
        return False
    return bool(value)


def bracket_ipv6_host(host: object) -> str:
    """Bracket an unbracketed IPv6 literal; leave other hosts unchanged."""
    if not isinstance(host, str):
        raise TypeError(f"Expected host string, got {type(host).__name__}")
    if ":" in host and not (host.startswith("[") and host.endswith("]")):
        return f"[{host}]"
    return host


def nginx_sync_bunny(
    bunny_cdn_enabled: object,
    firewall_enabled: object = False,
    firewall_allow_bunny: object = True,
) -> bool:
    """Return True when Bunny CDN IP lists must be synced for NGINX."""
    return _as_bool(bunny_cdn_enabled) or (
        _as_bool(firewall_enabled) and _as_bool(firewall_allow_bunny)
    )


def url_path(url: object) -> str:
    """Return the normalized URL path without trailing slashes."""
    if not isinstance(url, str):
        raise TypeError(f"Expected URL string, got {type(url).__name__}")
    return urlsplit(url).path.rstrip("/")


def build_nginx_vhost_vars(
    service_vars: object,
) -> dict[str, object]:
    """Build nginx_* vhost variables from resolved service config."""
    if not isinstance(service_vars, Mapping):
        raise TypeError(
            f"Expected service_vars mapping, got {type(service_vars).__name__}"
        )

    vhost_name = service_vars.get("vhost_name", "")
    origin_domain = service_vars.get("origin_domain", "")
    domain = service_vars.get("domain", "")
    upstream = service_vars.get("upstream", "")

    public_host: str | None = None
    if isinstance(domain, str) and domain:
        try:
            public_host = urlsplit(domain).hostname
        except ValueError:
            public_host = None

    server_names: list[object] = []
    if origin_domain != "":
        server_names.append(origin_domain)
    if public_host and public_host not in server_names:
        server_names.append(public_host)

    result: dict[str, object] = {
        "nginx_vhost_name": vhost_name,
        "nginx_cert_domain": origin_domain,
        "nginx_server_names": server_names,
        "nginx_upstream": upstream,
    }
    for key in _NGINX_VHOST_OPTION_KEYS:
        if key in service_vars:
            result[f"nginx_{key}"] = service_vars[key]
    return result


class FilterModule:
    """Ansible Jinja2 filter plugin exposing potential-memory helpers."""

    def filters(self) -> dict[str, Callable[..., object]]:
        """Return mapping of Jinja2 filter names to helper functions."""
        return {
            "pm_bracket_ipv6_host": bracket_ipv6_host,
            "pm_build_nginx_vhost_vars": build_nginx_vhost_vars,
            "pm_nginx_sync_bunny": nginx_sync_bunny,
            "pm_nginx_vhost_option_keys": nginx_vhost_option_keys,
            "pm_normalize_nginx_vhost": normalize_nginx_vhost,
            "pm_parse_nginx_upstream": parse_nginx_upstream,
            "pm_url_path": url_path,
        }
