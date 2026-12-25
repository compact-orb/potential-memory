"""Playbook-adjacent Ansible filter plugin for potential-memory."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path
from urllib.parse import urlsplit

import yaml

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


def _load_nginx_vhost_option_keys() -> tuple[str, ...]:
    """Derive per-vhost option keys from roles/nginx/defaults/main.yml."""
    with _NGINX_DEFAULTS_PATH.open(encoding="utf-8") as handle:
        raw = yaml.safe_load(handle)
    if not isinstance(raw, Mapping):
        raise ValueError(f"Expected YAML mapping in {_NGINX_DEFAULTS_PATH}")
    return tuple(
        key.removeprefix("nginx_")
        for key in raw
        if isinstance(key, str)
        and key.startswith("nginx_")
        and key not in _NGINX_NON_VHOST_OPTION_KEYS
    )


_NGINX_VHOST_OPTION_KEYS = _load_nginx_vhost_option_keys()


def nginx_vhost_option_keys(_unused: object = None) -> list[str]:
    """Return authoritative per-vhost option keys from nginx defaults."""
    return list(_NGINX_VHOST_OPTION_KEYS)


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


def parse_nginx_upstream(
    upstream: object,
    vhost_name: str = "",
    keepalive: object = 0,
) -> dict[str, object]:
    """Parse an http://, https://, or http://unix: NGINX upstream URL."""
    if not isinstance(upstream, str) or "://" not in upstream:
        raise ValueError(f"Invalid nginx_upstream URL: {upstream!r}")
    if not isinstance(vhost_name, str):
        raise TypeError(
            f"Expected vhost_name string, got {type(vhost_name).__name__}"
        )
    if isinstance(keepalive, bool):
        raise TypeError("keepalive must be an integer, not bool")
    keepalive_count = int(keepalive)  # type: ignore[call-overload]

    upstream_name = (
        vhost_name.replace("-", "_").replace(".", "_") + "_backend"
        if vhost_name
        else ""
    )

    if upstream.startswith("http://unix:"):
        socket = upstream.split("://", 1)[1]
        base = (
            f"http://{upstream_name}"
            if keepalive_count > 0
            else f"http://{socket}"
        )
        return {
            "is_unix": True,
            "scheme": "http",
            "host": "",
            "hostport": socket,
            "path": "",
            "server": socket,
            "name": upstream_name,
            "base": base,
        }

    scheme, rest = upstream.split("://", 1)
    if scheme not in ("http", "https") or not rest:
        raise ValueError(f"Invalid nginx_upstream URL: {upstream!r}")

    if "/" in rest:
        hostport, raw_path = rest.split("/", 1)
        path = "/" + raw_path
    else:
        hostport, path = rest, ""

    if not hostport:
        raise ValueError(f"Invalid nginx_upstream URL: {upstream!r}")

    if hostport.startswith("["):
        if "]" not in hostport:
            raise ValueError(f"Invalid nginx_upstream URL: {upstream!r}")
        host = hostport.split("]", 1)[0][1:]
    else:
        host = hostport.split(":", 1)[0]

    has_port = ":" in hostport.split("]")[-1]
    if scheme == "https" and not has_port:
        server = f"{hostport}:443"
    else:
        server = hostport

    if keepalive_count > 0:
        base = f"{scheme}://{upstream_name}"
    else:
        base = f"{scheme}://{hostport}"

    return {
        "is_unix": False,
        "scheme": scheme,
        "host": host,
        "hostport": hostport,
        "path": path,
        "server": server,
        "name": upstream_name,
        "base": base,
    }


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
            "pm_parse_nginx_upstream": parse_nginx_upstream,
        }
