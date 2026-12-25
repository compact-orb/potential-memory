"""Playbook-adjacent Ansible filter plugin for potential-memory."""

from __future__ import annotations

from collections.abc import Callable

_TRUE_STRINGS = frozenset({"1", "on", "t", "true", "y", "yes"})
_FALSE_STRINGS = frozenset({"", "0", "f", "false", "n", "no", "off"})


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


class FilterModule:
    """Ansible Jinja2 filter plugin exposing potential-memory helpers."""

    def filters(self) -> dict[str, Callable[..., object]]:
        """Return mapping of Jinja2 filter names to helper functions."""
        return {
            "pm_bracket_ipv6_host": bracket_ipv6_host,
            "pm_nginx_sync_bunny": nginx_sync_bunny,
            "pm_parse_nginx_upstream": parse_nginx_upstream,
        }
