"""Shared NGINX upstream URL parser and validator for potential-memory."""

from __future__ import annotations

import re

from plugin_utils.pm_validation import (
    is_abs_path as is_abs_path,
    is_hostname as is_hostname,
    is_ipv6 as is_ipv6,
    is_port as is_port,
)

_UPSTREAM_PATH_RE = re.compile(r"\A/[A-Za-z0-9._~/-]*\Z", re.ASCII)


def _valid_url_port(port_str: str) -> bool:
    return len(port_str) <= 5 and is_port(port_str)


def parse_nginx_upstream(
    upstream: object,
    vhost_name: str = "",
    keepalive: object = 0,
) -> dict[str, object]:
    """Strictly parse an http://, https://, or http://unix: NGINX upstream."""
    if not isinstance(upstream, str):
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
        sock_path = upstream[len("http://unix:"):]
        if not is_abs_path(sock_path, allow_trailing_slash=False):
            raise ValueError(f"Invalid nginx_upstream URL: {upstream!r}")
        socket = f"unix:{sock_path}"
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

    if upstream.startswith("http://"):
        scheme = "http"
        rest = upstream[len("http://"):]
    elif upstream.startswith("https://"):
        scheme = "https"
        rest = upstream[len("https://"):]
    else:
        raise ValueError(f"Invalid nginx_upstream URL: {upstream!r}")

    if "/" in rest:
        hostport, raw_path = rest.split("/", 1)
        path = "/" + raw_path
    else:
        hostport, path = rest, ""

    if path and (
        not _UPSTREAM_PATH_RE.match(path) or ".." in path.split("/")
    ):
        raise ValueError(f"Invalid nginx_upstream URL: {upstream!r}")
    if not hostport:
        raise ValueError(f"Invalid nginx_upstream URL: {upstream!r}")

    if hostport.startswith("["):
        if "]" not in hostport:
            raise ValueError(f"Invalid nginx_upstream URL: {upstream!r}")
        host_part, port_part = hostport[1:].split("]", 1)
        if not is_ipv6(host_part):
            raise ValueError(f"Invalid nginx_upstream URL: {upstream!r}")
        if port_part:
            if not (
                port_part.startswith(":") and _valid_url_port(port_part[1:])
            ):
                raise ValueError(f"Invalid nginx_upstream URL: {upstream!r}")
            has_port = True
        else:
            has_port = False
        host = host_part
    else:
        parts = hostport.split(":")
        if len(parts) > 2 or not is_hostname(parts[0]):
            raise ValueError(f"Invalid nginx_upstream URL: {upstream!r}")
        host = parts[0]
        if len(parts) == 2:
            if not _valid_url_port(parts[1]):
                raise ValueError(f"Invalid nginx_upstream URL: {upstream!r}")
            has_port = True
        else:
            has_port = False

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
