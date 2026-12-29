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

from plugin_utils.pm_upstream import (  # noqa: E402
    parse_nginx_upstream as parse_nginx_upstream,
)
from plugin_utils.pm_validation import (  # noqa: E402
    is_abs_path,
    is_certbot_email,
    is_hostname,
    is_ip_or_cidr,
    is_nginx_client_max_body_size,
    is_nginx_location_path,
    is_nginx_proxy_read_timeout,
    is_nginx_real_ip_header,
    is_nginx_upstream_keepalive,
    is_nginx_vhost_name,
    is_sequence_of,
    is_subpath,
)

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


def _is_str(value: object) -> bool:
    """Return True if *value* is a str instance."""
    return isinstance(value, str)


def _validation_error(fail_msg: str) -> dict[str, object]:
    """Return a structured failure payload for validate_nginx_vhost."""
    return {"ok": False, "fail_msg": fail_msg}


def validate_nginx_vhost(
    vhost: object,
    var_prefix: object = "nginx",
) -> dict[str, object]:
    """Validate an NGINX vhost mapping in a single Python pass."""
    if not isinstance(vhost, Mapping):
        return _validation_error(
            "Invalid nginx_vhost: must be a mapping of NGINX vhost parameters."
        )

    prefix = (
        var_prefix
        if isinstance(var_prefix, str) and var_prefix
        else "nginx"
    )
    cert_domain_var = (
        "nginx_cert_domain"
        if prefix == "nginx"
        else f"{prefix}_origin_domain"
    )

    v = normalize_nginx_vhost(vhost)

    if not is_nginx_vhost_name(v.get("nginx_vhost_name")):
        return _validation_error(
            "Invalid nginx_vhost_name: must match ^[a-z0-9][a-z0-9-]*$."
        )
    if not is_hostname(v.get("nginx_cert_domain")):
        return _validation_error(
            f"Invalid {cert_domain_var}: must be a valid hostname."
        )
    if not is_sequence_of(
        v.get("nginx_server_names"), is_hostname, allow_empty=False
    ):
        return _validation_error(
            "Invalid nginx_server_names: must be a non-empty list of valid "
            "hostnames."
        )
    if not is_abs_path(v["nginx_certbot_webroot"]):
        return _validation_error(
            f"Invalid {prefix}_certbot_webroot: must be an absolute path "
            "([A-Za-z0-9._/-]+) without '..' segments."
        )
    if not is_nginx_client_max_body_size(v["nginx_client_max_body_size"]):
        return _validation_error(
            f"Invalid {prefix}_client_max_body_size: must match "
            "^[0-9]+[kKmMgG]?$."
        )
    if not is_sequence_of(v["nginx_trusted_proxies"], is_ip_or_cidr):
        return _validation_error(
            f"Invalid {prefix}_trusted_proxies: must be a list of IP "
            "addresses or CIDR ranges."
        )
    if not is_nginx_real_ip_header(v["nginx_real_ip_header"]):
        return _validation_error(
            f"Invalid {prefix}_real_ip_header: must match ^[A-Za-z0-9-]+$."
        )
    if not is_nginx_proxy_read_timeout(v["nginx_proxy_read_timeout"]):
        return _validation_error(
            f"Invalid {prefix}_proxy_read_timeout: must be empty or match "
            "^[0-9]+[smhd]?$."
        )
    if not is_sequence_of(v["nginx_extra_location_config"], _is_str):
        return _validation_error(
            f"Invalid {prefix}_extra_location_config: must be a list of "
            "NGINX directives."
        )

    try:
        parsed_upstream = parse_nginx_upstream(v.get("nginx_upstream"))
    except ValueError:
        return _validation_error(
            "Invalid nginx_upstream: must be an http://, https:// (with "
            "bracketed IPv6 literals), or http://unix:/abs/path.sock URL "
            "without '..' or invalid characters."
        )

    if not is_nginx_upstream_keepalive(v["nginx_upstream_keepalive"]):
        return _validation_error(
            f"Invalid {prefix}_upstream_keepalive: must be a non-negative "
            "integer."
        )

    subpath = v["nginx_subpath"]
    if not is_subpath(subpath, allow_empty=True):
        return _validation_error(
            f"Invalid {prefix}_subpath: must be empty or a slash-prefixed "
            "path without a trailing slash, and must not contain '..' path "
            "segments."
        )

    if isinstance(subpath, str) and len(subpath) > 0:
        if bool(parsed_upstream["is_unix"]) or bool(parsed_upstream["path"]):
            return _validation_error(
                f"Invalid nginx_upstream with {prefix}_subpath: "
                "nginx_upstream must not include a path, trailing slash, or "
                f"Unix socket when {prefix}_subpath is set."
            )

    location_path = v["nginx_location_path"]
    if not is_nginx_location_path(location_path):
        return _validation_error(
            f"Invalid {prefix}_location_path: must be empty or a path "
            "starting and ending with '/' without '..' or empty segments."
        )

    if (
        isinstance(location_path, str)
        and len(location_path) > 0
        and isinstance(subpath, str)
        and len(subpath) > 0
    ):
        return _validation_error(
            f"{prefix}_location_path and {prefix}_subpath are mutually "
            "exclusive."
        )

    if _as_bool(v["nginx_certbot_enabled"]) and not is_certbot_email(
        v["nginx_certbot_email"]
    ):
        return _validation_error(
            f"Invalid {prefix}_certbot_email: required when "
            f"{prefix}_certbot_enabled is true, must contain no whitespace, "
            "and must not start with '-'."
        )

    return {"ok": True, "fail_msg": ""}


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
            "pm_validate_nginx_vhost": validate_nginx_vhost,
        }
