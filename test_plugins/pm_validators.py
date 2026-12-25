"""Playbook-adjacent Ansible test plugin for potential-memory validators."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Mapping, Sequence
from urllib.parse import urlsplit

_HOSTNAME_RE = re.compile(
    r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\Z",
    re.ASCII,
)
_DOTTED_NUMERIC_RE = re.compile(r"\A[0-9]+(?:\.[0-9]+)+\Z", re.ASCII)
_ASCII_DIGITS_RE = re.compile(r"\A[0-9]+\Z", re.ASCII)
_PREFIX_LEN_RE = re.compile(r"\A[0-9]{1,3}\Z", re.ASCII)
_PORT_STR_RE = re.compile(r"\A[0-9]{1,5}\Z", re.ASCII)
_DNS_PORT_RE = re.compile(r"\A[1-9][0-9]{0,4}\Z", re.ASCII)
_ABS_PATH_RE = re.compile(r"\A/[A-Za-z0-9._/-]+\Z", re.ASCII)
_SUBPATH_RE = re.compile(
    r"\A/[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*\Z",
    re.ASCII,
)
_LOCATION_PATH_RE = re.compile(
    r"\A/[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*/\Z",
    re.ASCII,
)
_ENV_KEY_RE = re.compile(r"\A[A-Z_][A-Z0-9_]*\Z", re.ASCII)
_CERTBOT_EMAIL_RE = re.compile(r"\A[^-\s][^\s]*\Z")
_HTTPS_NO_WS_RE = re.compile(r"\Ahttps://[^\s]+\Z")
_UPSTREAM_PATH_RE = re.compile(r"\A/[A-Za-z0-9._~/-]*\Z", re.ASCII)
_NGINX_VHOST_NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9-]*\Z", re.ASCII)
_NGINX_CLIENT_MAX_BODY_SIZE_RE = re.compile(
    r"\A[0-9]+[kKmMgG]?\Z",
    re.ASCII,
)
_NGINX_REAL_IP_HEADER_RE = re.compile(r"\A[A-Za-z0-9-]+\Z", re.ASCII)
_NGINX_PROXY_READ_TIMEOUT_RE = re.compile(r"\A[0-9]+[smhd]?\Z", re.ASCII)
_HTTP_REDIRECT_CODES = frozenset({301, 302, 307, 308})


def is_ipv4(value: object) -> bool:
    """Return True if *value* is a valid IPv4 address string."""
    if not isinstance(value, str):
        return False
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def is_ipv6(value: object) -> bool:
    """Return True if *value* is a valid unbracketed IPv6 address string."""
    if not isinstance(value, str) or "%" in value:
        return False
    try:
        ipaddress.IPv6Address(value)
    except ValueError:
        return False
    return True


def is_ip_address(value: object) -> bool:
    """Return True if *value* is a valid IPv4 or unbracketed IPv6 address."""
    if not isinstance(value, str) or "%" in value:
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def is_hostname(value: object) -> bool:
    """Return True if *value* is a valid ASCII hostname or IPv4 address."""
    if not isinstance(value, str) or not value or len(value) > 253:
        return False
    if not _HOSTNAME_RE.match(value):
        return False
    if _DOTTED_NUMERIC_RE.match(value):
        return is_ipv4(value)
    return True


def is_bare_host_or_ip(value: object) -> bool:
    """Return True for a bare hostname, IPv4, or unbracketed IPv6 address."""
    if not isinstance(value, str) or not value:
        return False
    if ":" in value:
        return is_ipv6(value)
    return is_hostname(value)


def is_ip_or_cidr(value: object) -> bool:
    """Return True if *value* is a valid IPv4/IPv6 address or CIDR range."""
    if not isinstance(value, str) or not value or "%" in value:
        return False
    if "/" in value:
        addr_part, prefix_part = value.split("/", 1)
        if not addr_part or not _PREFIX_LEN_RE.match(prefix_part):
            return False
    try:
        ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    return True


def is_cidr(value: object) -> bool:
    """Return True if *value* is a valid IPv4/IPv6 CIDR with '/prefix'."""
    if not isinstance(value, str) or "/" not in value:
        return False
    return is_ip_or_cidr(value)


def is_port(
    value: object,
    min_port: int = 1,
    max_port: int = 65535,
) -> bool:
    """Return True if *value* is a non-boolean int or digit string in range."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        port = value
    elif isinstance(value, str) and _ASCII_DIGITS_RE.match(value):
        port = int(value)
    else:
        return False
    return min_port <= port <= max_port


def is_abs_path(value: object, allow_trailing_slash: bool = True) -> bool:
    """Return True if *value* is a safe absolute path without '..' segments."""
    if not isinstance(value, str) or not _ABS_PATH_RE.match(value):
        return False
    if ".." in value.split("/"):
        return False
    if not allow_trailing_slash and value.endswith("/"):
        return False
    return True


def is_certbot_email(value: object) -> bool:
    """Return True if *value* is a non-empty Certbot email without spaces."""
    return isinstance(value, str) and bool(_CERTBOT_EMAIL_RE.match(value))


def is_https_url(value: object, origin_only: bool = False) -> bool:
    """Return True if *value* is a valid https:// URL (or origin-only URL)."""
    if not isinstance(value, str) or not _HTTPS_NO_WS_RE.match(value):
        return False
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "https" or not parsed.netloc:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.netloc.endswith(":"):
        return False
    if port is not None and not (1 <= port <= 65535):
        return False
    if not is_hostname(parsed.hostname):
        return False
    if origin_only:
        return (
            parsed.path in ("", "/")
            and parsed.query == ""
            and parsed.fragment == ""
        )
    return True


def is_https_origin_url(value: object) -> bool:
    """Return True if *value* is an https:// origin URL without path/query."""
    return is_https_url(value, origin_only=True)


def _valid_url_port(port_str: str) -> bool:
    return bool(_PORT_STR_RE.match(port_str)) and 1 <= int(port_str) <= 65535


def is_nginx_upstream(value: object) -> bool:
    """Return True for valid http://, https://, or http://unix: upstreams."""
    if not isinstance(value, str):
        return False
    if value.startswith("http://unix:"):
        sock_path = value[len("http://unix:"):]
        return is_abs_path(sock_path, allow_trailing_slash=False)
    if value.startswith("http://"):
        rest = value[len("http://"):]
    elif value.startswith("https://"):
        rest = value[len("https://"):]
    else:
        return False

    if "/" in rest:
        auth, raw_path = rest.split("/", 1)
        path = "/" + raw_path
    else:
        auth, path = rest, ""

    if path and not _UPSTREAM_PATH_RE.match(path):
        return False
    if not auth:
        return False

    if auth.startswith("["):
        if "]" not in auth:
            return False
        host_part, port_part = auth[1:].split("]", 1)
        if not is_ipv6(host_part):
            return False
        if not port_part:
            return True
        return port_part.startswith(":") and _valid_url_port(port_part[1:])

    parts = auth.split(":")
    if len(parts) > 2:
        return False
    if not is_hostname(parts[0]):
        return False
    if len(parts) == 2:
        return _valid_url_port(parts[1])
    return True


def is_gcm_dns_upstream(value: object) -> bool:
    """Return True for a valid ip@port#sni upstream string (<= 256 chars)."""
    if not isinstance(value, str) or not (1 <= len(value) <= 256):
        return False
    if "@" not in value:
        return False
    ip_part, rest = value.split("@", 1)
    if "#" not in rest:
        return False
    port_part, sni_part = rest.split("#", 1)

    if ip_part.startswith("[") and ip_part.endswith("]"):
        ip_ok = is_ipv6(ip_part[1:-1])
    else:
        ip_ok = is_ip_address(ip_part)
    if not ip_ok:
        return False

    if not _DNS_PORT_RE.match(port_part) or not (1 <= int(port_part) <= 65535):
        return False

    return len(sni_part) <= 253 and bool(_HOSTNAME_RE.match(sni_part))


def is_gcm_dns_domain(value: object) -> bool:
    """Return True for a lowercase non-.local RFC-1123 domain (<= 253 chars)."""
    if not isinstance(value, str) or not (1 <= len(value) <= 253):
        return False
    if value != value.lower():
        return False
    if value == "local" or value.endswith(".local"):
        return False
    return bool(_HOSTNAME_RE.match(value))


def is_subpath(value: object, allow_empty: bool = False) -> bool:
    """Return True for a slash-prefixed path without '..' or trailing '/'."""
    if not isinstance(value, str):
        return False
    if value == "":
        return allow_empty
    return bool(_SUBPATH_RE.match(value)) and ".." not in value.split("/")


def is_nginx_location_path(value: object, allow_empty: bool = True) -> bool:
    """Return True for a path starting and ending with '/' without '..'."""
    if not isinstance(value, str):
        return False
    if value == "":
        return allow_empty
    return bool(_LOCATION_PATH_RE.match(value)) and ".." not in value.split("/")


def is_nginx_vhost_name(value: object) -> bool:
    """Return True if *value* is a lowercase alphanumeric/hyphen vhost slug."""
    return isinstance(value, str) and bool(_NGINX_VHOST_NAME_RE.match(value))


def is_nginx_client_max_body_size(value: object) -> bool:
    """Return True if *value* is a valid NGINX client_max_body_size token."""
    return isinstance(value, str) and bool(
        _NGINX_CLIENT_MAX_BODY_SIZE_RE.match(value)
    )


def is_nginx_real_ip_header(value: object) -> bool:
    """Return True if *value* is a valid NGINX real_ip_header token."""
    return isinstance(value, str) and bool(
        _NGINX_REAL_IP_HEADER_RE.match(value)
    )


def is_nginx_proxy_read_timeout(
    value: object,
    allow_empty: bool = True,
) -> bool:
    """Return True for empty, non-negative int, or [0-9]+[smhd]? timeout."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value >= 0
    if isinstance(value, str):
        if value == "":
            return allow_empty
        return bool(_NGINX_PROXY_READ_TIMEOUT_RE.match(value))
    return False


def is_nginx_upstream_keepalive(value: object) -> bool:
    """Return True for a non-negative integer or digit-only keepalive count."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value >= 0
    if isinstance(value, str):
        return bool(_ASCII_DIGITS_RE.match(value))
    return False


def is_env_map(value: object) -> bool:
    """Return True for a mapping with uppercase keys and single-line values."""
    if not isinstance(value, Mapping):
        return False
    for key, item in value.items():
        if not isinstance(key, str) or not _ENV_KEY_RE.match(key):
            return False
        text = str(item)
        if "\r" in text or "\n" in text:
            return False
    return True


def is_http_redirect_code(value: object) -> bool:
    """Return True for non-boolean int or digit string in {301,302,307,308}."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        code = value
    elif isinstance(value, str) and _ASCII_DIGITS_RE.match(value):
        code = int(value)
    else:
        return False
    return code in _HTTP_REDIRECT_CODES


_ITEM_VALIDATORS: dict[str, Callable[[object], bool]] = {
    "string": lambda item: isinstance(item, str),
    "hostname": is_hostname,
    "bare_host_or_ip": is_bare_host_or_ip,
    "ip_or_cidr": is_ip_or_cidr,
    "cidr": is_cidr,
    "abs_path": is_abs_path,
    "gcm_dns_upstream": is_gcm_dns_upstream,
}


def is_sequence(value: object, allow_empty: bool = True) -> bool:
    """Return True if *value* is a sequence (excluding strings and mappings)."""
    if isinstance(value, (str, bytes, bytearray, Mapping)):
        return False
    if not isinstance(value, Sequence):
        return False
    if not allow_empty and len(value) == 0:
        return False
    return True


def is_list_of(
    value: object,
    item_type: str | None = None,
    allow_empty: bool = True,
) -> bool:
    """Return True if *value* is a non-mapping sequence of *item_type* items."""
    if not is_sequence(value, allow_empty=allow_empty):
        return False
    if item_type is None or item_type == "any":
        return True
    validator = _ITEM_VALIDATORS.get(item_type)
    if validator is None:
        raise ValueError(f"Unknown item_type: {item_type!r}")
    assert isinstance(value, Sequence)
    return all(validator(item) for item in value)


class TestModule:
    """Ansible Jinja2 test plugin exposing potential-memory validators."""

    def tests(self) -> dict[str, Callable[..., bool]]:
        """Return mapping of Jinja2 test names to validator functions."""
        return {
            "pm_hostname": is_hostname,
            "pm_bare_host_or_ip": is_bare_host_or_ip,
            "pm_ip_or_cidr": is_ip_or_cidr,
            "pm_cidr": is_cidr,
            "pm_port": is_port,
            "pm_abs_path": is_abs_path,
            "pm_certbot_email": is_certbot_email,
            "pm_https_url": is_https_url,
            "pm_https_origin_url": is_https_origin_url,
            "pm_nginx_upstream": is_nginx_upstream,
            "pm_gcm_dns_upstream": is_gcm_dns_upstream,
            "pm_gcm_dns_domain": is_gcm_dns_domain,
            "pm_subpath": is_subpath,
            "pm_nginx_location_path": is_nginx_location_path,
            "pm_nginx_vhost_name": is_nginx_vhost_name,
            "pm_nginx_client_max_body_size": is_nginx_client_max_body_size,
            "pm_nginx_real_ip_header": is_nginx_real_ip_header,
            "pm_nginx_proxy_read_timeout": is_nginx_proxy_read_timeout,
            "pm_nginx_upstream_keepalive": is_nginx_upstream_keepalive,
            "pm_env_map": is_env_map,
            "pm_http_redirect_code": is_http_redirect_code,
            "pm_sequence": is_sequence,
            "pm_list_of": is_list_of,
        }
