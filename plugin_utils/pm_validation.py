"""Shared IP, hostname, port, path, and NGINX vhost validators."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Mapping, Sequence

HOSTNAME_RE = re.compile(
    r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\Z",
    re.ASCII,
)
DOTTED_NUMERIC_RE = re.compile(r"\A[0-9]+(?:\.[0-9]+)+\Z", re.ASCII)
ASCII_DIGITS_RE = re.compile(r"\A[0-9]+\Z", re.ASCII)
ABS_PATH_RE = re.compile(r"\A/[A-Za-z0-9._/-]+\Z", re.ASCII)
_PREFIX_LEN_RE = re.compile(r"\A[0-9]{1,3}\Z", re.ASCII)
_SUBPATH_RE = re.compile(
    r"\A/[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*\Z",
    re.ASCII,
)
_LOCATION_PATH_RE = re.compile(
    r"\A/[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*/\Z",
    re.ASCII,
)
_CERTBOT_EMAIL_RE = re.compile(r"\A[^-\s][^\s]*\Z")
_NGINX_VHOST_NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9-]*\Z", re.ASCII)
_NGINX_CLIENT_MAX_BODY_SIZE_RE = re.compile(
    r"\A[0-9]+[kKmMgG]?\Z",
    re.ASCII,
)
_NGINX_REAL_IP_HEADER_RE = re.compile(r"\A[A-Za-z0-9-]+\Z", re.ASCII)
_NGINX_PROXY_READ_TIMEOUT_RE = re.compile(r"\A[0-9]+[smhd]?\Z", re.ASCII)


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


def is_hostname(value: object) -> bool:
    """Return True if *value* is a valid ASCII hostname or IPv4 address."""
    if not isinstance(value, str) or not value or len(value) > 253:
        return False
    if not HOSTNAME_RE.match(value):
        return False
    if DOTTED_NUMERIC_RE.match(value):
        return is_ipv4(value)
    return True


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
    elif isinstance(value, str) and ASCII_DIGITS_RE.match(value):
        port = int(value)
    else:
        return False
    return min_port <= port <= max_port


def is_abs_path(value: object, allow_trailing_slash: bool = True) -> bool:
    """Return True if *value* is a safe absolute path without '..' segments."""
    if not isinstance(value, str) or not ABS_PATH_RE.match(value):
        return False
    if ".." in value.split("/"):
        return False
    if not allow_trailing_slash and value.endswith("/"):
        return False
    return True


def is_certbot_email(value: object) -> bool:
    """Return True if *value* is a non-empty Certbot email without spaces."""
    return isinstance(value, str) and bool(_CERTBOT_EMAIL_RE.match(value))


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
        return bool(ASCII_DIGITS_RE.match(value))
    return False


def is_sequence(value: object, allow_empty: bool = True) -> bool:
    """Return True if *value* is a sequence (excluding strings and mappings)."""
    if isinstance(value, (str, bytes, bytearray, Mapping)):
        return False
    if not isinstance(value, Sequence):
        return False
    if not allow_empty and len(value) == 0:
        return False
    return True


def is_sequence_of(
    value: object,
    predicate: Callable[[object], bool],
    allow_empty: bool = True,
) -> bool:
    """Return True if *value* is a non-mapping sequence matching *predicate*."""
    if not is_sequence(value, allow_empty=allow_empty):
        return False
    assert isinstance(value, Sequence)
    return all(predicate(item) for item in value)
