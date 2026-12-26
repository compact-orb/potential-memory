"""Shared IP, hostname, port, and path validators for potential-memory."""

from __future__ import annotations

import ipaddress
import re

HOSTNAME_RE = re.compile(
    r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\Z",
    re.ASCII,
)
DOTTED_NUMERIC_RE = re.compile(r"\A[0-9]+(?:\.[0-9]+)+\Z", re.ASCII)
ASCII_DIGITS_RE = re.compile(r"\A[0-9]+\Z", re.ASCII)
ABS_PATH_RE = re.compile(r"\A/[A-Za-z0-9._/-]+\Z", re.ASCII)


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
