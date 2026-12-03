"""Safe parsing helpers for user-supplied, authorized proxy endpoints.

Credentials are kept out of repr output and masked display strings.
This module does not connect to or test a proxy.
"""
from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from dataclasses import dataclass, field, replace
from urllib.parse import unquote, urlsplit

SUPPORTED_SCHEMES = {"http", "https", "socks4", "socks5"}


@dataclass(frozen=True, slots=True)
class ProxyEndpoint:
    scheme: str
    host: str
    port: int
    username: str | None = field(default=None, repr=False)
    password: str | None = field(default=None, repr=False)
    input_format: str = "Unknown"
    source_line_number: int | None = None

    @property
    def masked(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        auth = "***:***@" if self.username is not None else ""
        return f"{self.scheme}://{auth}{host}:{self.port}"


def _validate_host_port(host: str, port_text: str) -> tuple[str, int]:
    candidate = host.strip().rstrip(".").lower()
    try:
        normalized = str(ipaddress.ip_address(candidate))
    except ValueError:
        # Proxy gateways commonly use DNS hostnames (e.g. rotating-proxy services).
        labels = candidate.split(".")
        if (not candidate or len(candidate) > 253 or
            any(not label or len(label) > 63 or
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
                for label in labels)):
            raise ValueError("Proxy host must be a valid IP address or DNS hostname.")
        normalized = candidate
    if not port_text.isdigit():
        raise ValueError("Proxy port must be a number.")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError("Proxy port must be between 1 and 65535.")
    return normalized, port


def parse_proxy(value: str, *, default_scheme: str = "http") -> ProxyEndpoint:
    """Parse URI and common IP:PORT credential formats."""
    if not isinstance(value, str):
        raise ValueError("Proxy entry must be text.")
    if not isinstance(default_scheme, str):
        raise ValueError("Default proxy scheme must be text.")
    default_scheme = default_scheme.casefold()
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("Proxy entry must not contain control characters.")
    raw = value.strip()
    if not raw:
        raise ValueError("Proxy entry is empty.")
    if default_scheme not in SUPPORTED_SCHEMES:
        raise ValueError("Unsupported default proxy scheme.")

    if "://" in raw:
        parts = urlsplit(raw)
        scheme = parts.scheme.lower()
        if scheme not in SUPPORTED_SCHEMES:
            raise ValueError("Supported proxy schemes: http, https, socks4, socks5.")
        if parts.path not in ("", "/") or parts.query or parts.fragment:
            raise ValueError("Proxy URI must not contain a path, query, or fragment.")
        try:
            host = parts.hostname or ""
            port = parts.port
        except ValueError as exc:
            raise ValueError("Proxy URI contains an invalid port or address.") from exc
        if port is None:
            raise ValueError("Proxy URI must include a port.")
        host, port = _validate_host_port(host, str(port))
        username = unquote(parts.username) if parts.username is not None else None
        password = unquote(parts.password) if parts.password is not None else None
        if (username is None) != (password is None):
            raise ValueError("Provide both proxy username and password.")
        if username is not None:
            if not username or not password:
                raise ValueError("Proxy username and password must not be empty.")
            if any(ord(char) < 32 or ord(char) == 127 for char in username + password):
                raise ValueError("Proxy credentials must not contain control characters.")
        return ProxyEndpoint(scheme, host, port, username, password, "URI")

    credentials: tuple[str, str] | None = None
    input_format = "host:port"
    endpoint = raw
    if "@" in raw:
        input_format = "user:pass@host:port"
        auth, endpoint = raw.rsplit("@", 1)
        if ":" not in auth:
            raise ValueError("Credential format must be USER:PASS@HOST:PORT.")
        credentials = tuple(auth.split(":", 1))
    elif not raw.startswith("[") and raw.count(":") == 3:
        input_format = "host:port:user:pass"
        pieces = raw.split(":")
        if pieces[1].isdigit():
            endpoint = f"{pieces[0]}:{pieces[1]}"
            credentials = (pieces[2], pieces[3])

    if endpoint.startswith("["):
        closing = endpoint.find("]")
        if closing < 0 or endpoint[closing + 1:closing + 2] != ":":
            raise ValueError("Bracketed IPv6 must use [IP]:PORT.")
        host_text, port_text = endpoint[1:closing], endpoint[closing + 2:]
    else:
        if endpoint.count(":") != 1:
            raise ValueError("IPv6 proxy addresses must be enclosed in brackets.")
        host_text, port_text = endpoint.rsplit(":", 1)

    host, port = _validate_host_port(host_text, port_text)
    username, password = (tuple(unquote(part) for part in credentials) if credentials is not None else (None, None))
    if credentials is not None:
        if not username or not password:
            raise ValueError("Proxy username and password must not be empty.")
        if any(ord(char) < 32 or ord(char) == 127 for char in username + password):
            raise ValueError("Proxy credentials must not contain control characters.")
    return ProxyEndpoint(default_scheme, host, port, username, password, input_format)


def parse_proxy_batch_detailed(
    text: str,
    *,
    default_scheme: str = "http",
    max_entries: int = 5000,
    preserve_duplicates: bool = False,
) -> tuple[list[ProxyEndpoint], list[tuple[int, str]], int]:
    """Parse a batch, optionally retaining each valid input row, plus line errors and duplicate count."""
    if not isinstance(text, str):
        raise ValueError("Proxy batch must be text.")
    if isinstance(max_entries, bool) or not isinstance(max_entries, int) or not 1 <= max_entries <= 5000:
        raise ValueError("Batch limit must be an integer between 1 and 5000.")
    endpoints: list[ProxyEndpoint] = []
    errors: list[tuple[int, str]] = []
    seen: set[tuple[str, str, int, str | None, str | None]] = set()
    entry_count = 0
    duplicate_count = 0

    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        candidate = raw_line.strip()
        if not candidate or candidate.startswith("#"):
            continue
        entry_count += 1
        if entry_count > max_entries:
            raise ValueError(f"Batch exceeds the {max_entries:,}-entry limit.")
        try:
            endpoint = parse_proxy(candidate, default_scheme=default_scheme)
        except ValueError as exc:
            errors.append((line_number, str(exc)))
            continue
        identity = (
            endpoint.scheme, endpoint.host, endpoint.port,
            endpoint.username, endpoint.password,
        )
        if identity in seen:
            duplicate_count += 1
        else:
            seen.add(identity)
        if preserve_duplicates or identity not in seen:
            endpoints.append(replace(endpoint, source_line_number=line_number))
        elif preserve_duplicates:
            endpoints.append(replace(endpoint, source_line_number=line_number))
    return endpoints, errors, duplicate_count


def parse_proxy_batch(
    text: str,
    *,
    default_scheme: str = "http",
    max_entries: int = 5000,
) -> tuple[list[ProxyEndpoint], list[tuple[int, str]]]:
    """Backward-compatible parser returning unique endpoints and line errors."""
    endpoints, errors, _duplicates = parse_proxy_batch_detailed(
        text, default_scheme=default_scheme, max_entries=max_entries
    )
    return endpoints, errors



@lru_cache(maxsize=8192)
def proxy_ip_version_from_display(value: str) -> str:
    """Return the IP family encoded in a displayed proxy endpoint.

    DNS hostnames remain Unknown because their resolved address family is not
    knowable from the configured hostname alone.
    """
    try:
        endpoint = parse_proxy(value)
        address = ipaddress.ip_address(endpoint.host)
    except (ValueError, TypeError):
        return "Unknown"
    return f"IPv{address.version}"


def proxy_ip_version_matches_filter(proxy_ip_version: str, selected: str) -> bool:
    """Match known proxy IP families; hostnames remain eligible for either filter.

    A DNS gateway may resolve to IPv4, IPv6, or both. Until it is resolved by a
    connection, treating its configured hostname as a known family would be
    misleading, so hostname/unknown entries remain visible under either family.
    """
    normalized = str(selected).strip().casefold()
    if normalized in ("", "any", "any ip version"):
        return True
    if normalized not in ("ipv4", "ipv6"):
        raise ValueError("IP version filter must be Any, IPv4, or IPv6.")
    family = str(proxy_ip_version).strip().casefold()
    return family in (normalized, "hostname", "unknown", "")


def filter_proxy_endpoints(
    endpoints: list[ProxyEndpoint],
    *,
    protocol: str = "Any protocol",
    ip_version: str = "Any IP version",
) -> list[ProxyEndpoint]:
    """Apply optional protocol and proxy-server IP-family filters before checks."""
    selected = endpoints
    normalized_protocol = protocol.strip().casefold()
    if normalized_protocol not in ("", "any", "any protocol"):
        selected = [item for item in selected if item.scheme.casefold() == normalized_protocol]
    normalized_version = ip_version.strip().casefold()
    if normalized_version in ("ipv4", "ipv6"):
        def matches_family(item: ProxyEndpoint) -> bool:
            try:
                address = ipaddress.ip_address(item.host)
            except ValueError:
                # DNS names may resolve to either family; do not discard them.
                return True
            return address.version == (6 if normalized_version == "ipv6" else 4)
        selected = [item for item in selected if matches_family(item)]
    elif normalized_version not in ("", "any", "any ip version"):
        raise ValueError("IP version filter must be Any, IPv4, or IPv6.")
    return selected
