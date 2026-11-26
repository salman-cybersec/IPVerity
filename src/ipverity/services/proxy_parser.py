"""Safe parsing helpers for user-supplied, authorized proxy endpoints.

Credentials are kept out of repr output and masked display strings.
This module does not connect to or test a proxy.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

SUPPORTED_SCHEMES = {"http", "https", "socks4", "socks5"}


@dataclass(frozen=True, slots=True)
class ProxyEndpoint:
    scheme: str
    host: str
    port: int
    username: str | None = field(default=None, repr=False)
    password: str | None = field(default=None, repr=False)

    @property
    def masked(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        auth = "***:***@" if self.username is not None else ""
        return f"{self.scheme}://{auth}{host}:{self.port}"


def _validate_host_port(host: str, port_text: str) -> tuple[str, int]:
    try:
        normalized = str(ipaddress.ip_address(host.strip()))
    except ValueError as exc:
        raise ValueError("Proxy host must be a valid IPv4 or IPv6 address.") from exc
    if not port_text.isdigit():
        raise ValueError("Proxy port must be a number.")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError("Proxy port must be between 1 and 65535.")
    return normalized, port


def parse_proxy(value: str, *, default_scheme: str = "http") -> ProxyEndpoint:
    """Parse URI and common IP:PORT credential formats."""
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
        return ProxyEndpoint(scheme, host, port, username, password)

    credentials: tuple[str, str] | None = None
    endpoint = raw
    if "@" in raw:
        auth, endpoint = raw.rsplit("@", 1)
        if ":" not in auth:
            raise ValueError("Credential format must be USER:PASS@IP:PORT.")
        credentials = tuple(auth.split(":", 1))
    else:
        pieces = raw.rsplit(":", 2)
        if len(pieces) == 3 and pieces[1].isdigit():
            endpoint = pieces[0]
            credentials = (pieces[1], pieces[2])
            # This form is IP:PORT:USER:PASS; restore the port to the endpoint.
            endpoint = f"{pieces[0]}:{pieces[1]}"
            credentials = (pieces[2].split(":", 1)[0], pieces[2].split(":", 1)[-1]) if ":" in pieces[2] else None
        # The canonical four-field format is parsed explicitly below.
        four = raw.split(":")
        if len(four) == 4 and all(four[:4]) and four[1].isdigit():
            endpoint = f"{four[0]}:{four[1]}"
            credentials = (four[2], four[3])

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
    username, password = credentials if credentials is not None else (None, None)
    return ProxyEndpoint(default_scheme, host, port, username, password)
