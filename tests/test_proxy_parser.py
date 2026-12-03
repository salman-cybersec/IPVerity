import pytest

from ipverity.services.proxy_parser import parse_proxy, parse_proxy_batch_detailed


@pytest.mark.parametrize(
    ("raw", "scheme", "host", "port"),
    [
        ("192.0.2.10:8080", "http", "192.0.2.10", 8080),
        ("https://192.0.2.10:443", "https", "192.0.2.10", 443),
        ("socks5://[2001:4860:4860::8888]:1080", "socks5", "2001:4860:4860::8888", 1080),
    ],
)
def test_parse_proxy_endpoint(raw, scheme, host, port):
    endpoint = parse_proxy(raw)
    assert (endpoint.scheme, endpoint.host, endpoint.port) == (scheme, host, port)


def test_parse_ip_port_username_password():
    endpoint = parse_proxy("192.0.2.10:8080:alice:secret")
    assert endpoint.username == "alice"
    assert endpoint.password == "secret"
    assert "secret" not in endpoint.masked
    assert "alice" not in repr(endpoint)


def test_parse_username_password_at_ip_port():
    endpoint = parse_proxy("alice:secret@192.0.2.10:8080", default_scheme="socks5")
    assert endpoint.scheme == "socks5"
    assert endpoint.username == "alice"
    assert endpoint.password == "secret"


@pytest.mark.parametrize(
    "raw",
    [
        "", "bad host name:8080", "192.0.2.1:0", "192.0.2.1:65536",
        "socks6://192.0.2.1:1080", "http://192.0.2.1",
        "2001:4860:4860::8888:1080", "http://192.0.2.1:8080/path",
    ],
)
def test_reject_invalid_proxy_entries(raw):
    with pytest.raises(ValueError):
        parse_proxy(raw)


def test_credentials_must_be_a_pair():
    with pytest.raises(ValueError):
        parse_proxy("http://alice@192.0.2.10:8080")


from ipverity.services.proxy_parser import filter_proxy_endpoints


def test_precheck_filters_protocol_and_proxy_server_ip_family():
    endpoints = [
        parse_proxy("http://192.0.2.10:8080"),
        parse_proxy("https://192.0.2.11:443"),
        parse_proxy("socks5://[2001:4860:4860::1]:1080"),
    ]
    assert [item.scheme for item in filter_proxy_endpoints(endpoints, protocol="SOCKS5")] == ["socks5"]
    assert [item.host for item in filter_proxy_endpoints(endpoints, ip_version="IPv4")] == [
        "192.0.2.10", "192.0.2.11"
    ]
    assert [item.host for item in filter_proxy_endpoints(endpoints, ip_version="IPv6")] == [
        "2001:4860:4860::1"
    ]


def test_precheck_any_filters_preserve_all_entries():
    endpoints = [parse_proxy("192.0.2.10:8080"), parse_proxy("socks5://[2001:4860::1]:1080")]
    assert filter_proxy_endpoints(endpoints) == endpoints

def test_parse_authenticated_dns_hostname_proxy():
    endpoint = parse_proxy("user:password@gw.dataimpulse.com:1155")
    assert endpoint.host == "gw.dataimpulse.com"
    assert endpoint.port == 1155
    assert endpoint.username == "user"
    assert endpoint.password == "password"
    assert endpoint.masked == "http://***:***@gw.dataimpulse.com:1155"


def test_parse_dns_hostname_with_explicit_scheme_and_credentials():
    endpoint = parse_proxy("http://user:pass@gateway.example.net:8080")
    assert endpoint.scheme == "http"
    assert endpoint.host == "gateway.example.net"


@pytest.mark.parametrize(
    ("raw", "scheme", "host", "port", "username", "password"),
    [
        ("192.0.2.10:8080", "http", "192.0.2.10", 8080, None, None),
        ("192.0.2.10:8080:alice:secret", "http", "192.0.2.10", 8080, "alice", "secret"),
        ("alice:secret@192.0.2.10:8080", "http", "192.0.2.10", 8080, "alice", "secret"),
        ("alice:secret@gw.dataimpulse.com:1155", "http", "gw.dataimpulse.com", 1155, "alice", "secret"),
        ("socks5://alice:secret@gateway.example.net:1080", "socks5", "gateway.example.net", 1080, "alice", "secret"),
        ("https://gateway.example.net:443", "https", "gateway.example.net", 443, None, None),
        ("[2001:4860:4860::1]:1080", "http", "2001:4860:4860::1", 1080, None, None),
    ],
)
def test_all_documented_proxy_formats_are_auto_detected(raw, scheme, host, port, username, password):
    endpoint = parse_proxy(raw)
    assert (endpoint.scheme, endpoint.host, endpoint.port) == (scheme, host, port)
    assert (endpoint.username, endpoint.password) == (username, password)
    if username:
        assert username not in endpoint.masked
    if password:
        assert password not in endpoint.masked


def test_parse_proxy_batch_reports_duplicate_entries_without_exposing_credentials():
    from ipverity.services.proxy_parser import parse_proxy_batch_detailed

    endpoints, errors, duplicates = parse_proxy_batch_detailed(
        "alice:secret@GW.example.net:1155\n"
        "alice:secret@gw.example.net:1155\n"
        "bob:other@gw.example.net:1155\n"
        "bad-entry"
    )

    assert len(endpoints) == 2
    assert len(errors) == 1
    assert duplicates == 1
    assert "secret" not in str(endpoints)


@pytest.mark.parametrize(
    "proxy,expected",
    [
        ("192.0.2.10:8080", "IPv4"),
        ("http://user:pass@192.0.2.10:8080", "IPv4"),
        ("[2001:db8::10]:8080", "IPv6"),
        ("socks5://user:pass@[2001:db8::10]:1080", "IPv6"),
        ("gateway.example.net:8080", "Unknown"),
        ("not a proxy", "Unknown"),
    ],
)
def test_proxy_ip_version_from_display(proxy, expected):
    from ipverity.services.proxy_parser import proxy_ip_version_from_display

    assert proxy_ip_version_from_display(proxy) == expected


@pytest.mark.parametrize("value", [None, 123, b"192.0.2.1:8080", [], {}])
def test_parse_proxy_rejects_non_text_input(value):
    with pytest.raises(ValueError, match="must be text"):
        parse_proxy(value)


@pytest.mark.parametrize("scheme", [None, 1, [], {}])
def test_parse_proxy_rejects_non_text_default_scheme(scheme):
    with pytest.raises(ValueError, match="scheme must be text"):
        parse_proxy("192.0.2.1:8080", default_scheme=scheme)


def test_parse_proxy_normalizes_default_scheme_case():
    endpoint = parse_proxy("192.0.2.1:8080", default_scheme="SOCKS5")
    assert endpoint.scheme == "socks5"


@pytest.mark.parametrize("batch", [None, 123, b"192.0.2.1:8080", [], {}])
def test_parse_proxy_batch_rejects_non_text_input(batch):
    from ipverity.services.proxy_parser import parse_proxy_batch_detailed

    with pytest.raises(ValueError, match="batch must be text"):
        parse_proxy_batch_detailed(batch)


@pytest.mark.parametrize("limit", [True, False, 1.5, "10", None, 0, 5001])
def test_parse_proxy_batch_rejects_invalid_entry_limit(limit):
    from ipverity.services.proxy_parser import parse_proxy_batch_detailed

    with pytest.raises(ValueError, match="integer between 1 and 5000"):
        parse_proxy_batch_detailed("192.0.2.1:8080", max_entries=limit)


@pytest.mark.parametrize(
    "raw",
    [
        "http://user%0d%0apass:secret@gateway.example.net:8080",
        "http://user:pass%00word@gateway.example.net:8080",
        "user%0d:secret@gateway.example.net:8080",
        "user:pass%7f@gateway.example.net:8080",
        "http://user:secret@gateway.example.net:8080\n",
    ],
)
def test_parse_proxy_rejects_control_characters_in_entries_and_decoded_credentials(raw):
    with pytest.raises(ValueError, match="control characters"):
        parse_proxy(raw)


@pytest.mark.parametrize(
    "raw",
    [
        "http://:secret@gateway.example.net:8080",
        "http://user:@gateway.example.net:8080",
        ":secret@gateway.example.net:8080",
        "user:@gateway.example.net:8080",
    ],
)
def test_parse_proxy_rejects_empty_credentials(raw):
    with pytest.raises(ValueError, match="must not be empty"):
        parse_proxy(raw)


def test_every_user_requested_proxy_format_is_accepted():
    from ipverity.services.proxy_parser import parse_proxy_batch_detailed

    supplied_formats = [
        "192.0.2.10:8080",
        "192.0.2.10:8080:username:password",
        "username:password@192.0.2.10:8080",
        "username:password@gw.dataimpulse.com:1155",
        "http://username:password@192.0.2.10:8080",
        "socks4://username:password@proxy.example.net:1080",
        "socks5://username:password@proxy.example.net:1080",
        "https://proxy.example.net:443",
        "[2001:4860:4860::1]:1080",
    ]

    endpoints, errors, duplicates = parse_proxy_batch_detailed("\n".join(supplied_formats))

    # The third and fifth entries are equivalent to the second and are
    # intentionally deduplicated by the batch parser.
    assert len(endpoints) == 7
    assert errors == []
    assert duplicates == 2
    assert [endpoint.scheme for endpoint in endpoints] == [
        "http", "http", "http", "socks4", "socks5", "https", "http",
    ]
    assert all("username" not in endpoint.masked and "password" not in endpoint.masked
               for endpoint in endpoints if endpoint.username)


@pytest.mark.parametrize(
    ("proxy_version", "selected", "expected"),
    [
        ("IPv4", "IPv4", True),
        ("IPv4", "IPv6", False),
        ("IPv6", "IPv6", True),
        ("IPv6", "IPv4", False),
        ("Hostname", "IPv4", True),
        ("Hostname", "IPv6", True),
        ("Unknown", "IPv4", True),
        ("Unknown", "IPv6", True),
        ("IPv4", "Any IP version", True),
    ],
)
def test_proxy_ip_version_filter_keeps_unresolved_dns_gateways_eligible(
    proxy_version, selected, expected,
):
    from ipverity.services.proxy_parser import proxy_ip_version_matches_filter

    assert proxy_ip_version_matches_filter(proxy_version, selected) is expected


def test_proxy_ip_version_filter_rejects_unsupported_selection():
    from ipverity.services.proxy_parser import proxy_ip_version_matches_filter

    with pytest.raises(ValueError, match="IP version filter"):
        proxy_ip_version_matches_filter("IPv4", "IPv8")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("192.0.2.10:8080", "host:port"),
        ("192.0.2.10:8080:user:pass", "host:port:user:pass"),
        ("user:pass@192.0.2.10:8080", "user:pass@host:port"),
        ("http://user:pass@192.0.2.10:8080", "URI"),
        ("socks5://gateway.example.net:1080", "URI"),
        ("[2001:db8::1]:1080", "host:port"),
    ],
)
def test_proxy_parser_preserves_original_input_format(raw, expected):
    assert parse_proxy(raw).input_format == expected

def test_batch_parser_preserves_original_line_numbers_for_distinct_credentials():
    raw = (
        "http://alice:first-secret@proxy.example:8080\n"
        "http://bob:second-secret@proxy.example:8080\n"
    )
    endpoints, errors, duplicates = parse_proxy_batch_detailed(raw)

    assert errors == []
    assert duplicates == 0
    assert [item.source_line_number for item in endpoints] == [1, 2]
    assert [item.masked for item in endpoints] == [
        "http://***:***@proxy.example:8080",
        "http://***:***@proxy.example:8080",
    ]
    assert "first-secret" not in repr(endpoints)
    assert "second-secret" not in repr(endpoints)


def test_bulk_mode_preserves_duplicate_rows_and_original_line_numbers():
    raw = (
        "alice:secret@gw.example.net:1155\\n"
        "alice:secret@gw.example.net:1155\\n"
        "bob:other@gw.example.net:1155\\n"
    )
    endpoints, errors, duplicates = parse_proxy_batch_detailed(raw, preserve_duplicates=True)

    assert errors == []
    assert duplicates == 1
    assert len(endpoints) == 3
    assert [item.source_line_number for item in endpoints] == [1, 2, 3]
    assert endpoints[0].username == endpoints[1].username == "alice"
    assert endpoints[2].username == "bob"
    assert "secret" not in str(endpoints)
