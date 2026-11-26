import pytest

from ipverity.services.proxy_parser import parse_proxy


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
        "", "example.com:8080", "192.0.2.1:0", "192.0.2.1:65536",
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
