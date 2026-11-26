import pytest

from ipverity.services.proxy_parser import parse_proxy_batch


def test_batch_parser_skips_comments_blanks_and_deduplicates():
    raw = "\n# my list\n192.0.2.10:8080\n\n192.0.2.10:8080\n192.0.2.11:3128\n"
    endpoints, errors = parse_proxy_batch(raw)
    assert [item.host for item in endpoints] == ["192.0.2.10", "192.0.2.11"]
    assert errors == []


def test_batch_parser_reports_line_numbers_without_stopping():
    endpoints, errors = parse_proxy_batch("192.0.2.10:8080\ninvalid\n192.0.2.11:3128")
    assert len(endpoints) == 2
    assert errors[0][0] == 2


def test_batch_parser_enforces_hard_limit():
    with pytest.raises(ValueError, match="limit"):
        parse_proxy_batch("192.0.2.10:80\n192.0.2.11:81", max_entries=1)


def test_batch_parser_rejects_unreasonable_configured_limit():
    with pytest.raises(ValueError):
        parse_proxy_batch("", max_entries=5001)
