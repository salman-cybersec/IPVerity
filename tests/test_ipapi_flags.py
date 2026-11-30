from unittest.mock import Mock
import pytest
from ipverity.services.ipapi_flags import lookup_ipapi_flags


def test_ipapi_flags_validates_and_returns_flags(monkeypatch):
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"status":"success","query":"8.8.8.8","proxy":False,"hosting":True}
    monkeypatch.setattr("ipverity.services.ipapi_flags.httpx.get",lambda *a,**k:response)
    assert lookup_ipapi_flags("8.8.8.8") == {"status":"available","is_proxy":False,"is_hosting":True,"source":"ip-api.com"}


def test_ipapi_flags_rejects_mismatched_ip(monkeypatch):
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"status":"success","query":"1.1.1.1","proxy":False,"hosting":False}
    monkeypatch.setattr("ipverity.services.ipapi_flags.httpx.get",lambda *a,**k:response)
    with pytest.raises(ValueError, match="IP mismatch"):
        lookup_ipapi_flags("8.8.8.8")


def test_ipapi_flags_skips_nonpublic_without_request(monkeypatch):
    monkeypatch.setattr("ipverity.services.ipapi_flags.httpx.get",lambda *a,**k:pytest.fail("unexpected request"))
    assert lookup_ipapi_flags("192.168.1.1") == {"status":"skipped"}
