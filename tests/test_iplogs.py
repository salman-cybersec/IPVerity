from unittest.mock import Mock

import pytest

from ipverity.services.iplogs import lookup_iplogs


def test_iplogs_normalizes_positive_vpn_proxy_and_matched_signals(monkeypatch):
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "ip": "8.8.8.8", "verdict": "vpn_detected", "score": 0.9,
        "is_vpn": True, "is_proxy": False, "is_tor": False,
        "vpn_provider": "Example VPN", "signals": [
            {"type": "known_vpn_cidr", "matched": True, "detail": "Published VPN range", "weight": 0.8},
            {"type": "no_match", "matched": False},
        ],
    }
    monkeypatch.setattr("ipverity.services.iplogs.httpx.get", lambda *a, **k: response)
    result = lookup_iplogs("8.8.8.8")
    assert result["is_vpn"] is True
    assert result["vpn_provider"] == "Example VPN"
    assert len(result["signals"]) == 1
    assert result["signals"][0]["type"] == "known_vpn_cidr"


def test_iplogs_rejects_mismatched_ip(monkeypatch):
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"ip": "1.1.1.1", "is_vpn": True}
    monkeypatch.setattr("ipverity.services.iplogs.httpx.get", lambda *a, **k: response)
    with pytest.raises(ValueError, match="mismatched"):
        lookup_iplogs("8.8.8.8")


def test_iplogs_does_not_treat_missing_flags_as_false(monkeypatch):
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"ip": "8.8.8.8", "verdict": "suspicious"}
    monkeypatch.setattr("ipverity.services.iplogs.httpx.get", lambda *a, **k: response)
    result = lookup_iplogs("8.8.8.8")
    assert result["is_vpn"] is None
    assert result["is_proxy"] is None



def test_iplogs_classifies_residential_proxy_from_asn_registry_signal(monkeypatch):
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "ip": "8.8.8.8",
        "is_proxy": False,
        "is_residential_proxy": False,
        "proxy_type": None,
        "signals": [{
            "type": "asn_registry_residential_isp_override",
            "matched": True,
            "detail": "Residential ISP allocation",
        }],
    }
    monkeypatch.setattr("ipverity.services.iplogs.httpx.get", lambda *a, **k: response)

    result = lookup_iplogs("8.8.8.8")

    assert result["is_proxy"] is True
    assert result["is_residential_proxy"] is True
    assert result["proxy_type"] == "Residential proxy"
