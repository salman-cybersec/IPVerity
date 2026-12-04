from unittest.mock import Mock

import pytest

from ipverity.services import credentials


class FakeBackend:
    priority = 1


def test_save_and_read_api_key_uses_os_credential_store(monkeypatch):
    backend = FakeBackend()
    store = {}
    monkeypatch.setattr(credentials.keyring, "get_keyring", lambda: backend)
    monkeypatch.setattr(credentials.keyring, "set_password", lambda service, account, value: store.update({(service, account): value}))
    monkeypatch.setattr(credentials.keyring, "get_password", lambda service, account: store.get((service, account)))

    credentials.save_abuseipdb_key("  secret-value  ")

    assert credentials.get_abuseipdb_key() == "secret-value"
    assert store[("IPVerity", "abuseipdb-api-key")] == "secret-value"


def test_delete_api_key_uses_os_credential_store(monkeypatch):
    backend = FakeBackend()
    deleted = []
    monkeypatch.setattr(credentials.keyring, "get_keyring", lambda: backend)
    monkeypatch.setattr(credentials.keyring, "delete_password", lambda service, account: deleted.append((service, account)))

    credentials.delete_abuseipdb_key()

    assert deleted == [("IPVerity", "abuseipdb-api-key")]


def test_credential_store_refuses_insecure_fail_backend(monkeypatch):
    backend = Mock(priority=0)
    monkeypatch.setattr(credentials.keyring, "get_keyring", lambda: backend)

    with pytest.raises(credentials.CredentialStoreError, match="No secure OS credential store"):
        credentials.save_abuseipdb_key("secret-value")


def test_empty_api_key_is_rejected_before_storage(monkeypatch):
    request = Mock()
    monkeypatch.setattr(credentials.keyring, "set_password", request)

    with pytest.raises(ValueError, match="Enter an API key"):
        credentials.save_abuseipdb_key("  ")

    request.assert_not_called()


def test_save_and_read_ipqualityscore_key_uses_os_credential_store(monkeypatch):
    backend = FakeBackend()
    store = {}
    monkeypatch.setattr(credentials.keyring, "get_keyring", lambda: backend)
    monkeypatch.setattr(credentials.keyring, "set_password", lambda service, account, value: store.update({(service, account): value}))
    monkeypatch.setattr(credentials.keyring, "get_password", lambda service, account: store.get((service, account)))
    credentials.save_ipqualityscore_key("  ipqs-secret  ")
    assert credentials.get_ipqualityscore_key() == "ipqs-secret"
    assert store[("IPVerity", "ipqualityscore-api-key")] == "ipqs-secret"


def test_delete_ipqualityscore_key_uses_os_credential_store(monkeypatch):
    backend = FakeBackend()
    deleted = []
    monkeypatch.setattr(credentials.keyring, "get_keyring", lambda: backend)
    monkeypatch.setattr(credentials.keyring, "delete_password", lambda service, account: deleted.append((service, account)))
    credentials.delete_ipqualityscore_key()
    assert deleted == [("IPVerity", "ipqualityscore-api-key")]
