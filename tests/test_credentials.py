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



def test_optional_provider_key_is_saved_only_under_pc_local_provider_account(monkeypatch):
    backend = FakeBackend()
    store = {}
    monkeypatch.setattr(credentials.keyring, "get_keyring", lambda: backend)
    monkeypatch.setattr(credentials.keyring, "set_password", lambda service, account, value: store.update({(service, account): value}))
    monkeypatch.setattr(credentials.keyring, "get_password", lambda service, account: store.get((service, account)))
    credentials.save_provider_key("greynoise", "  local-secret  ")
    assert credentials.get_provider_key("greynoise") == "local-secret"
    assert store[("IPVerity", "provider-api-key:greynoise")] == "local-secret"


def test_optional_provider_key_can_be_removed_locally(monkeypatch):
    backend = FakeBackend()
    deleted = []
    monkeypatch.setattr(credentials.keyring, "get_keyring", lambda: backend)
    monkeypatch.setattr(credentials.keyring, "delete_password", lambda service, account: deleted.append((service, account)))
    credentials.delete_provider_key("virustotal")
    assert deleted == [("IPVerity", "provider-api-key:virustotal")]


@pytest.mark.parametrize("provider_id", ["", "../other", "provider:secret", "A provider"])
def test_optional_provider_account_rejects_invalid_identifier(provider_id):
    with pytest.raises(ValueError, match="Invalid provider identifier"):
        credentials.save_provider_key(provider_id, "secret")


def test_optional_provider_key_rejects_empty_or_oversized_secret(monkeypatch):
    backend = FakeBackend()
    monkeypatch.setattr(credentials.keyring, "get_keyring", lambda: backend)
    with pytest.raises(ValueError, match="Enter an API key"):
        credentials.save_provider_key("greynoise", " ")
    with pytest.raises(ValueError, match="too long"):
        credentials.save_provider_key("greynoise", "x" * 4097)
