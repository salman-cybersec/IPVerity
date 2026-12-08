"""OS-backed credential storage for provider API keys."""

from __future__ import annotations

import keyring
from keyring.errors import KeyringError

SERVICE_NAME = "IPVerity"
ABUSEIPDB_ACCOUNT = "abuseipdb-api-key"
IPQUALITYSCORE_ACCOUNT = "ipqualityscore-api-key"


class CredentialStoreError(RuntimeError):
    """Raised when a secure OS credential backend is unavailable."""


def _ensure_backend() -> None:
    try:
        backend = keyring.get_keyring()
        if float(getattr(backend, "priority", 0)) <= 0:
            raise CredentialStoreError(
                "No secure OS credential store is available. Configure the API key with the ABUSEIPDB_API_KEY environment variable instead."
            )
    except CredentialStoreError:
        raise
    except Exception as exc:
        raise CredentialStoreError(
            "The OS credential store is unavailable. Configure the API key with the ABUSEIPDB_API_KEY environment variable instead."
        ) from exc


def save_abuseipdb_key(value: str) -> None:
    """Save a non-empty API key using the active OS credential backend."""
    secret = value.strip()
    if not secret:
        raise ValueError("Enter an API key before saving.")
    _ensure_backend()
    try:
        keyring.set_password(SERVICE_NAME, ABUSEIPDB_ACCOUNT, secret)
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The API key could not be saved to the OS credential store.") from exc


def get_abuseipdb_key() -> str | None:
    """Return the saved API key, or None when no key is configured."""
    _ensure_backend()
    try:
        return keyring.get_password(SERVICE_NAME, ABUSEIPDB_ACCOUNT)
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The API key could not be read from the OS credential store.") from exc


def delete_abuseipdb_key() -> None:
    """Delete the saved API key without exposing its value."""
    _ensure_backend()
    try:
        keyring.delete_password(SERVICE_NAME, ABUSEIPDB_ACCOUNT)
    except keyring.errors.PasswordDeleteError:
        return
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The API key could not be removed from the OS credential store.") from exc


def save_ipqualityscore_key(value: str) -> None:
    """Save the IPQualityScore private API key in the OS credential store."""
    secret = value.strip()
    if not secret:
        raise ValueError("Enter an IPQualityScore API key before saving.")
    _ensure_backend()
    try:
        keyring.set_password(SERVICE_NAME, IPQUALITYSCORE_ACCOUNT, secret)
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The IPQualityScore API key could not be saved to the OS credential store.") from exc


def get_ipqualityscore_key() -> str | None:
    """Return the saved IPQualityScore key, or None when not configured."""
    _ensure_backend()
    try:
        return keyring.get_password(SERVICE_NAME, IPQUALITYSCORE_ACCOUNT)
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The IPQualityScore API key could not be read from the OS credential store.") from exc


def delete_ipqualityscore_key() -> None:
    """Remove the saved IPQualityScore key from the OS credential store."""
    _ensure_backend()
    try:
        keyring.delete_password(SERVICE_NAME, IPQUALITYSCORE_ACCOUNT)
    except keyring.errors.PasswordDeleteError:
        return
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The IPQualityScore API key could not be removed from the OS credential store.") from exc


FFRAUD_ACCOUNT = "ffraud-api-key"


def save_ffraud_key(value: str) -> None:
    """Save the FFraud secret API key in the OS credential store."""
    secret = value.strip()
    if not secret:
        raise ValueError("Enter an FFraud API key before saving.")
    _ensure_backend()
    try:
        keyring.set_password(SERVICE_NAME, FFRAUD_ACCOUNT, secret)
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The FFraud API key could not be saved to the OS credential store.") from exc


def get_ffraud_key() -> str | None:
    """Return the saved FFraud key, or None when no key is configured."""
    _ensure_backend()
    try:
        return keyring.get_password(SERVICE_NAME, FFRAUD_ACCOUNT)
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The FFraud API key could not be read from the OS credential store.") from exc


def delete_ffraud_key() -> None:
    """Remove the FFraud key from the OS credential store."""
    _ensure_backend()
    try:
        keyring.delete_password(SERVICE_NAME, FFRAUD_ACCOUNT)
    except keyring.errors.PasswordDeleteError:
        return
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The FFraud API key could not be removed from the OS credential store.") from exc


PROXYCHECK_ACCOUNT = "proxycheck-api-key"


def save_proxycheck_key(value: str) -> None:
    """Save the ProxyCheck.io API key in the OS credential manager."""
    secret = value.strip()
    if not secret:
        raise ValueError("Enter a ProxyCheck API key before saving.")
    _ensure_backend()
    try:
        keyring.set_password(SERVICE_NAME, PROXYCHECK_ACCOUNT, secret)
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The ProxyCheck API key could not be saved to the OS credential store.") from exc


def get_proxycheck_key() -> str | None:
    """Return the saved ProxyCheck key, or None when not configured."""
    _ensure_backend()
    try:
        return keyring.get_password(SERVICE_NAME, PROXYCHECK_ACCOUNT)
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The ProxyCheck API key could not be read from the OS credential store.") from exc


def delete_proxycheck_key() -> None:
    """Remove the ProxyCheck key from the OS credential manager."""
    _ensure_backend()
    try:
        keyring.delete_password(SERVICE_NAME, PROXYCHECK_ACCOUNT)
    except keyring.errors.PasswordDeleteError:
        return
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The ProxyCheck API key could not be removed from the OS credential store.") from exc


PRIVATE_DEVICE_TOKEN_ACCOUNT = "private-service-device-token"


def save_private_device_token(value: str) -> None:
    """Save this installation's private-service token in the OS credential manager."""
    secret = value.strip()
    if len(secret) < 40:
        raise ValueError("The private service returned an invalid device token.")
    _ensure_backend()
    try:
        keyring.set_password(SERVICE_NAME, PRIVATE_DEVICE_TOKEN_ACCOUNT, secret)
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The device token could not be saved to the OS credential store.") from exc


def get_private_device_token() -> str | None:
    """Return this installation's private-service token, if enrolled."""
    _ensure_backend()
    try:
        return keyring.get_password(SERVICE_NAME, PRIVATE_DEVICE_TOKEN_ACCOUNT)
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The device token could not be read from the OS credential store.") from exc


def delete_private_device_token() -> None:
    """Remove this installation's private-service token from the OS credential manager."""
    _ensure_backend()
    try:
        keyring.delete_password(SERVICE_NAME, PRIVATE_DEVICE_TOKEN_ACCOUNT)
    except keyring.errors.PasswordDeleteError:
        return
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The device token could not be removed from the OS credential store.") from exc



def _provider_account(provider_id: str) -> str:
    """Return a stable per-provider account name for local OS credential storage."""
    import re
    value = str(provider_id or "").strip().casefold()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,48}", value):
        raise ValueError("Invalid provider identifier.")
    return "provider-api-key:" + value


def save_provider_key(provider_id: str, value: str) -> None:
    """Save an optional provider key on this PC only."""
    secret = str(value or "").strip()
    if not secret:
        raise ValueError("Enter an API key before saving.")
    if len(secret) > 4096:
        raise ValueError("API key is too long.")
    account = _provider_account(provider_id)
    _ensure_backend()
    try:
        keyring.set_password(SERVICE_NAME, account, secret)
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The provider API key could not be saved to this PC's OS credential store.") from exc


def get_provider_key(provider_id: str) -> str | None:
    """Read an optional provider key from this PC's OS credential store."""
    account = _provider_account(provider_id)
    _ensure_backend()
    try:
        return keyring.get_password(SERVICE_NAME, account)
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The provider API key could not be read from this PC's OS credential store.") from exc


def delete_provider_key(provider_id: str) -> None:
    """Remove an optional provider key from this PC's OS credential store."""
    account = _provider_account(provider_id)
    _ensure_backend()
    try:
        keyring.delete_password(SERVICE_NAME, account)
    except keyring.errors.PasswordDeleteError:
        return
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The provider API key could not be removed from this PC's OS credential store.") from exc


LICENSE_DEVICE_TOKEN_ACCOUNT = "license-device-token"


def save_license_device_token(value: str) -> None:
    """Save the activated license's device token in the OS credential manager."""
    secret = value.strip()
    if len(secret) < 40:
        raise ValueError("The license service returned an invalid device token.")
    _ensure_backend()
    try:
        keyring.set_password(SERVICE_NAME, LICENSE_DEVICE_TOKEN_ACCOUNT, secret)
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The license device token could not be saved securely.") from exc


def get_license_device_token() -> str | None:
    """Return the active license device token, if this PC has been activated."""
    _ensure_backend()
    try:
        return keyring.get_password(SERVICE_NAME, LICENSE_DEVICE_TOKEN_ACCOUNT)
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The license device token could not be read securely.") from exc


def delete_license_device_token() -> None:
    """Remove the active license device token from the OS credential manager."""
    _ensure_backend()
    try:
        keyring.delete_password(SERVICE_NAME, LICENSE_DEVICE_TOKEN_ACCOUNT)
    except keyring.errors.PasswordDeleteError:
        return
    except (KeyringError, RuntimeError, OSError) as exc:
        raise CredentialStoreError("The license device token could not be removed securely.") from exc
