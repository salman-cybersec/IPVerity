from pathlib import Path


def test_legacy_shared_admin_key_authentication_and_management_routes_are_removed():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    actor = source.split("async function managementActor", 1)[1].split(
        "async function managementPermissionAuthorized", 1
    )[0]
    assert "adminAccountSessionAuthorized(request,env)" in actor
    assert "adminSessionAuthorized" not in actor
    assert "async function adminSessionAuthorized" not in source
    assert "function createAdminSession" not in source
    assert "function randomManagementKey" not in source
    assert "/v1/owner/admin-keys" not in source
    assert "management_keys" not in source


def test_individual_admin_permissions_are_allowlisted_and_not_owner_capabilities():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    allowlist = source.split("const ADMIN_PERMISSION_ALLOWLIST", 1)[1].split(
        "async function hashAdminPassword", 1
    )[0]
    assert '"licenses.read"' in allowlist
    assert '"updates.stage"' in allowlist
    assert '"storage.manage"' not in allowlist
    assert '"diagnostics.repair"' not in allowlist
    assert '"owner.manage"' not in allowlist
    assert "requested.some(value => !ADMIN_PERMISSION_ALLOWLIST.has(value))" not in source
    assert "permissions.some(x=>!ADMIN_PERMISSION_ALLOWLIST.has(x))" in source


def test_admin_account_passwords_are_salted_and_hashed_with_pbkdf2():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    helper = source.split("async function hashAdminPassword", 1)[1].split(
        "async function adminAccountSessionAuthorized", 1
    )[0]
    assert "PBKDF2" in helper
    assert "iterations:210000" in helper
    assert "SHA-256" in helper
    assert "crypto.getRandomValues(new Uint8Array(16))" in helper
    assert "async function verifyAdminPassword" in helper
