from pathlib import Path


def test_owner_admin_key_routes_require_owner_session_not_legacy_admin_header():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    helper = source.split("async function ownerSessionAuthorized", 1)[1].split("async function createOwnerSession", 1)[0]
    assert "ipverity_owner_session" in helper
    assert "x-ipverity-admin-key" not in helper
    assert 'request.headers.get("origin")' in helper
    route = source.split('if (path.startsWith("/v1/owner/admin-keys"))', 1)[1].split('if (request.method === "POST" && path === "/v1/contact")', 1)[0]
    assert "ownerSessionAuthorized(request, env)" in route
    assert "IPVERITY_LICENSE_ADMIN_KEY" not in route


def test_admin_keys_are_one_time_displayed_hashed_and_owner_revocable():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    assert "function randomManagementKey()" in source
    assert "await sha256(key)" in source
    assert "key_id,key_hash,label,role,permissions_json,status" in source
    assert 'warning:"This key is shown once' in source
    assert "admin_key.created" in source
    assert "admin_key.revoked" in source
    assert "status='revoked',revoked_at=?" in source


def test_admin_key_permissions_are_allowlisted_and_not_owner_capabilities():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    allowlist = source.split("const ADMIN_PERMISSION_ALLOWLIST", 1)[1].split("function randomManagementKey", 1)[0]
    assert '"licenses.read"' in allowlist
    assert '"updates.stage"' in allowlist
    assert '"storage.manage"' in allowlist
    assert '"diagnostics.repair"' in allowlist
    assert '"owner.manage"' not in allowlist
    assert "requested.some(value => !ADMIN_PERMISSION_ALLOWLIST.has(value))" in source
