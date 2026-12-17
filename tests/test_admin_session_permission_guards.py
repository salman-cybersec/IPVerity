from pathlib import Path


def test_admin_login_uses_hashed_owner_issued_key_and_sets_separate_session_cookie():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    assert 'path === "/admin/login"' in source
    login = source.split('path === "/admin/session"', 1)[1].split('path === "/admin/logout"', 1)[0]
    assert 'await sha256(supplied)' in login
    assert 'status!=="active"' in login
    assert 'row.expires_at' in login
    assert 'rateLimit(env.DB,"admin-login:"+ip,8,300)' in login
    assert 'managementCookie("ipverity_admin_session",token,14400)' in login
    assert 'ipverity_owner_session' not in login


def test_admin_session_is_separate_signed_revocable_and_permission_scoped():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    verifier = source.split("async function adminSessionAuthorized", 1)[1].split(
        "async function managementActor", 1
    )[0]
    assert "ipverity_admin_session" in verifier
    assert "management_keys WHERE key_id=?" in verifier
    assert 'row.status !== "active"' in verifier
    assert "row.expires_at" in verifier
    assert "crypto.subtle.verify" in verifier
    assert "ADMIN_PERMISSION_ALLOWLIST.has(value)" in verifier


def test_admin_api_guards_enforce_read_and_manage_permissions_separately():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    assert 'request.method==="GET"?"licenses.read":"licenses.manage"' in source
    assert 'request.method==="GET"?"support.read":"support.manage"' in source
    assert 'request.method==="GET"?"updates.read":"updates.stage"' in source
    updates = source.split('path.startsWith("/v1/admin/updates")', 1)[1].split(
        'path.startsWith("/v1/admin/support")', 1
    )[0]
    assert 'actor.role==="admin" && request.method!=="GET"' in updates
    assert "Owner approval is required for production release changes." in updates


def test_owner_session_remains_owner_only_and_admin_keys_are_not_shared_header_auth():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    helper = source.split("async function adminAuthorized", 1)[1].split(
        "async function ownerSessionAuthorized", 1
    )[0]
    assert "return ownerSessionAuthorized(request, env)" in helper
    assert "x-ipverity-admin-key" not in helper
    owner_route = source.split('path.startsWith("/v1/owner/admin-keys")', 1)[1].split(
        'path === "/v1/contact"', 1
    )[0]
    assert "ownerSessionAuthorized(request, env)" in owner_route
