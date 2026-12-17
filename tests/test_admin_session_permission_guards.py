from pathlib import Path


def test_admin_login_uses_individual_password_hash_and_revocable_account_session():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    assert 'path === "/admin/login"' in source
    login = source.split('path === "/admin/session"', 1)[1].split('path === "/admin/logout"', 1)[0]
    assert 'verifyAdminPassword(password,row.password_salt,row.password_hash)' in login
    assert 'SELECT * FROM admin_accounts WHERE username=? COLLATE NOCASE' in login
    assert 'row.status!=="active"' in login
    assert 'row.expires_at' in login
    assert 'rateLimit(env.DB,"admin-account-login:"+ip,8,300)' in login
    assert 'managementCookie("ipverity_admin_account_session",token,14400)' in login
    assert 'INSERT INTO admin_account_sessions' in login
    assert 'await sha256(token)' in login
    assert 'ipverity_owner_session' not in login


def test_management_actor_accepts_only_owner_or_individual_admin_accounts():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    actor = source.split("async function managementActor", 1)[1].split(
        "async function managementPermissionAuthorized", 1
    )[0]
    assert "ownerSessionAuthorized(request,env)" in actor
    assert "adminAccountSessionAuthorized(request,env)" in actor
    assert "adminSessionAuthorized" not in actor
    assert "async function adminSessionAuthorized" not in source
    assert 'ipverity_admin_session=([^;]+)' not in source
    assert "/v1/owner/admin-keys" not in source
    verifier = source.split("async function adminAccountSessionAuthorized", 1)[1].split(
        "async function managementActor", 1
    )[0]
    assert "admin_account_sessions" in verifier
    assert "admin_accounts" in verifier
    assert "token_hash" in verifier
    assert 'r.status!=="active"' in verifier
    assert "r.session_expires" in verifier
    assert "ADMIN_PERMISSION_ALLOWLIST.has(p)" in verifier


def test_owner_admin_account_routes_are_not_reachable_from_admin_actor():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    owner_routes = source.split('if(path.startsWith("/v1/owner/admin-accounts"))', 1)[1].split(
        'if (request.method === "POST" && path === "/v1/contact")', 1
    )[0]
    assert "ownerSessionAuthorized(request,env)" in owner_routes
    assert 'return fail(403,"Owner session authorization is required.")' in owner_routes
    assert 'path.startsWith("/v1/owner/admin-keys")' not in source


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


def test_owner_session_remains_owner_only_and_shared_admin_header_is_not_accepted():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    helper = source.split("async function adminAuthorized", 1)[1].split(
        "async function ownerSessionAuthorized", 1
    )[0]
    assert "return ownerSessionAuthorized(request, env)" in helper
    assert "x-ipverity-admin-key" not in helper
    owner = source.split("async function ownerSessionAuthorized", 1)[1].split(
        "function managementCookie", 1
    )[0]
    assert "ipverity_owner_session" in owner
    assert 'request.headers.get("origin")' in owner
    assert "/v1/owner/admin-keys" not in source


def test_admin_logout_clears_each_admin_cookie_with_a_separate_set_cookie_header():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    logout = source.split('path === "/admin/logout"', 1)[1].split(
        'path === "/v1/admin/session"', 1
    )[0]
    assert 'headers.append("set-cookie",clearManagementCookie("ipverity_admin_account_session"))' in logout
    assert 'headers.append("set-cookie",clearManagementCookie("ipverity_admin_session"))' in logout
    assert 'clearManagementCookie("ipverity_admin_account_session")+"; "+clearManagementCookie' not in logout


def test_owner_admin_account_mutations_are_audited_without_password_material():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    routes = source.split('path.startsWith("/v1/owner/admin-accounts")', 1)[1].split(
        'if (request.method === "POST" && path === "/v1/contact")', 1
    )[0]
    assert "admin.account_permissions_updated" in routes
    assert "admin.password_reset" in routes
    assert "admin.account_status_changed" in routes
    assert "management_audit_log" in routes
    audit_writes = [
        line for line in routes.splitlines()
        if "INSERT INTO management_audit_log" in line
    ]
    assert len(audit_writes) >= 4
    assert all("password_hash" not in line and "password_salt" not in line for line in audit_writes)


def test_activation_key_reveal_is_owner_only_even_for_license_manage_admins():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    reveal = source.split('if (request.method === "POST" && path === "/v1/admin/licenses/reveal")', 1)[1].split('if (request.method === "POST" && path === "/v1/admin/licenses/rename")', 1)[0]
    assert "ownerSessionAuthorized(request, env)" in reveal
    assert "Only the Owner can reveal activation keys." in reveal
    assert reveal.index("ownerSessionAuthorized") < reveal.index("bodyJson(request)")
