from pathlib import Path

WORKER = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")


def _section(start: str, end: str) -> str:
    left = WORKER.index(start)
    right = WORKER.index(end, left + len(start))
    return WORKER[left:right]


def test_owner_admin_account_crud_is_protected_by_owner_session_before_data_access():
    routes = _section('if(path.startsWith("/v1/owner/admin-accounts"))', 'if (path.startsWith("/v1/admin/release-candidates"))')
    guard = 'if(!(await ownerSessionAuthorized(request,env)))return fail(403'
    assert guard in routes
    assert routes.index(guard) < routes.index('if(request.method==="GET"')
    assert 'admin_accounts' in routes
    assert 'admin_account_sessions' in routes


def test_admin_sessions_are_individual_active_and_permission_allowlisted():
    session = _section("async function adminAccountSessionAuthorized", "async function managementActor")
    assert "ipverity_admin_account_session" in session
    assert "JOIN admin_accounts a ON a.account_id=s.account_id" in session
    assert 'r.status!=="active"' in session
    assert "r.session_expires" in session
    assert "r.expires_at" in session
    assert "permissions.some(p=>!ADMIN_PERMISSION_ALLOWLIST.has(p))" in session
    assert 'return {role:"admin",key_id:r.account_id' in session


def test_management_actor_never_falls_back_to_legacy_shared_admin_key():
    actor = _section("async function managementActor", "function adminLoginPage")
    assert "ownerSessionAuthorized(request,env)" in actor
    assert "adminAccountSessionAuthorized(request,env)" in actor
    assert "adminSessionAuthorized" not in WORKER
    assert "adminSessionAuthorized" not in actor


def test_release_candidate_routes_separate_read_stage_test_and_owner_publish_permissions():
    routes = _section('if (path.startsWith("/v1/admin/release-candidates"))', 'if (path.startsWith("/v1/admin/updates"))')
    assert 'const isRead=request.method==="GET" && path==="/v1/admin/release-candidates"' in routes
    assert 'const isDownload=request.method==="GET" && path==="/v1/admin/release-candidates/download"' in routes
    assert '"updates.read":path.endsWith("/test-result")?"updates.test":"updates.stage"' in routes
    assert 'actor.role!=="owner"||!(await ownerSessionAuthorized(request,env))' in routes
    assert 'release_candidate.approved' in routes
    assert 'release_candidate.published' in routes


def test_update_mutations_require_stage_permission_and_are_owner_only_for_admin_accounts():
    routes = _section('if (path.startsWith("/v1/admin/updates"))', 'if (path.startsWith("/v1/admin/support"))')
    assert 'request.method==="GET"?"updates.read":"updates.stage"' in routes
    assert 'actor.role==="admin" && request.method!=="GET"' in routes


def test_support_and_license_routes_use_separate_read_and_manage_permissions():
    support = _section('if (path.startsWith("/v1/admin/support"))', 'if (path.startsWith("/v1/admin/licenses"))')
    licenses = _section('if (path.startsWith("/v1/admin/licenses"))', 'if (request.method === "GET" && path === "/v1/updates/releases")')
    assert 'request.method==="GET"?"support.read":"support.manage"' in support
    assert 'request.method==="GET"?"licenses.read":"licenses.manage"' in licenses


def test_cloudflare_account_usage_is_owner_only_not_admin_permission_controlled():
    usage = _section('if (path === "/v1/usage/cloudflare")', 'if (path.startsWith("/v1/admin/release-candidates"))')
    assert "adminAuthorized(request, env)" in usage
    assert "Owner authorization is required" in usage
    assert "managementPermissionAuthorized" not in usage


def test_admin_permission_allowlist_excludes_owner_management_capabilities():
    allowlist = _section("const ADMIN_PERMISSION_ALLOWLIST", "async function hashAdminPassword")
    assert '"licenses.read"' in allowlist
    assert '"licenses.manage"' in allowlist
    assert '"updates.read"' in allowlist
    assert '"updates.stage"' in allowlist
    assert '"updates.test"' in allowlist
    assert '"support.read"' in allowlist
    assert '"support.manage"' in allowlist
    assert '"owner.manage"' not in allowlist


def test_admin_permission_allowlist_contains_only_implemented_admin_capabilities():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    allowlist = _section("const ADMIN_PERMISSION_ALLOWLIST", "async function hashAdminPassword")
    for permission in ("licenses.read", "licenses.manage", "support.read", "support.manage",
                       "updates.read", "updates.stage", "updates.test"):
        assert f'"{permission}"' in allowlist
    for permission in ("storage.read", "storage.manage", "diagnostics.read",
                       "diagnostics.repair", "plans.review"):
        assert f'"{permission}"' not in allowlist
        assert f'value="{permission}"' not in source



def test_owner_admin_account_management_routes_all_require_owner_before_database_access():
    routes = _section('if(path.startsWith("/v1/owner/admin-accounts"))', 'if (request.method === "POST" && path === "/v1/contact")')
    guard = 'if(!(await ownerSessionAuthorized(request,env)))return fail(403'
    assert routes.count(guard) == 1
    assert routes.index(guard) < routes.index('if(request.method==="GET"')
    for route in (
        'path==="/v1/owner/admin-accounts"',
        'path==="/v1/owner/admin-accounts/update"',
        'path==="/v1/owner/admin-accounts/password"',
        'path==="/v1/owner/admin-accounts/status"',
    ):
        assert route in routes
    assert 'return fail(405,"Method not allowed.")' in routes


def test_admin_route_permission_matrix_covers_each_supported_capability():
    candidates = _section('if (path.startsWith("/v1/admin/release-candidates"))', 'if (path.startsWith("/v1/admin/updates"))')
    updates = _section('if (path.startsWith("/v1/admin/updates"))', 'if (path.startsWith("/v1/admin/support"))')
    support = _section('if (path.startsWith("/v1/admin/support"))', 'if (path.startsWith("/v1/admin/licenses"))')
    licenses = _section('if (path.startsWith("/v1/admin/licenses"))', 'if (request.method === "GET" && path === "/v1/updates/releases")')

    # Read-only endpoints require their read permission; mutations require manage/stage.
    assert 'const isRead=request.method==="GET" && path==="/v1/admin/release-candidates"' in candidates
    assert 'const isDownload=request.method==="GET" && path==="/v1/admin/release-candidates/download"' in candidates
    assert '"updates.read":path.endsWith("/test-result")?"updates.test":"updates.stage"' in candidates
    assert 'request.method==="GET"?"updates.read":"updates.stage"' in updates
    assert 'request.method==="GET"?"support.read":"support.manage"' in support
    assert 'request.method==="GET"?"licenses.read":"licenses.manage"' in licenses

    # Each prefix guard must run before any endpoint can read or mutate protected data.
    for section, guard in (
        (candidates, 'managementPermissionAuthorized(request,env,permission)'),
        (updates, 'managementPermissionAuthorized(request,env,permission)'),
        (support, 'managementPermissionAuthorized(request,env,permission)'),
        (licenses, 'managementPermissionAuthorized(request,env,permission)'),
    ):
        assert section.index(guard) < section.find('env.DB.prepare')


def test_owner_only_release_and_license_actions_cannot_be_granted_to_admin_accounts():
    candidates = _section('if (path.startsWith("/v1/admin/release-candidates"))', 'if (path.startsWith("/v1/admin/updates"))')
    licenses = _section('if (path.startsWith("/v1/admin/licenses"))', 'if (request.method === "GET" && path === "/v1/updates/releases")')
    assert 'path==="/v1/admin/release-candidates/approve"' in candidates
    assert 'path==="/v1/admin/release-candidates/publish"' in candidates
    assert candidates.count('actor.role!=="owner"||!(await ownerSessionAuthorized(request,env))') == 2
    assert 'path === "/v1/admin/licenses/reveal"' in licenses
    assert 'if (!(await ownerSessionAuthorized(request, env))) return fail(403' in licenses


def test_owner_infrastructure_and_owner_dashboard_pages_reject_admin_account_sessions():
    usage = _section('if (path === "/v1/usage/cloudflare")', 'if (path.startsWith("/v1/admin/release-candidates"))')
    assert 'adminAuthorized(request, env)' in usage
    assert 'Owner authorization is required' in usage
    source = WORKER
    owner_page = _section('if (request.method === "GET" && path === "/owner/licenses")', 'await ensureSchema(env.DB);')
    assert 'adminAuthorized(request,env)' in owner_page
    assert 'managementActor' not in owner_page


def test_admin_permission_authorization_is_account_scoped_and_owner_bypass_is_explicit():
    helper = _section('async function managementPermissionAuthorized', 'function adminLoginPage')
    assert 'const actor = await managementActor(request,env)' in helper
    assert 'actor.role === "owner" || actor.permissions.includes(permission)' in helper
    session = _section('async function adminAccountSessionAuthorized', 'async function managementActor')
    assert 'WHERE s.token_hash=?' in session
    assert 'JOIN admin_accounts a ON a.account_id=s.account_id' in session
    assert 'r.status!=="active"' in session
    assert 'DELETE FROM admin_account_sessions' not in session
    assert 'permissions.some(p=>!ADMIN_PERMISSION_ALLOWLIST.has(p))' in session


def test_owner_and_admin_sessions_have_distinct_cookie_names_and_logout_paths():
    source = WORKER
    assert 'ipverity_owner_session' in source
    assert 'ipverity_admin_account_session' in source
    logout = _section('if (request.method === "POST" && path === "/admin/logout")', 'if (request.method === "GET" && path === "/v1/admin/session")')
    assert 'DELETE FROM admin_account_sessions WHERE token_hash=?' in logout
    assert 'clearManagementCookie("ipverity_admin_account_session")' in logout
    assert 'ownerSessionCookie("",0)' not in logout


def test_admin_session_and_account_expiry_fail_closed_for_invalid_timestamps():
    session = _section("async function adminAccountSessionAuthorized", "async function managementActor")
    assert 'const sessionExpiry=Date.parse(r?.session_expires||"")' in session
    assert 'const accountExpiry=r?.expires_at?Date.parse(r.expires_at):null' in session
    assert "!Number.isFinite(sessionExpiry)||sessionExpiry<=Date.now()" in session
    assert "!Number.isFinite(accountExpiry)||accountExpiry<=Date.now()" in session


def test_admin_login_rejects_invalid_account_expiry_timestamp():
    login = _section('if (request.method === "POST" && path === "/admin/session")', 'if (request.method === "GET" && path === "/admin/releases")')
    assert 'const accountExpiry=row?.expires_at?Date.parse(row.expires_at):null' in login
    assert 'accountExpiry!==null&&(!Number.isFinite(accountExpiry)||accountExpiry<=Date.now())' in login
