from pathlib import Path


def test_private_release_qa_page_and_admin_login_redirect_to_workspace():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    assert 'path === "/admin/releases"' in source
    assert 'location.href="/admin/releases"' in source
    assert "IPVerity Release QA" in source
    assert "asset_url" in source
    assert "Download staged EXE" in source
    assert 'path==="/v1/admin/release-candidates"' in source


def test_release_candidate_staging_creates_unpublished_draft_and_pins_hash():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    stage = source.split('path==="/v1/admin/release-candidates/stage"', 1)[1].split('path==="/v1/admin/release-candidates/test-result"', 1)[0]
    assert "draft:true" in stage
    assert "prerelease:true" in stage
    assert "await sha256(bytes)" in stage
    assert "asset.browser_download_url" in stage
    assert "release_candidate.staged" in stage
    assert "automated_status,manual_status,status" in stage


def test_release_candidate_requires_two_qa_gates_and_owner_approval_before_publish():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    approve = source.split('path==="/v1/admin/release-candidates/approve"', 1)[1].split('path==="/v1/admin/release-candidates/publish"', 1)[0]
    publish = source.split('path==="/v1/admin/release-candidates/publish"', 1)[1].split('return fail(405,"Method not allowed.")', 1)[0]
    assert 'row.status!=="testing"||row.automated_status!=="passed"||row.manual_status!=="passed"' in approve
    assert 'actor.role!=="owner"' in publish
    assert 'row.status!=="approved"' in publish
    assert 'row.approved_by!=="owner"' in publish
    assert "draft:false" in publish
    assert "UPDATE app_releases SET is_active=0" in publish
    assert "release_candidate.published" in publish


def test_admin_release_permissions_and_audit_are_server_enforced():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    block = source.split('path.startsWith("/v1/admin/release-candidates")', 1)[1].split(
        'path.startsWith("/v1/admin/updates")', 1
    )[0]
    assert 'const isRead=request.method==="GET" && path==="/v1/admin/release-candidates"' in block
    assert 'const isDownload=request.method==="GET" && path==="/v1/admin/release-candidates/download"' in block
    assert '(isRead||isDownload)?"updates.read":path.endsWith("/test-result")?"updates.test":"updates.stage"' in block
    assert "managementPermissionAuthorized" in block
    assert "management_audit_log" in block
    assert "Only the authenticated Owner can publish" in block


def test_release_qa_browser_upload_uses_allowed_file_size_header_and_exposes_both_gate_results():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    assert "'X-File-Size':String(f.size)" in source
    assert 'request.headers.get("x-file-size")' in source
    assert 'headers:{\'Content-Type\':\'application/octet-stream\',\'Content-Length\':String(f.size)}' not in source
    assert 'data-test="manual_status:failed"' in source
    assert 'data-test="manual_status:pending"' in source
    assert 'data-test="automated_status:pending"' in source


def test_private_candidate_download_is_proxied_through_authenticated_worker():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    page = source.split("function releaseCandidatePage()", 1)[1].split(
        "const ADMIN_PERMISSION_ALLOWLIST", 1
    )[0]
    routes = source.split('path.startsWith("/v1/admin/release-candidates")', 1)[1].split(
        'path.startsWith("/v1/admin/updates")', 1
    )[0]
    assert '/v1/admin/release-candidates/download?candidate_id=' in page
    assert "candidate_id='+encodeURIComponent(c.candidate_id)+'" + chr(34) + ">Download staged EXE</a>" in page
    assert "candidate_id=" + chr(34) + "+encodeURIComponent(c.candidate_id)" not in page
    assert 'const isDownload=request.method==="GET" && path==="/v1/admin/release-candidates/download"' in routes
    assert "asset.size!==Number(row.size_bytes)" in routes
    assert 'asset.digest||""' in routes
    assert 'assetDigest.slice(7).toLowerCase()!==String(row.sha256||"").toLowerCase()' in routes
    assert '(isRead||isDownload)?"updates.read"' in routes
    assert "draft.draft" in routes
    assert 'releases/assets/"+asset.id' in routes
    assert '"cache-control":"private, no-store"' in routes
    assert 'esc(c.asset_url)' not in page
