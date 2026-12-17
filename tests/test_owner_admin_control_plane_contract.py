from pathlib import Path


def test_owner_admin_control_plane_tables_exist_in_runtime_and_reference_schema():
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    schema = Path("backend/cloudflare/schema.sql").read_text(encoding="utf-8")
    for table in (
        "management_keys",
        "management_audit_log",
        "release_candidates",
        "troubleshooting_reports",
        "plan_change_requests",
    ):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in worker
        assert f"CREATE TABLE IF NOT EXISTS {table}" in schema


def test_management_keys_store_only_hashes_and_support_revocation_and_scoped_permissions():
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    schema = Path("backend/cloudflare/schema.sql").read_text(encoding="utf-8")
    for source in (worker, schema):
        table = source.split("CREATE TABLE IF NOT EXISTS management_keys", 1)[1].split(");", 1)[0]
        assert "key_hash TEXT NOT NULL UNIQUE" in table
        assert "permissions_json TEXT NOT NULL DEFAULT '[]'" in table
        assert "status TEXT NOT NULL DEFAULT 'active'" in table
        assert "revoked_at TEXT" in table
        assert "last_used_at TEXT" in table
        assert "role IN ('admin')" in table


def test_release_candidates_require_separate_automated_and_manual_test_states():
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    schema = Path("backend/cloudflare/schema.sql").read_text(encoding="utf-8")
    for source in (worker, schema):
        table = source.split("CREATE TABLE IF NOT EXISTS release_candidates", 1)[1].split(");", 1)[0]
        assert "automated_status" in table
        assert "manual_status" in table
        assert "approved_by" in table
        assert "published_at" in table
        assert "status IN ('staged','testing','approved','published','rejected')" in table


def test_troubleshooting_and_plan_requests_have_reviewable_lifecycle_states():
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    schema = Path("backend/cloudflare/schema.sql").read_text(encoding="utf-8")
    for source in (worker, schema):
        diagnostic = source.split("CREATE TABLE IF NOT EXISTS troubleshooting_reports", 1)[1].split(");", 1)[0]
        assert "device_hash" in diagnostic
        assert "app_version" in diagnostic
        assert "details_json" in diagnostic
        assert "status IN ('open','investigating','resolved','closed')" in diagnostic
        requests = source.split("CREATE TABLE IF NOT EXISTS plan_change_requests", 1)[1].split(");", 1)[0]
        assert "license_hash" in requests
        assert "requested_plan" in requests
        assert "status IN ('pending','approved','rejected','cancelled')" in requests
        assert "reviewed_by" in requests