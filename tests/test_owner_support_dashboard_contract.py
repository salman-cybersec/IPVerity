from pathlib import Path


def test_owner_support_ticket_dashboard_is_session_protected_and_bounded():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    assert 'path.startsWith("/v1/admin/support")' in source
    assert 'request.method==="GET"?"support.read":"support.manage"' in source
    route = source.split('path === "/v1/admin/support/tickets"', 1)[1].split(
        'path.startsWith("/v1/admin/licenses")', 1
    )[0]
    assert 'ORDER BY created_at DESC LIMIT 500' in route
    assert "customer_email" in route
    assert "delivery_status" in route
    assert "messages" not in route


def test_support_ticket_register_stores_metadata_not_transcript_and_tracks_delivery():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    delivery = source.split("async function sendSupportTranscript", 1)[1].split(
        "const SUPPORT_AI_SYSTEM_PROMPT", 1
    )[0]
    assert "INSERT OR IGNORE INTO support_tickets" in delivery
    assert "UPDATE support_tickets SET delivery_status='sending'" in delivery
    assert "UPDATE support_tickets SET delivery_status='sent'" in delivery
    assert "UPDATE support_tickets SET delivery_status='failed'" in delivery
    assert "COMPLETE SUPPORT TRANSCRIPT" in delivery
    assert "support_tickets" in source.split("async function ensureSchema", 1)[1].split(
        "async function", 1
    )[0]


def test_support_dashboard_loads_owner_only_ticket_register_without_changing_license_routes():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    page = source.split("function ownerLicensePage()", 1)[1].split(
        "async function adminAuthorized", 1
    )[0]
    assert 'id="supportPanel"' in page
    assert "loadSupportTickets()" in page
    assert "'/v1/admin/support/tickets'" in page
    assert 'path.startsWith("/v1/admin/licenses")' in source
