from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_support_ticket_lifecycle_is_migrated_without_resetting_existing_rows():
    worker = (ROOT / "backend/cloudflare/worker.js").read_text(encoding="utf-8")
    schema = (ROOT / "backend/cloudflare/schema.sql").read_text(encoding="utf-8")
    assert 'PRAGMA table_info(support_tickets)' in worker
    assert "ALTER TABLE support_tickets ADD COLUMN ticket_status TEXT NOT NULL DEFAULT 'closed'" in worker
    assert "ticket_status TEXT NOT NULL DEFAULT 'closed'" in schema
    assert "idx_support_tickets_status" in worker


def test_authenticated_device_can_register_open_ticket_metadata_without_transcript():
    worker = (ROOT / "backend/cloudflare/worker.js").read_text(encoding="utf-8")
    route = worker.split('path === "/v1/support/tickets/open"', 1)[1].split(
        'path === "/v1/support/chat"', 1
    )[0]
    assert "authenticate(request, env)" in route
    assert "INSERT OR IGNORE INTO support_tickets" in route
    assert "'open'" in route
    assert "messages" not in route


def test_closed_transcript_updates_lifecycle_separately_from_email_delivery():
    worker = (ROOT / "backend/cloudflare/worker.js").read_text(encoding="utf-8")
    delivery = worker.split("async function sendSupportTranscript", 1)[1].split(
        "const SUPPORT_AI_SYSTEM_PROMPT", 1
    )[0]
    assert "ticket_status='closed'" in delivery
    assert "delivery_status='sending'" in delivery
    assert "delivery_status='sent'" in delivery
    assert "delivery_status='failed'" in delivery


def test_owner_dashboard_filters_lifecycle_and_can_close_open_ticket():
    worker = (ROOT / "backend/cloudflare/worker.js").read_text(encoding="utf-8")
    page = worker.split("function ownerLicensePage()", 1)[1].split(
        "async function adminAuthorized", 1
    )[0]
    assert 'id="supportLifecycle"' in page
    assert "x.ticket_status" in page
    assert "/v1/admin/support/tickets/status" in page
    assert "Close ticket" in page
    route = worker.split('path === "/v1/admin/support/tickets/status"', 1)[1].split(
        'path === "/v1/admin/support/tickets"', 1
    )[0]
    assert "ticket_status='closed'" in route
    assert "owner_closed" in route


def test_desktop_registers_ticket_metadata_in_background_worker():
    app = (ROOT / "src/ipverity/app.py").read_text(encoding="utf-8")
    service = (ROOT / "src/ipverity/services/private_service.py").read_text(encoding="utf-8")
    assert "class _SupportTicketRegisterWorker(QThread)" in app
    assert "_register_support_ticket_remote(ticket_id)" in app
    assert "register_support_ticket(self.ticket" in app
    assert '"/v1/support/tickets/open"' in service
