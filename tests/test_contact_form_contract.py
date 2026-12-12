from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_contact_form_is_delivered_by_background_worker():
    app = (ROOT / "src/ipverity/app.py").read_text(encoding="utf-8")
    assert "class _ContactFormWorker(QThread)" in app
    assert "submit_contact_message(self.payload)" in app
    assert "def show_contact_dialog(self)" in app
    assert "dialog.exec()" in app
    assert "worker.start()" in app


def test_contact_service_uses_public_private_service_endpoint():
    service = (ROOT / "src/ipverity/services/private_service.py").read_text(encoding="utf-8")
    assert 'def submit_contact_message(payload: dict)' in service
    assert '"/v1/contact"' in service
    assert 'timeout=25.0' in service


def test_contact_worker_route_validates_and_rate_limits_messages():
    worker = (ROOT / "backend/cloudflare/worker.js").read_text(encoding="utf-8")
    assert 'path === "/v1/contact"' in worker
    assert '"contact-form:" + ip' in worker
    assert 'await rateLimit(env.DB' in worker
    assert "validSupportEmail(email)" in worker
    assert "sendSupportSmtp(raw, env)" in worker
    assert "delivery_status='sent'" in worker
    assert "delivery_status='failed'" in worker


def test_contact_messages_have_persistent_delivery_audit():
    worker = (ROOT / "backend/cloudflare/worker.js").read_text(encoding="utf-8")
    schema = (ROOT / "backend/cloudflare/schema.sql").read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS contact_messages" in worker
    assert "CREATE TABLE IF NOT EXISTS contact_messages" in schema
    assert "idx_contact_messages_created" in worker
