from pathlib import Path


def test_owner_dashboard_uses_role_branding_and_keeps_cybersecurity_in_about():
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    page = worker[
        worker.index("function ownerLicensePage"):
        worker.index("async function adminAuthorized")
    ]
    assert "DEVELOPER &amp; OWNER" in page
    assert "CypherX Samii Company" in page
    assert "SALMAN AFZAL" not in page.upper()
    about = page[page.index('<section class="panel" aria-labelledby="ownerAboutTitle">'):]
    assert "Cybersecurity Expert" in about
    assert "Cybersecurity Expert" not in page[:page.index('<section class="panel" aria-labelledby="ownerAboutTitle">')]
