from pathlib import Path


def test_owner_dashboard_uses_role_branding_and_keeps_cybersecurity_in_about():
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    page = worker[
        worker.index("function ownerLicensePage"):
        worker.index("async function adminAuthorized")
    ]
    assert "DEVELOPER &amp; OWNER" in page
    assert "CypherX Samii Company" in page
    about_marker = '<section class="panel" aria-labelledby="ownerAboutTitle">'
    header = page[:page.index(about_marker)]
    about = page[page.index(about_marker):]
    assert "SALMAN AFZAL" not in header.upper()
    assert "Cybersecurity Expert" in about
    assert "Cybersecurity Expert" not in page[:page.index('<section class="panel" aria-labelledby="ownerAboutTitle">')]


def test_owner_about_contains_bio_and_social_profiles():
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    page = worker[worker.index("function ownerLicensePage"):worker.index("async function adminAuthorized")]
    about = page[page.index('<section class="panel" aria-labelledby="ownerAboutTitle">'):]
    for item in ("Salman Afzal", "Cybersecurity Expert", "CypherX Samii", "cypherXsamii@gmail.com", "@cypherxsamii", "CypherX Samii Solution", "LinkedIn"):
        assert item in about
