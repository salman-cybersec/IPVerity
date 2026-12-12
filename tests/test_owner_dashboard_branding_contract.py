from pathlib import Path


def test_owner_dashboard_uses_role_branding_and_removes_about_section():
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    page = worker[
        worker.index("function ownerLicensePage"):
        worker.index("async function adminAuthorized")
    ]
    assert "DEVELOPER &amp; OWNER" in page
    assert "CypherX Samii Company" in page
    assert "About the Developer" not in page
    assert "ownerAboutTitle" not in page
    assert "Cybersecurity Expert" not in page


def test_owner_dashboard_navigation_preserves_all_primary_workspaces():
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    page = worker[
        worker.index("function ownerLicensePage"):
        worker.index("async function adminAuthorized")
    ]
    for item in (
        'href="#publisherPanel"',
        'href="#generatePanel"',
        'href="#importPanel"',
        'href="#licensesPanel"',
        'href="#supportPanel"',
        'href="#activityPanel"',
    ):
        assert item in page
    for item in (
        'id="publisherPanel"',
        'id="generatePanel"',
        'id="importPanel"',
        'id="licensesPanel"',
        'id="supportPanel"',
        'id="activityPanel"',
    ):
        assert item in page


def test_owner_dashboard_retains_existing_actions_and_history_controls():
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    page = worker[
        worker.index("function ownerLicensePage"):
        worker.index("async function adminAuthorized")
    ]
    for item in (
        "data-reveal",
        "data-rename",
        "data-upgrade",
        "data-disable",
        "data-activate-release",
        "activityRefresh",
        "activityExport",
        "activityPrev",
        "activityNext",
        "supportRefresh",
        "publishUpdate",
        "saveUpdatePolicy",
    ):
        assert item in page


def test_legacy_license_history_is_backfilled_without_fabricating_owner_actions():
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    schema = worker.split("async function ensureSchema", 1)[1].split(
        "async function", 1
    )[0]
    assert "'license.legacy_record'" in schema
    assert "'device.legacy_activation'" in schema
    assert "'migration'" in schema
    assert "existing_license_record" in schema
    assert "existing_activation_timestamp" in schema
    assert "NOT EXISTS" in schema
