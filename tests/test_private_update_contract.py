from pathlib import Path


def test_private_update_release_endpoints_and_storage_binding():
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    config = Path("backend/cloudflare/wrangler.toml").read_text(encoding="utf-8")
    schema = Path("backend/cloudflare/schema.sql").read_text(encoding="utf-8")
    owner_page = worker[worker.index("function ownerLicensePage"):worker.index("async function adminAuthorized")]
    assert 'path === "/v1/admin/updates/publish"' in worker
    assert 'path === "/v1/updates/latest"' in worker
    assert 'path === "/v1/updates/download"' in worker
    assert "authenticate(request, env)" in worker
    assert "GITHUB_RELEASE_TOKEN" in worker
    assert "assetResponse.body" in worker
    assert 'binding = "UPDATES"' not in config
    assert "CREATE TABLE IF NOT EXISTS app_releases" in schema
    assert "Software Update Publisher" in owner_page
    assert "CypherX Samii Company" in owner_page


def test_update_bootstrap_version_is_consistent_across_build_metadata():
    config = Path("src/ipverity/build_config.py").read_text(encoding="utf-8")
    project = Path("pyproject.toml").read_text(encoding="utf-8")
    installer = Path("installer/IPVerity.iss").read_text(encoding="utf-8")
    version_info = Path("packaging/version_info.txt").read_text(encoding="utf-8")
    workflow = Path(".github/workflows/windows-build.yml").read_text(encoding="utf-8")
    assert 'APP_VERSION = "0.1.2"' in config
    assert 'version = "0.1.2"' in project
    assert '#define MyAppVersion "0.1.2"' in installer
    assert "FileVersion', '0.1.2.0'" in version_info
    assert "ProductVersion', '0.1.2.0'" in version_info
    assert "APP_VERSION" in workflow
    assert 'CompanyName -ne "CypherX Samii Company"' in workflow


def test_minimum_update_policy_is_owner_managed_and_enforced():
    worker = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    owner = worker[worker.index('if (request.method === "GET" && path === "/v1/admin/updates")'):worker.index('if (path.startsWith("/v1/admin/licenses")')]
    latest = worker[worker.index('if (request.method === "GET" && path === "/v1/updates/latest")'):worker.index('if (request.method === "GET" && path === "/v1/updates/download")')]
    assert "app_update_policy" in worker
    assert 'path === "/v1/admin/updates/policy"' in owner
    assert "minimum_version" in owner
    assert "The live release must be equal to or newer" in owner
    assert "belowMinimum" in latest
    assert "required: belowMinimum" in latest
    assert "Minimum required version" in worker


def test_worker_deploy_does_not_require_r2():
    workflow = Path(".github/workflows/deploy-cloudflare-worker.yml").read_text(encoding="utf-8")
    assert "Ensure private update R2 bucket exists" not in workflow
    assert "r2/buckets" not in workflow
    assert "Deploy Worker and bindings" in workflow


def test_customer_and_owner_documentation_matches_private_updater_behavior():
    readme = Path("README.md").read_text(encoding="utf-8")
    guide = Path("docs/USER-GUIDE.md").read_text(encoding="utf-8")
    assert "Automatic in-app update checking and installation are a separate feature" not in readme
    assert "every ten minutes" in readme
    assert "one-time manual upgrade to updater-enabled version 0.1.2" in readme
    assert "Software updates" in guide
    assert "SHA-256" in guide
