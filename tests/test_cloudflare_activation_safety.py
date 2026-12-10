from pathlib import Path


def test_reactivation_persists_new_device_token_before_revoking_old_tokens():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    activation = source.split("async function activateLicense(payload, env) {", 1)[1].split(
        "\nfunction randomToken()", 1
    )[0]

    insert = activation.index(
        'INSERT INTO devices (token_hash, device_label, created_at, revoked, license_hash)'
    )
    revoke = activation.index(
        'UPDATE devices SET revoked=1 WHERE license_hash=? AND token_hash<>? AND revoked=0'
    )

    assert insert < revoke
    assert ".bind(keyHash, tokenHash).run()" in activation[revoke:]


def test_reactivation_does_not_revoke_the_newly_created_device_token():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    activation = source.split("async function activateLicense(payload, env) {", 1)[1].split(
        "\nfunction randomToken()", 1
    )[0]

    assert "token_hash<>?" in activation
    assert ".bind(keyHash, tokenHash).run()" in activation


def test_cloudflare_infrastructure_usage_requires_owner_authorization_before_device_auth():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    handler = source.split("async fetch(request, env) {", 1)[1]
    owner_guard = handler.index('if (path === "/v1/usage/cloudflare")')
    device_auth = handler.index("const deviceHash = await authenticate(request, env);")
    assert owner_guard < device_auth
    assert "adminAuthorized(request, env)" in handler[owner_guard:device_auth]
    assert "Owner authorization is required to view Cloudflare infrastructure usage." in handler[owner_guard:device_auth]


def test_customer_desktop_settings_do_not_display_cloudflare_account_usage():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    settings = source.split('monitor_heading = QLabel("Cloudflare Infrastructure Monitor")', 1)[1].split(
        'activation_group = QGroupBox("Activation Key")', 1
    )[0]
    assert "Open owner-only Cloudflare monitoring" in settings
    assert "Refresh Cloudflare usage" not in settings
    assert "self.cloudflare_usage_values" not in settings
def test_authenticated_device_requests_require_the_activation_hardware_fingerprint():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    authenticate = source.split("async function authenticate(request, env) {", 1)[1].split(
        "\nasync function ffraudRequest", 1
    )[0]

    assert 'request.headers.get("x-ipverity-device-fingerprint")' in authenticate
    assert 'if (!/^[a-f0-9]{64}$/.test(fingerprint)) return null;' in authenticate
    assert "l.bound_fingerprint=?" in authenticate
    assert ".bind(digest, fingerprint, new Date().toISOString())" in authenticate


def test_activation_still_binds_the_license_to_the_hardware_fingerprint():
    source = Path("backend/cloudflare/worker.js").read_text(encoding="utf-8")
    activation = source.split("async function activateLicense(payload, env) {", 1)[1].split(
        "\nfunction randomToken()", 1
    )[0]

    assert "bound_fingerprint=COALESCE(bound_fingerprint, ?)" in activation
    assert "bound_fingerprint IS NULL OR bound_fingerprint=?" in activation
