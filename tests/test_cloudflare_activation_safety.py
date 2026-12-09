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
