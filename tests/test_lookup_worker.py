from ipverity import app


def test_lookup_worker_adds_reputation_without_changing_primary_fields(monkeypatch):
    primary = {
        "ip": "8.8.8.8",
        "checked_at": "2026-11-27T00:00:00+00:00",
        "source": "multi-source",
        "is_proxy": False,
    }
    monkeypatch.setattr(app, "lookup_ip_multi_source", lambda address, timeout: dict(primary))
    monkeypatch.setattr(app, "lookup_public_reputation", lambda address, timeout: {
        "status": "available", "evidence_count": 0, "public_feed_hits": [],
        "abuse_confidence_score": None,
    })
    monkeypatch.setattr(
        app,
        "lookup_abuseipdb",
        lambda address, api_key, timeout: {
            "provider": "AbuseIPDB",
            "status": "available",
            "abuse_confidence_score": 15,
            "evidence_count": 3,
        },
    )
    worker = app.LookupWorker("8.8.8.8", api_key="unit-test-key")
    received = []
    worker.finished.connect(received.append)

    worker.run()

    assert len(received) == 1
    assert {key: received[0][key] for key in primary} == primary
    assert received[0]["reputation"]["status"] == "available"
    assert received[0]["reputation"]["abuse_confidence_score"] == 15


def test_lookup_worker_keeps_primary_result_when_reputation_adapter_crashes(monkeypatch):
    primary = {"ip": "8.8.8.8", "checked_at": "now", "source": "multi-source"}
    monkeypatch.setattr(app, "lookup_ip_multi_source", lambda address, timeout: dict(primary))
    monkeypatch.setattr(app, "lookup_public_reputation", lambda address, timeout: {
        "status": "unavailable", "evidence_count": None, "public_feed_hits": [],
        "abuse_confidence_score": None,
    })

    def fail_reputation(*args, **kwargs):
        raise RuntimeError("provider internal failure")

    monkeypatch.setattr(app, "lookup_abuseipdb", fail_reputation)
    worker = app.LookupWorker("8.8.8.8", api_key="secret-not-for-output")
    received = []
    worker.finished.connect(received.append)

    worker.run()

    assert len(received) == 1
    assert received[0]["ip"] == "8.8.8.8"
    assert received[0]["reputation"]["status"] == "unavailable"
    assert received[0]["reputation"]["error_code"] == "lookup_failed"
    assert "secret-not-for-output" not in repr(received[0])


def test_lookup_worker_reports_primary_lookup_failure(monkeypatch):
    monkeypatch.setattr(
        app,
        "lookup_ip_multi_source",
        lambda address, timeout: (_ for _ in ()).throw(ValueError("invalid IP")),
    )
    worker = app.LookupWorker("invalid")
    failures = []
    worker.failed.connect(failures.append)

    worker.run()

    assert failures == ["invalid IP"]
