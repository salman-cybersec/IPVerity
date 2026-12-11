import threading
import time

from ipverity import app


def test_bulk_email_worker_runs_bounded_parallel_checks_and_preserves_input_order(monkeypatch):
    from ipverity.services import ffraud

    lock = threading.Lock()
    active = 0
    maximum_active = 0

    def lookup_email(address, *, api_key=None, timeout=8.0):
        nonlocal active, maximum_active
        with lock:
            active += 1
            maximum_active = max(maximum_active, active)
        try:
            # Different durations make completion order differ from input order.
            time.sleep(0.04 if address.startswith("slow") else 0.01)
            if address.startswith("valid"):
                return {"is_valid": True, "reason": "accepted"}
            if address.startswith("invalid"):
                return {"is_valid": False, "reason": "rejected"}
            return {"message": "Provider returned no explicit verdict"}
        finally:
            with lock:
                active -= 1

    monkeypatch.setattr(ffraud, "lookup_email", lookup_email)
    emails = [
        "slow-one@example.com",
        "valid-two@example.com",
        "invalid-three@example.com",
        "slow-four@example.com",
        "unknown-five@example.com",
    ]
    worker = app.BulkEmailCheckWorker(emails, api_key="test-key")
    received = []
    progress = []
    failures = []
    worker.finished.connect(received.append)
    worker.progress.connect(lambda current, total: progress.append((current, total)))
    worker.failed.connect(failures.append)

    worker.run()

    assert failures == []
    assert len(received) == 1
    assert [row["email"] for row in received[0]] == emails
    assert [row["status"] for row in received[0]] == [
        "Unverified", "Valid", "Invalid", "Unverified", "Unverified"
    ]
    assert maximum_active > 1
    assert maximum_active <= worker.MAX_CONCURRENT_LOOKUPS == 3
    assert sorted(current for current, total in progress) == [1, 2, 3, 4, 5]
    assert all(total == len(emails) for _, total in progress)


def test_bulk_email_worker_keeps_provider_errors_as_unverified(monkeypatch):
    from ipverity.services import ffraud

    def lookup_email(address, *, api_key=None, timeout=8.0):
        if address.startswith("error"):
            raise TimeoutError("provider timed out")
        return {"is_valid": True}

    monkeypatch.setattr(ffraud, "lookup_email", lookup_email)
    worker = app.BulkEmailCheckWorker([
        "error@example.com",
        "valid@example.com",
    ])
    received = []
    worker.finished.connect(received.append)

    worker.run()

    assert [row["status"] for row in received[0]] == ["Unverified", "Valid"]
    assert received[0][0]["detail"] == "provider timed out"


def test_bulk_email_worker_emits_empty_result_without_provider_calls(monkeypatch):
    from ipverity.services import ffraud

    def unexpected_lookup(*args, **kwargs):
        raise AssertionError("provider should not be called for an empty batch")

    monkeypatch.setattr(ffraud, "lookup_email", unexpected_lookup)
    worker = app.BulkEmailCheckWorker([])
    received = []
    failures = []
    worker.finished.connect(received.append)
    worker.failed.connect(failures.append)

    worker.run()

    assert received == [[]]
    assert failures == []
