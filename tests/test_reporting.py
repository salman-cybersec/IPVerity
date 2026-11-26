import csv

from ipverity.services.reporting import export_csv, export_pdf, summarize_results


def _sample_results():
    return [{
        "proxy": "http://alice:****@192.0.2.10:8080",
        "protocol": "http",
        "status": "working",
        "exit_ip": "8.8.8.8",
        "country": "United States",
        "isp": "Example ISP",
        "latency_ms": 123.4,
        "risk_score": 12,
        "risk_level": "low",
        "password": "must-not-export",
        "username": "alice",
        "raw_proxy_url": "http://alice:must-not-export@192.0.2.10:8080",
    }, {
        "proxy": "socks5://192.0.2.11:1080",
        "protocol": "socks5",
        "status": "failed",
        "error_code": "timeout",
        "risk_score": 70,
    }]


def test_summary_counts_and_average_risk():
    summary = summarize_results(_sample_results())
    assert summary == {"total": 2, "working": 1, "failed": 1, "average_risk": 41}


def test_csv_export_contains_only_allowlisted_fields(tmp_path):
    path = tmp_path / "report.csv"
    assert export_csv(_sample_results(), path) == 2
    content = path.read_text(encoding="utf-8-sig")
    assert "8.8.8.8" in content
    assert "must-not-export" not in content
    assert "raw_proxy_url" not in content


def test_pdf_export_creates_readable_pdf_without_credentials(tmp_path):
    path = tmp_path / "report.pdf"
    assert export_pdf(_sample_results(), path) == 2
    content = path.read_bytes()
    assert content.startswith(b"%PDF-")
    assert b"must-not-export" not in content
