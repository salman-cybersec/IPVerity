import csv

from ipverity.services.reporting import export_csv, export_pdf, summarize_results


def _extract_pdf_text(path):
    """Extract rendered PDF text instead of assuming strings are stored as raw bytes."""
    from PySide6.QtPdf import QPdfDocument

    document = QPdfDocument()
    assert document.load(str(path)) == QPdfDocument.Error.None_
    return "\
".join(
        document.getAllText(page).text()
        for page in range(document.pageCount())
    )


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
    assert "timeout" in content
    assert "connection_error" not in content
    assert "raw_proxy_url" not in content



def test_csv_export_masks_raw_proxy_credentials_and_rejects_malformed_ids(tmp_path):
    path = tmp_path / "proxy-secrets.csv"
    results = [
        {"proxy": "socks5://alice:top-secret@gateway.example.net:1080", "status": "working"},
        {"proxy": "not a valid proxy identifier", "status": "failed"},
    ]
    assert export_csv(results, path) == 2
    content = path.read_text(encoding="utf-8-sig")
    assert "top-secret" not in content
    assert "alice" not in content
    assert "socks5://***:***@gateway.example.net:1080" in content
    assert "[invalid proxy identifier]" in content

def test_pdf_export_creates_branded_readable_pdf_without_credentials(tmp_path):
    path = tmp_path / "report.pdf"
    assert export_pdf(_sample_results(), path) == 2
    content = path.read_bytes()
    assert content.startswith(b"%PDF-")
    assert b"must-not-export" not in content



def test_pdf_export_masks_untrusted_proxy_credentials_and_replaces_invalid_ids(tmp_path):
    path = tmp_path / "proxy-secrets.pdf"
    results = [
        {"proxy": "socks5://alice:top-secret@gateway.example.net:1080", "status": "working"},
        {"proxy": "not a valid proxy identifier", "status": "failed"},
    ]
    assert export_pdf(results, path) == 2
    rendered = _extract_pdf_text(path)
    assert "top-secret" not in rendered
    assert "alice" not in rendered
    assert "socks5://***:***@gateway.example.net:1080" in rendered
    assert "[invalid proxy identifier]" in rendered

def test_proxy_pdf_uses_the_red_location_pin_brand_mark():
    from pathlib import Path

    source = Path("src/ipverity/services/reporting.py").read_text(encoding="utf-8")
    proxy_pdf = source.split("def export_pdf", 1)[1].split("def export_ip_lookup_csv", 1)[0]
    assert "class LocationPinMark(Flowable)" in proxy_pdf
    assert 'colors.HexColor("#dc2626")' in proxy_pdf
    assert "brand_header = Table(" in proxy_pdf

from ipverity.services.reporting import (
    export_ip_lookup_csv, export_ip_lookup_pdf, _safe_reputation_report_samples,
)


def _sample_ip_lookup():
    return {
        "ip": "8.8.8.8", "country": "United States", "isp": "Example ISP",
        "risk_score": 12, "risk_level": "low", "source": "ipwho.is + ipapi.co",
        "checked_at": "2026-11-27T10:00:00Z",
        "reputation": {
            "provider": "AbuseIPDB", "status": "available",
            "abuse_confidence_score": 42, "evidence_count": 7,
            "last_reported_at": "2026-11-20T00:00:00Z",
            "queried_at": "2026-11-27T10:00:00Z",
            "attribution": "AbuseIPDB", "source_url": "https://docs.abuseipdb.com/",
            "api_key": "secret-api-key", "raw_payload": {"secret": "must-not-export"},
            "reports": [{
                "reported_at": "2026-11-20T00:00:00Z", "categories": [15],
                "reporter_country_name": "United States", "reporterId": 987654,
                "comment": "Historical automated abuse report",
            }],
        },
        "api_key": "secret-api-key",
        "provider_results": {"raw": "must-not-export"},
    }


def test_ip_lookup_csv_includes_allowlisted_reputation_without_secrets(tmp_path):
    path = tmp_path / "ip-report.csv"
    assert export_ip_lookup_csv(_sample_ip_lookup(), path) == 1
    content = path.read_text(encoding="utf-8-sig")
    assert "AbuseIPDB" in content
    assert "42" in content
    assert "7" in content
    assert "secret-api-key" not in content
    assert "must-not-export" not in content
    assert "raw_payload" not in content


def test_ip_lookup_pdf_includes_reputation_evidence_without_secrets(tmp_path):
    path = tmp_path / "ip-report.pdf"
    assert export_ip_lookup_pdf(_sample_ip_lookup(), path) == 1
    content = path.read_bytes()
    assert content.startswith(b"%PDF-")
    assert b"secret-api-key" not in content
    assert b"must-not-export" not in content



def test_ip_lookup_history_csv_exports_allowlisted_fields_without_secrets(tmp_path):
    from ipverity.services.reporting import export_ip_lookup_history_csv

    destination = tmp_path / "history.csv"
    results = [
        {
            "ip": "8.8.8.8",
            "checked_at": "2026-01-01T00:00:00+00:00",
            "source": "test-provider",
            "api_key": "never-export-this",
            "raw_payload": {"token": "private"},
            "reputation": {
                "provider": "AbuseIPDB",
                "status": "ok",
                "abuse_confidence_score": 12,
                "api_key": "never-export-this-either",
                "raw_payload": {"secret": "private"},
            },
        },
        {"ip": "1.1.1.1", "source": "second-provider", "checked_at": "2026-01-02T00:00:00+00:00"},
    ]

    assert export_ip_lookup_history_csv(results, destination) == 2
    content = destination.read_text(encoding="utf-8-sig")
    assert "8.8.8.8" in content and "1.1.1.1" in content
    assert "AbuseIPDB" in content and "12" in content
    assert "never-export-this" not in content
    assert "private" not in content


def test_proxy_quality_analytics_csv_exports_summary_daily_and_network_rows(tmp_path):
    from ipverity.services.reporting import export_proxy_quality_analytics_csv

    report = {
        "totals": {"total": 2, "working": 1, "working_percent": 50.0, "api_key": "never-export"},
        "daily": [{"date": "2026-11-27", "total": 2, "working": 1, "failed": 1,
                   "working_percent": 50.0, "failed_percent": 50.0}],
        "networks": [{"country": "PK", "asn": "AS17557", "network": "PTCL",
                      "total": 2, "working": 1, "working_percent": 50.0,
                      "raw_payload": "private"}],
    }
    destination = tmp_path / "analytics.csv"
    assert export_proxy_quality_analytics_csv(report, destination) == 3
    content = destination.read_text(encoding="utf-8-sig")
    assert "summary" in content and "daily" in content and "network" in content
    assert "2026-11-27" in content and "AS17557" in content and "50.0" in content
    assert "never-export" not in content and "private" not in content and "raw_payload" not in content


def test_proxy_quality_analytics_pdf_includes_trend_and_omits_sensitive_fields(tmp_path):
    from ipverity.services.reporting import export_proxy_quality_analytics_pdf

    report = {
        "totals": {"total": 2, "working": 1, "failed": 1, "working_percent": 50.0,
                   "failed_percent": 50.0, "risk_clear": 1, "risk_low": 0, "risk_elevated": 0,
                   "risk_high": 1, "risk_unrated": 0, "risk_clear_percent": 50.0,
                   "risk_low_percent": 0.0, "risk_elevated_percent": 0.0,
                   "risk_high_percent": 50.0, "risk_unrated_percent": 0.0,
                   "api_key": "secret-token"},
        "daily": [{"date": "2026-11-27", "total": 2, "working": 1, "failed": 1,
                   "working_percent": 50.0, "failed_percent": 50.0,
                   "risk_clear_percent": 50.0, "risk_high_percent": 50.0,
                   "raw_payload": "do-not-export"}],
        "networks": [{"country": "PK", "asn": "AS17557", "network": "PTCL",
                      "total": 5, "working": 4, "working_percent": 80.0,
                      "risk_high": 1, "api_key": "secret-token",
                      "failed": 1, "failed_percent": 20.0},
                     {"country": "US", "asn": "AS15169", "network": "Google",
                      "total": 2, "working": 1, "failed": 1,
                      "working_percent": 50.0, "failed_percent": 50.0,
                      "risk_high": 0}],
    }
    destination = tmp_path / "analytics.pdf"
    assert export_proxy_quality_analytics_pdf(report, destination, period="30d") == 3
    content = destination.read_bytes()
    assert content.startswith(b"%PDF-")
    assert b"IPVerity" in content and b"2026-11-27" in content and b"AS17557" in content
    assert b"Data dates:" in content and b"Exit-IP risk distribution" in content
    assert b"Clear" in content and b"High" in content and b"Unrated %" in content
    assert b"50.0%" in content
    # PDF text may be font-encoded in content streams; verify the rendered table's sample column instead.
    assert b"Sample note" in content
    assert b"Failed %" in content and b"Sample note" in content
    assert b"secret-token" not in content and b"do-not-export" not in content

def test_reputation_report_samples_are_allowlisted_and_exclude_reporter_identity():
    reputation = _sample_ip_lookup()["reputation"]
    samples = _safe_reputation_report_samples(reputation)
    assert len(samples) == 1
    assert samples[0]["reported_at"] == "2026-11-20T00:00:00Z"
    assert samples[0]["country"] == "United States"
    assert samples[0]["comment"] == "Historical automated abuse report"
    assert "reporterId" not in samples[0]
    assert "987654" not in str(samples[0])


def test_reputation_report_samples_are_bounded_and_sanitize_long_comments():
    reputation = {"reports": [
        {"reporterId": index, "comment": "x" * 900}
        for index in range(40)
    ]}
    samples = _safe_reputation_report_samples(reputation)
    assert len(samples) == 25
    assert all(len(item["comment"]) == 500 for item in samples)




def test_ip_lookup_exports_all_detected_network_flags_and_provider_coverage(tmp_path):
    result = _sample_ip_lookup()
    result.update({
        "provider_count": 2,
        "comparison_status": "Providers agree on shared fields",
        "provider_field_coverage_summary": "ipwho.is: 12/17 fields (71%) | ipapi.co: 9/17 fields (53%)",
        "provider_status": "ipwho.is: Available | ipapi.co: Available | RDAP: Available",
        "source_differences": "city: provider A vs provider B",
        "verification_coverage": "Two geolocation sources and RDAP checked",
        "provider_errors": "None",
        "rdap_error": None,
        "is_tor": True,
        "is_proxy": False,
        "is_vpn": True,
        "is_relay": False,
        "is_hosting": True,
        "is_residential_proxy": True,
        "is_anycast": False,
    })
    csv_path = tmp_path / "coverage.csv"
    assert export_ip_lookup_csv(result, csv_path) == 1
    csv_content = csv_path.read_text(encoding="utf-8-sig")
    for expected in (
        "Provider availability", "Provider comparison status", "Provider field coverage",
        "Provider field differences", "Verification coverage",
        "Relay", "Hosting / datacenter", "Residential proxy", "Anycast",
        "Two geolocation sources and RDAP checked",
        "Providers agree on shared fields", "ipwho.is: 12/17 fields (71%)",
    ):
        assert expected in csv_content

    pdf_path = tmp_path / "coverage.pdf"
    assert export_ip_lookup_pdf(result, pdf_path) == 1
    pdf_content = pdf_path.read_bytes()
    assert b"Provider verification & coverage" in pdf_content
    extracted_text = _extract_pdf_text(pdf_path)
    assert "Residential proxy" in extracted_text
    assert "Anycast" in extracted_text




def test_csv_exports_escape_spreadsheet_formulas_and_preserve_numeric_values(tmp_path):
    from ipverity.services.reporting import _csv_safe_row, export_ip_lookup_csv

    safe = _csv_safe_row({
        "equals": "=HYPERLINK(evil,open)",
        "plus": "+cmd|' /C calc'!A0",
        "at": "@SUM(1,1)",
        "minus_formula": "-2+3",
        "negative_coordinate": "-73.9857",
        "number": -73.9857,
        "tab": "\t=1+1",
        "normal": "United States",
    })
    assert safe["equals"].startswith("'=")
    assert safe["plus"].startswith("'+")
    assert safe["at"].startswith("'@")
    assert safe["minus_formula"].startswith("'-")
    assert safe["negative_coordinate"] == "-73.9857"
    assert safe["number"] == -73.9857
    assert safe["tab"].startswith("'\t")
    assert safe["normal"] == "United States"

    destination = tmp_path / "formula.csv"
    result = {
        "ip": "8.8.8.8",
        "city": "=HYPERLINK(evil,click)",
        "risk_score": 12,
        "reputation": {"comment": "+malicious formula"},
    }
    export_ip_lookup_csv(result, destination)
    exported = destination.read_text(encoding="utf-8-sig")
    assert "'=HYPERLINK" in exported
    assert "'+malicious formula" in exported



def test_ip_lookup_report_exports_structured_risk_contributions_to_csv_and_pdf(tmp_path):
    from ipverity.services.reporting import (
        _safe_ip_lookup_report,
        export_ip_lookup_csv,
        export_ip_lookup_pdf,
    )

    result = _sample_ip_lookup()
    result.update({
        "risk_score": 62,
        "risk_uncapped_points": 62,
        "risk_level": "High",
        "risk_contributions": [
            {
                "factor": "Tor exit activity",
                "points": 30,
                "evidence": "2 positive provider indicators",
            },
            {
                "factor": "Community abuse reputation",
                "points": 32,
                "evidence": "Confidence 80/100 across 4 reports",
            },
        ],
    })
    safe = _safe_ip_lookup_report(result)
    assert "Tor exit activity (+30)" in safe["risk_contributions"]
    assert "Confidence 80/100" in safe["risk_contributions"]

    csv_path = tmp_path / "risk-breakdown.csv"
    assert export_ip_lookup_csv(result, csv_path) == 1
    csv_content = csv_path.read_text(encoding="utf-8-sig")
    assert "Risk factor contribution breakdown" in csv_content
    assert "Tor exit activity (+30)" in csv_content
    assert "Weighted risk points before cap" in csv_content

    pdf_path = tmp_path / "risk-breakdown.pdf"
    assert export_ip_lookup_pdf(result, pdf_path) == 1
    pdf_content = pdf_path.read_bytes()
    assert pdf_content.startswith(b"%PDF-")
    assert b"Risk factor contribution breakdown" in pdf_content
    assert "Tor exit activity (+30)" in _extract_pdf_text(pdf_path)


def test_ip_lookup_report_ignores_malformed_risk_contribution_entries():
    from ipverity.services.reporting import _safe_ip_lookup_report

    result = {
        "risk_contributions": [
            None,
            {"factor": "", "points": 20, "evidence": "invalid factor"},
            {"factor": "Boolean score", "points": True, "evidence": "not numeric"},
            {"factor": "Valid factor", "points": 5, "evidence": "confirmed indicator"},
        ],
    }
    safe = _safe_ip_lookup_report(result)
    assert "invalid factor" not in safe["risk_contributions"]
    assert "Boolean score (not quantified)" in safe["risk_contributions"]
    assert "Valid factor (+5)" in safe["risk_contributions"]



def test_dashboard_investigation_csv_exports_latest_timeline_and_comparison_without_secrets(tmp_path):
    from ipverity.services.reporting import export_dashboard_investigation_csv

    latest = _sample_ip_lookup()
    latest["api_key"] = "must-never-export"
    latest["reputation"]["reporterId"] = 123456
    history = [
        {**_sample_ip_lookup(), "checked_at": "2026-11-20T10:00:00Z", "risk_score": 20},
        latest,
    ]
    investigation = {"ip": "8.8.8.8", "latest": latest, "history": history}
    comparison_record = {**_sample_ip_lookup(), "ip": "1.1.1.1", "country": "Australia"}
    comparison = {"first": latest, "second": comparison_record}
    path = tmp_path / "investigation.csv"

    count = export_dashboard_investigation_csv(investigation, comparison, path)
    content = path.read_text(encoding="utf-8-sig")
    assert count > 10
    assert "latest_investigation" in content
    assert "saved_timeline_1" in content and "saved_timeline_2" in content
    assert "comparison_ip_a" in content and "comparison_ip_b" in content
    assert "8.8.8.8" in content and "1.1.1.1" in content
    assert "must-never-export" not in content
    assert "123456" not in content
    assert "secret-api-key" not in content
    assert "must-not-export" not in content
    assert "Historical automated abuse report" in content


def test_dashboard_investigation_pdf_includes_timeline_comparison_and_excludes_secrets(tmp_path):
    from ipverity.services.reporting import export_dashboard_investigation_pdf

    latest = _sample_ip_lookup()
    latest["api_key"] = "must-never-export"
    history = [
        {**_sample_ip_lookup(), "checked_at": "2026-11-20T10:00:00Z", "risk_score": 20},
        latest,
    ]
    investigation = {"ip": "8.8.8.8", "latest": latest, "history": history}
    comparison = {
        "first": latest,
        "second": {**_sample_ip_lookup(), "ip": "1.1.1.1", "country": "Australia"},
    }
    path = tmp_path / "investigation.pdf"

    assert export_dashboard_investigation_pdf(investigation, comparison, path) == 1
    content = path.read_bytes()
    assert content.startswith(b"%PDF-")
    assert b"IP Investigation" in content
    assert b"Complete saved risk" in content
    assert b"Current IP intelligence comparison" in content
    assert b"must-never-export" not in content
    assert b"secret-api-key" not in content
    assert b"must-not-export" not in content


def test_dashboard_investigation_exports_include_safe_local_case_notes(tmp_path):
    from ipverity.services.reporting import (
        export_dashboard_investigation_csv,
        export_dashboard_investigation_pdf,
    )

    latest = _sample_ip_lookup()
    investigation = {"ip": "8.8.8.8", "latest": latest, "history": [latest]}
    case = {
        "ip": "8.8.8.8",
        "status": "Investigating",
        "notes": "Reviewed ASN ownership and confirmed provider records.",
        "updated_at": "2026-11-28T12:00:00+00:00",
        "api_key": "never-export-this",
    }

    csv_path = tmp_path / "case-investigation.csv"
    export_dashboard_investigation_csv(investigation, None, csv_path, case)
    csv_text = csv_path.read_text(encoding="utf-8-sig")
    assert "analyst_case_notes" in csv_text
    assert "Investigating" in csv_text
    assert "Reviewed ASN ownership" in csv_text
    assert "never-export-this" not in csv_text

    pdf_path = tmp_path / "case-investigation.pdf"
    export_dashboard_investigation_pdf(investigation, None, pdf_path, case)
    pdf_bytes = pdf_path.read_bytes()
    assert pdf_bytes.startswith(b"%PDF-")
    assert b"Analyst investigation case notes" in pdf_bytes
    assert b"Reviewed ASN ownership" in pdf_bytes


def test_dashboard_investigation_export_ignores_case_notes_for_another_ip(tmp_path):
    from ipverity.services.reporting import export_dashboard_investigation_csv

    latest = _sample_ip_lookup()
    investigation = {"ip": "8.8.8.8", "latest": latest, "history": [latest]}
    other_case = {
        "ip": "1.1.1.1", "status": "Investigating",
        "notes": "This belongs to another IP and must not be exported.",
        "updated_at": "2026-11-28T12:00:00Z",
    }
    path = tmp_path / "wrong-case.csv"
    export_dashboard_investigation_csv(investigation, None, path, other_case)
    content = path.read_text(encoding="utf-8-sig")
    assert "another IP" not in content
    assert "analyst_case_notes" not in content


def test_proxy_report_exports_failure_guidance_allowlisted(tmp_path):
    results = [{
        "proxy": "http://192.0.2.1:8080", "protocol": "http", "status": "failed",
        "error_code": "timeout", "failure_category": "network_timeout",
        "recommendation": "Retry or increase timeout.", "secret": "do-not-export",
    }]
    destination = tmp_path / "guided.csv"
    assert export_csv(results, destination) == 1
    content = destination.read_text(encoding="utf-8-sig")
    assert "network_timeout" in content and "Retry or increase timeout." in content
    assert "do-not-export" not in content

def test_proxy_pdf_includes_batch_analytics_and_failure_breakdown(tmp_path):
    from ipverity.services.reporting import export_pdf

    results = [
        {"proxy": "proxy-a", "protocol": "http", "status": "working", "latency_ms": 20},
        {"proxy": "proxy-b", "protocol": "socks5", "status": "working", "latency_ms": 40},
        {"proxy": "proxy-c", "protocol": "http", "status": "failed", "latency_ms": 50,
         "error_code": "timeout", "failure_category": "network_timeout"},
        {"proxy": "proxy-d", "protocol": "socks5", "status": "failed", "latency_ms": 60,
         "error_code": "connection_error", "failure_category": "connectivity"},
    ]
    path = tmp_path / "batch-analytics.pdf"
    assert export_pdf(results, path) == 4
    extracted = _extract_pdf_text(path)
    assert "Batch success rate" in extracted
    assert "50.00%" in extracted
    assert "Avg latency (ms)" in extracted
    assert "network_timeout: 1" in extracted
    assert "connectivity: 1" in extracted
    assert "Per-protocol performance" in extracted
    assert "http" in extracted and "socks5" in extracted
    assert "Median" in extracted and "Fastest" in extracted and "Slowest" in extracted

def test_batch_analytics_csv_exports_summary_and_breakdowns_safely(tmp_path):
    from ipverity.services.reporting import export_proxy_batch_summary_csv

    results = [
        {"protocol": "http", "status": "working", "latency_ms": 30},
        {"protocol": "socks5", "status": "working", "latency_ms": 50},
        {"protocol": "http", "status": "failed", "failure_category": "timeout",
         "raw_payload": "must-not-export"},
        {"protocol": "socks5", "status": "failed", "failure_category": "connection_error"},
    ]
    destination = tmp_path / "batch-summary.csv"
    assert export_proxy_batch_summary_csv(results, destination) >= 10
    content = destination.read_text(encoding="utf-8-sig")
    assert "Success rate (%)" in content
    assert "50.0" in content
    assert "Average working latency (ms)" in content
    assert "http" in content and "socks5" in content
    assert "timeout" in content and "connection_error" in content
    assert "http success rate (%)" in content and "socks5 success rate (%)" in content
    assert "http average latency (ms)" in content and "socks5 average latency (ms)" in content
    assert "http median latency (ms)" in content and "socks5 median latency (ms)" in content
    assert "http fastest latency (ms)" in content and "socks5 slowest latency (ms)" in content
    assert "must-not-export" not in content



def test_batch_summary_csv_includes_p95_latency_overall_and_per_protocol(tmp_path):
    from ipverity.services.reporting import export_proxy_batch_summary_csv

    results = [
        {"protocol": "http", "status": "working", "latency_ms": 10},
        {"protocol": "http", "status": "working", "latency_ms": 20},
        {"protocol": "http", "status": "working", "latency_ms": 30},
        {"protocol": "socks5", "status": "working", "latency_ms": 40},
        {"protocol": "socks5", "status": "failed", "latency_ms": 100},
    ]
    path = tmp_path / "p95.csv"
    export_proxy_batch_summary_csv(results, path)
    content = path.read_text(encoding="utf-8-sig")
    assert "95th percentile working latency (ms)" in content
    assert "http 95th percentile latency (ms)" in content
    assert "socks5 95th percentile latency (ms)" in content


def test_pdf_compatible_text_handles_windows_helvetica_unicode():
    from ipverity.services.reporting import pdf_compatible_text

    value = pdf_compatible_text("IPVerity — Activation → Update ✓ café")
    assert value == "IPVerity - Activation -> Update [OK] cafe"
    assert value.encode("cp1252").decode("cp1252") == value


def test_atomic_pdf_path_only_publishes_complete_pdf(tmp_path):
    from ipverity.services.reporting import atomic_pdf_path

    destination = tmp_path / "guide.pdf"
    with atomic_pdf_path(destination) as temporary:
        temporary.write_bytes(b"%PDF-1.4\\n" + b"x" * 600 + b"\\n%%EOF\\n")
    assert destination.read_bytes().startswith(b"%PDF-")
    assert b"%%EOF" in destination.read_bytes()[-2048:]


def test_atomic_pdf_path_does_not_replace_existing_file_on_invalid_output(tmp_path):
    from ipverity.services.reporting import atomic_pdf_path
    import pytest

    destination = tmp_path / "existing.pdf"
    destination.write_bytes(b"existing-valid-file")
    with pytest.raises(ValueError, match="complete, valid PDF"):
        with atomic_pdf_path(destination) as temporary:
            temporary.write_bytes(b"not-a-pdf")
    assert destination.read_bytes() == b"existing-valid-file"


def test_ip_lookup_history_pdf_contains_branded_risk_summary_without_secrets(tmp_path):
    from ipverity.services.reporting import export_ip_lookup_history_pdf

    path = tmp_path / "lookup-history.pdf"
    records = [
        {
            "ip": "8.8.8.8", "country": "United States", "city": "Mountain View",
            "isp": "Example ISP", "risk_score": 18, "risk_level": "low",
            "risk_summary": "Low observed risk", "risk_reasons": ["No proxy indicators"],
            "checked_at": "2026-12-12T10:00:00Z",
            "api_key": "must-never-appear", "raw_payload": {"secret": "must-never-appear"},
        },
        {"ip": "1.1.1.1", "country": "Australia", "risk_score": 72,
         "risk_level": "high", "risk_summary": "Elevated indicators"},
    ]
    assert export_ip_lookup_history_pdf(records, path) == 2
    content = path.read_bytes()
    assert content.startswith(b"%PDF-")
    assert b"must-never-appear" not in content
    assert b"CypherX Samii" in content


def test_lookup_history_pdf_embeds_company_logo_asset(tmp_path):
    from pathlib import Path
    from ipverity.services.reporting import export_ip_lookup_history_pdf

    asset = Path("src/ipverity/assets/cypherx-samii-logo.jpg.b64")
    assert asset.is_file()
    destination = tmp_path / "branded-history.pdf"
    assert export_ip_lookup_history_pdf(
        [{"ip": "8.8.8.8", "checked_at": "2026-12-12T10:00:00Z", "risk_score": 10}],
        destination,
    ) == 1
    content = destination.read_bytes()
    assert b"/Subtype /Image" in content
    assert b"CypherX Samii" in content
