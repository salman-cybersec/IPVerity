"""Credential-safe CSV and PDF exports for proxy assessment results."""
from __future__ import annotations

import base64
import csv
import io
import os
import tempfile
import unicodedata
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from ipverity.services.proxy_parser import parse_proxy


def pdf_compatible_text(value: Any) -> str:
    """Normalize text to characters supported by ReportLab's built-in Helvetica fonts."""
    text = str(value)
    replacements = {
        "—": "-", "–": "-", "−": "-", "→": "->", "←": "<-",
        "•": "-", "…": "...", "“": '"', "”": '"', "‘": "'", "’": "'",
        "\u00a0": " ", "\u200b": "", "✓": "[OK]", "✗": "[X]",
    }
    for source, target in replacements.items():
        text = text.replace(source, target)
    normalized = unicodedata.normalize("NFKD", text)
    normalized = "".join(character for character in normalized if unicodedata.category(character) != "Mn")
    return normalized.encode("cp1252", errors="replace").decode("cp1252")


def validate_pdf_file(path: str | Path) -> None:
    """Reject truncated or non-PDF output before presenting it as a completed export."""
    content = Path(path).read_bytes()
    if len(content) < 512 or not content.startswith(b"%PDF-") or b"%%EOF" not in content[-2048:]:
        raise ValueError("PDF generation did not produce a complete, valid PDF file.")


@contextmanager
def atomic_pdf_path(destination: str | Path) -> Iterator[Path]:
    """Build beside the target and publish only a complete, validated PDF."""
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{target.stem}-", suffix=".tmp.pdf", dir=str(target.parent)
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    try:
        yield temporary
        validate_pdf_file(temporary)
        os.replace(temporary, target)
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


REPORT_FIELDS = (
    ("proxy", "Proxy"),
    ("protocol", "Protocol"),
    ("status", "Status"),
    ("exit_ip", "Exit IP"),
    ("continent", "Continent"),
    ("country", "Country"),
    ("country_code", "Country code"),
    ("region", "Region / state"),
    ("region_code", "Region code"),
    ("city", "City"),
    ("postal", "Postal code"),
    ("capital", "Capital"),
    ("timezone", "Timezone"),
    ("latitude", "Latitude"),
    ("longitude", "Longitude"),
    ("calling_code", "Calling code"),
    ("isp", "ISP"),
    ("organization", "Organization"),
    ("asn", "ASN"),
    ("asn_number", "ASN number"),
    ("network", "Network / domain"),
    ("ip_range", "IP range / CIDR"),
    ("hostname", "Hostname"),
    ("hosted_domains", "Hosted domains"),
    ("as_type", "AS type"),
    ("abuse_contact", "Abuse contact"),
    ("latency_ms", "Latency (ms)"),
    ("retry_count", "Retry attempts"),
    ("quality_score", "Quality score"),
    ("quality_label", "Quality rating"),
    ("quality_rank", "Quality rank"),
    ("risk_score", "Risk score"),
    ("risk_level", "Risk level"),
    ("error_code", "Error"),
    ("failure_category", "Failure category"),
    ("recommendation", "Recommendation"),
    ("source", "Enrichment source"),
    ("checked_at", "Checked at"),
)
REPORT_HEADERS = [label for _, label in REPORT_FIELDS]

def _csv_safe_row(row: dict[str, Any]) -> dict[str, Any]:
    """Prevent spreadsheet formula execution while preserving numeric values."""
    safe: dict[str, Any] = {}
    for key, value in row.items():
        if not isinstance(value, str):
            safe[key] = value
            continue
        probe = value.lstrip()
        dangerous = probe.startswith(("=", "+", "@", "\t", "\r"))
        if probe.startswith("-"):
            try:
                float(probe)
            except ValueError:
                dangerous = True
        safe[key] = "'" + value if dangerous else value
    return safe



def _safe_rows(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Copy only approved report fields; never export credentials or raw URLs."""
    safe = []
    for item in results:
        if not isinstance(item, dict):
            continue
        row = {key: item.get(key) for key, _ in REPORT_FIELDS}
        proxy = row.get("proxy")
        if isinstance(proxy, str):
            try:
                row["proxy"] = parse_proxy(proxy).masked
            except ValueError:
                # Never export an unvalidated proxy identifier that could
                # contain credentials in an unexpected format.
                row["proxy"] = "[invalid proxy identifier]"
        safe.append(row)
    return safe


def summarize_results(results: list[dict[str, Any]]) -> dict[str, int]:
    working = sum(str(row.get("status", "")).casefold() == "working" for row in results)
    failed = sum(str(row.get("status", "")).casefold() == "failed" for row in results)
    scores = []
    for row in results:
        try:
            score = int(row.get("risk_score"))
        except (TypeError, ValueError):
            continue
        if 0 <= score <= 100:
            scores.append(score)
    return {
        "total": len(results),
        "working": working,
        "failed": failed,
        "average_risk": round(sum(scores) / len(scores)) if scores else 0,
    }


def export_csv(results: list[dict[str, Any]], path: str | Path) -> int:
    rows = _safe_rows(results)
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=[key for key, _ in REPORT_FIELDS], extrasaction="ignore")
        writer.writerow({key: label for key, label in REPORT_FIELDS})
        writer.writerows(_csv_safe_row(row) for row in rows)
    return len(rows)


def export_pdf(results: list[dict[str, Any]], path: str | Path) -> int:
    """Write a concise branded PDF report using ReportLab Platypus."""
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.pagesizes import landscape, A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether, Flowable,
    )
    from reportlab.platypus import Paragraph as _ReportParagraph
    def Paragraph(text, style, *args, **kwargs):
        return _ReportParagraph(pdf_compatible_text(text), style, *args, **kwargs)
    from xml.sax.saxutils import escape

    class LocationPinMark(Flowable):
        """Minimal red map pin on a white background for every branded PDF."""
        def __init__(self) -> None:
            super().__init__()
            self.width = 15 * mm
            self.height = 18 * mm

        def draw(self) -> None:
            canvas = self.canv
            canvas.saveState()
            canvas.setFillColor(colors.HexColor("#dc2626"))
            path = canvas.beginPath()
            path.moveTo(7.5 * mm, 0)
            path.curveTo(5.7 * mm, 3.0 * mm, 1.2 * mm, 8.0 * mm, 1.2 * mm, 11.2 * mm)
            path.curveTo(1.2 * mm, 16.5 * mm, 4.0 * mm, 18 * mm, 7.5 * mm, 18 * mm)
            path.curveTo(11.0 * mm, 18 * mm, 13.8 * mm, 16.5 * mm, 13.8 * mm, 11.2 * mm)
            path.curveTo(13.8 * mm, 8.0 * mm, 9.3 * mm, 3.0 * mm, 7.5 * mm, 0)
            path.close()
            canvas.drawPath(path, fill=1, stroke=0)
            canvas.setFillColor(colors.white)
            canvas.circle(7.5 * mm, 11.5 * mm, 2.2 * mm, fill=1, stroke=0)
            canvas.restoreState()

    rows = _safe_rows(results)
    summary = summarize_results(results)
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    document = SimpleDocTemplate(
        str(destination), pagesize=landscape(A4),
        rightMargin=12 * mm, leftMargin=12 * mm,
        topMargin=12 * mm, bottomMargin=12 * mm,
        title="IPVerity Proxy Assessment Report",
        author="CypherX Samii",
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="ReportSubtitle", parent=styles["Normal"], alignment=TA_CENTER,
        textColor=colors.HexColor("#53657d"), fontSize=9, spaceAfter=8,
    ))
    styles.add(ParagraphStyle(
        name="CellSmall", parent=styles["Normal"], fontSize=6.5, leading=8,
    ))
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    brand_header = Table(
        [[LocationPinMark(), Paragraph("<b>IPVerity</b><br/><font size='8' color='#64748b'>IP INTELLIGENCE &amp; QUALITY ANALYSIS</font>", styles["Title"])]],
        colWidths=[20 * mm, 150 * mm],
    )
    brand_header.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
    ]))
    story = [
        brand_header,
        Paragraph("Proxy Assessment Report", styles["Heading2"]),
        Paragraph(f"Generated: {generated}", styles["Normal"]),
        Spacer(1, 5 * mm),
    ]
    from ipverity.services.proxy_checker import summarize_proxy_results
    batch = summarize_proxy_results(results)
    summary_data = [
        ["Total tested", "Working", "Failed", "Average risk score"],
        [str(summary["total"]), str(summary["working"]), str(summary["failed"]), str(summary["average_risk"])],
    ]
    summary_table = Table(summary_data, colWidths=[55 * mm] * 4)
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#203653")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#edf3fa")),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#c5d1df")),
        ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#c5d1df")),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    batch_data = [
        ["Batch success rate", "Completed", "Pending", "Avg latency (ms)", "Fastest (ms)", "Slowest (ms)", "Retried proxies", "Retry attempts", "Recovered"],
        [f'{batch["success_rate_percent"]:.2f}%', str(batch["completed"]), str(batch["pending"]),
         str(batch["average_latency_ms"] if batch["average_latency_ms"] is not None else "—"),
         str(batch["fastest_latency_ms"] if batch["fastest_latency_ms"] is not None else "—"),
         str(batch["slowest_latency_ms"] if batch["slowest_latency_ms"] is not None else "—"),
         str(batch["retried_proxies"]), str(batch["total_retries"]), str(batch["recovered_by_retry"])],
    ]
    batch_table = Table(batch_data, colWidths=[31 * mm, 20 * mm, 20 * mm, 35 * mm, 25 * mm, 25 * mm, 32 * mm, 30 * mm, 25 * mm])
    batch_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334e68")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#edf3fa")),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#c5d1df")),
        ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#c5d1df")),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    failure_summary = ", ".join(f"{key}: {value}" for key, value in sorted(batch["failure_counts"].items())) or "None"
    protocol_metrics: dict[str, dict[str, Any]] = {}
    for item in results:
        if not isinstance(item, dict):
            continue
        protocol = str(item.get("protocol") or "unknown")
        metric = protocol_metrics.setdefault(protocol, {"total": 0, "working": 0, "latencies": []})
        metric["total"] += 1
        if item.get("status") == "working":
            metric["working"] += 1
            latency = item.get("latency_ms")
            if isinstance(latency, (int, float)) and not isinstance(latency, bool):
                metric["latencies"].append(latency)
    protocol_data = [["Protocol", "Total", "Working", "Failed", "Success rate", "Avg latency", "Median", "Fastest", "Slowest"]]
    for protocol, metric in sorted(protocol_metrics.items()):
        latencies = metric["latencies"]
        success_rate = metric["working"] * 100 / metric["total"] if metric["total"] else 0
        median = __import__("statistics").median(latencies) if latencies else None
        protocol_data.append([
            protocol, str(metric["total"]), str(metric["working"]),
            str(metric["total"] - metric["working"]), f"{success_rate:.2f}%",
            str(round(sum(latencies) / len(latencies), 2)) if latencies else "—",
            str(median) if median is not None else "—",
            str(min(latencies)) if latencies else "—",
            str(max(latencies)) if latencies else "—",
        ])
    protocol_table = Table(protocol_data, repeatRows=1)
    protocol_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334e68")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#edf3fa")]),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#c5d1df")),
        ("ALIGN", (1, 0), (-1, -1), "CENTER"),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.extend([summary_table, Spacer(1, 3 * mm), batch_table,
                  Spacer(1, 3 * mm), Paragraph(f"Failure categories: {escape(failure_summary)}", styles["Normal"]),
                  Spacer(1, 4 * mm), Paragraph("Per-protocol performance", styles["Heading2"]),
                  protocol_table, Spacer(1, 6 * mm), Paragraph("Detailed results", styles["Heading2"])])
    columns = ["proxy", "protocol", "status", "exit_ip", "country", "isp", "latency_ms", "risk_score", "error_code"]
    labels = ["Proxy", "Protocol", "Status", "Exit IP", "Country", "ISP", "Latency", "Risk", "Error"]
    data = [[Paragraph(escape(label), styles["CellSmall"]) for label in labels]]
    for row in rows:
        data.append([
            Paragraph(escape(str(row.get(key) if row.get(key) is not None else "—")), styles["CellSmall"])
            for key in columns
        ])
    widths = [48 * mm, 19 * mm, 18 * mm, 25 * mm, 25 * mm, 42 * mm, 18 * mm, 14 * mm, 30 * mm]
    detail_table = Table(data, colWidths=widths, repeatRows=1)
    detail_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#203653")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(detail_table)
    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph(
        "Risk score is an IPVerity heuristic indicator, not a verified threat verdict. "
        "Proxy connectivity and enrichment data depend on the configured providers.",
        styles["Italic"],
    ))
    document.build(story)
    return len(rows)


IP_LOOKUP_REPORT_FIELDS = (
    ("ip", "IP address"),
    ("country", "Country"),
    ("region", "Region"),
    ("city", "City"),
    ("isp", "ISP"),
    ("organization", "Organization"),
    ("asn", "ASN"),
    ("network_name", "Registered network name"),
    ("network_owner", "Network owner / registrant"),
    ("network_handle", "Network handle"),
    ("network_type", "Network allocation type"),
    ("rdap_cidr", "Registered CIDR"),
    ("network_start_address", "Registered range start"),
    ("network_end_address", "Registered range end"),
    ("parent_network", "Parent network"),
    ("allocation_date", "Allocation / registration date"),
    ("last_network_update", "Last network record update"),
    ("rdap_status", "RDAP record status"),
    ("rdap_registry", "RDAP registry"),
    ("provider_count", "Geolocation provider count"),
    ("comparison_status", "Provider comparison status"),
    ("provider_field_coverage_summary", "Provider field coverage"),
    ("source", "Geolocation data sources"),
    ("provider_status", "Provider availability"),
    ("source_differences", "Provider field differences"),
    ("verification_coverage", "Verification coverage"),
    ("provider_errors", "Provider errors"),
    ("rdap_error", "RDAP lookup error"),
    ("is_tor", "Tor"),
    ("is_proxy", "Proxy"),
    ("is_vpn", "VPN"),
    ("is_relay", "Relay"),
    ("is_hosting", "Hosting / datacenter"),
    ("is_residential_proxy", "Residential proxy"),
    ("is_anycast", "Anycast"),
    ("risk_score", "IPVerity heuristic risk score"),
    ("risk_uncapped_points", "Weighted risk points before cap"),
    ("risk_level", "IPVerity heuristic risk level"),
    ("risk_contributions", "Risk factor contribution breakdown"),
    ("checked_at", "Lookup time"),
    ("risk_summary", "IPVerity assessment summary"),
    ("risk_reasons", "Risk score contributors"),
    ("risk_evidence_notes", "Evidence quality and dispute notes"),
    ("risk_method", "Scoring method"),
    ("risk_disclaimer", "Assessment limitation"),
)
REPUTATION_REPORT_FIELDS = (
    ("provider", "Reputation provider"),
    ("status", "Reputation status"),
    ("abuse_confidence_score", "Abuse confidence score"),
    ("evidence_count", "Abuse reports"),
    ("last_reported_at", "Last reported"),
    ("queried_at", "Reputation lookup time"),
    ("attribution", "Provider attribution"),
    ("source_url", "Provider source"),
    ("comment", "Provider comment / evidence note"),
)


def _safe_ip_lookup_report(result: dict[str, Any]) -> dict[str, Any]:
    """Return an explicit allowlist; nested provider payloads and secrets are excluded."""
    if not isinstance(result, dict):
        raise TypeError("IP lookup report data must be a dictionary")
    safe = {key: result.get(key) for key, _ in IP_LOOKUP_REPORT_FIELDS}
    for key in ("risk_reasons", "risk_evidence_notes"):
        value = safe.get(key)
        safe[key] = " | ".join(str(item) for item in value) if isinstance(value, (list, tuple)) else value
    contributions = result.get("risk_contributions")
    formatted_contributions: list[str] = []
    if isinstance(contributions, list):
        for item in contributions[:20]:
            if not isinstance(item, dict):
                continue
            factor = item.get("factor")
            points = item.get("points")
            evidence = item.get("evidence")
            if not isinstance(factor, str) or not factor.strip():
                continue
            valid_points = isinstance(points, int) and not isinstance(points, bool) and points > 0
            point_text = f"+{points}" if valid_points else "not quantified"
            evidence_text = str(evidence or "Evidence details unavailable")[:500]
            formatted_contributions.append(
                f"{factor[:120]} ({point_text}): {evidence_text}"
            )
    safe["risk_contributions"] = " | ".join(formatted_contributions) if formatted_contributions else None
    reputation = result.get("reputation")
    reputation = reputation if isinstance(reputation, dict) else {}
    safe["reputation"] = {key: reputation.get(key) for key, _ in REPUTATION_REPORT_FIELDS}
    if safe["reputation"].get("comment") is not None:
        safe["reputation"]["comment"] = str(safe["reputation"]["comment"])[:500]
    return safe


def _safe_reputation_report_samples(reputation: dict[str, Any], limit: int = 25) -> list[dict[str, str]]:
    """Project public report samples to a small, identity-safe export allowlist."""
    from ipverity.services.risk_score import ABUSE_CATEGORIES

    reports = reputation.get("reports")
    if not isinstance(reports, list):
        return []
    safe: list[dict[str, str]] = []
    for report in reports[:max(0, min(int(limit), 100))]:
        if not isinstance(report, dict):
            continue
        categories = report.get("categories")
        labels = sorted({
            ABUSE_CATEGORIES.get(str(item), f"Other category ({item})")
            for item in categories
        }) if isinstance(categories, list) else []
        country = report.get("reporter_country_name") or report.get("reporter_country_code") or ""
        comment = report.get("comment") or ""
        safe.append({
            "reported_at": str(report.get("reported_at") or "Not available")[:80],
            "categories": ", ".join(labels)[:300],
            "country": str(country)[:100],
            "comment": str(comment)[:500],
        })
    return safe


def export_ip_lookup_csv(result: dict[str, Any], path: str | Path) -> int:
    """Export one IP lookup with allowlisted AbuseIPDB evidence and no credentials."""
    safe = _safe_ip_lookup_report(result)
    fields = list(IP_LOOKUP_REPORT_FIELDS) + [
        (f"reputation_{key}", label) for key, label in REPUTATION_REPORT_FIELDS
    ]
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=[key for key, _ in fields])
        writer.writerow({key: label for key, label in fields})
        row = {key: safe.get(key) for key, _ in IP_LOOKUP_REPORT_FIELDS}
        row.update({f"reputation_{key}": safe["reputation"].get(key) for key, _ in REPUTATION_REPORT_FIELDS})
        writer.writerow(_csv_safe_row(row))
    return 1


def export_ip_lookup_pdf(result: dict[str, Any], path: str | Path) -> int:
    """Create a branded single-IP report with one consolidated risk assessment."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Flowable
    from reportlab.platypus import Paragraph as _ReportParagraph
    def Paragraph(text, style, *args, **kwargs):
        return _ReportParagraph(pdf_compatible_text(text), style, *args, **kwargs)
    from xml.sax.saxutils import escape

    class LocationPinMark(Flowable):
        """Small vector red location-pin mark for the report header."""
        def __init__(self) -> None:
            super().__init__()
            self.width = 15 * mm
            self.height = 18 * mm

        def draw(self) -> None:
            canvas = self.canv
            canvas.saveState()
            canvas.setFillColor(colors.HexColor("#dc2626"))
            path = canvas.beginPath()
            path.moveTo(7.5 * mm, 0)
            path.curveTo(5.7 * mm, 3.0 * mm, 1.2 * mm, 8.0 * mm, 1.2 * mm, 11.2 * mm)
            path.curveTo(1.2 * mm, 16.5 * mm, 4.0 * mm, 18 * mm, 7.5 * mm, 18 * mm)
            path.curveTo(11.0 * mm, 18 * mm, 13.8 * mm, 16.5 * mm, 13.8 * mm, 11.2 * mm)
            path.curveTo(13.8 * mm, 8.0 * mm, 9.3 * mm, 3.0 * mm, 7.5 * mm, 0)
            path.close()
            canvas.drawPath(path, fill=1, stroke=0)
            canvas.setFillColor(colors.white)
            canvas.circle(7.5 * mm, 11.5 * mm, 2.2 * mm, fill=1, stroke=0)
            canvas.restoreState()

    safe = _safe_ip_lookup_report(result)
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    document = SimpleDocTemplate(
        str(destination), pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm,
        topMargin=16 * mm, bottomMargin=16 * mm,
        title="IPVerity IP Intelligence Report", author="CypherX Samii", pageCompression=0,
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="IPVerityCell", parent=styles["BodyText"], fontSize=8, leading=10))
    brand_header = Table(
        [[LocationPinMark(), Paragraph("<b>IPVerity</b><br/><font size='8' color='#64748b'>IP INTELLIGENCE &amp; QUALITY ANALYSIS</font>", styles["Title"])]],
        colWidths=[20 * mm, 150 * mm],
    )
    brand_header.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
    ]))
    story = [
        brand_header,
        Paragraph("IP Intelligence Report", styles["Heading2"]),
        Paragraph(f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}", styles["Normal"]),
        Spacer(1, 6 * mm),
    ]
    # 
    def add_section(title: str, entries: tuple[tuple[str, str], ...], values: dict[str, Any]) -> None:
        story.append(Paragraph(escape(title), styles["Heading3"]))
        data = [[Paragraph("<b>Field</b>", styles["IPVerityCell"]), Paragraph("<b>Value</b>", styles["IPVerityCell"])]]
        for key, label in entries:
            value = values.get(key)
            rendered = "Not available" if value is None or value == "" else str(value)
            data.append([Paragraph(escape(label), styles["IPVerityCell"]),
                         Paragraph(escape(rendered), styles["IPVerityCell"])])
        table = Table(data, colWidths=[58 * mm, 112 * mm], repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#203653")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.extend([table, Spacer(1, 5 * mm)])

    identity_fields = tuple((key, label) for key, label in IP_LOOKUP_REPORT_FIELDS if key in {
        "ip", "continent", "country", "country_code", "region", "region_code",
        "city", "postal", "capital", "timezone", "latitude", "longitude", "calling_code",
        "isp", "organization", "asn", "asn_number", "network", "ip_range", "hostname",
        "hosted_domains", "as_type", "abuse_contact", "checked_at",
        "network_name", "network_owner", "network_handle", "network_type", "rdap_cidr",
        "network_start_address", "network_end_address", "parent_network", "allocation_date",
        "last_network_update", "rdap_status", "rdap_registry",
    })
    add_section("IP details", identity_fields, safe)
    network_flags = tuple((key, label) for key, label in IP_LOOKUP_REPORT_FIELDS if key in {
        "is_tor", "is_proxy", "is_vpn", "is_relay", "is_hosting",
        "is_residential_proxy", "is_anycast",
    })
    add_section("Network flags", network_flags, safe)
    provider_fields = tuple((key, label) for key, label in IP_LOOKUP_REPORT_FIELDS if key in {
        "provider_count", "comparison_status", "provider_field_coverage_summary",
        "source", "provider_status", "source_differences",
        "verification_coverage", "provider_errors", "rdap_error",
    })
    add_section("Provider verification & coverage", provider_fields, safe)
    assessment_fields = tuple((key, label) for key, label in IP_LOOKUP_REPORT_FIELDS if key in {
        "risk_score", "risk_uncapped_points", "risk_level", "risk_summary",
        "risk_contributions", "risk_reasons", "risk_evidence_notes",
        "risk_method", "risk_disclaimer",
    })
    add_section("Final reputation and fraud-risk assessment", assessment_fields, safe)

    report_samples = _safe_reputation_report_samples(
        (result.get("reputation") or {}) if isinstance(result.get("reputation"), dict) else {}
    )
    if report_samples:
        story.append(Paragraph("Individual community report samples (up to 25)", styles["Heading3"]))
        story.append(Paragraph(
            "These are historical user-submitted allegations, not independently verified incidents. "
            "Reporter identifiers are excluded from this report.",
            styles["BodyText"],
        ))
        sample_data = [[
            Paragraph("<b>Reported at</b>", styles["IPVerityCell"]),
            Paragraph("<b>Categories</b>", styles["IPVerityCell"]),
            Paragraph("<b>Reporter country</b>", styles["IPVerityCell"]),
            Paragraph("<b>Comment / details</b>", styles["IPVerityCell"]),
        ]]
        for sample in report_samples:
            sample_data.append([
                Paragraph(escape(sample["reported_at"]), styles["IPVerityCell"]),
                Paragraph(escape(sample["categories"] or "Not available"), styles["IPVerityCell"]),
                Paragraph(escape(sample["country"] or "Not available"), styles["IPVerityCell"]),
                Paragraph(escape(sample["comment"] or "No comment supplied"), styles["IPVerityCell"]),
            ])
        sample_table = Table(
            sample_data, colWidths=[34 * mm, 48 * mm, 34 * mm, 54 * mm], repeatRows=1,
        )
        sample_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#203653")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.extend([sample_table, Spacer(1, 5 * mm)])

    story.append(Paragraph(
        "AbuseIPDB data represents third-party reports and is not a definitive verdict. "
        "A low score, no reports, or unavailable reputation data does not establish that an IP is safe. "
        "The IPVerity risk score is calculated from the available combined indicators, with older community reports weighted less heavily.",
        styles["BodyText"],
    ))
    document.build(story)
    return 1


def _dashboard_investigation_export_data(
    investigation: dict[str, Any], comparison: dict[str, Any] | None,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[tuple[str, dict[str, Any]]]]:
    """Validate and reduce dashboard investigation data to report-safe allowlisted fields."""
    if not isinstance(investigation, dict) or not isinstance(investigation.get("latest"), dict):
        raise TypeError("Investigation export requires a latest saved observation")
    latest = _safe_ip_lookup_report(investigation["latest"])
    history = []
    for item in investigation.get("history", []):
        if not isinstance(item, dict):
            continue
        safe = _safe_ip_lookup_report(item)
        history.append({
            "ip": safe.get("ip"),
            "checked_at": safe.get("checked_at"),
            "risk_score": safe.get("risk_score"),
            "risk_level": safe.get("risk_level"),
            "country": safe.get("country"),
            "network_owner": safe.get("network_owner") or safe.get("network_name") or safe.get("isp"),
            "reputation_status": safe["reputation"].get("status"),
            "reputation_confidence": safe["reputation"].get("abuse_confidence_score"),
            "reputation_reports": safe["reputation"].get("evidence_count"),
            "provider_count": safe.get("provider_count"),
        })
    compared = []
    if isinstance(comparison, dict):
        for label, key in (("IP A", "first"), ("IP B", "second")):
            record = comparison.get(key)
            if isinstance(record, dict):
                compared.append((label, _safe_ip_lookup_report(record)))
    return latest, history, compared


def _safe_investigation_case(case: dict[str, Any] | None, expected_ip: str) -> dict[str, str] | None:
    """Allowlist local analyst notes and bind them to the exported investigation IP."""
    if not isinstance(case, dict):
        return None
    try:
        import ipaddress
        case_ip = str(ipaddress.ip_address(str(case.get("ip") or "").strip()))
        target_ip = str(ipaddress.ip_address(str(expected_ip).strip()))
    except ValueError:
        return None
    statuses = {"New", "Investigating", "Escalated", "Resolved", "False Positive"}
    status = case.get("status")
    notes = case.get("notes")
    updated_at = case.get("updated_at")
    if case_ip != target_ip or status not in statuses or not isinstance(notes, str):
        return None
    if len(notes) > 10000:
        notes = notes[:10000]
    if not isinstance(updated_at, str):
        updated_at = ""
    return {"ip": target_ip, "status": status, "notes": notes, "updated_at": updated_at[:100]}


def export_dashboard_investigation_csv(
    investigation: dict[str, Any], comparison: dict[str, Any] | None, path: str | Path,
    case: dict[str, Any] | None = None,
) -> int:
    """Export saved evidence, timeline, comparison and optional local analyst case notes."""
    latest, history, compared = _dashboard_investigation_export_data(investigation, comparison)
    safe_case = _safe_investigation_case(case, str(latest.get("ip") or ""))
    fields = ("section", "ip", "checked_at", "field", "value")
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with destination.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()

        def write(section: str, ip: Any, checked_at: Any, values: dict[str, Any]) -> None:
            nonlocal count
            for key, value in values.items():
                if value in (None, "", [], {}):
                    continue
                if isinstance(value, (dict, list, tuple)):
                    value = str(value)
                writer.writerow(_csv_safe_row({
                    "section": section, "ip": ip, "checked_at": checked_at,
                    "field": key, "value": str(value)[:4000],
                }))
                count += 1

        write("latest_investigation", latest.get("ip"), latest.get("checked_at"), {
            **{key: latest.get(key) for key, _ in IP_LOOKUP_REPORT_FIELDS},
            **{f"reputation_{key}": latest["reputation"].get(key) for key, _ in REPUTATION_REPORT_FIELDS},
        })
        for index, item in enumerate(history, 1):
            write(f"saved_timeline_{index}", item.get("ip"), item.get("checked_at"), {
                key: value for key, value in item.items() if key not in {"ip", "checked_at"}
            })
        for label, record in compared:
            write(f"comparison_{label.casefold().replace(' ', '_')}", record.get("ip"), record.get("checked_at"), {
                **{key: record.get(key) for key, _ in IP_LOOKUP_REPORT_FIELDS},
                **{f"reputation_{key}": record["reputation"].get(key) for key, _ in REPUTATION_REPORT_FIELDS},
            })
        if safe_case:
            write("analyst_case_notes", safe_case["ip"], safe_case["updated_at"], {
                "case_status": safe_case["status"], "analyst_notes": safe_case["notes"],
            })
        raw_reputation = investigation["latest"].get("reputation")
        samples = _safe_reputation_report_samples(raw_reputation if isinstance(raw_reputation, dict) else {})
        for index, sample in enumerate(samples, 1):
            write(f"community_report_sample_{index}", latest.get("ip"), sample.get("reported_at"), {
                "reported_at": sample.get("reported_at"),
                "categories": sample.get("categories"),
                "reporter_country": sample.get("country"),
                "comment": sample.get("comment"),
            })
    return count


def export_dashboard_investigation_pdf(
    investigation: dict[str, Any], comparison: dict[str, Any] | None, path: str | Path,
    case: dict[str, Any] | None = None,
) -> int:
    """Create a branded PDF with allowlisted latest evidence, saved timeline and comparison."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Flowable
    from reportlab.platypus import Paragraph as _ReportParagraph
    def Paragraph(text, style, *args, **kwargs):
        return _ReportParagraph(pdf_compatible_text(text), style, *args, **kwargs)
    from xml.sax.saxutils import escape

    latest, history, compared = _dashboard_investigation_export_data(investigation, comparison)
    safe_case = _safe_investigation_case(case, str(latest.get("ip") or ""))
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    document = SimpleDocTemplate(
        str(destination), pagesize=landscape(A4), rightMargin=12 * mm, leftMargin=12 * mm,
        topMargin=12 * mm, bottomMargin=12 * mm,
        title="IPVerity IP Investigation", author="CypherX Samii", pageCompression=0,
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="InvestigationCell", parent=styles["BodyText"], fontSize=7, leading=9))
    class LocationPinMark(Flowable):
        def __init__(self) -> None:
            super().__init__()
            self.width, self.height = 15 * mm, 18 * mm
        def draw(self) -> None:
            canvas = self.canv
            canvas.saveState()
            canvas.setFillColor(colors.HexColor("#dc2626"))
            path_obj = canvas.beginPath()
            path_obj.moveTo(7.5 * mm, 0)
            path_obj.curveTo(5.7 * mm, 3 * mm, 1.2 * mm, 8 * mm, 1.2 * mm, 11.2 * mm)
            path_obj.curveTo(1.2 * mm, 16.5 * mm, 4 * mm, 18 * mm, 7.5 * mm, 18 * mm)
            path_obj.curveTo(11 * mm, 18 * mm, 13.8 * mm, 16.5 * mm, 13.8 * mm, 11.2 * mm)
            path_obj.curveTo(13.8 * mm, 8 * mm, 9.3 * mm, 3 * mm, 7.5 * mm, 0)
            path_obj.close()
            canvas.drawPath(path_obj, fill=1, stroke=0)
            canvas.setFillColor(colors.white)
            canvas.circle(7.5 * mm, 11.5 * mm, 2.2 * mm, fill=1, stroke=0)
            canvas.restoreState()

    def add_table(title: str, headers: list[str], rows: list[list[Any]], widths: list[float]) -> None:
        story.append(Paragraph(escape(title), styles["Heading2"]))
        data = [[Paragraph(f"<b>{escape(header)}</b>", styles["InvestigationCell"]) for header in headers]]
        for row in rows:
            data.append([
                Paragraph(escape(str(value if value not in (None, "") else "Not available"))[:4000], styles["InvestigationCell"])
                for value in row
            ])
        if len(data) == 1:
            data.append([Paragraph("No saved data available", styles["InvestigationCell"])] + [
                Paragraph("", styles["InvestigationCell"]) for _ in headers[1:]
            ])
        table = Table(data, colWidths=widths, repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#203653")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.extend([table, Spacer(1, 4 * mm)])

    brand = Table([[
        LocationPinMark(),
        Paragraph("<b>IPVerity</b><br/><font size='8' color='#64748b'>IP INTELLIGENCE &amp; QUALITY ANALYSIS</font>", styles["Title"]),
    ]], colWidths=[20 * mm, 150 * mm])
    brand.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                               ("LEFTPADDING", (0, 0), (-1, -1), 0),
                               ("RIGHTPADDING", (0, 0), (-1, -1), 4)]))
    story = [
        brand,
        Paragraph("IP Investigation &amp; Evidence Timeline", styles["Heading1"]),
        Paragraph(
            f"Primary IP: {escape(str(latest.get('ip') or 'Not available'))} · "
            f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
            styles["Normal"],
        ),
        Spacer(1, 4 * mm),
    ]
    identity_keys = {
        "ip", "checked_at", "risk_score", "risk_level", "risk_summary", "country",
        "country_code", "region", "city", "postal", "timezone", "latitude", "longitude",
        "isp", "organization", "network", "network_owner", "network_name", "asn",
        "asn_number", "hostname", "rdap_status", "rdap_name", "rdap_owner", "rdap_cidr",
        "rdap_start_address", "rdap_end_address", "network_handle", "network_type",
        "provider_count", "provider_status", "comparison_status", "source_differences",
        "verification_coverage", "is_tor", "is_vpn", "is_proxy", "is_hosting", "is_relay",
        "is_residential_proxy", "is_anycast", "risk_uncapped_points", "risk_contributions",
        "risk_reasons", "risk_evidence_notes", "risk_disclaimer",
    }
    detail_rows = []
    for key, label in IP_LOOKUP_REPORT_FIELDS:
        if key not in identity_keys:
            continue
        value = latest.get(key)
        detail_rows.append([label, value if value not in (None, "") else "Not available"])
    for key, label in REPUTATION_REPORT_FIELDS:
        value = latest["reputation"].get(key)
        detail_rows.append([f"Reputation · {label}", value if value not in (None, "") else "Not available"])
    add_table("Latest saved IP intelligence", ["Field", "Observed value"], detail_rows, [65 * mm, 200 * mm])

    if safe_case:
        add_table(
            "Analyst investigation case notes",
            ["Case field", "Saved value"],
            [
                ["Case status", safe_case["status"]],
                ["Last updated", safe_case["updated_at"] or "Not recorded"],
                ["Analyst notes", safe_case["notes"] or "No notes recorded"],
            ],
            [55 * mm, 210 * mm],
        )

    raw_reputation = investigation["latest"].get("reputation")
    samples = _safe_reputation_report_samples(raw_reputation if isinstance(raw_reputation, dict) else {})
    if samples:
        sample_rows = [[
            sample.get("reported_at"), sample.get("categories") or "Not available",
            sample.get("country") or "Not available", sample.get("comment") or "No comment supplied",
        ] for sample in samples]
        add_table(
            "Historical community report samples (up to 25; reporter IDs excluded)",
            ["Reported at", "Categories", "Reporter country", "Comment / details"],
            sample_rows, [35 * mm, 55 * mm, 40 * mm, 135 * mm],
        )

    timeline_rows = [[
        item.get("checked_at"), item.get("risk_score"), item.get("risk_level"),
        item.get("country"), item.get("network_owner"), item.get("reputation_status"),
        item.get("reputation_confidence"), item.get("reputation_reports"), item.get("provider_count"),
    ] for item in history]
    add_table("Complete saved risk & intelligence timeline",
              ["Checked at", "Risk", "Severity", "Country", "Network owner", "Reputation", "Confidence", "Reports", "Sources"],
              timeline_rows, [35 * mm, 14 * mm, 23 * mm, 30 * mm, 45 * mm, 25 * mm, 20 * mm, 16 * mm, 16 * mm])

    if compared:
        compare_rows = []
        for label, record in compared:
            compare_rows.append([
                label, record.get("ip"), record.get("checked_at"), record.get("risk_score"),
                record.get("risk_level"), record.get("country"), record.get("isp"),
                record.get("network_owner") or record.get("network_name"),
                record["reputation"].get("abuse_confidence_score"),
            ])
        add_table("Current IP intelligence comparison", 
                  ["Side", "IP", "Checked at", "Risk", "Severity", "Country", "ISP", "Network owner", "Abuse confidence"],
                  compare_rows, [15 * mm, 30 * mm, 35 * mm, 13 * mm, 22 * mm, 27 * mm, 38 * mm, 43 * mm, 22 * mm])

    story.append(Paragraph(
        "<b>Scope &amp; limitations:</b> This report contains locally saved observations only; it does not perform a live recheck. "
        "Unavailable fields are not treated as clean evidence. Community reputation entries are user-submitted allegations, "
        "not independently verified incidents. Reporter identifiers and API credentials are excluded.",
        styles["BodyText"],
    ))
    document.build(story)
    return 1


def export_ip_lookup_history_csv(results: list[dict[str, Any]], path: str | Path) -> int:
    """Export multiple lookup records using the same credential-safe allowlist."""
    fields = list(IP_LOOKUP_REPORT_FIELDS) + [
        (f"reputation_{key}", label) for key, label in REPUTATION_REPORT_FIELDS
    ]
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with destination.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=[key for key, _ in fields])
        writer.writerow({key: label for key, label in fields})
        for result in results:
            if not isinstance(result, dict):
                continue
            safe = _safe_ip_lookup_report(result)
            row = {key: safe.get(key) for key, _ in IP_LOOKUP_REPORT_FIELDS}
            row.update({
                f"reputation_{key}": safe["reputation"].get(key)
                for key, _ in REPUTATION_REPORT_FIELDS
            })
            writer.writerow(_csv_safe_row(row))
            count += 1
    return count




def export_ip_lookup_history_pdf(results: list[dict[str, Any]], path: str | Path) -> int:
    """Write a branded, credential-safe PDF summary for filtered IP lookup history."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.platypus import Image as _ReportImage
    from reportlab.platypus import Paragraph as _ReportParagraph
    from xml.sax.saxutils import escape

    safe_rows = [_safe_ip_lookup_report(item) for item in results if isinstance(item, dict)]
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    document = SimpleDocTemplate(
        str(destination), pagesize=landscape(A4), rightMargin=12 * mm,
        leftMargin=12 * mm, topMargin=14 * mm, bottomMargin=14 * mm,
        title="IPVerity Lookup History Report", author="CypherX Samii",
        pageCompression=0,
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="HistoryCell", parent=styles["BodyText"], fontSize=7, leading=8))
    styles.add(ParagraphStyle(name="HistorySmall", parent=styles["BodyText"], fontSize=8, leading=10))
    def cell(value: Any) -> Any:
        text_value = pdf_compatible_text(value if value not in (None, "") else "—")
        return _ReportParagraph(escape(text_value), styles["HistoryCell"])

    scores = []
    for item in safe_rows:
        try:
            score = int(item.get("risk_score"))
            if 0 <= score <= 100:
                scores.append(score)
        except (TypeError, ValueError):
            pass
    levels: dict[str, int] = {}
    for item in safe_rows:
        level = str(item.get("risk_level") or "Unrated")
        levels[level] = levels.get(level, 0) + 1
    story = []
    logo_path = Path(__file__).resolve().parents[1] / "assets" / "cypherx-samii-logo.jpg.b64"
    if logo_path.is_file():
        try:
            logo_bytes = base64.b64decode(logo_path.read_text(encoding="ascii").strip(), validate=True)
            story.extend([
                _ReportImage(io.BytesIO(logo_bytes), width=70 * mm, height=17 * mm),
                Spacer(1, 2 * mm),
            ])
        except (OSError, ValueError):
            # Preserve report availability if an optional branding asset is damaged.
            pass
    story.extend([
        _ReportParagraph("<b>IPVerity</b>  |  <font color='#64748b'>CypherX Samii</font>", styles["Title"]),
        _ReportParagraph("Detailed IP lookup history and risk analysis", styles["Heading2"]),
        _ReportParagraph(
            f"Records: {len(safe_rows)}  |  Average risk: "
            f"{round(sum(scores) / len(scores)) if scores else 'Not rated'}  |  "
            f"Risk levels: {escape(', '.join(f'{key}: {value}' for key, value in sorted(levels.items())) or 'None')}",
            styles["HistorySmall"],
        ),
        Spacer(1, 5 * mm),
    ])
    data = [[cell("Checked at"), cell("IP"), cell("Location"), cell("ISP / Organization"),
             cell("Risk"), cell("Risk summary / analysis")]]
    for item in safe_rows:
        location = ", ".join(str(item.get(key)) for key in ("city", "region", "country") if item.get(key))
        risk_details = " | ".join(
            str(item.get(key)) for key in ("risk_summary", "risk_reasons", "risk_evidence_notes")
            if item.get(key)
        ) or "No additional risk analysis recorded"
        data.append([
            cell(item.get("checked_at")), cell(item.get("ip")), cell(location),
            cell(item.get("isp") or item.get("organization")),
            cell(f"{item.get('risk_score') or '—'} / {item.get('risk_level') or 'Unrated'}"),
            cell(risk_details[:1600]),
        ])
    table = Table(data, repeatRows=1, colWidths=[30*mm, 25*mm, 38*mm, 42*mm, 25*mm, 105*mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(table)
    document.build(story)
    validate_pdf_file(destination)
    return len(safe_rows)


PROXY_ANALYTICS_FIELDS = (
    "record_type", "date", "country", "asn", "network", "total",
    "working", "failed", "unknown", "working_percent", "failed_percent",
    "unknown_percent", "risk_clear", "risk_clear_percent", "risk_low",
    "risk_low_percent", "risk_elevated", "risk_elevated_percent", "risk_high",
    "risk_high_percent", "risk_unrated", "risk_unrated_percent",
)


def export_proxy_quality_analytics_csv(report: dict[str, Any], path: str | Path) -> int:
    """Export summary, daily, and exit-network analytics using a strict field allowlist."""
    if not isinstance(report, dict):
        raise TypeError("Analytics report must be a dictionary")
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []

    def append_row(record_type: str, item: dict[str, Any]) -> None:
        if not isinstance(item, dict):
            return
        row = {field: item.get(field) for field in PROXY_ANALYTICS_FIELDS}
        row["record_type"] = record_type
        rows.append(row)

    totals = report.get("totals")
    if isinstance(totals, dict):
        append_row("summary", totals)
    for item in report.get("daily", []):
        append_row("daily", item)
    for item in report.get("networks", []):
        append_row("network", item)

    with destination.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=PROXY_ANALYTICS_FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(_csv_safe_row(row) for row in rows)
    return len(rows)


def export_proxy_quality_analytics_pdf(
    report: dict[str, Any], path: str | Path, *, period: str = "30d",
) -> int:
    """Create a branded, credential-safe PDF with daily performance and network tables."""
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.pagesizes import landscape, A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether
    from reportlab.platypus import Paragraph as _ReportParagraph
    def Paragraph(text, style, *args, **kwargs):
        return _ReportParagraph(pdf_compatible_text(text), style, *args, **kwargs)
    from reportlab.graphics.shapes import Drawing, String, Line, Rect
    from reportlab.pdfgen.canvas import Canvas
    from xml.sax.saxutils import escape

    if not isinstance(report, dict):
        raise TypeError("Analytics report must be a dictionary")
    totals = report.get("totals") if isinstance(report.get("totals"), dict) else {}
    daily = [row for row in report.get("daily", []) if isinstance(row, dict)]
    networks = [row for row in report.get("networks", []) if isinstance(row, dict)]
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    document = SimpleDocTemplate(
        str(destination), pagesize=landscape(A4),
        rightMargin=12 * mm, leftMargin=12 * mm,
        topMargin=12 * mm, bottomMargin=12 * mm,
        title="IPVerity Proxy Quality Analytics", author="CypherX Samii",
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="AnalyticsSubtitle", parent=styles["Normal"], alignment=TA_CENTER,
                              textColor=colors.HexColor("#53657d"), fontSize=9, spaceAfter=7))
    styles.add(ParagraphStyle(name="AnalyticsSmall", parent=styles["Normal"], fontSize=7, leading=9))
    observed_dates = sorted({str(row.get("date")) for row in daily if row.get("date")})
    date_range = (f"{observed_dates[0]} to {observed_dates[-1]}" if observed_dates else "Unavailable")
    story = [
        Paragraph("IPVerity", styles["Title"]),
        Paragraph("IP INTELLIGENCE &amp; QUALITY ANALYSIS", styles["AnalyticsSubtitle"]),
        Paragraph("Proxy Quality &amp; Exit-IP Analytics", styles["Heading2"]),
        Paragraph(f"Period: {escape(str(period))}  |  Data dates: {escape(date_range)}  |  Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}", styles["Normal"]),
        Spacer(1, 4 * mm),
    ]
    summary_fields = [
        ("Total checks", "total"), ("Working", "working"), ("Working ratio", "working_percent"),
        ("Failed", "failed"), ("Failed ratio", "failed_percent"), ("Unknown", "unknown"),
    ]
    summary_data = [[label for label, _ in summary_fields], [
        f"{totals.get(key, 0)}%" if key.endswith("_percent") else str(totals.get(key, 0))
        for _, key in summary_fields
    ]]
    summary_table = Table(summary_data, colWidths=[39 * mm] * len(summary_fields))
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#203653")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#edf3fa")),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#c5d1df")),
        ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#c5d1df")),
        ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    story.extend([summary_table, Spacer(1, 5 * mm)])

    if daily:
        story.append(Paragraph("Daily connectivity trend", styles["Heading2"]))
        chart = Drawing(245 * mm, 58 * mm)
        left, bottom, width, height = 18, 12, 220 * mm, 39 * mm
        chart.add(Line(left, bottom, left, bottom + height, strokeColor=colors.HexColor("#8091a5")))
        chart.add(Line(left, bottom, left + width, bottom, strokeColor=colors.HexColor("#8091a5")))
        chart.add(String(0, bottom + height + 2, "Working ratio (%)", fontSize=7, fillColor=colors.HexColor("#53657d")))
        points = daily[-30:]
        step = float(width) / max(1, len(points))
        previous = None
        for index, item in enumerate(points):
            try:
                value = max(0.0, min(100.0, float(item.get("working_percent", 0))))
            except (TypeError, ValueError):
                value = 0.0
            x = left + (index + 0.5) * step
            y = bottom + (value / 100.0) * height
            chart.add(Line(x, bottom, x, y, strokeColor=colors.HexColor("#c8d7e8"), strokeWidth=4))
            chart.add(Rect(x - 1.5, y - 1.5, 3, 3, fillColor=colors.HexColor("#2878d0"), strokeColor=colors.HexColor("#2878d0")))
            if previous is not None:
                chart.add(Line(previous[0], previous[1], x, y, strokeColor=colors.HexColor("#2878d0"), strokeWidth=1.5))
            label = str(item.get("date", ""))[-5:]
            if len(points) <= 14 or index % 2 == 0:
                chart.add(String(x - 8, 1, label, fontSize=6, fillColor=colors.HexColor("#53657d")))
            previous = (x, y)
        story.extend([chart, Spacer(1, 3 * mm)])

    risk_bands = [
        ("Clear", "risk_clear", "#2e8b57"),
        ("Low", "risk_low", "#6da56d"),
        ("Elevated", "risk_elevated", "#e0a12b"),
        ("High", "risk_high", "#c94c4c"),
        ("Unrated", "risk_unrated", "#8794a5"),
    ]
    if any(totals.get(key) for _, key, _ in risk_bands):
        story.append(Paragraph("Exit-IP risk distribution", styles["Heading2"]))
        risk_chart = Drawing(245 * mm, 38 * mm)
        max_count = max(1, *(int(totals.get(key, 0) or 0) for _, key, _ in risk_bands))
        bar_width = 27 * mm
        gap = 18 * mm
        for index, (label, key, color_hex) in enumerate(risk_bands):
            count = max(0, int(totals.get(key, 0) or 0))
            x = 12 + index * (bar_width + gap)
            bar_height = 20 * mm * count / max_count
            risk_chart.add(Rect(x, 8, bar_width, bar_height,
                               fillColor=colors.HexColor(color_hex),
                               strokeColor=colors.HexColor(color_hex)))
            risk_chart.add(String(x, 2, label, fontSize=7, fillColor=colors.HexColor("#53657d")))
            try:
                percent = float(totals.get(f"{key}_percent", 0) or 0)
            except (TypeError, ValueError):
                percent = 0.0
            percent = max(0.0, min(100.0, percent))
            risk_chart.add(String(x, 10 + bar_height, f"{count} ({percent:.1f}%)", fontSize=7,
                                  fillColor=colors.HexColor("#203653")))
        story.extend([risk_chart, Paragraph(
            "Distribution counts represent enriched exit-IP risk signals; Unrated means no usable risk classification was available.",
            styles["AnalyticsSmall"]), Spacer(1, 3 * mm)])

    def add_table(title: str, headers: list[str], rows: list[list[str]], widths: list[float]) -> None:
        story.append(Paragraph(escape(title), styles["Heading2"]))
        data = [[Paragraph(f"<b>{escape(header)}</b>", styles["AnalyticsSmall"]) for header in headers]]
        data.extend([[Paragraph(escape(value), styles["AnalyticsSmall"]) for value in row] for row in rows])
        table = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#203653")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(table)
        story.append(Spacer(1, 4 * mm))

    daily_rows = [[
        str(row.get("date", "—")), str(row.get("total", 0)), str(row.get("working", 0)),
        str(row.get("failed", 0)), str(row.get("unknown", 0)),
        f"{float(row.get('working_percent', 0) or 0):.1f}%",
        f"{float(row.get('failed_percent', 0) or 0):.1f}%",
        f"{float(row.get('unknown_percent', 0) or 0):.1f}%",
        f"{float(row.get('risk_clear_percent', 0) or 0):.1f}%",
        f"{float(row.get('risk_low_percent', 0) or 0):.1f}%",
        f"{float(row.get('risk_elevated_percent', 0) or 0):.1f}%",
        f"{float(row.get('risk_high_percent', 0) or 0):.1f}%",
        f"{float(row.get('risk_unrated_percent', 0) or 0):.1f}%",
    ] for row in daily]
    if daily_rows:
        add_table("Daily connectivity &amp; exit-IP risk breakdown",
                  ["Date", "Total", "Working", "Failed", "Unknown", "Work %", "Fail %", "Unknown %", "Clear %", "Low %", "Elevated %", "High %", "Unrated %"],
                  daily_rows, [22 * mm, 13 * mm, 15 * mm, 13 * mm, 15 * mm, 15 * mm, 15 * mm, 17 * mm, 15 * mm, 13 * mm, 18 * mm, 15 * mm, 17 * mm])
    network_rows = [[
        str(row.get("country") or "Unknown"), str(row.get("asn") or "Unknown"),
        str(row.get("network") or "Unknown"), str(row.get("total", 0)),
        str(row.get("working", 0)), str(row.get("failed", 0)),
        f"{float(row.get('working_percent', 0) or 0):.1f}%",
        f"{float(row.get('failed_percent', 0) or 0):.1f}%",
        "Small sample (<5)" if int(row.get("total", 0) or 0) < 5 else "5+ checks",
        str(row.get("risk_high", 0)),
    ] for row in networks[:100]]
    if network_rows:
        qualified = [row for row in networks if int(row.get("total", 0) or 0) >= 5]
        if qualified:
            best = max(qualified, key=lambda row: (
                float(row.get("working_percent", 0) or 0), int(row.get("total", 0) or 0)
            ))
            story.append(Paragraph(
                f"Best observed group (5+ checks): {escape(str(best.get('network') or 'Unknown'))} / "
                f"{escape(str(best.get('asn') or 'Unknown'))} / {escape(str(best.get('country') or 'Unknown'))} — "
                f"{float(best.get('working_percent', 0) or 0):.1f}% working across {int(best.get('total', 0) or 0)} checks.",
                styles["AnalyticsSmall"],
            ))
        add_table("Exit IP country, ASN &amp; network summary",
                  ["Country", "ASN", "Network / ISP", "Total", "Working", "Failed", "Working %", "Failed %", "Sample note", "High risk"],
                  network_rows, [20 * mm, 23 * mm, 55 * mm, 13 * mm, 15 * mm, 13 * mm, 19 * mm, 19 * mm, 34 * mm, 18 * mm])
    if not daily_rows and not network_rows:
        story.append(Paragraph("No proxy analytics are available for this period.", styles["Normal"]))
    story.append(Spacer(1, 2 * mm))
    story.append(Paragraph(
        "Connectivity ratios measure successful connection checks. Risk bands describe available enriched exit-IP signals only; "
        "they are heuristic indicators, not a verified threat verdict or a guarantee that a proxy is safe. "
        "Country, ASN and network values refer to enriched exit IPs, not necessarily the proxy source location.",
        styles["AnalyticsSmall"],
    ))
    class UncompressedCanvas(Canvas):
        """Keep report text extractable for accessibility and automated verification."""
        def __init__(self, *args, **kwargs):
            kwargs["pageCompression"] = 0
            super().__init__(*args, **kwargs)

    document.build(story, canvasmaker=UncompressedCanvas)
    return len(daily) + len(networks)

def export_proxy_batch_summary_csv(results: list[dict[str, Any] | None], path: str | Path) -> int:
    """Export a compact batch analytics report with summary and breakdown rows."""
    from ipverity.services.proxy_checker import summarize_proxy_results

    summary = summarize_proxy_results(results)
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    metrics = (
        ("total", "Total"), ("completed", "Completed"), ("pending", "Pending"),
        ("working", "Working"), ("failed", "Failed"),
        ("success_rate_percent", "Success rate (%)"),
        ("average_latency_ms", "Average working latency (ms)"),
        ("fastest_latency_ms", "Fastest working latency (ms)"),
        ("slowest_latency_ms", "Slowest working latency (ms)"),
        ("p95_latency_ms", "95th percentile working latency (ms)"),
    )
    rows.extend({"section": "summary", "metric": label, "value": summary[key]}
                for key, label in metrics)
    protocol_stats: dict[str, dict[str, Any]] = {}
    for item in results:
        if not isinstance(item, dict):
            continue
        protocol = str(item.get("protocol") or "unknown")
        stats = protocol_stats.setdefault(protocol, {"total": 0, "working": 0, "failed": 0, "latencies": []})
        stats["total"] += 1
        if item.get("status") == "working":
            stats["working"] += 1
            latency = item.get("latency_ms")
            if isinstance(latency, (int, float)) and not isinstance(latency, bool):
                stats["latencies"].append(latency)
        else:
            stats["failed"] += 1
    for protocol, stats in sorted(protocol_stats.items()):
        rows.extend([
            {"section": "protocol_detail", "metric": f"{protocol} total", "value": stats["total"]},
            {"section": "protocol_detail", "metric": f"{protocol} working", "value": stats["working"]},
            {"section": "protocol_detail", "metric": f"{protocol} failed", "value": stats["failed"]},
            {"section": "protocol_detail", "metric": f"{protocol} success rate (%)", "value": round(stats["working"] * 100 / stats["total"], 2) if stats["total"] else 0},
            {"section": "protocol_detail", "metric": f"{protocol} average latency (ms)", "value": round(sum(stats["latencies"]) / len(stats["latencies"]), 2) if stats["latencies"] else None},
            {"section": "protocol_detail", "metric": f"{protocol} fastest latency (ms)", "value": min(stats["latencies"]) if stats["latencies"] else None},
            {"section": "protocol_detail", "metric": f"{protocol} slowest latency (ms)", "value": max(stats["latencies"]) if stats["latencies"] else None},
            {"section": "protocol_detail", "metric": f"{protocol} median latency (ms)", "value": __import__("statistics").median(stats["latencies"]) if stats["latencies"] else None},
            {"section": "protocol_detail", "metric": f"{protocol} 95th percentile latency (ms)", "value": sorted(stats["latencies"])[max(0, __import__("math").ceil(len(stats["latencies"]) * 0.95) - 1)] if stats["latencies"] else None},
        ])
    rows.extend({"section": "failure", "metric": key, "value": value}
                for key, value in sorted(summary["failure_counts"].items()))
    protocol_failures: dict[str, dict[str, int]] = {}
    for item in results:
        if not isinstance(item, dict) or item.get("status") == "working":
            continue
        protocol = str(item.get("protocol") or "unknown")
        category = str(item.get("failure_category") or item.get("error_code") or "unknown")
        by_category = protocol_failures.setdefault(protocol, {})
        by_category[category] = by_category.get(category, 0) + 1
    for protocol, categories in sorted(protocol_failures.items()):
        for category, count in sorted(categories.items()):
            rows.append({"section": "protocol_failure", "metric": f"{protocol} failure: {category}", "value": count})
    with destination.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=("section", "metric", "value"))
        writer.writeheader()
        writer.writerows(_csv_safe_row(row) for row in rows)
    return len(rows)
