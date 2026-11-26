"""Credential-safe CSV and PDF exports for proxy assessment results."""
from __future__ import annotations

import csv
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPORT_FIELDS = (
    ("proxy", "Proxy"),
    ("protocol", "Protocol"),
    ("status", "Status"),
    ("exit_ip", "Exit IP"),
    ("country", "Country"),
    ("region", "Region"),
    ("city", "City"),
    ("isp", "ISP"),
    ("organization", "Organization"),
    ("asn", "ASN"),
    ("latency_ms", "Latency (ms)"),
    ("risk_score", "Risk score"),
    ("risk_level", "Risk level"),
    ("error_code", "Error"),
    ("source", "Enrichment source"),
    ("checked_at", "Checked at"),
)
REPORT_HEADERS = [label for _, label in REPORT_FIELDS]


def _safe_rows(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Copy only approved report fields; never export credentials or raw URLs."""
    safe = []
    for item in results:
        if not isinstance(item, dict):
            continue
        safe.append({key: item.get(key) for key, _ in REPORT_FIELDS})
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
        writer.writerows(rows)
    return len(rows)


def export_pdf(results: list[dict[str, Any]], path: str | Path) -> int:
    """Write a concise branded PDF report using ReportLab Platypus."""
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.pagesizes import landscape, A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether,
    )
    from xml.sax.saxutils import escape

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
    story = [
        Paragraph("IPVerity", styles["Title"]),
        Paragraph("IP INTELLIGENCE & QUALITY ANALYSIS", styles["ReportSubtitle"]),
        Paragraph("Proxy Assessment Report", styles["Heading2"]),
        Paragraph(f"Generated: {generated}", styles["Normal"]),
        Spacer(1, 5 * mm),
    ]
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
    story.extend([summary_table, Spacer(1, 6 * mm), Paragraph("Detailed results", styles["Heading2"])])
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
