"""IPVerity desktop application."""

from __future__ import annotations

import asyncio
import base64
import csv
import html
import ipaddress
import logging
import logging.handlers
import math
import os
import re
import sqlite3
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, as_completed, wait
import sys
import threading
import time
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.parse import urlparse
from typing import Any

from PySide6.QtCore import QDate, QObject, QThread, Signal, QPoint, QRectF, Qt, QTimer, QUrl, QPropertyAnimation, QEasingCurve, qInstallMessageHandler, Slot
from PySide6.QtGui import QColor, QIcon, QPainter, QPen, QPixmap, QBrush, QLinearGradient, QPainterPath, QRadialGradient, QDesktopServices, QImage
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDateEdit, QDialog, QFileDialog, QFormLayout, QFrame, QGridLayout, QHBoxLayout, QHeaderView,
    QLabel, QLineEdit, QMainWindow, QMessageBox, QPushButton, QSpinBox, QSystemTrayIcon,
    QProgressBar, QTabWidget, QTableWidget, QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget, QScrollArea, QGroupBox, QDoubleSpinBox, QMenu, QToolButton, QGraphicsDropShadowEffect,
)

from ipverity.services.ip_lookup import IPLookupError, lookup_ip
from ipverity.services.multi_source_lookup import lookup_ip_multi_source
from ipverity.services.reporting import (
    export_csv as write_proxy_csv, export_pdf as write_proxy_pdf,
    export_ip_lookup_csv, export_ip_lookup_pdf, export_ip_lookup_history_csv, export_ip_lookup_history_pdf,
    export_proxy_quality_analytics_csv, export_proxy_quality_analytics_pdf,
    export_dashboard_investigation_csv, export_dashboard_investigation_pdf,
    atomic_pdf_path, pdf_compatible_text,
)
from ipverity.services.proxy_checker import BatchCheckCancelled, check_proxy_batch, rank_proxy_results, working_proxy_results, quality_proxy_results, failed_proxy_results, summarize_proxy_results, summarize_proxy_failures, proxy_failure_reason_counts, normalize_proxy_failure_reason, proxy_risk_matches_filter
from ipverity.services.proxy_tuning import recommend_proxy_settings
from ipverity.services.proxy_intelligence import enrich_proxy_results
from ipverity.services.proxy_parser import filter_proxy_endpoints, parse_proxy, parse_proxy_batch_detailed, proxy_ip_version_from_display, proxy_ip_version_matches_filter
from ipverity.services.risk_score import ABUSE_CATEGORIES, calculate_risk
from ipverity.preferences import DEFAULT_PREFERENCES, load_preferences, save_preferences
from ipverity.build_config import APP_VERSION, APP_UPDATE_REVISION, DEFAULT_PRIVATE_SERVICE_URL
from ipverity.services.license_identity import device_fingerprint
from ipverity.services.credentials import (
    CredentialStoreError, delete_abuseipdb_key, get_abuseipdb_key, save_abuseipdb_key,
    delete_ipqualityscore_key, get_ipqualityscore_key, save_ipqualityscore_key,
    delete_ffraud_key, get_ffraud_key, save_ffraud_key,
    delete_proxycheck_key, get_proxycheck_key, save_proxycheck_key,
    save_private_device_token, get_private_device_token, delete_private_device_token,
    save_provider_key, get_provider_key, delete_provider_key,
)
from ipverity.services.ffraud import (
    lookup_ip as lookup_ffraud_ip, verify_api_key as verify_ffraud_api_key,
    validate_email_address, check_email_domain,
)
from ipverity.services.news_feed import fetch_security_news
from ipverity.services.support_assistant import (
    answer_support_question, requires_human_support, detect_support_language,
    is_technical_problem_report, customer_says_issue_resolved,
    technical_diagnostic_prompt, technical_escalation_message, get_verified_troubleshooting,
    human_contact_message,
)
from ipverity.services.support_history import (
    recent_support_messages, save_support_message, get_support_customer, save_support_customer,
    create_local_support_ticket, get_or_create_local_support_ticket, close_local_support_ticket, get_local_support_ticket, list_local_support_tickets,
    queue_support_email_delivery, pending_support_email_deliveries, mark_support_email_delivery,
)
from ipverity.services.private_service import (
    send_support_email as deliver_support_email,
    lookup_central_ffraud, fetch_central_security_news, chat_with_support_assistant,
    ask_news_assistant, fetch_cloudflare_usage, submit_contact_message, register_support_ticket,
    activate_license as activate_private_license,
    fetch_license_status as fetch_private_license_status,
    deactivate_license as deactivate_private_license,
    check_for_update as check_private_update,
    fetch_update_history,
    download_update_installer,
)
from ipverity.services.proxycheck import lookup_ip as lookup_proxycheck_ip, verify_api_key as verify_proxycheck_api_key
from ipverity.services.optional_providers import PROVIDERS as OPTIONAL_PROVIDER_CATALOG, test_provider_key, test_custom_provider_key
from ipverity.provider_settings import PROVIDER_ORDER, PROVIDER_SETTINGS
from ipverity.services.ipqualityscore import lookup_ipqualityscore
from ipverity.services.abuseipdb import lookup_abuseipdb
from ipverity.services.public_reputation import lookup_public_reputation
from ipverity.services.vpn_sources import lookup_vpn_proxy_evidence_batch
from ipverity.services.iplogs import lookup_iplogs
from ipverity.storage import (
    clear_history, delete_lookup_history_record, dashboard_snapshot, get_investigation_case, proxy_quality_analytics,
    all_lookup_history, all_proxy_history, recent_lookups, recent_proxy_checks, search_lookup_history, search_proxy_history,
    save_investigation_case, save_lookup, save_proxy_checks,
)
from ipverity.services.plan_limits import count_proxy_batch_entries, has_supported_api_key, proxy_batch_limit
from ipverity.world_countries import COUNTRY_DATA


class _WorkerExecutionGuard(QObject):
    """Contain unexpected worker exceptions and always release the owning thread."""

    def __init__(self, worker: QObject, thread: QThread) -> None:
        super().__init__()
        self.worker = worker
        self.thread = thread

    @Slot()
    def run(self) -> None:
        try:
            run_method = getattr(self.worker, "run", None)
            if not callable(run_method):
                raise RuntimeError("Background worker does not provide a callable run()")
            run_method()
        except BaseException as exc:
            logging.getLogger("ipverity.worker").exception(
                "Unhandled background worker exception in %s",
                type(self.worker).__name__,
            )
            failed = getattr(self.worker, "failed", None)
            if failed is not None:
                try:
                    failed.emit(str(exc)[:240])
                except RuntimeError:
                    logging.getLogger("ipverity.worker").exception(
                        "Could not deliver background worker failure signal"
                    )
        finally:
            # quit() is thread-safe and prevents a broken worker from leaving
            # an idle event loop alive indefinitely during application shutdown.
            self.thread.quit()


class _DashboardRefreshWorker(QThread):
    """Read dashboard data away from the Qt UI thread."""

    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, period: str, parent=None) -> None:
        super().__init__(parent)
        self.period = period

    def run(self) -> None:
        try:
            snapshot = dashboard_snapshot(period=self.period)
            # The dashboard investigation selector and trend summaries must cover
            # the full selected period, not silently stop at the newest 500 lookups.
            start_date = None
            if self.period in {"7d", "30d"}:
                days = 7 if self.period == "7d" else 30
                start_date = (
                    datetime.now(timezone.utc) - timedelta(days=days)
                ).date().isoformat()
            lookup_rows = all_lookup_history(start_date=start_date)
            self.succeeded.emit(
                prepare_dashboard_refresh_payload(self.period, snapshot, lookup_rows)
            )
        except Exception as exc:
            self.failed.emit(str(exc)[:240])


class _DashboardInvestigationWorker(QThread):
    """Prepare one selected IP timeline away from the Qt UI thread."""

    succeeded = Signal(int, str, object, object)
    failed = Signal(int, str, str)

    def __init__(
        self,
        generation: int,
        ip: str,
        index: dict[str, list[tuple[datetime, dict[str, Any]]]],
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.generation = generation
        self.ip = ip
        self.index = index

    def run(self) -> None:
        try:
            investigation = summarize_dashboard_ip_investigation(
                [], self.ip, self.index, copy_records=False,
            )
            observations = self.index.get(self.ip, [])
            history_rows = build_dashboard_investigation_history_rows({
                self.ip: observations,
            }).get(self.ip, [])
            self.succeeded.emit(
                self.generation, self.ip, investigation, history_rows,
            )
        except Exception as exc:
            self.failed.emit(self.generation, self.ip, str(exc)[:240])


class _HistoryRefreshWorker(QThread):
    """Fetch lookup and proxy history away from the Qt UI thread."""

    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        generation: int,
        lookup_query: str,
        lookup_start_date: str | None,
        lookup_end_date: str | None,
        lookup_offset: int,
        lookup_page_size: int,
        proxy_query: str,
        proxy_start_date: str | None,
        proxy_end_date: str | None,
        proxy_offset: int,
        proxy_page_size: int,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.generation = generation
        self.lookup_query = lookup_query
        self.lookup_start_date = lookup_start_date
        self.lookup_end_date = lookup_end_date
        self.lookup_offset = lookup_offset
        self.lookup_page_size = lookup_page_size
        self.proxy_query = proxy_query
        self.proxy_start_date = proxy_start_date
        self.proxy_end_date = proxy_end_date
        self.proxy_offset = proxy_offset
        self.proxy_page_size = proxy_page_size

    def run(self) -> None:
        try:
            lookup_invalid = (
                self.lookup_start_date is not None
                and self.lookup_end_date is not None
                and self.lookup_start_date > self.lookup_end_date
            )
            if lookup_invalid:
                lookup_rows, lookup_total, lookup_has_next = [], 0, False
            else:
                rows, lookup_total = search_lookup_history(
                    query=self.lookup_query,
                    start_date=self.lookup_start_date,
                    end_date=self.lookup_end_date,
                    limit=self.lookup_page_size + 1,
                    offset=self.lookup_offset,
                )
                lookup_has_next = len(rows) > self.lookup_page_size
                lookup_rows = rows[:self.lookup_page_size]

            proxy_invalid = (
                self.proxy_start_date is not None
                and self.proxy_end_date is not None
                and self.proxy_start_date > self.proxy_end_date
            )
            if proxy_invalid:
                proxy_rows, proxy_total = [], 0
            else:
                proxy_rows, proxy_total = search_proxy_history(
                    query=self.proxy_query,
                    start_date=self.proxy_start_date,
                    end_date=self.proxy_end_date,
                    limit=self.proxy_page_size,
                    offset=self.proxy_offset,
                )
            trends = summarize_ip_risk_trends(recent_lookups(500))
            self.succeeded.emit({
                "generation": self.generation,
                "lookup_rows": lookup_rows,
                "lookup_total": lookup_total,
                "lookup_has_next": lookup_has_next,
                "lookup_invalid": lookup_invalid,
                "trends": trends,
                "proxy_rows": proxy_rows,
                "proxy_total": proxy_total,
                "proxy_invalid": proxy_invalid,
            })
        except Exception as exc:
            self.failed.emit(str(exc)[:240])


class _HistoryExportWorker(QThread):
    """Read and export complete history datasets without blocking the UI."""

    succeeded = Signal(str, int)
    empty = Signal(str)
    failed = Signal(str, str)

    def __init__(
        self, export_kind: str, query: str, start_date: str | None,
        end_date: str | None, path: str, parent=None,
    ) -> None:
        super().__init__(parent)
        self.export_kind = export_kind
        self.query = query
        self.start_date = start_date
        self.end_date = end_date
        self.path = path

    def run(self) -> None:
        try:
            if self.export_kind in {"lookup", "lookup_pdf"}:
                rows = all_lookup_history(
                    query=self.query, start_date=self.start_date,
                    end_date=self.end_date,
                )
                if not rows:
                    self.empty.emit(self.export_kind)
                    return
                if self.export_kind == "lookup_pdf":
                    count = export_ip_lookup_history_pdf(rows, self.path)
                else:
                    count = export_ip_lookup_history_csv(rows, self.path)
            elif self.export_kind == "proxy":
                rows = all_proxy_history(
                    query=self.query, start_date=self.start_date,
                    end_date=self.end_date,
                )
                if not rows:
                    self.empty.emit(self.export_kind)
                    return
                count = write_proxy_csv(rows, self.path)
            else:
                raise ValueError("Unsupported history export type.")
            self.succeeded.emit(self.export_kind, int(count))
        except Exception as exc:
            self.failed.emit(self.export_kind, str(exc)[:240])


def _write_custom_report_file(
    output_format: str,
    path: str,
    include_lookup: bool,
    include_proxy: bool,
    include_analytics: bool,
    include_email: bool,
    period: str,
    email_rows: list[dict[str, Any]],
) -> int:
    """Collect selected local report data and write the custom export off the UI thread."""
    sections: list[tuple[str, list[dict[str, Any]]]] = []
    if include_lookup:
        sections.append(("IP lookup history", all_lookup_history()))
    if include_proxy:
        sections.append(("Proxy checker history", all_proxy_history()))
    if include_analytics:
        analytics = proxy_quality_analytics(period=period)
        sections.append(("Proxy quality analytics", [
            {"section": "Totals", **analytics.get("totals", {})},
            *[{"section": "Daily", **row} for row in analytics.get("daily", [])],
            *[{"section": "Country", **row} for row in analytics.get("countries", [])],
            *[{"section": "ASN", **row} for row in analytics.get("asns", [])],
            *[{"section": "Network", **row} for row in analytics.get("networks", [])],
        ]))
    if include_email:
        sections.append(("Email validation results", email_rows))

    def cell(value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, (dict, list, tuple)):
            return str(value)
        return str(value)

    if output_format == "csv":
        written = 0
        with open(path, "w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.writer(handle)
            writer.writerow(["IPVerity Custom Report"])
            writer.writerow(["Generated UTC", datetime.now(timezone.utc).isoformat()])
            for name, rows in sections:
                writer.writerow([])
                writer.writerow([name])
                if not rows:
                    writer.writerow(["No saved records"])
                    continue
                keys = sorted({key for row in rows for key in row})
                writer.writerow(keys)
                for row in rows:
                    writer.writerow([cell(row.get(key)) for key in keys])
                    written += 1
        return written

    if output_format != "pdf":
        raise ValueError("Unsupported custom report format.")
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    styles = getSampleStyleSheet()
    story = [
        Paragraph("IPVerity — Custom Investigation Report", styles["Title"]),
        Paragraph("CypherX Samii · Generated " + datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), styles["Normal"]),
        Spacer(1, 7 * mm),
    ]
    total = 0
    for name, rows in sections:
        story.append(Paragraph(name, styles["Heading2"]))
        if not rows:
            story.append(Paragraph("No saved records in this section.", styles["BodyText"]))
            continue
        keys = sorted({key for row in rows for key in row})[:8]
        data = [[str(key).replace("_", " ").title() for key in keys]]
        for row in rows[:250]:
            data.append([cell(row.get(key))[:180] for key in keys])
        total += len(rows)
        table = Table(data, repeatRows=1, hAlign="LEFT")
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8edf4")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#172b4d")),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
            ("FONTSIZE", (0, 0), (-1, -1), 6.5),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
        ]))
        story.extend([table, Spacer(1, 5 * mm)])
        if len(rows) > 250:
            story.append(Paragraph(
                f"Showing first 250 of {len(rows)} records in this PDF section. Use CSV for the complete dataset.",
                styles["Italic"],
            ))
    SimpleDocTemplate(
        path, pagesize=landscape(A4), rightMargin=12 * mm, leftMargin=12 * mm,
        topMargin=14 * mm, bottomMargin=14 * mm,
    ).build(story)
    return total


class _ReportExportWorker(QThread):
    """Build report files away from the Qt UI thread using immutable input snapshots."""

    succeeded = Signal(str, int)
    failed = Signal(str, str)

    def __init__(self, export_kind: str, payload: Any, path: str, parent=None) -> None:
        super().__init__(parent)
        self.export_kind = export_kind
        self.payload = payload
        self.path = path

    def run(self) -> None:
        try:
            if self.export_kind == "investigation_pdf":
                case = (
                    get_investigation_case(str(self.payload["investigation"]["ip"]))
                    if self.payload.get("load_case") else self.payload.get("case")
                )
                count = export_dashboard_investigation_pdf(
                    self.payload["investigation"],
                    self.payload.get("comparison"),
                    self.path,
                    case,
                )
            elif self.export_kind == "analytics_pdf":
                period = str(self.payload["period"])
                report = proxy_quality_analytics(period=period)
                count = export_proxy_quality_analytics_pdf(report, self.path, period=period)
            elif self.export_kind == "lookup_pdf":
                count = export_ip_lookup_pdf(self.payload, self.path)
            elif self.export_kind == "proxy_pdf":
                count = write_proxy_pdf(self.payload, self.path)
            elif self.export_kind in {"proxy_csv", "auth_proxy_csv"}:
                count = write_proxy_csv(self.payload, self.path)
            elif self.export_kind == "email_csv":
                with open(self.path, "w", newline="", encoding="utf-8-sig") as handle:
                    writer = csv.writer(handle)
                    writer.writerow(["Email", "Domain", "Result", "Detail"])
                    for row in self.payload:
                        writer.writerow([
                            row.get("email", ""), row.get("domain", ""),
                            row.get("status", ""), row.get("detail", ""),
                        ])
                count = len(self.payload)
            elif self.export_kind == "lookup_csv":
                export_ip_lookup_csv(self.payload, self.path)
                count = 1
            elif self.export_kind == "failure_summary_csv":
                with open(self.path, "w", newline="", encoding="utf-8-sig") as handle:
                    writer = csv.DictWriter(
                        handle, fieldnames=("failure_reason", "count", "percentage")
                    )
                    writer.writeheader()
                    writer.writerows(self.payload)
                count = sum(int(row.get("count", 0)) for row in self.payload)
            elif self.export_kind == "proxy_txt":
                with open(self.path, "w", encoding="utf-8", newline="\n") as output:
                    output.write("\n".join(self.payload) + "\n")
                count = len(self.payload)
            elif self.export_kind == "investigation_csv":
                case = (
                    get_investigation_case(str(self.payload["investigation"]["ip"]))
                    if self.payload.get("load_case") else self.payload.get("case")
                )
                count = export_dashboard_investigation_csv(
                    self.payload["investigation"], self.payload.get("comparison"),
                    self.path, case,
                )
            elif self.export_kind == "analytics_csv":
                period = str(self.payload["period"])
                report = proxy_quality_analytics(period=period)
                count = export_proxy_quality_analytics_csv(report, self.path)
            elif self.export_kind in {"custom_pdf", "custom_csv"}:
                count = _write_custom_report_file(
                    "pdf" if self.export_kind == "custom_pdf" else "csv",
                    self.path,
                    bool(self.payload.get("include_lookup")),
                    bool(self.payload.get("include_proxy")),
                    bool(self.payload.get("include_analytics")),
                    bool(self.payload.get("include_email")),
                    str(self.payload.get("period") or "30d"),
                    list(self.payload.get("email_rows") or []),
                )
            elif self.export_kind == "guide_pdf":
                from reportlab.lib.pagesizes import A4
                from reportlab.lib.units import mm
                from reportlab.platypus import SimpleDocTemplate
                doc = SimpleDocTemplate(
                    self.path, pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm,
                    topMargin=18 * mm, bottomMargin=18 * mm,
                )
                with atomic_pdf_path(self.path) as temporary_pdf:
                    doc = SimpleDocTemplate(
                        str(temporary_pdf), pagesize=A4,
                        rightMargin=18 * mm, leftMargin=18 * mm,
                        topMargin=18 * mm, bottomMargin=18 * mm,
                        title="IPVerity Practical User Guide",
                        author="CypherX Samii",
                    )
                    doc.build(self.payload["story"])
                count = 1
            else:
                raise ValueError("Unsupported report export type.")
            self.succeeded.emit(self.export_kind, int(count or 1))
        except Exception as exc:
            self.failed.emit(self.export_kind, str(exc)[:240])
        finally:
            if self.export_kind == "guide_pdf":
                for image_path in self.payload.get("temporary_images", []):
                    try:
                        Path(image_path).unlink(missing_ok=True)
                    except OSError:
                        pass
                temporary_dir = self.payload.get("temporary_dir")
                if temporary_dir:
                    try:
                        Path(temporary_dir).rmdir()
                    except OSError:
                        pass


class _ClearHistoryWorker(QObject):
    """Delete saved lookup and proxy history without blocking the settings UI."""

    finished = Signal()
    failed = Signal(str)

    def run(self) -> None:
        try:
            clear_history()
            self.finished.emit()
        except Exception as exc:
            self.failed.emit(str(exc)[:240])


class _DeleteLookupHistoryWorker(QThread):
    """Delete one selected lookup record without blocking the Qt UI thread."""

    succeeded = Signal(int)
    failed = Signal(str)

    def __init__(self, history_id: int, parent=None) -> None:
        super().__init__(parent)
        self.history_id = history_id

    def run(self) -> None:
        try:
            if not delete_lookup_history_record(self.history_id):
                raise ValueError("The selected history record no longer exists.")
            self.succeeded.emit(self.history_id)
        except Exception as exc:
            self.failed.emit(str(exc)[:240])


class _InvestigationCaseWorker(QThread):
    """Load or save investigation case notes away from the Qt UI thread."""

    succeeded = Signal(str, str, object)
    failed = Signal(str, str, str)

    def __init__(
        self, operation: str, ip: str, status: str = "", notes: str = "", parent=None,
    ) -> None:
        super().__init__(parent)
        self.operation = operation
        self.ip = ip
        self.status = status
        self.notes = notes

    def run(self) -> None:
        try:
            if self.operation == "load":
                result = get_investigation_case(self.ip)
            elif self.operation == "save":
                result = save_investigation_case(self.ip, self.status, self.notes)
            else:
                raise ValueError("Unsupported investigation case operation.")
            self.succeeded.emit(self.operation, self.ip, result)
        except Exception as exc:
            self.failed.emit(self.operation, self.ip, str(exc)[:240])


class _LookupHistorySaveWorker(QThread):
    """Persist one completed IP intelligence result without blocking the Qt UI."""

    succeeded = Signal(str)
    failed = Signal(str, str)

    def __init__(self, result: dict[str, Any], parent=None) -> None:
        super().__init__(parent)
        self.result = dict(result)

    def run(self) -> None:
        try:
            save_lookup(self.result)
            self.succeeded.emit(str(self.result.get("ip") or ""))
        except Exception as exc:
            self.failed.emit(str(self.result.get("ip") or ""), str(exc)[:240])


class _ProxyHistorySaveWorker(QThread):
    """Sanitize and persist completed proxy batches without blocking the UI."""

    succeeded = Signal(int)
    failed = Signal(str)

    def __init__(self, results: list[dict[str, Any]], parent=None) -> None:
        super().__init__(parent)
        self.results = results

    def run(self) -> None:
        try:
            self.succeeded.emit(int(save_proxy_checks(self.results)))
        except Exception as exc:
            self.failed.emit(str(exc)[:240])


class _ProxyAnalyticsWorker(QThread):
    """Read proxy analytics away from the Qt UI thread."""

    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, quality_period: str, network_period: str, parent=None) -> None:
        super().__init__(parent)
        self.quality_period = quality_period
        self.network_period = network_period

    def run(self) -> None:
        try:
            self.succeeded.emit((
                proxy_quality_analytics(period=self.quality_period),
                proxy_quality_analytics(period=self.network_period),
            ))
        except Exception as exc:
            self.failed.emit(str(exc)[:240])


class _SupportChatWorker(QThread):
    """Run the online AI request away from the Qt UI thread."""

    succeeded = Signal(dict)
    failed = Signal(str)

    def __init__(self, messages: list[dict], device_token: str, parent=None) -> None:
        super().__init__(parent)
        self.messages = messages
        self.device_token = device_token

    def run(self) -> None:
        try:
            self.succeeded.emit(chat_with_support_assistant(self.messages, device_token=self.device_token))
        except Exception as exc:
            self.failed.emit(str(exc))



class _SupportTicketRegisterWorker(QThread):
    """Register ticket metadata in the private owner dashboard off the UI thread."""
    succeeded = Signal(dict)
    failed = Signal(str)

    def __init__(self, ticket: dict[str, str], device_token: str, parent=None) -> None:
        super().__init__(parent)
        self.ticket = dict(ticket)
        self.device_token = device_token

    def run(self) -> None:
        try:
            self.succeeded.emit(register_support_ticket(self.ticket, device_token=self.device_token))
        except Exception as exc:
            self.failed.emit(str(exc)[:240])


class _ContactFormWorker(QThread):
    """Deliver an in-app contact form submission away from the Qt UI thread."""
    succeeded = Signal(dict)
    failed = Signal(str)

    def __init__(self, payload: dict[str, str], parent=None) -> None:
        super().__init__(parent)
        self.payload = dict(payload)

    def run(self) -> None:
        try:
            self.succeeded.emit(submit_contact_message(self.payload))
        except Exception as exc:
            self.failed.emit(str(exc)[:240])


class _CloudflareUsageWorker(QThread):
    """Fetch Cloudflare D1 storage and analytics without blocking the UI."""

    succeeded = Signal(dict)
    failed = Signal(str)

    def __init__(self, device_token: str, parent=None) -> None:
        super().__init__(parent)
        self.device_token = device_token

    def run(self) -> None:
        try:
            self.succeeded.emit(fetch_cloudflare_usage(device_token=self.device_token))
        except Exception as exc:
            self.failed.emit(str(exc)[:240])


class _ActivationWorker(QThread):
    """Validate and bind an activation key without blocking the Qt UI thread."""

    succeeded = Signal(dict)
    failed = Signal(str)

    def __init__(self, activation_key: str, parent=None) -> None:
        super().__init__(parent)
        self.activation_key = activation_key

    def run(self) -> None:
        try:
            fingerprint = device_fingerprint()
            result = activate_private_license(
                self.activation_key,
                fingerprint,
                device_label="IPVerity Windows Desktop",
            )
            token = result.get("device_token")
            license_info = result.get("license")
            if not isinstance(token, str) or not token.strip():
                raise ValueError("Activation service returned an invalid device token.")
            if not isinstance(license_info, dict):
                raise ValueError("Activation service returned invalid license details.")
            save_private_device_token(token)
            self.succeeded.emit(license_info)
        except Exception as exc:
            self.failed.emit(str(exc)[:200])


class _DeactivationWorker(QThread):
    """Disconnect this device and clear its local token off the UI thread."""

    succeeded = Signal()
    failed = Signal(str)

    def run(self) -> None:
        try:
            token = get_private_device_token()
            if token:
                try:
                    deactivate_private_license(device_token=token)
                except Exception:
                    # Expired licenses cannot authenticate; their expiry already
                    # blocks server access, so local disconnection may proceed.
                    pass
            delete_private_device_token()
            self.succeeded.emit()
        except Exception as exc:
            self.failed.emit(str(exc)[:200])


class _LicenseStatusWorker(QThread):
    """Verify the current PC license away from the Qt UI thread."""

    succeeded = Signal(dict)
    failed = Signal(str)

    def __init__(self, device_token: str, parent=None) -> None:
        super().__init__(parent)
        self.device_token = device_token

    def run(self) -> None:
        try:
            self.succeeded.emit(fetch_private_license_status(device_token=self.device_token))
        except Exception as exc:
            self.failed.emit(str(exc)[:240])


class _UpdateCheckWorker(QThread):
    """Check the private update channel without blocking the desktop UI."""

    succeeded = Signal(dict)
    failed = Signal(str)

    def __init__(self, device_token: str, parent=None) -> None:
        super().__init__(parent)
        self.device_token = device_token

    def run(self) -> None:
        try:
            self.succeeded.emit(check_private_update(device_token=self.device_token, current_version=APP_VERSION, current_revision=APP_UPDATE_REVISION))
        except Exception as exc:
            self.failed.emit(str(exc)[:240])


class _UpdateHistoryWorker(QThread):
    """Fetch authenticated release history away from the UI thread."""

    succeeded = Signal(list)
    failed = Signal(str)

    def __init__(self, device_token: str, parent=None) -> None:
        super().__init__(parent)
        self.device_token = device_token

    def run(self) -> None:
        try:
            self.succeeded.emit(fetch_update_history(device_token=self.device_token))
        except Exception as exc:
            self.failed.emit(str(exc)[:240])


class _UpdateDownloadWorker(QThread):
    """Download and checksum-verify the private Windows installer."""

    succeeded = Signal(str)
    failed = Signal(str)

    def __init__(self, device_token: str, version: str, checksum: str, parent=None) -> None:
        super().__init__(parent)
        self.device_token = device_token
        self.version = version
        self.checksum = checksum

    def run(self) -> None:
        try:
            self.succeeded.emit(download_update_installer(
                device_token=self.device_token, version=self.version, expected_sha256=self.checksum
            ))
        except Exception as exc:
            self.failed.emit(str(exc)[:240])


class _NewsChatWorker(QThread):
    """Run an article-specific AI question away from the Qt UI thread."""

    succeeded = Signal(dict)
    failed = Signal(str)

    def __init__(self, article: dict, messages: list[dict], device_token: str, parent=None) -> None:
        super().__init__(parent)
        self.article = dict(article)
        self.messages = list(messages)
        self.device_token = device_token

    def run(self) -> None:
        try:
            self.succeeded.emit(
                ask_news_assistant(self.article, self.messages, device_token=self.device_token)
            )
        except Exception as exc:
            self.failed.emit(str(exc)[:240])


class NewsArticleDialog(QDialog):
    """Full-page in-app news report with a fixed back control and contextual AI."""

    def __init__(self, article: dict, device_token: str, parent=None) -> None:
        super().__init__(parent)
        self.article = dict(article)
        self.device_token = device_token
        self.messages: list[dict[str, str]] = []
        self._chat_worker: _NewsChatWorker | None = None
        self.setWindowTitle("IPVerity News Report")
        self.setWindowIcon(parent.windowIcon() if parent is not None else QIcon())
        screen = QApplication.primaryScreen()
        if screen is not None:
            area = screen.availableGeometry()
            self.resize(int(area.width() * 0.90), int(area.height() * 0.90))
        else:
            self.resize(1180, 820)
        self.setMinimumSize(760, 600)

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 14, 18, 16)
        root.setSpacing(10)

        # Fixed header remains visible while the report itself scrolls.
        header = QHBoxLayout()
        self.back_button = QPushButton("←")
        self.back_button.setAccessibleName("Back to Security News")
        self.back_button.setToolTip("Back to Security News")
        self.back_button.setFixedSize(42, 38)
        self.back_button.setStyleSheet("font-size:22px; font-weight:700;")
        self.back_button.clicked.connect(self.reject)
        header.addWidget(self.back_button)
        page_label = QLabel("SECURITY NEWS  /  FULL REPORT")
        page_label.setObjectName("tagline")
        header.addWidget(page_label)
        header.addStretch()
        root.addLayout(header)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        body = QWidget()
        body_layout = QVBoxLayout(body)
        body_layout.setContentsMargins(8, 8, 8, 12)
        body_layout.setSpacing(14)

        heading = QLabel(str(self.article.get("title", "News article"))[:220])
        heading.setObjectName("pageTitle")
        heading.setWordWrap(True)
        body_layout.addWidget(heading)

        metadata = QLabel(
            str(self.article.get("source", "News feed"))[:100]
            + "  ·  " + str(self.article.get("published", "Date not provided"))[:32]
        )
        metadata.setObjectName("muted")
        body_layout.addWidget(metadata)

        image_data = str(self.article.get("image_data", "")).strip()
        if image_data:
            try:
                original = QPixmap()
                if original.loadFromData(base64.b64decode(image_data, validate=True)):
                    image_label = QLabel()
                    image_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
                    image_label.setMinimumHeight(220)
                    image_label.setMaximumHeight(390)
                    # Keep the publisher's original image pixels; the report scrolls if needed.
                    image_label.setPixmap(original.scaled(
                        1100, 390,
                        Qt.AspectRatioMode.KeepAspectRatio,
                        Qt.TransformationMode.SmoothTransformation,
                    ))
                    image_label.setToolTip("Original article image")
                    body_layout.addWidget(image_label)
            except (ValueError, TypeError):
                pass

        report_heading = QLabel("Full report")
        report_heading.setObjectName("sectionTitle")
        body_layout.addWidget(report_heading)
        self.report_text = QTextEdit()
        self.report_text.setReadOnly(True)
        self.report_text.setMinimumHeight(260)
        self.report_text.setPlainText(
            str(self.article.get("full_text") or self.article.get("content") or self.article.get("summary") or
                "The publisher feed did not provide the full article text. Use Original Site to read the complete publisher report.")
        )
        body_layout.addWidget(self.report_text)
        self.article_status_label = QLabel("Loading full publisher article text…")
        self.article_status_label.setObjectName("muted")
        self.article_status_label.setWordWrap(True)
        body_layout.addWidget(self.article_status_label)
        self._article_content_worker = None

        self.chat_history = QTextEdit()
        self.chat_history.setReadOnly(True)
        self.chat_history.setPlaceholderText("Your questions and AI explanations will appear here.")
        self.chat_history.hide()
        body_layout.addWidget(self.chat_history)

        composer = QHBoxLayout()
        self.question_input = QLineEdit()
        self.question_input.setPlaceholderText("Ask a question about this news…")
        self.question_input.returnPressed.connect(self._send_question)
        self.question_input.hide()
        composer.addWidget(self.question_input, 1)
        self.ask_button = QPushButton("Send")
        self.ask_button.clicked.connect(self._send_question)
        self.ask_button.hide()
        composer.addWidget(self.ask_button)
        body_layout.addLayout(composer)

        scroll.setWidget(body)
        root.addWidget(scroll, 1)

        actions = QHBoxLayout()
        self.official_button = QPushButton("Open Original Site")
        self.official_button.setMinimumHeight(44)
        self.official_button.setStyleSheet("font-weight:700;")
        self.official_button.clicked.connect(self._open_official_article)
        self.ask_ai_button = QPushButton("Ask AI")
        self.ask_ai_button.setMinimumHeight(44)
        self.ask_ai_button.clicked.connect(self._toggle_ai_panel)
        actions.addWidget(self.official_button, 4)
        actions.addWidget(self.ask_ai_button, 1)
        root.addLayout(actions)

    def start_article_fetch(self) -> None:
        url = str(self.article.get("url", "")).strip()
        if not url.startswith("https://"):
            self.article_status_label.setText("Publisher text unavailable. Use Open Original Site.")
            return
        owner = self.parent()
        worker = NewsArticleContentWorker(url, owner)
        self._article_content_worker = worker
        if owner is not None:
            active = getattr(owner, "_news_article_workers", [])
            active.append(worker)
            owner._news_article_workers = active
        worker.content_ready.connect(self._show_article_content)
        worker.content_failed.connect(self._show_article_content_error)
        worker.finished.connect(worker.deleteLater)
        if owner is not None:
            worker.finished.connect(lambda w=worker, o=owner: setattr(
                o, "_news_article_workers", [item for item in getattr(o, "_news_article_workers", []) if item is not w]
            ))
        worker.start()

    def _show_article_content(self, result: dict) -> None:
        status = str(result.get("status", "summary_only_unavailable"))
        text = str(result.get("text", "")).strip()
        if status == "full_article" and text:
            self.report_text.setPlainText(text)
            self.article_status_label.setText("Full publisher article text loaded.")
        else:
            self.article_status_label.setText(
                "The publisher did not provide readable full text (" + status.replace("_", " ") +
                "). The feed summary is shown below; use Open Original Site for the complete article."
            )

    def _show_article_content_error(self, message: str) -> None:
        self.article_status_label.setText(
            "Full publisher text could not be loaded. " + str(message)[:180] +
            " Use Open Original Site to read the complete article."
        )

    def _toggle_ai_panel(self) -> None:
        visible = not self.chat_history.isVisible()
        self.chat_history.setVisible(visible)
        self.question_input.setVisible(visible)
        self.ask_button.setVisible(visible)
        self.ask_ai_button.setText("Hide AI" if visible else "Ask AI")
        if visible:
            self.question_input.setFocus()

    def _open_official_article(self) -> None:
        url = str(self.article.get("url", "")).strip()
        parsed = urlparse(url)
        if parsed.scheme == "https" and parsed.netloc:
            QDesktopServices.openUrl(QUrl(url))
        else:
            QMessageBox.warning(self, "Invalid article link", "This news item does not contain a valid HTTPS publisher link.")

    def _append_chat(self, speaker: str, message: str) -> None:
        self.chat_history.append(
            "<b>" + html.escape(speaker) + ":</b> " + html.escape(str(message))
        )

    def _send_question(self) -> None:
        question = self.question_input.text().strip()
        if not question or self._chat_worker is not None:
            return
        if not self.device_token:
            self._append_chat("IPVerity AI", "Online News AI is unavailable because this PC is not enrolled in the IPVerity service.")
            return
        self.messages.append({"role": "user", "content": question[:1200]})
        self.messages = self.messages[-8:]
        self._append_chat("You", question)
        self.question_input.clear()
        self.ask_button.setEnabled(False)
        self.question_input.setEnabled(False)
        self._append_chat("IPVerity AI", "Thinking…")
        worker = _NewsChatWorker(self.article, self.messages, self.device_token, self)
        self._chat_worker = worker
        worker.succeeded.connect(self._receive_answer)
        worker.failed.connect(self._receive_error)
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(self._chat_finished)
        worker.start()

    def _receive_answer(self, result: dict) -> None:
        answer = str(result.get("answer", "")).strip()
        if answer:
            self.messages.append({"role": "assistant", "content": answer[:1200]})
            self.messages = self.messages[-8:]
            self._append_chat("IPVerity AI", answer)
            usage = result.get("usage") if isinstance(result.get("usage"), dict) else {}
            feature_usage = usage.get("features", {}).get("news", {}) if isinstance(usage.get("features"), dict) else {}
            if usage.get("warning") or feature_usage.get("warning"):
                used = usage.get("total_requests", "?")
                limit = usage.get("global_limit", "?")
                remaining = feature_usage.get("remaining", "?")
                self._append_chat(
                    "Usage notice",
                    f"Daily AI usage is nearing its limit: {used}/{limit} total requests used. "
                    f"News AI requests remaining today: {remaining}. Limits reset at 00:00 UTC."
                )

    def _receive_error(self, message: str) -> None:
        self._append_chat("IPVerity AI", "I could not answer right now: " + str(message)[:220])

    def _chat_finished(self) -> None:
        self._chat_worker = None
        self.ask_button.setEnabled(True)
        self.question_input.setEnabled(True)
        self.question_input.setFocus()


def support_reply_delay_ms(answer: str) -> int:
    """Return a natural, bounded presentation delay using five reply-length bands."""
    length = len(str(answer).strip())
    if length <= 50:
        return 5000
    if length <= 120:
        return 7000
    if length <= 250:
        return 8000
    if length <= 500:
        return 9000
    return 10000


class _DraggableAssistantButton(QPushButton):
    """Draggable floating support control with a clear headset symbol."""

    def __init__(self, parent: QWidget) -> None:
        super().__init__("", parent)
        self.setAccessibleName("Open IPVerity Support")
        self._drag_origin: QPoint | None = None
        self._press_position: QPoint | None = None
        self._dragged = False
        # A restrained blue halo makes the floating assistant discoverable
        # without changing its size or interfering with drag positioning.
        self._pulse_effect = QGraphicsDropShadowEffect(self)
        self._pulse_effect.setColor(QColor("#3976c8"))
        self._pulse_effect.setOffset(0, 0)
        self._pulse_effect.setBlurRadius(11)
        self.setGraphicsEffect(self._pulse_effect)
        self._pulse_animation = QPropertyAnimation(self._pulse_effect, b"blurRadius", self)
        self._pulse_animation.setDuration(1800)
        self._pulse_animation.setStartValue(10.0)
        self._pulse_animation.setEndValue(23.0)
        self._pulse_animation.setEasingCurve(QEasingCurve.Type.InOutSine)
        self._pulse_animation.setLoopCount(-1)
        self._pulse_animation.start()

    def paintEvent(self, event) -> None:
        """Draw a crisp support-headset mark instead of a generic question glyph."""
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        pen = QPen(QColor("#173b70"), 3.2)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        painter.setPen(pen)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        headset = QPainterPath()
        headset.moveTo(15, 30)
        headset.cubicTo(15, 18, 22, 11, 29, 11)
        headset.cubicTo(36, 11, 43, 18, 43, 30)
        painter.drawPath(headset)
        painter.drawRoundedRect(QRectF(12, 27, 8, 14), 3, 3)
        painter.drawRoundedRect(QRectF(38, 27, 8, 14), 3, 3)
        microphone = QPainterPath()
        microphone.moveTo(42, 41)
        microphone.cubicTo(40, 47, 34, 48, 29, 45)
        painter.drawPath(microphone)
        painter.drawLine(26, 43, 29, 45)
        painter.end()

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self._press_position = event.position().toPoint()
            self._drag_origin = self.pos()
            self._dragged = False
            self.setCursor(Qt.CursorShape.ClosedHandCursor)
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event) -> None:
        if self._drag_origin is not None and self._press_position is not None and event.buttons() & Qt.MouseButton.LeftButton:
            delta = event.position().toPoint() - self._press_position
            if delta.manhattanLength() >= QApplication.startDragDistance():
                self._dragged = True
            if self._dragged and self.parentWidget() is not None:
                bounds = self.parentWidget().rect()
                target = self._drag_origin + delta
                target.setX(max(0, min(target.x(), bounds.width() - self.width())))
                target.setY(max(0, min(target.y(), bounds.height() - self.height())))
                self.move(target)
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event) -> None:
        dragged = self._dragged
        self._drag_origin = None
        self._press_position = None
        self.setCursor(Qt.CursorShape.OpenHandCursor)
        if dragged:
            event.accept()
            return
        super().mouseReleaseEvent(event)


def _create_fallback_window_icon() -> QIcon:
    """Create the IPVerity white tile with a clean red map-location pin."""
    pixmap = QPixmap(128, 128)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#ffffff"))
    painter.drawRoundedRect(2, 2, 124, 124, 24, 24)

    pin = QPainterPath()
    pin.moveTo(64, 17)
    pin.cubicTo(39, 17, 24, 35, 24, 57)
    pin.cubicTo(24, 82, 64, 112, 64, 112)
    pin.cubicTo(64, 112, 104, 82, 104, 57)
    pin.cubicTo(104, 35, 89, 17, 64, 17)
    painter.setBrush(QColor("#dc2626"))
    painter.drawPath(pin)
    painter.setBrush(QColor("#ffffff"))
    painter.drawEllipse(49, 42, 30, 30)
    painter.end()
    return QIcon(pixmap)

def _create_window_icon() -> QIcon:
    """Always use the clean red location-pin mark in source and frozen builds."""
    return _create_fallback_window_icon()


def ip_quality_band(score: Any) -> tuple[str, str]:
    """Map a validated 0-100 risk score to the user-facing IP quality band and accent."""
    if not isinstance(score, int) or isinstance(score, bool) or not 0 <= score <= 100:
        return "Not scored", "#64748b"
    if score == 0:
        return "No indicators", "#64748b"
    if score <= 20:
        return "Good", "#16a34a"
    if score <= 50:
        return "Normal", "#d97706"
    return "Critical", "#dc2626"


def coordinate_map_url(latitude: Any, longitude: Any) -> str | None:
    """Return a safe map URL only for finite, in-range IP geolocation coordinates."""
    if (
        isinstance(latitude, bool) or not isinstance(latitude, (int, float))
        or not math.isfinite(latitude) or not -90 <= latitude <= 90
        or isinstance(longitude, bool) or not isinstance(longitude, (int, float))
        or not math.isfinite(longitude) or not -180 <= longitude <= 180
    ):
        return None
    return f"https://www.google.com/maps?q={latitude:.6f},{longitude:.6f}"


class _ClickableMapLabel(QLabel):
    """Clickable map preview that opens the exact marked coordinates."""

    def __init__(self, map_url: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._map_url = map_url
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def set_map_image(self, image: QImage) -> None:
        if image.isNull():
            self.setText("Map preview unavailable. Click here to open the location map.")
            return
        self.setPixmap(QPixmap.fromImage(image).scaled(
            self.width() or 760, self.height() or 340,
            Qt.AspectRatioMode.KeepAspectRatio,
            Qt.TransformationMode.SmoothTransformation,
        ))

    def mouseReleaseEvent(self, event: Any) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            QDesktopServices.openUrl(QUrl(self._map_url))
        super().mouseReleaseEvent(event)


class LocationMapWorker(QThread):
    """Load OpenStreetMap tiles and mark the IP's reported coordinates."""

    loaded = Signal(QImage)
    failed = Signal(str)

    def __init__(self, latitude: float, longitude: float, parent=None) -> None:
        super().__init__(parent)
        self.latitude = latitude
        self.longitude = longitude

    def run(self) -> None:
        try:
            zoom = 5
            world_tiles = 1 << zoom
            latitude = max(-85.05112878, min(85.05112878, self.latitude))
            longitude = max(-180.0, min(180.0, self.longitude))
            x_float = (longitude + 180.0) / 360.0 * world_tiles
            latitude_radians = math.radians(latitude)
            y_float = (
                1.0 - math.asinh(math.tan(latitude_radians)) / math.pi
            ) / 2.0 * world_tiles
            center_x, center_y = math.floor(x_float), math.floor(y_float)
            fraction_x, fraction_y = x_float - center_x, y_float - center_y
            canvas = QImage(768, 512, QImage.Format.Format_RGB32)
            canvas.fill(QColor("#e8eef3"))
            painter = QPainter(canvas)
            loaded_tiles = 0
            # Bound the total map-preview wait instead of allowing nine sequential
            # tile requests to each consume the full per-request timeout.
            tile_deadline = time.monotonic() + 8.0
            for dy in (-1, 0, 1):
                tile_y = center_y + dy
                if not 0 <= tile_y < world_tiles:
                    continue
                for dx in (-1, 0, 1):
                    tile_x = (center_x + dx) % world_tiles
                    if self.isInterruptionRequested():
                        painter.end()
                        return
                    remaining_seconds = tile_deadline - time.monotonic()
                    if remaining_seconds <= 0:
                        break
                    request = Request(
                        f"https://tile.openstreetmap.org/{zoom}/{tile_x}/{tile_y}.png",
                        headers={"User-Agent": "IPVerity/0.1.0 (IP geolocation map preview)"},
                    )
                    try:
                        with urlopen(request, timeout=min(2.0, remaining_seconds)) as response:
                            tile_data = response.read(2_000_001)
                        if len(tile_data) > 2_000_000:
                            continue
                        tile = QImage()
                        if tile.loadFromData(tile_data):
                            left = round(384 + (dx - fraction_x) * 256)
                            top = round(256 + (dy - fraction_y) * 256)
                            painter.drawImage(left, top, tile)
                            loaded_tiles += 1
                    except Exception:
                        # A single unavailable tile must not discard the other map tiles.
                        continue
            if loaded_tiles == 0:
                painter.end()
                self.failed.emit("No map tiles were available.")
                return
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.setPen(QPen(QColor("#ffffff"), 3))
            painter.setBrush(QColor("#dc2626"))
            painter.drawEllipse(374, 246, 20, 20)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor("#ffffff"))
            painter.drawEllipse(381, 253, 6, 6)
            painter.end()
            self.loaded.emit(canvas)
        except Exception:
            self.failed.emit("The map tiles could not be loaded.")


def _normalize_public_lookup_ip(value: str) -> str:
    """Validate and canonicalize a globally routable IPv4 or IPv6 address."""
    if not isinstance(value, str):
        raise ValueError("Enter a valid IPv4 or IPv6 address.")
    candidate = value.strip()
    if not candidate:
        raise ValueError("Enter an IP address first.")
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise ValueError("Enter a valid IPv4 or IPv6 address.") from exc
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise ValueError("Only public, globally routable unicast IP addresses can be analyzed.")
    return address.compressed


def filter_lookup_history(
    rows: list[dict[str, Any]],
    query: str = "",
    start_date: str | None = None,
    end_date: str | None = None,
) -> list[dict[str, Any]]:
    """Filter saved lookup records by searchable fields and inclusive ISO dates."""
    filtered = rows
    normalized_query = query.strip().casefold()
    if normalized_query:
        filtered = [
            result for result in filtered
            if normalized_query in " ".join(str(value) for value in (
                result.get("ip"), result.get("source"), result.get("isp"),
                result.get("organization"), result.get("country"), result.get("city"),
                result.get("risk_level"), (result.get("reputation") or {}).get("status"),
            )).casefold()
        ]
    if start_date is not None and end_date is not None:
        if start_date > end_date:
            return []
        filtered = [
            result for result in filtered
            if start_date <= str(result.get("checked_at") or "")[:10] <= end_date
        ]
    return filtered




def summarize_ip_risk_trends(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Compare earliest and latest valid risk scores per IP in the supplied history."""
    grouped: dict[str, list[tuple[str, int, str]]] = {}
    for item in rows:
        if not isinstance(item, dict):
            continue
        ip = item.get("ip")
        score = item.get("risk_score")
        checked_at = item.get("checked_at")
        if not isinstance(ip, str) or not ip.strip():
            continue
        if not isinstance(score, int) or isinstance(score, bool) or not 0 <= score <= 100 or item.get("risk_assessment_status") == "unrated":
            continue
        if not isinstance(checked_at, str) or not checked_at.strip():
            continue
        grouped.setdefault(ip.strip(), []).append(
            (checked_at, score, str(item.get("risk_level") or "Unclassified"))
        )

    trends: list[dict[str, Any]] = []
    for ip, samples in grouped.items():
        if len(samples) < 2:
            continue
        samples.sort(key=lambda sample: sample[0])
        first_at, first_score, _ = samples[0]
        latest_at, latest_score, latest_level = samples[-1]
        change = latest_score - first_score
        trends.append({
            "ip": ip,
            "samples": len(samples),
            "first_checked": first_at,
            "latest_checked": latest_at,
            "first_score": first_score,
            "latest_score": latest_score,
            "change": change,
            "direction": "Increased" if change > 0 else "Decreased" if change < 0 else "Unchanged",
            "latest_level": latest_level,
        })
    return sorted(trends, key=lambda item: (abs(item["change"]), item["latest_checked"]), reverse=True)


def summarize_dashboard_risk_changes(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Compare earliest and latest valid observations for each IP in saved history."""
    import ipaddress

    grouped: dict[str, list[tuple[datetime, int, str]]] = {}
    for item in rows:
        if not isinstance(item, dict):
            continue
        raw_ip = item.get("ip")
        score = item.get("risk_score")
        raw_time = item.get("checked_at")
        if not isinstance(raw_ip, str):
            continue
        try:
            address = str(ipaddress.ip_address(raw_ip.strip()))
        except ValueError:
            continue
        if not isinstance(score, int) or isinstance(score, bool) or not 0 <= score <= 100 or item.get("risk_assessment_status") == "unrated":
            continue
        if not isinstance(raw_time, str) or not raw_time.strip():
            continue
        try:
            checked = datetime.fromisoformat(raw_time.replace("Z", "+00:00"))
            if checked.tzinfo is None:
                checked = checked.replace(tzinfo=timezone.utc)
            checked = checked.astimezone(timezone.utc)
        except ValueError:
            continue
        grouped.setdefault(address, []).append(
            (checked, score, str(item.get("risk_level") or "Unclassified"))
        )

    changes: list[dict[str, Any]] = []
    counts = {"increased": 0, "decreased": 0, "unchanged": 0}
    for address, samples in grouped.items():
        if len(samples) < 2:
            continue
        samples.sort(key=lambda sample: sample[0])
        first_time, first_score, _ = samples[0]
        latest_time, latest_score, latest_level = samples[-1]
        delta = latest_score - first_score
        direction = "Increased" if delta > 0 else "Decreased" if delta < 0 else "Unchanged"
        counts[direction.casefold()] += 1
        changes.append({
            "ip": address,
            "first_checked": first_time.isoformat(timespec="seconds"),
            "latest_checked": latest_time.isoformat(timespec="seconds"),
            "first_score": first_score,
            "latest_score": latest_score,
            "change": delta,
            "direction": direction,
            "latest_level": latest_level,
            "samples": len(samples),
        })
    changes.sort(key=lambda item: (abs(item["change"]), item["latest_checked"]), reverse=True)
    return {
        "tracked_ips": len(changes),
        **counts,
        "events": changes[:100],
    }




def build_dashboard_investigation_history_rows(
    index: dict[str, list[tuple[datetime, dict[str, Any]]]],
) -> dict[str, list[list[Any]]]:
    """Prepare display-ready investigation timelines away from the Qt UI thread."""
    prepared: dict[str, list[list[Any]]] = {}
    for ip, observations in index.items():
        rows: list[list[Any]] = []
        for _timestamp, item in reversed(observations):
            reputation_item = item.get("reputation")
            reputation_item = reputation_item if isinstance(reputation_item, dict) else {}
            rep_status = str(reputation_item.get("status") or "Not checked").replace("_", " ").title()
            rep_score = reputation_item.get("abuse_confidence_score")
            if isinstance(rep_score, int) and not isinstance(rep_score, bool) and 0 <= rep_score <= 100:
                rep_status += f" · {rep_score}%"
            score = item.get("risk_score")
            score_text = f"{score}/100" if isinstance(score, int) and not isinstance(score, bool) and 0 <= score <= 100 else "Not scored"
            rows.append([
                item.get("checked_at"), score_text, item.get("risk_level") or "Unclassified",
                item.get("network_owner") or item.get("network_name") or item.get("isp") or "Not available",
                item.get("country") or "Not available", rep_status,
                f'{item.get("provider_count")} source(s)' if isinstance(item.get("provider_count"), int) and not isinstance(item.get("provider_count"), bool) else "Not recorded",
            ])
        prepared[ip] = rows
    return prepared


def _dashboard_dict_rows(value: object) -> list[dict[str, Any]]:
    """Reuse already validated dashboard row lists to avoid per-refresh copies."""
    if not isinstance(value, list):
        return []
    if all(isinstance(item, dict) for item in value):
        return value
    return [item for item in value if isinstance(item, dict)]


def prepare_dashboard_refresh_payload(
    period: str, snapshot: object, lookup_rows: object,
) -> tuple[str, dict[str, Any], list[dict[str, Any]]]:
    """Filter and summarize saved dashboard data before it reaches the Qt UI thread."""
    if not isinstance(snapshot, dict):
        raise ValueError("Dashboard storage returned an invalid summary.")
    rows = _dashboard_dict_rows(lookup_rows)
    if period in {"7d", "30d"}:
        cutoff = datetime.now(timezone.utc) - timedelta(days=7 if period == "7d" else 30)
        filtered_rows: list[dict[str, Any]] = []
        for lookup in rows:
            try:
                checked = datetime.fromisoformat(
                    str(lookup.get("checked_at", "")).replace("Z", "+00:00")
                )
                if checked.tzinfo is None:
                    checked = checked.replace(tzinfo=timezone.utc)
                if checked.astimezone(timezone.utc) >= cutoff:
                    filtered_rows.append(lookup)
            except (TypeError, ValueError, OverflowError):
                continue
        rows = filtered_rows

    prepared_snapshot = dict(snapshot)
    investigation_index = build_dashboard_investigation_index(rows)
    prepared_snapshot["_dashboard_investigation_index"] = investigation_index
    choices, choice_positions = build_dashboard_investigation_choices(investigation_index)
    prepared_snapshot["_dashboard_investigation_choices"] = choices
    prepared_snapshot["_dashboard_investigation_choice_positions"] = choice_positions
    # A compact revision lets the UI skip rebuilding unchanged Qt combo-box models.
    prepared_snapshot["_dashboard_investigation_choices_revision"] = hash(tuple(choices))
    prepared_snapshot["_dashboard_analytics"] = {
        "ip_risk": summarize_dashboard_ip_risk(rows),
        "network": summarize_dashboard_network_intelligence(rows),
        "security": summarize_dashboard_security_events(rows),
        "risk_changes": summarize_dashboard_risk_changes(rows),
    }
    prepared_snapshot["_dashboard_table_render_rows"] = build_dashboard_table_render_rows(
        prepared_snapshot, prepared_snapshot["_dashboard_analytics"],
    )
    return str(period), prepared_snapshot, rows


def build_dashboard_table_render_rows(
    snapshot: dict[str, Any], analytics: dict[str, Any],
) -> dict[str, list[list[Any]]]:
    """Format dashboard table cells in the refresh worker, not the Qt UI thread."""
    network = analytics.get("network") if isinstance(analytics.get("network"), dict) else {}
    security = analytics.get("security") if isinstance(analytics.get("security"), dict) else {}
    changes = analytics.get("risk_changes") if isinstance(analytics.get("risk_changes"), dict) else {}
    recent = snapshot.get("recent_activity")
    recent = [item for item in recent if isinstance(item, dict)] if isinstance(recent, list) else []

    def ranked_rows(key: str) -> list[list[Any]]:
        entries = network.get(key)
        if not isinstance(entries, list):
            return []
        return [[entry.get("name"), f'{entry.get("count", 0):,}'] for entry in entries if isinstance(entry, dict)]

    events = security.get("events")
    event_rows = []
    for event in events if isinstance(events, list) else []:
        if not isinstance(event, dict):
            continue
        score = event.get("risk_score")
        event_rows.append([
            event.get("checked_at"), event.get("ip"),
            f"{score}/100" if score is not None else "Not scored",
            event.get("risk_level"), event.get("network_signals"), event.get("reputation"),
        ])

    change_events = changes.get("events")
    change_rows = []
    for change in change_events if isinstance(change_events, list) else []:
        if not isinstance(change, dict):
            continue
        delta = change.get("change", 0)
        change_rows.append([
            change.get("ip"), f'{change.get("first_score")}/100',
            f'{change.get("latest_score")}/100',
            f'{delta:+d}' if isinstance(delta, int) and delta else "0",
            change.get("direction"), change.get("latest_level"),
            str(change.get("samples", 0)), change.get("latest_checked"),
        ])

    return {
        "countries": ranked_rows("countries"),
        "asns": ranked_rows("asns"),
        "network_owners": ranked_rows("network_owners"),
        "security_events": event_rows,
        "risk_changes": change_rows,
        "recent_activity": [[item.get("time"), item.get("type"), item.get("target"), item.get("status"), item.get("detail")] for item in recent],
    }


def build_dashboard_investigation_index(
    rows: list[dict[str, Any]],
) -> dict[str, list[tuple[datetime, dict[str, Any]]]]:
    """Normalize and chronologically index saved IP observations once per refresh."""
    import ipaddress

    indexed: dict[str, list[tuple[datetime, dict[str, Any]]]] = {}
    for item in rows:
        if not isinstance(item, dict) or not isinstance(item.get("ip"), str):
            continue
        try:
            address = str(ipaddress.ip_address(item["ip"].strip()))
        except ValueError:
            continue
        raw_time = item.get("checked_at")
        if not isinstance(raw_time, str) or not raw_time.strip():
            continue
        try:
            checked = datetime.fromisoformat(raw_time.replace("Z", "+00:00"))
            if checked.tzinfo is None:
                checked = checked.replace(tzinfo=timezone.utc)
            checked = checked.astimezone(timezone.utc)
        except (TypeError, ValueError, OverflowError):
            continue
        # Lookup rows are already isolated dictionaries produced by the background
        # refresh worker. The dashboard treats indexed observations as read-only,
        # so retain their references instead of allocating a second dictionary per
        # saved lookup.
        indexed.setdefault(address, []).append((checked, item))
    for observations in indexed.values():
        observations.sort(key=lambda entry: entry[0])
    return indexed


def build_dashboard_investigation_choices(
    index: dict[str, list[tuple[datetime, dict[str, Any]]]],
) -> tuple[list[str], dict[str, int]]:
    """Prepare the recent-first IP selector and constant-time selection positions."""
    ordered = sorted(
        index,
        key=lambda address: (
            index[address][-1][0]
            if index[address]
            else datetime.min.replace(tzinfo=timezone.utc)
        ),
        reverse=True,
    )
    return ordered, {address: position for position, address in enumerate(ordered)}


def summarize_dashboard_ip_comparison(
    rows: list[dict[str, Any]], first_ip: str, second_ip: str,
    index: dict[str, list[tuple[datetime, dict[str, Any]]]] | None = None,
) -> dict[str, Any]:
    """Compare the latest valid saved observations for two distinct IP addresses."""
    import ipaddress

    try:
        first = str(ipaddress.ip_address(first_ip.strip()))
        second = str(ipaddress.ip_address(second_ip.strip()))
    except (AttributeError, ValueError):
        return {"first_ip": None, "second_ip": None, "first": None, "second": None}
    if first == second:
        return {"first_ip": first, "second_ip": second, "first": None, "second": None}

    if index is not None:
        first_items, second_items = index.get(first, []), index.get(second, [])
        first_record = first_items[-1][1] if first_items else None
        second_record = second_items[-1][1] if second_items else None
    else:
        latest: dict[str, tuple[datetime, dict[str, Any]]] = {}
        for item in rows:
            if not isinstance(item, dict) or not isinstance(item.get("ip"), str):
                continue
            try:
                address = str(ipaddress.ip_address(item["ip"].strip()))
            except ValueError:
                continue
            if address not in {first, second}:
                continue
            raw_time = item.get("checked_at")
            if not isinstance(raw_time, str) or not raw_time.strip():
                continue
            try:
                checked = datetime.fromisoformat(raw_time.replace("Z", "+00:00"))
                if checked.tzinfo is None:
                    checked = checked.replace(tzinfo=timezone.utc)
                checked = checked.astimezone(timezone.utc)
            except (TypeError, ValueError, OverflowError):
                continue
            if address not in latest or checked > latest[address][0]:
                latest[address] = (checked, dict(item))
        first_record = latest.get(first, (None, None))[1]
        second_record = latest.get(second, (None, None))[1]
    return {
        "first_ip": first,
        "second_ip": second,
        "first": first_record,
        "second": second_record,
    }

def summarize_dashboard_ip_investigation(
    rows: list[dict[str, Any]], selected_ip: str,
    index: dict[str, list[tuple[datetime, dict[str, Any]]]] | None = None,
    *, copy_records: bool = True,
) -> dict[str, Any]:
    """Return validated saved observations and latest evidence for one IP."""
    import ipaddress

    try:
        target = str(ipaddress.ip_address(selected_ip.strip()))
    except (AttributeError, ValueError):
        return {"ip": None, "latest": None, "history": [], "risk_change": None}

    if index is not None:
        indexed_records = [record for _checked, record in index.get(target, [])]
        # Cached dashboard summaries can safely share the worker-built index records:
        # the dashboard only reads these observations. Keep defensive copies as the
        # public/default behavior for callers that may mutate returned records.
        history = [dict(record) for record in indexed_records] if copy_records else indexed_records
    else:
        history: list[dict[str, Any]] = []
        for item in rows:
            if not isinstance(item, dict) or not isinstance(item.get("ip"), str):
                continue
            try:
                address = str(ipaddress.ip_address(item["ip"].strip()))
            except ValueError:
                continue
            if address != target:
                continue
            checked_at = item.get("checked_at")
            if not isinstance(checked_at, str) or not checked_at.strip():
                continue
            try:
                checked = datetime.fromisoformat(checked_at.replace("Z", "+00:00"))
                if checked.tzinfo is None:
                    checked = checked.replace(tzinfo=timezone.utc)
                record = dict(item)
                record["_investigation_sort"] = checked.astimezone(timezone.utc)
            except (TypeError, ValueError, OverflowError):
                continue
            history.append(record)
        history.sort(key=lambda item: item["_investigation_sort"])
        for item in history:
            item.pop("_investigation_sort", None)
    if not history:
        return {"ip": target, "latest": None, "history": [], "risk_change": None}

    scored = [
        item for item in history
        if isinstance(item.get("risk_score"), int)
        and not isinstance(item.get("risk_score"), bool)
        and 0 <= item["risk_score"] <= 100
        and item.get("risk_assessment_status") != "unrated"
    ]
    risk_change = None
    if len(scored) >= 2:
        first, latest = scored[0], scored[-1]
        delta = latest["risk_score"] - first["risk_score"]
        risk_change = {
            "first_score": first["risk_score"],
            "latest_score": latest["risk_score"],
            "change": delta,
            "direction": "Increased" if delta > 0 else "Decreased" if delta < 0 else "Unchanged",
            "first_checked": first.get("checked_at"),
            "latest_checked": latest.get("checked_at"),
            "observations": len(scored),
        }
    return {"ip": target, "latest": history[-1], "history": history, "risk_change": risk_change}

def build_dashboard_investigation_summaries(
    index: dict[str, list[tuple[datetime, dict[str, Any]]]],
) -> dict[str, dict[str, Any]]:
    """Prepare per-IP investigation summaries once in the dashboard refresh worker."""
    return {
        ip: summarize_dashboard_ip_investigation([], ip, index, copy_records=False)
        for ip in index
    }


def summarize_dashboard_ip_risk(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Build evidence-only daily score averages and severity counts from saved lookups."""
    from datetime import datetime

    buckets: dict[str, list[int]] = {}
    distribution = {"Low": 0, "Guarded": 0, "Elevated": 0, "High": 0, "Critical": 0}
    for item in rows:
        if not isinstance(item, dict):
            continue
        score = item.get("risk_score")
        checked_at = item.get("checked_at")
        if not isinstance(score, int) or isinstance(score, bool) or not 0 <= score <= 100 or item.get("risk_assessment_status") == "unrated":
            continue
        if not isinstance(checked_at, str):
            continue
        try:
            day = datetime.fromisoformat(checked_at.replace("Z", "+00:00")).date().isoformat()
        except ValueError:
            continue
        buckets.setdefault(day, []).append(score)
        level = str(item.get("risk_level") or "").strip().title()
        if level not in distribution:
            level = "Critical" if score >= 80 else "High" if score >= 60 else "Elevated" if score >= 40 else "Guarded" if score >= 20 else "Low"
        distribution[level] += 1
    daily = [
        {"date": day, "average": round(sum(scores) / len(scores), 1), "samples": len(scores)}
        for day, scores in sorted(buckets.items())[-7:]
    ]
    return {"daily": daily, "distribution": distribution, "scored_lookups": sum(distribution.values())}


def summarize_dashboard_network_intelligence(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize observed country, ASN and registration coverage from saved IP lookups."""
    from collections import Counter

    countries: Counter[str] = Counter()
    asns: Counter[str] = Counter()
    owners: Counter[str] = Counter()
    versions: Counter[str] = Counter()
    valid_rows = 0
    rdap_available = 0
    multi_provider = 0

    for item in rows:
        if not isinstance(item, dict):
            continue
        ip = item.get("ip")
        if not isinstance(ip, str) or not ip.strip():
            continue
        valid_rows += 1
        country = item.get("country")
        if isinstance(country, str) and country.strip():
            countries[country.strip()] += 1
        asn_value = item.get("asn") or item.get("asn_number")
        if isinstance(asn_value, dict):
            asn_value = asn_value.get("asn") or asn_value.get("number") or asn_value.get("name")
        if isinstance(asn_value, (str, int)) and not isinstance(asn_value, bool) and str(asn_value).strip():
            asns[str(asn_value).strip()] += 1
        owner = item.get("network_owner") or item.get("network_name") or item.get("organization") or item.get("isp")
        if isinstance(owner, str) and owner.strip():
            owners[owner.strip()] += 1
        version = item.get("version")
        if version in (4, "4", "IPv4"):
            versions["IPv4"] += 1
        elif version in (6, "6", "IPv6"):
            versions["IPv6"] += 1
        elif isinstance(ip, str) and ":" in ip:
            versions["IPv6"] += 1
        elif isinstance(ip, str) and "." in ip:
            versions["IPv4"] += 1
        if str(item.get("rdap_status") or "").casefold() == "available":
            rdap_available += 1
        provider_count = item.get("provider_count")
        if isinstance(provider_count, int) and not isinstance(provider_count, bool) and provider_count >= 2:
            multi_provider += 1

    rank = lambda counter: [
        {"name": name, "count": count}
        for name, count in sorted(counter.items(), key=lambda pair: (-pair[1], pair[0].casefold()))[:5]
    ]
    return {
        "lookups": valid_rows,
        "countries": rank(countries),
        "asns": rank(asns),
        "network_owners": rank(owners),
        "unique_countries": len(countries),
        "unique_asns": len(asns),
        "ipv4": versions["IPv4"],
        "ipv6": versions["IPv6"],
        "rdap_available": rdap_available,
        "multi_provider_verified": multi_provider,
    }


def summarize_dashboard_security_events(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize high-risk IPs and observed threat signals from saved lookup evidence."""
    import ipaddress

    high_risk = 0
    critical = 0
    reputation_supported = 0
    suspicious_network = 0
    events: list[dict[str, Any]] = []
    flag_labels = (
        ("is_tor", "Tor"),
        ("is_vpn", "VPN"),
        ("is_proxy", "Proxy"),
        ("is_hosting", "Hosting"),
        ("is_relay", "Relay"),
        ("is_residential_proxy", "Residential proxy"),
    )

    for item in rows:
        if not isinstance(item, dict):
            continue
        raw_ip = item.get("ip")
        if not isinstance(raw_ip, str):
            continue
        try:
            address = str(ipaddress.ip_address(raw_ip.strip()))
        except ValueError:
            continue

        score = item.get("risk_score")
        valid_score = (
            isinstance(score, int) and not isinstance(score, bool)
            and 0 <= score <= 100
            and item.get("risk_assessment_status") != "unrated"
        )
        level = str(item.get("risk_level") or "").strip().casefold()
        if level not in {"critical", "high", "elevated", "medium", "moderate", "guarded", "low", "minimal"}:
            level = ("critical" if valid_score and score >= 80 else
                     "high" if valid_score and score >= 60 else
                     "elevated" if valid_score and score >= 40 else
                     "guarded" if valid_score and score >= 20 else "low" if valid_score else "unclassified")
        is_critical = level == "critical" or (valid_score and score >= 80)
        is_high = is_critical or level == "high" or (valid_score and score >= 60)
        flags = [label for field, label in flag_labels if item.get(field) is True]
        if is_high:
            high_risk += 1
        if is_critical:
            critical += 1
        if flags:
            suspicious_network += 1

        reputation = item.get("reputation")
        reputation = reputation if isinstance(reputation, dict) else {}
        evidence_count = reputation.get("evidence_count")
        confidence = reputation.get("abuse_confidence_score")
        reputation_valid = (
            str(reputation.get("status") or "").casefold() == "available"
            and isinstance(evidence_count, int) and not isinstance(evidence_count, bool) and evidence_count > 0
            and isinstance(confidence, int) and not isinstance(confidence, bool) and 0 <= confidence <= 100
        )
        if reputation_valid:
            reputation_supported += 1

        if not (is_high or flags or reputation_valid):
            continue
        events.append({
            "ip": address,
            "checked_at": str(item.get("checked_at") or "—"),
            "risk_score": score if valid_score else None,
            "risk_level": level.title() if level != "unclassified" else "Unclassified",
            "network_signals": ", ".join(flags) if flags else "None observed",
            "reputation": (
                f'{confidence}/100 · {evidence_count} reports' if reputation_valid
                else "No verified reputation evidence"
            ),
            "_priority": (3 if is_critical else 2 if is_high else 1 if reputation_valid else 0,
                          score if valid_score else -1, str(item.get("checked_at") or "")),
        })
    events.sort(key=lambda row: row["_priority"], reverse=True)
    for event in events:
        event.pop("_priority", None)
    return {
        "high_risk": high_risk,
        "critical": critical,
        "reputation_supported": reputation_supported,
        "suspicious_network": suspicious_network,
        "events": events[:100],
    }


class RiskTrendChart(QWidget):
    """Small dependency-free dashboard chart for daily average IP risk scores."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._points: list[dict[str, Any]] = []
        self.setMinimumHeight(210)
        self.setMinimumWidth(360)

    def set_data(self, points: list[dict[str, Any]]) -> None:
        self._points = list(points)
        self.update()

    def paintEvent(self, event: Any) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = self.rect().adjusted(42, 18, -18, -32)
        painter.setPen(QPen(QColor("#94a3b8"), 1))
        for value in (0, 25, 50, 75, 100):
            y = rect.bottom() - (value / 100) * rect.height()
            painter.drawLine(int(rect.left()), int(y), int(rect.right()), int(y))
            painter.drawText(5, int(y + 4), f"{value}")
        if not self._points:
            painter.setPen(QColor("#64748b"))
            painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, "No scored IP lookups yet")
            painter.end()
            return
        count = len(self._points)
        x_step = rect.width() / max(1, count - 1)
        path = QPainterPath()
        for index, item in enumerate(self._points):
            x = rect.left() + index * x_step if count > 1 else rect.center().x()
            y = rect.bottom() - (float(item["average"]) / 100) * rect.height()
            if index == 0:
                path.moveTo(x, y)
            else:
                path.lineTo(x, y)
        painter.setPen(QPen(QColor("#dc2626"), 3))
        painter.drawPath(path)
        for index, item in enumerate(self._points):
            x = rect.left() + index * x_step if count > 1 else rect.center().x()
            y = rect.bottom() - (float(item["average"]) / 100) * rect.height()
            painter.setBrush(QColor("#dc2626"))
            painter.setPen(QPen(QColor("#ffffff"), 2))
            painter.drawEllipse(QPoint(int(x), int(y)), 5, 5)
            painter.setPen(QColor("#475569"))
            painter.drawText(int(x) - 25, int(rect.bottom() + 20), str(item["date"])[5:])
            painter.drawText(int(x) - 14, int(y) - 12, f'{item["average"]:.0f}')
        painter.end()


class LookupWorker(QObject):
    finished = Signal(dict)
    failed = Signal(str)

    def __init__(self, address: str, timeout: int = 10, api_key: str | None = None, ipqs_api_key: str | None = None, ffraud_api_key: str | None = None, proxycheck_api_key: str | None = None, service_url: str | None = None) -> None:
        super().__init__()
        self.address = address
        self.timeout = timeout
        self.api_key = api_key
        self.ipqs_api_key = ipqs_api_key
        self.ffraud_api_key = ffraud_api_key
        self.proxycheck_api_key = proxycheck_api_key
        self.service_url = str(service_url or DEFAULT_PRIVATE_SERVICE_URL).strip()

    def run(self) -> None:
        try:
            # Public threat feeds work without credentials. AbuseIPDB remains an
            # optional additional source and is never required for a useful report.
            with ThreadPoolExecutor(max_workers=6) as pool:
                iplogs_future = pool.submit(lookup_iplogs, self.address, timeout=min(self.timeout, 10))
                vpn_sources_future = pool.submit(lookup_vpn_proxy_evidence_batch, [self.address], timeout=min(self.timeout, 8))
                ipqs_future = pool.submit(lookup_ipqualityscore, self.address, api_key=self.ipqs_api_key, timeout=min(self.timeout, 8))
                intelligence_future = pool.submit(
                    lookup_ip_multi_source, self.address, timeout=self.timeout,
                )
                public_reputation_future = pool.submit(
                    lookup_public_reputation, self.address, timeout=min(self.timeout, 8),
                )
                abuse_future = pool.submit(
                    lookup_abuseipdb, self.address, api_key=self.api_key, timeout=min(self.timeout, 5),
                )
                def fetch_ffraud():
                    try:
                        device_token = get_private_device_token()
                        if device_token:
                            return lookup_central_ffraud(self.address, device_token=device_token, service_url=self.service_url)
                    except Exception:
                        # If the private service is not enrolled/available, retain
                        # the existing public or locally configured FFraud path.
                        pass
                    return lookup_ffraud_ip(
                        self.address, api_key=self.ffraud_api_key, timeout=min(self.timeout, 8),
                    )

                ffraud_future = pool.submit(fetch_ffraud)
                proxycheck_future = pool.submit(
                    lookup_proxycheck_ip, self.address, api_key=self.proxycheck_api_key, timeout=min(self.timeout, 8),
                )
                try:
                    ipqs = ipqs_future.result()
                except Exception:
                    ipqs = {"provider": "IPQualityScore", "status": "unavailable", "error_code": "lookup_failed"}
                try:
                    result = intelligence_future.result()
                except Exception as intelligence_error:
                    if ipqs.get("status") != "available":
                        raise IPLookupError(str(intelligence_error)[:180]) from intelligence_error
                    # IPQS is a valid independent fallback: do not discard a
                    # successful paid-provider result when public geolocation APIs fail.
                    result = {
                        "ip": ipqs.get("ip") or self.address,
                        "source": "IPVerity consolidated intelligence",
                        "provider_count": 1,
                        "provider_status": "Consolidated intelligence returned a verified result.",
                        "provider_errors": "Some public intelligence checks did not return a result.",
                        "provider_results": {},
                        "verification_coverage": "IPVerity returned a verified intelligence result.",
                    }
                try:
                    ffraud = ffraud_future.result()
                except Exception as ffraud_error:
                    ffraud = {"provider": "FFraud", "status": "unavailable", "error": str(ffraud_error)[:180]}
                result["ffraud"] = ffraud
                try:
                    proxycheck = proxycheck_future.result()
                except Exception as proxycheck_error:
                    proxycheck = {"provider": "ProxyCheck.io", "status": "unavailable", "error": str(proxycheck_error)[:160]}
                result["proxycheck"] = proxycheck
                if proxycheck.get("status") == "available":
                    for target in (
                        "is_proxy", "is_vpn", "is_tor", "is_hosting",
                        "isp", "organization", "asn", "country", "region",
                        "city", "latitude", "longitude",
                    ):
                        if proxycheck.get(target) is True or (
                            target not in ("is_proxy", "is_vpn", "is_tor", "is_hosting")
                            and proxycheck.get(target) not in (None, "")
                        ):
                            if result.get(target) in (None, "") or proxycheck.get(target) is True:
                                result[target] = proxycheck[target]
                    provider_results = result.setdefault("provider_results", {})
                    if isinstance(provider_results, dict):
                        provider_results["ProxyCheck.io"] = {
                            field: proxycheck.get(field) for field in (
                                "is_proxy", "is_vpn", "is_tor", "is_hosting",
                                "risk_score", "confidence", "asn", "isp",
                                "organization", "country", "region", "city",
                                "latitude", "longitude",
                            )
                        }
                if ffraud.get("status") == "available":
                    for target in ("is_proxy", "is_vpn", "is_tor", "is_hosting", "is_relay", "is_residential_proxy", "isp", "organization", "asn", "country", "region", "city", "latitude", "longitude"):
                        if ffraud.get(target) is True or (target not in ("is_proxy", "is_vpn", "is_tor", "is_hosting", "is_relay", "is_residential_proxy") and ffraud.get(target) not in (None, "")):
                            if result.get(target) in (None, "") or ffraud.get(target) is True:
                                result[target] = ffraud[target]
                    if isinstance(ffraud.get("fraud_score"), (int, float)) and not isinstance(ffraud.get("fraud_score"), bool):
                        result["ffraud_fraud_score"] = ffraud["fraud_score"]
                    provider_results = result.setdefault("provider_results", {})
                    if isinstance(provider_results, dict):
                        provider_results["FFraud"] = {
                            field: ffraud.get(field) for field in (
                                "fraud_score", "risk", "is_proxy", "is_vpn", "is_tor",
                                "is_hosting", "is_relay", "is_residential_proxy",
                                "is_abuser", "confidence", "asn", "isp", "organization",
                            )
                        }
                result["ipqualityscore"] = ipqs
                if ipqs.get("status") == "available":
                    for target in ("is_proxy", "is_vpn", "is_tor", "isp", "organization", "asn", "country", "region", "city", "postal", "latitude", "longitude"):
                        if ipqs.get(target) is not None:
                            result[target] = ipqs[target]
                    result["ipqualityscore_fraud_score"] = ipqs.get("fraud_score")
                try:
                    public_reputation = public_reputation_future.result()
                except Exception:
                    public_reputation = {
                        "status": "unavailable", "evidence_count": None,
                        "abuse_confidence_score": None, "public_feed_hits": [],
                        "source": "Public threat feeds", "error_code": "lookup_failed",
                    }
                optional_abuse_failed = False
                try:
                    optional_abuse = abuse_future.result()
                except Exception:
                    optional_abuse = {}
                    optional_abuse_failed = True
                # Keep public-feed evidence as the default reputation record.
                # An actual AbuseIPDB response augments it; no API key is needed.
                reputation = dict(public_reputation)
                reputation["optional_provider"] = optional_abuse
                if optional_abuse.get("status") == "available":
                    reputation["status"] = "available"
                    reputation["abuse_confidence_score"] = optional_abuse.get("abuse_confidence_score")
                    reputation["evidence_count"] = max(
                        int(reputation.get("evidence_count") or 0),
                        int(optional_abuse.get("evidence_count") or 0),
                    )
                    reputation["last_reported_at"] = optional_abuse.get("last_reported_at")
                    reputation["categories"] = optional_abuse.get("categories") or []
                    reputation["reports"] = optional_abuse.get("reports") or []
                    reputation["abuseipdb_status"] = "available"
                else:
                    reputation["abuseipdb_status"] = "optional source not used"
                    if reputation.get("status") != "available" and optional_abuse_failed:
                        reputation["error_code"] = "lookup_failed"
                try:
                    vpn_sources = vpn_sources_future.result().get(self.address, {})
                except Exception:
                    vpn_sources = {}
                try:
                    iplogs = iplogs_future.result()
                except Exception:
                    iplogs = {"provider": "iplogs.com", "status": "unavailable"}
                result["iplogs"] = iplogs
                for field in ("is_vpn", "is_proxy", "is_tor", "is_relay", "is_hosting", "is_residential_proxy"):
                    if iplogs.get(field) is True:
                        result[field] = True
                if iplogs.get("proxy_type") not in (None, ""):
                    result["proxy_type"] = iplogs.get("proxy_type")
                if result.get("is_residential_proxy") is True:
                    result["is_proxy"] = True
                iplogs_evidence = []
                for field, category in (("is_vpn", "VPN"), ("is_proxy", "Proxy"), ("is_tor", "Tor")):
                    if iplogs.get(field) is True:
                        iplogs_evidence.append({"source": "iplogs.com", "category": category, "matched_network": iplogs.get("vpn_provider") or iplogs.get("proxy_type") or iplogs.get("verdict") or "provider detection"})
                for signal in iplogs.get('signals', []):
                    if isinstance(signal, dict):
                        iplogs_evidence.append({"source": "iplogs.com", "category": "Matched signal", "matched_network": signal.get("type"), "detail": signal.get("detail")})
                result["vpn_proxy_evidence"] = vpn_sources.get("matches", [])
                result["vpn_proxy_evidence"].extend(iplogs_evidence)
                result["vpn_proxy_sources"] = list(dict.fromkeys(
                    list(vpn_sources.get("sources", [])) + (["iplogs.com"] if iplogs_evidence else [])
                ))
                result["vpn_proxy_feed_status"] = vpn_sources.get("status")
                if iplogs.get("status") == "available":
                    provider_results = result.setdefault("provider_results", {})
                    if isinstance(provider_results, dict):
                        provider_results["iplogs.com"] = {
                            field: iplogs.get(field)
                            for field in ("is_vpn", "is_proxy", "is_tor", "is_relay", "is_hosting", "is_residential_proxy")
                        }
                if vpn_sources.get("is_vpn") is True:
                    result["is_vpn"] = True
                if vpn_sources.get("is_proxy") is True:
                    result["is_proxy"] = True
                result["reputation"] = reputation
            self.finished.emit(result)
        except (ValueError, IPLookupError) as exc:
            self.failed.emit(str(exc))



class IPQualityScoreTestWorker(QObject):
    finished = Signal(dict)
    failed = Signal(str)

    def __init__(self, api_key: str) -> None:
        super().__init__()
        self.api_key = api_key

    def run(self) -> None:
        try:
            result = lookup_ipqualityscore("8.8.8.8", api_key=self.api_key, timeout=8.0)
            if result.get("status") == "available":
                self.finished.emit(result)
            else:
                self.failed.emit("IPQualityScore test failed: " + str(result.get("error_code") or result.get("message") or result.get("status")))
        except Exception as exc:
            self.failed.emit("IPQualityScore test failed: " + str(exc)[:180])


class ProxyCheckTestWorker(QObject):
    finished = Signal(dict)
    failed = Signal(str)

    def __init__(self, api_key: str) -> None:
        super().__init__()
        self.api_key = api_key

    def run(self) -> None:
        try:
            self.finished.emit(verify_proxycheck_api_key(self.api_key, timeout=8.0))
        except Exception as exc:
            self.failed.emit("ProxyCheck.io key verification failed: " + str(exc)[:180])


class FFraudTestWorker(QObject):
    finished = Signal(dict)
    failed = Signal(str)

    def __init__(self, api_key: str) -> None:
        super().__init__()
        self.api_key = api_key

    def run(self) -> None:
        try:
            self.finished.emit(verify_ffraud_api_key(self.api_key, timeout=8.0))
        except Exception as exc:
            self.failed.emit("FFraud key verification failed: " + str(exc)[:180])


class OptionalProviderTestWorker(QObject):
    finished = Signal(dict)
    failed = Signal(str)

    def __init__(self, provider_id: str, api_key: str) -> None:
        super().__init__()
        self.provider_id = provider_id
        self.api_key = api_key

    def run(self) -> None:
        try:
            result = test_provider_key(self.provider_id, self.api_key, timeout=8.0)
            result["provider_id"] = self.provider_id
            self.finished.emit(result)
        except Exception as exc:
            self.failed.emit(str(exc)[:220])


class CustomProviderTestWorker(QObject):
    finished = Signal(dict)
    failed = Signal(str)

    def __init__(self, endpoint: str, api_key: str, auth_mode: str) -> None:
        super().__init__()
        self.endpoint = endpoint
        self.api_key = api_key
        self.auth_mode = auth_mode

    def run(self) -> None:
        try:
            self.finished.emit(test_custom_provider_key(self.endpoint, self.api_key, self.auth_mode, timeout=8.0))
        except Exception as exc:
            self.failed.emit(str(exc)[:220])


class SupportEmailWorker(QObject):
    finished = Signal(list)
    failed = Signal(str)

    def run(self) -> None:
        """Deliver queued transcripts off the GUI thread and persist each outcome."""
        outcomes: list[dict[str, str]] = []
        try:
            pending = pending_support_email_deliveries(limit=100)
            if not pending:
                self.finished.emit(outcomes)
                return
            token = get_private_device_token()
            if not token:
                self.finished.emit([{
                    "ticket_id": item["ticket_id"],
                    "status": "queued",
                    "message": "Waiting for this PC to connect to Support.",
                } for item in pending])
                return
            for item in pending:
                ticket_id = str(item["ticket_id"])
                try:
                    result = deliver_support_email(item["payload"], device_token=token)
                    mark_support_email_delivery(ticket_id, sent=True)
                    outcomes.append({
                        "ticket_id": ticket_id,
                        "status": str(result.get("status", "sent")),
                        "message": "Transcript email accepted by the support service.",
                    })
                except Exception as exc:
                    mark_support_email_delivery(ticket_id, sent=False, error=str(exc))
                    outcomes.append({
                        "ticket_id": ticket_id,
                        "status": "queued",
                        "message": str(exc)[:180],
                    })
            self.finished.emit(outcomes)
        except Exception as exc:
            self.failed.emit(str(exc)[:220])


class NewsArticleContentWorker(QThread):
    content_ready = Signal(dict)
    content_failed = Signal(str)

    def __init__(self, article_url: str, parent=None) -> None:
        super().__init__(parent)
        self.article_url = article_url

    def run(self) -> None:
        try:
            from ipverity.services.private_service import fetch_news_article_content
            self.content_ready.emit(fetch_news_article_content(self.article_url, timeout=12.0))
        except Exception as exc:
            self.content_failed.emit(str(exc)[:220])


class NewsFeedWorker(QObject):
    finished = Signal(dict)
    failed = Signal(str)

    def __init__(self, device_token: str | None = None, service_url: str | None = None) -> None:
        super().__init__()
        self.device_token = device_token
        self.service_url = str(service_url or DEFAULT_PRIVATE_SERVICE_URL).strip()

    def _attach_original_images(self, payload: dict[str, Any]) -> None:
        """Fetch publisher thumbnails concurrently with bounded resource use."""
        entries = [
            entry for entry in payload.get("items", [])[:12]
            if isinstance(entry, dict)
            and str(entry.get("image", "")).startswith("https://")
        ]
        if not entries:
            return

        def fetch_image(entry: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
            image_url = str(entry.get("image", ""))
            try:
                request = Request(
                    image_url,
                    headers={"User-Agent": "IPVerity/0.3 news-thumbnail"},
                )
                with urlopen(request, timeout=3.0) as response:
                    content_type = response.headers.get("Content-Type", "").casefold()
                    data = response.read(2_000_001)
                if content_type.startswith("image/") and len(data) <= 2_000_000:
                    return entry, base64.b64encode(data).decode("ascii")
            except Exception:
                pass
            return entry, None

        # Keep network concurrency bounded; apply results on this worker thread so
        # the feed payload is never mutated concurrently by thumbnail tasks.
        with ThreadPoolExecutor(max_workers=4) as executor:
            for entry, image_data in executor.map(fetch_image, entries):
                if image_data is not None:
                    entry["image_data"] = image_data

    def run(self) -> None:
        try:
            if self.device_token:
                try:
                    payload = fetch_central_security_news(
                        device_token=self.device_token, service_url=self.service_url,
                    )
                    payload["delivery"] = "shared"
                    self._attach_original_images(payload)
                    self.finished.emit(payload)
                    return
                except Exception:
                    # Keep the existing public-feed reader as a fallback when the
                    # central service is temporarily unavailable.
                    pass
            payload = fetch_security_news(timeout=7.0, max_items=30)
            payload["delivery"] = "local-fallback"
            self._attach_original_images(payload)
            self.finished.emit(payload)
        except Exception as exc:
            self.failed.emit("Cybersecurity news refresh failed: " + str(exc)[:180])


class FFraudEmailWorker(QObject):
    finished = Signal(dict)
    failed = Signal(str)

    def __init__(self, email: str, api_key: str | None = None) -> None:
        super().__init__()
        self.email = email
        self.api_key = api_key

    def run(self) -> None:
        try:
            from ipverity.services.ffraud import lookup_email, check_email_domain
            result = lookup_email(self.email, api_key=self.api_key, timeout=10.0)
            result.update(check_email_domain(self.email, timeout=5.0))
            self.finished.emit(result)
        except Exception as exc:
            self.failed.emit(str(exc)[:220])


class ProviderLogoWorker(QThread):
    """Fetch official-site favicons off the UI thread for the integrations grid."""

    logos_ready = Signal(dict)

    def __init__(self, providers: dict[str, str], parent=None) -> None:
        super().__init__(parent)
        self.providers = dict(providers)

    def run(self) -> None:
        def fetch(item):
            provider_id, domain = item
            url = "https://www.google.com/s2/favicons?domain=" + domain + "&sz=128"
            try:
                request = Request(url, headers={"User-Agent": "IPVerity/0.2"})
                with urlopen(request, timeout=4.0) as response:
                    payload = response.read(128_000)
                return provider_id, payload
            except Exception:
                return provider_id, b""
        with ThreadPoolExecutor(max_workers=6) as executor:
            logos = dict(executor.map(fetch, self.providers.items()))
        self.logos_ready.emit(logos)


class BulkEmailCheckWorker(QObject):
    finished = Signal(list)
    failed = Signal(str)
    progress = Signal(int, int)

    # Keep provider traffic modest while avoiding one network timeout per email.
    MAX_CONCURRENT_LOOKUPS = 3

    def __init__(self, emails: list[str], api_key: str | None = None) -> None:
        super().__init__()
        self.emails = list(emails)
        self.api_key = api_key

    def run(self) -> None:
        try:
            from ipverity.services.ffraud import lookup_email

            total = len(self.emails)
            if total == 0:
                self.finished.emit([])
                return

            def check_one(item: tuple[int, str]) -> tuple[int, dict[str, Any]]:
                index, address = item
                domain = address.rsplit("@", 1)[-1].casefold() if "@" in address else ""
                try:
                    result = lookup_email(address, api_key=self.api_key, timeout=10.0)
                    explicit = next((result.get(key) for key in (
                        "is_valid", "valid", "email_valid", "deliverable"
                    ) if isinstance(result.get(key), bool)), None)
                    status = "Valid" if explicit is True else "Invalid" if explicit is False else "Unverified"
                    row = {
                        "email": address,
                        "domain": domain,
                        "status": status,
                        "detail": str(
                            result.get("reason") or result.get("message") or "Provider response received"
                        )[:180],
                    }
                except Exception as exc:
                    row = {
                        "email": address,
                        "domain": domain,
                        "status": "Unverified",
                        "detail": str(exc)[:180],
                    }
                return index, row

            rows: list[dict[str, Any] | None] = [None] * total
            completed = 0
            max_workers = min(self.MAX_CONCURRENT_LOOKUPS, total)
            next_index = 0
            # Keep only a small bounded window of futures in memory. A 5,000
            # address batch must not enqueue thousands of pending Future objects.
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                pending: dict[Any, tuple[int, str]] = {}

                def submit_next() -> bool:
                    nonlocal next_index
                    if next_index >= total:
                        return False
                    index = next_index
                    address = self.emails[index]
                    pending[executor.submit(check_one, (index, address))] = (index, address)
                    next_index += 1
                    return True

                for _ in range(max_workers):
                    submit_next()

                while pending:
                    done, _ = wait(tuple(pending), return_when=FIRST_COMPLETED)
                    for future in done:
                        index, address = pending.pop(future)
                        try:
                            result_index, row = future.result()
                            index = result_index
                        except Exception as exc:
                            # Preserve the original input position without a
                            # linear scan through all submitted futures.
                            domain = address.rsplit("@", 1)[-1].casefold() if "@" in address else ""
                            row = {
                                "email": address,
                                "domain": domain,
                                "status": "Unverified",
                                "detail": str(exc)[:180],
                            }
                        rows[index] = row
                        completed += 1
                        self.progress.emit(completed, total)
                        submit_next()

            self.finished.emit([row for row in rows if row is not None])
        except Exception as exc:
            self.failed.emit(str(exc)[:220])


class HoverMenuButton(QToolButton):
    """Navigation menu that opens when the pointer reaches its tab."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)

    def enterEvent(self, event) -> None:
        if self.menu() is not None:
            self.showMenu()
        super().enterEvent(event)


class AnimatedNavigationButton(HoverMenuButton):
    """Raised navigation control that expands on hover and contracts smoothly."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setMinimumWidth(108)
        self.setMaximumWidth(164)
        self._width_animation = QPropertyAnimation(self, b"maximumWidth", self)
        self._width_animation.setDuration(135)
        self._width_animation.setEasingCurve(QEasingCurve.Type.OutCubic)

    def _animate_width(self, target: int) -> None:
        self._width_animation.stop()
        self._width_animation.setStartValue(self.maximumWidth())
        self._width_animation.setEndValue(target)
        self._width_animation.start()

    def enterEvent(self, event) -> None:
        self._animate_width(188)
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:
        self._animate_width(164)
        super().leaveEvent(event)


class ProxyBatchWorker(QObject):
    finished = Signal(list, list)
    connectivity_ready = Signal(list, list)
    failed = Signal(str)
    progress = Signal(int, int)
    results_batch_ready = Signal(list, int, int)
    duplicate_count_ready = Signal(int)
    stage = Signal(str)
    cancelled = Signal()
    cancelled_with_results = Signal(list, list, object)

    def __init__(
        self, raw_text: str, concurrency: int,
        protocol_filter: str = "Any protocol",
        ip_version_filter: str = "Any IP version",
        format_filter: str = "Any format",
        endpoints_override: list[Any] | None = None,
        timeout: float = 4.0,
        connect_timeout: float = 2.5,
        enrich_exit_ips: bool = True,
        retry_attempts: int = 1,
        ipqs_api_key: str | None = None,
        ffraud_api_key: str | None = None,
        proxycheck_api_key: str | None = None,
        private_device_token: str | None = None,
        default_scheme: str = "socks5",
    ) -> None:
        super().__init__()
        self.ipqs_api_key = ipqs_api_key
        self.ffraud_api_key = ffraud_api_key
        self.proxycheck_api_key = proxycheck_api_key
        self.private_device_token = private_device_token
        self.default_scheme = default_scheme
        self.raw_text = raw_text
        self.concurrency = concurrency
        self.protocol_filter = protocol_filter
        self.ip_version_filter = ip_version_filter
        self.format_filter = format_filter
        self.endpoints_override = endpoints_override
        self.timeout = timeout
        self.connect_timeout = connect_timeout
        self.enrich_exit_ips = enrich_exit_ips
        self.retry_attempts = retry_attempts
        self.cancel_event = threading.Event()

    def cancel(self) -> None:
        self.cancel_event.set()

    def run(self) -> None:
        parse_errors: list[tuple[int, str]] = []
        duplicate_count = 0
        partial_results: list[dict[str, Any]] = []

        live_batch: list[dict[str, Any]] = []
        last_live_emit = time.perf_counter()

        def flush_live_batch(completed: int, total: int) -> None:
            nonlocal last_live_emit
            if live_batch:
                self.results_batch_ready.emit(live_batch[:], completed, total)
                live_batch.clear()
                last_live_emit = time.perf_counter()

        def on_live_result(result: dict[str, Any], completed: int, total: int) -> None:
            nonlocal last_live_emit
            live_batch.append(dict(result))
            now = time.perf_counter()
            if len(live_batch) >= 25 or now - last_live_emit >= 0.075:
                flush_live_batch(completed, total)

        def emit_cancelled(
            results: list[dict[str, Any]] | None = None,
            pending: list[Any] | None = None,
        ) -> None:
            recovered = [dict(item) for item in (results if results is not None else partial_results)]
            self.cancelled_with_results.emit(recovered, list(parse_errors), list(pending or []))
            self.cancelled.emit()

        try:
            raw_lines = self.raw_text.splitlines()
            if self.endpoints_override is not None:
                endpoints = list(self.endpoints_override)
                parse_errors = []
                parsed_count = len(endpoints)
            else:
                # Always parse and check every supported input line. The format
                # selector is a result-view filter; using it here silently
                # discarded mixed-format entries before they could be reported.
                # Parse before honoring cancellation so every valid input can be
                # returned as a resumable endpoint instead of being stranded as raw text.
                self.stage.emit("Parsing all proxy entries…")
                endpoints, parse_errors, duplicate_count = parse_proxy_batch_detailed(
                    "\n".join(raw_lines),
                    default_scheme=self.default_scheme,
                    preserve_duplicates=True,
                )
                parsed_count = len(endpoints)
            if self.endpoints_override is None:
                self.duplicate_count_ready.emit(duplicate_count)
            self.stage.emit(f"Parsed {parsed_count:,} valid input entries (including duplicates). Preparing checks…")
            # Never discard imported entries before checking them. Protocol and IP
            # version selections are retained as result-view filters; every unique,
            # valid parsed proxy must produce one working or failed outcome.
            if not endpoints:
                # Invalid imported lines still need visible failed rows even
                # when the batch contains no valid endpoint to send to asyncio.
                invalid_results = [
                    {
                        "proxy": f"Invalid input (line {line_number})",
                        "input_format": "Invalid", "protocol": "—", "proxy_ip_version": "Unknown",
                        "status": "failed", "exit_ip": None, "latency_ms": None,
                        "error_code": "invalid_format", "failure_category": "invalid_input",
                        "recommendation": reason, "error_detail": reason, "retry_count": 0,
                        "quality_score": 0, "quality_label": "Failed",
                    }
                    for line_number, reason in parse_errors
                ]
                self.finished.emit(invalid_results, parse_errors)
                return
            if self.cancel_event.is_set():
                emit_cancelled(pending=endpoints)
                return
            self.stage.emit(
                f"Checking all {len(endpoints):,} imported proxy entries "
                f"(concurrency {self.concurrency})…"
            )
            results = asyncio.run(check_proxy_batch(
                endpoints,
                concurrency=self.concurrency,
                timeout=self.timeout,
                connect_timeout=self.connect_timeout,
                retry_attempts=self.retry_attempts,
                cancel_event=self.cancel_event,
                progress_callback=lambda done, total: self.progress.emit(done, total),
                result_callback=on_live_result,
            ))
            # Preserve invalid input lines as visible failed rows; never echo raw
            # lines because they may contain proxy credentials.
            for line_number, reason in parse_errors:
                results.append({
                    "proxy": f"Invalid input (line {line_number})",
                    "input_format": "Invalid", "protocol": "—", "proxy_ip_version": "Unknown",
                    "status": "failed", "exit_ip": None, "latency_ms": None,
                    "error_code": "invalid_format", "failure_category": "invalid_input",
                    "recommendation": reason, "error_detail": reason, "retry_count": 0,
                    "quality_score": 0, "quality_label": "Failed",
                })
            flush_live_batch(len(endpoints), len(endpoints))
            # Keep the worker-owned result objects as the cancellation snapshot.
            # emit_cancelled() makes the single defensive copy required for Qt delivery.
            partial_results = results
            if self.cancel_event.is_set():
                emit_cancelled()
                return
            # Publish usable connectivity results immediately. Exit-IP intelligence
            # enrichment continues in this worker thread without blocking the UI.
            self.connectivity_ready.emit([dict(item) for item in results], list(parse_errors))
            if self.cancel_event.is_set():
                emit_cancelled()
                return
            if self.enrich_exit_ips:
                self.stage.emit("Enriching exit IP intelligence…")
                final_results = enrich_proxy_results(
                    results,
                    cancel_event=self.cancel_event,
                    ipqs_api_key=self.ipqs_api_key,
                    ffraud_api_key=self.ffraud_api_key,
                    private_device_token=self.private_device_token,
                    proxycheck_api_key=self.proxycheck_api_key,
                )
            else:
                self.stage.emit("Connectivity checks complete — exit IP enrichment skipped.")
                final_results = results
            if self.cancel_event.is_set():
                emit_cancelled()
                return
            self.finished.emit(final_results, parse_errors)
        except BatchCheckCancelled as exc:
            flush_live_batch(exc.completed_count, exc.total)
            partial_results = [item for item in exc.completed_results if item is not None]
            pending_endpoints = [
                endpoints[index] for index, item in enumerate(exc.completed_results)
                if item is None
            ]
            emit_cancelled(partial_results, pending_endpoints)
        except asyncio.CancelledError:
            flush_live_batch(0, len(endpoints) if "endpoints" in locals() else 0)
            emit_cancelled()
        except Exception as exc:
            self.failed.emit(str(exc))


class ProxyQualityTrendWidget(QWidget):
    """Lightweight daily working-ratio chart with no QtCharts dependency."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.rows: list[dict[str, Any]] = []
        self.setMinimumHeight(190)
        self.setObjectName("proxyQualityTrend")

    def set_rows(self, rows: list[dict[str, Any]]) -> None:
        self.rows = list(rows[-30:])
        self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        bounds = self.rect().adjusted(52, 30, -18, -34)
        painter.setPen(QColor("#8793a5"))
        painter.drawText(12, 20, "Daily working ratio")
        if not self.rows:
            painter.drawText(bounds, Qt.AlignmentFlag.AlignCenter, "No saved proxy checks for this period")
            return

        left, top, width, height = bounds.x(), bounds.y(), bounds.width(), bounds.height()
        for percent in (0, 25, 50, 75, 100):
            y = top + height - int(height * percent / 100)
            painter.setPen(QPen(QColor("#d9e0e8"), 1, Qt.PenStyle.DotLine))
            painter.drawLine(left, y, left + width, y)
            painter.setPen(QColor("#8793a5"))
            painter.drawText(8, y + 4, f"{percent}%")

        count = len(self.rows)
        slot = width / max(count, 1)
        bar_width = max(4, min(24, int(slot * 0.58)))
        for index, row in enumerate(self.rows):
            ratio = max(0.0, min(100.0, float(row.get("working_percent", 0.0))))
            bar_height = int(height * ratio / 100)
            x = int(left + index * slot + (slot - bar_width) / 2)
            y = top + height - bar_height
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor("#2878d0"))
            painter.drawRoundedRect(x, y, bar_width, max(2, bar_height), 3, 3)
            if count <= 14 or index in {0, count - 1} or index % max(1, count // 7) == 0:
                painter.setPen(QColor("#657286"))
                painter.drawText(int(left + index * slot - 14), top + height + 20, str(row.get("date", ""))[-5:])
        painter.setPen(QColor("#657286"))
        painter.drawText(left, self.height() - 5, "Working connections as a percentage of all checks recorded that day")


def restore_proxy_resume_snapshot(
    current_results: list[dict[str, Any]],
    base_results: list[dict[str, Any]],
    inflight_endpoints: list[Any],
) -> tuple[list[dict[str, Any]], list[Any]]:
    """Discard uncommitted live rows and restore the exact pre-resume snapshot."""
    if not inflight_endpoints:
        return current_results, []
    return [dict(item) for item in base_results], list(inflight_endpoints)


class AnimatedGlobeWidget(QWidget):
    """Subtle animated globe with smooth, full-range mouse rotation."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._rotation_y = 0.0
        self._rotation_x = 0.0
        self._drag_position: QPoint | None = None
        self.setMinimumSize(280, 230)
        self.setMaximumHeight(280)
        self.setCursor(Qt.CursorShape.OpenHandCursor)
        self.setMouseTracking(True)
        self._timer = QTimer(self)
        self._timer.setInterval(80)
        self._timer.timeout.connect(self._advance)
        # Start only after Qt shows the dashboard; construction happens during startup.

    def enterEvent(self, event) -> None:
        self._timer.stop()
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:
        if self._drag_position is None and self.isVisible():
            self._timer.start()
        super().leaveEvent(event)

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if self._drag_position is None and not self.underMouse():
            self._timer.start()
        else:
            self._timer.stop()

    def hideEvent(self, event) -> None:
        self._timer.stop()
        super().hideEvent(event)

    def _advance(self) -> None:
        # Never repaint a hidden, hovered, or actively dragged globe.
        if not self.isVisible() or self.underMouse() or self._drag_position is not None:
            self._timer.stop()
            return
        # Gentle idle movement; user interaction remains in full control.
        self._rotation_y = (self._rotation_y + 0.009) % (math.pi * 2)
        self.update()

    def _rotate_by_drag(self, delta_x: int, delta_y: int) -> None:
        """Apply unbounded horizontal and vertical drag as full 360-degree rotations."""
        self._rotation_y = (self._rotation_y + delta_x * 0.009) % (math.pi * 2)
        self._rotation_x = (self._rotation_x + delta_y * 0.009) % (math.pi * 2)
        self.update()

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self._drag_position = event.position().toPoint()
            self.setCursor(Qt.CursorShape.ClosedHandCursor)
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event) -> None:
        if self._drag_position is not None and event.buttons() & Qt.MouseButton.LeftButton:
            position = event.position().toPoint()
            delta = position - self._drag_position
            self._drag_position = position
            self._rotate_by_drag(delta.x(), delta.y())
            event.accept()
            return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self._drag_position is not None:
            self._drag_position = None
            self.setCursor(Qt.CursorShape.OpenHandCursor)
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        diameter = min(self.width(), self.height()) - 18
        if diameter <= 0:
            return
        x = (self.width() - diameter) / 2
        y = (self.height() - diameter) / 2
        bounds = QRectF(x, y, diameter, diameter)
        center_x, center_y = bounds.center().x(), bounds.center().y()
        radius = diameter / 2
        sphere = QPainterPath()
        sphere.addEllipse(bounds)
        painter.setClipPath(sphere)

        gradient = QRadialGradient(
            center_x - radius * 0.30, center_y - radius * 0.34, radius * 1.45
        )
        gradient.setColorAt(0.0, QColor("#ffffff"))
        gradient.setColorAt(0.68, QColor("#e5e5e5"))
        gradient.setColorAt(1.0, QColor("#b9b9b9"))
        painter.fillPath(sphere, gradient)

        # Rotation trigonometry is constant for this paint. Reuse projected
        # coordinates when adjacent country polygons share boundary vertices.
        sin_x, cos_x = math.sin(self._rotation_x), math.cos(self._rotation_x)
        projection_cache: dict[tuple[float, float], tuple[QPointF, float]] = {}

        def project(longitude: float, latitude: float):
            key = (longitude, latitude)
            cached = projection_cache.get(key)
            if cached is not None:
                return cached
            lon = math.radians(longitude) + self._rotation_y
            lat = math.radians(latitude)
            sin_lat, cos_lat = math.sin(lat), math.cos(lat)
            sin_lon, cos_lon = math.sin(lon), math.cos(lon)
            px = cos_lat * sin_lon
            py = sin_lat * cos_x - cos_lat * cos_lon * sin_x
            depth = sin_lat * sin_x + cos_lat * cos_lon * cos_x
            result = (QPointF(center_x + radius * px, center_y - radius * py), depth)
            projection_cache[key] = result
            return result

        # Subtle latitude / longitude guides sit behind country borders.
        painter.setPen(QPen(QColor(95, 95, 95, 45), 0.7))
        for latitude in (-60, -30, 0, 30, 60):
            path = QPainterPath()
            started = False
            for longitude in range(-180, 181, 4):
                point, depth = project(longitude, latitude)
                if depth >= 0:
                    if not started:
                        path.moveTo(point)
                        started = True
                    else:
                        path.lineTo(point)
            if started:
                painter.drawPath(path)
        for longitude in range(-150, 180, 30):
            path = QPainterPath()
            started = False
            for latitude in range(-88, 89, 3):
                point, depth = project(longitude, latitude)
                if depth >= 0:
                    if not started:
                        path.moveTo(point)
                        started = True
                    else:
                        path.lineTo(point)
            if started:
                painter.drawPath(path)

        country_fill = QColor("#d0d0d0")
        # Stronger borders keep neighboring countries distinct at dashboard scale.
        country_edge = QColor("#505967")
        painter.setPen(QPen(country_edge, 0.9))
        painter.setBrush(country_fill)
        labels = []
        for country in COUNTRY_DATA:
            largest_ring = None
            largest_size = 0
            for ring in country.get("polygons", []):
                if len(ring) < 4:
                    continue
                path = QPainterPath()
                visible = []
                for longitude, latitude in ring:
                    point, depth = project(longitude, latitude)
                    if depth >= -0.015:
                        visible.append(point)
                if len(visible) < 3:
                    continue
                path.moveTo(visible[0])
                for point in visible[1:]:
                    path.lineTo(point)
                path.closeSubpath()
                painter.drawPath(path)
                if len(ring) > largest_size:
                    largest_ring, largest_size = ring, len(ring)
            if largest_ring and country.get("rank", 9) <= 5 and country.get("pop", 0) >= 8_000_000:
                lon = sum(point[0] for point in largest_ring[:-1]) / max(1, len(largest_ring) - 1)
                lat = sum(point[1] for point in largest_ring[:-1]) / max(1, len(largest_ring) - 1)
                label_point, depth = project(lon, lat)
                if depth > 0.38:
                    labels.append((depth, label_point, country.get("name", "")))

        # Add readable labels only when they fit inside the visible globe and do
        # not collide with a label already placed at a higher front-facing depth.
        painter.setPen(QPen(QColor("#263445"), 1))
        font = painter.font()
        font.setPointSizeF(6.2)
        painter.setFont(font)
        placed_label_rects = []
        for _depth, point, name in sorted(labels, key=lambda item: item[0], reverse=True):
            name = str(name).strip()
            if not name:
                continue
            metrics = painter.fontMetrics()
            label_width = metrics.horizontalAdvance(name) + 8
            label_height = metrics.height() + 4
            label_rect = QRectF(
                point.x() - label_width / 2,
                point.y() - label_height / 2,
                label_width,
                label_height,
            )
            if not bounds.adjusted(3, 3, -3, -3).contains(label_rect):
                continue
            if any(label_rect.adjusted(-3, -2, 3, 2).intersects(existing) for existing in placed_label_rects):
                continue
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(255, 255, 255, 205))
            painter.drawRoundedRect(label_rect, 2.5, 2.5)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.setPen(QPen(QColor("#263445"), 1))
            painter.drawText(label_rect, Qt.AlignmentFlag.AlignCenter, name)
            placed_label_rects.append(label_rect.adjusted(-3, -2, 3, 2))

        painter.setClipping(False)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.setPen(QPen(QColor("#555555"), 1.1))
        painter.drawEllipse(bounds)


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("IPVerity | IP Intelligence & Quality Analysis")
        self.setWindowIcon(_create_window_icon())
        self.resize(1280, 820)
        self.setMinimumSize(1000, 680)
        self._thread: QThread | None = None
        self._worker: QObject | None = None
        # Keep every generic worker alive and discoverable. Several independent
        # tabs can launch tasks at the same time, so a single _thread/_worker
        # slot is not a sufficient lifecycle registry.
        self._background_tasks: dict[int, tuple[QThread, QObject]] = {}
        self._proxy_results: list[dict[str, Any]] = []
        self._proxy_live_pending: list[dict[str, Any]] = []
        self._proxy_live_timer = QTimer(self)
        self._proxy_live_timer.setSingleShot(True)
        self._proxy_live_timer.setInterval(100)
        self._proxy_live_timer.timeout.connect(self.flush_proxy_live_results)
        # Rebuild large filtered tables in bounded UI-thread slices so input,
        # navigation and repaint events continue to be serviced between batches.
        self._proxy_render_timer = QTimer(self)
        self._proxy_render_timer.setSingleShot(True)
        self._proxy_render_timer.setInterval(1)
        self._proxy_render_timer.timeout.connect(self._render_proxy_filter_chunk)
        self._proxy_render_queue: list[dict[str, Any]] = []
        self._proxy_render_index = 0
        self._history_refresh_worker: _HistoryRefreshWorker | None = None
        self._history_refresh_generation = 0
        self._history_refresh_pending = False
        self._history_refresh_request: dict[str, Any] | None = None
        self._last_lookup_result: dict[str, Any] | None = None
        self._news_thread: QThread | None = None
        self._news_worker: NewsFeedWorker | None = None
        self._cloudflare_usage_worker: _CloudflareUsageWorker | None = None
        self._license_status_worker: _LicenseStatusWorker | None = None
        self._support_email_thread: QThread | None = None
        self._support_email_worker: SupportEmailWorker | None = None
        self._support_email_delivery_requested_while_running = False
        self.preferences = load_preferences()
        self._license_active = False
        self._license_info: dict[str, Any] = {}
        self._update_check_worker: _UpdateCheckWorker | None = None
        self._update_download_worker: _UpdateDownloadWorker | None = None
        self._last_update_prompted_version = ""
        self._build_ui()
        # Do not contact licensing, update, news, or support services until the
        # current Privacy & Terms notice has been explicitly accepted.
        self._update_check_timer = QTimer(self)
        self._update_check_timer.setInterval(10 * 60 * 1000)
        self._update_check_timer.timeout.connect(self._check_for_updates)
        self._license_check_timer = QTimer(self)
        self._license_check_timer.setSingleShot(True)
        self._license_check_timer.timeout.connect(self._run_daily_license_check)
        self._support_email_retry_timer = QTimer(self)
        self._support_email_retry_timer.setInterval(5 * 60 * 1000)
        self._support_email_retry_timer.timeout.connect(self._deliver_pending_support_emails)
        self._news_timer = QTimer(self)
        self._news_timer.setInterval(15 * 60 * 1000)
        self._news_timer.timeout.connect(self.start_news_refresh)
        self._policy_services_started = False
        if self._policy_is_accepted():
            self._start_policy_services()

    def _policy_is_accepted(self) -> bool:
        """Return whether this installation accepted the current notice version."""
        return (
            self.preferences.get("policy_accepted_version")
            == "2026-12-09-policy-v1"
        )

    def _start_policy_services(self) -> None:
        """Start online services once, and only after current-policy acceptance."""
        if (
            not self._policy_is_accepted()
            or getattr(self, "_is_shutting_down", False)
            or getattr(self, "_policy_services_started", False)
        ):
            return
        self._policy_services_started = True
        self._refresh_license_status()
        self._update_check_timer.start()
        QTimer.singleShot(8000, self._check_for_updates)
        self._schedule_daily_license_check()
        self._support_email_retry_timer.start()
        self._news_timer.start()
        self.start_news_refresh()

    def check_for_updates_manually(self) -> None:
        """Run an on-demand update check even when automatic checks are disabled."""
        self._check_for_updates(manual=True)

    def _check_for_updates(self, manual: bool = False) -> None:
        """Check the private update channel without blocking the desktop UI."""
        if not self._policy_is_accepted():
            if manual:
                self.settings_status.setText("Accept the current Privacy Notice and Terms before checking updates.")
            return
        if not manual and not self.preferences.get("update_checks_enabled", True):
            return
        if getattr(self, "_is_shutting_down", False):
            return
        worker = self._update_check_worker
        if worker is not None and worker.isRunning():
            return
        try:
            token = get_private_device_token()
        except Exception as exc:
            if manual:
                self.settings_status.setText("Update check unavailable: " + str(exc)[:180])
            return
        if not token:
            if manual:
                self.settings_status.setText("Activate this PC to check for private software updates.")
            return
        if manual:
            self.check_updates_button.setEnabled(False)
            self.settings_status.setText("Checking for IPVerity updates securely…")
        worker = _UpdateCheckWorker(token, self)
        self._update_check_worker = worker
        worker.succeeded.connect(lambda result, is_manual=manual: self._handle_update_check(result, manual=is_manual))
        worker.failed.connect(lambda message, is_manual=manual: self._manual_update_check_failed(message) if is_manual else None)
        worker.finished.connect(lambda: setattr(self, "_update_check_worker", None))
        worker.finished.connect(lambda: self.check_updates_button.setEnabled(True) if hasattr(self, "check_updates_button") else None)
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def show_update_release_history(self) -> None:
        """Load the authenticated release history without blocking the Settings page."""
        if getattr(self, "_is_shutting_down", False):
            return
        try:
            token = get_private_device_token()
        except Exception as exc:
            QMessageBox.warning(self, "Release history unavailable", str(exc)[:240])
            return
        if not token:
            QMessageBox.information(self, "Release history", "Activate this PC to view private software release history.")
            return
        worker = getattr(self, "_update_history_worker", None)
        if worker is not None and worker.isRunning():
            return
        self.update_history_button.setEnabled(False)
        self.settings_status.setText("Loading IPVerity release history…")
        worker = _UpdateHistoryWorker(token, self)
        self._update_history_worker = worker
        worker.succeeded.connect(self._show_update_release_history)
        worker.failed.connect(lambda message: QMessageBox.warning(self, "Release history unavailable", message))
        worker.finished.connect(lambda: setattr(self, "_update_history_worker", None))
        worker.finished.connect(lambda: self.update_history_button.setEnabled(True) if hasattr(self, "update_history_button") else None)
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def _show_update_release_history(self, releases: list) -> None:
        if not releases:
            QMessageBox.information(self, "IPVerity Release History", "No published releases are available yet.")
            return
        lines = []
        for release in releases[:20]:
            version = str(release.get("version") or "Unknown")
            published = str(release.get("published_at") or "Publication date unavailable")
            if published != "Publication date unavailable":
                try:
                    published = datetime.fromisoformat(published.replace("Z", "+00:00")).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                except (ValueError, TypeError):
                    pass
            current = "  [CURRENT]" if release.get("current") else ""
            notes = str(release.get("notes") or "No release notes provided.")[:600]
            lines.append("IPVerity " + version + current + "\n" + published + "\n" + notes)
        QMessageBox.information(self, "IPVerity Release History", "\\n\\n".join(lines))

    def _manual_update_check_failed(self, message: str) -> None:
        if hasattr(self, "settings_status"):
            self.settings_status.setText("Update check failed: " + str(message)[:180])

    def _handle_update_check(self, result: dict, manual: bool = False) -> None:
        if not result.get("available"):
            if manual:
                current = str(result.get("version") or APP_VERSION)
                self.settings_status.setText("You are using the latest available version (" + current + ").")
            return
        if manual:
            self.settings_status.setText("A new IPVerity release is available. Review the update prompt.")
        version = str(result.get("version") or "")
        revision = int(result.get("revision") or 1)
        update_identity = version + ":" + str(revision)
        if not version or update_identity == self._last_update_prompted_version:
            return
        self._last_update_prompted_version = update_identity
        notes = str(result.get("notes") or "Performance, security and stability improvements.")
        if result.get("required"):
            QMessageBox.warning(
                self, "Required IPVerity Update",
                "<h3>IPVerity " + html.escape(version) + " is required</h3>"
                "<p>This version is below the minimum supported version. Update now to continue receiving service.</p>"
                "<p>" + html.escape(notes).replace("\n", "<br>") + "</p>",
            )
            self._start_update_download(version, str(result.get("sha256") or ""))
            return
        answer = QMessageBox.question(
            self, "IPVerity Update Available",
            "<h3>IPVerity " + html.escape(version) + " is available</h3>"
            "<p>Current version: " + html.escape(APP_VERSION) + "</p>"
            "<p>" + html.escape(notes).replace("\n", "<br>") + "</p>"
            "<p>Download and install this update now? Your lookup history, settings and license will be kept.</p>",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if answer == QMessageBox.StandardButton.Yes:
            self._start_update_download(version, str(result.get("sha256") or ""))

    def _start_update_download(self, version: str, checksum: str) -> None:
        if getattr(self, "_is_shutting_down", False):
            return
        try:
            token = get_private_device_token()
        except Exception as exc:
            QMessageBox.warning(self, "Update unavailable", str(exc))
            return
        if not token:
            QMessageBox.warning(self, "Update unavailable", "Reconnect IPVerity with its activation key before updating.")
            return
        worker = self._update_download_worker
        if worker is not None and worker.isRunning():
            return
        self._pending_update_version = str(version)
        self._pending_update_checksum = str(checksum)
        worker = _UpdateDownloadWorker(token, version, checksum, self)
        self._update_download_worker = worker
        worker.succeeded.connect(self._launch_downloaded_update)
        worker.failed.connect(self._handle_update_download_failure)
        worker.finished.connect(lambda: setattr(self, "_update_download_worker", None))
        worker.finished.connect(worker.deleteLater)
        self.statusBar().showMessage("Downloading and verifying IPVerity " + version + "…")
        worker.start()

    def _handle_update_download_failure(self, message: str) -> None:
        """Offer a safe retry after a failed download or checksum validation."""
        self.statusBar().showMessage("Update download failed. Your installed version has not been changed.")
        answer = QMessageBox.question(
            self,
            "Update download failed",
            str(message)[:500] + "\\n\\nNo installer was launched. Would you like to retry the download?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if answer == QMessageBox.StandardButton.Yes:
            version = str(getattr(self, "_pending_update_version", ""))
            checksum = str(getattr(self, "_pending_update_checksum", ""))
            if version and checksum:
                self._start_update_download(version, checksum)

    def _launch_downloaded_update(self, installer_path: str) -> None:
        try:
            if not getattr(sys, "frozen", False):
                QDesktopServices.openUrl(QUrl.fromLocalFile(installer_path))
                self.statusBar().showMessage("Update installer opened. Install it to update this development build.")
                return
            def ps_quote(value: str) -> str:
                return "'" + str(value).replace("'", "''") + "'"
            installer = ps_quote(installer_path)
            application = ps_quote(sys.executable)
            expected_version = ps_quote(str(getattr(self, "_pending_update_version", "")))
            command = (
                "$ErrorActionPreference='Stop'; "
                "$logDir=Join-Path $env:LOCALAPPDATA 'IPVerity'; "
                "New-Item -ItemType Directory -Force -Path $logDir | Out-Null; "
                "$log=Join-Path $logDir 'update-install.log'; "
                "$expected=" + expected_version + "; "
                "try { "
                "Start-Sleep -Seconds 2; "
                "$setup=Start-Process -FilePath " + installer +
                " -ArgumentList @('/SILENT','/SUPPRESSMSGBOXES','/NORESTART') -PassThru; "
                "$setup.WaitForExit(); "
                "if ($setup.ExitCode -ne 0) { throw ('Installer exited with code ' + $setup.ExitCode) }; "
                "if (-not (Test-Path -LiteralPath " + application + ")) { throw 'Installed application executable was not found' }; "
                "$actual=(Get-Item -LiteralPath " + application + ").VersionInfo.ProductVersion; "
                "if (($actual -ne $expected) -and ($actual -ne ($expected + '.0'))) { "
                "throw ('Installed version verification failed. Expected ' + $expected + ', found ' + $actual) "
                "}; "
                "Add-Content -LiteralPath $log -Value ((Get-Date -Format o) + ' SUCCESS expected=' + $expected + ' actual=' + $actual); "
                "Start-Process -FilePath " + application + " "
                "} catch { "
                "$message=$_.Exception.Message; "
                "Add-Content -LiteralPath $log -Value ((Get-Date -Format o) + ' FAILED expected=' + $expected + ' error=' + $message); "
                "Add-Type -AssemblyName PresentationFramework; "
                "[System.Windows.MessageBox]::Show(('IPVerity update failed. ' + $message + [Environment]::NewLine + 'Diagnostic log: ' + $log), 'IPVerity Update Failed', 'OK', 'Warning') | Out-Null; "
                "}"
            )
            subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", command],
                close_fds=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            self.statusBar().showMessage("Update installer started. IPVerity will restart after installation.")
            QTimer.singleShot(700, QApplication.quit)
        except OSError as exc:
            QMessageBox.warning(self, "Update installer could not start", str(exc))

    def _shutdown_background_workers(self) -> list[QThread]:
        """Return every known live QThread owned by the window, without duplicates."""
        candidates = [
            getattr(self, name, None)
            for name in (
                "_support_email_thread", "_news_thread", "_thread",
                "_dashboard_refresh_worker", "_proxy_analytics_worker", "_history_refresh_worker",
                "_provider_logo_worker", "_update_check_worker",
                "_update_history_worker", "_update_download_worker", "_license_status_worker",
                "_support_chat_worker", "_cloudflare_usage_worker",
                "_location_map_worker", "_lookup_worker", "_proxy_worker",
                "_proxy_thread", "_bulk_email_worker", "_ffraud_email_worker",
                "_auth_proxy_worker",
            )
        ]
        # Discover every QObject-owned QThread as well as explicitly
        # registered workers. This keeps shutdown safe when new tabs/features
        # introduce a worker but forget to extend the legacy registry.
        try:
            candidates.extend(self.findChildren(QThread))
        except RuntimeError:
            logging.getLogger("ipverity.shutdown").exception(
                "Could not enumerate child background workers"
            )
        candidates.extend(getattr(self, "_news_article_workers", []))
        candidates.extend(
            thread for thread, _worker in getattr(self, "_background_tasks", {}).values()
        )
        running: list[QThread] = []
        seen: set[int] = set()
        for worker in candidates:
            if worker is None or id(worker) in seen:
                continue
            seen.add(id(worker))
            try:
                if worker.isRunning():
                    running.append(worker)
            except RuntimeError:
                # Qt has already deleted this finished worker's C++ object.
                continue
        return running

    def _stop_background_timers_for_shutdown(self) -> None:
        """Prevent periodic callbacks from starting new workers during shutdown."""
        self._is_shutting_down = True
        # Stop all child timers, including debounced table filters and
        # live-result render timers. Keep explicit references as a fallback
        # for timers that were created without this window as their QObject parent.
        timers = []
        try:
            timers.extend(self.findChildren(QTimer))
        except RuntimeError:
            logging.getLogger("ipverity.shutdown").exception(
                "Could not enumerate child timers"
            )
        timers.extend(
            getattr(self, name, None)
            for name in (
                "_history_render_timer", "_dashboard_investigation_render_timer", "_proxy_analytics_render_timer", "_dashboard_render_timer", "_bulk_email_render_timer", "_timer", "_proxy_live_timer", "_proxy_filter_timer", "_proxy_render_timer",
                "_support_email_retry_timer", "_update_check_timer",
                "_license_check_timer", "_news_timer",
            )
        )
        seen_timers: set[int] = set()
        for timer in timers:
            if timer is None or id(timer) in seen_timers:
                continue
            seen_timers.add(id(timer))
            try:
                timer.stop()
            except RuntimeError:
                # Ignore Qt timers whose owning C++ object was already deleted.
                continue

    def closeEvent(self, event) -> None:
        """Wait asynchronously for all active workers before destroying the window."""
        self._stop_background_timers_for_shutdown()
        running = self._shutdown_background_workers()
        if running:
            event.ignore()
            if not getattr(self, "_close_after_background_workers", False):
                self._close_after_background_workers = True
                self.statusBar().showMessage(
                    "Closing IPVerity safely after background tasks finish…"
                )
                for worker in running:
                    try:
                        if isinstance(worker, LocationMapWorker):
                            worker.requestInterruption()
                        worker.finished.connect(self._close_when_background_workers_done)
                    except RuntimeError:
                        continue
            return
        event.accept()

    def _close_when_background_workers_done(self) -> None:
        if self._shutdown_background_workers():
            return
        self._close_after_background_workers = False
        self.close()

    def _close_after_support_email_worker(self) -> None:
        self._close_after_support_email = False
        self.close()

    def _scroll_page(self, page: QWidget) -> QScrollArea:
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.Shape.NoFrame)
        area.setAlignment(Qt.AlignmentFlag.AlignTop)
        area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        if page.layout() is not None:
            page.layout().setContentsMargins(22, 20, 22, 26)
            page.layout().setSpacing(max(14, page.layout().spacing()))
        area.setWidget(page)
        return area

    def _build_ui(self) -> None:
        root = QWidget()
        root_layout = QVBoxLayout(root)
        root_layout.setContentsMargins(28, 24, 28, 24)
        root_layout.setSpacing(18)

        header = QHBoxLayout()
        brand = QVBoxLayout()
        title = QLabel("IPVerity")
        title.setObjectName("brandTitle")
        subtitle = QLabel("IP INTELLIGENCE & QUALITY ANALYSIS")
        subtitle.setObjectName("muted")
        brand.addWidget(title)
        brand.addWidget(subtitle)
        header.addLayout(brand)
        brand_icon = QLabel()
        brand_icon.setPixmap(_create_window_icon().pixmap(42, 42))
        brand_icon.setFixedSize(46, 46)
        header.insertWidget(0, brand_icon)
        header.addStretch()
        header.addWidget(QLabel("Theme"))
        self.theme_selector = QComboBox()
        self.theme_selector.addItems(["Light", "Dark"])
        self.theme_selector.setCurrentText(self.preferences.get("theme", "Light"))
        self.theme_selector.currentTextChanged.connect(self.apply_theme)
        header.addWidget(self.theme_selector)
        tagline = QLabel("CHECK. ANALYZE. TRUST.")
        tagline.setObjectName("tagline")
        header.addWidget(tagline)
        root_layout.addLayout(header)

        # First-install privacy notice: remains visible until explicit acceptance,
        # then the versioned consent is saved locally and never asked again.
        self.consent_banner = QFrame()
        self.consent_banner.setObjectName("panel")
        consent_layout = QHBoxLayout(self.consent_banner)
        consent_text = QLabel(
            "PRIVACY NOTICE  ·  Lookup history and support history stay on this PC. Your latest support chat messages are sent to Cloudflare Workers AI to generate online replies. "
            "When a support ticket closes, your saved contact details and full transcript are emailed to cypherXSamii@gmail.com. External IP/news services receive feature requests. Read Privacy & Terms before continuing."
        )
        consent_text.setWordWrap(True)
        consent_text.setObjectName("muted")
        consent_layout.addWidget(consent_text, 1)
        self.consent_agree_button = QPushButton("Agree & Continue")
        self.consent_agree_button.clicked.connect(self.accept_first_run_policy)
        consent_layout.addWidget(self.consent_agree_button)
        self.consent_banner.hide()
        root_layout.addWidget(self.consent_banner)

        tabs = QTabWidget()
        tabs.addTab(self._scroll_page(self._build_dashboard_tab()), "Dashboard")
        tabs.addTab(self._scroll_page(self._build_news_tab()), "Security News")
        tabs.addTab(self._scroll_page(self._build_lookup_tab()), "IP Lookup")
        tabs.addTab(self._scroll_page(self._build_proxy_detector_tab()), "Proxy Detector")
        tabs.addTab(self._scroll_page(self._build_history_tab()), "Previous Lookups")
        tabs.addTab(self._scroll_page(self._build_proxy_quality_tab()), "Daily Proxy Connectivity & Exit-IP Risk")
        tabs.addTab(self._scroll_page(self._build_network_analysis_tab()), "Country / ASN / Network")
        tabs.addTab(self._scroll_page(self._build_proxy_tab()), "Bulk Proxy Checker")
        tabs.addTab(self._scroll_page(self._build_auth_proxy_tab()), "Auth Proxy Extractor")
        tabs.addTab(self._scroll_page(self._build_email_validator_tab()), "Email Validator")
        tabs.addTab(self._scroll_page(self._build_reports_tab()), "Reports")
        self.help_page_widget = self._scroll_page(self._build_help_tab())
        tabs.addTab(self.help_page_widget, "Help")
        self.settings_page_widget = self._scroll_page(self._build_settings_tab())
        tabs.addTab(self.settings_page_widget, "Settings")
        self.bulk_email_page_widget = self._scroll_page(self._build_bulk_email_tab())
        tabs.addTab(self.bulk_email_page_widget, "Bulk Email Checker")
        support_page = self._scroll_page(self._build_support_tab())
        self.support_dialog = QDialog(self)
        self.support_dialog.setWindowTitle("IPVerity Support")
        self.support_dialog.setWindowIcon(self.windowIcon())
        self.support_dialog.setStyleSheet(
            "QDialog { background:#ffffff; color:#000000; }"
        )
        self.support_dialog.setWindowFlags(
            Qt.WindowType.Dialog | Qt.WindowType.WindowMinimizeButtonHint | Qt.WindowType.WindowCloseButtonHint
        )
        self.support_dialog.setMinimumSize(360, 420)
        self._resize_support_dialog()
        support_dialog_layout = QVBoxLayout(self.support_dialog)
        support_dialog_layout.setContentsMargins(8, 8, 8, 8)
        support_dialog_layout.addWidget(support_page)
        support_quick_button = _DraggableAssistantButton(root)
        support_quick_button.setObjectName("supportQuickAccessButton")
        support_quick_button.setToolTip("Open IPVerity Support. Drag to reposition.")
        support_quick_button.setFixedSize(58, 58)
        support_quick_button.setCursor(Qt.CursorShape.OpenHandCursor)
        support_quick_button.setStyleSheet(
            "QPushButton#supportQuickAccessButton { border-radius: 29px; background: #ffffff; "
            "border: 2px solid #000000; }"
            "QPushButton#supportQuickAccessButton:hover { background: #f2f2f2; }"
        )
        support_quick_button.clicked.connect(self.toggle_support_dialog)
        self.main_tabs = tabs
        self.main_tabs.setEnabled(True)
        self.main_tabs.currentChanged.connect(self._handle_main_tab_changed)
        # Keep the existing page widgets but replace the crowded tab strip with grouped navigation.
        self.main_tabs.tabBar().hide()
        self.main_tabs.tabBar().setTabVisible(5, False)   # Daily Proxy Connectivity is retired.
        self.main_tabs.tabBar().setTabVisible(11, False)  # Help is available from the utility links.
        nav_frame = QFrame()
        nav_frame.setObjectName("panel")
        nav_layout = QHBoxLayout(nav_frame)
        nav_layout.setContentsMargins(8, 5, 8, 5)
        nav_layout.setSpacing(6)
        nav_style = (
            "QToolButton { color:#26364b; "
            "background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #ffffff, stop:1 #e8eef6); "
            "border:1px solid #c5d0df; border-bottom:3px solid #9aa9bc; border-radius:8px; "
            "padding:9px 12px; font-size:12px; font-weight:650; }"
            "QToolButton:hover { color:#991b1b; border-color:#dc7777; "
            "background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #fffafa, stop:1 #fee2e2); }"
            "QToolButton:pressed { border-bottom-width:1px; padding-top:11px; padding-bottom:7px; }"
            "QToolButton::menu-indicator { image:none; width:0px; }"
        )
        def add_page_nav(label: str, page_index: int) -> None:
            button = AnimatedNavigationButton()
            button.setObjectName("mainNavigationButton")
            button.setText(label)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.setStyleSheet(nav_style)
            button.setToolTip("Open " + label)
            button.clicked.connect(lambda checked=False, index=page_index: self.main_tabs.setCurrentIndex(index))
            nav_layout.addWidget(button)
        def add_group_nav(label: str, entries: list[tuple[str, int]]) -> None:
            button = AnimatedNavigationButton()
            button.setObjectName("mainNavigationButton")
            button.setText(label)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.setStyleSheet(nav_style)
            button.setToolTip("Hover to open " + label + " pages")
            menu = QMenu(button)
            for entry_label, page_index in entries:
                action = menu.addAction(entry_label)
                action.triggered.connect(lambda checked=False, index=page_index: self.main_tabs.setCurrentIndex(index))
            button.setMenu(menu)
            nav_layout.addWidget(button)
        add_page_nav("Dashboard", 0)
        add_page_nav("Security News", 1)
        add_group_nav("IP Lookup", [("IP Lookup", 2), ("Proxy Detector", 3), ("Previous Lookups", 4)])
        add_group_nav("Bulk Proxy", [("Bulk Proxy Checker", 7), ("Auth Proxy Extractor", 8), ("Country / ASN / Network", 6)])
        add_group_nav("Email Validator", [("Email Validator", 9), ("Bulk Email Checker", 13)])
        add_group_nav("Reports", [("Custom Reports", 10)])
        add_page_nav("Settings", 12)
        nav_layout.addStretch(1)
        root_layout.addWidget(nav_frame)
        utility_row = QHBoxLayout()
        utility_row.setSpacing(4)
        def utility_link(label: str, callback) -> None:
            link = QPushButton(label)
            link.setObjectName("utilityLink")
            link.setFlat(True)
            link.setCursor(Qt.CursorShape.PointingHandCursor)
            link.setStyleSheet("QPushButton { color:#52647a; border:0; padding:2px 7px; font-size:10px; } QPushButton:hover { color:#b91c1c; text-decoration:underline; }")
            link.clicked.connect(callback)
            utility_row.addWidget(link)
        utility_link("&About", self.show_about)
        utility_link("&Privacy", self.show_privacy_notice)
        utility_link("&Terms", self.show_terms_of_use)
        utility_link("&Contact", self.show_contact_dialog)
        utility_link("&User Guide", self._show_user_guide_dialog)
        utility_row.addStretch(1)
        root_layout.addLayout(utility_row)
        root_layout.addWidget(tabs)
        footer = QLabel(
            f"© 2026 CypherX Samii Company. All rights reserved.  |  "
            f"IPVerity {APP_VERSION}  |  Support: cypherXSamii@gmail.com  |  WhatsApp: +92 339 3817860"
        )
        footer.setObjectName("appFooter")
        footer.setWordWrap(True)
        root_layout.addWidget(footer)
        self.setCentralWidget(root)
        QTimer.singleShot(0, self._position_support_button)
        support_quick_button.raise_()
        self.support_quick_button = support_quick_button
        self.support_toast = QFrame(root)
        self.support_toast.setObjectName("supportNotificationToast")
        self.support_toast.setStyleSheet("QFrame#supportNotificationToast { background: #ffffff; border: 1px solid #3976c8; border-radius: 10px; }")
        toast_layout = QHBoxLayout(self.support_toast)
        toast_layout.setContentsMargins(10, 8, 8, 8)
        self.support_toast_message = QPushButton("New support message")
        self.support_toast_message.setMinimumWidth(240)
        self.support_toast_message.setMaximumWidth(420)
        self.support_toast_message.setCursor(Qt.CursorShape.PointingHandCursor)
        self.support_toast_message.setStyleSheet("QPushButton { text-align: left; border: 0; background: transparent; color: #172b4d; padding: 4px; }")
        self.support_toast_message.clicked.connect(self._open_support_from_toast)
        toast_layout.addWidget(self.support_toast_message, 1)
        toast_close = QPushButton("×")
        toast_close.setFixedSize(26, 26)
        toast_close.setToolTip("Dismiss notification")
        toast_close.clicked.connect(self._hide_support_toast)
        toast_layout.addWidget(toast_close)
        self.support_toast.hide()
        self.support_toast_timer = QTimer(self)
        self.support_toast_timer.setSingleShot(True)
        self.support_toast_timer.timeout.connect(self._hide_support_toast)

        self._support_toast_ticket_id: str | None = None
        self._support_human_contact_followup = False
        self._support_human_contact_followup_sent = False
        self.apply_theme(self.preferences.get("theme", "Light"))
        if self.preferences.get("policy_accepted_version") != "2026-12-09-policy-v1":
            QTimer.singleShot(0, self._show_first_run_policy)
        elif not self._license_active:
            self.main_tabs.setCurrentWidget(self.settings_page_widget)
        self.statusBar().showMessage("Local history enabled")
        self.refresh_dashboard()
        self.refresh_proxy_analytics()


    def _show_user_guide_dialog(self) -> None:
        """Open the complete, scrollable guide without depending on a PDF viewer."""
        source = self.help_page_widget.widget() if hasattr(self, "help_page_widget") else None
        original = source.findChild(QTextEdit) if source is not None else None
        dialog = QDialog(self)
        dialog.setWindowTitle("IPVerity — Practical User Guide")
        dialog.resize(980, 720)
        layout = QVBoxLayout(dialog)
        guide = QTextEdit()
        guide.setReadOnly(True)
        guide.setAcceptRichText(True)
        if original is not None and original.toHtml().strip():
            guide.setHtml(original.toHtml())
        else:
            guide.setHtml(
                "<h1>IPVerity Practical User Guide</h1>"
                "<p>The in-app guide content could not be loaded. "
                "Use the PDF export to create a complete copy, or contact support.</p>"
            )
        guide.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
        layout.addWidget(guide, 1)
        actions = QHBoxLayout()
        pdf_button = QPushButton("Export Guide with Screenshots (PDF)")
        pdf_button.clicked.connect(self._export_help_pdf)
        actions.addWidget(pdf_button)
        close_button = QPushButton("Close")
        close_button.clicked.connect(dialog.accept)
        actions.addWidget(close_button)
        layout.addLayout(actions)
        dialog.exec()

    def _export_help_pdf(self) -> None:
        """Create a validated PDF atomically and keep screenshot files out of the user's folder."""
        path, _ = QFileDialog.getSaveFileName(
            self, "Save IPVerity Practical User Guide", "IPVerity-Practical-User-Guide.pdf", "PDF files (*.pdf)"
        )
        if not path:
            return
        if not path.casefold().endswith(".pdf"):
            path += ".pdf"
        current_export = getattr(self, "_report_export_worker", None)
        if current_export is not None and current_export.isRunning():
            self.statusBar().showMessage("A report export is already running. Please wait.", 5000)
            return
        temporary_images: list[Path] = []
        temporary_dir = Path(tempfile.mkdtemp(prefix="ipverity-guide-"))
        guide_export_started = False
        original_tab = self.main_tabs.currentIndex()
        try:
            from reportlab.lib import colors
            from reportlab.lib.enums import TA_LEFT
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.units import mm
            from reportlab.platypus import SimpleDocTemplate, Paragraph as _ReportParagraph, Spacer, Image as ReportImage

            def Paragraph(text, style, *args, **kwargs):
                return _ReportParagraph(pdf_compatible_text(text), style, *args, **kwargs)

            styles = getSampleStyleSheet()
            styles.add(ParagraphStyle(
                name="IPVTitle", parent=styles["Title"],
                textColor=colors.HexColor("#b91c1c"), alignment=TA_LEFT,
            ))
            styles.add(ParagraphStyle(name="IPVBody", parent=styles["BodyText"], leading=15, spaceAfter=7))
            story = [
                Paragraph("IPVerity - Practical User Guide", styles["IPVTitle"]),
                Paragraph("IP Intelligence &amp; Quality Analysis | Published by CypherX Samii", styles["IPVBody"]),
                Paragraph("Support: cypherXSamii@gmail.com | WhatsApp: +92 339 3817860", styles["IPVBody"]),
                Spacer(1, 5 * mm),
            ]
            sections = [
                ("1. First launch and activation", "When IPVerity opens for the first time, read the Privacy &amp; Terms notice. Select Agree &amp; Continue to accept, or Close to leave protected features locked. To activate later, open Settings -> Activation Key, paste the key supplied by the IPVerity owner, then select Connect. One key is assigned to one PC. Security News and the User Guide remain available without activation."),
                ("2. Dashboard and globe", "Open Dashboard to review saved lookup and proxy activity. Use the activity-range selector to switch between 7 days, 30 days and all saved history. The globe rotates automatically; move the pointer over it to pause, move away to resume, and drag it with the mouse to rotate manually."),
                ("3. Security News", "Open Security News and choose a category or select Refresh news. News cards show publisher thumbnails when available. Select a headline to open its full report page. Use the fixed back arrow to return to the list. Read the publisher text and image when the feed provides them. At the bottom, select Open Original Site to visit the publisher or Ask AI to ask a question about the story."),
                ("4. IP Lookup", "Move the pointer over IP Lookup in the top navigation. Select IP Lookup from the menu. Enter one public IPv4 or IPv6 address and start the lookup. Review the consolidated result, approximate location, ASN/network details, risk indicators and source coverage. Use Reports when you want to include the result in a custom export."),
                ("5. Proxy Detector", "Move the pointer over IP Lookup and select Proxy Detector. Enter a proxy endpoint in a supported format. Add credentials only for a proxy you own or are authorized to test. Start the check and review connection status, response time, exit IP and available risk intelligence."),
                ("6. Previous Lookups", "Move the pointer over IP Lookup and select Previous Lookups. Search the saved records or use the date filters to narrow the list. Select a record to review it. Saved history is local to this PC; export important records before clearing history."),
                ("7. Bulk Proxy Checker", "Move the pointer over Bulk Proxy and select Bulk Proxy Checker. Paste a list or use the import control. Review invalid-line warnings, choose the available protocol, IP-version and risk filters, then start the batch. Watch progress and review the working, failed and unrated results. Export the results when complete."),
                ("8. Auth Proxy Extractor", "Move the pointer over Bulk Proxy and select Auth Proxy Extractor. Paste or import authorized proxy entries containing authentication details. Choose the output format and extraction options shown on screen, review the preview, then copy or export the extracted endpoints. Do not share proxy usernames or passwords."),
                ("9. Country / ASN / Network", "Move the pointer over Bulk Proxy and select Country / ASN / Network. Choose the available analysis range and comparison type. Review country, ASN and network totals and working percentages. Use this page to compare the saved proxy-test history, not as a live internet-wide census."),
                ("10. Email Validator", "Move the pointer over Email Validator and select Email Validator. Enter one address and select Check email intelligence. Review the fields returned by the connected service. A provider result is an indicator only; it does not prove that you own the address or have permission to contact it."),
                ("11. Bulk Email Checker", "Move the pointer over Email Validator and select Bulk Email Checker. Paste one address per line or choose Import TXT / CSV. Select Check Emails and watch the progress bar. Results are separated into Valid, Invalid and Unverified. Enter part of a domain in Domain filter to narrow the table. Use Copy Valid, Copy Invalid or Copy Unverified to copy that group, or Export CSV to save the results. Unverified means the provider did not confirm validity; it is not the same as invalid."),
                ("12. Custom Reports", "Move the pointer over Reports and select Custom Reports. Tick the sections to include: IP lookup history, proxy checker history, and proxy quality / country / ASN / network analytics. Choose the analytics time range. Select Build PDF Report for a formatted summary or Export CSV Data for the full tabular data. Use the Quick Export controls when you only need the latest IP lookup."),
                ("13. API Integrations and Settings", "Open Settings to view API integrations. Select a provider tile to read its setup steps and open the provider's official account page. Enter its API key in the provider dialog and use Validate &amp; Connect. Provider icons are shortcuts to their integration tiles; hover or focus a tile to read its name and purpose. Keep API keys private. Without an active product license, only the Activation Key controls are available."),
                ("14. Software updates", "IPVerity checks for private updates after startup and periodically while running. An active device license and internet connection are required. Review the version and release notes before accepting an update. The downloaded installer is SHA-256 verified before launch. Version 0.1.0 requires one manual installation of updater-enabled version 0.1.1; later versions can update through the private channel. Existing local application data is preserved during an in-place update."),
                ("15. About, Privacy, Terms and Contact", "Use the compact utility links under the main header to open About, Privacy, Terms, Contact or the User Guide. For support, email cypherXSamii@gmail.com or WhatsApp +92 339 3817860. Never send passwords, license-admin secrets, API keys, device tokens or proxy credentials."),
                ("16. Accuracy and authorized use", "Geolocation is approximate. Risk indicators are signals, not proof. Missing data is not a clean result. Bulk email results depend on the configured provider and may be Unverified. Only assess IP addresses, proxy endpoints and email addresses you own or are authorized to assess."),
            ]
            for heading, body in sections:
                story.append(Paragraph(heading, styles["Heading2"]))
                story.append(Paragraph(body, styles["IPVBody"]))
            story.extend([
                Spacer(1, 4 * mm),
                Paragraph("Practical screen reference", styles["Heading1"]),
                Paragraph(
                    "Screenshots below are captured from the installed IPVerity interface. "
                    "Use them to match each instruction to the correct screen and controls.",
                    styles["IPVBody"],
                ),
            ])
            screenshot_pages = (
                (0, "Dashboard"), (1, "Security News"), (2, "IP Lookup"),
                (3, "Proxy Detector"), (4, "Previous Lookups"),
                (6, "Country / ASN / Network"), (7, "Bulk Proxy Checker"),
                (8, "Auth Proxy Extractor"), (9, "Email Validator"),
                (10, "Custom Reports"), (12, "Settings and Activation"),
                (13, "Bulk Email Checker"),
            )
            for page_index, page_name in screenshot_pages:
                if page_index >= self.main_tabs.count():
                    continue
                self.main_tabs.setCurrentIndex(page_index)
                QApplication.processEvents()
                page_widget = self.main_tabs.currentWidget()
                if page_widget is None:
                    continue
                pixmap = page_widget.grab()
                if pixmap.isNull():
                    continue
                image_path = Path(temporary_dir) / f"guide-{page_index}.png"
                if not pixmap.save(str(image_path), "PNG"):
                    continue
                temporary_images.append(image_path)
                story.append(Paragraph(page_name, styles["Heading2"]))
                max_width, max_height = 174 * mm, 150 * mm
                scale = min(max_width / max(1, pixmap.width()), max_height / max(1, pixmap.height()))
                story.append(ReportImage(
                    str(image_path), width=pixmap.width() * scale, height=pixmap.height() * scale
                ))
                story.append(Spacer(1, 3 * mm))
            story.extend([
                Spacer(1, 4 * mm),
                Paragraph("Check. Analyze. Trust. - CypherX Samii", styles["IPVBody"]),
            ])
            self._start_report_export(
                "guide_pdf",
                {
                    "story": story,
                    "temporary_images": [str(item) for item in temporary_images],
                    "temporary_dir": str(temporary_dir),
                },
                path,
                "Practical user guide PDF saved · {path}",
            )
            guide_export_started = True
        except Exception as exc:
            QMessageBox.warning(
                self, "PDF export failed",
                "The User Guide PDF could not be completed. No incomplete PDF was saved. Details: "
                + str(exc)[:500],
            )
        finally:
            if not guide_export_started:
                for image_path in temporary_images:
                    try:
                        image_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                try:
                    temporary_dir.rmdir()
                except OSError:
                    pass
            self.main_tabs.setCurrentIndex(original_tab)
            QApplication.processEvents()

    def _position_support_button(self) -> None:
        button = getattr(self, "support_quick_button", None)
        root = self.centralWidget()
        if button is None or root is None:
            return
        button.setVisible(True)
        button.move(max(14, root.width() - button.width() - 22), max(14, root.height() - button.height() - 22))
        button.raise_()
        toast = getattr(self, "support_toast", None)
        if toast is not None and toast.isVisible():
            toast.adjustSize()
            toast.move(max(12, root.width() - toast.width() - 22), max(12, root.height() - button.height() - toast.height() - 34))
            toast.raise_()
        button.raise_()

    def _resize_support_dialog(self) -> None:
        """Keep the support window proportionate to the main app and visible on screen."""
        dialog = getattr(self, "support_dialog", None)
        if dialog is None:
            return
        screen = self.screen() or QApplication.primaryScreen()
        if screen is None:
            return
        available = screen.availableGeometry()
        max_width = max(320, available.width() - 40)
        max_height = max(380, available.height() - 60)
        width = min(max(int(self.width() * 0.50), 420), 760, max_width)
        height = min(max(int(self.height() * 0.82), 480), 820, max_height)
        dialog.setMinimumSize(min(360, max_width), min(420, max_height))
        dialog.resize(width, height)
        parent_center = self.frameGeometry().center()
        dialog.move(parent_center.x() - width // 2, parent_center.y() - height // 2)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._position_support_button()
        self._resize_support_dialog()

    def _play_support_sound(self, received: bool = False) -> None:
        """Play a native, non-intrusive operating-system notification sound."""
        if not self.preferences.get("notification_sound_enabled", True):
            return
        try:
            if sys.platform == "win32":
                import winsound
                winsound.MessageBeep(winsound.MB_ICONASTERISK if received else winsound.MB_OK)
            else:
                QApplication.beep()
        except Exception:
            QApplication.beep()

    def _hide_support_toast(self) -> None:
        timer = getattr(self, "support_toast_timer", None)
        if timer is not None:
            timer.stop()
        toast = getattr(self, "support_toast", None)
        if toast is not None:
            toast.hide()

    def _support_notification_text(self, warning: str, ticket_id: str | None = None) -> str:
        """Combine the latest assistant text with the ticket's inactivity/closure notice."""
        selected_ticket = ticket_id or getattr(self, "current_support_ticket_id", None)
        if selected_ticket:
            try:
                messages = recent_support_messages(limit=50, ticket_id=selected_ticket)
                latest = next(
                    (str(row.get("content") or "").strip() for row in reversed(messages)
                     if row.get("role") == "assistant" and str(row.get("content") or "").strip()),
                    "",
                )
                if latest:
                    return f"{latest[:115]} — {warning}"
            except (OSError, sqlite3.Error, ValueError):
                pass
        return warning

    def _show_support_toast(self, message: str, *, ticket_id: str | None = None) -> None:
        """Show a dismissible in-app notification tied to the originating ticket."""
        if not self.preferences.get("notifications_enabled", True):
            return
        dialog = getattr(self, "support_dialog", None)
        if dialog is not None and dialog.isVisible() and not dialog.isMinimized() and dialog.isActiveWindow():
            return
        toast = getattr(self, "support_toast", None)
        if toast is None:
            return
        self._support_toast_ticket_id = ticket_id or getattr(self, "current_support_ticket_id", None)
        visible_message = message.strip()
        self.support_toast_message.setText(visible_message[:200] + ("…" if len(visible_message) > 200 else ""))
        toast.adjustSize()
        root = self.centralWidget()
        button = getattr(self, "support_quick_button", None)
        if root is not None and button is not None:
            toast.move(max(12, root.width() - toast.width() - 22), max(12, root.height() - button.height() - toast.height() - 34))
        toast.show()
        toast.raise_()
        if button is not None:
            button.raise_()
        self.support_toast_timer.start(8000)

    def _open_support_from_toast(self) -> None:
        """Reopen the exact ticket that produced the notification without resetting timers."""
        ticket_id = self._support_toast_ticket_id or getattr(self, "current_support_ticket_id", None)
        self._hide_support_toast()
        self.open_support_dialog()
        if not ticket_id:
            return
        try:
            ticket = get_local_support_ticket(str(ticket_id))
            self.support_ticket_history.blockSignals(True)
            index = self.support_ticket_history.findData(str(ticket_id))
            if index >= 0:
                self.support_ticket_history.setCurrentIndex(index)
            self.support_ticket_history.blockSignals(False)
            self._load_support_history(str(ticket_id))
            is_active = (
                str(ticket_id) == getattr(self, "current_support_ticket_id", None)
                and ticket is not None and not ticket.get("closed_at")
                and not getattr(self, "_support_ticket_closed", False)
            )
            self.support_input.setEnabled(is_active)
            self.support_send_button.setEnabled(is_active)
            self.support_new_ticket_button.setVisible(not is_active)
            self.support_close_ticket_button.setVisible(is_active)
            self.support_ticket_label.setText(
                f"Current ticket: {ticket_id}" if is_active else f"Past ticket: {ticket_id}"
            )
            if not is_active:
                self.support_idle_notice.setText("This is a saved, read-only ticket. Start a new support ticket to continue.")
                self.support_idle_notice.show()
        except (OSError, sqlite3.Error, ValueError):
            self.statusBar().showMessage("The notified support ticket could not be reopened from local history.", 7000)
        finally:
            self.support_ticket_history.blockSignals(False)

    def toggle_support_dialog(self) -> None:
        """Use the persistent floating assistant control as an open/minimize toggle."""
        dialog = getattr(self, "support_dialog", None)
        if dialog is None:
            return
        if dialog.isVisible() and not dialog.isMinimized():
            dialog.hide()
        else:
            self.open_support_dialog()
        self._position_support_button()

    def open_support_dialog(self) -> None:
        if not self._policy_is_accepted():
            self.statusBar().showMessage("Please accept Privacy & Terms before using support.", 6000)
            return
        if not self.main_tabs.isEnabled():
            self.statusBar().showMessage("Please accept Privacy & Terms before using support.", 6000)
            return
        if not self._license_active:
            self.statusBar().showMessage("Activate IPVerity with a valid key before using Support.", 6000)
            return
        self.support_dialog.showNormal()
        self.support_dialog.raise_()
        self.support_dialog.activateWindow()

    def _policy_html(self) -> str:
        return (
            "<h1>IPVerity — Privacy Notice &amp; Terms of Service</h1>"
            "<p><b>Publisher:</b> CypherX Samii · <b>Effective:</b> 9 December 2026</p>"
            "<h2>Local data</h2><p>Preferences, lookup history, proxy-check history and support ticket history are stored locally under your Windows user profile. Optional provider credentials are stored using Windows Credential Manager where supported. Local data is designed to remain through upgrades and uninstall; back up important records.</p>"
            "<h2>Online requests</h2><p>IP lookup sends submitted IP addresses to relevant intelligence sources. Proxy checks send endpoints and required connection data to check services. Email validation sends the submitted address to its validation service. News refresh requests public news content. Third-party services apply their own privacy policies, terms, retention and availability.</p>"
            "<h2>AI support and contact form</h2><p>When you send a support message, recent conversation context is sent over HTTPS to the IPVerity private service and Cloudflare Workers AI. Support history is also stored locally. When a ticket closes or is escalated, collected contact details, ticket metadata and transcript may be emailed to the configured support recipient. Contact form submissions (name, email, optional phone, subject and message) are sent over HTTPS to the IPVerity private service, stored in its private support database with delivery status, and emailed to the configured support recipient. Your email address is used as Reply-To. Never enter passwords, activation keys, API keys, proxy passwords or device tokens into support chat or the contact form.</p>"
            "<h2>License and device activation</h2><p>Licensed features require a valid activation key. The licensing service validates the key and associates it with a device fingerprint to enforce the one-PC rule. Plan and expiry details are checked online. Security News and Help remain available without activation.</p>"
            "<h2>Accuracy and authorized use</h2><p>Geolocation is approximate. Risk, VPN, proxy, Tor and hosting indicators are signals, not proof. Missing data is not a zero-risk result. Only assess IP addresses, proxy endpoints, email addresses, networks and systems that you own or are explicitly authorized to test.</p>"
            "<h2>Terms of Service</h2><p>Use of licensed features is subject to the plan assigned to your activation key. Do not share, resell or bypass device restrictions. External services and networks may be unavailable. You are responsible for submitted data and decisions made using results. To the extent permitted by law, CypherX Samii is not responsible for decisions based solely on automated scores or approximate geolocation.</p>"
            "<h2>Contact</h2><p>Support: <a href='mailto:cypherXSamii@gmail.com'>cypherXSamii@gmail.com</a> · WhatsApp: <b>+92 339 3817860</b>.</p>"
            "<p><i>By selecting Agree &amp; Continue, you accept this notice and agree to use IPVerity only for lawful, authorized purposes.</i></p>"
        )

    def _show_first_run_policy(self) -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle("Welcome to IPVerity — Privacy & Terms")
        layout = QVBoxLayout(dialog)
        heading = QLabel("Welcome to IPVerity")
        heading.setObjectName("sectionTitle")
        layout.addWidget(heading)
        note = QLabel("Read the complete notice below. You can reopen it using the Privacy or Terms links beneath the main header.")
        note.setWordWrap(True)
        layout.addWidget(note)
        document = QTextEdit()
        document.setReadOnly(True)
        document.setHtml(self._policy_html())
        layout.addWidget(document, 1)
        buttons = QHBoxLayout()
        buttons.addStretch()
        close_button = QPushButton("Close")
        close_button.clicked.connect(dialog.reject)
        buttons.addWidget(close_button)
        agree = QPushButton("Agree & Continue")
        agree.clicked.connect(dialog.accept)
        buttons.addWidget(agree)
        layout.addLayout(buttons)
        screen = QApplication.primaryScreen()
        if screen is not None:
            area = screen.availableGeometry()
            width = min(1120, int(area.width() * 0.88))
            height = min(820, int(area.height() * 0.88))
            dialog.resize(width, height)
            dialog.move(area.center().x() - width // 2, area.center().y() - height // 2)
        else:
            dialog.resize(980, 720)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.preferences["policy_accepted_version"] = "2026-12-09-policy-v1"
            self.preferences = save_preferences(self.preferences)
            self._apply_access_gate()
            self._start_policy_services()
            if not self._license_active:
                self.main_tabs.setCurrentWidget(self.settings_page_widget)
            self.statusBar().showMessage("Terms accepted. Enter your activation key in Settings when ready. Security News and Help remain free.", 9000)
        else:
            self._apply_access_gate()
            self.main_tabs.setCurrentIndex(11)
            self.statusBar().showMessage("Privacy & Terms were not accepted. Online services and protected features remain unavailable.", 8000)

    def accept_first_run_policy(self) -> None:
        """Compatibility handler for the legacy consent control."""
        self._show_first_run_policy()

    def _show_legal_document(self, title: str, content: str) -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle(title)
        dialog.resize(1080, 780)
        layout = QVBoxLayout(dialog)
        document = QTextEdit()
        document.setReadOnly(True)
        document.setHtml(content)
        layout.addWidget(document, 1)
        close_button = QPushButton("Close")
        close_button.clicked.connect(dialog.accept)
        layout.addWidget(close_button, 0, Qt.AlignmentFlag.AlignRight)
        dialog.exec()

    def show_privacy_notice(self) -> None:
        self._show_legal_document(
            "IPVerity Privacy Notice",
            "<h1>IPVerity — Privacy Notice</h1>"
            "<p><b>Publisher:</b> CypherX Samii Company · <b>Effective:</b> 9 December 2026</p>"
            "<h2>Information stored on this device</h2>"
            "<p>Application preferences, lookup and proxy-check history, and support ticket history "
            "are stored locally under your Windows user profile. Optional provider credentials are "
            "stored in the operating system credential manager where supported.</p>"
            "<h2>Information sent to online services</h2>"
            "<p>IP lookups may send submitted IP addresses to the selected intelligence sources. "
            "Proxy checks send endpoints and required connection data to check services. Email "
            "validation sends the submitted address to its validation service. News refresh requests "
            "public news content. Each external provider applies its own privacy and retention terms.</p>"
            "<h2>Support and licensing</h2>"
            "<p>Support messages may include recent conversation context and are sent over HTTPS to "
            "the IPVerity private service. Ticket information may be emailed to the support address "
            "when a ticket is closed or escalated. License validation sends the activation token and "
            "device fingerprint to the licensing service. Never submit passwords, API keys or device tokens in support chat.</p>"
            "<h2>Retention and your controls</h2>"
            "<p>You can clear local lookup and proxy history or reset application preferences in "
            "Settings. These actions do not remove activation or provider credentials. Back up records "
            "you need to retain before clearing history.</p>"
            "<h2>Contact</h2><p>cypherXSamii@gmail.com · +92 339 3817860</p>",
        )

    def show_terms_of_use(self) -> None:
        self._show_legal_document(
            "IPVerity Terms of Use",
            "<h1>IPVerity — Terms of Use</h1>"
            "<p><b>Publisher:</b> CypherX Samii Company · <b>Effective:</b> 9 December 2026</p>"
            "<h2>Authorized use</h2>"
            "<p>Use IPVerity only for lawful purposes and only assess IP addresses, proxy endpoints, "
            "email addresses, networks and systems that you own or are explicitly authorized to test. "
            "You are responsible for the data you submit and for complying with applicable laws and provider terms.</p>"
            "<h2>License and device restrictions</h2>"
            "<p>Licensed features require a valid activation. A license may be limited to one enrolled "
            "PC and to the plan and expiry assigned to its key. Do not share, resell, bypass or attempt "
            "to evade activation or device restrictions.</p>"
            "<h2>Accuracy and external services</h2>"
            "<p>Geolocation is approximate. Risk, VPN, proxy, Tor and hosting indicators are signals, "
            "not proof of wrongdoing. Missing data is not a zero-risk result. Third-party services "
            "may change, rate-limit or become unavailable.</p>"
            "<h2>Disclaimer</h2>"
            "<p>Do not make consequential decisions solely from automated scores or approximate "
            "geolocation. To the extent permitted by law, CypherX Samii Company is not responsible "
            "for decisions made solely on those outputs.</p>"
            "<h2>Contact</h2><p>cypherXSamii@gmail.com · +92 339 3817860</p>",
        )

    def show_policy_notice(self) -> None:
        self._show_legal_document(
            "IPVerity Privacy Notice & Terms of Service",
            self._policy_html(),
        )

    def show_about(self) -> None:
        QMessageBox.about(
            self,
            "About IPVerity",
            "<div style='font-family:Segoe UI; min-width:520px;'>"
            "<h2 style='color:#d9232e;'>IPVerity</h2>"
            "<p><b>IP Intelligence &amp; Quality Analysis</b></p>"
            "<p>IPVerity is a desktop tool for IP intelligence, proxy quality checks, "
            "network context, risk indicators, email validation and investigation reports.</p>"
            "<h3>Publisher &amp; Company</h3>"
            "<table width='100%' cellspacing='0' cellpadding='7' style='border-collapse:collapse;'>"
            "<tr><td><b>Product</b></td><td>IPVerity</td></tr>"
            "<tr><td><b>Published by</b></td><td>CypherX Samii Company</td></tr>"
            "<tr><td><b>Company</b></td><td>CypherX Samii Company — IT solutions and cybersecurity</td></tr>"
            "<tr><td><b>Version</b></td><td>" + APP_VERSION + "</td></tr>"
            "<tr><td><b>Website</b></td><td>Website coming soon</td></tr>"
            "<tr><td><b>Support email</b></td><td><a href='mailto:cypherXSamii@gmail.com'>cypherXSamii@gmail.com</a></td></tr>"
            "<tr><td><b>WhatsApp</b></td><td>+92 339 3817860</td></tr>"
            "</table>"
            "<p><i>Check. Analyze. Trust.</i></p>"
            "<p>Lookup history and preferences are stored locally on this device. "
            "Geolocation and risk indicators are estimates, not proof of wrongdoing.</p>"
            "</div>",
        )

    def apply_theme(self, mode: str) -> None:
        """Apply a complete light or dark application palette."""
        if mode == "Dark":
            stylesheet = """
                QMainWindow, QWidget { background: #0b1220; color: #e8f2ff; font-family: Segoe UI; font-size: 10pt; }
                QMenuBar, QMenu { background: #111d31; color: #e8f2ff; }
                QTabWidget::pane { border: 1px solid #263c5b; border-radius: 10px; background: #0f1a2b; }
                QTabBar::tab { background: #14243a; color: #a9bfd8; padding: 12px 18px; margin-right: 4px; }
                QTabBar::tab:selected { color: #ffffff; background: #1c3556; border-bottom: 3px solid #00c7f4; }
                QLineEdit, QTextEdit, QSpinBox, QComboBox, QDateEdit { background: #111f34; border: 1px solid #345477; border-radius: 7px; padding: 9px; color: #f4f8ff; }
                QComboBox QAbstractItemView { background: #13243b; color: #f4f8ff; selection-background-color: #087ee8; }
                QPushButton { background: #086fe5; border: 1px solid #159eea; border-radius: 7px; padding: 10px 16px; color: white; font-weight: 600; }
                QPushButton:hover { background: #078bdc; }
                QPushButton:disabled { background: #35465c; color: #aab5c5; border-color: #35465c; }
                QFrame#panel, QGroupBox { background: #111f34; border: 1px solid #294665; border-radius: 10px; }
                QLabel#brandTitle { font-size: 26pt; font-weight: 700; color: #ffffff; }
                QLabel#metricValue { font-size: 25pt; font-weight: 700; color: #21c9f3; }
                QLabel#metricValueSmall { font-size: 16pt; font-weight: 700; color: #21c9f3; }
                QLabel#sectionTitle { font-size: 17pt; font-weight: 600; color: #ffffff; }
                QLabel#muted { color: #a9bfd8; }
                QLabel#tagline { color: #21c9f3; font-weight: 700; letter-spacing: 2px; }
                QTableWidget { background: #101e32; alternate-background-color: #152943; gridline-color: #294665; border: 1px solid #294665; }
                QHeaderView::section { background: #1b385b; color: #e8f2ff; padding: 9px; border: 0; }
                QScrollBar:vertical { background: #0d192a; width: 13px; margin: 2px; }
                QScrollBar::handle:vertical { background: #315d87; min-height: 30px; border-radius: 5px; }
                QGroupBox { margin-top: 12px; padding: 14px 10px 10px; font-weight: 600; }
                QGroupBox::title { subcontrol-origin: margin; left: 12px; padding: 0 6px; color: #c9d9ee; }
                QLineEdit:focus, QTextEdit:focus, QComboBox:focus, QSpinBox:focus, QDateEdit:focus { border: 1px solid #21c9f3; }
                QCheckBox, QRadioButton { spacing: 8px; padding: 3px; }
                QProgressBar { border: 1px solid #345477; border-radius: 7px; background: #111f34; color: #e8f2ff; text-align: center; min-height: 16px; }
                QProgressBar::chunk { background: #159eea; border-radius: 6px; }
                QTableWidget::item { padding: 6px; }
                QTableWidget::item:selected { background: #1c4770; color: #ffffff; }
                QToolTip { background: #172b45; color: #f8fafc; border: 1px solid #45617f; padding: 5px; }
            """
        else:
            stylesheet = """
                QMainWindow, QWidget { background: #ffffff; color: #172033; font-family: Segoe UI; font-size: 10pt; }
                QMenuBar, QMenu { background: #f8fafc; color: #172033; }
                QTabWidget::pane { border: 1px solid #d9e1ec; border-radius: 10px; background: #ffffff; }
                QTabBar::tab { background: #eef2f7; color: #334155; padding: 12px 18px; margin-right: 4px; }
                QTabBar::tab:selected { color: #111827; background: #ffffff; border-bottom: 3px solid #dc2626; }
                QLineEdit, QTextEdit, QSpinBox, QComboBox, QDateEdit { background: #ffffff; border: 1px solid #cbd5e1; border-radius: 7px; padding: 9px; color: #111827; }
                QComboBox QAbstractItemView { background: #ffffff; color: #111827; selection-background-color: #fee2e2; }
                QPushButton { background: #dc2626; border: 1px solid #b91c1c; border-radius: 7px; padding: 10px 16px; color: white; font-weight: 600; }
                QPushButton:hover { background: #b91c1c; }
                QPushButton:disabled { background: #e5e7eb; color: #6b7280; border-color: #d1d5db; }
                QFrame#panel, QGroupBox { background: #ffffff; border: 1px solid #d9e1ec; border-radius: 10px; }
                QLabel#brandTitle { font-size: 26pt; font-weight: 700; color: #111827; }
                QLabel#metricValue { font-size: 25pt; font-weight: 700; color: #dc2626; }
                QLabel#metricValueSmall { font-size: 16pt; font-weight: 700; color: #dc2626; }
                QLabel#sectionTitle { font-size: 17pt; font-weight: 600; color: #111827; }
                QLabel#muted { color: #64748b; }
                QLabel#tagline { color: #dc2626; font-weight: 700; letter-spacing: 2px; }
                QTableWidget { background: #ffffff; alternate-background-color: #f8fafc; gridline-color: #e2e8f0; border: 1px solid #d9e1ec; color: #172033; }
                QHeaderView::section { background: #f1f5f9; color: #111827; padding: 9px; border: 0; font-weight: 600; }
                QScrollBar:vertical { background: #f1f5f9; width: 13px; margin: 2px; }
                QScrollBar::handle:vertical { background: #cbd5e1; min-height: 30px; border-radius: 5px; }
                QGroupBox { margin-top: 12px; padding: 14px 10px 10px; font-weight: 600; }
                QGroupBox::title { subcontrol-origin: margin; left: 12px; padding: 0 6px; color: #334155; }
                QLineEdit:focus, QTextEdit:focus, QComboBox:focus, QSpinBox:focus, QDateEdit:focus { border: 1px solid #dc2626; }
                QCheckBox, QRadioButton { spacing: 8px; padding: 3px; }
                QProgressBar { border: 1px solid #cbd5e1; border-radius: 7px; background: #f8fafc; color: #334155; text-align: center; min-height: 16px; }
                QProgressBar::chunk { background: #dc2626; border-radius: 6px; }
                QTableWidget::item { padding: 6px; }
                QTableWidget::item:selected { background: #fee2e2; color: #7f1d1d; }
                QToolTip { background: #ffffff; color: #172033; border: 1px solid #cbd5e1; padding: 5px; }
            """
        self.setStyleSheet(stylesheet)
        if mode == "Dark":
            nav_style = (
                "QToolButton { color:#e8f2ff; background:#14243a; border:1px solid #345477; "
                "border-bottom:3px solid #315d87; border-radius:8px; padding:9px 12px; "
                "font-size:12px; font-weight:650; }"
                "QToolButton:hover { color:#ffffff; background:#1c3556; border-color:#21c9f3; }"
                "QToolButton:pressed { background:#24466d; border-bottom-width:1px; }"
                "QToolButton::menu-indicator { image:none; width:0px; }"
            )
            utility_style = (
                "QPushButton#utilityLink { color:#a9bfd8; border:0; padding:2px 7px; "
                "font-size:10px; background:transparent; }"
                "QPushButton#utilityLink:hover { color:#21c9f3; text-decoration:underline; }"
            )
        else:
            nav_style = (
                "QToolButton { color:#26364b; background:#f8fafc; border:1px solid #c5d0df; "
                "border-bottom:3px solid #9aa9bc; border-radius:8px; padding:9px 12px; "
                "font-size:12px; font-weight:650; }"
                "QToolButton:hover { color:#991b1b; background:#fffafa; border-color:#dc7777; }"
                "QToolButton:pressed { background:#fee2e2; border-bottom-width:1px; }"
                "QToolButton::menu-indicator { image:none; width:0px; }"
            )
            utility_style = (
                "QPushButton#utilityLink { color:#52647a; border:0; padding:2px 7px; "
                "font-size:10px; background:transparent; }"
                "QPushButton#utilityLink:hover { color:#b91c1c; text-decoration:underline; }"
            )
        for button in self.findChildren(QToolButton, "mainNavigationButton"):
            button.setStyleSheet(nav_style)
        for link in self.findChildren(QPushButton, "utilityLink"):
            link.setStyleSheet(utility_style)
        self._active_theme = mode
        self.preferences["theme"] = mode
        try:
            save_preferences(self.preferences)
        except OSError:
            # Theme still applies for this session if local storage is unavailable.
            pass

    def _build_support_tab(self) -> QWidget:
        page = QWidget()
        page.setObjectName("ipverityAssistancePage")
        page.setStyleSheet(
            "QWidget#ipverityAssistancePage { background:#ffffff; color:#000000; }"
            "QWidget#ipverityAssistancePage QLabel { color:#000000; }"
            "QWidget#ipverityAssistancePage QGroupBox { color:#000000; border:1px solid #000000; "
            "border-radius:7px; margin-top:8px; padding:8px; }"
            "QWidget#ipverityAssistancePage QGroupBox::title { color:#000000; }"
            "QWidget#ipverityAssistancePage QLineEdit, "
            "QWidget#ipverityAssistancePage QTextEdit, "
            "QWidget#ipverityAssistancePage QComboBox { color:#000000; background:#ffffff; "
            "border:1px solid #000000; border-radius:5px; padding:6px; selection-background-color:#dddddd; "
            "selection-color:#000000; }"
            "QWidget#ipverityAssistancePage QPushButton { color:#000000; background:#ffffff; "
            "border:1px solid #000000; border-radius:5px; padding:7px 12px; }"
            "QWidget#ipverityAssistancePage QPushButton:hover { background:#f2f2f2; }"
            "QWidget#ipverityAssistancePage QPushButton:disabled { color:#777777; border-color:#777777; }"
        )
        layout = QVBoxLayout(page)
        heading = QLabel("IPVerity Assistance")
        heading.setObjectName("sectionTitle")
        heading.setStyleSheet("color:#000000;")
        layout.addWidget(heading)
        self.support_ticket_label = QLabel("Ticket: will be created after support setup")
        self.support_ticket_label.setObjectName("muted")
        layout.addWidget(self.support_ticket_label)
        self.support_idle_notice = QLabel("")
        self.support_idle_notice.setObjectName("muted")
        self.support_idle_notice.setWordWrap(True)
        self.support_idle_notice.hide()
        layout.addWidget(self.support_idle_notice)
        description = QLabel("Ask about IPVerity scans, IP intelligence, reports, settings, installation, and troubleshooting. Messages are handled by the online IPVerity Support service.")
        description.setWordWrap(True)
        description.setObjectName("muted")
        layout.addWidget(description)
        # Privacy & Terms are shown and accepted on first run; do not repeat them here.
        self.support_profile_group = QGroupBox("First-time support setup")
        profile_form = QFormLayout(self.support_profile_group)
        self.support_name_input = QLineEdit()
        self.support_name_input.setMaxLength(100)
        self.support_name_input.setPlaceholderText("Your full name")
        self.support_email_input = QLineEdit()
        self.support_email_input.setMaxLength(254)
        self.support_email_input.setPlaceholderText("name@gmail.com")
        self.support_phone_input = QLineEdit()
        self.support_phone_input.setMaxLength(24)
        self.support_phone_input.setPlaceholderText("+92 3xx xxxxxxx")
        profile_form.addRow("Full name", self.support_name_input)
        profile_form.addRow("Gmail / email", self.support_email_input)
        profile_form.addRow("Phone / WhatsApp", self.support_phone_input)
        profile_note = QLabel("Your name, Gmail and phone/WhatsApp are saved locally on this PC for future support tickets. Email ownership is format-checked, not verified.")
        profile_note.setWordWrap(True)
        profile_note.setObjectName("muted")
        profile_form.addRow(profile_note)
        save_profile_button = QPushButton("Save details and open support")
        save_profile_button.clicked.connect(self.save_support_profile)
        profile_form.addRow(save_profile_button)
        layout.addWidget(self.support_profile_group)
        # Private service configuration and enrollment are intentionally hidden
        # from customers. The application connects automatically in the background.
        self.support_connection_status = QLabel("")
        self.support_connection_status.setObjectName("muted")
        self.support_connection_status.hide()
        history_row = QHBoxLayout()
        history_row.addWidget(QLabel("Previous support tickets"))
        self.support_ticket_history = QComboBox()
        self.support_ticket_history.setMinimumWidth(260)
        self.support_ticket_history.currentIndexChanged.connect(self._show_selected_support_ticket)
        history_row.addWidget(self.support_ticket_history, 1)
        layout.addLayout(history_row)
        self.support_chat_view = QTextEdit()
        self.support_chat_view.setReadOnly(True)
        self.support_chat_view.setMinimumHeight(360)
        layout.addWidget(self.support_chat_view, 1)
        self.support_typing_indicator = QLabel("")
        self.support_typing_indicator.setObjectName("supportTypingBubble")
        self.support_typing_indicator.setStyleSheet(
            "QLabel#supportTypingBubble { color:#000000; background:#ffffff; "
            "border:1px solid #000000; border-radius:9px; padding:7px 11px; }"
        )
        self.support_typing_indicator.setMinimumHeight(30)
        self.support_typing_indicator.hide()
        layout.addWidget(self.support_typing_indicator, 0, Qt.AlignmentFlag.AlignLeft)
        self.support_typing_timer = QTimer(self)
        self.support_typing_timer.setInterval(260)
        self.support_typing_timer.timeout.connect(self._animate_support_typing)
        self._support_typing_frame = 0
        composer = QHBoxLayout()
        self.support_input = QLineEdit()
        self.support_input.setPlaceholderText("Ask an IPVerity support question…")
        self.support_input.setMaxLength(2000)
        self.support_input.returnPressed.connect(self.send_support_message)
        self.support_emoji_button = QPushButton("☺")
        self.support_emoji_button.setToolTip("Insert emoji")
        emoji_menu = QMenu(self.support_emoji_button)
        for emoji in ("🙂", "😊", "👍", "🙏", "❤️", "🎉", "😕", "😢", "😂", "😉", "💡", "🔒"):
            emoji_menu.addAction(emoji, lambda value=emoji: self.support_input.insert(value))
        self.support_emoji_button.setMenu(emoji_menu)
        composer.addWidget(self.support_emoji_button)
        self.support_input.textEdited.connect(self._reset_support_idle_timers)
        self.support_idle_prompt_timer = QTimer(self)
        self.support_idle_prompt_timer.setSingleShot(True)
        self.support_idle_prompt_timer.timeout.connect(self._prompt_support_idle_close)
        self.support_auto_close_timer = QTimer(self)
        self.support_auto_close_timer.setSingleShot(True)
        self.support_auto_close_timer.timeout.connect(self._auto_close_inactive_support_ticket)
        # Notifications stay inside IPVerity; do not create Windows tray toasts.
        self.support_tray = None
        composer.addWidget(self.support_input, 1)
        send_button = QPushButton("Send")
        send_button.clicked.connect(self.send_support_message)
        self.support_send_button = send_button
        composer.addWidget(send_button)
        self.support_retry_button = QPushButton("Retry")
        self.support_retry_button.setToolTip("Retry the last message using the online assistant.")
        self.support_retry_button.clicked.connect(self.retry_support_message)
        self.support_retry_button.hide()
        composer.addWidget(self.support_retry_button)
        layout.addLayout(composer)
        self.support_new_ticket_button = QPushButton("Start new support ticket")
        self.support_new_ticket_button.clicked.connect(self.start_new_support_ticket)
        self.support_new_ticket_button.hide()
        layout.addWidget(self.support_new_ticket_button)
        self.support_close_ticket_button = QPushButton("Close current ticket")
        self.support_close_ticket_button.clicked.connect(self.close_support_ticket_by_customer)
        self.support_close_ticket_button.setVisible(False)
        layout.addWidget(self.support_close_ticket_button)
        self._refresh_support_connection_status()
        profile = get_support_customer()
        self.support_profile_group.setVisible(profile is None)
        self.support_chat_view.setVisible(profile is not None)
        self.support_input.setVisible(profile is not None)
        self.support_send_button.setVisible(profile is not None)
        self.current_support_ticket_id = None
        self._support_ticket_closed = False
        self._support_diagnostic_pending = False
        if profile:
            # Restore an existing open ticket; do not create one just by launching IPVerity.
            tickets = list_local_support_tickets(limit=100)
            active_ticket = next((item for item in tickets if not item.get("closed_at")), None)
            if active_ticket:
                self.current_support_ticket_id = str(active_ticket["ticket_id"])
                self.support_ticket_label.setText(f"Current ticket: {self.current_support_ticket_id}")
                self.support_close_ticket_button.setVisible(True)
            else:
                self.support_ticket_label.setText("No active ticket — send a message to start support.")
                self.support_close_ticket_button.setVisible(False)
                self.support_new_ticket_button.setVisible(True)
            self.support_name_input.setText(profile["full_name"])
            self.support_email_input.setText(profile["email"])
            self.support_phone_input.setText(profile["phone"])
            self._refresh_support_ticket_history(self.current_support_ticket_id)
            if self.current_support_ticket_id:
                self._reset_support_idle_timers()
        self._load_support_history(self.current_support_ticket_id)
        self._deliver_pending_support_emails()
        return page

    def _reset_support_idle_timers(self, *_args) -> None:
        """Restart the correct inactivity window while this ticket is active."""
        ticket_id = getattr(self, "current_support_ticket_id", None)
        if not ticket_id or getattr(self, "_support_ticket_closed", False):
            return
        self.support_auto_close_timer.stop()
        self.support_idle_notice.hide()
        if getattr(self, "_support_human_contact_followup", False):
            self._support_human_contact_followup_sent = False
            self.support_idle_prompt_timer.start(60 * 1000)
        else:
            self.support_idle_prompt_timer.start(10 * 60 * 1000)

    def _prompt_support_idle_close(self) -> None:
        """Warn after ten idle minutes and begin the five-minute close grace period."""
        if getattr(self, "_support_ticket_closed", False):
            return
        if getattr(self, "_support_human_contact_followup", False):
            if not getattr(self, "_support_human_contact_followup_sent", False):
                self._support_human_contact_followup_sent = True
                self.support_idle_notice.setText(
                    "Do you need anything else from us? Reply here if you need more help. "
                    "This ticket will close automatically in 3 minutes if there is no reply."
                )
                self.statusBar().showMessage("Support follow-up sent. Ticket will close in 3 minutes without a reply.", 10000)
                self._show_support_toast(self._support_notification_text("Reply within 3 minutes to keep this ticket open."), ticket_id=getattr(self, "current_support_ticket_id", None))
                QApplication.beep()
                self.support_auto_close_timer.start(3 * 60 * 1000)
                return
        self.support_idle_notice.setText(
            "Are you still there? Send a reply within 5 minutes to keep this support ticket open. "
            "Otherwise it will close automatically as inactive."
        )
        self.support_idle_notice.show()
        QApplication.beep()
        self.statusBar().showMessage("Support inactivity warning: ticket will close in 5 minutes unless you reply.", 12000)
        self._show_support_toast(self._support_notification_text("Reply within 5 minutes to keep this ticket open."), ticket_id=getattr(self, "current_support_ticket_id", None))
        self.support_auto_close_timer.start(5 * 60 * 1000)

    def start_new_support_ticket(self) -> None:
        """Open a fresh ticket without mixing the previous transcript into it."""
        try:
            self.current_support_ticket_id = create_local_support_ticket()
            self._refresh_support_ticket_history(self.current_support_ticket_id)
            self._support_ticket_closed = False
            self._support_diagnostic_pending = False
            self.support_ticket_label.setText(f"Current ticket: {self.current_support_ticket_id}")
            self.support_chat_view.clear()
            self.support_input.setEnabled(True)
            self.support_send_button.setEnabled(True)
            self.support_new_ticket_button.hide()
            self.support_close_ticket_button.show()
            self.support_idle_notice.hide()
            self._reset_support_idle_timers()
            self.statusBar().showMessage("New support ticket started. Previous ticket history remains saved locally.", 7000)
        except (OSError, sqlite3.Error) as exc:
            QMessageBox.warning(self, "Support ticket", f"Could not start a new ticket: {exc}")

    def close_support_ticket_by_customer(self) -> None:
        """Let the customer close an active ticket and queue its complete transcript."""
        ticket_id = getattr(self, "current_support_ticket_id", None)
        if not ticket_id or getattr(self, "_support_ticket_closed", False):
            return
        answer = QMessageBox.question(
            self,
            "Close support ticket",
            "Close this support ticket now? You will not be able to reply in this ticket.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            if not close_local_support_ticket(ticket_id, "customer_closed"):
                return
            self._support_ticket_closed = True
            self.support_idle_prompt_timer.stop()
            self.support_auto_close_timer.stop()
            self.support_input.setEnabled(False)
            self.support_send_button.setEnabled(False)
            self.support_close_ticket_button.hide()
            self.support_new_ticket_button.show()
            self.support_ticket_label.setText(f"Closed by customer: {ticket_id}")
            self.support_idle_notice.setText(
                "This support ticket is closed. Its full transcript is saved locally and queued for email delivery."
            )
            self.support_idle_notice.show()
            self._queue_closed_support_transcript(ticket_id, "customer_closed")
            self._show_support_toast(f"Support ticket {ticket_id} was closed.")
            self._refresh_support_ticket_history(ticket_id)
            self.statusBar().showMessage(
                "Support ticket closed. Its full transcript is queued for email delivery.",
                9000,
            )
        except (OSError, sqlite3.Error, ValueError) as exc:
            QMessageBox.warning(self, "Close support ticket", str(exc))

    def _queue_closed_support_transcript(self, ticket_id: str, close_reason: str) -> None:
        """Queue the complete transcript under the accepted Privacy & Terms policy."""
        try:
            profile = get_support_customer()
            ticket = get_local_support_ticket(ticket_id)
            messages = recent_support_messages(limit=500, ticket_id=ticket_id)
            if not profile or not ticket:
                raise ValueError("Support profile or ticket details are missing.")
            payload = {
                "ticket_id": ticket_id,
                "installation_id": profile["installation_id"],
                "full_name": profile["full_name"],
                "email": profile["email"],
                "phone": profile["phone"],
                "opened_at": ticket["opened_at"],
                "closed_at": ticket["closed_at"] or datetime.now(timezone.utc).isoformat(),
                "close_reason": close_reason,
                "messages": [
                    {"role": row["role"], "content": row["content"], "created_at": row["created_at"]}
                    for row in messages
                ],
                "consent_to_email": True,
                "policy_accepted": True,
                "policy_version": "2026-12-07-online-ai",
            }
            queue_support_email_delivery(ticket_id, payload)
            self._deliver_pending_support_emails(retry_after_active=True)
        except (OSError, sqlite3.Error, ValueError) as exc:
            self.statusBar().showMessage(f"Support transcript is saved locally; email queue failed: {exc}", 9000)

    def _deliver_pending_support_emails(self, *, retry_after_active: bool = False) -> None:
        """Start transcript delivery in a worker so network delays never freeze the UI."""
        if not self._policy_is_accepted() or getattr(self, "_is_shutting_down", False):
            return
        if self._support_email_thread is not None and self._support_email_thread.isRunning():
            if retry_after_active:
                self._support_email_delivery_requested_while_running = True
            return
        try:
            if not pending_support_email_deliveries(limit=1):
                return
            if not get_private_device_token():
                pending_count = len(pending_support_email_deliveries(limit=10))
                self.statusBar().showMessage(
                    f"{pending_count} support transcript(s) queued until this PC connects to Support.",
                    9000,
                )
                return
        except (OSError, sqlite3.Error, CredentialStoreError) as exc:
            self.statusBar().showMessage(f"Support email outbox is unavailable: {exc}", 9000)
            return
        thread = QThread(self)
        worker = SupportEmailWorker()
        self._support_email_thread = thread
        self._support_email_worker = worker
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.finished.connect(self._show_support_email_delivery_results)
        worker.failed.connect(self._show_support_email_delivery_error)
        worker.finished.connect(thread.quit)
        worker.failed.connect(thread.quit)
        thread.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)
        thread.finished.connect(self._clear_support_email_worker)
        thread.start()

    def _show_support_email_delivery_results(self, outcomes: list[dict[str, str]]) -> None:
        for outcome in outcomes:
            status = outcome.get("status", "queued")
            if status == "queued":
                self.statusBar().showMessage(
                    f"Support ticket {outcome.get('ticket_id', '')} remains queued: "
                    f"{outcome.get('message', 'Delivery will retry later')}",
                    9000,
                )
            else:
                self.statusBar().showMessage(
                    f"Support ticket {outcome.get('ticket_id', '')} transcript email: {status}.",
                    9000,
                )

    def _show_support_email_delivery_error(self, message: str) -> None:
        self.statusBar().showMessage(f"Support transcript delivery remains queued: {message}", 9000)

    def _clear_support_email_worker(self) -> None:
        self._support_email_worker = None
        self._support_email_thread = None
        if self._support_email_delivery_requested_while_running and not getattr(self, "_is_shutting_down", False):
            self._support_email_delivery_requested_while_running = False
            # A ticket may have been queued after the active worker fetched its batch.
            # Drain that newly queued ticket without waiting for the five-minute timer.
            QTimer.singleShot(0, self._deliver_pending_support_emails)

    def _auto_close_inactive_support_ticket(self) -> None:
        """Close an inactive local ticket once and queue its complete transcript."""
        ticket_id = getattr(self, "current_support_ticket_id", None)
        if not ticket_id or getattr(self, "_support_ticket_closed", False):
            return
        try:
            closed = close_local_support_ticket(ticket_id, "customer_inactive")
        except (OSError, sqlite3.Error, ValueError) as exc:
            self.statusBar().showMessage(f"Could not close inactive support ticket: {exc}", 8000)
            return
        if closed:
            self._support_ticket_closed = True
            self.support_idle_prompt_timer.stop()
            self.support_input.setEnabled(False)
            self.support_send_button.setEnabled(False)
            self.support_idle_notice.setText(
                f"Ticket {ticket_id} was closed after inactivity. Start a new support session to continue."
            )
            self.support_idle_notice.show()
            QApplication.beep()
            self.support_new_ticket_button.show()
            self.support_close_ticket_button.hide()
            self.support_ticket_label.setText(f"Closed ticket: {ticket_id} (inactive)")
            self._queue_closed_support_transcript(ticket_id, "customer_inactive")
            self._show_support_toast(self._support_notification_text(f"Ticket {ticket_id} was closed after inactivity.", ticket_id), ticket_id=ticket_id)
            self._refresh_support_ticket_history(ticket_id)
            self.statusBar().showMessage(
                "Support ticket closed locally. Its full transcript is queued for email delivery.",
                9000,
            )

    def save_support_profile(self) -> None:
        try:
            save_support_customer(
                self.support_name_input.text(),
                self.support_email_input.text(),
                self.support_phone_input.text(),
            )
            self.support_profile_group.setVisible(False)
            # Reuse a pre-profile open ticket so its existing transcript is preserved.
            self.current_support_ticket_id = get_or_create_local_support_ticket()
            self._support_ticket_closed = False
            self._support_diagnostic_pending = False
            self.support_ticket_label.setText(f"Current ticket: {self.current_support_ticket_id}")
            self.support_close_ticket_button.setVisible(True)
            self._reset_support_idle_timers()
            self.support_chat_view.setVisible(True)
            self.support_input.setVisible(True)
            self.support_send_button.setVisible(True)
            self.statusBar().showMessage(
                "Support details saved on this PC. Email address is format-checked, not ownership-verified.",
                9000,
            )
        except (OSError, sqlite3.Error, ValueError) as exc:
            QMessageBox.warning(self, "Support details", str(exc))

    def _append_support_message(self, role: str, content: str, created_at: str | None = None) -> None:
        label = "You" if role == "user" else "IPVerity Assistant"
        stamp = created_at or datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
        if created_at:
            try:
                stamp = datetime.fromisoformat(created_at).astimezone().strftime("%Y-%m-%d %H:%M:%S")
            except (TypeError, ValueError):
                pass
        safe_content = html.escape(str(content)).replace("\n", "<br>")
        is_user = role == "user"
        accent = "#000000"
        bubble_bg = "#ffffff"
        align = "right" if is_user else "left"
        border = "#000000"
        self.support_chat_view.append(
            "<table width='100%' cellspacing='0' cellpadding='0' "
            "style='border-collapse:collapse;margin:7px 0 11px 0;'>"
            f"<tr><td align='{align}'>"
            f"<table cellspacing='0' cellpadding='0' style='max-width:88%;background:{bubble_bg};"
            f"border:1px solid {border};border-radius:13px;'>"
            "<tr><td style='padding:9px 13px 3px 13px;'>"
            f"<span style='color:{accent};font-size:10pt;font-weight:700;'>{html.escape(label)}</span>"
            "</td></tr>"
            f"<tr><td style='padding:4px 13px 8px 13px;color:#000000;font-size:10pt;line-height:1.45;'>{safe_content}</td></tr>"
            f"<tr><td align='{align}' style='padding:0 13px 8px 13px;color:#000000;font-size:8pt;'>{html.escape(stamp)}</td></tr>"
            "</table></td></tr></table>"
        )
        # Keep the conversation timeline pinned to the newest chronological message.
        scrollbar = self.support_chat_view.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())

    def _load_support_history(self, ticket_id: str | None = None) -> None:
        """Render one ticket transcript from the persistent local history."""
        try:
            selected_ticket = ticket_id or getattr(self, "current_support_ticket_id", None)
            self.support_chat_view.clear()
            messages = recent_support_messages(limit=500, ticket_id=selected_ticket)
            for message in messages:
                self._append_support_message(message["role"], message["content"], message.get("created_at"))
            if not messages:
                self.support_chat_view.setPlainText("No messages are saved for this ticket yet.")
        except (OSError, sqlite3.Error, ValueError) as exc:
            self.statusBar().showMessage(f"Local support history unavailable: {exc}", 8000)

    def _refresh_support_ticket_history(self, select_ticket_id: str | None = None) -> None:
        """Refresh the ticket picker without triggering a history switch mid-update."""
        try:
            tickets = list_local_support_tickets(limit=100)
            self.support_ticket_history.blockSignals(True)
            self.support_ticket_history.clear()
            selected_index = -1
            for ticket in tickets:
                state = "OPEN" if not ticket["closed_at"] else f"CLOSED: {ticket['close_reason'] or 'closed'}"
                self.support_ticket_history.addItem(f"{ticket['ticket_id']} — {state}", ticket["ticket_id"])
                if ticket["ticket_id"] == select_ticket_id:
                    selected_index = self.support_ticket_history.count() - 1
            if selected_index >= 0:
                self.support_ticket_history.setCurrentIndex(selected_index)
            self.support_ticket_history.blockSignals(False)
        except (OSError, sqlite3.Error, ValueError) as exc:
            self.support_ticket_history.blockSignals(False)
            self.statusBar().showMessage(f"Could not load support ticket list: {exc}", 8000)

    def _show_selected_support_ticket(self, _index: int = -1) -> None:
        """Show a selected old transcript read-only; only the active ticket accepts replies."""
        ticket_id = self.support_ticket_history.currentData()
        if not ticket_id:
            return
        try:
            ticket = get_local_support_ticket(str(ticket_id))
            self._load_support_history(str(ticket_id))
            is_active = (
                str(ticket_id) == getattr(self, "current_support_ticket_id", None)
                and ticket is not None and not ticket["closed_at"]
                and not getattr(self, "_support_ticket_closed", False)
            )
            self.support_input.setEnabled(is_active)
            self.support_send_button.setEnabled(is_active)
            self.support_new_ticket_button.setVisible(not is_active)
            self.support_close_ticket_button.setVisible(is_active)
            if ticket and ticket["closed_at"]:
                self.support_ticket_label.setText(
                    f"Past ticket: {ticket_id} | Closed: {ticket['closed_at']} | Reason: {ticket['close_reason']}"
                )
                self.support_idle_notice.setText("This is a saved, read-only ticket. Start a new ticket to contact support.")
                self.support_idle_notice.show()
            else:
                self.support_ticket_label.setText(f"Current ticket: {ticket_id}")
                self.support_idle_notice.hide()
                # Resume the active ticket's inactivity window after viewing old history.
                self._reset_support_idle_timers()
        except (OSError, sqlite3.Error, ValueError) as exc:
            self.statusBar().showMessage(f"Could not restore selected support ticket: {exc}", 8000)

    def _apply_access_gate(self) -> None:
        """Require current-policy acceptance before online or licensed features."""
        tabs = getattr(self, "main_tabs", None)
        if tabs is None:
            return
        policy_accepted = self._policy_is_accepted()
        tabs.setEnabled(True)
        settings_index = tabs.indexOf(getattr(self, "settings_page_widget", None))
        for index in range(tabs.count()):
            tabs.setTabEnabled(index, True)
            page = tabs.widget(index)
            if page is None:
                continue
            # A valid license and current policy acceptance are both required.
            # A newer notice version re-prompts even an already licensed customer.
            # The offline Help page remains readable without consent. Any
            # network-backed page and all protected controls wait for acceptance.
            allowed = index == 11 or (
                policy_accepted
                and (self._license_active or index == 1 or index == settings_index)
            )
            for control in page.findChildren(QWidget):
                if isinstance(control, (QPushButton, QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QDateEdit, QCheckBox)):
                    control.setEnabled(allowed)
        # Settings remains navigable; activation controls need consent, while all
        # other settings controls also require an active license.
        if settings_index >= 0 and (not self._license_active or not policy_accepted):
            settings_page = tabs.widget(settings_index)
            if settings_page is not None:
                for control in settings_page.findChildren(QWidget):
                    if isinstance(control, (QPushButton, QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QDateEdit, QCheckBox)):
                        control.setEnabled(False)
            if hasattr(self, "activation_key_input"):
                self.activation_key_input.setEnabled(policy_accepted)
                self.activation_connect_button.setEnabled(policy_accepted)
                self.activation_remove_button.setEnabled(
                    policy_accepted and self._license_active
                )
        if hasattr(self, "support_quick_button"):
            self.support_quick_button.setEnabled(
                policy_accepted and self._license_active
            )

    def _handle_main_tab_changed(self, index: int) -> None:
        """Queue navigation side effects outside Qt's direct signal stack."""
        self._queue_navigation_change(index)

    def _queue_navigation_change(self, index: int) -> None:
        """Coalesce rapid tab changes and ignore events received during shutdown."""
        if getattr(self, "_is_shutting_down", False):
            return
        try:
            self._pending_navigation_index = int(index)
        except (TypeError, ValueError):
            logging.getLogger("ipverity.navigation").warning(
                "Ignoring invalid navigation index: %r", index
            )
            return
        if getattr(self, "_navigation_dispatch_scheduled", False):
            return
        self._navigation_dispatch_scheduled = True
        QTimer.singleShot(0, self._dispatch_queued_navigation_change)

    def _dispatch_queued_navigation_change(self) -> None:
        """Apply only the latest still-current navigation after Qt completes the event."""
        self._navigation_dispatch_scheduled = False
        if getattr(self, "_is_shutting_down", False):
            return
        index = getattr(self, "_pending_navigation_index", None)
        tabs = getattr(self, "main_tabs", None)
        if tabs is None or not isinstance(index, int):
            return
        try:
            if index < 0 or index >= tabs.count() or tabs.currentIndex() != index:
                return
            tab_name = tabs.tabText(index)
            logging.getLogger("ipverity.navigation").info(
                "Navigation changed to index=%s tab=%r", index, tab_name
            )
            self._show_license_navigation_notice(index)
            self._maybe_load_provider_logos(index)
        except RuntimeError:
            logging.getLogger("ipverity.navigation").info(
                "Discarded navigation callback for a page already destroyed"
            )
        except Exception:
            logging.getLogger("ipverity.navigation").exception(
                "Navigation callback failed for tab index=%s", index
            )
            try:
                self.statusBar().showMessage(
                    "This page could not finish loading. Details were saved to the IPVerity diagnostic log."
                )
            except Exception:
                pass

    def _show_license_navigation_notice(self, index: int) -> None:
        if self._license_active:
            return
        if index in {1, 11}:
            return
        settings_index = self.main_tabs.indexOf(getattr(self, "settings_page_widget", None))
        if index == settings_index:
            self.statusBar().showMessage(
                "Enter your IPVerity activation key below. No key yet? Security News and Help remain free.",
                10000,
            )
        else:
            self.statusBar().showMessage(
                "Activation required to run this feature. Open Settings → Activation Key or contact cypherXSamii@gmail.com | WhatsApp +92 339 3817860.",
                12000,
            )

    def _toggle_activation_key_visibility(self, visible: bool) -> None:
        """Reveal or mask the complete activation key without changing its value."""
        self.activation_key_input.setEchoMode(
            QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password
        )
        self.activation_key_visibility_button.setText("Hide" if visible else "Show")

    def show_contact_dialog(self) -> None:
        """Open the in-app contact form and deliver it without blocking the UI."""
        dialog = QDialog(self)
        dialog.setWindowTitle("Contact IPVerity Support")
        dialog.setWindowIcon(self.windowIcon())
        dialog.setMinimumWidth(440)
        layout = QVBoxLayout(dialog)
        heading = QLabel("Contact CypherX Samii Support")
        heading.setObjectName("sectionTitle")
        layout.addWidget(heading)
        note = QLabel("Send a message directly to the support team. You can also email cypherxsamii@gmail.com. Do not include passwords, activation keys or API credentials.")
        note.setWordWrap(True)
        note.setObjectName("muted")
        layout.addWidget(note)
        form = QFormLayout()
        name_input, email_input, phone_input, subject_input = QLineEdit(), QLineEdit(), QLineEdit(), QLineEdit()
        name_input.setMaxLength(100)
        email_input.setMaxLength(254)
        phone_input.setMaxLength(24)
        subject_input.setMaxLength(120)
        name_input.setPlaceholderText("Your full name")
        email_input.setPlaceholderText("you@example.com")
        phone_input.setPlaceholderText("+92 3xx xxxxxxx (optional)")
        subject_input.setPlaceholderText("How can we help?")
        message_input = QTextEdit()
        message_input.setPlaceholderText("Write your message…")
        message_input.setMaximumHeight(150)
        form.addRow("Full name", name_input)
        form.addRow("Email", email_input)
        form.addRow("Phone / WhatsApp", phone_input)
        form.addRow("Subject", subject_input)
        form.addRow("Message", message_input)
        layout.addLayout(form)
        actions = QHBoxLayout()
        actions.addStretch(1)
        cancel_button, send_button = QPushButton("Cancel"), QPushButton("Send message")
        send_button.setDefault(True)
        actions.addWidget(cancel_button)
        actions.addWidget(send_button)
        layout.addLayout(actions)
        cancel_button.clicked.connect(dialog.reject)

        def submit() -> None:
            payload = {"full_name": name_input.text().strip(), "email": email_input.text().strip(),
                       "phone": phone_input.text().strip(), "subject": subject_input.text().strip(),
                       "message": message_input.toPlainText().strip()}
            if not all(payload[key] for key in ("full_name", "email", "subject", "message")):
                QMessageBox.warning(dialog, "Contact form", "Please complete your name, email, subject and message.")
                return
            if len(payload["message"]) > 4000 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", payload["email"]):
                QMessageBox.warning(dialog, "Contact form", "Enter a valid email and a message of 4,000 characters or fewer.")
                return
            current = getattr(self, "_contact_form_worker", None)
            if current is not None and current.isRunning():
                return
            send_button.setEnabled(False)
            send_button.setText("Sending…")
            worker = _ContactFormWorker(payload, self)
            self._contact_form_worker = worker

            def succeeded(result: dict) -> None:
                QMessageBox.information(dialog, "Message sent", "Your message was delivered to IPVerity Support. Reference: " + str(result.get("reference") or ""))
                dialog.accept()

            def failed(error: str) -> None:
                QMessageBox.warning(dialog, "Message not sent", "Your message could not be delivered. Please retry later.\\n\\n" + error)
                send_button.setEnabled(True)
                send_button.setText("Send message")

            worker.succeeded.connect(succeeded)
            worker.failed.connect(failed)
            worker.finished.connect(worker.deleteLater)
            worker.finished.connect(lambda: setattr(self, "_contact_form_worker", None))
            worker.start()

        send_button.clicked.connect(submit)
        dialog.exec()

    def _schedule_daily_license_check(self) -> None:
        """Schedule the next revalidation exactly for the next 00:00 UTC boundary."""
        if not self._policy_is_accepted() or getattr(self, "_is_shutting_down", False):
            return
        now = datetime.now(timezone.utc)
        next_midnight = (now + timedelta(days=1)).replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        delay_ms = max(1000, int((next_midnight - now).total_seconds() * 1000))
        self._license_check_timer.start(delay_ms)

    def _run_daily_license_check(self) -> None:
        """Revalidate once per UTC day, then schedule the following midnight."""
        if not self._policy_is_accepted() or getattr(self, "_is_shutting_down", False):
            return
        self._refresh_license_status()
        self._schedule_daily_license_check()

    def _refresh_license_status(self) -> None:
        """Fail closed unless the Cloudflare service confirms an active license."""
        if not self._policy_is_accepted() or getattr(self, "_is_shutting_down", False):
            return
        worker = getattr(self, "_license_status_worker", None)
        if worker is not None and worker.isRunning():
            return
        try:
            token = get_private_device_token()
        except Exception as exc:
            self._license_status_failed(str(exc))
            return
        if not token:
            self._license_status_failed("No activation is saved on this PC.")
            return
        self.activation_status_label.setText("Checking license status with IPVerity…")
        worker = _LicenseStatusWorker(token, self)
        self._license_status_worker = worker
        # A status request can outlive a reactivation. Ignore its result if
        # the saved device token has changed while the request was in flight.
        worker.succeeded.connect(
            lambda info, checked_token=token: self._license_status_succeeded_for_token(checked_token, info)
        )
        worker.failed.connect(
            lambda message, checked_token=token: self._license_status_failed_for_token(checked_token, message)
        )
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(self._license_status_finished)
        worker.start()

    def _license_status_succeeded_for_token(self, checked_token: str, license_info: dict) -> None:
        try:
            current_token = get_private_device_token()
        except Exception:
            return
        if current_token != checked_token:
            return
        self._license_status_succeeded(license_info)

    def _license_status_failed_for_token(self, checked_token: str, message: str) -> None:
        try:
            current_token = get_private_device_token()
        except Exception:
            return
        if current_token != checked_token:
            return
        self._license_status_failed(message)

    def _license_status_succeeded(self, license_info: dict) -> None:
        self._license_info = dict(license_info)
        self._license_active = license_info.get("status") == "active"
        expiry = license_info.get("expires_at")
        expiry_text = "Lifetime" if not expiry else str(expiry).replace("T", " ")[:16] + " UTC"
        plan = str(license_info.get("plan", "active")).replace("_", " ").title()
        self.activation_status_label.setText(
            f"Valid · {plan} · Expires: {expiry_text}" if self._license_active
            else "Not activated — the server did not confirm an active license."
        )
        if hasattr(self, "activation_remove_button"):
            self.activation_remove_button.setEnabled(self._license_active)
        self._apply_access_gate()
        self._refresh_settings_license_info()

    def _license_status_failed(self, message: str) -> None:
        self._license_active = False
        self._license_info = {}
        self.activation_status_label.setText("Not activated — " + str(message)[:180])
        self._apply_access_gate()
        self._refresh_settings_license_info()

    def _license_status_finished(self) -> None:
        self._license_status_worker = None

    def connect_activation_key(self) -> None:
        """Validate the owner's key online without blocking the application UI."""
        if not self._policy_is_accepted():
            self.activation_status_label.setText("Accept Privacy & Terms before connecting this PC.")
            return
        if getattr(self, "_is_shutting_down", False):
            return
        key = self.activation_key_input.text().strip()
        if not key:
            self.activation_status_label.setText("Paste the activation key first.")
            return
        current = getattr(self, "_activation_worker", None)
        if current is not None and current.isRunning():
            return
        self.activation_connect_button.setEnabled(False)
        self.activation_remove_button.setEnabled(False)
        self.activation_status_label.setText("Validating activation key and this PC…")
        worker = _ActivationWorker(key, self)
        self._activation_worker = worker
        worker.succeeded.connect(self._activation_succeeded)
        worker.failed.connect(self._activation_failed)
        worker.finished.connect(self._activation_worker_finished)
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def _activation_succeeded(self, license_info: dict) -> None:
        """Apply a completed activation result on the GUI thread."""
        self._license_info = dict(license_info)
        self._license_active = True
        plan = str(self._license_info.get("plan", "active")).replace("_", " ").title()
        expiry = self._license_info.get("expires_at")
        expiry_text = "Lifetime" if not expiry else str(expiry).replace("T", " ")[:16] + " UTC"
        self.activation_status_label.setText(
            f"Valid · {plan} · Expires: {expiry_text} · This PC is now linked."
        )
        self.activation_remove_button.setEnabled(self._license_active)
        self._apply_access_gate()
        self._refresh_settings_license_info()
        self.statusBar().showMessage(
            "IPVerity activated successfully. All software features are now unlocked.", 7000
        )

    def _activation_failed(self, message: str) -> None:
        """Report activation failure on the GUI thread without changing saved state."""
        self._license_active = False
        self.activation_status_label.setText("Activation failed: " + str(message)[:200])
        self._apply_access_gate()
        self._refresh_settings_license_info()

    def _activation_worker_finished(self) -> None:
        """Release the completed activation worker on the GUI thread."""
        self._activation_worker = None
        shutting_down = getattr(self, "_is_shutting_down", False)
        self.activation_connect_button.setEnabled(not shutting_down)
        self.activation_remove_button.setEnabled(
            not shutting_down and bool(getattr(self, "_license_active", False))
        )

    def remove_activation_key(self) -> None:
        """Disconnect this PC without blocking the application UI."""
        if not self._license_active or getattr(self, "_is_shutting_down", False):
            return
        current = getattr(self, "_deactivation_worker", None)
        if current is not None and current.isRunning():
            return
        answer = QMessageBox.question(
            self, "Remove activation key",
            "Remove this PC's activation? IPVerity will lock until a valid key is connected again. "
            "This key will remain bound to this PC and cannot be transferred.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.activation_remove_button.setEnabled(False)
        self.activation_connect_button.setEnabled(False)
        self.activation_status_label.setText("Disconnecting this PC from IPVerity services…")
        worker = _DeactivationWorker(self)
        self._deactivation_worker = worker
        worker.succeeded.connect(self._deactivation_succeeded)
        worker.failed.connect(self._deactivation_failed)
        worker.finished.connect(self._deactivation_worker_finished)
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def _deactivation_succeeded(self) -> None:
        """Apply the completed local disconnection on the GUI thread."""
        self._license_active = False
        self._license_info = {}
        self.activation_status_label.setText(
            "Removed — IPVerity is locked until a valid key is connected."
        )
        self._apply_access_gate()
        self.statusBar().showMessage("Activation removed. IPVerity is now locked.", 6000)

    def _deactivation_failed(self, message: str) -> None:
        """Keep the current activation state if secure local cleanup fails."""
        self.activation_status_label.setText("Could not remove activation: " + str(message)[:200])
        QMessageBox.warning(self, "Could not remove activation", str(message)[:200])

    def _deactivation_worker_finished(self) -> None:
        self._deactivation_worker = None
        shutting_down = getattr(self, "_is_shutting_down", False)
        self.activation_connect_button.setEnabled(not shutting_down)
        self.activation_remove_button.setEnabled(
            not shutting_down and bool(getattr(self, "_license_active", False))
        )

    def _refresh_support_connection_status(self) -> None:
        service_url = str(self.preferences.get("private_service_url") or DEFAULT_PRIVATE_SERVICE_URL).strip()
        if service_url:
            os.environ["IPVERITY_SERVICE_URL"] = service_url
        else:
            os.environ.pop("IPVERITY_SERVICE_URL", None)
        try:
            token = get_private_device_token()
            self.support_connection_status.setText(
                "Connected to IPVerity services." if token else "Activate IPVerity to connect online services."
            )
        except CredentialStoreError:
            self.support_connection_status.setText("Secure credential storage is unavailable.")

    def enroll_support_device(self) -> None:
        """Legacy action now directs the customer to owner-issued activation."""
        self.statusBar().showMessage("Enter an owner-issued activation key in Settings → Activation Key.", 7000)

    def disconnect_support_device(self) -> None:
        self.remove_activation_key()

    def _close_support_ticket_as_resolved(self, ticket_id: str) -> None:
        """Close an AI-resolved ticket and queue its transcript through the common close path."""
        if getattr(self, "_support_ticket_closed", False):
            return
        try:
            closed = close_local_support_ticket(ticket_id, "ai_resolved")
            if not closed:
                return
            self._support_ticket_closed = True
            self.support_idle_prompt_timer.stop()
            self.support_auto_close_timer.stop()
            self.support_input.setEnabled(False)
            self.support_send_button.setEnabled(False)
            self.support_new_ticket_button.show()
            self.support_close_ticket_button.hide()
            self.support_ticket_label.setText(f"Resolved and closed: {ticket_id}")
            self.support_idle_notice.setText(
                f"Ticket {ticket_id} was closed after the issue was marked resolved. "
                "Start a new support ticket if you need more help."
            )
            self.support_idle_notice.show()
            self._queue_closed_support_transcript(ticket_id, "ai_resolved")
            self._show_support_toast(f"Support ticket {ticket_id} was resolved and closed.")
            self._refresh_support_ticket_history(ticket_id)
            self.statusBar().showMessage(
                "Resolved support ticket closed. Its full transcript is queued for email delivery.",
                9000,
            )
        except (OSError, sqlite3.Error, ValueError) as exc:
            self.statusBar().showMessage(f"Could not close resolved support ticket: {exc}", 9000)

    def _escalate_support_ticket_to_human(self, ticket_id: str) -> None:
        """Provide human contact after the AI reply limit without closing the ticket."""
        if getattr(self, "_support_ticket_closed", False):
            return
        if getattr(self, "_support_human_contact_followup", False):
            return
        try:
            rows = recent_support_messages(limit=500, ticket_id=ticket_id)
            last_user_message = next((row.get("content", "") for row in reversed(rows) if row.get("role") == "user"), "")
            language = detect_support_language(str(last_user_message))
            answer = human_contact_message(language)
            save_support_message("assistant", answer, topic="human_contact", ticket_id=ticket_id)
            self._append_support_message("assistant", answer)
            self._support_human_contact_followup = True
            self._support_human_contact_followup_sent = False
            self.support_input.setEnabled(True)
            self.support_send_button.setEnabled(True)
            self.support_new_ticket_button.hide()
            self.support_close_ticket_button.show()
            self.support_idle_notice.setText(
                "The 20 AI-reply limit has been reached. Human support contact details are above. "
                "This ticket remains open; we will check back in 1 minute. If there is no reply after the follow-up, it closes in 3 minutes."
            )
            self.support_idle_notice.show()
            self._play_support_sound(received=True)
            self._show_support_toast(answer, ticket_id=ticket_id)
            self._reset_support_idle_timers()
            self.statusBar().showMessage("20 AI replies reached. Human contact details provided; ticket remains open.", 10000)
        except (OSError, sqlite3.Error, ValueError) as exc:
            self.statusBar().showMessage(f"Could not provide human support details: {exc}", 9000)

    def _register_support_ticket_remote(self, ticket_id: str) -> None:
        """Register ticket lifecycle metadata asynchronously; never block support chat."""
        current = getattr(self, "_support_ticket_register_worker", None)
        if current is not None and current.isRunning():
            return
        try:
            profile = get_support_customer()
            ticket = get_local_support_ticket(ticket_id)
            token = get_private_device_token()
            if not profile or not ticket or not token:
                return
            payload = {
                "ticket_id": ticket_id,
                "full_name": str(profile.get("full_name") or ""),
                "email": str(profile.get("email") or ""),
                "phone": str(profile.get("phone") or ""),
                "opened_at": str(ticket.get("opened_at") or ""),
            }
            worker = _SupportTicketRegisterWorker(payload, token, self)
            self._support_ticket_register_worker = worker
            worker.failed.connect(
                lambda message: self.statusBar().showMessage(
                    "Support ticket will sync when the private service is available: " + message, 7000
                )
            )
            worker.finished.connect(worker.deleteLater)
            worker.finished.connect(lambda: setattr(self, "_support_ticket_register_worker", None))
            worker.start()
        except (OSError, sqlite3.Error, CredentialStoreError, ValueError) as exc:
            self.statusBar().showMessage(f"Support ticket remains saved locally: {exc}", 7000)

    def send_support_message(self) -> None:
        question = self.support_input.text().strip()
        if not question:
            return
        self.support_input.clear()
        try:
            if getattr(self, "_support_ticket_closed", False):
                self.statusBar().showMessage("This support ticket is closed. Start a new ticket to continue.", 7000)
                return
            ticket_id = getattr(self, "current_support_ticket_id", None)
            if not ticket_id:
                # Start a ticket only after the customer explicitly sends a message.
                ticket_id = create_local_support_ticket()
                self.current_support_ticket_id = ticket_id
                self._support_ticket_closed = False
                self.support_ticket_label.setText(f"Current ticket: {ticket_id}")
                self.support_close_ticket_button.show()
                self.support_new_ticket_button.hide()
                self._refresh_support_ticket_history(ticket_id)
            self._register_support_ticket_remote(ticket_id)
            self._reset_support_idle_timers()
            save_support_message("user", question, ticket_id=ticket_id)
            self._append_support_message("user", question)
            self._play_support_sound(received=False)
            if getattr(self, "_support_human_contact_followup", False):
                self.support_idle_notice.setText(
                    "Your reply has been saved to this ticket. Human support contact details remain available above."
                )
                self.support_idle_notice.show()
                self._show_support_toast("Your support reply was saved to this ticket.", ticket_id=ticket_id)
                self.statusBar().showMessage("Your reply is saved. The human-support follow-up timer has restarted.", 8000)
                return
            if requires_human_support(question):
                language = detect_support_language(question)
                answer = human_contact_message(language)
                save_support_message("assistant", answer, topic="human_contact", ticket_id=ticket_id)
                self._append_support_message("assistant", answer)
                self._play_support_sound(received=True)
                self._show_support_toast(answer, ticket_id=ticket_id)
                self._support_human_contact_followup = True
                self._support_human_contact_followup_sent = False
                self.support_input.setEnabled(True)
                self.support_send_button.setEnabled(True)
                self.support_input.setFocus()
                self.support_idle_notice.setText("Human support contact details are above. This ticket remains open.")
                self.support_idle_notice.show()
                self._reset_support_idle_timers()
                self.statusBar().showMessage("Human support contact details provided. Ticket remains open.", 8000)
                return
            self._support_last_question = question
            self._start_online_support_request()
        except (OSError, sqlite3.Error, ValueError, CredentialStoreError) as exc:
            QMessageBox.critical(self, "Support error", f"The support message could not be saved: {exc}")

    def _set_support_typing(self, active: bool) -> None:
        """Show animated three-dot feedback only while the online request is running."""
        indicator = getattr(self, "support_typing_indicator", None)
        timer = getattr(self, "support_typing_timer", None)
        if indicator is None or timer is None:
            return
        if active:
            self._support_typing_frame = 0
            indicator.setText("Assistant is typing")
            indicator.show()
            timer.start()
        else:
            timer.stop()
            indicator.hide()

    def _animate_support_typing(self) -> None:
        indicator = getattr(self, "support_typing_indicator", None)
        if indicator is None or not indicator.isVisible():
            return
        self._support_typing_frame = (self._support_typing_frame + 1) % 4
        indicator.setText("Assistant is typing" + "." * self._support_typing_frame)

    def retry_support_message(self) -> None:
        """Retry the last unanswered message against the online assistant."""
        if getattr(self, "_support_ticket_closed", False):
            return
        if not getattr(self, "_support_last_question", ""):
            self.statusBar().showMessage("There is no failed support message to retry.", 5000)
            return
        self._start_online_support_request()

    def _start_online_support_request(self) -> None:
        if not self._policy_is_accepted() or getattr(self, "_is_shutting_down", False):
            return
        ticket_id = getattr(self, "current_support_ticket_id", None)
        if not ticket_id or getattr(self, "_support_ticket_closed", False):
            return
        try:
            token = get_private_device_token()
            if not token:
                raise RuntimeError("This PC is not enrolled in the online support service. Check the Private Service connection in Settings.")
            rows = recent_support_messages(limit=12, ticket_id=ticket_id)
            messages = [
                {"role": row["role"], "content": row["content"]}
                for row in rows if row.get("role") in {"user", "assistant"}
            ]
            if not messages or messages[-1]["role"] != "user":
                raise RuntimeError("The latest support message could not be prepared. Please send it again.")
            self.support_input.setEnabled(False)
            self.support_send_button.setEnabled(False)
            self.support_retry_button.hide()
            self.support_idle_notice.setText("Connecting to the online IPVerity Assistant…")
            self.support_idle_notice.show()
            self._set_support_typing(True)
            worker = _SupportChatWorker(messages, token, self)
            self._support_chat_worker = worker
            worker.succeeded.connect(self._handle_online_support_reply)
            worker.failed.connect(self._handle_online_support_error)
            worker.start()
        except Exception as exc:
            self._handle_online_support_error(str(exc))

    def _handle_online_support_reply(self, result: dict) -> None:
        """Keep typing feedback visible until the paced reply is actually displayed."""
        ticket_id = getattr(self, "current_support_ticket_id", None)
        if not ticket_id or getattr(self, "_support_ticket_closed", False):
            return
        answer = str(result.get("answer") or "").strip()
        if not answer:
            self._handle_online_support_error("The online assistant returned an empty reply. Please retry.")
            return
        delay_ms = support_reply_delay_ms(answer)
        QTimer.singleShot(
            delay_ms,
            lambda reply=result, expected_ticket=ticket_id: self._display_online_support_reply(
                reply, expected_ticket
            ),
        )

    def _display_online_support_reply(self, result: dict, expected_ticket_id: str) -> None:
        """Display a completed online reply after its short presentation delay."""
        self._set_support_typing(False)
        ticket_id = getattr(self, "current_support_ticket_id", None)
        if (
            not ticket_id
            or ticket_id != expected_ticket_id
            or getattr(self, "_support_ticket_closed", False)
        ):
            return
        answer = str(result.get("answer") or "").strip()
        last_question = str(getattr(self, "_support_last_question", ""))
        try:
            save_support_message("assistant", answer, topic=str(result.get("topic") or "online_ai"), ticket_id=ticket_id)
            self._append_support_message("assistant", answer)
            self._play_support_sound(received=True)
            self._show_support_toast(answer, ticket_id=ticket_id)
            self.support_idle_notice.hide()
            self.support_retry_button.hide()
            self.support_input.setVisible(True)
            self.support_send_button.setVisible(True)
            self.support_input.setEnabled(True)
            self.support_send_button.setEnabled(True)
            self.support_input.setFocus()
            self._support_last_question = ""
            self._reset_support_idle_timers()
            usage = result.get("usage") if isinstance(result.get("usage"), dict) else {}
            feature_usage = usage.get("features", {}).get("support", {}) if isinstance(usage.get("features"), dict) else {}
            if usage.get("warning") or feature_usage.get("warning"):
                self.statusBar().showMessage(
                    f"AI daily usage warning: {usage.get('total_requests', '?')}/"
                    f"{usage.get('global_limit', '?')} requests used; "
                    f"Support AI remaining today: {feature_usage.get('remaining', '?')}. "
                    "Limits reset at 00:00 UTC.",
                    15000,
                )
            if customer_says_issue_resolved(last_question):
                self._close_support_ticket_as_resolved(ticket_id)
            else:
                ticket_messages = recent_support_messages(limit=500, ticket_id=ticket_id)
                assistant_reply_count = sum(
                    1 for message in ticket_messages
                    if message.get("role") == "assistant" and message.get("topic") != "human_contact"
                )
                if assistant_reply_count >= 20:
                    self._escalate_support_ticket_to_human(ticket_id)
                else:
                    self.statusBar().showMessage(
                        f"Online support reply {assistant_reply_count}/20 received. Your ticket remains open.", 7000
                    )
        except (OSError, sqlite3.Error, ValueError, CredentialStoreError) as exc:
            self._handle_online_support_error(f"The reply arrived but could not be saved locally: {exc}")

    def _handle_online_support_error(self, message: str) -> None:
        """Show a clear online connection error; never answer from the local KB."""
        self._set_support_typing(False)
        self.support_input.setVisible(True)
        self.support_send_button.setVisible(True)
        self.support_input.setEnabled(True)
        self.support_send_button.setEnabled(True)
        self.support_retry_button.show()
        self.support_idle_notice.setText(
            "Online assistant connection failed. No offline answer was used. "
            "Check your internet connection and select Retry."
        )
        self.support_idle_notice.show()
        self.statusBar().showMessage(f"Online support unavailable: {message[:180]}", 9000)
        self._play_support_sound(received=True)
        self._show_support_toast("Support could not connect. Open this ticket to retry.")

    def _finish_support_assistant_reply(self, answer: str, topic: str, issue_resolved: bool, escalation_required: bool) -> None:
        ticket_id = getattr(self, "current_support_ticket_id", None)
        if not ticket_id or getattr(self, "_support_ticket_closed", False):
            return
        try:
            save_support_message("assistant", answer, topic=topic, ticket_id=ticket_id)
            self._append_support_message("assistant", answer)
            QApplication.beep()
            self.support_idle_notice.hide()
            self.support_input.setVisible(True)
            self.support_send_button.setVisible(True)
            self.support_input.setEnabled(True)
            self.support_send_button.setEnabled(True)
            self.support_input.setFocus()
            self._reset_support_idle_timers()
            if issue_resolved:
                self._close_support_ticket_as_resolved(ticket_id)
            elif escalation_required:
                self._escalate_support_ticket_to_human(ticket_id)
            else:
                self.statusBar().showMessage("Support reply saved locally. Your ticket remains open.", 7000)
        except (OSError, sqlite3.Error, ValueError, CredentialStoreError) as exc:
            self.support_input.setEnabled(True)
            self.support_send_button.setEnabled(True)
            QMessageBox.critical(self, "Support error", f"The reply could not be saved: {exc}")

    def _build_news_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(14)

        title = QLabel("Cybersecurity News & Threat Updates")
        title.setObjectName("pageTitle")
        subtitle = QLabel(
            "Live cybersecurity headlines with publisher thumbnails where available. "
            "Open any story inside IPVerity, read the available report, or ask the article-specific AI."
        )
        subtitle.setObjectName("muted")
        subtitle.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(subtitle)

        category_row = QHBoxLayout()
        category_label = QLabel("News category")
        category_label.setObjectName("muted")
        self.news_category_selector = QComboBox()
        self.news_category_selector.addItems([
            "All News", "Breaking", "Security", "Hacking & Breaches",
            "IP & Networking", "Software & Platforms", "AI", "Technology"
        ])
        self.news_category_selector.currentTextChanged.connect(self._filter_security_news)
        category_row.addWidget(category_label)
        category_row.addWidget(self.news_category_selector)
        self.news_search_input = QLineEdit()
        self.news_search_input.setPlaceholderText("Search headlines, publishers, or summaries…")
        self.news_search_input.setClearButtonEnabled(True)
        self.news_search_input.setMinimumWidth(240)
        self.news_search_input.textChanged.connect(self._filter_security_news)
        category_row.addWidget(self.news_search_input, 1)
        layout.addLayout(category_row)

        controls = QHBoxLayout()
        self.news_status = QLabel("Loading latest headlines…")
        self.news_status.setObjectName("muted")
        controls.addWidget(self.news_status, 1)
        self.news_refresh_button = QPushButton("Refresh news")
        self.news_refresh_button.clicked.connect(self.start_news_refresh)
        controls.addWidget(self.news_refresh_button)
        layout.addLayout(controls)

        self.news_cards_layout = QVBoxLayout()
        self.news_cards_layout.setSpacing(10)
        layout.addLayout(self.news_cards_layout)
        layout.addStretch()
        return page

    def start_news_refresh(self) -> None:
        if not self._policy_is_accepted() or getattr(self, "_is_shutting_down", False):
            return
        if self._news_thread is not None and self._news_thread.isRunning():
            return
        self.news_refresh_button.setEnabled(False)
        self.news_status.setText("Checking cybersecurity news feeds…")
        thread = QThread(self)
        worker = NewsFeedWorker(
            device_token=get_private_device_token(),
            service_url=self.preferences.get("private_service_url"),
        )
        self._news_thread = thread
        self._news_worker = worker
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.finished.connect(self.show_security_news)
        worker.failed.connect(self.show_security_news_error)
        worker.finished.connect(thread.quit)
        worker.failed.connect(thread.quit)
        thread.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)
        thread.finished.connect(self._clear_news_thread)
        thread.start()

    def _clear_news_thread(self) -> None:
        self._news_worker = None
        self._news_thread = None
        if hasattr(self, "news_refresh_button"):
            self.news_refresh_button.setEnabled(True)

    def show_security_news(self, payload: dict[str, Any]) -> None:
        self._news_items = [
            dict(entry) for entry in (payload.get("items", []) if isinstance(payload, dict) else [])
            if isinstance(entry, dict)
        ]
        self._news_sources = payload.get("sources", []) if isinstance(payload, dict) else []
        self._news_checked_at = str(payload.get("checked_at", "")) if isinstance(payload, dict) else ""
        self._render_security_news()

    def _filter_security_news(self, _category: str) -> None:
        self._render_security_news()

    def _render_security_news(self) -> None:
        payload = {"items": getattr(self, "_news_items", []), "sources": getattr(self, "_news_sources", []),
                   "checked_at": getattr(self, "_news_checked_at", "")}
        while self.news_cards_layout.count():
            item = self.news_cards_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()
        items = payload.get("items") if isinstance(payload, dict) else []
        items = items if isinstance(items, list) else []
        selected = self.news_category_selector.currentText() if hasattr(self, "news_category_selector") else "All News"
        if selected != "All News":
            if selected == "Breaking":
                items = [entry for entry in items if entry.get("breaking")]
            elif selected == "Hacking & Breaches":
                items = [entry for entry in items if str(entry.get("category", "")).casefold() in {"security", "hacking & breaches"}]
            else:
                items = [entry for entry in items if str(entry.get("category", "")).casefold() == selected.casefold()]
        all_item_count = len(items)
        search_term = self.news_search_input.text().strip().casefold() if hasattr(self, "news_search_input") else ""
        if search_term:
            items = [entry for entry in items if search_term in " ".join(
                str(entry.get(field, "")) for field in ("title", "summary", "source", "category")
            ).casefold()]
        sources = payload.get("sources") if isinstance(payload, dict) else []
        available = sum(source.get("status") == "available" for source in sources if isinstance(source, dict))
        self.news_status.setText(
            f"{len(items)} of {all_item_count} headlines shown · {available}/{len(sources)} feeds available · "
            f"Updated {str(payload.get('checked_at', '')).replace('T', ' ')[:19] or 'not available'} UTC"
        )
        if not items:
            empty_message = ("No headlines match this search and category. Clear the search or choose All News."
                             if search_term or selected != "All News"
                             else "No headlines were returned. Use Refresh news to try again later.")
            empty = QLabel(empty_message)
            empty.setObjectName("muted")
            self.news_cards_layout.addWidget(empty)
        for entry in items:
            if not isinstance(entry, dict):
                continue
            url = str(entry.get("url", ""))
            if not url.startswith("https://"):
                continue
            card = QFrame()
            card.setObjectName("panel")
            card_layout = QHBoxLayout(card)
            card_layout.setContentsMargins(12, 12, 12, 12)
            card_layout.setSpacing(14)

            # Publisher thumbnails are downloaded by NewsFeedWorker, never on the UI thread.
            # Decode defensively and constrain every image to a consistent card thumbnail.
            image_label = QLabel()
            image_label.setFixedSize(184, 116)
            image_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            image_label.setStyleSheet(
                "background: palette(alternate-base); border: 1px solid palette(mid); border-radius: 7px;"
            )
            image_data = str(entry.get("image_data", "")).strip()
            image_loaded = False
            # Reject oversized encoded payloads before allocating decoded image memory.
            if image_data and len(image_data) <= 2_666_668:
                try:
                    thumbnail = QPixmap()
                    if thumbnail.loadFromData(base64.b64decode(image_data, validate=True)):
                        image_label.setPixmap(thumbnail.scaled(
                            image_label.size(),
                            Qt.AspectRatioMode.KeepAspectRatio,
                            Qt.TransformationMode.SmoothTransformation,
                        ))
                        image_loaded = True
                except (ValueError, TypeError):
                    pass
            if not image_loaded:
                image_label.setText("IMAGE UNAVAILABLE")
                image_label.setObjectName("muted")
            card_layout.addWidget(image_label, 0, Qt.AlignmentFlag.AlignTop)

            content_layout = QVBoxLayout()
            content_layout.setSpacing(7)
            category = str(entry.get("category", "Technology"))
            is_breaking = bool(entry.get("breaking"))
            category_label = QLabel(("BREAKING  ·  " if is_breaking else "") + category.upper())
            category_label.setObjectName("tagline")
            content_layout.addWidget(category_label)

            headline = QPushButton(str(entry.get("title", "Untitled story")))
            headline.setCursor(Qt.CursorShape.PointingHandCursor)
            headline.setStyleSheet(
                "QPushButton { text-align: left; background: transparent; border: none; "
                "color: #2563eb; font-size: 14px; font-weight: 700; padding: 2px 0; } "
                "QPushButton:hover { text-decoration: underline; }"
            )
            headline.setToolTip("Open the story inside IPVerity")
            headline.clicked.connect(lambda checked=False, story=dict(entry): self._open_news_article(story))
            content_layout.addWidget(headline)

            summary = QLabel(str(entry.get("summary", "")))
            summary.setTextFormat(Qt.TextFormat.PlainText)
            summary.setWordWrap(True)
            summary.setObjectName("muted")
            content_layout.addWidget(summary, 1)

            metadata = QLabel(
                html.escape(str(entry.get("source", "News feed")))
                + " · " + html.escape(str(entry.get("published", "Date not provided"))[:25])
                + (" · Publisher image" if image_loaded else "")
            )
            metadata.setObjectName("muted")
            content_layout.addWidget(metadata)

            actions = QHBoxLayout()
            details_button = QPushButton("Open News")
            details_button.clicked.connect(lambda checked=False, story=dict(entry): self._open_news_article(story))
            actions.addWidget(details_button)
            ask_button = QPushButton("Ask AI")
            ask_button.clicked.connect(lambda checked=False, story=dict(entry): self._open_news_article(story, ask_ai=True))
            actions.addWidget(ask_button)
            actions.addStretch()
            content_layout.addLayout(actions)
            card_layout.addLayout(content_layout, 1)
            self.news_cards_layout.addWidget(card)
        if sources:
            feed_line = "Feed status: " + " · ".join(
                f"{source.get('name')}: {source.get('status')}"
                for source in sources if isinstance(source, dict)
            )
            source_label = QLabel(html.escape(feed_line))
            source_label.setObjectName("muted")
            source_label.setWordWrap(True)
            self.news_cards_layout.addWidget(source_label)

    def _open_news_article(self, article: dict, *, ask_ai: bool = False) -> None:
        """Open the selected story inside IPVerity; the publisher link is a separate action."""
        dialog = NewsArticleDialog(
            article, device_token=get_private_device_token(), parent=self
        )
        dialog.setModal(True)
        dialog.show()
        dialog.start_article_fetch()
        if ask_ai:
            dialog._toggle_ai_panel()
            dialog.question_input.setFocus()
        self._news_article_dialog = dialog


    def show_security_news_error(self, message: str) -> None:
        self.news_status.setText(message)

    def _build_dashboard_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        heading = QLabel("Security overview")
        heading.setObjectName("sectionTitle")
        caption = QLabel("Live summary of locally saved IP lookups and proxy checks.")
        caption.setObjectName("muted")
        layout.addWidget(heading)
        layout.addWidget(caption)
        globe_panel = QFrame()
        globe_panel.setObjectName("panel")
        globe_layout = QHBoxLayout(globe_panel)
        globe_layout.addWidget(AnimatedGlobeWidget(), 0)
        globe_text = QVBoxLayout()
        globe_title = QLabel("Global IP intelligence")
        globe_title.setObjectName("sectionTitle")
        globe_caption = QLabel(
            "Network indicators and risk signals from your saved investigations. "
            "The globe is a visual dashboard element, not a live geolocation map."
        )
        globe_caption.setObjectName("muted")
        globe_caption.setWordWrap(True)
        globe_text.addWidget(globe_title)
        globe_text.addWidget(globe_caption)
        globe_text.addStretch()
        globe_layout.addLayout(globe_text, 1)
        layout.addWidget(globe_panel)
        period_row = QHBoxLayout()
        period_label = QLabel("Activity range")
        period_label.setObjectName("muted")
        self.dashboard_period = QComboBox()
        self.dashboard_period.addItem("Last 7 days", "7d")
        self.dashboard_period.addItem("Last 30 days", "30d")
        self.dashboard_period.addItem("All time", "all")
        self.dashboard_period.setCurrentIndex(2)
        self.dashboard_period.currentIndexChanged.connect(self.refresh_dashboard)
        period_row.addWidget(period_label)
        period_row.addWidget(self.dashboard_period)
        period_row.addStretch()
        layout.addLayout(period_row)

        cards = QHBoxLayout()
        self.dashboard_values: dict[str, QLabel] = {}
        for key, label in (
            ("ip_lookups", "IP LOOKUPS"),
            ("proxy_checks", "PROXY CHECKS"),
            ("working", "WORKING PROXIES"),
            ("failed", "FAILED PROXIES"),
        ):
            panel = QFrame()
            panel.setObjectName("panel")
            panel_layout = QVBoxLayout(panel)
            panel_layout.setContentsMargins(16, 14, 16, 14)
            value = QLabel("0")
            value.setObjectName("metricValue")
            name = QLabel(label)
            name.setObjectName("muted")
            panel_layout.addWidget(value)
            panel_layout.addWidget(name)
            cards.addWidget(panel)
            self.dashboard_values[key] = value
        layout.addLayout(cards)

        risk_heading = QLabel("Proxy risk distribution")
        risk_heading.setObjectName("sectionTitle")
        layout.addWidget(risk_heading)
        risk_row = QHBoxLayout()
        self.dashboard_risk_values: dict[str, QLabel] = {}
        for key, label in (("low", "Low"), ("medium", "Medium"), ("high", "High"), ("unknown", "Unrated")):
            panel = QFrame()
            panel.setObjectName("panel")
            row = QHBoxLayout(panel)
            row.setContentsMargins(14, 10, 14, 10)
            name = QLabel(label)
            value = QLabel("0")
            value.setObjectName("metricValueSmall")
            row.addWidget(name)
            row.addStretch()
            row.addWidget(value)
            risk_row.addWidget(panel)
            self.dashboard_risk_values[key] = value
        layout.addLayout(risk_row)

        ip_analytics_row = QHBoxLayout()
        trend_panel = QFrame()
        trend_panel.setObjectName("panel")
        trend_layout = QVBoxLayout(trend_panel)
        trend_title = QLabel("IP risk score trend — daily average")
        trend_title.setObjectName("sectionTitle")
        trend_note = QLabel("Based on saved, valid IP risk scores in the selected activity range.")
        trend_note.setObjectName("muted")
        self.dashboard_ip_trend = RiskTrendChart()
        trend_layout.addWidget(trend_title)
        trend_layout.addWidget(trend_note)
        trend_layout.addWidget(self.dashboard_ip_trend)
        ip_analytics_row.addWidget(trend_panel, 2)

        distribution_panel = QFrame()
        distribution_panel.setObjectName("panel")
        distribution_layout = QVBoxLayout(distribution_panel)
        distribution_title = QLabel("IP risk-level distribution")
        distribution_title.setObjectName("sectionTitle")
        distribution_note = QLabel("Only scored lookups are counted.")
        distribution_note.setObjectName("muted")
        distribution_layout.addWidget(distribution_title)
        distribution_layout.addWidget(distribution_note)
        self.dashboard_ip_distribution: dict[str, tuple[QLabel, QProgressBar]] = {}
        for level in ("Low", "Guarded", "Elevated", "High", "Critical"):
            line = QHBoxLayout()
            name = QLabel(level)
            count = QLabel("0")
            count.setMinimumWidth(28)
            bar = QProgressBar()
            bar.setRange(0, 100)
            bar.setValue(0)
            bar.setTextVisible(False)
            bar.setFixedHeight(10)
            line.addWidget(name)
            line.addWidget(bar, 1)
            line.addWidget(count)
            distribution_layout.addLayout(line)
            self.dashboard_ip_distribution[level] = (count, bar)
        self.dashboard_ip_distribution_total = QLabel("0 scored lookups")
        self.dashboard_ip_distribution_total.setObjectName("muted")
        distribution_layout.addWidget(self.dashboard_ip_distribution_total)
        ip_analytics_row.addWidget(distribution_panel, 1)
        layout.addLayout(ip_analytics_row)

        network_heading = QLabel("Network intelligence overview")
        network_heading.setObjectName("sectionTitle")
        network_caption = QLabel("Aggregated from saved IP lookup records; unavailable fields are excluded, not guessed.")
        network_caption.setObjectName("muted")
        layout.addWidget(network_heading)
        layout.addWidget(network_caption)

        network_metrics = QHBoxLayout()
        self.dashboard_network_metrics: dict[str, QLabel] = {}
        for key, title in (
            ("lookups", "SAVED IP RECORDS"),
            ("unique_countries", "COUNTRIES OBSERVED"),
            ("unique_asns", "UNIQUE ASNs"),
            ("rdap_available", "RDAP RECORDS"),
            ("multi_provider_verified", "MULTI-SOURCE CHECKS"),
            ("ipv4", "IPv4"),
            ("ipv6", "IPv6"),
        ):
            panel = QFrame()
            panel.setObjectName("panel")
            panel_layout = QVBoxLayout(panel)
            value = QLabel("0")
            value.setObjectName("metricValueSmall")
            name = QLabel(title)
            name.setObjectName("muted")
            panel_layout.addWidget(value)
            panel_layout.addWidget(name)
            network_metrics.addWidget(panel)
            self.dashboard_network_metrics[key] = value
        layout.addLayout(network_metrics)

        rankings = QHBoxLayout()
        self.dashboard_country_table = QTableWidget(0, 2)
        self.dashboard_country_table.setHorizontalHeaderLabels(["COUNTRY", "LOOKUPS"])
        self.dashboard_asn_table = QTableWidget(0, 2)
        self.dashboard_asn_table.setHorizontalHeaderLabels(["ASN", "LOOKUPS"])
        self.dashboard_owner_table = QTableWidget(0, 2)
        self.dashboard_owner_table.setHorizontalHeaderLabels(["NETWORK / ORGANIZATION", "LOOKUPS"])
        for table in (self.dashboard_country_table, self.dashboard_asn_table, self.dashboard_owner_table):
            table.setAlternatingRowColors(True)
            table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
            table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
            table.verticalHeader().setVisible(False)
            table.setMinimumHeight(190)
        for title, table in (
            ("TOP COUNTRIES", self.dashboard_country_table),
            ("TOP ASNs", self.dashboard_asn_table),
            ("TOP NETWORK OWNERS", self.dashboard_owner_table),
        ):
            panel = QFrame()
            panel.setObjectName("panel")
            panel_layout = QVBoxLayout(panel)
            label = QLabel(title)
            label.setObjectName("sectionTitle")
            panel_layout.addWidget(label)
            panel_layout.addWidget(table)
            rankings.addWidget(panel, 1)
        layout.addLayout(rankings)

        security_heading = QLabel("Security events & threat intelligence activity")
        security_heading.setObjectName("sectionTitle")
        security_caption = QLabel("Prioritized from saved IP lookup evidence only. Flags and community reports are observations, not proof of malicious activity.")
        security_caption.setObjectName("muted")
        security_caption.setWordWrap(True)
        layout.addWidget(security_heading)
        layout.addWidget(security_caption)

        security_metrics = QHBoxLayout()
        self.dashboard_security_metrics: dict[str, QLabel] = {}
        for key, title in (
            ("high_risk", "HIGH-RISK IP RECORDS"),
            ("critical", "CRITICAL RECORDS"),
            ("reputation_supported", "REPUTATION-SUPPORTED"),
            ("suspicious_network", "NETWORK FLAGS OBSERVED"),
        ):
            panel = QFrame()
            panel.setObjectName("panel")
            panel_layout = QVBoxLayout(panel)
            value = QLabel("0")
            value.setObjectName("metricValueSmall")
            name = QLabel(title)
            name.setObjectName("muted")
            panel_layout.addWidget(value)
            panel_layout.addWidget(name)
            security_metrics.addWidget(panel)
            self.dashboard_security_metrics[key] = value
        layout.addLayout(security_metrics)

        self.dashboard_security_events = QTableWidget(0, 6)
        self.dashboard_security_events.setHorizontalHeaderLabels([
            "LAST CHECKED", "IP ADDRESS", "RISK SCORE", "SEVERITY",
            "OBSERVED NETWORK SIGNALS", "REPUTATION EVIDENCE",
        ])
        self.dashboard_security_events.setAlternatingRowColors(True)
        self.dashboard_security_events.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.dashboard_security_events.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.dashboard_security_events.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.dashboard_security_events.horizontalHeader().setStretchLastSection(True)
        self.dashboard_security_events.setMinimumHeight(240)
        layout.addWidget(self.dashboard_security_events)

        change_heading = QLabel("IP risk changes & timeline")
        change_heading.setObjectName("sectionTitle")
        change_caption = QLabel("Compares the earliest and latest valid saved score for each IP in the selected range. At least two observations are required.")
        change_caption.setObjectName("muted")
        change_caption.setWordWrap(True)
        layout.addWidget(change_heading)
        layout.addWidget(change_caption)

        change_metrics = QHBoxLayout()
        self.dashboard_change_metrics: dict[str, QLabel] = {}
        for key, title in (
            ("tracked_ips", "IPS WITH HISTORY"),
            ("increased", "RISK INCREASED"),
            ("decreased", "RISK DECREASED"),
            ("unchanged", "UNCHANGED"),
        ):
            panel = QFrame()
            panel.setObjectName("panel")
            panel_layout = QVBoxLayout(panel)
            value = QLabel("0")
            value.setObjectName("metricValueSmall")
            name = QLabel(title)
            name.setObjectName("muted")
            panel_layout.addWidget(value)
            panel_layout.addWidget(name)
            change_metrics.addWidget(panel)
            self.dashboard_change_metrics[key] = value
        layout.addLayout(change_metrics)

        self.dashboard_risk_changes = QTableWidget(0, 8)
        self.dashboard_risk_changes.setHorizontalHeaderLabels([
            "IP ADDRESS", "EARLIER SCORE", "LATEST SCORE", "CHANGE",
            "DIRECTION", "LATEST SEVERITY", "OBSERVATIONS", "LAST CHECKED",
        ])
        self.dashboard_risk_changes.setAlternatingRowColors(True)
        self.dashboard_risk_changes.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.dashboard_risk_changes.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.dashboard_risk_changes.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.dashboard_risk_changes.horizontalHeader().setStretchLastSection(True)
        self.dashboard_risk_changes.setMinimumHeight(230)
        layout.addWidget(self.dashboard_risk_changes)

        
        investigation_heading = QLabel("IP investigation drill-down")
        investigation_heading.setObjectName("sectionTitle")
        investigation_caption = QLabel("Select an IP from locally saved lookups to inspect its latest network evidence, reputation data and complete saved score timeline.")
        investigation_caption.setObjectName("muted")
        investigation_caption.setWordWrap(True)
        layout.addWidget(investigation_heading)
        layout.addWidget(investigation_caption)

        investigation_controls = QHBoxLayout()
        self.dashboard_investigation_ip = QComboBox()
        self.dashboard_investigation_ip.setMinimumWidth(260)
        self.dashboard_investigation_ip.currentIndexChanged.connect(self.refresh_dashboard_ip_investigation)
        investigation_controls.addWidget(QLabel("Saved IP address"))
        investigation_controls.addWidget(self.dashboard_investigation_ip, 1)
        inspect_button = QPushButton("Inspect selected IP")
        inspect_button.clicked.connect(self.refresh_dashboard_ip_investigation)
        investigation_controls.addWidget(inspect_button)
        layout.addLayout(investigation_controls)

        self.dashboard_investigation_summary = QLabel("No saved IP selected.")
        self.dashboard_investigation_summary.setObjectName("muted")
        self.dashboard_investigation_summary.setWordWrap(True)
        layout.addWidget(self.dashboard_investigation_summary)

        investigation_tables = QHBoxLayout()
        self.dashboard_investigation_details = QTableWidget(0, 2)
        self.dashboard_investigation_details.setHorizontalHeaderLabels(["LATEST INTELLIGENCE FIELD", "SAVED VALUE"])
        self.dashboard_investigation_history = QTableWidget(0, 7)
        self.dashboard_investigation_history.setHorizontalHeaderLabels([
            "CHECKED AT", "RISK SCORE", "SEVERITY", "NETWORK OWNER",
            "COUNTRY", "REPUTATION", "SOURCE COVERAGE",
        ])
        for table in (self.dashboard_investigation_details, self.dashboard_investigation_history):
            table.setAlternatingRowColors(True)
            table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
            table.verticalHeader().setVisible(False)
            table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
            table.horizontalHeader().setStretchLastSection(True)
            table.setMinimumHeight(250)
        details_panel = QFrame()
        details_panel.setObjectName("panel")
        details_layout = QVBoxLayout(details_panel)
        details_title = QLabel("LATEST NETWORK & REPUTATION EVIDENCE")
        details_title.setObjectName("sectionTitle")
        details_layout.addWidget(details_title)
        details_layout.addWidget(self.dashboard_investigation_details)
        history_panel = QFrame()
        history_panel.setObjectName("panel")
        history_layout = QVBoxLayout(history_panel)
        history_title = QLabel("SAVED LOOKUP TIMELINE")
        history_title.setObjectName("sectionTitle")
        history_layout.addWidget(history_title)
        history_layout.addWidget(self.dashboard_investigation_history)
        investigation_tables.addWidget(details_panel, 1)
        investigation_tables.addWidget(history_panel, 2)
        layout.addLayout(investigation_tables)


        comparison_heading = QLabel("IP intelligence comparison")
        comparison_heading.setObjectName("sectionTitle")
        comparison_caption = QLabel("Compare the latest saved observations for two different IP addresses. Only recorded fields are compared; unavailable data is not treated as a match.")
        comparison_caption.setObjectName("muted")
        comparison_caption.setWordWrap(True)
        layout.addWidget(comparison_heading)
        layout.addWidget(comparison_caption)

        comparison_controls = QHBoxLayout()
        self.dashboard_compare_first = QComboBox()
        self.dashboard_compare_second = QComboBox()
        self.dashboard_compare_first.setMinimumWidth(220)
        self.dashboard_compare_second.setMinimumWidth(220)
        comparison_controls.addWidget(QLabel("IP A"))
        comparison_controls.addWidget(self.dashboard_compare_first, 1)
        comparison_controls.addWidget(QLabel("IP B"))
        comparison_controls.addWidget(self.dashboard_compare_second, 1)
        compare_button = QPushButton("Compare IPs")
        compare_button.clicked.connect(self.refresh_dashboard_ip_comparison)
        comparison_controls.addWidget(compare_button)
        layout.addLayout(comparison_controls)

        self.dashboard_comparison_summary = QLabel("Select two different saved IP addresses.")
        self.dashboard_comparison_summary.setObjectName("muted")
        self.dashboard_comparison_summary.setWordWrap(True)
        layout.addWidget(self.dashboard_comparison_summary)
        self.dashboard_comparison_table = QTableWidget(0, 4)
        self.dashboard_comparison_table.setHorizontalHeaderLabels([
            "INTELLIGENCE FIELD", "IP A", "IP B", "COMPARISON",
        ])
        self.dashboard_comparison_table.setAlternatingRowColors(True)
        self.dashboard_comparison_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.dashboard_comparison_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.dashboard_comparison_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.dashboard_comparison_table.horizontalHeader().setStretchLastSection(True)
        self.dashboard_comparison_table.setMinimumHeight(300)
        layout.addWidget(self.dashboard_comparison_table)

        case_heading = QLabel("Investigation case notes")
        case_heading.setObjectName("sectionTitle")
        case_caption = QLabel("Private local case tracking for the selected IP. Notes stay in this computer's IPVerity database and are not sent to lookup providers.")
        case_caption.setObjectName("muted")
        case_caption.setWordWrap(True)
        layout.addWidget(case_heading)
        layout.addWidget(case_caption)
        case_controls = QHBoxLayout()
        self.dashboard_case_status = QComboBox()
        for case_status in ("New", "Investigating", "Escalated", "Resolved", "False Positive"):
            self.dashboard_case_status.addItem(case_status, case_status)
        case_controls.addWidget(QLabel("Case status"))
        case_controls.addWidget(self.dashboard_case_status)
        case_controls.addStretch()
        save_case_button = QPushButton("Save case notes")
        save_case_button.clicked.connect(self.save_dashboard_investigation_case)
        case_controls.addWidget(save_case_button)
        layout.addLayout(case_controls)
        self.dashboard_case_notes = QTextEdit()
        self.dashboard_case_notes.setPlaceholderText("Record investigation findings, validation steps, analyst observations, and follow-up actions…")
        self.dashboard_case_notes.setMaximumHeight(130)
        self.dashboard_case_notes.setAcceptRichText(False)
        layout.addWidget(self.dashboard_case_notes)
        self.dashboard_case_updated = QLabel("No case notes saved for this IP.")
        self.dashboard_case_updated.setObjectName("muted")
        self.dashboard_case_updated.setWordWrap(True)
        layout.addWidget(self.dashboard_case_updated)

        export_controls = QHBoxLayout()
        export_note = QLabel("Export includes the selected IP's saved evidence and timeline; the current comparison pair is included when both records are available.")
        export_note.setObjectName("muted")
        export_note.setWordWrap(True)
        export_controls.addWidget(export_note, 1)
        self.dashboard_investigation_csv_button = QPushButton("Export investigation CSV")
        self.dashboard_investigation_csv_button.clicked.connect(self.export_dashboard_investigation_csv)
        export_controls.addWidget(self.dashboard_investigation_csv_button)
        self.dashboard_investigation_pdf_button = QPushButton("Export investigation PDF")
        self.dashboard_investigation_pdf_button.clicked.connect(self.export_dashboard_investigation_pdf)
        export_controls.addWidget(self.dashboard_investigation_pdf_button)
        layout.addLayout(export_controls)

        activity_heading = QLabel("Recent activity")
        activity_heading.setObjectName("sectionTitle")
        layout.addWidget(activity_heading)
        self.dashboard_activity = QTableWidget(0, 5)
        self.dashboard_activity.setHorizontalHeaderLabels(["Time", "Activity", "Target", "Status", "Details"])
        self.dashboard_activity.setAlternatingRowColors(True)
        self.dashboard_activity.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.dashboard_activity.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.dashboard_activity.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.dashboard_activity, 1)

        actions = QHBoxLayout()
        actions.addStretch()
        refresh = QPushButton("Refresh dashboard")
        refresh.clicked.connect(self.refresh_dashboard)
        actions.addWidget(refresh)
        layout.addLayout(actions)
        return tab

    def refresh_dashboard(self) -> None:
        """Request dashboard data asynchronously so navigation stays responsive."""
        if getattr(self, "_is_shutting_down", False):
            return
        if not hasattr(self, "dashboard_values"):
            return
        period = self.dashboard_period.currentData() if hasattr(self, "dashboard_period") else "all"
        worker = getattr(self, "_dashboard_refresh_worker", None)
        if worker is not None and worker.isRunning():
            self._dashboard_refresh_pending = True
            return
        self._dashboard_refresh_pending = False
        worker = _DashboardRefreshWorker(str(period), self)
        self._dashboard_refresh_worker = worker
        worker.succeeded.connect(self._apply_dashboard_refresh)
        worker.failed.connect(self._dashboard_refresh_failed)
        worker.finished.connect(lambda current=worker: self._finish_dashboard_refresh(current))
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def _dashboard_refresh_failed(self, message: str) -> None:
        self.statusBar().showMessage("Dashboard data unavailable: " + str(message)[:180])

    def _finish_dashboard_refresh(self, worker: _DashboardRefreshWorker) -> None:
        if getattr(self, "_dashboard_refresh_worker", None) is worker:
            self._dashboard_refresh_worker = None
        if getattr(self, "_dashboard_refresh_pending", False):
            self._dashboard_refresh_pending = False
            if not getattr(self, "_is_shutting_down", False):
                QTimer.singleShot(0, self.refresh_dashboard)

    def _start_dashboard_table_render(
        self, tasks: list[tuple[QTableWidget, list[list[Any]]]],
    ) -> None:
        """Queue dashboard table rows for bounded rendering across Qt event-loop turns."""
        timer = getattr(self, "_dashboard_render_timer", None)
        if timer is not None:
            timer.stop()
        for task in getattr(self, "_dashboard_render_queue", []):
            table = task["table"]
            try:
                table.setUpdatesEnabled(True)
                table.setSortingEnabled(task["sorting_enabled"])
            except RuntimeError:
                pass
        self._dashboard_render_queue = []
        for table, rows in tasks:
            sorting_enabled = table.isSortingEnabled()
            table.setSortingEnabled(False)
            table.setUpdatesEnabled(False)
            table.setRowCount(len(rows))
            self._dashboard_render_queue.append({
                "table": table, "rows": rows, "index": 0, "column": 0,
                "sorting_enabled": sorting_enabled,
            })
        self._dashboard_render_task_index = 0
        timer = timer or QTimer(self)
        if getattr(self, "_dashboard_render_timer", None) is None:
            # Yield briefly between bounded batches so input, paint, and navigation events stay responsive.
            timer.setInterval(16)
            timer.timeout.connect(self._render_dashboard_table_chunk)
            self._dashboard_render_timer = timer
        if self._dashboard_render_queue:
            timer.start()
        else:
            for table, _rows in tasks:
                table.setUpdatesEnabled(True)

    def _render_dashboard_table_chunk(self) -> None:
        """Render at most 240 dashboard cells per event-loop turn."""
        queue = getattr(self, "_dashboard_render_queue", [])
        task_index = int(getattr(self, "_dashboard_render_task_index", 0))
        remaining_cells = 240
        while task_index < len(queue) and remaining_cells > 0:
            task = queue[task_index]
            rows = task["rows"]
            row_index = task["index"]
            column_index = int(task.get("column", 0))
            table = task["table"]
            while row_index < len(rows) and remaining_cells > 0:
                row_values = rows[row_index]
                while column_index < len(row_values) and remaining_cells > 0:
                    value = row_values[column_index]
                    cell = QTableWidgetItem(str(value) if value is not None else "—")
                    if table is getattr(self, "dashboard_activity", None) and column_index == 4 and value:
                        cell.setToolTip(str(value))
                    table.setItem(row_index, column_index, cell)
                    column_index += 1
                    remaining_cells -= 1
                if column_index >= len(row_values):
                    row_index += 1
                    column_index = 0
            task["index"] = row_index
            task["column"] = column_index
            if row_index >= len(rows):
                table.setUpdatesEnabled(True)
                table.setSortingEnabled(task["sorting_enabled"])
                task_index += 1
        self._dashboard_render_task_index = task_index
        if task_index >= len(queue):
            timer = getattr(self, "_dashboard_render_timer", None)
            if timer is not None:
                timer.stop()
            self._dashboard_render_queue = []
            self._dashboard_render_task_index = 0

    def _apply_dashboard_refresh(self, payload: object) -> None:
        try:
            if not isinstance(payload, tuple) or len(payload) != 3:
                raise ValueError("Dashboard worker returned an invalid payload.")
            period, snapshot, lookup_rows = payload
            if not isinstance(snapshot, dict):
                raise ValueError("Dashboard storage returned an invalid summary.")
            risk_summary = snapshot.get("risk")
            if not isinstance(risk_summary, dict):
                risk_summary = {}
            for key, label in self.dashboard_values.items():
                value = snapshot.get(key, 0)
                label.setText(f"{value:,}" if isinstance(value, (int, float)) else "0")
            for key, label in self.dashboard_risk_values.items():
                value = risk_summary.get(key, 0)
                label.setText(f"{value:,}" if isinstance(value, (int, float)) else "0")
            rows = _dashboard_dict_rows(snapshot.get("recent_activity"))
            lookup_rows = _dashboard_dict_rows(lookup_rows)
            dashboard_analytics = snapshot.get("_dashboard_analytics")
            if not isinstance(dashboard_analytics, dict):
                raise ValueError("Dashboard analytics were not prepared by the background worker.")
            self._dashboard_investigation_rows = lookup_rows
            investigation_index = snapshot.get("_dashboard_investigation_index")
            self._dashboard_investigation_index = investigation_index if isinstance(investigation_index, dict) else build_dashboard_investigation_index(lookup_rows)
            prepared_choices = snapshot.get("_dashboard_investigation_choices")
            prepared_positions = snapshot.get("_dashboard_investigation_choice_positions")
            if isinstance(prepared_choices, list) and isinstance(prepared_positions, dict):
                self._dashboard_investigation_choices = prepared_choices
                self._dashboard_investigation_choice_positions = prepared_positions
                revision = snapshot.get("_dashboard_investigation_choices_revision")
                self._dashboard_investigation_choices_revision = (
                    revision if isinstance(revision, int) else hash(tuple(prepared_choices))
                )
            else:
                choices, positions = build_dashboard_investigation_choices(self._dashboard_investigation_index)
                self._dashboard_investigation_choices = choices
                self._dashboard_investigation_choice_positions = positions
                self._dashboard_investigation_choices_revision = hash(tuple(choices))
            self._refresh_dashboard_investigation_choices()
            analytics = dashboard_analytics.get("ip_risk")
            if not isinstance(analytics, dict):
                raise ValueError("Dashboard risk analytics are unavailable.")
            self.dashboard_ip_trend.set_data(analytics["daily"])
            total_scored = analytics["scored_lookups"]
            for level, (count_label, bar) in self.dashboard_ip_distribution.items():
                count = analytics["distribution"].get(level, 0)
                count_label.setText(f"{count:,}")
                bar.setValue(round((count / total_scored) * 100) if total_scored else 0)
            self.dashboard_ip_distribution_total.setText(f"{total_scored:,} scored lookups")
            network_summary = dashboard_analytics.get("network")
            if not isinstance(network_summary, dict):
                raise ValueError("Dashboard network analytics are unavailable.")
            for key, label in self.dashboard_network_metrics.items():
                label.setText(f"{network_summary.get(key, 0):,}")
            security_summary = dashboard_analytics.get("security")
            if not isinstance(security_summary, dict):
                security_summary = {}
            change_summary = dashboard_analytics.get("risk_changes")
            if not isinstance(change_summary, dict):
                change_summary = {}
            prepared_table_rows = snapshot.get("_dashboard_table_render_rows")
            if not isinstance(prepared_table_rows, dict):
                prepared_table_rows = build_dashboard_table_render_rows(snapshot, dashboard_analytics)
            dashboard_render_tasks: list[tuple[QTableWidget, list[list[Any]]]] = [
                (self.dashboard_country_table, prepared_table_rows.get("countries", [])),
                (self.dashboard_asn_table, prepared_table_rows.get("asns", [])),
                (self.dashboard_owner_table, prepared_table_rows.get("network_owners", [])),
                (self.dashboard_security_events, prepared_table_rows.get("security_events", [])),
                (self.dashboard_risk_changes, prepared_table_rows.get("risk_changes", [])),
                (self.dashboard_activity, prepared_table_rows.get("recent_activity", [])),
            ]
            event_rows = security_summary.get("events", [])
            change_rows = change_summary.get("events", [])
            self.dashboard_security_events.setToolTip(
                f"Showing {len(event_rows)} prioritized records from saved lookup history."
            )
            self.dashboard_risk_changes.setToolTip(
                f"{len(change_rows)} IPs with at least two valid saved risk observations."
            )
            if not rows:
                self.dashboard_activity.setToolTip("No local activity has been recorded yet.")
            self._start_dashboard_table_render(dashboard_render_tasks)
            range_label = {"7d": "last 7 days", "30d": "last 30 days", "all": "all time"}.get(period, "selected range")
            self.statusBar().showMessage(f"Dashboard refreshed — {range_label}")
        except Exception as exc:
            self.statusBar().showMessage(f"Dashboard data unavailable: {exc}")


    def _refresh_dashboard_investigation_choices(self) -> None:
        """Populate the IP selector from saved records without losing a valid selection."""
        index = getattr(self, "_dashboard_investigation_index", None)
        if not isinstance(index, dict):
            index = build_dashboard_investigation_index(getattr(self, "_dashboard_investigation_rows", []))
            self._dashboard_investigation_index = index
        ordered = getattr(self, "_dashboard_investigation_choices", None)
        positions = getattr(self, "_dashboard_investigation_choice_positions", None)
        if not isinstance(ordered, list) or not isinstance(positions, dict):
            ordered, positions = build_dashboard_investigation_choices(index)
            self._dashboard_investigation_choices = ordered
            self._dashboard_investigation_choice_positions = positions
        revision = getattr(self, "_dashboard_investigation_choices_revision", hash(tuple(ordered)))

        def populate_selector(selector: QComboBox) -> None:
            # Dashboard period refreshes often produce the same IP choices. Avoid
            # clearing/recreating every Qt item unless the background-prepared
            # choice revision actually changed.
            if selector.property("_ipverity_choices_revision") == revision:
                return
            selected = selector.currentData()
            selector.blockSignals(True)
            selector.clear()
            selector.addItems(ordered)
            if selected in positions:
                selector.setCurrentIndex(positions[selected])
            selector.blockSignals(False)
            selector.setProperty("_ipverity_choices_revision", revision)

        populate_selector(self.dashboard_investigation_ip)
        self.refresh_dashboard_ip_investigation()
        if hasattr(self, "dashboard_compare_first"):
            for selector in (self.dashboard_compare_first, self.dashboard_compare_second):
                populate_selector(selector)
            if self.dashboard_compare_first.count() >= 2:
                if self.dashboard_compare_second.currentData() == self.dashboard_compare_first.currentData():
                    self.dashboard_compare_second.setCurrentIndex(1 if self.dashboard_compare_first.currentIndex() == 0 else 0)
            self.refresh_dashboard_ip_comparison()

    def _start_dashboard_investigation_table_render(
        self, tasks: list[tuple[QTableWidget, list[list[Any]]]],
    ) -> None:
        """Render selected-IP details and timeline in bounded batches."""
        timer = getattr(self, "_dashboard_investigation_render_timer", None)
        if timer is not None:
            timer.stop()
        for task in getattr(self, "_dashboard_investigation_render_queue", []):
            table = task["table"]
            try:
                table.setUpdatesEnabled(True)
                table.setSortingEnabled(task["sorting_enabled"])
            except RuntimeError:
                pass
        self._dashboard_investigation_render_queue = []
        for table, rows in tasks:
            sorting_enabled = table.isSortingEnabled()
            table.setSortingEnabled(False)
            table.setUpdatesEnabled(False)
            table.setRowCount(len(rows))
            self._dashboard_investigation_render_queue.append({
                "table": table, "rows": rows, "index": 0, "column": 0,
                "sorting_enabled": sorting_enabled,
            })
        self._dashboard_investigation_render_task_index = 0
        timer = timer or QTimer(self)
        if getattr(self, "_dashboard_investigation_render_timer", None) is None:
            # Yield between bounded batches to keep dashboard interactions responsive.
            timer.setInterval(16)
            timer.timeout.connect(self._render_dashboard_investigation_table_chunk)
            self._dashboard_investigation_render_timer = timer
        if self._dashboard_investigation_render_queue:
            timer.start()
        else:
            for table, _rows in tasks:
                table.setUpdatesEnabled(True)

    def _render_dashboard_investigation_table_chunk(self) -> None:
        """Render at most 240 investigation cells per event-loop turn."""
        queue = getattr(self, "_dashboard_investigation_render_queue", [])
        task_index = int(getattr(self, "_dashboard_investigation_render_task_index", 0))
        remaining_cells = 240
        while task_index < len(queue) and remaining_cells > 0:
            task = queue[task_index]
            rows = task["rows"]
            row_index = task["index"]
            column_index = int(task.get("column", 0))
            table = task["table"]
            while row_index < len(rows) and remaining_cells > 0:
                row_values = rows[row_index]
                while column_index < len(row_values) and remaining_cells > 0:
                    value = row_values[column_index]
                    table.setItem(
                        row_index, column_index,
                        QTableWidgetItem(str(value) if value is not None else "—"),
                    )
                    column_index += 1
                    remaining_cells -= 1
                if column_index >= len(row_values):
                    row_index += 1
                    column_index = 0
            task["index"] = row_index
            task["column"] = column_index
            if row_index >= len(rows):
                table.setUpdatesEnabled(True)
                table.setSortingEnabled(task["sorting_enabled"])
                task_index += 1
        self._dashboard_investigation_render_task_index = task_index
        if task_index >= len(queue):
            timer = getattr(self, "_dashboard_investigation_render_timer", None)
            if timer is not None:
                timer.stop()
            self._dashboard_investigation_render_queue = []
            self._dashboard_investigation_render_task_index = 0

    def refresh_dashboard_ip_investigation(self, *_args: Any) -> None:
        """Load the selected IP's saved evidence asynchronously."""
        if not hasattr(self, "dashboard_investigation_details"):
            return
        self._start_dashboard_investigation_table_render([])
        generation = int(getattr(self, "_dashboard_investigation_generation", 0)) + 1
        self._dashboard_investigation_generation = generation
        selected_ip = self.dashboard_investigation_ip.currentData()
        if not selected_ip:
            self._refresh_dashboard_case_notes(None)
            self.dashboard_investigation_summary.setText(
                "No valid saved IP lookup records are available in this activity range."
            )
            self.dashboard_investigation_details.setRowCount(0)
            self.dashboard_investigation_history.setRowCount(0)
            return

        selected_ip = str(selected_ip)
        self._refresh_dashboard_case_notes(selected_ip)
        self.dashboard_investigation_summary.setText(
            f"Preparing saved investigation timeline for {selected_ip}…"
        )
        self.dashboard_investigation_details.setRowCount(0)
        self.dashboard_investigation_history.setRowCount(0)
        index = getattr(self, "_dashboard_investigation_index", None)
        if not isinstance(index, dict):
            index = build_dashboard_investigation_index(
                getattr(self, "_dashboard_investigation_rows", [])
            )
            self._dashboard_investigation_index = index
        self._start_dashboard_investigation_worker(generation, selected_ip, index)

    def _start_dashboard_investigation_worker(
        self,
        generation: int,
        ip: str,
        index: dict[str, list[tuple[datetime, dict[str, Any]]]],
    ) -> None:
        """Run one selected-IP preparation job and coalesce rapid selector changes."""
        current = getattr(self, "_dashboard_investigation_worker", None)
        if current is not None and current.isRunning():
            self._dashboard_investigation_pending = (generation, ip, index)
            return
        self._dashboard_investigation_pending = None
        worker = _DashboardInvestigationWorker(generation, ip, index, self)
        self._dashboard_investigation_worker = worker
        worker.succeeded.connect(self._apply_dashboard_investigation)
        worker.failed.connect(self._dashboard_investigation_failed)
        worker.finished.connect(
            lambda current=worker: self._finish_dashboard_investigation_worker(current)
        )
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def _finish_dashboard_investigation_worker(
        self, worker: _DashboardInvestigationWorker,
    ) -> None:
        if getattr(self, "_dashboard_investigation_worker", None) is worker:
            self._dashboard_investigation_worker = None
        pending = getattr(self, "_dashboard_investigation_pending", None)
        self._dashboard_investigation_pending = None
        if not pending or getattr(self, "_is_shutting_down", False):
            return
        generation, ip, index = pending
        if generation != getattr(self, "_dashboard_investigation_generation", -1):
            return
        if str(self.dashboard_investigation_ip.currentData() or "") != ip:
            return
        self._start_dashboard_investigation_worker(generation, ip, index)

    def _dashboard_investigation_failed(
        self, generation: int, ip: str, message: str,
    ) -> None:
        if getattr(self, "_is_shutting_down", False):
            return
        if generation != getattr(self, "_dashboard_investigation_generation", -1):
            return
        if str(self.dashboard_investigation_ip.currentData() or "") != ip:
            return
        self.dashboard_investigation_summary.setText(
            f"Could not prepare saved investigation for {ip}: {str(message)[:180]}"
        )

    def _apply_dashboard_investigation(
        self,
        generation: int,
        selected_ip: str,
        investigation: object,
        history_render_rows: object,
    ) -> None:
        """Apply a selected-IP result only while it still matches the current selection."""
        if getattr(self, "_is_shutting_down", False):
            return
        if generation != getattr(self, "_dashboard_investigation_generation", -1):
            return
        if str(self.dashboard_investigation_ip.currentData() or "") != selected_ip:
            return
        if not isinstance(investigation, dict):
            self.dashboard_investigation_summary.setText(
                f"Saved investigation for {selected_ip} is unavailable."
            )
            return
        history_render_rows = (
            history_render_rows if isinstance(history_render_rows, list) else []
        )
        latest = investigation["latest"]
        history = investigation["history"]
        if not latest:
            self.dashboard_investigation_summary.setText("No valid saved observations found for this IP.")
            self.dashboard_investigation_details.setRowCount(0)
            self.dashboard_investigation_history.setRowCount(0)
            return

        risk_change = investigation["risk_change"]
        if risk_change:
            change_text = (
                f'{risk_change["direction"]} {risk_change["change"]:+d} points '
                f'({risk_change["first_score"]}/100 → {risk_change["latest_score"]}/100; '
                f'{risk_change["observations"]} scored observations)'
            )
        else:
            change_text = "Not enough valid scored observations to calculate a risk change."
        case = getattr(self, "_dashboard_selected_case", None)
        if isinstance(case, dict):
            case_text = f'Case: {case.get("status", "Unknown")} · Analyst notes: {len(str(case.get("notes") or ""))} characters'
        else:
            case_text = "Case: Not created"
        self.dashboard_investigation_summary.setText(
            f'{investigation["ip"]} · {len(history)} saved lookup(s) · Risk timeline: {change_text} · {case_text}'
        )

        reputation = latest.get("reputation")
        reputation = reputation if isinstance(reputation, dict) else {}
        reputation_status = str(reputation.get("status") or "Not saved").replace("_", " ").title()
        reputation_score = reputation.get("abuse_confidence_score")
        reputation_count = reputation.get("evidence_count")
        reputation_text = reputation_status
        if isinstance(reputation_score, int) and not isinstance(reputation_score, bool) and 0 <= reputation_score <= 100:
            reputation_text += f" · {reputation_score}/100 confidence"
        if isinstance(reputation_count, int) and not isinstance(reputation_count, bool) and reputation_count >= 0:
            reputation_text += f" · {reputation_count} reports"

        asn = latest.get("asn")
        if isinstance(asn, dict):
            asn = asn.get("asn") or asn.get("number") or asn.get("name")
        detail_fields = [
            ("IP address", investigation["ip"]),
            ("Last checked", latest.get("checked_at")),
            ("Risk score", f'{latest["risk_score"]}/100' if isinstance(latest.get("risk_score"), int) and not isinstance(latest.get("risk_score"), bool) else None),
            ("Risk severity", latest.get("risk_level")),
            ("Risk summary", latest.get("risk_summary")),
            ("Country / region / city", " / ".join(str(value) for value in (latest.get("country"), latest.get("region"), latest.get("city")) if value)),
            ("ISP", latest.get("isp")),
            ("Organization", latest.get("organization")),
            ("Network owner", latest.get("network_owner") or latest.get("network_name")),
            ("ASN", asn),
            ("Hostname", latest.get("hostname")),
            ("RDAP status", latest.get("rdap_status")),
            ("Registered network", latest.get("rdap_name")),
            ("Registered network owner", latest.get("rdap_owner")),
            ("Network CIDR", latest.get("rdap_cidr")),
            ("Tor / VPN / Proxy", " / ".join(
                f'{label}: {"Detected" if latest.get(field) is True else "Not detected" if latest.get(field) is False else "Not available"}'
                for field, label in (("is_tor", "Tor"), ("is_vpn", "VPN"), ("is_proxy", "Proxy"))
            )),
            ("Hosting / Relay", " / ".join(
                f'{label}: {"Detected" if latest.get(field) is True else "Not detected" if latest.get(field) is False else "Not available"}'
                for field, label in (("is_hosting", "Hosting"), ("is_relay", "Relay"))
            )),
            ("Reputation evidence", reputation_text),
            ("Provider coverage", latest.get("provider_count")),
            ("Source differences", latest.get("source_differences")),
        ]
        visible = [(label, value) for label, value in detail_fields if value not in (None, "", [], {})]
        detail_render_rows = []
        for label, value in visible:
            if isinstance(value, (dict, list, tuple)):
                value = str(value)
            detail_render_rows.append([label, value])

        self._start_dashboard_investigation_table_render([
            (self.dashboard_investigation_details, detail_render_rows),
            (self.dashboard_investigation_history, history_render_rows),
        ])



    def _refresh_dashboard_case_notes(self, ip: str | None) -> None:
        """Load local case notes asynchronously without changing saved IP evidence."""
        if not hasattr(self, "dashboard_case_notes"):
            return
        self._dashboard_case_load_generation = int(
            getattr(self, "_dashboard_case_load_generation", 0)
        ) + 1
        generation = self._dashboard_case_load_generation
        self._dashboard_selected_case = None
        self.dashboard_case_notes.blockSignals(True)
        self.dashboard_case_notes.clear()
        self.dashboard_case_status.setCurrentIndex(0)
        self.dashboard_case_notes.blockSignals(False)
        if not ip:
            self.dashboard_case_updated.setText("Select a saved IP address to manage its local case notes.")
            return
        if getattr(self, "_is_shutting_down", False):
            return
        worker = None
        is_new_worker = False
        workers = getattr(self, "_investigation_case_workers", None)
        if workers is None:
            workers = []
            self._investigation_case_workers = workers
        # Reuse an in-flight load for the same IP instead of queuing duplicate SQLite reads
        # when an analyst changes selections quickly and returns to an earlier address.
        for current in workers:
            if (
                getattr(current, "operation", None) == "load"
                and getattr(current, "ip", None) == str(ip)
                and current.isRunning()
            ):
                worker = current
                worker.dashboard_generation = generation
                break
        if worker is None:
            worker = _InvestigationCaseWorker("load", str(ip), parent=self)
            worker.dashboard_generation = generation
            workers.append(worker)
            is_new_worker = True
        if is_new_worker:
            worker.succeeded.connect(
                lambda operation, address, result, current=worker:
                    self._investigation_case_succeeded(
                        current, operation, address, result,
                        int(getattr(current, "dashboard_generation", -1)),
                    )
            )
            worker.failed.connect(
                lambda operation, address, message, current=worker:
                    self._investigation_case_failed(
                        current, operation, address, message,
                        int(getattr(current, "dashboard_generation", -1)),
                    )
            )
            worker.finished.connect(
                lambda current=worker: self._finish_investigation_case_worker(current)
            )
            worker.finished.connect(worker.deleteLater)
        self.dashboard_case_updated.setText("Loading local case notes…")
        if is_new_worker:
            worker.start()

    def _investigation_case_succeeded(
        self, worker: _InvestigationCaseWorker, operation: str, ip: str,
        result: object, generation: int,
    ) -> None:
        if getattr(self, "_is_shutting_down", False):
            return
        if operation == "load":
            if generation != getattr(self, "_dashboard_case_load_generation", -1):
                return
            if str(self.dashboard_investigation_ip.currentData() or "") != ip:
                return
            self.dashboard_case_notes.blockSignals(True)
            if isinstance(result, dict):
                self._dashboard_selected_case = result
                index = self.dashboard_case_status.findData(result.get("status"))
                if index >= 0:
                    self.dashboard_case_status.setCurrentIndex(index)
                self.dashboard_case_notes.setPlainText(str(result.get("notes") or ""))
                self.dashboard_case_updated.setText(
                    f'Last saved: {result.get("updated_at")} · Stored locally on this computer.'
                )
            else:
                self._dashboard_selected_case = None
                self.dashboard_case_updated.setText("No case notes saved for this IP yet.")
            self.dashboard_case_notes.blockSignals(False)
            return
        if operation == "save" and isinstance(result, dict):
            if str(self.dashboard_investigation_ip.currentData() or "") == ip:
                self._dashboard_selected_case = result
                self.dashboard_case_updated.setText(
                    f'Case saved · {result.get("status")} · {result.get("updated_at")} · Stored locally on this computer.'
                )

    def _investigation_case_failed(
        self, worker: _InvestigationCaseWorker, operation: str, ip: str,
        message: str, generation: int,
    ) -> None:
        if getattr(self, "_is_shutting_down", False):
            return
        if operation == "load" and generation == getattr(self, "_dashboard_case_load_generation", -1):
            self.dashboard_case_updated.setText(f"Could not load local case notes: {message}")
        elif operation == "save" and str(self.dashboard_investigation_ip.currentData() or "") == ip:
            self.dashboard_case_updated.setText(f"Case notes could not be saved: {message}")

    def _finish_investigation_case_worker(self, worker: _InvestigationCaseWorker) -> None:
        workers = getattr(self, "_investigation_case_workers", [])
        if worker in workers:
            workers.remove(worker)

    def save_dashboard_investigation_case(self) -> None:
        """Save analyst notes and case status in a tracked background worker."""
        selected_ip = self.dashboard_investigation_ip.currentData()
        if not selected_ip:
            QMessageBox.information(self, "Investigation case", "Select a saved IP address first.")
            return
        if getattr(self, "_is_shutting_down", False):
            return
        worker = _InvestigationCaseWorker(
            "save", str(selected_ip),
            str(self.dashboard_case_status.currentData()),
            self.dashboard_case_notes.toPlainText(),
            self,
        )
        workers = getattr(self, "_investigation_case_workers", None)
        if workers is None:
            workers = []
            self._investigation_case_workers = workers
        workers.append(worker)
        worker.succeeded.connect(
            lambda operation, address, result, current=worker:
                self._investigation_case_succeeded(
                    current, operation, address, result,
                    int(getattr(self, "_dashboard_case_load_generation", 0)),
                )
        )
        worker.failed.connect(
            lambda operation, address, message, current=worker:
                self._investigation_case_failed(
                    current, operation, address, message,
                    int(getattr(self, "_dashboard_case_load_generation", 0)),
                )
        )
        worker.finished.connect(
            lambda current=worker: self._finish_investigation_case_worker(current)
        )
        worker.finished.connect(worker.deleteLater)
        self.dashboard_case_updated.setText("Saving case notes in the background…")
        worker.start()

    def refresh_dashboard_ip_comparison(self, *_args: Any) -> None:
        """Render side-by-side latest saved intelligence for the chosen IP pair."""
        if not hasattr(self, "dashboard_comparison_table"):
            return
        first_ip = self.dashboard_compare_first.currentData()
        second_ip = self.dashboard_compare_second.currentData()
        if not first_ip or not second_ip:
            self.dashboard_comparison_summary.setText("At least two valid saved IP addresses are required for comparison.")
            self.dashboard_comparison_table.setRowCount(0)
            return
        if first_ip == second_ip:
            self.dashboard_comparison_summary.setText("Choose two different IP addresses.")
            self.dashboard_comparison_table.setRowCount(0)
            return
        comparison = summarize_dashboard_ip_comparison(
            getattr(self, "_dashboard_investigation_rows", []), str(first_ip), str(second_ip),
            getattr(self, "_dashboard_investigation_index", None),
        )
        first, second = comparison["first"], comparison["second"]
        if first is None or second is None:
            self.dashboard_comparison_summary.setText("A valid saved observation is missing for one or both selected IP addresses.")
            self.dashboard_comparison_table.setRowCount(0)
            return

        def display(value: Any) -> str:
            if value is None or value == "":
                return "Not available"
            if isinstance(value, bool):
                return "Detected" if value else "Not detected"
            if isinstance(value, dict):
                for key in ("asn", "number", "name"):
                    if value.get(key) not in (None, ""):
                        return str(value[key])
                return "Structured value recorded"
            if isinstance(value, (list, tuple)):
                return ", ".join(str(part) for part in value) if value else "Not available"
            return str(value)

        def risk_score(record: dict[str, Any]) -> int | None:
            value = record.get("risk_score")
            return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 100 else None

        reputation_a = first.get("reputation") if isinstance(first.get("reputation"), dict) else {}
        reputation_b = second.get("reputation") if isinstance(second.get("reputation"), dict) else {}
        fields = [
            ("Latest checked", first.get("checked_at"), second.get("checked_at"), "Timestamp comparison"),
            ("Risk score (/100)", risk_score(first), risk_score(second), "Score difference"),
            ("Risk severity", first.get("risk_level"), second.get("risk_level"), "Classification"),
            ("Country", first.get("country"), second.get("country"), "Geographic match"),
            ("Region", first.get("region"), second.get("region"), "Regional match"),
            ("City", first.get("city"), second.get("city"), "City match"),
            ("ISP", first.get("isp"), second.get("isp"), "Network provider match"),
            ("Organization", first.get("organization"), second.get("organization"), "Organization match"),
            ("Network owner", first.get("network_owner") or first.get("network_name"), second.get("network_owner") or second.get("network_name"), "Network ownership match"),
            ("ASN", first.get("asn") or first.get("asn_number"), second.get("asn") or second.get("asn_number"), "ASN match"),
            ("Hostname", first.get("hostname"), second.get("hostname"), "Hostname match"),
            ("RDAP network", first.get("rdap_name"), second.get("rdap_name"), "Registration name match"),
            ("RDAP CIDR", first.get("rdap_cidr"), second.get("rdap_cidr"), "Registered range match"),
            ("Tor", first.get("is_tor"), second.get("is_tor"), "Observed flag"),
            ("VPN", first.get("is_vpn"), second.get("is_vpn"), "Observed flag"),
            ("Proxy", first.get("is_proxy"), second.get("is_proxy"), "Observed flag"),
            ("Hosting", first.get("is_hosting"), second.get("is_hosting"), "Observed flag"),
            ("Relay", first.get("is_relay"), second.get("is_relay"), "Observed flag"),
            ("Reputation status", reputation_a.get("status"), reputation_b.get("status"), "Provider status"),
            ("Abuse confidence (/100)", reputation_a.get("abuse_confidence_score"), reputation_b.get("abuse_confidence_score"), "Confidence difference"),
            ("Reputation reports", reputation_a.get("evidence_count"), reputation_b.get("evidence_count"), "Report-count difference"),
            ("Provider coverage", first.get("provider_count"), second.get("provider_count"), "Source count"),
        ]
        self.dashboard_comparison_table.setRowCount(len(fields))
        for row_index, (label, value_a, value_b, comparison_label) in enumerate(fields):
            a_text, b_text = display(value_a), display(value_b)
            if label == "Risk score (/100)" and isinstance(value_a, int) and isinstance(value_b, int):
                outcome = f"{value_a - value_b:+d} points (A − B)"
            elif label in {"Abuse confidence (/100)", "Reputation reports"} and isinstance(value_a, int) and not isinstance(value_a, bool) and isinstance(value_b, int) and not isinstance(value_b, bool):
                outcome = f"{value_a - value_b:+d} (A − B)"
            elif value_a is None or value_a == "" or value_b is None or value_b == "":
                outcome = "Insufficient saved data"
            elif isinstance(value_a, bool) and isinstance(value_b, bool):
                outcome = "Same observation" if value_a == value_b else "Different observations"
            else:
                outcome = "Same recorded value" if a_text.casefold() == b_text.casefold() else "Different recorded values"
            values = [label, a_text, b_text, outcome]
            for column, value in enumerate(values):
                self.dashboard_comparison_table.setItem(row_index, column, QTableWidgetItem(str(value)))
        score_a, score_b = risk_score(first), risk_score(second)
        if score_a is not None and score_b is not None:
            score_note = f"Risk scores: A {score_a}/100 · B {score_b}/100 · difference {score_a - score_b:+d} points."
        else:
            score_note = "Risk score comparison unavailable because one or both saved scores are missing."
        self.dashboard_comparison_summary.setText(
            f'{comparison["first_ip"]} vs {comparison["second_ip"]} · {score_note} '
            "This compares saved observations, not a live recheck."
        )

    def _dashboard_investigation_export_payload(self) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any] | None]:
        """Collect only locally saved investigation and comparison observations for export."""
        selected_ip = self.dashboard_investigation_ip.currentData()
        if not selected_ip:
            raise ValueError("Select a saved IP address before exporting an investigation.")
        rows = getattr(self, "_dashboard_investigation_rows", [])
        index = getattr(self, "_dashboard_investigation_index", None)
        if not isinstance(index, dict):
            # Keep compatibility with callers that have not yet received a prepared
            # dashboard refresh payload, while building the index only once.
            index = build_dashboard_investigation_index(rows)
            self._dashboard_investigation_index = index
        prepared_summaries = getattr(self, "_dashboard_investigation_summaries", None)
        investigation = (
            prepared_summaries.get(str(selected_ip))
            if isinstance(prepared_summaries, dict) else None
        )
        if not isinstance(investigation, dict):
            investigation = summarize_dashboard_ip_investigation(
                rows, str(selected_ip), index,
            )
        if not investigation.get("latest"):
            raise ValueError("No valid saved observations are available for the selected IP.")
        comparison = None
        if hasattr(self, "dashboard_compare_first") and hasattr(self, "dashboard_compare_second"):
            first_ip = self.dashboard_compare_first.currentData()
            second_ip = self.dashboard_compare_second.currentData()
            if first_ip and second_ip and first_ip != second_ip:
                candidate = summarize_dashboard_ip_comparison(
                    rows, str(first_ip), str(second_ip), index,
                )
                if candidate.get("first") is not None and candidate.get("second") is not None:
                    comparison = candidate
        # The report worker fetches the latest case notes; avoid a SQLite read on the UI thread.
        return investigation, comparison, None

    def _start_report_export(self, export_kind: str, payload: Any, path: str, success_message: str) -> None:
        """Run report file generation in a tracked worker; keep widget updates on the UI thread."""
        if getattr(self, "_is_shutting_down", False):
            return
        current = getattr(self, "_report_export_worker", None)
        if current is not None and current.isRunning():
            self.statusBar().showMessage("A report export is already running. Please wait.", 5000)
            return
        worker = _ReportExportWorker(export_kind, payload, path, self)
        self._report_export_worker = worker
        self._report_export_success_message = success_message
        worker.succeeded.connect(
            lambda kind, count, target=path, message=success_message:
                self._report_export_succeeded(kind, count, target, message)
        )
        worker.failed.connect(self._report_export_failed)
        worker.finished.connect(lambda current=worker: self._finish_report_export(current))
        worker.finished.connect(worker.deleteLater)
        self.statusBar().showMessage("Generating report in the background…")
        worker.start()

    def _start_lookup_history_save(self, result: dict[str, Any]) -> None:
        """Persist completed lookup intelligence asynchronously and refresh saved views."""
        if not result or getattr(self, "_is_shutting_down", False):
            return
        worker = _LookupHistorySaveWorker(result, self)
        workers = getattr(self, "_lookup_history_save_workers", None)
        if workers is None:
            workers = []
            self._lookup_history_save_workers = workers
        workers.append(worker)
        worker.succeeded.connect(
            lambda ip, current=worker: self._lookup_history_save_succeeded(current, ip)
        )
        worker.failed.connect(
            lambda ip, message, current=worker:
                self._lookup_history_save_failed(current, ip, message)
        )
        worker.finished.connect(
            lambda current=worker: self._finish_lookup_history_save(current)
        )
        worker.finished.connect(worker.deleteLater)
        self.statusBar().showMessage("Saving IP intelligence to local history in the background…")
        worker.start()

    def _lookup_history_save_succeeded(self, worker: _LookupHistorySaveWorker, ip: str) -> None:
        if getattr(self, "_is_shutting_down", False):
            return
        self.refresh_dashboard()
        self.refresh_history()
        self.refresh_proxy_analytics()
        self.statusBar().showMessage(
            f"IP intelligence for {ip or 'selected address'} saved to local history.", 5000
        )

    def _lookup_history_save_failed(
        self, worker: _LookupHistorySaveWorker, ip: str, message: str,
    ) -> None:
        if getattr(self, "_is_shutting_down", False):
            return
        detail = str(message)[:180]
        self.statusBar().showMessage(
            f"Lookup result is available, but local history save failed: {detail}", 8000
        )
        logging.getLogger("ipverity.history").error(
            "Could not save lookup history for %s: %s", ip, detail
        )

    def _finish_lookup_history_save(self, worker: _LookupHistorySaveWorker) -> None:
        workers = getattr(self, "_lookup_history_save_workers", [])
        if worker in workers:
            workers.remove(worker)

    def _start_proxy_history_save(self, results: list[dict[str, Any]], context: str) -> None:
        """Persist a completed proxy batch in a child worker and refresh saved views afterward."""
        if not results or getattr(self, "_is_shutting_down", False):
            return
        worker = _ProxyHistorySaveWorker([dict(item) for item in results], self)
        workers = getattr(self, "_proxy_history_save_workers", None)
        if workers is None:
            workers = []
            self._proxy_history_save_workers = workers
        workers.append(worker)
        worker.succeeded.connect(
            lambda count, current=worker, kind=context:
                self._proxy_history_save_succeeded(current, count, kind)
        )
        worker.failed.connect(
            lambda message, current=worker, kind=context:
                self._proxy_history_save_failed(current, message, kind)
        )
        worker.finished.connect(lambda current=worker: self._finish_proxy_history_save(current))
        worker.finished.connect(worker.deleteLater)
        if context == "auth" and hasattr(self, "auth_proxy_status"):
            self.auth_proxy_status.setText(self.auth_proxy_status.text() + " · Saving history…")
        elif hasattr(self, "proxy_status"):
            current_text = self.proxy_status.text()
            if "History save: pending" not in current_text:
                self.proxy_status.setText(current_text + " · Saving history…")
        worker.start()

    def _proxy_history_save_succeeded(
        self, worker: _ProxyHistorySaveWorker, count: int, context: str,
    ) -> None:
        if getattr(self, "_is_shutting_down", False):
            return
        self.refresh_dashboard()
        self.refresh_history()
        self.refresh_proxy_analytics()
        if context == "auth" and hasattr(self, "auth_proxy_status"):
            self.auth_proxy_status.setText(
                self.auth_proxy_status.text().replace(
                    "Saving history…", f"Saved locally: {count:,} records"
                )
            )
        elif hasattr(self, "proxy_status"):
            current_text = self.proxy_status.text()
            if "History save: pending" in current_text:
                current_text = current_text.replace(
                    "History save: pending", f"Saved locally: {count:,} records"
                )
            elif "Saving history…" in current_text:
                current_text = current_text.replace(
                    "Saving history…", f"Saved locally: {count:,} records"
                )
            else:
                current_text += f" · Saved locally: {count:,} records"
            self.proxy_status.setText(current_text)

    def _proxy_history_save_failed(
        self, worker: _ProxyHistorySaveWorker, message: str, context: str,
    ) -> None:
        if getattr(self, "_is_shutting_down", False):
            return
        detail = str(message)[:200]
        failure_text = "History save failed: " + detail
        if context == "auth" and hasattr(self, "auth_proxy_status"):
            self.auth_proxy_status.setText(
                self.auth_proxy_status.text().replace("Saving history…", failure_text)
            )
            return
        if hasattr(self, "proxy_status"):
            current_text = self.proxy_status.text()
            if "History save: pending" in current_text:
                current_text = current_text.replace("History save: pending", failure_text)
            elif "Saving history…" in current_text:
                current_text = current_text.replace("Saving history…", failure_text)
            else:
                current_text += " · " + failure_text
            self.proxy_status.setText(current_text)
        QMessageBox.warning(
            self, "History save failed",
            "Completed proxy results remain available for export, but could not be saved locally: " + detail,
        )

    def _finish_proxy_history_save(self, worker: _ProxyHistorySaveWorker) -> None:
        workers = getattr(self, "_proxy_history_save_workers", [])
        if worker in workers:
            workers.remove(worker)

    def _finish_report_export(self, worker: _ReportExportWorker) -> None:
        if getattr(self, "_report_export_worker", None) is worker:
            self._report_export_worker = None

    def _report_export_succeeded(self, export_kind: str, count: int, path: str, message: str) -> None:
        if export_kind in {"investigation_pdf", "investigation_csv"} and hasattr(self, "dashboard_investigation_summary"):
            self.dashboard_investigation_summary.setText(message.format(count=count, path=path))
        elif export_kind in {"analytics_pdf", "analytics_csv"} and hasattr(self, "quality_summary"):
            self.quality_summary.setToolTip(message.format(count=count, path=path))
        elif export_kind in {"lookup_pdf", "lookup_csv"} and hasattr(self, "status"):
            self.status.setText(message.format(count=count, path=path))
        elif export_kind in {"auth_proxy_csv"} and hasattr(self, "auth_proxy_status"):
            self.auth_proxy_status.setText(message.format(count=count, path=path))
        elif export_kind in {"proxy_pdf", "proxy_csv", "failure_summary_csv", "proxy_txt"} and hasattr(self, "proxy_status"):
            self.proxy_status.setText(message.format(count=count, path=path))
        if export_kind in {"custom_pdf", "custom_csv"} and hasattr(self, "report_status"):
            self.report_status.setText(message.format(count=count, path=path))
        self.statusBar().showMessage(message.format(count=count, path=path), 8000)

    def _report_export_failed(self, export_kind: str, message: str) -> None:
        titles = {
            "investigation_pdf": "Investigation PDF export failed",
            "investigation_csv": "Investigation CSV export failed",
            "analytics_pdf": "Analytics PDF export failed",
            "analytics_csv": "Analytics CSV export failed",
            "lookup_pdf": "IP lookup PDF export failed",
            "lookup_csv": "IP lookup CSV export failed",
            "email_csv": "Bulk email CSV export failed",
            "proxy_pdf": "Proxy PDF export failed",
            "proxy_csv": "Proxy CSV export failed",
            "auth_proxy_csv": "Authenticated proxy CSV export failed",
            "failure_summary_csv": "Proxy failure summary export failed",
            "proxy_txt": "Proxy text export failed",
            "custom_pdf": "Custom PDF export failed",
            "custom_csv": "Custom CSV export failed",
            "guide_pdf": "User guide PDF export failed",
        }
        title = titles.get(export_kind, "Report export failed")
        if not getattr(self, "_is_shutting_down", False):
            QMessageBox.critical(self, title, str(message))
        self.statusBar().showMessage(title + ": " + str(message)[:180], 8000)

    def export_dashboard_investigation_csv(self) -> None:
        """Export selected IP evidence, saved timeline and available comparison in a worker."""
        try:
            investigation, comparison, case = self._dashboard_investigation_export_payload()
        except ValueError as exc:
            QMessageBox.information(self, "Investigation export", str(exc))
            return
        default_name = f'ipverity-investigation-{investigation["ip"].replace(":", "-")}.csv'
        path, _ = QFileDialog.getSaveFileName(
            self, "Export IP investigation CSV", default_name, "CSV files (*.csv)",
        )
        if not path:
            return
        if not path.casefold().endswith(".csv"):
            path += ".csv"
        self._start_report_export(
            "investigation_csv",
            {"investigation": investigation, "comparison": comparison, "case": case, "load_case": True},
            path,
            "Investigation CSV exported: {count} evidence rows · {path}",
        )

    def export_dashboard_investigation_pdf(self) -> None:
        """Export selected IP evidence, saved timeline and available comparison as a background PDF."""
        try:
            investigation, comparison, case = self._dashboard_investigation_export_payload()
        except ValueError as exc:
            QMessageBox.information(self, "Investigation export", str(exc))
            return
        default_name = f'ipverity-investigation-{investigation["ip"].replace(":", "-")}.pdf'
        path, _ = QFileDialog.getSaveFileName(
            self, "Export IP investigation PDF", default_name, "PDF files (*.pdf)",
        )
        if not path:
            return
        if not path.casefold().endswith(".pdf"):
            path += ".pdf"
        self._start_report_export(
            "investigation_pdf",
            {"investigation": investigation, "comparison": comparison, "case": case},
            path,
            "Investigation PDF exported · {path}",
        )

    def _build_proxy_quality_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        title = QLabel("Daily Proxy Connectivity & Exit-IP Risk")
        title.setObjectName("sectionTitle")
        layout.addWidget(title)
        note = QLabel("Daily connection success ratio for tested proxies. Risk bands describe enriched exit-IP signals only, not an overall safety verdict.")
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)
        controls = QHBoxLayout()
        self.quality_period = QComboBox()
        self.quality_period.addItem("Last 7 days", "7d")
        self.quality_period.addItem("Last 30 days", "30d")
        self.quality_period.addItem("All saved history", "all")
        self.quality_period.setCurrentIndex(1)
        self.quality_period.currentIndexChanged.connect(self.refresh_proxy_analytics)
        controls.addWidget(QLabel("Period"))
        controls.addWidget(self.quality_period)
        controls.addStretch()
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self.refresh_proxy_analytics)
        controls.addWidget(refresh)
        export_button = QPushButton("Export analytics CSV")
        export_button.clicked.connect(self.export_proxy_quality_analytics)
        controls.addWidget(export_button)
        pdf_button = QPushButton("Export analytics PDF")
        pdf_button.clicked.connect(self.export_proxy_quality_analytics_pdf)
        controls.addWidget(pdf_button)
        layout.addLayout(controls)
        self.quality_summary = QLabel("No proxy checks recorded yet.")
        self.quality_summary.setObjectName("sectionTitle")
        layout.addWidget(self.quality_summary)
        self.quality_trend = ProxyQualityTrendWidget()
        layout.addWidget(self.quality_trend)
        self.quality_daily_table = QTableWidget(0, 13)
        self.quality_daily_table.setHorizontalHeaderLabels([
            "Date", "Total", "Working", "Failed", "Unknown",
            "Working %", "Failed %", "Unknown %",
            "Clear Risk %", "Low Risk %", "Elevated %", "High Risk %", "Unrated %",
        ])
        self.quality_daily_table.setAlternatingRowColors(True)
        self.quality_daily_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.quality_daily_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.quality_daily_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.quality_daily_table, 1)
        return tab

    def _build_network_analysis_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        title = QLabel("Exit IP Country, ASN & Network Analysis")
        title.setObjectName("sectionTitle")
        layout.addWidget(title)
        note = QLabel("Country, ASN and ISP belong to enriched proxy exit IPs. Enrichment is limited to 25 unique exit IPs per batch; Unknown means unavailable, not risk-free.")
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)
        controls = QHBoxLayout()
        self.network_period = QComboBox()
        self.network_period.addItem("Last 7 days", "7d")
        self.network_period.addItem("Last 30 days", "30d")
        self.network_period.addItem("All saved history", "all")
        self.network_period.setCurrentIndex(1)
        self.network_period.currentIndexChanged.connect(self.refresh_proxy_analytics)
        self.network_compare = QComboBox()
        self.network_compare.addItem("Combined country / ASN / ISP", "combined")
        self.network_compare.addItem("Country ranking", "country")
        self.network_compare.addItem("ASN ranking", "asn")
        self.network_compare.addItem("Network / ISP ranking", "provider")
        self.network_compare.currentIndexChanged.connect(self.refresh_proxy_analytics)
        controls.addWidget(QLabel("Period"))
        controls.addWidget(self.network_period)
        controls.addWidget(QLabel("Compare by"))
        controls.addWidget(self.network_compare)
        controls.addStretch()
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self.refresh_proxy_analytics)
        controls.addWidget(refresh)
        layout.addLayout(controls)
        self.network_summary = QLabel("No network intelligence records available.")
        self.network_summary.setObjectName("muted")
        self.network_summary.setWordWrap(True)
        layout.addWidget(self.network_summary)
        self.network_table = QTableWidget(0, 14)
        self.network_table.setHorizontalHeaderLabels(["Country", "ASN", "Network / ISP", "Total", "Working", "Failed", "No Risk Flags", "Low Risk", "Elevated Risk", "High Risk", "Unrated Risk", "Working Ratio", "Failed Ratio", "Sample Note"])
        self.network_table.setAlternatingRowColors(True)
        self.network_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.network_table.setSortingEnabled(True)
        self.network_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.network_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.network_table, 1)
        return tab

    def _build_bulk_email_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        title = QLabel("Bulk Email Checker")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        note = QLabel(
            "Paste a list or import a text/CSV file. IPVerity checks each address with the configured FFraud email service, "
            "then separates provider-confirmed valid, invalid and unverified results."
        )
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)
        self.bulk_email_input = QTextEdit()
        self.bulk_email_input.setPlaceholderText("Paste email addresses here — one address per line")
        self.bulk_email_input.setMinimumHeight(150)
        layout.addWidget(self.bulk_email_input)
        controls = QHBoxLayout()
        import_button = QPushButton("Import TXT / CSV")
        import_button.clicked.connect(self.import_bulk_emails)
        controls.addWidget(import_button)
        self.bulk_email_check_button = QPushButton("Check Emails")
        self.bulk_email_check_button.clicked.connect(self.start_bulk_email_check)
        controls.addWidget(self.bulk_email_check_button)
        self.bulk_email_progress = QProgressBar()
        self.bulk_email_progress.setRange(0, 100)
        self.bulk_email_progress.setValue(0)
        controls.addWidget(self.bulk_email_progress, 1)
        layout.addLayout(controls)
        filter_row = QHBoxLayout()
        filter_row.addWidget(QLabel("Domain filter"))
        self.bulk_email_domain_filter = QLineEdit()
        self.bulk_email_domain_filter.setPlaceholderText("e.g. company.com")
        self.bulk_email_domain_filter.textChanged.connect(self.render_bulk_email_results)
        filter_row.addWidget(self.bulk_email_domain_filter, 1)
        layout.addLayout(filter_row)
        self.bulk_email_status = QLabel("No bulk email check has been run.")
        self.bulk_email_status.setObjectName("muted")
        layout.addWidget(self.bulk_email_status)
        self.bulk_email_table = QTableWidget(0, 4)
        self.bulk_email_table.setHorizontalHeaderLabels(["EMAIL", "DOMAIN", "RESULT", "DETAIL"])
        self.bulk_email_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.bulk_email_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.bulk_email_table.setAlternatingRowColors(True)
        self.bulk_email_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.bulk_email_table.verticalHeader().setVisible(False)
        layout.addWidget(self.bulk_email_table, 1)
        exports = QHBoxLayout()
        for label, status in (("Copy Valid", "Valid"), ("Copy Invalid", "Invalid"), ("Copy Unverified", "Unverified")):
            button = QPushButton(label)
            button.clicked.connect(lambda checked=False, value=status: self.copy_bulk_email_results(value))
            exports.addWidget(button)
        csv_button = QPushButton("Export CSV")
        csv_button.clicked.connect(self.export_bulk_email_csv)
        exports.addWidget(csv_button)
        layout.addLayout(exports)
        self._bulk_email_results: list[dict[str, str]] = []
        return page

    def import_bulk_emails(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Import email list", "", "Text / CSV files (*.txt *.csv);;All files (*.*)")
        if not path:
            return
        try:
            content = Path(path).read_text(encoding="utf-8-sig", errors="replace")
            existing = self.bulk_email_input.toPlainText().strip()
            self.bulk_email_input.setPlainText((existing + "\n" if existing else "") + content)
            self.bulk_email_status.setText("Imported email list: " + Path(path).name)
        except OSError as exc:
            QMessageBox.warning(self, "Import failed", str(exc))

    def start_bulk_email_check(self) -> None:
        raw = self.bulk_email_input.toPlainText()
        addresses = []
        seen = set()
        for token in raw.replace(",", "\n").replace(";", "\n").splitlines():
            value = token.strip().strip('"').strip("'")
            if value and value not in seen:
                seen.add(value)
                addresses.append(value)
        if not addresses:
            self.bulk_email_status.setText("Paste or import at least one email address.")
            return
        if len(addresses) > 100:
            self.bulk_email_status.setText("Maximum 100 addresses per run. Split the list into smaller batches.")
            return
        valid_format = [value for value in addresses if "@" in value and value.count("@") == 1 and "." in value.rsplit("@", 1)[-1] and not any(ch.isspace() for ch in value)]
        invalid_format = [{"email": value, "domain": value.rsplit("@", 1)[-1] if "@" in value else "", "status": "Invalid", "detail": "Invalid email format"} for value in addresses if value not in valid_format]
        if not valid_format:
            self._bulk_email_results = invalid_format
            self.render_bulk_email_results()
            self.bulk_email_status.setText(f"Completed: {len(invalid_format)} invalid-format addresses.")
            return
        try:
            api_key = get_ffraud_key()
        except CredentialStoreError:
            api_key = None
        self.bulk_email_check_button.setEnabled(False)
        self.bulk_email_progress.setRange(0, len(valid_format))
        self.bulk_email_progress.setValue(0)
        self.bulk_email_status.setText(f"Checking {len(valid_format)} addresses with the email-intelligence service…")
        worker = BulkEmailCheckWorker(valid_format, api_key)
        worker.progress.connect(self._bulk_email_progress_changed)
        self._start_thread(worker, lambda rows: self._bulk_email_check_finished(rows, invalid_format),
                           self._bulk_email_check_failed)

    def _bulk_email_progress_changed(self, current: int, total: int) -> None:
        self.bulk_email_progress.setRange(0, max(1, total))
        self.bulk_email_progress.setValue(current)

    def _bulk_email_check_finished(self, rows: list[dict[str, Any]], invalid_format: list[dict[str, str]]) -> None:
        self._bulk_email_results = invalid_format + [dict(row) for row in rows]
        self.bulk_email_check_button.setEnabled(True)
        self.render_bulk_email_results()
        counts = {status: sum(row.get("status") == status for row in self._bulk_email_results)
                  for status in ("Valid", "Invalid", "Unverified")}
        self.bulk_email_status.setText(
            f"Completed {len(self._bulk_email_results)} addresses · Valid {counts['Valid']} · "
            f"Invalid {counts['Invalid']} · Unverified {counts['Unverified']}"
        )

    def _bulk_email_check_failed(self, message: str) -> None:
        self.bulk_email_check_button.setEnabled(True)
        self.bulk_email_status.setText("Bulk check failed: " + str(message)[:220])

    def render_bulk_email_results(self, *_args) -> None:
        """Queue filtered email rows for bounded rendering without freezing navigation."""
        timer = getattr(self, "_bulk_email_render_timer", None)
        if timer is not None:
            timer.stop()
        rows = list(getattr(self, "_bulk_email_results", []))
        domain_filter = self.bulk_email_domain_filter.text().strip().casefold() if hasattr(self, "bulk_email_domain_filter") else ""
        if domain_filter:
            rows = [row for row in rows if domain_filter in str(row.get("domain", "")).casefold()]
        self._bulk_email_render_rows = [
            [
                row.get("email", ""), row.get("domain", ""),
                row.get("status", "Unverified"), row.get("detail", ""),
            ]
            for row in rows
        ]
        self._bulk_email_render_index = 0
        table = self.bulk_email_table
        table.setSortingEnabled(False)
        table.setUpdatesEnabled(False)
        table.setRowCount(len(self._bulk_email_render_rows))
        timer = timer or QTimer(self)
        if getattr(self, "_bulk_email_render_timer", None) is None:
            timer.setInterval(0)
            timer.timeout.connect(self._render_bulk_email_results_chunk)
            self._bulk_email_render_timer = timer
        if self._bulk_email_render_rows:
            timer.start()
        else:
            table.setUpdatesEnabled(True)
            table.setSortingEnabled(True)

    def _render_bulk_email_results_chunk(self) -> None:
        """Render at most 50 bulk-email rows per event-loop turn."""
        rows = getattr(self, "_bulk_email_render_rows", [])
        start = int(getattr(self, "_bulk_email_render_index", 0))
        stop = min(start + 50, len(rows))
        table = self.bulk_email_table
        for row_index in range(start, stop):
            for column, value in enumerate(rows[row_index]):
                table.setItem(
                    row_index, column,
                    QTableWidgetItem(str(value) if value is not None else ""),
                )
        self._bulk_email_render_index = stop
        if stop >= len(rows):
            timer = getattr(self, "_bulk_email_render_timer", None)
            if timer is not None:
                timer.stop()
            table.setUpdatesEnabled(True)
            table.setSortingEnabled(True)
            self._bulk_email_render_rows = []
            self._bulk_email_render_index = 0

    def copy_bulk_email_results(self, status: str) -> None:
        domain_filter = self.bulk_email_domain_filter.text().strip().casefold()
        values = [row["email"] for row in self._bulk_email_results
                  if row.get("status") == status and (not domain_filter or domain_filter in row.get("domain", "").casefold())]
        QApplication.clipboard().setText("\n".join(values))
        self.bulk_email_status.setText(f"Copied {len(values)} {status.lower()} addresses.")

    def export_bulk_email_csv(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Export bulk email results", "IPVerity-Bulk-Email-Results.csv",
            "CSV files (*.csv)",
        )
        if not path:
            return
        if not path.casefold().endswith(".csv"):
            path += ".csv"
        self._start_report_export(
            "email_csv", [dict(row) for row in self._bulk_email_results], path,
            "Bulk email CSV exported: {count:,} records · {path}",
        )

    def _build_email_validator_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(14)

        title = QLabel("Email Intelligence")
        title.setObjectName("pageTitle")
        subtitle = QLabel(
            "Check email address quality and risk signals using the configured email-intelligence service."
        )
        subtitle.setObjectName("muted")
        subtitle.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(subtitle)

        panel = QFrame()
        panel.setObjectName("panel")
        panel_layout = QVBoxLayout(panel)
        panel_layout.addWidget(QLabel("EMAIL ADDRESS"))
        self.ffraud_email_input = QLineEdit()
        self.ffraud_email_input.setPlaceholderText("name@example.com")
        self.ffraud_email_input.setClearButtonEnabled(True)
        panel_layout.addWidget(self.ffraud_email_input)

        self.ffraud_email_check_button = QPushButton("Check email intelligence")
        self.ffraud_email_check_button.clicked.connect(self.start_ffraud_email_lookup)
        panel_layout.addWidget(self.ffraud_email_check_button)
        self.ffraud_email_export_button = QPushButton("Export result CSV")
        self.ffraud_email_export_button.setEnabled(False)
        self.ffraud_email_export_button.clicked.connect(self.export_ffraud_email_result)
        panel_layout.addWidget(self.ffraud_email_export_button)

        self.ffraud_email_status = QLabel(
            "Available public checks run automatically. Additional intelligence may be available when a provider is connected. "
        )
        self.ffraud_email_status.setObjectName("muted")
        self.ffraud_email_status.setWordWrap(True)
        panel_layout.addWidget(self.ffraud_email_status)
        layout.addWidget(panel)

        privacy_note = QLabel(
            "Privacy notice: the email address you submit is sent to an external email-intelligence service for analysis. "
            "Only check addresses you are authorized to assess. Results are provider signals, "
            "not proof of identity, ownership, or wrongdoing."
        )
        privacy_note.setObjectName("muted")
        privacy_note.setWordWrap(True)
        layout.addWidget(privacy_note)

        self.ffraud_email_result_layout = QVBoxLayout()
        self.ffraud_email_result_layout.setSpacing(12)
        layout.addLayout(self.ffraud_email_result_layout)
        layout.addStretch()
        return page

    def start_ffraud_email_lookup(self) -> None:
        try:
            email = validate_email_address(self.ffraud_email_input.text())
        except ValueError as exc:
            self.ffraud_email_status.setText(str(exc))
            return
        try:
            api_key = get_ffraud_key()
        except CredentialStoreError:
            api_key = None
        self.ffraud_email_check_button.setEnabled(False)
        self.ffraud_email_status.setText("Checking email intelligence securely…")
        self._start_thread(
            FFraudEmailWorker(email, api_key),
            self.show_ffraud_email_result,
            self.show_ffraud_email_error,
        )

    def show_ffraud_email_result(self, result: dict[str, Any]) -> None:
        self._last_email_result = dict(result)
        self.ffraud_email_check_button.setEnabled(True)
        self.ffraud_email_export_button.setEnabled(True)
        self.ffraud_email_status.setText("Email intelligence and domain checks completed. DNS results may be unavailable when offline.")
        while self.ffraud_email_result_layout.count():
            item = self.ffraud_email_result_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()
        values = {
            key.replace("_", " ").title(): value
            for key, value in result.items()
            if key not in {"provider", "status", "source_url", "success", "email"}
            and not isinstance(value, (dict, list, tuple))
            and value not in (None, "")
        }
        if result.get("email"):
            values["Email address"] = result["email"]
        if values:
            group = QGroupBox("EMAIL INTELLIGENCE RESULT")
            form = QFormLayout(group)
            for key, value in values.items():
                value_label = QLabel(str(value))
                value_label.setWordWrap(True)
                form.addRow(key, value_label)
            self.ffraud_email_result_layout.addWidget(group)
        else:
            empty = QLabel("The provider returned no displayable email intelligence fields.")
            empty.setObjectName("muted")
            self.ffraud_email_result_layout.addWidget(empty)
        source = QLabel("Source: IPVerity email intelligence")
        source.setObjectName("muted")
        self.ffraud_email_result_layout.addWidget(source)

    def export_ffraud_email_result(self) -> None:
        result = getattr(self, "_last_email_result", None)
        if not isinstance(result, dict) or not result:
            self.ffraud_email_status.setText("Run an email check before exporting its result.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export email validation result", "IPVerity-Email-Result.csv",
            "CSV files (*.csv)",
        )
        if not path:
            return
        if not path.casefold().endswith(".csv"):
            path += ".csv"
        row = {
            "email": result.get("email", self.ffraud_email_input.text().strip()),
            "domain": result.get("email_domain", ""),
            "status": result.get("mx_status", "Unverified"),
            "detail": "; ".join(
                f"{key.replace('_', ' ')}: {value}"
                for key, value in result.items()
                if key not in {"email", "email_domain", "provider", "status", "source_url", "success"}
                and not isinstance(value, (dict, list, tuple))
            )[:1000],
        }
        self._start_report_export(
            "email_csv", [row], path,
            "Email validation result exported: {count} record · {path}",
        )

    def show_ffraud_email_error(self, message: str) -> None:
        self.ffraud_email_check_button.setEnabled(True)
        self.ffraud_email_status.setText("Email check could not be completed: " + message)

    def _build_reports_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        title = QLabel("Custom Report Builder")
        title.setObjectName("sectionTitle")
        layout.addWidget(title)
        note = QLabel(
            "Choose which saved IP investigations, proxy tests and analytics to include. "
            "The same selection can be exported as a branded PDF or a CSV file."
        )
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)

        selection = QGroupBox("Include in report")
        selection_layout = QVBoxLayout(selection)
        self.report_lookup_check = QCheckBox("IP lookup history and investigation results")
        self.report_lookup_check.setChecked(True)
        self.report_proxy_check = QCheckBox("Proxy checker history (credentials remain masked)")
        self.report_proxy_check.setChecked(True)
        self.report_analytics_check = QCheckBox("Proxy quality and country / ASN / network analytics")
        self.report_analytics_check.setChecked(True)
        self.report_email_check = QCheckBox("Email validation results from this session")
        for control in (self.report_lookup_check, self.report_proxy_check, self.report_analytics_check, self.report_email_check):
            selection_layout.addWidget(control)
        period_row = QHBoxLayout()
        period_row.addWidget(QLabel("Analytics range"))
        self.report_period = QComboBox()
        self.report_period.addItem("Last 7 days", "7d")
        self.report_period.addItem("Last 30 days", "30d")
        self.report_period.addItem("All saved history", "all")
        self.report_period.setCurrentIndex(1)
        period_row.addWidget(self.report_period)
        period_row.addStretch()
        selection_layout.addLayout(period_row)
        layout.addWidget(selection)

        actions = QHBoxLayout()
        self.custom_report_pdf_button = QPushButton("Build PDF Report")
        self.custom_report_pdf_button.clicked.connect(lambda: self.export_custom_report("pdf"))
        actions.addWidget(self.custom_report_pdf_button)
        self.custom_report_csv_button = QPushButton("Export CSV Data")
        self.custom_report_csv_button.clicked.connect(lambda: self.export_custom_report("csv"))
        actions.addWidget(self.custom_report_csv_button)
        layout.addLayout(actions)

        latest = QGroupBox("Quick export — latest IP lookup")
        latest_layout = QHBoxLayout(latest)
        self.lookup_csv_button = QPushButton("Latest lookup CSV")
        self.lookup_csv_button.setEnabled(False)
        self.lookup_csv_button.clicked.connect(self.export_ip_lookup_csv_report)
        latest_layout.addWidget(self.lookup_csv_button)
        self.lookup_pdf_button = QPushButton("Latest lookup PDF")
        self.lookup_pdf_button.setEnabled(False)
        self.lookup_pdf_button.clicked.connect(self.export_ip_lookup_pdf_report)
        latest_layout.addWidget(self.lookup_pdf_button)
        layout.addWidget(latest)

        self.report_status = QLabel("Select at least one section to build a report.")
        self.report_status.setObjectName("muted")
        self.report_status.setWordWrap(True)
        layout.addWidget(self.report_status)
        layout.addStretch()
        return tab

    def _collect_custom_report_sections(self) -> list[tuple[str, list[dict[str, Any]]]]:
        sections: list[tuple[str, list[dict[str, Any]]]] = []
        if self.report_lookup_check.isChecked():
            sections.append(("IP lookup history", all_lookup_history()))
        if self.report_proxy_check.isChecked():
            sections.append(("Proxy checker history", all_proxy_history()))
        if self.report_analytics_check.isChecked():
            analytics = proxy_quality_analytics(period=self.report_period.currentData() or "30d")
            sections.append(("Proxy quality analytics", [
                {"section": "Totals", **analytics.get("totals", {})},
                *[{"section": "Daily", **row} for row in analytics.get("daily", [])],
                *[{"section": "Country", **row} for row in analytics.get("countries", [])],
                *[{"section": "ASN", **row} for row in analytics.get("asns", [])],
                *[{"section": "Network", **row} for row in analytics.get("networks", [])],
            ]))
        if self.report_email_check.isChecked():
            email_rows = list(getattr(self, "_bulk_email_results", []))
            latest_email = getattr(self, "_last_email_result", None)
            if isinstance(latest_email, dict) and latest_email:
                email_rows.append({"section": "Single validator", **latest_email})
            sections.append(("Email validation results", email_rows))
        return sections

    @staticmethod
    def _report_cell(value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, (dict, list, tuple)):
            return str(value)
        return str(value)

    def export_custom_report(self, output_format: str) -> None:
        """Collect report options on the UI thread and build the selected export in a worker."""
        if output_format not in {"pdf", "csv"}:
            return
        include_lookup = self.report_lookup_check.isChecked()
        include_proxy = self.report_proxy_check.isChecked()
        include_analytics = self.report_analytics_check.isChecked()
        include_email = self.report_email_check.isChecked()
        if not any((include_lookup, include_proxy, include_analytics, include_email)):
            self.report_status.setText("Select at least one report section.")
            return
        extension = output_format
        path, _ = QFileDialog.getSaveFileName(
            self, "Save custom IPVerity report",
            "IPVerity-Custom-Report." + extension,
            "PDF files (*.pdf)" if output_format == "pdf" else "CSV files (*.csv)",
        )
        if not path:
            return
        if not path.casefold().endswith("." + extension):
            path += "." + extension
        email_rows = list(getattr(self, "_bulk_email_results", [])) if include_email else []
        latest_email = getattr(self, "_last_email_result", None) if include_email else None
        if isinstance(latest_email, dict) and latest_email:
            email_rows.append({"section": "Single validator", **latest_email})
        self._start_report_export(
            "custom_pdf" if output_format == "pdf" else "custom_csv",
            {
                "include_lookup": include_lookup,
                "include_proxy": include_proxy,
                "include_analytics": include_analytics,
                "include_email": include_email,
                "period": str(self.report_period.currentData() or "30d"),
                "email_rows": email_rows,
            },
            path,
            f"Custom {output_format.upper()} report saved: {{count}} records · {{path}}",
        )

    def refresh_proxy_analytics(self) -> None:
        """Request proxy analytics asynchronously without blocking tab changes."""
        if getattr(self, "_is_shutting_down", False):
            return
        q_period = self.quality_period.currentData() if hasattr(self, "quality_period") else "30d"
        n_period = self.network_period.currentData() if hasattr(self, "network_period") else q_period
        worker = getattr(self, "_proxy_analytics_worker", None)
        if worker is not None and worker.isRunning():
            self._proxy_analytics_refresh_pending = True
            return
        self._proxy_analytics_refresh_pending = False
        worker = _ProxyAnalyticsWorker(str(q_period), str(n_period), self)
        self._proxy_analytics_worker = worker
        worker.succeeded.connect(self._apply_proxy_analytics)
        worker.failed.connect(self._proxy_analytics_failed)
        worker.finished.connect(lambda current=worker: self._finish_proxy_analytics(current))
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def _proxy_analytics_failed(self, message: str) -> None:
        if hasattr(self, "quality_summary"):
            self.quality_summary.setText("Proxy analytics unavailable: " + str(message)[:180])

    def _finish_proxy_analytics(self, worker: _ProxyAnalyticsWorker) -> None:
        if getattr(self, "_proxy_analytics_worker", None) is worker:
            self._proxy_analytics_worker = None
        if getattr(self, "_proxy_analytics_refresh_pending", False):
            self._proxy_analytics_refresh_pending = False
            if not getattr(self, "_is_shutting_down", False):
                QTimer.singleShot(0, self.refresh_proxy_analytics)

    def _start_proxy_analytics_table_render(
        self, tasks: list[tuple[QTableWidget, list[list[Any]]]],
    ) -> None:
        """Queue large analytics tables for bounded rendering."""
        timer = getattr(self, "_proxy_analytics_render_timer", None)
        if timer is not None:
            timer.stop()
        for task in getattr(self, "_proxy_analytics_render_queue", []):
            table = task["table"]
            try:
                table.setUpdatesEnabled(True)
                table.setSortingEnabled(task["sorting_enabled"])
            except RuntimeError:
                pass
        self._proxy_analytics_render_queue = []
        for table, rows in tasks:
            sorting_enabled = table.isSortingEnabled()
            table.setSortingEnabled(False)
            table.setUpdatesEnabled(False)
            table.setRowCount(len(rows))
            self._proxy_analytics_render_queue.append({
                "table": table, "rows": rows, "index": 0,
                "sorting_enabled": sorting_enabled,
            })
        self._proxy_analytics_render_task_index = 0
        timer = timer or QTimer(self)
        if getattr(self, "_proxy_analytics_render_timer", None) is None:
            timer.setInterval(0)
            timer.timeout.connect(self._render_proxy_analytics_table_chunk)
            self._proxy_analytics_render_timer = timer
        if self._proxy_analytics_render_queue:
            timer.start()
        else:
            for table, _rows in tasks:
                table.setUpdatesEnabled(True)

    def _render_proxy_analytics_table_chunk(self) -> None:
        """Render at most 50 analytics rows per event-loop turn."""
        queue = getattr(self, "_proxy_analytics_render_queue", [])
        task_index = int(getattr(self, "_proxy_analytics_render_task_index", 0))
        remaining = 50
        while task_index < len(queue) and remaining > 0:
            task = queue[task_index]
            rows = task["rows"]
            start = task["index"]
            stop = min(start + remaining, len(rows))
            table = task["table"]
            for row_index in range(start, stop):
                for column, value in enumerate(rows[row_index]):
                    table.setItem(
                        row_index, column,
                        QTableWidgetItem(str(value) if value is not None else "—"),
                    )
            task["index"] = stop
            remaining -= stop - start
            if stop >= len(rows):
                table.setUpdatesEnabled(True)
                table.setSortingEnabled(task["sorting_enabled"])
                task_index += 1
        self._proxy_analytics_render_task_index = task_index
        if task_index >= len(queue):
            timer = getattr(self, "_proxy_analytics_render_timer", None)
            if timer is not None:
                timer.stop()
            self._proxy_analytics_render_queue = []
            self._proxy_analytics_render_task_index = 0

    def _apply_proxy_analytics(self, payload: object) -> None:
        try:
            if not isinstance(payload, tuple) or len(payload) != 2:
                raise ValueError("Proxy analytics worker returned an invalid payload.")
            quality, network = payload
            if not isinstance(quality, dict) or not isinstance(network, dict):
                raise ValueError("Proxy analytics worker returned invalid records.")
            self._proxy_quality_report = quality
            totals = quality["totals"]
            self.quality_summary.setText(
                f"{totals['total']:,} valid saved checks | {totals['working']:,} working ({totals['working_percent']:.1f}%) | No flags: {totals['risk_clear']:,} | Low: {totals['risk_low']:,} | Elevated: {totals['risk_elevated']:,} | High: {totals['risk_high']:,} | Unrated: {totals['risk_unrated']:,}"
            )
            daily = quality["daily"]
            self.quality_trend.set_rows(daily)
            daily_render_rows = [[
                item["date"], item["total"], item["working"], item["failed"], item["unknown"],
                f"{item['working_percent']:.1f}%", f"{item['failed_percent']:.1f}%",
                f"{item['unknown_percent']:.1f}%", f"{item['risk_clear_percent']:.1f}%",
                f"{item['risk_low_percent']:.1f}%", f"{item['risk_elevated_percent']:.1f}%",
                f"{item['risk_high_percent']:.1f}%", f"{item['risk_unrated_percent']:.1f}%",
            ] for item in daily]
            compare_kind = self.network_compare.currentData() if hasattr(self, "network_compare") else "combined"
            row_sources = {
                "combined": network["networks"],
                "country": network["countries"],
                "asn": network["asns"],
                "provider": network["providers"],
            }
            rows = row_sources.get(compare_kind, network["networks"])
            qualified = [item for item in rows if item["total"] >= 5]
            best = max(qualified, key=lambda item: (item["working_percent"], item["total"]), default=None)
            group_label = {
                "combined": "country / ASN / network combinations",
                "country": "countries",
                "asn": "ASNs",
                "provider": "networks / ISPs",
            }.get(compare_kind, "groups")
            summary = (
                f"{network['totals']['total']:,} valid saved checks across {len(rows):,} {group_label}. "
                "Independent rankings are ordered by working ratio, then sample size. "
                "Groups with fewer than 5 checks are marked as a small sample."
            )
            if best:
                best_label = (
                    f"{best['network']} / {best['asn']} / {best['country']}"
                    if compare_kind == "combined" else
                    str(best.get({"country": "country", "asn": "asn", "provider": "network"}[compare_kind]))
                )
                summary += (
                    f" Best observed group (5+ checks): {group_label.rstrip('s')} {best_label} "
                    f"at {best['working_percent']:.1f}% working across {best['total']} checks."
                )
            self.network_summary.setText(summary)
            network_render_rows = []
            for item in rows:
                sample_note = "Small sample (<5)" if item["total"] < 5 else "5+ checks"
                network_render_rows.append([
                    item.get("country", "—"), item.get("asn", "—"), item.get("network", "—"), item["total"],
                    item["working"], item["failed"], item["risk_clear"], item["risk_low"],
                    item["risk_elevated"], item["risk_high"], item["risk_unrated"],
                    f"{item['working_percent']:.1f}%", f"{item['failed_percent']:.1f}%",
                    sample_note,
                ])
            self._start_proxy_analytics_table_render([
                (self.quality_daily_table, daily_render_rows),
                (self.network_table, network_render_rows),
            ])
        except Exception as exc:
            if hasattr(self, "quality_summary"):
                self.quality_summary.setText(f"Proxy analytics unavailable: {exc}")
    def export_proxy_quality_analytics(self) -> None:
        """Export selected proxy analytics without reading or writing files on the UI thread."""
        try:
            period = self.quality_period.currentData() if hasattr(self, "quality_period") else "30d"
            path, _ = QFileDialog.getSaveFileName(
                self, "Export proxy quality analytics", "ipverity-proxy-quality-analytics.csv",
                "CSV files (*.csv)",
            )
            if not path:
                return
            if not path.casefold().endswith(".csv"):
                path += ".csv"
            self._start_report_export(
                "analytics_csv", {"period": str(period)}, path,
                "Proxy quality analytics exported: {count} rows · {path}",
            )
        except (OSError, TypeError, ValueError) as exc:
            QMessageBox.critical(self, "Analytics export failed", str(exc))

    def export_proxy_quality_analytics_pdf(self) -> None:
        """Build a branded proxy analytics PDF without blocking the UI thread."""
        try:
            period = self.quality_period.currentData() if hasattr(self, "quality_period") else "30d"
            path, _ = QFileDialog.getSaveFileName(
                self, "Export proxy quality analytics PDF", "ipverity-proxy-quality-analytics.pdf",
                "PDF files (*.pdf)",
            )
            if not path:
                return
            if not path.casefold().endswith(".pdf"):
                path += ".pdf"
            self._start_report_export(
                "analytics_pdf", {"period": str(period)}, path,
                "Proxy quality PDF exported: {count} analytics records · {path}",
            )
        except (OSError, TypeError, ValueError) as exc:
            QMessageBox.critical(self, "Analytics PDF export failed", str(exc))

    def start_cloudflare_usage_refresh(self) -> None:
        worker = getattr(self, "_cloudflare_usage_worker", None)
        if worker is not None and worker.isRunning():
            return
        token = get_private_device_token()
        if not token:
            self.cloudflare_usage_status.setText("Enroll this PC in the private service before checking Cloudflare usage.")
            return
        self.cloudflare_usage_refresh.setEnabled(False)
        self.cloudflare_usage_status.setText("Retrieving Cloudflare D1 usage…")
        worker = _CloudflareUsageWorker(token, self)
        self._cloudflare_usage_worker = worker
        worker.succeeded.connect(self.show_cloudflare_usage)
        worker.failed.connect(self.show_cloudflare_usage_error)
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(self._cloudflare_usage_finished)
        worker.start()

    def _cloudflare_usage_finished(self) -> None:
        self._cloudflare_usage_worker = None
        self.cloudflare_usage_refresh.setEnabled(True)

    @staticmethod
    def _format_storage_bytes(value: Any) -> str:
        try:
            amount = max(0, float(value))
        except (TypeError, ValueError):
            return "Unavailable"
        units = ("B", "KB", "MB", "GB", "TB")
        for unit in units:
            if amount < 1024 or unit == units[-1]:
                return f"{amount:.1f} {unit}" if unit != "B" else f"{int(amount)} B"
            amount /= 1024
        return "Unavailable"

    def show_cloudflare_usage(self, usage: dict) -> None:
        database = usage.get("database", {}) if isinstance(usage.get("database"), dict) else {}
        account = usage.get("account", {}) if isinstance(usage.get("account"), dict) else {}
        analytics = usage.get("analytics_today_utc", {}) if isinstance(usage.get("analytics_today_utc"), dict) else {}
        self.cloudflare_usage_values["database_storage"].setText(
            f"{self._format_storage_bytes(database.get('storage_bytes'))} / "
            f"{self._format_storage_bytes(database.get('storage_limit_bytes'))} "
            f"({database.get('storage_percent', 0)}%)"
        )
        self.cloudflare_usage_values["account_storage"].setText(
            f"{self._format_storage_bytes(account.get('storage_bytes'))} / "
            f"{self._format_storage_bytes(account.get('storage_limit_bytes'))} "
            f"({account.get('storage_percent', 0)}%)"
        )
        for key, field in (("rows_read", "rows_read"), ("rows_written", "rows_written"),
                           ("read_queries", "read_queries"), ("write_queries", "write_queries")):
            value = analytics.get(field)
            shown = f"{int(value):,}" if isinstance(value, (int, float)) else "Unavailable"
            if key in {"rows_read", "rows_written"} and isinstance(value, (int, float)):
                percent = analytics.get("rows_read_percent" if key == "rows_read" else "rows_written_percent", 0)
                shown += f" ({percent}% of daily limit)"
            self.cloudflare_usage_values[key].setText(shown)
        alerts = []
        if database.get("critical") or account.get("critical") or analytics.get("rows_read_critical") or analytics.get("rows_written_critical"):
            alerts.append("CRITICAL: A configured D1 storage or daily read/write limit has reached 90% or more.")
        elif database.get("warning") or account.get("warning") or analytics.get("rows_read_warning") or analytics.get("rows_written_warning"):
            alerts.append("WARNING: Cloudflare D1 storage or daily read/write usage has reached its warning threshold.")
        if not analytics.get("available"):
            alerts.append("Analytics data is temporarily unavailable; storage size is still current.")
        if not alerts:
            alerts.append("Storage is below the warning threshold.")
        checked = str(usage.get("checked_at", ""))[:19].replace("T", " ")
        self.cloudflare_usage_status.setText("  ".join(alerts) + (f"  Last checked: {checked} UTC" if checked else ""))

    def show_cloudflare_usage_error(self, message: str) -> None:
        self.cloudflare_usage_status.setText("Cloudflare usage check failed: " + str(message)[:220])

    def _build_help_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        title = QLabel("IPVerity Help Centre")
        title.setObjectName("sectionTitle")
        layout.addWidget(title)
        description = QLabel("Practical A-to-Z guidance for IP lookups, proxy checks, history, reports, settings, activation and safe use.")
        description.setWordWrap(True)
        description.setObjectName("muted")
        layout.addWidget(description)
        guide = QTextEdit()
        guide.setReadOnly(True)
        guide.setHtml("""
        <h2>1. First launch and activation</h2>
        <ol><li>Read Privacy &amp; Terms and select Agree &amp; Continue.</li><li>To activate now or later, open Settings → Activation Key.</li><li>Paste the key supplied by the IPVerity owner and select Connect. Each key is for one PC.</li><li>Without a key, Security News and User Guide remain available.</li></ol>
        <h2>2. Dashboard and globe</h2><p>Use the 7 days / 30 days / All time selector to change the saved activity range. Hover over the globe to pause it, move away to resume, and drag to rotate manually.</p>
        <h2>3. Security News</h2><ol><li>Open Security News and select a category or Refresh news.</li><li>Select a headline to open its full report page. The list itself has no pictures.</li><li>Use the fixed back arrow to return. At the bottom, choose Open Original Site or Ask AI.</li></ol>
        <h2>4. IP Lookup</h2><ol><li>Hover over IP Lookup in the top navigation.</li><li>Select IP Lookup, enter one public IPv4 or IPv6 address and start the lookup.</li><li>Review the consolidated result, location estimate, ASN/network, risk indicators and source coverage.</li></ol>
        <h2>5. Proxy Detector</h2><ol><li>Hover over IP Lookup and select Proxy Detector.</li><li>Enter a supported proxy endpoint and credentials only if authorized.</li><li>Start the check and review connectivity, latency, exit IP and available intelligence.</li></ol>
        <h2>6. Previous Lookups</h2><p>Hover over IP Lookup and select Previous Lookups. Search records or use the date filters. History is saved locally; export important records before clearing it.</p>
        <h2>7. Bulk Proxy Checker</h2><ol><li>Hover over Bulk Proxy and select Bulk Proxy Checker.</li><li>Paste or import proxy entries, review invalid-line warnings and choose the available filters.</li><li>Start the batch, monitor progress, review results and export the output.</li></ol>
        <h2>8. Auth Proxy Extractor</h2><p>Hover over Bulk Proxy and select Auth Proxy Extractor. Paste or import authorized entries, choose the output format, review the preview, then copy or export. Never share proxy passwords.</p>
        <h2>9. Country / ASN / Network</h2><p>Hover over Bulk Proxy and select Country / ASN / Network. Choose the range and comparison type to review country, ASN and network statistics from saved checks.</p>
        <h2>10. Email Validator</h2><p>Hover over Email Validator and select Email Validator. Enter one address, run the check and review provider results. A result does not prove ownership or consent.</p>
        <h2>11. Bulk Email Checker</h2><ol><li>Hover over Email Validator and select Bulk Email Checker.</li><li>Paste one address per line or import a TXT / CSV file, then select Check Emails.</li><li>Use Domain filter to narrow the list. Copy Valid, Copy Invalid or Copy Unverified, or export CSV.</li><li>Unverified means the provider did not confirm validity; it does not mean invalid.</li></ol>
        <h2>12. Custom Reports</h2><ol><li>Hover over Reports and select Custom Reports.</li><li>Choose IP lookup history, proxy history and/or proxy quality analytics.</li><li>Choose the analytics range, then select Build PDF Report or Export CSV Data.</li></ol>
        <h2>13. API Integrations and Settings</h2><p>Open Settings and select a provider icon to see its setup guide and official account link. Enter its API key and select Validate &amp; Connect. Keep keys private. Without a product license, only Activation Key controls are enabled.</p>
        <h2>14. About, Privacy, Terms and Contact</h2><p>Use the compact utility links below the main header. User Guide opens this practical guide and its PDF export. Support: <a href="mailto:cypherXSamii@gmail.com">cypherXSamii@gmail.com</a> | WhatsApp: +92 339 3817860.</p>
        <h2>15. Accuracy and authorized use</h2><p>Geolocation is approximate. Risk indicators are signals, not proof. Missing data is not a clean result. Only assess IP addresses, proxy endpoints and email addresses you own or are authorized to assess.</p>
        """)
        layout.addWidget(guide, 1)
        actions = QHBoxLayout()
        policy = QPushButton("Privacy & Terms")
        policy.clicked.connect(self.show_policy_notice)
        actions.addWidget(policy)
        pdf_button = QPushButton("Export Practical User Guide PDF")
        pdf_button.clicked.connect(self._export_help_pdf)
        actions.addWidget(pdf_button)
        actions.addStretch()
        layout.addLayout(actions)
        return page

    def _export_help_pdf(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Save IPVerity Practical User Guide", "IPVerity-Practical-User-Guide.pdf", "PDF files (*.pdf)"
        )
        if not path:
            return
        if not path.casefold().endswith(".pdf"):
            path += ".pdf"
        try:
            from reportlab.lib import colors
            from reportlab.lib.enums import TA_LEFT
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.units import mm
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
            styles = getSampleStyleSheet()
            styles.add(ParagraphStyle(name="IPVTitle", parent=styles["Title"], textColor=colors.HexColor("#b91c1c"), alignment=TA_LEFT))
            styles.add(ParagraphStyle(name="IPVBody", parent=styles["BodyText"], leading=15, spaceAfter=7))
            story = [
                Paragraph("IPVerity — Practical User Guide", styles["IPVTitle"]),
                Paragraph("IP Intelligence &amp; Quality Analysis | Published by CypherX Samii", styles["IPVBody"]),
                Paragraph("Support: cypherXSamii@gmail.com | WhatsApp: +92 339 3817860", styles["IPVBody"]),
                Spacer(1, 5 * mm),
            ]
            sections = [
                ("1. First launch and activation", "When IPVerity opens for the first time, read the Privacy &amp; Terms notice. Select Agree &amp; Continue to accept, or Close to leave protected features locked. To activate later, open Settings → Activation Key, paste the key supplied by the IPVerity owner, then select Connect. One key is assigned to one PC. Security News and the User Guide remain available without activation."),
                ("2. Dashboard and globe", "Open Dashboard to review saved lookup and proxy activity. Use the activity-range selector to switch between 7 days, 30 days and all saved history. The globe rotates automatically; move the pointer over it to pause, move away to resume, and drag it with the mouse to rotate manually."),
                ("3. Security News", "Open Security News and choose a category or select Refresh news. News cards show publisher thumbnails when available. Select a headline to open its full report page. Use the fixed back arrow to return to the list. Read the publisher text and image when the feed provides them. At the bottom, select Open Original Site to visit the publisher or Ask AI to ask a question about the story."),
                ("4. IP Lookup", "Move the pointer over IP Lookup in the top navigation. Select IP Lookup from the menu. Enter one public IPv4 or IPv6 address and start the lookup. Review the consolidated result, approximate location, ASN/network details, risk indicators and source coverage. Use Reports when you want to include the result in a custom export."),
                ("5. Proxy Detector", "Move the pointer over IP Lookup and select Proxy Detector. Enter a proxy endpoint in a supported format. Add credentials only for a proxy you own or are authorized to test. Start the check and review connection status, response time, exit IP and available risk intelligence."),
                ("6. Previous Lookups", "Move the pointer over IP Lookup and select Previous Lookups. Search the saved records or use the date filters to narrow the list. Select a record to review it. Saved history is local to this PC; export important records before clearing history."),
                ("7. Bulk Proxy Checker", "Move the pointer over Bulk Proxy and select Bulk Proxy Checker. Paste a list or use the import control. Review invalid-line warnings, choose the available protocol, IP-version and risk filters, then start the batch. Watch progress and review the working, failed and unrated results. Export the results when complete."),
                ("8. Auth Proxy Extractor", "Move the pointer over Bulk Proxy and select Auth Proxy Extractor. Paste or import authorized proxy entries containing authentication details. Choose the output format and extraction options shown on screen, review the preview, then copy or export the extracted endpoints. Do not share proxy usernames or passwords."),
                ("9. Country / ASN / Network", "Move the pointer over Bulk Proxy and select Country / ASN / Network. Choose the available analysis range and comparison type. Review country, ASN and network totals and working percentages. Use this page to compare the saved proxy-test history, not as a live internet-wide census."),
                ("10. Email Validator", "Move the pointer over Email Validator and select Email Validator. Enter one address and select Check email intelligence. Review the fields returned by the connected service. A provider result is an indicator only; it does not prove that you own the address or have permission to contact it."),
                ("11. Bulk Email Checker", "Move the pointer over Email Validator and select Bulk Email Checker. Paste one address per line or choose Import TXT / CSV. Select Check Emails and watch the progress bar. Results are separated into Valid, Invalid and Unverified. Enter part of a domain in Domain filter to narrow the table. Use Copy Valid, Copy Invalid or Copy Unverified to copy that group, or Export CSV to save the results. Unverified means the provider did not confirm validity; it is not the same as invalid."),
                ("12. Custom Reports", "Move the pointer over Reports and select Custom Reports. Tick the sections to include: IP lookup history, proxy checker history, and proxy quality / country / ASN / network analytics. Choose the analytics time range. Select Build PDF Report for a formatted summary or Export CSV Data for the full tabular data. Use the Quick Export controls when you only need the latest IP lookup."),
                ("13. API Integrations and Settings", "Open Settings to view API integrations. Select a provider tile to read its setup steps and open the provider's official account page. Enter its API key in the provider dialog and use Validate &amp; Connect. Provider icons are shortcuts to their integration tiles; hover or focus a tile to read its name and purpose. Keep API keys private. Without an active product license, only the Activation Key controls are available."),
                ("14. About, Privacy, Terms and Contact", "Use the compact utility links under the main header to open About, Privacy, Terms, Contact or the User Guide. The User Guide dialog includes an Export Guide with Screenshots (PDF) action. For support, email cypherXSamii@gmail.com or WhatsApp +92 339 3817860. Never send passwords, license-admin secrets, API keys, device tokens or proxy credentials."),
                ("15. Accuracy and authorized use", "Geolocation is approximate. Risk indicators are signals, not proof. Missing data is not a clean result. Bulk email results depend on the configured provider and may be Unverified. Only assess IP addresses, proxy endpoints and email addresses you own or are authorized to assess."),
            ]
            for heading, body in sections:
                story.append(Paragraph(heading, styles["Heading2"]))
                story.append(Paragraph(body, styles["IPVBody"]))
            story.append(Spacer(1, 4 * mm))
            story.append(Paragraph("Practical screen reference", styles["Heading1"]))
            story.append(Paragraph(
                "The following screenshots are captured from the installed IPVerity interface. "
                "Use them to match each instruction to the correct screen and controls.",
                styles["IPVBody"],
            ))
            from reportlab.platypus import Image as ReportImage
            original_tab = self.main_tabs.currentIndex()
            temporary_images: list[Path] = []
            screenshot_pages = (
                (0, "Dashboard"),
                (1, "Security News"),
                (2, "IP Lookup"),
                (3, "Proxy Detector"),
                (4, "Previous Lookups"),
                (6, "Country / ASN / Network"),
                (7, "Bulk Proxy Checker"),
                (8, "Auth Proxy Extractor"),
                (9, "Email Validator"),
                (10, "Custom Reports"),
                (12, "Settings and Activation"),
                (13, "Bulk Email Checker"),
            )
            try:
                for page_index, page_name in screenshot_pages:
                    if page_index >= self.main_tabs.count():
                        continue
                    self.main_tabs.setCurrentIndex(page_index)
                    QApplication.processEvents()
                    page_widget = self.main_tabs.currentWidget()
                    if page_widget is None:
                        continue
                    pixmap = page_widget.grab()
                    if pixmap.isNull():
                        continue
                    image_path = Path(path).with_name(
                        Path(path).stem + f"-guide-{page_index}.png"
                    )
                    if not pixmap.save(str(image_path), "PNG"):
                        continue
                    temporary_images.append(image_path)
                    story.append(Paragraph(page_name, styles["Heading2"]))
                    max_image_width = 174 * mm
                    max_image_height = 150 * mm
                    image_scale = min(
                        max_image_width / max(1, pixmap.width()),
                        max_image_height / max(1, pixmap.height()),
                    )
                    image_width = pixmap.width() * image_scale
                    image_height = pixmap.height() * image_scale
                    story.append(ReportImage(str(image_path), width=image_width, height=image_height))
                    story.append(Spacer(1, 3 * mm))
            finally:
                self.main_tabs.setCurrentIndex(original_tab)
                QApplication.processEvents()
            story.append(Spacer(1, 4 * mm))
            story.append(Paragraph("Check. Analyze. Trust. — CypherX Samii", styles["IPVBody"]))
            self._start_report_export(
                "guide_pdf",
                {"story": story, "temporary_images": [str(item) for item in temporary_images]},
                path,
                "Practical user guide PDF saved · {path}",
            )
        except Exception as exc:
            QMessageBox.warning(self, "PDF export failed", str(exc))

    def _build_settings_tab(self) -> QWidget:
        """Build the provider-only settings page with a three-column integration grid."""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setSpacing(12)

        app_group = QGroupBox("Application Settings")
        app_form = QFormLayout(app_group)
        self.settings_theme_selector = QComboBox()
        self.settings_theme_selector.addItems(["Light", "Dark"])
        self.settings_theme_selector.setCurrentText(self.preferences.get("theme", "Light"))
        self.settings_theme_selector.currentTextChanged.connect(self.theme_selector.setCurrentText)
        app_form.addRow("Appearance", self.settings_theme_selector)

        self.update_checks_setting = QCheckBox("Check for updates automatically")
        self.update_checks_setting.setChecked(bool(self.preferences.get("update_checks_enabled", True)))
        update_actions = QHBoxLayout()
        self.check_updates_button = QPushButton("Check for updates now")
        self.check_updates_button.clicked.connect(self.check_for_updates_manually)
        update_actions.addWidget(self.check_updates_button)
        app_form.addRow("Software updates", self.update_checks_setting)
        app_form.addRow("Manual check", update_actions)
        self.update_history_button = QPushButton("View release history")
        self.update_history_button.clicked.connect(self.show_update_release_history)
        app_form.addRow("Release notes", self.update_history_button)
        self.notifications_setting = QCheckBox("Show in-app support notifications")
        self.notifications_setting.setChecked(bool(self.preferences.get("notifications_enabled", True)))
        app_form.addRow("Notifications", self.notifications_setting)
        self.notification_sound_setting = QCheckBox("Play notification sound")
        self.notification_sound_setting.setChecked(bool(self.preferences.get("notification_sound_enabled", True)))
        app_form.addRow("Notification sound", self.notification_sound_setting)

        self.device_license_info = QLabel()
        self.device_license_info.setWordWrap(True)
        self.device_license_info.setObjectName("muted")
        self._refresh_settings_license_info()
        app_form.addRow("License & device", self.device_license_info)

        policy_buttons = QHBoxLayout()
        privacy_button = QPushButton("Privacy Notice")
        privacy_button.clicked.connect(self.show_privacy_notice)
        terms_button = QPushButton("Terms of Use")
        terms_button.clicked.connect(self.show_terms_of_use)
        policy_buttons.addWidget(privacy_button)
        policy_buttons.addWidget(terms_button)
        app_form.addRow("Legal", policy_buttons)

        self.settings_status = QLabel("Preferences are stored locally on this PC.")
        self.settings_status.setObjectName("muted")
        app_form.addRow("Status", self.settings_status)
        save_settings_button = QPushButton("Save application settings")
        save_settings_button.clicked.connect(self.save_app_preferences)
        app_form.addRow("", save_settings_button)
        clear_history_button = QPushButton("Clear lookup and proxy history")
        clear_history_button.setToolTip("Deletes saved lookup and proxy history. License and API credentials are kept.")
        clear_history_button.clicked.connect(self.confirm_clear_history)
        app_form.addRow("Local data", clear_history_button)
        reset_preferences_button = QPushButton("Reset application preferences")
        reset_preferences_button.setToolTip(
            "Restore appearance and application preferences to defaults. "
            "Lookup history, activation, license and API credentials are preserved."
        )
        reset_preferences_button.clicked.connect(self.confirm_reset_app_preferences)
        app_form.addRow("Preferences", reset_preferences_button)
        layout.addWidget(app_group)

        heading = QLabel("API Integrations")
        heading.setObjectName("sectionTitle")
        layout.addWidget(heading)
        description = QLabel(
            "Select a provider to view its setup guide, open its official account page, "
            "validate your credentials and connect it. API keys are stored securely on this PC only."
        )
        description.setWordWrap(True)
        description.setObjectName("muted")
        layout.addWidget(description)

        self.api_provider_tiles = {}
        self.api_provider_status = {}
        self.api_provider_logo_labels = {}
        self.api_provider_pending = {}
        self.api_provider_dialogs = {}
        self.api_provider_dialog_status = {}
        self.api_provider_active_id = None
        self.api_provider_grid = QGridLayout()
        self.api_provider_grid.setHorizontalSpacing(12)
        self.api_provider_grid.setVerticalSpacing(12)
        for index, provider_id in enumerate(PROVIDER_ORDER):
            provider = PROVIDER_SETTINGS[provider_id]
            tile = QPushButton()
            tile.setObjectName("apiProviderTile")
            tile.setMinimumHeight(112)
            tile.setCursor(Qt.CursorShape.PointingHandCursor)
            tile.setStyleSheet(
                "QPushButton#apiProviderTile { background:#ffffff; border:1px solid #d7deea; "
                "border-radius:12px; text-align:left; padding:10px; color:#172b4d; }"
                "QPushButton#apiProviderTile:hover { border:1px solid #3976c8; background:#f5f8fd; }"
            )
            tile_layout = QVBoxLayout(tile)
            tile_layout.setContentsMargins(8, 6, 8, 6)
            tile_layout.setSpacing(5)
            top = QHBoxLayout()
            logo = QLabel(provider["mark"])
            logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
            logo.setFixedSize(42, 42)
            logo.setStyleSheet(
                "background:%s; color:#ffffff; border-radius:10px; font-weight:700; font-size:12px;"
                % provider["color"]
            )
            logo.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
            logo.setToolTip(provider["name"])
            top.addWidget(logo)
            top.addStretch(1)
            tile_layout.addLayout(top)
            tile.setAccessibleName(provider["name"])
            tile.setToolTip(provider["name"] + " — " + provider["purpose"])
            self.api_provider_logo_labels[provider_id] = logo
            status = QLabel()
            status.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
            tile_layout.addWidget(status)
            tile.clicked.connect(lambda checked=False, pid=provider_id: self.open_api_provider_dialog(pid))
            row, col = divmod(index, 3)
            self.api_provider_grid.addWidget(tile, row, col)
            self.api_provider_tiles[provider_id] = tile
            self.api_provider_status[provider_id] = status
            self._refresh_api_provider_tile(provider_id)

        other_tile = QPushButton()
        other_tile.setObjectName("apiProviderTile")
        other_tile.setMinimumHeight(112)
        other_tile.setCursor(Qt.CursorShape.PointingHandCursor)
        other_tile.setStyleSheet(
            "QPushButton#apiProviderTile { background:#ffffff; border:1px dashed #94a3b8; "
            "border-radius:12px; text-align:left; padding:10px; color:#172b4d; }"
            "QPushButton#apiProviderTile:hover { border:1px solid #3976c8; background:#f5f8fd; }"
        )
        other_layout = QVBoxLayout(other_tile)
        other_layout.setContentsMargins(8, 6, 8, 6)
        other_layout.setSpacing(5)
        other_top = QHBoxLayout()
        other_logo = QLabel("+")
        other_logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        other_logo.setFixedSize(42, 42)
        other_logo.setStyleSheet("background:#475569; color:#ffffff; border-radius:10px; font-size:24px; font-weight:600;")
        other_logo.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        other_top.addWidget(other_logo)
        other_name = QLabel("＋")
        other_name.setStyleSheet("font-weight:700; font-size:22px; color:#172b4d;")
        other_name.setAlignment(Qt.AlignmentFlag.AlignCenter)
        other_name.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.custom_provider_tile_name = other_name
        other_top.addWidget(other_name, 1)
        other_layout.addLayout(other_top)
        self.custom_provider_tile_status = QLabel()
        self.custom_provider_tile_status.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        other_layout.addWidget(self.custom_provider_tile_status)
        other_tile.clicked.connect(self.open_custom_provider_dialog)
        self.api_provider_grid.addWidget(other_tile, len(PROVIDER_ORDER) // 3, len(PROVIDER_ORDER) % 3)
        self.custom_provider_tile = other_tile
        self._refresh_custom_provider_tile()
        self._provider_logo_domains = {
            provider_id: (urlparse(PROVIDER_SETTINGS[provider_id]["signup"]).hostname or "")
            for provider_id in PROVIDER_ORDER
        }
        self._provider_logos_loaded = False

        layout.addLayout(self.api_provider_grid)
        local_note = QLabel(
            "Privacy: credentials remain in this Windows user's credential store and are not synced to other PCs. "
            "A provider is marked Connected only after its API key passes a live authentication check. "
            "Connection validation may use one test lookup and is subject to that provider's plan and quota."
        )
        local_note.setWordWrap(True)
        local_note.setObjectName("muted")
        layout.addWidget(local_note)
        monitor_heading = QLabel("Cloudflare Infrastructure Monitor")
        monitor_heading.setObjectName("sectionTitle")
        layout.addWidget(monitor_heading)
        monitor_description = QLabel(
            "This account-level infrastructure view is restricted to the IPVerity owner. "
            "Customer installations cannot view Cloudflare account storage, database inventory, or usage analytics."
        )
        monitor_description.setWordWrap(True)
        monitor_description.setObjectName("muted")
        layout.addWidget(monitor_description)
        owner_monitor_link = QLabel(
            '<a href="https://ipverity-private-service.sa53155810.workers.dev/owner/login">'
            'Open owner-only Cloudflare monitoring</a>'
        )
        owner_monitor_link.setOpenExternalLinks(True)
        owner_monitor_link.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction)
        layout.addWidget(owner_monitor_link)


        activation_group = QGroupBox("Activation Key")
        activation_layout = QVBoxLayout(activation_group)
        activation_description = QLabel(
            "Enter the license key provided by the IPVerity owner. Each key can be activated on one PC only. "
            "The subscription period starts when the key is first activated."
        )
        activation_description.setWordWrap(True)
        activation_description.setObjectName("muted")
        activation_layout.addWidget(activation_description)
        activation_row = QHBoxLayout()
        self.activation_key_input = QLineEdit()
        self.activation_key_input.setPlaceholderText("Paste your IPVerity activation key")
        self.activation_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.activation_key_input.setClearButtonEnabled(True)
        activation_row.addWidget(self.activation_key_input, 1)
        self.activation_key_visibility_button = QPushButton("Show")
        self.activation_key_visibility_button.setCheckable(True)
        self.activation_key_visibility_button.setToolTip("Show or hide the complete activation key")
        self.activation_key_visibility_button.toggled.connect(self._toggle_activation_key_visibility)
        activation_row.addWidget(self.activation_key_visibility_button)
        self.activation_connect_button = QPushButton("Connect")
        self.activation_connect_button.clicked.connect(self.connect_activation_key)
        activation_row.addWidget(self.activation_connect_button)
        self.activation_remove_button = QPushButton("Remove")
        self.activation_remove_button.clicked.connect(self.remove_activation_key)
        self.activation_remove_button.setEnabled(False)
        activation_row.addWidget(self.activation_remove_button)
        activation_layout.addLayout(activation_row)
        self.activation_status_label = QLabel("Not activated — IPVerity is locked until a valid key is connected.")
        self.activation_status_label.setWordWrap(True)
        self.activation_status_label.setObjectName("muted")
        activation_layout.addWidget(self.activation_status_label)
        layout.addWidget(activation_group)

        layout.addStretch()
        return tab

    def _maybe_load_provider_logos(self, page_index: int) -> None:
        if getattr(self, "_is_shutting_down", False):
            return
        if page_index != 12 or getattr(self, "_provider_logos_loaded", False):
            return
        self._provider_logos_loaded = True
        domains = getattr(self, "_provider_logo_domains", {})
        if not domains:
            return
        self._provider_logo_worker = ProviderLogoWorker(domains, self)
        self._provider_logo_worker.logos_ready.connect(self._apply_provider_logos)
        self._provider_logo_worker.finished.connect(self._provider_logo_worker.deleteLater)
        self._provider_logo_worker.start()

    def _apply_provider_logos(self, logos: dict) -> None:
        for provider_id, payload in logos.items():
            label = self.api_provider_logo_labels.get(provider_id)
            if label is None or not payload:
                continue
            pixmap = QPixmap()
            if pixmap.loadFromData(payload):
                label.setText("")
                label.setStyleSheet("background:transparent; border-radius:8px;")
                label.setPixmap(pixmap.scaled(
                    38, 38, Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation,
                ))

    def _provider_credential(self, provider_id: str) -> str | None:
        if provider_id == "ipqualityscore":
            return get_ipqualityscore_key()
        if provider_id == "proxycheck":
            return get_proxycheck_key()
        if provider_id == "abuseipdb":
            return get_abuseipdb_key()
        return get_provider_key(provider_id)

    def _save_provider_credential(self, provider_id: str, credential: str) -> None:
        if provider_id == "ipqualityscore":
            save_ipqualityscore_key(credential)
        elif provider_id == "proxycheck":
            save_proxycheck_key(credential)
        elif provider_id == "abuseipdb":
            save_abuseipdb_key(credential)
        else:
            save_provider_key(provider_id, credential)

    def _delete_provider_credential(self, provider_id: str) -> None:
        if provider_id == "ipqualityscore":
            delete_ipqualityscore_key()
        elif provider_id == "proxycheck":
            delete_proxycheck_key()
        elif provider_id == "abuseipdb":
            delete_abuseipdb_key()
        else:
            delete_provider_key(provider_id)

    @staticmethod
    def _mask_provider_credential(value: str | None) -> str:
        if not value:
            return "No key saved"
        secret = value.split("|", 1)[-1]
        return "••••••••••••" + (secret[-4:] if len(secret) >= 4 else "••••")

    def _refresh_api_provider_tile(self, provider_id: str) -> None:
        tile = getattr(self, "api_provider_tiles", {}).get(provider_id)
        status = getattr(self, "api_provider_status", {}).get(provider_id)
        if tile is None or status is None:
            return
        provider = PROVIDER_SETTINGS[provider_id]
        try:
            connected = bool(self._provider_credential(provider_id)) and bool(get_provider_key("verified_" + provider_id))
        except CredentialStoreError:
            connected = False
            status.setText("● Credential store unavailable")
            status.setStyleSheet("color:#b45309; font-size:11px;")
            return
        if connected:
            status.setText("● Connected")
            status.setStyleSheet("color:#15803d; font-weight:600; font-size:11px;")
        else:
            status.setText("API Key · Integrate")
            status.setStyleSheet("color:#64748b; font-size:11px;")
        tile.setToolTip(provider["purpose"])

    def _refresh_custom_provider_tile(self) -> None:
        if not hasattr(self, "custom_provider_tile_status"):
            return
        try:
            connected = bool(get_provider_key("custom")) and bool(get_provider_key("verified_custom"))
        except CredentialStoreError:
            connected = False
        if hasattr(self, "custom_provider_tile_name"):
            self.custom_provider_tile_name.setToolTip("Custom API integration")
        if connected:
            self.custom_provider_tile_status.setText("● Connected")
            self.custom_provider_tile_status.setStyleSheet("color:#15803d; font-weight:600; font-size:11px;")
        else:
            self.custom_provider_tile_status.setText("Configure integration")
            self.custom_provider_tile_status.setStyleSheet("color:#64748b; font-size:11px;")

    def open_api_provider_dialog(self, provider_id: str) -> None:
        provider = PROVIDER_SETTINGS.get(provider_id)
        if not provider:
            return
        dialog = QDialog(self)
        dialog.setWindowTitle(provider["name"] + " — API Integration")
        dialog.setMinimumWidth(480)
        dialog.setModal(True)
        layout = QVBoxLayout(dialog)
        title = QLabel(provider["name"])
        title.setObjectName("sectionTitle")
        layout.addWidget(title)
        purpose = QLabel(provider["purpose"])
        purpose.setWordWrap(True)
        purpose.setObjectName("muted")
        layout.addWidget(purpose)

        guide_title = QLabel("How to get your API key")
        guide_title.setStyleSheet("font-weight:700; color:#172b4d;")
        layout.addWidget(guide_title)
        for number, instruction in enumerate(provider["steps"], 1):
            step = QLabel(str(number) + ". " + instruction)
            step.setWordWrap(True)
            layout.addWidget(step)
        links = QLabel(
            '<a href="%s">Open provider account / get API key</a>  ·  '
            '<a href="%s">API documentation</a>' % (provider["signup"], provider["docs"])
        )
        links.setOpenExternalLinks(True)
        links.setWordWrap(True)
        layout.addWidget(links)

        form = QFormLayout()
        username_field = None
        if provider.get("username"):
            username_field = QLineEdit()
            username_field.setPlaceholderText(provider.get("username_label", "Account username"))
            form.addRow(provider.get("username_label", "Username"), username_field)
        key_field = QLineEdit()
        key_field.setEchoMode(QLineEdit.EchoMode.Password)
        key_field.setPlaceholderText(provider.get("key_label", "Paste API key"))
        form.addRow(provider.get("key_label", "API key"), key_field)
        layout.addLayout(form)

        try:
            saved = self._provider_credential(provider_id)
            if saved:
                if username_field is not None and "|" in saved:
                    saved_username, saved_secret = saved.split("|", 1)
                    username_field.setText(saved_username)
                    key_field.setText(saved_secret)
                else:
                    key_field.setText(saved)
        except CredentialStoreError as exc:
            saved = None
            store_note = QLabel(str(exc))
            store_note.setWordWrap(True)
            store_note.setStyleSheet("color:#b45309;")
            layout.addWidget(store_note)
        saved_label = QLabel("Saved credential: " + self._mask_provider_credential(saved))
        saved_label.setObjectName("muted")
        layout.addWidget(saved_label)
        status_label = QLabel("Enter your credentials, then validate before connecting.")
        status_label.setWordWrap(True)
        status_label.setObjectName("muted")
        layout.addWidget(status_label)

        buttons = QHBoxLayout()
        connect_button = QPushButton("Validate & Connect")
        connect_button.clicked.connect(
            lambda checked=False, pid=provider_id, d=dialog, k=key_field, u=username_field, st=status_label:
                self.validate_api_provider(pid, d, k, u, st)
        )
        buttons.addWidget(connect_button)
        change_button = QPushButton("Change API Key")
        change_button.setEnabled(bool(saved))
        change_button.clicked.connect(lambda: (key_field.clear(), key_field.setFocus(), status_label.setText("Enter the replacement key, then select Validate & Connect.")))
        buttons.addWidget(change_button)
        disconnect_button = QPushButton("● Disconnect")
        disconnect_button.setStyleSheet("color:#dc2626;")
        disconnect_button.setEnabled(bool(saved))
        disconnect_button.clicked.connect(lambda checked=False, pid=provider_id, d=dialog, st=status_label: self.disconnect_api_provider(pid, d, st))
        buttons.addWidget(disconnect_button)
        close_button = QPushButton("Close")
        close_button.clicked.connect(dialog.reject)
        buttons.addWidget(close_button)
        layout.addLayout(buttons)
        self.api_provider_dialogs[provider_id] = dialog
        self.api_provider_dialog_status[provider_id] = status_label
        dialog.exec()
        self.api_provider_dialogs.pop(provider_id, None)
        self.api_provider_dialog_status.pop(provider_id, None)

    def validate_api_provider(self, provider_id: str, dialog: QDialog, key_field: QLineEdit,
                              username_field: QLineEdit | None, status_label: QLabel) -> None:
        provider = PROVIDER_SETTINGS[provider_id]
        key = key_field.text().strip()
        username = username_field.text().strip() if username_field is not None else ""
        if provider.get("username") and (not username or not key):
            status_label.setText("Enter both required credential fields.")
            return
        if not key:
            status_label.setText("Paste the API key before validation.")
            return
        credential = username + "|" + key if username_field is not None else key
        self.api_provider_pending[provider_id] = credential
        self.api_provider_active_id = provider_id
        status_label.setText("Validating credentials with the provider…")
        for button in dialog.findChildren(QPushButton):
            if button.text() == "Validate & Connect":
                button.setEnabled(False)
        self._start_thread(
            OptionalProviderTestWorker(provider_id, credential),
            self.show_api_provider_test_success,
            self.show_api_provider_test_error,
        )

    def show_api_provider_test_success(self, result: dict[str, Any]) -> None:
        provider_id = str(result.get("provider_id") or self.api_provider_active_id or "")
        credential = self.api_provider_pending.pop(provider_id, None)
        try:
            if credential:
                self._save_provider_credential(provider_id, credential)
                save_provider_key("verified_" + provider_id, "1")
        except (CredentialStoreError, ValueError) as exc:
            self.show_api_provider_test_error("Key validated, but secure save failed: " + str(exc))
            return
        self._refresh_api_provider_tile(provider_id)
        status = self.api_provider_dialog_status.get(provider_id)
        if status is not None:
            status.setText("● Connected — API key validated and saved securely on this PC.")
            status.setStyleSheet("color:#15803d; font-weight:600;")
        dialog = self.api_provider_dialogs.get(provider_id)
        if dialog is not None:
            QTimer.singleShot(1100, dialog.accept)
        self.api_provider_active_id = None

    def show_api_provider_test_error(self, message: str) -> None:
        provider_id = self.api_provider_active_id
        self.api_provider_pending.pop(provider_id, None)
        status = self.api_provider_dialog_status.get(provider_id)
        if status is not None:
            status.setText("Not connected: " + str(message)[:220])
            status.setStyleSheet("color:#dc2626;")
        dialog = self.api_provider_dialogs.get(provider_id)
        if dialog is not None:
            for button in dialog.findChildren(QPushButton):
                if button.text() == "Validate & Connect":
                    button.setEnabled(True)
        self.api_provider_active_id = None

    def disconnect_api_provider(self, provider_id: str, dialog: QDialog, status_label: QLabel) -> None:
        try:
            self._delete_provider_credential(provider_id)
            delete_provider_key("verified_" + provider_id)
        except CredentialStoreError as exc:
            status_label.setText("Disconnect failed: " + str(exc))
            return
        self._refresh_api_provider_tile(provider_id)
        status_label.setText("● Disconnected. The saved API key was removed from this PC.")
        status_label.setStyleSheet("color:#dc2626;")
        QTimer.singleShot(900, dialog.accept)

    def open_custom_provider_dialog(self) -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle("Other API — Custom Integration")
        dialog.setMinimumWidth(500)
        dialog.setModal(True)
        layout = QVBoxLayout(dialog)
        heading = QLabel("Connect another API")
        heading.setObjectName("sectionTitle")
        layout.addWidget(heading)
        note = QLabel(
            "Add a provider that is not in the 15 built-in tiles. Enter its HTTPS validation endpoint and choose how it accepts the API key. "
            "The endpoint must return JSON when authentication succeeds."
        )
        note.setWordWrap(True)
        note.setObjectName("muted")
        layout.addWidget(note)
        form = QFormLayout()
        name_field = QLineEdit(str(self.preferences.get("custom_provider_name") or ""))
        name_field.setPlaceholderText("Provider / service name")
        form.addRow("Provider name", name_field)
        url_field = QLineEdit(str(self.preferences.get("custom_provider_url") or ""))
        url_field.setPlaceholderText("https://api.example.com/health-or-test")
        form.addRow("Validation endpoint (HTTPS)", url_field)
        auth_field = QComboBox()
        auth_field.addItems(["Bearer", "x-api-key", "Key", "Query parameter"])
        auth_field.setCurrentText(str(self.preferences.get("custom_provider_auth") or "Bearer"))
        form.addRow("API-key method", auth_field)
        key_field = QLineEdit()
        key_field.setEchoMode(QLineEdit.EchoMode.Password)
        key_field.setPlaceholderText("Paste custom API key")
        form.addRow("API key", key_field)
        layout.addLayout(form)
        try:
            saved = get_provider_key("custom")
            if saved:
                key_field.setText(saved)
        except CredentialStoreError:
            saved = None
        saved_label = QLabel("Saved key: " + self._mask_provider_credential(saved))
        saved_label.setObjectName("muted")
        layout.addWidget(saved_label)
        status = QLabel("Validate the endpoint before connecting.")
        status.setWordWrap(True)
        status.setObjectName("muted")
        layout.addWidget(status)
        buttons = QHBoxLayout()
        validate_button = QPushButton("Validate & Connect")
        validate_button.clicked.connect(
            lambda: self.validate_custom_provider(dialog, name_field, url_field, auth_field, key_field, status)
        )
        buttons.addWidget(validate_button)
        change_button = QPushButton("Change API Key")
        change_button.setEnabled(bool(saved))
        change_button.clicked.connect(lambda: (key_field.clear(), key_field.setFocus(), status.setText("Enter the replacement key, then validate.")))
        buttons.addWidget(change_button)
        disconnect_button = QPushButton("● Disconnect")
        disconnect_button.setStyleSheet("color:#dc2626;")
        disconnect_button.setEnabled(bool(saved))
        disconnect_button.clicked.connect(lambda: self.disconnect_custom_provider(dialog, status))
        buttons.addWidget(disconnect_button)
        close_button = QPushButton("Close")
        close_button.clicked.connect(dialog.reject)
        buttons.addWidget(close_button)
        layout.addLayout(buttons)
        self.custom_provider_dialog = dialog
        self.custom_provider_dialog_status = status
        dialog.exec()
        self.custom_provider_dialog = None
        self.custom_provider_dialog_status = None

    def validate_custom_provider(self, dialog: QDialog, name_field: QLineEdit, url_field: QLineEdit,
                                  auth_field: QComboBox, key_field: QLineEdit, status: QLabel) -> None:
        name, endpoint, key, auth = name_field.text().strip(), url_field.text().strip(), key_field.text().strip(), auth_field.currentText()
        if not name or not endpoint or not key:
            status.setText("Enter the provider name, HTTPS validation endpoint and API key.")
            return
        self.api_provider_pending["custom"] = (name, endpoint, key, auth)
        status.setText("Validating custom API endpoint…")
        for button in dialog.findChildren(QPushButton):
            if button.text() == "Validate & Connect":
                button.setEnabled(False)
        self._start_thread(
            CustomProviderTestWorker(endpoint, key, auth),
            self.show_custom_provider_test_success,
            lambda message: self.show_custom_provider_test_error(message, dialog),
        )

    def show_custom_provider_test_success(self, result: dict[str, Any]) -> None:
        pending = self.api_provider_pending.pop("custom", None)
        if not pending:
            return
        name, endpoint, key, auth = pending
        try:
            save_provider_key("custom", key)
            save_provider_key("verified_custom", "1")
            self.preferences = save_preferences({
                **self.preferences, "custom_provider_name": name,
                "custom_provider_url": endpoint, "custom_provider_auth": auth,
            })
        except (CredentialStoreError, OSError, ValueError) as exc:
            self.show_custom_provider_test_error("Key validated, but secure save failed: " + str(exc))
            return
        self._refresh_custom_provider_tile()
        status = getattr(self, "custom_provider_dialog_status", None)
        if status is not None:
            status.setText("● Connected — custom API key validated and saved on this PC.")
            status.setStyleSheet("color:#15803d; font-weight:600;")
        dialog = getattr(self, "custom_provider_dialog", None)
        if dialog is not None:
            QTimer.singleShot(1100, dialog.accept)

    def show_custom_provider_test_error(self, message: str, dialog: QDialog | None = None) -> None:
        self.api_provider_pending.pop("custom", None)
        status = getattr(self, "custom_provider_dialog_status", None)
        if status is not None:
            status.setText("Not connected: " + str(message)[:220])
            status.setStyleSheet("color:#dc2626;")
        target = dialog or getattr(self, "custom_provider_dialog", None)
        if target is not None:
            for button in target.findChildren(QPushButton):
                if button.text() == "Validate & Connect":
                    button.setEnabled(True)

    def disconnect_custom_provider(self, dialog: QDialog, status: QLabel) -> None:
        try:
            delete_provider_key("custom")
            delete_provider_key("verified_custom")
            self.preferences = save_preferences({
                **self.preferences, "custom_provider_name": "",
                "custom_provider_url": "", "custom_provider_auth": "Bearer",
            })
        except (CredentialStoreError, OSError) as exc:
            status.setText("Disconnect failed: " + str(exc))
            return
        self._refresh_custom_provider_tile()
        status.setText("● Disconnected. The custom API key was removed from this PC.")
        status.setStyleSheet("color:#dc2626;")
        QTimer.singleShot(900, dialog.accept)

    def save_optional_provider_key(self, provider_id: str) -> None:
        provider = OPTIONAL_PROVIDER_CATALOG.get(provider_id)
        field = self.optional_provider_inputs.get(provider_id)
        if not provider or field is None:
            return
        try:
            save_provider_key(provider_id, field.text())
        except (CredentialStoreError, ValueError) as exc:
            self.optional_provider_status[provider_id].setText("Not saved: " + str(exc))
            return
        field.clear()
        self.optional_provider_status[provider_id].setText("Key saved securely on this PC only. Not synced to other devices.")

    def test_optional_provider_key(self, provider_id: str) -> None:
        provider = OPTIONAL_PROVIDER_CATALOG.get(provider_id)
        field = self.optional_provider_inputs.get(provider_id)
        if not provider or field is None:
            return
        key = field.text().strip()
        if not key:
            try:
                key = get_provider_key(provider_id) or ""
            except CredentialStoreError as exc:
                self.optional_provider_status[provider_id].setText(str(exc))
                return
        if not key:
            self.optional_provider_status[provider_id].setText("Enter or save this provider's API key before testing.")
            return
        self.optional_provider_active_id = provider_id
        self.optional_provider_test_buttons[provider_id].setEnabled(False)
        self.optional_provider_status[provider_id].setText("Testing authentication against public test IP 8.8.8.8…")
        self._start_thread(
            OptionalProviderTestWorker(provider_id, key),
            self.show_optional_provider_test_success,
            self.show_optional_provider_test_error,
        )

    def show_optional_provider_test_success(self, result: dict[str, Any]) -> None:
        provider_id = str(result.get("provider_id") or self.optional_provider_active_id or "")
        if provider_id in self.optional_provider_test_buttons:
            self.optional_provider_test_buttons[provider_id].setEnabled(True)
            self.optional_provider_status[provider_id].setText(
                "Connected — authentication verified. Test does not affect scan risk score."
            )
        self.optional_provider_active_id = None

    def show_optional_provider_test_error(self, message: str) -> None:
        provider_id = self.optional_provider_active_id
        if provider_id in self.optional_provider_test_buttons:
            self.optional_provider_test_buttons[provider_id].setEnabled(True)
            self.optional_provider_status[provider_id].setText("Not connected: " + str(message)[:220])
        self.optional_provider_active_id = None

    def remove_optional_provider_key(self, provider_id: str) -> None:
        if provider_id not in OPTIONAL_PROVIDER_CATALOG:
            return
        try:
            delete_provider_key(provider_id)
        except CredentialStoreError as exc:
            self.optional_provider_status[provider_id].setText("Could not remove key: " + str(exc))
            return
        self.optional_provider_inputs[provider_id].clear()
        self.optional_provider_status[provider_id].setText("Key removed from this PC's OS credential manager.")

    def _refresh_settings_license_info(self) -> None:
        if not hasattr(self, "device_license_info"):
            return
        try:
            fingerprint = device_fingerprint()
            short_device = fingerprint[:16]
        except Exception:
            short_device = "Unavailable"
        license_info = getattr(self, "_license_info", {}) or {}
        status = "Active" if getattr(self, "_license_active", False) else "Not activated"
        plan = str(license_info.get("plan") or license_info.get("tier") or "—")
        expiry = str(license_info.get("expires_at") or license_info.get("expiry") or "—")
        self.device_license_info.setText(
            f"Status: {status} · Plan: {plan} · Expiry: {expiry} · Device ID: {short_device}"
        )

    def save_app_preferences(self) -> None:
        self.preferences = {
            **self.preferences,
            "lookup_timeout": self.lookup_timeout_setting.value(),
            "proxy_concurrency": self.concurrency_setting.value(),
            "theme": self.theme_selector.currentText(),
            "update_checks_enabled": self.update_checks_setting.isChecked(),
            "notifications_enabled": self.notifications_setting.isChecked(),
            "notification_sound_enabled": self.notification_sound_setting.isChecked(),
        }
        try:
            save_preferences(self.preferences)
        except OSError as exc:
            QMessageBox.critical(self, "Settings could not be saved", str(exc))
            return
        self.proxy_concurrency.setValue(self.preferences["proxy_concurrency"])
        self.settings_theme_selector.setCurrentText(self.preferences["theme"])
        self.settings_status.setText("Preferences saved locally.")

    def confirm_reset_app_preferences(self) -> None:
        answer = QMessageBox.question(
            self,
            "Reset application preferences",
            "Restore application preferences to their defaults? "
            "Lookup history, activation, license and API credentials will be preserved.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        policy_version = self.preferences.get("policy_accepted_version", "")
        reset_values = DEFAULT_PREFERENCES.copy()
        reset_values["policy_accepted_version"] = policy_version
        try:
            self.preferences = save_preferences(reset_values)
        except OSError as exc:
            QMessageBox.critical(self, "Preferences could not be reset", str(exc))
            return
        if hasattr(self, "lookup_timeout_setting"):
            self.lookup_timeout_setting.setValue(self.preferences["lookup_timeout"])
        if hasattr(self, "concurrency_setting"):
            self.concurrency_setting.setValue(self.preferences["proxy_concurrency"])
        if hasattr(self, "proxy_concurrency"):
            self.proxy_concurrency.setValue(self.preferences["proxy_concurrency"])
        self.theme_selector.setCurrentText(self.preferences["theme"])
        self.settings_theme_selector.setCurrentText(self.preferences["theme"])
        self.update_checks_setting.setChecked(self.preferences["update_checks_enabled"])
        self.notifications_setting.setChecked(self.preferences["notifications_enabled"])
        self.notification_sound_setting.setChecked(self.preferences["notification_sound_enabled"])
        self.apply_theme(self.preferences["theme"])
        self.settings_status.setText(
            "Application preferences reset. History, activation and API credentials were preserved."
        )

    def save_provider_key(self) -> None:
        try:
            save_abuseipdb_key(self.abuseipdb_key_input.text())
        except (CredentialStoreError, ValueError) as exc:
            QMessageBox.warning(self, "API key not saved", str(exc))
            return
        self.abuseipdb_key_input.clear()
        self.settings_status.setText("AbuseIPDB API key saved in the OS credential manager.")

    def remove_provider_key(self) -> None:
        try:
            delete_abuseipdb_key()
        except CredentialStoreError as exc:
            QMessageBox.warning(self, "API key not removed", str(exc))
            return
        self.abuseipdb_key_input.clear()
        self.settings_status.setText("Saved AbuseIPDB API key removed from the OS credential manager.")

    def save_ipqs_provider_key(self) -> None:
        try:
            save_ipqualityscore_key(self.ipqs_key_input.text())
        except (CredentialStoreError, ValueError) as exc:
            QMessageBox.warning(self, "IPQualityScore key not saved", str(exc))
            return
        self.ipqs_key_input.clear()
        self.settings_status.setText("IPQualityScore API key saved securely. New IP lookups will use the provider response.")

    def test_ipqs_provider_key(self) -> None:
        key = self.ipqs_key_input.text().strip()
        if not key:
            self.settings_status.setText("Paste an IPQualityScore key to test it.")
            return
        self.ipqs_test_button.setEnabled(False)
        self.settings_status.setText("Testing IPQualityScore key against 8.8.8.8…")
        self._start_thread(
            IPQualityScoreTestWorker(key),
            self.show_ipqs_test_success,
            self.show_ipqs_test_error,
        )

    def show_ipqs_test_success(self, result: dict[str, Any]) -> None:
        self.ipqs_test_button.setEnabled(True)
        self.settings_status.setText(
            "IPQualityScore key verified. Test IP fraud score: "
            + str(result.get("fraud_score", "not returned"))
        )

    def show_ipqs_test_error(self, message: str) -> None:
        self.ipqs_test_button.setEnabled(True)
        self.settings_status.setText(message)

    def remove_ipqs_provider_key(self) -> None:
        try:
            delete_ipqualityscore_key()
        except CredentialStoreError as exc:
            QMessageBox.warning(self, "IPQualityScore key not removed", str(exc))
            return
        self.ipqs_key_input.clear()
        self.settings_status.setText("Saved IPQualityScore API key removed from the OS credential manager.")

    def save_proxycheck_provider_key(self) -> None:
        try:
            save_proxycheck_key(self.proxycheck_key_input.text())
        except (CredentialStoreError, ValueError) as exc:
            QMessageBox.warning(self, "ProxyCheck key not saved", str(exc))
            return
        self.proxycheck_key_input.clear()
        self.settings_status.setText("ProxyCheck.io API key saved in the OS credential manager.")

    def test_proxycheck_provider_key(self) -> None:
        key = self.proxycheck_key_input.text().strip()
        if not key:
            self.settings_status.setText("Paste a ProxyCheck.io key to test it.")
            return
        self.proxycheck_test_button.setEnabled(False)
        self.settings_status.setText("Verifying ProxyCheck.io key with a live IP check…")
        self._start_thread(
            ProxyCheckTestWorker(key),
            self.show_proxycheck_test_success,
            self.show_proxycheck_test_error,
        )

    def show_proxycheck_test_success(self, result: dict[str, Any]) -> None:
        self.proxycheck_test_button.setEnabled(True)
        self.settings_status.setText(
            "ProxyCheck.io key verified. Test IP proxy indicator: "
            + str(result.get("is_proxy", "not returned"))
        )

    def show_proxycheck_test_error(self, message: str) -> None:
        self.proxycheck_test_button.setEnabled(True)
        self.settings_status.setText(message)

    def remove_proxycheck_provider_key(self) -> None:
        try:
            delete_proxycheck_key()
        except CredentialStoreError as exc:
            QMessageBox.warning(self, "ProxyCheck key not removed", str(exc))
            return
        self.proxycheck_key_input.clear()
        self.settings_status.setText("Saved ProxyCheck.io API key removed from the OS credential manager.")

    def save_ffraud_provider_key(self) -> None:
        try:
            save_ffraud_key(self.ffraud_key_input.text())
        except (CredentialStoreError, ValueError) as exc:
            QMessageBox.warning(self, "FFraud key not saved", str(exc))
            return
        self.ffraud_key_input.clear()
        self.settings_status.setText("FFraud API key saved in the OS credential manager.")

    def test_ffraud_provider_key(self) -> None:
        key = self.ffraud_key_input.text().strip()
        if not key:
            self.settings_status.setText("Paste an FFraud key to test it.")
            return
        self.ffraud_test_button.setEnabled(False)
        self.settings_status.setText("Verifying FFraud key against a live authenticated IP check…")
        self._start_thread(
            FFraudTestWorker(key),
            self.show_ffraud_test_success,
            self.show_ffraud_test_error,
        )

    def show_ffraud_test_success(self, result: dict[str, Any]) -> None:
        self.ffraud_test_button.setEnabled(True)
        self.settings_status.setText(
            "FFraud key verified successfully. Test IP fraud score: "
            + str(result.get("fraud_score", "not returned"))
        )

    def show_ffraud_test_error(self, message: str) -> None:
        self.ffraud_test_button.setEnabled(True)
        self.settings_status.setText(message)

    def remove_ffraud_provider_key(self) -> None:
        try:
            delete_ffraud_key()
        except CredentialStoreError as exc:
            QMessageBox.warning(self, "FFraud key not removed", str(exc))
            return
        self.ffraud_key_input.clear()
        self.settings_status.setText("Saved FFraud API key removed from the OS credential manager.")

    def confirm_clear_history(self) -> None:
        if getattr(self, "_history_clear_in_progress", False):
            return
        answer = QMessageBox.question(
            self,
            "Clear local history",
            "Permanently delete all saved IP lookup and proxy check history from this device?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._history_clear_in_progress = True
        self.settings_status.setText("Clearing local history in the background…")
        self._start_thread(
            _ClearHistoryWorker(),
            self._history_clear_succeeded,
            self._history_clear_failed,
        )

    def _history_clear_succeeded(self) -> None:
        self._history_clear_in_progress = False
        self.refresh_history()
        self.refresh_proxy_analytics()
        self.settings_status.setText("Local lookup and proxy history cleared.")

    def _history_clear_failed(self, message: str) -> None:
        self._history_clear_in_progress = False
        QMessageBox.critical(self, "History could not be cleared", str(message))
        self.settings_status.setText("History could not be cleared: " + str(message)[:180])

    def _build_lookup_tab(self) -> QWidget:
        overview = QWidget()
        layout = QVBoxLayout(overview)
        intro = QLabel("IP Quality Lookup")
        intro.setObjectName("sectionTitle")
        description = QLabel("Enter an IP address to analyze its quality, reputation, country, ASN and network. Lookup starts immediately; device-enrollment limits do not apply.")
        description.setObjectName("muted")
        layout.addWidget(intro)
        layout.addWidget(description)
        search_row = QHBoxLayout()
        self.ip_input = QLineEdit()
        self.ip_input.setClearButtonEnabled(True)
        self.ip_input.setAccessibleName("Public IPv4 or IPv6 address")
        self.ip_input.setMaxLength(64)
        self.ip_input.setPlaceholderText("Enter public IPv4 or IPv6 address")
        self.ip_input.setToolTip("Enter one public IPv4 or IPv6 address. Private and reserved addresses are not queried.")
        self.ip_input.returnPressed.connect(self.start_lookup)
        self.lookup_button = QPushButton("Analyze IP")
        self.lookup_button.setAccessibleName("Analyze IP address")
        self.lookup_button.setToolTip("Run a consolidated IP intelligence lookup.")
        self.lookup_button.clicked.connect(self.start_lookup)
        self.lookup_copy_button = QPushButton("Copy result")
        self.lookup_copy_button.setAccessibleName("Copy latest consolidated IP report")
        self.lookup_copy_button.setToolTip("Copy the latest complete user-facing IP assessment.")
        self.lookup_copy_button.setEnabled(False)
        self.lookup_copy_button.clicked.connect(self._copy_latest_lookup_summary)
        search_row.addWidget(self.ip_input, 1)
        search_row.addWidget(self.lookup_button)
        search_row.addWidget(self.lookup_copy_button)
        lookup_input_panel = QFrame()
        lookup_input_panel.setObjectName("panel")
        lookup_input_layout = QVBoxLayout(lookup_input_panel)
        lookup_input_layout.setContentsMargins(14, 12, 14, 12)
        lookup_input_layout.addLayout(search_row)
        layout.addWidget(lookup_input_panel)
        self.status = QLabel("Ready — enter an IP address to begin.")
        self.status.setObjectName("muted")
        layout.addWidget(self.status)
        self.result_panel = QFrame()
        self.result_panel.setObjectName("panel")
        self.result_layout = QVBoxLayout(self.result_panel)
        self.result_layout.setContentsMargins(20, 18, 20, 18)
        empty = QLabel("No lookup performed yet. Detailed IP intelligence will appear here.")
        empty.setObjectName("muted")
        self.result_layout.addWidget(empty)
        layout.addWidget(self.result_panel)
        layout.addStretch()
        return overview

    def _build_proxy_detector_tab(self) -> QWidget:
        """Focused public-source detector for proxy, VPN, Tor and hosting indicators."""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        title = QLabel("Proxy & Anonymization Detector")
        title.setObjectName("sectionTitle")
        layout.addWidget(title)
        description = QLabel(
            "Check a public IP against available network intelligence and community threat feeds. "
            "No paid API key is required. Only indicators supported by returned evidence are shown."
        )
        description.setObjectName("muted")
        description.setWordWrap(True)
        layout.addWidget(description)

        search_row = QHBoxLayout()
        self.proxy_detector_input = QLineEdit()
        self.proxy_detector_input.setPlaceholderText("Enter public IPv4 or IPv6 address")
        self.proxy_detector_input.returnPressed.connect(self.start_proxy_detector)
        search_row.addWidget(self.proxy_detector_input, 1)
        self.proxy_detector_button = QPushButton("Detect IP")
        self.proxy_detector_button.clicked.connect(self.start_proxy_detector)
        search_row.addWidget(self.proxy_detector_button)
        layout.addLayout(search_row)

        self.proxy_detector_status = QLabel("Ready — enter a public IP address.")
        self.proxy_detector_status.setObjectName("muted")
        self.proxy_detector_status.setWordWrap(True)
        layout.addWidget(self.proxy_detector_status)

        self.proxy_detector_table = QTableWidget(0, 3)
        self.proxy_detector_table.setHorizontalHeaderLabels([
            "DETECTION", "RESULT", "PROXY TYPE",
        ])
        self.proxy_detector_table.verticalHeader().setVisible(False)
        self.proxy_detector_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.proxy_detector_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.proxy_detector_table.setWordWrap(True)
        self.proxy_detector_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        layout.addWidget(self.proxy_detector_table, 1)
        return tab

    def start_proxy_detector(self) -> None:
        address = self.proxy_detector_input.text().strip()
        if not address:
            self.proxy_detector_status.setText("Enter an IP address first.")
            return
        self.proxy_detector_button.setEnabled(False)
        self.proxy_detector_status.setText(
            "Checking public IP intelligence, anonymization indicators and threat feeds…"
        )
        try:
            api_key = get_abuseipdb_key()
        except CredentialStoreError:
            api_key = None
        try:
            ipqs_api_key = get_ipqualityscore_key()
        except CredentialStoreError:
            ipqs_api_key = None
        try:
            ffraud_api_key = get_ffraud_key()
        except CredentialStoreError:
            ffraud_api_key = None
        try:
            proxycheck_api_key = get_proxycheck_key()
        except CredentialStoreError:
            proxycheck_api_key = None
        self._start_thread(
            LookupWorker(address, self.preferences["lookup_timeout"], api_key, ipqs_api_key, ffraud_api_key, proxycheck_api_key, self.preferences.get("private_service_url")),
            self.show_proxy_detector_result,
            self.show_proxy_detector_error,
        )

    def show_proxy_detector_error(self, message: str) -> None:
        self.proxy_detector_button.setEnabled(True)
        self.proxy_detector_status.setText(f"Detection could not be completed: {message}")

    def show_proxy_detector_result(self, result: dict[str, Any]) -> None:
        self.proxy_detector_button.setEnabled(True)
        result.update(calculate_risk(result, result.get("reputation")))
        self._start_lookup_history_save(result)

        reputation = result.get("reputation") if isinstance(result.get("reputation"), dict) else {}
        proxy_type = result.get("proxy_type")
        if result.get("is_residential_proxy") is True:
            proxy_type = "Residential proxy"
        elif result.get("is_proxy") is True and not proxy_type:
            proxy_type = "Proxy"
        elif proxy_type:
            proxy_type = str(proxy_type).replace("_", " ").strip().title()

        rows = [("IP address", result.get("ip"), "—")]
        for label, field in (
            ("Proxy", "is_proxy"),
            ("VPN", "is_vpn"),
            ("Tor exit", "is_tor"),
            ("Hosting / datacenter", "is_hosting"),
            ("Relay", "is_relay"),
        ):
            value = result.get(field)
            if field == "is_tor" and reputation.get("is_tor") is True:
                value = True
            if isinstance(value, bool):
                rows.append((
                    label,
                    "Detected" if value else "Not detected",
                    proxy_type if field == "is_proxy" and value else "—",
                ))
        if result.get("is_residential_proxy") is True and not any(row[0] == "Proxy" for row in rows):
            rows.append(("Proxy", "Detected", "Residential proxy"))

        risk = result.get("risk_score")
        if result.get("risk_assessment_status") == "rated" and isinstance(risk, int):
            rows.append(("IPVerity risk score", f"{risk}/100 · {result.get('risk_level', 'Rated')}", result.get("risk_summary") or "Evidence-based estimate"))
        else:
            rows.append(("IPVerity risk assessment", "Insufficient verified evidence", "—"))

        for label, field in (
            ("Network owner", "organization"),
            ("Country", "country"),
            ("City", "city"),
            ("ASN", "asn"),
        ):
            value = result.get(field) or (result.get("isp") if field == "organization" else None)
            if value not in (None, ""):
                rows.append((label, value, "—"))

        self.proxy_detector_table.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            for column, value in enumerate(row):
                self.proxy_detector_table.setItem(
                    row_index, column,
                    QTableWidgetItem(str(value) if value not in (None, "") else ""),
                )
        self.proxy_detector_status.setText(
            f"IPVerity check complete for {result.get('ip')}. "
            + (f"Risk estimate: {risk}/100." if result.get("risk_assessment_status") == "rated" and isinstance(risk, int) else "A numeric risk score was not assigned because evidence was insufficient.")
        )

    def _build_history_tab(self) -> QWidget:
        history = QWidget()
        layout = QVBoxLayout(history)
        title = QLabel("Recent local lookups")
        title.setObjectName("sectionTitle")
        layout.addWidget(title)
        self.history_label = QLabel("Lookup history is stored locally on this device.")
        self.history_label.setObjectName("muted")
        self.history_label.setWordWrap(True)
        layout.addWidget(self.history_label)
        history_controls = QHBoxLayout()
        self.lookup_history_search = QLineEdit()
        self.lookup_history_search.setPlaceholderText("Search IP, ISP, organization, source, or reputation…")
        self.lookup_history_search.textChanged.connect(self._reset_lookup_history_page)
        history_controls.addWidget(self.lookup_history_search, 1)
        self.lookup_history_date_filter = QCheckBox("Date range")
        self.lookup_history_date_filter.toggled.connect(self._toggle_history_date_filter)
        history_controls.addWidget(self.lookup_history_date_filter)
        self.lookup_history_start_date = QDateEdit(QDate.currentDate().addDays(-30))
        self.lookup_history_start_date.setCalendarPopup(True)
        self.lookup_history_start_date.setDisplayFormat("yyyy-MM-dd")
        self.lookup_history_start_date.setEnabled(False)
        self.lookup_history_start_date.dateChanged.connect(self._reset_lookup_history_page)
        history_controls.addWidget(self.lookup_history_start_date)
        self.lookup_history_end_date = QDateEdit(QDate.currentDate())
        self.lookup_history_end_date.setCalendarPopup(True)
        self.lookup_history_end_date.setDisplayFormat("yyyy-MM-dd")
        self.lookup_history_end_date.setEnabled(False)
        self.lookup_history_end_date.dateChanged.connect(self._reset_lookup_history_page)
        history_controls.addWidget(self.lookup_history_end_date)
        export_history = QPushButton("Export history CSV")
        export_history.clicked.connect(self.export_lookup_history_csv)
        history_controls.addWidget(export_history)
        export_history_pdf = QPushButton("Export detailed PDF")
        export_history_pdf.clicked.connect(self.export_lookup_history_pdf)
        history_controls.addWidget(export_history_pdf)
        refresh_history_button = QPushButton("Refresh")
        refresh_history_button.clicked.connect(self.refresh_history)
        history_controls.addWidget(refresh_history_button)
        delete_lookup_button = QPushButton("Delete selected")
        delete_lookup_button.setToolTip("Permanently delete only the selected IP lookup record.")
        delete_lookup_button.clicked.connect(self.delete_selected_lookup_history)
        self.lookup_history_delete_button = delete_lookup_button
        history_controls.addWidget(delete_lookup_button)
        layout.addLayout(history_controls)
        self.lookup_history_page = 0
        self.lookup_history_page_size = 25
        self.lookup_history_table = QTableWidget(0, 7)
        self.lookup_history_table.setHorizontalHeaderLabels([
            "Checked at", "IP address", "Source", "ISP / Organization", "Risk", "Reputation", "Record ID",
        ])
        self.lookup_history_table.setColumnHidden(6, True)
        self.lookup_history_table.setAlternatingRowColors(True)
        self.lookup_history_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.lookup_history_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.lookup_history_table.setSortingEnabled(True)
        self.lookup_history_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.lookup_history_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.lookup_history_table, 1)
        lookup_paging = QHBoxLayout()
        self.lookup_history_previous = QPushButton("Previous")
        self.lookup_history_previous.clicked.connect(self.previous_lookup_history_page)
        self.lookup_history_page_label = QLabel("Page 1")
        self.lookup_history_next = QPushButton("Next")
        self.lookup_history_next.clicked.connect(self.next_lookup_history_page)
        lookup_paging.addWidget(self.lookup_history_previous)
        lookup_paging.addWidget(self.lookup_history_page_label)
        lookup_paging.addWidget(self.lookup_history_next)
        lookup_paging.addStretch()
        layout.addLayout(lookup_paging)
        trend_title = QLabel("IP RISK SCORE HISTORY & TREND")
        trend_title.setObjectName("sectionTitle")
        layout.addWidget(trend_title)
        self.lookup_risk_trend_label = QLabel(
            "A comparison appears after the same IP has at least two valid saved risk scores."
        )
        self.lookup_risk_trend_label.setObjectName("muted")
        self.lookup_risk_trend_label.setWordWrap(True)
        layout.addWidget(self.lookup_risk_trend_label)
        self.lookup_risk_trend_table = QTableWidget(0, 8)
        self.lookup_risk_trend_table.setHorizontalHeaderLabels([
            "IP address", "Checks", "Earlier score", "Latest score",
            "Change", "Direction", "Latest risk level", "Latest checked",
        ])
        self.lookup_risk_trend_table.setAlternatingRowColors(True)
        self.lookup_risk_trend_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.lookup_risk_trend_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.lookup_risk_trend_table.setSortingEnabled(True)
        self.lookup_risk_trend_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.lookup_risk_trend_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.lookup_risk_trend_table, 1)
        proxy_title = QLabel("Recent proxy checks")
        proxy_title.setObjectName("sectionTitle")
        layout.addWidget(proxy_title)
        self.proxy_history_page = 0
        self.proxy_history_page_size = 25
        proxy_history_controls = QHBoxLayout()
        self.proxy_history_search = QLineEdit()
        self.proxy_history_search.setPlaceholderText("Search proxy, exit IP, country, ISP, status, or risk…")
        self.proxy_history_search.textChanged.connect(self._reset_proxy_history_page)
        proxy_history_controls.addWidget(self.proxy_history_search, 1)
        self.proxy_history_date_filter = QCheckBox("Date range")
        self.proxy_history_date_filter.toggled.connect(self._toggle_proxy_history_date_filter)
        proxy_history_controls.addWidget(self.proxy_history_date_filter)
        self.proxy_history_start_date = QDateEdit(QDate.currentDate().addDays(-30))
        self.proxy_history_start_date.setCalendarPopup(True)
        self.proxy_history_start_date.setDisplayFormat("yyyy-MM-dd")
        self.proxy_history_start_date.setEnabled(False)
        self.proxy_history_start_date.dateChanged.connect(self._reset_proxy_history_page)
        proxy_history_controls.addWidget(self.proxy_history_start_date)
        self.proxy_history_end_date = QDateEdit(QDate.currentDate())
        self.proxy_history_end_date.setCalendarPopup(True)
        self.proxy_history_end_date.setDisplayFormat("yyyy-MM-dd")
        self.proxy_history_end_date.setEnabled(False)
        self.proxy_history_end_date.dateChanged.connect(self._reset_proxy_history_page)
        proxy_history_controls.addWidget(self.proxy_history_end_date)
        export_proxy_history = QPushButton("Export filtered CSV")
        export_proxy_history.clicked.connect(self.export_proxy_history_csv)
        proxy_history_controls.addWidget(export_proxy_history)
        layout.addLayout(proxy_history_controls)
        self.proxy_history_table = QTableWidget(0, 7)
        self.proxy_history_table.setHorizontalHeaderLabels([
            "Saved at", "Proxy", "Status", "Exit IP", "Country", "ISP / Organization", "Risk",
        ])
        self.proxy_history_table.setAlternatingRowColors(True)
        self.proxy_history_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.proxy_history_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.proxy_history_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.proxy_history_table, 1)
        history_paging = QHBoxLayout()
        self.proxy_history_previous = QPushButton("Previous")
        self.proxy_history_previous.clicked.connect(self.previous_proxy_history_page)
        self.proxy_history_page_label = QLabel("Page 1")
        self.proxy_history_next = QPushButton("Next")
        self.proxy_history_next.clicked.connect(self.next_proxy_history_page)
        history_paging.addWidget(self.proxy_history_previous)
        history_paging.addWidget(self.proxy_history_page_label)
        history_paging.addWidget(self.proxy_history_next)
        history_paging.addStretch()
        layout.addLayout(history_paging)
        self.refresh_history()
        layout.addStretch()
        return history

    def _build_proxy_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        title = QLabel("Bulk proxy quality checker")
        title.setObjectName("sectionTitle")
        layout.addWidget(title)
        note = QLabel(
            "Paste proxies you own or are authorized to test. One entry per line. "
            "Credentials are masked in results and reports."
        )
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)

        controls = QHBoxLayout()
        self.proxy_input = QTextEdit()
        self.proxy_input.setPlaceholderText(
            "192.0.2.10:8080\n"
            "192.0.2.10:8080:username:password\n"
            "username:password@gw.example.com:1155\n"
            "http://username:password@192.0.2.11:8080\n"
            "socks5://username:password@192.0.2.12:1080\n"
            "[2001:4860:4860::1]:1080\n"
            "# Supports URI, IP:PORT, USER:PASS@HOST:PORT, HOST:PORT:USER:PASS and IPv6"
        )
        self.proxy_input.setMinimumHeight(130)
        self.proxy_input.setAccessibleName("Authorized proxy endpoints, one per line")
        layout.addWidget(self.proxy_input)
        self.proxy_input_summary = QLabel(
            "0 non-empty entries detected · plan and service limits are checked before starting."
        )
        self.proxy_input_summary.setObjectName("muted")
        self.proxy_input_summary.setAccessibleName("Bulk proxy input entry count")
        layout.addWidget(self.proxy_input_summary)
        self.proxy_input.textChanged.connect(self._update_proxy_input_summary)

        controls.addWidget(QLabel("Default protocol"))
        self.proxy_default_protocol = QComboBox()
        self.proxy_default_protocol.addItem("HTTP", "http")
        self.proxy_default_protocol.addItem("SOCKS5", "socks5")
        self.proxy_default_protocol.addItem("HTTPS", "https")
        self.proxy_default_protocol.addItem("SOCKS4", "socks4")
        self.proxy_default_protocol.setCurrentIndex(0)
        self.proxy_default_protocol.setToolTip(
            "Automatic mode: explicit protocol prefixes always take priority; entries without a prefix default to HTTP."
        )
        self.proxy_default_protocol.hide()
        protocol_note = QLabel("Protocol is detected from an explicit prefix; unprefixed entries use HTTP.")
        protocol_note.setObjectName("muted")
        protocol_note.hide()

        controls.addWidget(QLabel("Concurrency"))
        self.proxy_concurrency = QSpinBox()
        self.proxy_concurrency.setRange(1, 250)
        self.proxy_concurrency.setValue(self.preferences["proxy_concurrency"])
        self.proxy_concurrency.setToolTip("Concurrent proxy checks (maximum 250).")
        self.proxy_concurrency.hide()
        controls.addWidget(QLabel("Timeout (s)"))
        self.proxy_timeout = QDoubleSpinBox()
        self.proxy_timeout.setRange(0.5, 30.0)
        self.proxy_timeout.setDecimals(1)
        self.proxy_timeout.setSingleStep(0.5)
        self.proxy_timeout.setValue(8.0)
        self.proxy_timeout.setToolTip("Per-proxy request timeout. Lower values finish faster but may classify slow proxies as timed out.")
        self.proxy_timeout.hide()
        controls.addWidget(QLabel("Connect (s)"))
        self.proxy_connect_timeout = QDoubleSpinBox()
        self.proxy_connect_timeout.setRange(0.2, 15.0)
        self.proxy_connect_timeout.setDecimals(1)
        self.proxy_connect_timeout.setSingleStep(0.5)
        self.proxy_connect_timeout.setValue(4.0)
        self.proxy_connect_timeout.setToolTip("Maximum time to establish the proxy connection. Lower values reject unreachable proxies faster; this cannot exceed the total timeout.")
        self.proxy_connect_timeout.hide()
        controls.addWidget(QLabel("Preset"))
        self.proxy_speed_preset = QComboBox()
        self.proxy_speed_preset.addItems(["Quick", "Balanced", "Thorough"])
        self.proxy_speed_preset.setCurrentText("Quick")
        self.proxy_speed_preset.setToolTip(
            "Quick: fast checks with one bounded retry; timeouts remain unverified, not dead. "
            "Balanced: more time for slow gateways. Thorough: longest verification window."
        )
        self.proxy_speed_preset.currentTextChanged.connect(self.apply_proxy_speed_preset)
        self.proxy_speed_preset.hide()
        self.proxy_enrich_exit_ips = QCheckBox("Enrich exit IPs")
        # Enable exit-IP enrichment by default so completed connectivity
        # results also receive available country, ASN and reputation context.
        # Operators can disable it when connectivity-only throughput matters.
        self.proxy_enrich_exit_ips.setChecked(True)
        self.proxy_enrich_exit_ips.setToolTip(
            "Adds available country, city, ISP, ASN and proxy/VPN/Tor/hosting indicators for working exit IPs. "
            "Unavailable fields remain Unknown."
        )
        self.proxy_enrich_exit_ips.hide()
        controls.addWidget(QLabel("Retries"))
        self.proxy_retry_attempts = QSpinBox()
        self.proxy_retry_attempts.setRange(0, 2)
        self.proxy_retry_attempts.setValue(1)
        self.proxy_retry_attempts.setToolTip(
            "Retry temporary connection failures. Slow timeouts are not repeatedly retried; authentication and invalid-response failures are not retried."
        )
        self.proxy_retry_attempts.hide()
        # Default to the speed-first profile; analysts can switch to Balanced
        # or Thorough when they prefer fewer false negatives over throughput.
        self.apply_proxy_speed_preset("Quick")
        controls.addStretch()
        actions_widget = QWidget()
        actions_layout = QGridLayout(actions_widget)
        actions_layout.setContentsMargins(4, 4, 4, 4)
        actions_layout.setHorizontalSpacing(8)
        actions_layout.setVerticalSpacing(8)

        self.proxy_start_button = QPushButton("Start proxy check")
        self.proxy_start_button.clicked.connect(self.start_proxy_check)
        controls.addWidget(self.proxy_start_button)
        self.proxy_resume_button = QPushButton("Resume pending")
        self.proxy_resume_button.setEnabled(False)
        self.proxy_resume_button.clicked.connect(self.resume_proxy_check)
        controls.addWidget(self.proxy_resume_button)
        self.proxy_cancel_button = QPushButton("Cancel")
        self.proxy_cancel_button.setEnabled(False)
        self.proxy_cancel_button.clicked.connect(self.cancel_proxy_check)
        controls.addWidget(self.proxy_cancel_button)
        self.proxy_export_button = QPushButton("Export CSV")
        self.proxy_export_button.setEnabled(False)
        self.proxy_export_button.clicked.connect(self.export_proxy_csv)
        actions_layout.addWidget(self.proxy_export_button, 0, 0)
        self.proxy_working_export_button = QPushButton("Export Working CSV")
        self.proxy_working_export_button.setEnabled(False)
        self.proxy_working_export_button.clicked.connect(self.export_working_proxy_csv)
        actions_layout.addWidget(self.proxy_working_export_button, 0, 1)
        self.proxy_quality_export_button = QPushButton("Export Good+ CSV")
        self.proxy_quality_export_button.setEnabled(False)
        self.proxy_quality_export_button.clicked.connect(self.export_quality_proxy_csv)
        actions_layout.addWidget(self.proxy_quality_export_button, 0, 2)
        self.proxy_quality_pdf_button = QPushButton("Export Good+ PDF")
        self.proxy_quality_pdf_button.setEnabled(False)
        self.proxy_quality_pdf_button.clicked.connect(self.export_quality_proxy_pdf)
        actions_layout.addWidget(self.proxy_quality_pdf_button, 1, 0)
        self.proxy_output_format = QComboBox()
        self.proxy_output_format.addItems(["Original format", "URI", "user:pass@host:port", "host:port:user:pass"])
        self.proxy_output_format.setToolTip("Choose the output format used when copying or exporting working proxies.")
        actions_layout.addWidget(self.proxy_output_format, 1, 1)
        self.proxy_copy_working_button = QPushButton("Copy Working Proxies")
        self.proxy_copy_working_button.setEnabled(False)
        self.proxy_copy_working_button.setToolTip("Copy only the currently filtered working proxies in the selected output format.")
        self.proxy_copy_working_button.clicked.connect(self.copy_working_proxies_to_clipboard)
        actions_layout.addWidget(self.proxy_copy_working_button, 1, 2)
        self.proxy_adspower_export_button = QPushButton("Export Working TXT")
        self.proxy_adspower_export_button.setEnabled(False)
        self.proxy_adspower_export_button.setToolTip(
            "Export filtered working proxies in their original input format."
        )
        self.proxy_adspower_export_button.clicked.connect(self.export_working_proxies_adspower)
        actions_layout.addWidget(self.proxy_adspower_export_button, 2, 0)
        self.proxy_failed_export_button = QPushButton("Export Failed CSV")
        self.proxy_failed_export_button.setEnabled(False)
        self.proxy_failed_export_button.clicked.connect(self.export_failed_proxy_csv)
        actions_layout.addWidget(self.proxy_failed_export_button, 2, 1)
        self.proxy_failure_summary_button = QPushButton("Export Failure Summary CSV")
        self.proxy_failure_summary_button.setEnabled(False)
        self.proxy_failure_summary_button.clicked.connect(self.export_proxy_failure_summary_csv)
        actions_layout.addWidget(self.proxy_failure_summary_button, 2, 2)
        self.proxy_failed_pdf_button = QPushButton("Export Failed PDF")
        self.proxy_failed_pdf_button.setEnabled(False)
        self.proxy_failed_pdf_button.clicked.connect(self.export_failed_proxy_pdf)
        actions_layout.addWidget(self.proxy_failed_pdf_button, 3, 0)
        self.proxy_pdf_button = QPushButton("Export PDF")
        self.proxy_pdf_button.setEnabled(False)
        self.proxy_pdf_button.clicked.connect(self.export_proxy_pdf)
        actions_layout.addWidget(self.proxy_pdf_button, 3, 1)

        actions_panel = QFrame()
        actions_panel.setObjectName("panel")
        actions_panel_layout = QVBoxLayout(actions_panel)
        actions_panel_layout.setContentsMargins(10, 6, 10, 6)
        actions_heading = QLabel("Export & copy results")
        actions_heading.setObjectName("muted")
        actions_panel_layout.addWidget(actions_heading)
        actions_panel_layout.addWidget(actions_widget)

        export_scroll = QScrollArea()
        export_scroll.setObjectName("proxyExportScrollArea")
        export_scroll.setAccessibleName("Scrollable bulk proxy export and copy controls")
        export_scroll.setWidgetResizable(True)
        export_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        export_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        export_scroll.setMaximumHeight(190)
        export_scroll.setWidget(actions_panel)

        layout.addLayout(controls)
        layout.addWidget(export_scroll)

        self.proxy_status = QLabel("Ready — only test proxies you are authorized to assess.")
        self.proxy_status.setObjectName("muted")
        layout.addWidget(self.proxy_status)
        self.proxy_progress = QProgressBar()
        self.proxy_progress.setRange(0, 100)
        self.proxy_progress.setValue(0)
        self.proxy_progress.setFormat("Ready")
        layout.addWidget(self.proxy_progress)

        filter_row = QHBoxLayout()
        self.proxy_search = QLineEdit()
        self.proxy_search.setPlaceholderText("Search proxy, exit IP, country or ISP…")
        # Debounce keystrokes so large result sets are filtered once after the
        # user pauses typing instead of rebuilding thousands of rows per key.
        self._proxy_filter_timer = QTimer(self)
        self._proxy_filter_timer.setSingleShot(True)
        self._proxy_filter_timer.setInterval(180)
        self._proxy_filter_timer.timeout.connect(self.apply_proxy_filters)
        self.proxy_search.textChanged.connect(self.schedule_proxy_filter_refresh)
        filter_row.addWidget(self.proxy_search, 2)
        self.proxy_status_filter = QComboBox()
        self.proxy_status_filter.addItems(["All statuses", "Working", "Slow", "Failed"])
        self.proxy_status_filter.currentIndexChanged.connect(self.schedule_proxy_filter_refresh)
        filter_row.addWidget(self.proxy_status_filter)
        self.proxy_failure_filter = QComboBox()
        self.proxy_failure_filter.addItem("Any failure reason", "")
        self.proxy_failure_filter.currentIndexChanged.connect(self.schedule_proxy_filter_refresh)
        self.proxy_failure_filter.hide()
        self.proxy_protocol_filter = QComboBox()
        self.proxy_protocol_filter.addItems(["Any protocol", "HTTP", "HTTPS", "SOCKS4", "SOCKS5"])
        self.proxy_protocol_filter.currentIndexChanged.connect(self.schedule_proxy_filter_refresh)
        self.proxy_protocol_filter.hide()
        self.proxy_ip_version_filter = QComboBox()
        self.proxy_ip_version_filter.addItems(["Any IP version", "IPv4", "IPv6"])
        self.proxy_ip_version_filter.currentIndexChanged.connect(self.schedule_proxy_filter_refresh)
        filter_row.addWidget(self.proxy_ip_version_filter)
        self.proxy_country_filter = QComboBox()
        self.proxy_country_filter.setEditable(True)
        self.proxy_country_filter.addItem("Any country")
        self.proxy_country_filter.currentTextChanged.connect(self.schedule_proxy_filter_refresh)
        filter_row.addWidget(self.proxy_country_filter)
        self.proxy_isp_filter = QComboBox()
        self.proxy_isp_filter.setEditable(True)
        self.proxy_isp_filter.addItem("Any ISP")
        self.proxy_isp_filter.currentTextChanged.connect(self.schedule_proxy_filter_refresh)
        filter_row.addWidget(self.proxy_isp_filter)
        self.proxy_type_filter = QComboBox()
        self.proxy_type_filter.addItems([
            "Any proxy type", "Residential proxy", "Datacenter proxy",
            "VPN", "Tor", "Proxy", "Hosting / datacenter", "Relay",
            "Not detected", "Unverified",
        ])
        self.proxy_type_filter.currentIndexChanged.connect(self.schedule_proxy_filter_refresh)
        filter_row.addWidget(self.proxy_type_filter)
        self.proxy_format_filter = QComboBox()
        self.proxy_format_filter.addItems(["Any format", "URI", "user:pass@host:port", "host:port:user:pass"])
        self.proxy_format_filter.currentIndexChanged.connect(self.schedule_proxy_filter_refresh)
        filter_row.addWidget(self.proxy_format_filter)
        # Construct each optional filter before calling methods on it. Calling
        # hide() on an uninitialized attribute crashed the packaged Windows app
        # while the Bulk Proxy Checker tab was being built.
        self.proxy_risk_filter = QSpinBox()
        self.proxy_risk_filter.setRange(0, 100)
        self.proxy_risk_filter.setValue(100)
        self.proxy_risk_filter.setToolTip("Show only results with a risk score at or below this value. Unrated results are excluded when the limit is below 100.")
        self.proxy_risk_filter.valueChanged.connect(self.schedule_proxy_filter_refresh)
        filter_row.addWidget(QLabel("Max score ≤"))
        filter_row.addWidget(self.proxy_risk_filter)
        self.proxy_min_quality_filter = QSpinBox()
        self.proxy_min_quality_filter.setRange(0, 100)
        self.proxy_min_quality_filter.valueChanged.connect(self.schedule_proxy_filter_refresh)
        self.proxy_min_quality_filter.hide()
        self.proxy_max_latency_filter = QSpinBox()
        self.proxy_max_latency_filter.setRange(0, 60000)
        self.proxy_max_latency_filter.setSpecialValueText("Any")
        self.proxy_max_latency_filter.setValue(0)
        self.proxy_max_latency_filter.setSuffix(" ms")
        self.proxy_max_latency_filter.valueChanged.connect(self.schedule_proxy_filter_refresh)
        self.proxy_max_latency_filter.hide()
        self.proxy_sort_filter = QComboBox()
        self.proxy_sort_filter.addItem("Best quality", "quality")
        self.proxy_sort_filter.addItem("Lowest latency", "latency")
        self.proxy_sort_filter.addItem("Lowest risk", "risk")
        self.proxy_sort_filter.addItem("Original order", "original")
        self.proxy_sort_filter.currentIndexChanged.connect(self.schedule_proxy_filter_refresh)
        self.proxy_sort_filter.hide()
        reset_filters = QPushButton("Reset")
        reset_filters.clicked.connect(self.reset_proxy_filters)
        reset_filters.hide()
        layout.addLayout(filter_row)

        self.proxy_table = QTableWidget(0, 14)
        self.proxy_table.setHorizontalHeaderLabels([
            "Proxy", "Protocol", "Status", "Exit IP", "Proxy Type", "Country",
            "ISP / Organization", "Latency (ms)", "Risk estimate", "Connection quality",
            "Rank", "Error code", "Failure reason", "Public evidence",
        ])
        self.proxy_table.setAlternatingRowColors(True)
        self.proxy_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.proxy_table.setWordWrap(False)
        self.proxy_table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.proxy_table.verticalHeader().setVisible(False)
        self.proxy_table.verticalHeader().setDefaultSectionSize(28)
        proxy_header = self.proxy_table.horizontalHeader()
        # ResizeToContents scans cell contents and becomes increasingly costly
        # as thousands of live proxy rows are added. Fixed initial widths keep
        # layout work predictable while still allowing manual column resizing.
        proxy_header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for column, width in enumerate((260, 82, 90, 125, 145, 115, 190, 105, 90, 130, 75, 115, 170, 125)):
            self.proxy_table.setColumnWidth(column, width)
        proxy_header.setStretchLastSection(True)
        layout.addWidget(self.proxy_table, 1)
        return tab

    def _build_terms_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        heading = QLabel("Terms & Policy")
        heading.setObjectName("sectionTitle")
        layout.addWidget(heading)

        sections = [
            ("Bulk Proxy Checker",
             "Batch capacity is managed automatically. External provider quotas and charges may apply; the app does not bypass them."),
            ("IP Lookup Availability",
             "IP Lookup starts immediately when you submit an address. It is not subject to the device-enrollment "
             "rate limit and does not require a five-minute waiting period. Provider-specific outages or rate limits "
             "may affect that provider only. Provider requests use bounded timeouts; they must not create a five-minute lookup lockout."),
            ("Device Enrollment Rate Limit",
             "The limit of five attempts per minute per source IP applies only to connecting or enrolling a PC "
             "with the private service. It does not apply to IP Lookup or ordinary bulk proxy connectivity checks."),
            ("Authorized Use",
             "Only check IP addresses and proxy endpoints you own or have explicit permission to assess. "
             "Do not use IPVerity to access systems, networks, or services without authorization."),
            ("Provider Data and Accuracy",
             "Third-party data may be delayed, incomplete, unavailable, or inconsistent. IPVerity must not treat "
             "missing data as proof that an IP is safe, and must not invent a zero score when evidence is unavailable. "
             "Geolocation is approximate and risk scores are indicators, not proof of wrongdoing."),
            ("Credentials and Privacy",
             "Optional API keys are stored in the operating-system credential manager. Never paste API keys or "
             "proxy passwords into support chat. Local lookup and proxy history remain on this device unless you "
             "explicitly choose a feature that transmits information to an external provider or support service."),
        ]
        for title_text, body_text in sections:
            panel = QGroupBox(title_text)
            panel_layout = QVBoxLayout(panel)
            body = QLabel(body_text)
            body.setWordWrap(True)
            body.setObjectName("muted")
            panel_layout.addWidget(body)
            layout.addWidget(panel)
        layout.addStretch()
        return tab

    def _build_auth_proxy_tab(self) -> QWidget:
        """Dedicated workspace for building and checking authenticated proxies."""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        title = QLabel("Authenticated proxy extractor")
        title.setObjectName("sectionTitle")
        layout.addWidget(title)
        note = QLabel(
            "Build authenticated proxy endpoints in a separate workspace. Credentials are masked in results "
            "and are not added to the Bulk Proxy Checker."
        )
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)

        form_group = QGroupBox("Proxy credentials")
        form = QFormLayout(form_group)
        self.auth_proxy_host = QLineEdit()
        self.auth_proxy_host.setPlaceholderText("Proxy hostname or IP address")
        self.auth_proxy_port = QSpinBox()
        self.auth_proxy_port.setRange(1, 65535)
        self.auth_proxy_port.setValue(8080)
        self.auth_proxy_username = QLineEdit()
        self.auth_proxy_username.setPlaceholderText("Provider username")
        self.auth_proxy_password = QLineEdit()
        self.auth_proxy_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.auth_proxy_password.setPlaceholderText("Provider password")
        self.auth_proxy_protocol = QComboBox()
        self.auth_proxy_protocol.addItems(["HTTP", "HTTPS", "SOCKS5", "SOCKS4"])
        form.addRow("Host / IP", self.auth_proxy_host)
        form.addRow("Port", self.auth_proxy_port)
        form.addRow("Username", self.auth_proxy_username)
        form.addRow("Password", self.auth_proxy_password)
        form.addRow("Protocol", self.auth_proxy_protocol)
        layout.addWidget(form_group)

        actions = QHBoxLayout()
        add_button = QPushButton("Add to authenticated list")
        add_button.clicked.connect(self.add_authenticated_proxy)
        actions.addWidget(add_button)
        actions.addStretch()
        self.auth_proxy_concurrency = QSpinBox()
        self.auth_proxy_concurrency.setRange(1, 250)
        self.auth_proxy_concurrency.setValue(self.preferences["proxy_concurrency"])
        actions.addWidget(QLabel("Concurrency"))
        actions.addWidget(self.auth_proxy_concurrency)
        self.auth_proxy_start = QPushButton("Check authenticated proxies")
        self.auth_proxy_start.clicked.connect(self.start_auth_proxy_check)
        actions.addWidget(self.auth_proxy_start)
        self.auth_proxy_cancel = QPushButton("Cancel")
        self.auth_proxy_cancel.setEnabled(False)
        self.auth_proxy_cancel.clicked.connect(self.cancel_proxy_check)
        actions.addWidget(self.auth_proxy_cancel)
        self.auth_proxy_export = QPushButton("Export CSV")
        self.auth_proxy_export.setEnabled(False)
        self.auth_proxy_export.clicked.connect(self.export_auth_proxy_csv)
        actions.addWidget(self.auth_proxy_export)
        self.auth_proxy_pdf = QPushButton("Export PDF")
        self.auth_proxy_pdf.setEnabled(False)
        self.auth_proxy_pdf.clicked.connect(self.export_auth_proxy_pdf)
        actions.addWidget(self.auth_proxy_pdf)
        layout.addLayout(actions)

        self.auth_proxy_input = QTextEdit()
        self.auth_proxy_input.setPlaceholderText(
            "Authenticated proxy endpoints appear here. You can also paste your own authorized endpoints."
        )
        self.auth_proxy_input.setMinimumHeight(110)
        layout.addWidget(self.auth_proxy_input)
        self.auth_proxy_status = QLabel("Ready — credentials stay in this workspace.")
        self.auth_proxy_status.setObjectName("muted")
        layout.addWidget(self.auth_proxy_status)
        self.auth_proxy_progress = QProgressBar()
        self.auth_proxy_progress.setRange(0, 100)
        self.auth_proxy_progress.setFormat("Ready")
        layout.addWidget(self.auth_proxy_progress)

        filters = QHBoxLayout()
        self.auth_proxy_search = QLineEdit()
        self.auth_proxy_search.setPlaceholderText("Search endpoint, exit IP, country or ISP…")
        self.auth_proxy_search.textChanged.connect(self.apply_auth_proxy_filters)
        filters.addWidget(self.auth_proxy_search, 2)
        self.auth_proxy_status_filter = QComboBox()
        self.auth_proxy_status_filter.addItems(["All statuses", "Working", "Failed"])
        self.auth_proxy_status_filter.currentIndexChanged.connect(self.apply_auth_proxy_filters)
        filters.addWidget(self.auth_proxy_status_filter)
        self.auth_proxy_protocol_filter = QComboBox()
        self.auth_proxy_protocol_filter.addItems(["Any protocol", "HTTP", "HTTPS", "SOCKS4", "SOCKS5"])
        self.auth_proxy_protocol_filter.currentIndexChanged.connect(self.apply_auth_proxy_filters)
        filters.addWidget(self.auth_proxy_protocol_filter)
        self.auth_proxy_country_filter = QComboBox()
        self.auth_proxy_country_filter.setEditable(True)
        self.auth_proxy_country_filter.addItem("Any country")
        self.auth_proxy_country_filter.currentIndexChanged.connect(self.apply_auth_proxy_filters)
        filters.addWidget(self.auth_proxy_country_filter)
        self.auth_proxy_max_risk = QSpinBox()
        self.auth_proxy_max_risk.setRange(0, 100)
        self.auth_proxy_max_risk.setValue(100)
        self.auth_proxy_max_risk.valueChanged.connect(self.apply_auth_proxy_filters)
        filters.addWidget(QLabel("Max risk"))
        filters.addWidget(self.auth_proxy_max_risk)
        layout.addLayout(filters)

        self.auth_proxy_table = QTableWidget(0, 8)
        self.auth_proxy_table.setHorizontalHeaderLabels([
            "Authenticated endpoint", "Protocol", "Status", "Exit IP",
            "Country", "ISP / Organization", "Latency (ms)", "Risk",
        ])
        self.auth_proxy_table.setAlternatingRowColors(True)
        self.auth_proxy_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.auth_proxy_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.auth_proxy_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.auth_proxy_table, 1)
        self._auth_proxy_results: list[dict[str, Any]] = []
        return tab

    def start_auth_proxy_check(self) -> None:
        raw = self.auth_proxy_input.toPlainText()
        if not raw.strip():
            self.auth_proxy_status.setText("Add or paste at least one authenticated proxy first.")
            return
        # A new run must never leave stale rows or export buttons from a previous run.
        self._auth_proxy_results = []
        self.auth_proxy_table.setRowCount(0)
        self.auth_proxy_export.setEnabled(False)
        self.auth_proxy_pdf.setEnabled(False)
        self.auth_proxy_start.setEnabled(False)
        self.auth_proxy_cancel.setEnabled(True)
        self.auth_proxy_progress.setValue(0)
        self.auth_proxy_progress.setFormat("Starting…")
        self.auth_proxy_status.setText("Testing authenticated proxies…")
        try:
            ffraud_api_key = get_ffraud_key()
        except CredentialStoreError:
            ffraud_api_key = None
        worker = ProxyBatchWorker(
            raw, self.auth_proxy_concurrency.value(),
            ffraud_api_key=ffraud_api_key,
        )
        worker.progress.connect(self.update_auth_proxy_progress)
        worker.connectivity_ready.connect(self.show_auth_proxy_connectivity)
        worker.cancelled.connect(self.show_auth_proxy_cancelled)
        self._start_thread(worker, self.show_auth_proxy_results, self.show_auth_proxy_error)

    def update_auth_proxy_progress(self, completed: int, total: int) -> None:
        percent = round(completed / total * 100) if total else 100
        self.auth_proxy_progress.setValue(percent)
        self.auth_proxy_progress.setFormat(f"{completed} / {total} checked ({percent}%)")

    def show_auth_proxy_connectivity(self, results: list[dict[str, Any]], parse_errors) -> None:
        self._auth_proxy_results = results
        self.apply_auth_proxy_filters()
        self.auth_proxy_export.setEnabled(bool(results))
        self.auth_proxy_pdf.setEnabled(bool(results))
        working = sum(item.get("status") == "working" for item in results)
        self.auth_proxy_status.setText(
            f"Connectivity complete: {len(results)} endpoints · {working} working · "
            f"{len(results) - working} failed. Exit-IP intelligence is loading."
        )

    def show_auth_proxy_results(self, results: list[dict[str, Any]], parse_errors) -> None:
        self._auth_proxy_results = results
        self.apply_auth_proxy_filters()
        self.auth_proxy_export.setEnabled(bool(results))
        self.auth_proxy_pdf.setEnabled(bool(results))
        working = sum(item.get("status") == "working" for item in results)
        self.auth_proxy_start.setEnabled(True)
        self.auth_proxy_cancel.setEnabled(False)
        self.auth_proxy_progress.setValue(100)
        self.auth_proxy_progress.setFormat(f"Complete — {len(results)} endpoints")
        self.auth_proxy_status.setText(
            f"Completed: {len(results)} endpoints · {working} working · "
            f"{len(results) - working} failed · {len(parse_errors)} invalid lines"
        )
        self._start_proxy_history_save(results, "auth")

    def export_auth_proxy_csv(self) -> None:
        if not self._auth_proxy_results:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export authenticated proxy results",
            "ipverity-auth-proxy-report.csv", "CSV files (*.csv)",
        )
        if not path:
            return
        if not path.casefold().endswith(".csv"):
            path += ".csv"
        self._start_report_export(
            "auth_proxy_csv", list(self._auth_proxy_results), path,
            "Authenticated proxy CSV exported: {count} records · {path}",
        )

    def export_auth_proxy_pdf(self) -> None:
        if not self._auth_proxy_results:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export authenticated proxy report",
            "ipverity-auth-proxy-report.pdf", "PDF files (*.pdf)",
        )
        if not path:
            return
        if not path.casefold().endswith(".pdf"):
            path += ".pdf"
        self._start_report_export(
            "proxy_pdf", list(self._auth_proxy_results), path,
            "Authenticated proxy PDF exported: {count} records · {path}",
        )

    def show_auth_proxy_cancelled(self) -> None:
        self.auth_proxy_start.setEnabled(True)
        self.auth_proxy_cancel.setEnabled(False)
        self.auth_proxy_progress.setFormat("Cancelled")
        self.auth_proxy_status.setText("Authenticated proxy check cancelled.")

    def show_auth_proxy_error(self, message: str) -> None:
        self.auth_proxy_start.setEnabled(True)
        self.auth_proxy_cancel.setEnabled(False)
        self.auth_proxy_progress.setFormat("Failed")
        self.auth_proxy_status.setText(f"Check failed: {message}")

    def apply_auth_proxy_filters(self) -> None:
        if not hasattr(self, "auth_proxy_table"):
            return
        query = self.auth_proxy_search.text().strip().casefold()
        status = self.auth_proxy_status_filter.currentText().casefold()
        protocol = self.auth_proxy_protocol_filter.currentText().casefold()
        country = self.auth_proxy_country_filter.currentText()
        max_risk = self.auth_proxy_max_risk.value()
        filtered = []
        for item in self._auth_proxy_results:
            if status != "all statuses" and str(item.get("status", "")).casefold() != status:
                continue
            if protocol != "any protocol" and str(item.get("protocol", "")).casefold() != protocol:
                continue
            if country != "Any country" and str(item.get("country") or "Unknown") != country:
                continue
            risk = item.get("risk_score")
            if risk is not None:
                try:
                    if int(risk) > max_risk:
                        continue
                except (TypeError, ValueError):
                    pass
            searchable = " ".join(str(item.get(key) or "") for key in (
                "proxy", "exit_ip", "country", "isp", "organization", "asn",
            )).casefold()
            if query and query not in searchable:
                continue
            filtered.append(item)
        self.auth_proxy_table.setRowCount(len(filtered))
        for row, item in enumerate(filtered):
            values = [
                item.get("proxy"), item.get("protocol"), item.get("status"), item.get("exit_ip"),
                item.get("country"), item.get("isp") or item.get("organization"),
                item.get("latency_ms"), item.get("risk_score"),
            ]
            for column, value in enumerate(values):
                self.auth_proxy_table.setItem(
                    row, column, QTableWidgetItem(str(value) if value is not None else "—"),
                )
        self.auth_proxy_table.setToolTip(f"Showing {len(filtered)} of {len(self._auth_proxy_results)} results")
        selected_country = self.auth_proxy_country_filter.currentText()
        countries = sorted({
            str(item.get("country")) for item in self._auth_proxy_results if item.get("country")
        })
        self.auth_proxy_country_filter.blockSignals(True)
        self.auth_proxy_country_filter.clear()
        self.auth_proxy_country_filter.addItem("Any country")
        self.auth_proxy_country_filter.addItems(countries)
        self.auth_proxy_country_filter.setCurrentIndex(
            max(0, self.auth_proxy_country_filter.findText(selected_country))
        )
        self.auth_proxy_country_filter.blockSignals(False)

    @staticmethod
    def _placeholder_tab(message: str) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        label = QLabel(message)
        label.setWordWrap(True)
        label.setObjectName("muted")
        layout.addWidget(label)
        layout.addStretch()
        return tab

    def _start_thread(self, worker: QObject, on_finished, on_failed) -> None:
        if getattr(self, "_is_shutting_down", False):
            return
        thread = QThread(self)
        self._thread = thread
        self._worker = worker
        self._background_tasks[id(thread)] = (thread, worker)
        worker.moveToThread(thread)
        execution_guard = _WorkerExecutionGuard(worker, thread)
        execution_guard.moveToThread(thread)
        # Keep the guard alive for the complete worker lifetime.
        worker._ipverity_execution_guard = execution_guard
        thread.started.connect(execution_guard.run)
        thread.finished.connect(execution_guard.deleteLater)
        worker.finished.connect(on_finished)
        worker.failed.connect(on_failed)
        worker.finished.connect(thread.quit)
        worker.failed.connect(thread.quit)
        if hasattr(worker, "cancelled"):
            worker.cancelled.connect(thread.quit)
        # Release only this task's references. A different task may have started
        # after it, and must not be cleared when this older thread exits.
        thread.finished.connect(
            lambda task_thread=thread, task_worker=worker:
                self._release_background_task(task_thread, task_worker)
        )
        thread.finished.connect(thread.deleteLater)
        thread.finished.connect(worker.deleteLater)
        thread.start()

    def _release_background_task(self, thread: QThread, worker: QObject) -> None:
        """Remove one completed task without disturbing concurrently running tasks."""
        self._background_tasks.pop(id(thread), None)
        if getattr(self, "_thread", None) is thread:
            self._thread = None
        if getattr(self, "_worker", None) is worker:
            self._worker = None

    def _clear_worker_reference(self) -> None:
        """Backward-compatible cleanup for legacy callers."""
        self._worker = None
        self._thread = None

    def start_lookup(self) -> None:
        if not self.lookup_button.isEnabled():
            return
        try:
            address = _normalize_public_lookup_ip(self.ip_input.text())
        except ValueError as exc:
            self.status.setText(str(exc))
            self.ip_input.setFocus()
            return
        self.ip_input.setText(address)
        self.lookup_button.setEnabled(False)
        self.lookup_copy_button.setEnabled(False)
        self.status.setText("Checking IP intelligence, network ownership and RDAP registration…")
        try:
            api_key = get_abuseipdb_key()
        except CredentialStoreError as exc:
            api_key = None
            self.settings_status.setText(str(exc))
        try:
            ipqs_api_key = get_ipqualityscore_key()
        except CredentialStoreError as exc:
            ipqs_api_key = None
            self.settings_status.setText(str(exc))
        try:
            ffraud_api_key = get_ffraud_key()
        except CredentialStoreError as exc:
            ffraud_api_key = None
            self.settings_status.setText(str(exc))
        try:
            proxycheck_api_key = get_proxycheck_key()
        except CredentialStoreError as exc:
            proxycheck_api_key = None
            self.settings_status.setText(str(exc))
        self._start_thread(
            LookupWorker(address, self.preferences["lookup_timeout"], api_key, ipqs_api_key, ffraud_api_key, proxycheck_api_key, self.preferences.get("private_service_url")),
            self.show_result,
            self.show_error,
        )

    def _add_result_section(self, title: str, values: dict[str, Any]) -> None:
        """Render lookup intelligence as a readable, selectable SOC-style table."""
        group = QGroupBox(title)
        layout = QVBoxLayout(group)
        hidden_placeholders = {
            "unknown", "not available", "unavailable", "not configured",
            "not_configured", "none", "n/a",
        }
        rows = [
            (key.replace("_", " ").replace("%", " %").title(), value)
            for key, value in values.items()
            if not isinstance(value, (dict, list, tuple))
            and value not in (None, "")
            and str(value).strip().casefold() not in hidden_placeholders
        ]
        if not rows:
            return
        table = QTableWidget(len(rows), 2)
        table.setHorizontalHeaderLabels(["INTELLIGENCE FIELD", "OBSERVED VALUE"])
        table.verticalHeader().setVisible(False)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        table.setAlternatingRowColors(True)
        table.setWordWrap(True)
        table.setShowGrid(False)
        table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        dark = getattr(self, "_active_theme", "Light") == "Dark"
        table_bg = "#101e32" if dark else "#ffffff"
        table_alt = "#152943" if dark else "#f4f7fb"
        table_text = "#e8f2ff" if dark else "#172033"
        header_bg = "#1b385b" if dark else "#edf1f6"
        header_text = "#e8f2ff" if dark else "#334155"
        border = "#294665" if dark else "#d8dee8"
        selection_bg = "#24476d" if dark else "#e8eef8"
        table.setStyleSheet(
            f"QTableWidget {{ border: 1px solid {border}; border-radius: 7px; "
            f"alternate-background-color: {table_alt}; background: {table_bg}; color: {table_text}; "
            f"selection-background-color: {selection_bg}; selection-color: {table_text}; }}"
            f"QHeaderView::section {{ background: {header_bg}; color: {header_text}; "
            f"font-weight: 700; padding: 8px; border: 0; border-bottom: 1px solid {border}; }}"
        )
        table.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        table.setSizeAdjustPolicy(QTableWidget.SizeAdjustPolicy.AdjustToContents)
        for row, (key, value) in enumerate(rows):
            if isinstance(value, bool):
                display = "Detected" if value else "Not detected"
            else:
                display = str(value)
            field_item = QTableWidgetItem(key)
            value_item = QTableWidgetItem(display)
            field_item.setFlags(field_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
            value_item.setFlags(value_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
            value_item.setTextAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
            table.setItem(row, 0, field_item)
            table.setItem(row, 1, value_item)
        table.setMinimumHeight(min(560, max(112, len(rows) * 36 + 42)))
        table.resizeRowsToContents()
        layout.addWidget(table)
        self.result_layout.addWidget(group)

    def _add_community_reputation_evidence(self, reputation: dict[str, Any]) -> None:
        """Show source-attributed community evidence without exposing reporter identities."""
        status = str(reputation.get("status") or "unavailable")
        status_labels = {
            "available": "Available",
            "not_configured": "Not configured",
            "unavailable": "Unavailable",
            "rate_limited": "Temporarily rate limited",
            "error": "Lookup error",
        }
        raw_categories = reputation.get("categories") or []
        category_labels = sorted({
            ABUSE_CATEGORIES.get(str(category), f"Other category ({category})")
            for category in raw_categories
        })
        score = reputation.get("abuse_confidence_score")
        self._add_result_section("COMMUNITY REPUTATION EVIDENCE", {
            "Evidence check status": status_labels.get(status, status.replace("_", " ").title()),
            "Abuse confidence score": f"{score}/100" if isinstance(score, int) and not isinstance(score, bool) else None,
            "Community report count": len(reputation.get("reports") or []),
            "Public abuse-feed matches": reputation.get("evidence_count"),
            "All public-feed records": reputation.get("public_feed_matches_count"),
            "Most recent report": reputation.get("last_reported_at"),
            "Reported activity categories": ", ".join(category_labels) if category_labels else None,
            "Evidence checked at": reputation.get("queried_at"),
            "Public threat-feed matches": len([
                hit for hit in (reputation.get("public_feed_hits") or [])
                if isinstance(hit, dict)
            ]),
            "Public feeds successfully checked": (
                f'{reputation.get("feeds_checked")}/{reputation.get("feeds_total")}'
                if reputation.get("feeds_total") is not None else None
            ),
            "Threat activity first seen": next((
                hit.get("first_seen") for hit in (reputation.get("public_feed_hits") or [])
                if isinstance(hit, dict) and hit.get("source") == "SANS DShield Threat Intelligence"
            ), None),
            "Threat activity last seen": next((
                hit.get("last_seen") for hit in (reputation.get("public_feed_hits") or [])
                if isinstance(hit, dict) and hit.get("source") == "SANS DShield Threat Intelligence"
            ), None),
            "Threat activity category": next((
                hit.get("label") for hit in (reputation.get("public_feed_hits") or [])
                if isinstance(hit, dict) and hit.get("source") == "SANS DShield Threat Intelligence"
            ), None),
            "Threat activity country": next((
                hit.get("country") for hit in (reputation.get("public_feed_hits") or [])
                if isinstance(hit, dict) and hit.get("source") == "SANS DShield Threat Intelligence"
            ), None),
            "Evidence limitation": (
                "Community reports are user-submitted allegations. They may be inaccurate, duplicated, "
                "or disputed and do not prove current wrongdoing."
                if status == "available" else
                "Public reputation evidence was not included in this check."
            ),
        })

        reports = reputation.get("reports")
        if not isinstance(reports, list) or not reports:
            return
        group = QGroupBox("INDIVIDUAL COMMUNITY REPORT SAMPLES")
        layout = QVBoxLayout(group)
        note = QLabel(
            "Report samples are historical user submissions, not independently verified incidents. "
            "Reporter identifiers are intentionally excluded."
        )
        note.setWordWrap(True)
        layout.addWidget(note)
        table = QTableWidget(min(len(reports), 100), 5)
        table.setHorizontalHeaderLabels(["REPORTED AT", "CATEGORIES", "REPORTER IDENTITY", "REPORTER COUNTRY", "COMMENT / DETAILS"])
        table.verticalHeader().setVisible(False)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        table.setAlternatingRowColors(True)
        table.setWordWrap(True)
        table.setShowGrid(False)
        table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        table.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        table.setSizeAdjustPolicy(QTableWidget.SizeAdjustPolicy.AdjustToContents)
        for row, report in enumerate(reports[:100]):
            if not isinstance(report, dict):
                continue
            categories = [
                ABUSE_CATEGORIES.get(str(item), f"Other ({item})")
                for item in (report.get("categories") or [])
            ]
            country = report.get("reporter_country_name") or report.get("reporter_country_code")
            reporter = report.get("reporter_name") or report.get("reporter_username")
            values = [
                report.get("reported_at"),
                ", ".join(categories) if categories else None,
                reporter or "Identity unavailable; only country-level attribution is shown",
                country,
                report.get("comment"),
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value) if value not in (None, "") else "—")
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                table.setItem(row, column, item)
        table.setMinimumHeight(min(620, max(150, min(len(reports), 100) * 48 + 42)))
        table.resizeRowsToContents()
        layout.addWidget(table)
        self.result_layout.addWidget(group)

    def _add_provider_comparison(self, result: dict[str, Any]) -> None:
        """Render source coverage and field-level comparison without raw provider payloads."""
        provider_results = result.get("provider_results")
        coverage_data = result.get("provider_field_coverage")
        if not isinstance(provider_results, dict) or not provider_results:
            return

        providers = [
            (name, data)
            for name, data in provider_results.items()
            if isinstance(data, dict)
        ][:2]
        if not providers:
            return

        group = QGroupBox("IPVERITY EVIDENCE VERIFICATION")
        layout = QVBoxLayout(group)
        status = QLabel(str(result.get("comparison_status") or "Comparison status unavailable"))
        status.setWordWrap(True)
        dark = getattr(self, "_active_theme", "Light") == "Dark"
        status_color = "#e8f2ff" if dark else "#26364a"
        status.setStyleSheet(f"font-weight: 700; color: {status_color}; padding: 5px 2px;")
        layout.addWidget(status)

        coverage_table = QTableWidget(len(providers), 3)
        coverage_table.setHorizontalHeaderLabels(["CHECK GROUP", "FIELDS AVAILABLE", "COVERAGE"])
        coverage_table.verticalHeader().setVisible(False)
        coverage_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        coverage_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        coverage_table.setAlternatingRowColors(True)
        coverage_table.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        coverage_table.setSizeAdjustPolicy(QTableWidget.SizeAdjustPolicy.AdjustToContents)
        coverage_table.setShowGrid(False)
        coverage_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        coverage_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        coverage_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)

        source_labels = {}
        for row, (name, _data) in enumerate(providers):
            label = f"Check {'A' if row == 0 else 'B'}"
            source_labels[name] = label
            coverage = coverage_data.get(name, {}) if isinstance(coverage_data, dict) else {}
            available = coverage.get("available_count")
            total = coverage.get("total_fields")
            percent = coverage.get("coverage_percent")
            values = [
                label,
                f"{available}/{total}" if isinstance(available, int) and isinstance(total, int) else "Not available",
                f"{percent}%" if isinstance(percent, (int, float)) else "Not available",
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                coverage_table.setItem(row, column, item)
        coverage_table.setMinimumHeight(max(100, len(providers) * 38 + 42))
        layout.addWidget(coverage_table)

        if len(providers) == 2:
            fields = (
                ("Country", "country"), ("Capital", "capital"),
                ("Region / State", "region"),
                ("City", "city"), ("Postal code", "postal"),
                ("ISP", "isp"), ("ASN", "asn"), ("Network", "network"),
                ("Timezone", "timezone"), ("Latitude", "latitude"),
                ("Longitude", "longitude"), ("IP version", "version"),
                ("Proxy detected", "is_proxy"), ("VPN detected", "is_vpn"),
                ("Tor detected", "is_tor"), ("Hosting detected", "is_hosting"),
                ("Relay detected", "is_relay"),
                ("Residential proxy detected", "is_residential_proxy"),
            )
            differences = str(result.get("source_differences") or "")
            comparison_table = QTableWidget(len(fields), 4)
            comparison_table.setHorizontalHeaderLabels(
                ["FIELD", "CHECK A", "CHECK B", "COMPARISON"]
            )
            comparison_table.verticalHeader().setVisible(False)
            comparison_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            comparison_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
            comparison_table.setAlternatingRowColors(True)
            comparison_table.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
            comparison_table.setSizeAdjustPolicy(QTableWidget.SizeAdjustPolicy.AdjustToContents)
            comparison_table.setWordWrap(True)
            comparison_table.setShowGrid(False)
            comparison_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
            comparison_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
            comparison_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
            comparison_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)

            first = providers[0][1]
            second = providers[1][1]
            for row, (label, field) in enumerate(fields):
                observed = [first.get(field), second.get(field)]
                display_values = []
                for value in observed:
                    if value in (None, ""):
                        display_values.append("Not available")
                    elif isinstance(value, bool):
                        display_values.append("Detected" if value else "Not detected")
                    else:
                        display_values.append(str(value))
                if observed[0] in (None, "") or observed[1] in (None, ""):
                    comparison = "Partial data"
                elif any(part.strip().startswith(f"{field}:") for part in differences.split("|")):
                    comparison = "Values differ"
                else:
                    comparison = "Consistent"
                for column, value in enumerate((label, *display_values, comparison)):
                    item = QTableWidgetItem(str(value))
                    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                    comparison_table.setItem(row, column, item)
            comparison_table.setMinimumHeight(min(700, len(fields) * 38 + 42))
            comparison_table.resizeRowsToContents()
            layout.addWidget(comparison_table)
        else:
            note = QLabel(
                "Only one intelligence source returned data. Cross-source comparison is not possible; "
                "missing values are not treated as negative findings."
            )
            note.setWordWrap(True)
            layout.addWidget(note)

        summary = QLabel(str(result.get("provider_field_coverage_summary") or "Field coverage summary unavailable"))
        summary.setWordWrap(True)
        dark = getattr(self, "_active_theme", "Light") == "Dark"
        summary.setStyleSheet(f"color: {'#a9bfd8' if dark else '#536174'}; padding: 4px 2px;")
        layout.addWidget(summary)
        self.result_layout.addWidget(group)

    def _add_risk_scorecard(self, result: dict[str, Any]) -> None:
        """Show the calculated risk score, severity and evidence as a compact visual card."""
        score = result.get("risk_score")
        valid_score = (
            result.get("risk_assessment_status") == "rated"
            and isinstance(score, int)
            and not isinstance(score, bool)
            and 0 <= score <= 100
        )
        level, accent = ip_quality_band(score if valid_score else None)
        normalized_level = level.casefold()
        severity_text = {
            "no indicators": "No weighted risk indicators detected — not a fraud-score verdict",
            "good": "Low observed risk indicators",
            "normal": "Review the available evidence",
            "critical": "Elevated risk indicators detected",
            "not scored": "Insufficient evidence to classify",
        }.get(normalized_level, "Insufficient evidence to classify")
        dark = getattr(self, "_active_theme", "Light") == "Dark"
        primary_text = "#e8f2ff" if dark else "#26364a"
        secondary_text = "#a9bfd8" if dark else "#64748b"
        table_bg = "#111f34" if dark else "#e8edf3"

        group = QGroupBox("IPVERITY RISK SCORECARD")
        layout = QVBoxLayout(group)
        header = QHBoxLayout()
        score_label = QLabel(f"{score}/100" if valid_score else "Not scored")
        score_label.setStyleSheet(
            f"font-size: 27pt; font-weight: 800; color: {accent}; padding: 2px 8px;"
        )
        details = QVBoxLayout()
        classification = QLabel(level.title())
        classification.setStyleSheet(f"font-size: 15pt; font-weight: 700; color: {accent};")
        severity = QLabel(severity_text)
        severity.setStyleSheet(f"color: {secondary_text}; font-weight: 600;")
        details.addWidget(classification)
        details.addWidget(severity)
        score_column = QVBoxLayout()
        score_column.addWidget(score_label)
        score_caption = QLabel("IPVERITY CONSOLIDATED RISK ESTIMATE")
        score_caption.setStyleSheet(f"color: {secondary_text}; font-size: 8pt; font-weight: 700;")
        score_column.addWidget(score_caption)
        header.addLayout(score_column)
        header.addSpacing(18)
        header.addLayout(details, 1)
        progress = QProgressBar()
        progress.setRange(0, 100)
        progress.setValue(score if valid_score else 0)
        progress.setTextVisible(valid_score)
        progress.setFormat("%p / 100")
        progress.setFixedHeight(16)
        progress.setStyleSheet(
            f"QProgressBar {{ border: 0; border-radius: 7px; background: {table_bg}; "
            f"color: {primary_text}; text-align: center; font-size: 8pt; }}"
            f"QProgressBar::chunk {{ background: {accent}; border-radius: 7px; }}"
        )
        progress.setMinimumWidth(220)
        progress.setMaximumWidth(300)
        header.addWidget(progress, 1)
        layout.addLayout(header)

        summary = QLabel(str(result.get("risk_summary") or "No assessment summary is available."))
        summary.setWordWrap(True)
        summary.setStyleSheet(f"font-size: 10pt; color: {primary_text}; padding: 5px 2px;")
        layout.addWidget(summary)

        contributions = result.get("risk_contributions")
        if isinstance(contributions, list) and contributions:
            contribution_title = QLabel("RISK FACTOR CONTRIBUTIONS")
            contribution_title.setStyleSheet(f"font-weight: 700; color: {primary_text}; padding-top: 7px;")
            layout.addWidget(contribution_title)
            contribution_table = QTableWidget(len(contributions), 3)
            contribution_table.setHorizontalHeaderLabels(["RISK FACTOR", "WEIGHTED POINTS", "OBSERVED EVIDENCE"])
            contribution_table.setAlternatingRowColors(True)
            contribution_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            contribution_table.setWordWrap(True)
            contribution_table.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
            contribution_table.setSizeAdjustPolicy(QTableWidget.SizeAdjustPolicy.AdjustToContents)
            contribution_table.verticalHeader().setVisible(False)
            contribution_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
            contribution_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            contribution_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
            for row, item in enumerate(contributions[:20]):
                if not isinstance(item, dict):
                    continue
                factor = str(item.get("factor") or "Unspecified factor")[:120]
                points = item.get("points")
                valid_points = isinstance(points, int) and not isinstance(points, bool) and points > 0
                evidence = str(item.get("evidence") or "Evidence details unavailable")[:500]
                contribution_table.setItem(row, 0, QTableWidgetItem(factor))
                contribution_table.setItem(row, 1, QTableWidgetItem(f"+{points}" if valid_points else "Not quantified"))
                contribution_table.setItem(row, 2, QTableWidgetItem(evidence))
            contribution_table.resizeRowsToContents()
            layout.addWidget(contribution_table)
            uncapped = result.get("risk_uncapped_points")
            if isinstance(uncapped, int) and not isinstance(uncapped, bool) and uncapped > 100:
                cap_note = QLabel(
                    f"Weighted evidence totals {uncapped} points before the model's 100-point score cap."
                )
                cap_note.setWordWrap(True)
                cap_note.setStyleSheet("color: #64748b; font-size: 9pt;")
                layout.addWidget(cap_note)
        else:
            no_factors = QLabel(
                "No positive, score-contributing factors were returned. Missing or unavailable checks do not count as clean evidence."
            )
            no_factors.setWordWrap(True)
            no_factors.setStyleSheet(f"color: {secondary_text}; padding: 4px 2px;")
            layout.addWidget(no_factors)

        reasons = result.get("risk_reasons")
        if isinstance(reasons, list) and reasons:
            findings_title = QLabel("ASSESSMENT FINDINGS")
            findings_title.setStyleSheet(f"font-weight: 700; color: {primary_text}; padding-top: 5px;")
            layout.addWidget(findings_title)
            for reason in reasons[:12]:
                finding = QLabel(f"•  {str(reason)}")
                finding.setWordWrap(True)
                finding.setStyleSheet(f"color: {primary_text}; padding: 2px 4px;")
                layout.addWidget(finding)

        limitations = result.get("risk_evidence_notes")
        if isinstance(limitations, list) and limitations:
            note = QLabel("Evidence limitations: " + " ".join(str(item) for item in limitations[:8]))
            note.setWordWrap(True)
            note.setStyleSheet(
                ("color: #f8dca0; background: #392f1b; border: 1px solid #7c6330; " if dark else
                 "color: #7c5b16; background: #fff8e6; border: 1px solid #f2dfad; ") +
                "border-radius: 6px; padding: 8px;"
            )
            layout.addWidget(note)

        disclaimer = result.get("risk_disclaimer")
        if disclaimer:
            note = QLabel(str(disclaimer))
            note.setWordWrap(True)
            note.setStyleSheet(f"color: {secondary_text}; font-size: 9pt; padding: 3px 2px;")
            layout.addWidget(note)
        self.result_layout.addWidget(group)

    def show_result(self, result: dict[str, Any]) -> None:
        self.lookup_button.setEnabled(True)
        result.update(calculate_risk(result, result.get("reputation")))
        quality_level, _quality_accent = ip_quality_band(result.get("risk_score"))
        result["quality_level"] = quality_level
        self._last_lookup_result = dict(result)
        self.lookup_csv_button.setEnabled(True)
        self.lookup_pdf_button.setEnabled(True)
        self.lookup_copy_button.setEnabled(True)
        self._start_lookup_history_save(result)
        while self.result_layout.count():
            item = self.result_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()

        risk_values = {
            "IP address": result.get("ip"),
            "IP version": result.get("version"),
            "IPVerity risk estimate (0 low – 100 high)": result.get("risk_score"),
            "IPVerity risk classification": result.get("quality_level"),
            "Checked at (UTC)": result.get("checked_at"),
        }
        self._add_result_section("IP QUALITY OVERVIEW", risk_values)
        self._add_result_section("GEOLOCATION", {
            "Continent": result.get("continent"),
            "Country": result.get("country"),
            "Country code": result.get("country_code"),
            "Region / State": result.get("region"),
            "Region code": result.get("region_code"),
            "City": result.get("city"),
            "Postal code": result.get("postal"),
            "Capital": result.get("capital"),
            "Timezone": result.get("timezone"),
            "Latitude": result.get("latitude"),
            "Longitude": result.get("longitude"),
            "Calling code": result.get("calling_code"),
        })
        map_url = coordinate_map_url(result.get("latitude"), result.get("longitude"))
        if map_url:
            latitude = float(result["latitude"])
            longitude = float(result["longitude"])
            map_group = QGroupBox("APPROXIMATE IP LOCATION")
            map_layout = QVBoxLayout(map_group)
            location_summary = QLabel(
                " · ".join(str(value) for value in (
                    result.get("city"), result.get("region"), result.get("country")
                ) if value not in (None, ""))
                or f"{latitude:.5f}, {longitude:.5f}"
            )
            location_summary.setStyleSheet("font-weight:700; font-size:11pt;")
            map_layout.addWidget(location_summary)
            map_note = QLabel(
                "Estimated network location — not the device's live GPS location. "
                "The marker shows the returned latitude and longitude."
            )
            map_note.setWordWrap(True)
            map_note.setObjectName("muted")
            map_layout.addWidget(map_note)
            map_preview = _ClickableMapLabel(map_url)
            map_preview.setObjectName("ipLocationMap")
            map_preview.setAlignment(Qt.AlignmentFlag.AlignCenter)
            map_preview.setMinimumHeight(300)
            map_preview.setMaximumHeight(360)
            map_preview.setText("Loading location map…")
            map_preview.setToolTip("Click to open this marked location in Google Maps.")
            map_layout.addWidget(map_preview)
            attribution = QLabel("© OpenStreetMap contributors · Click the map to open the marked coordinates")
            attribution.setObjectName("muted")
            map_layout.addWidget(attribution)
            self.result_layout.addWidget(map_group)
            if getattr(self, "_is_shutting_down", False):
                return
            worker = LocationMapWorker(latitude, longitude, self)
            self._location_map_worker = worker

            def apply_map_image(image: QImage, target=map_preview) -> None:
                try:
                    target.set_map_image(image)
                except RuntimeError:
                    # A newer lookup may already have replaced this result widget.
                    return

            def apply_map_error(_message: str, target=map_preview) -> None:
                try:
                    target.setText(
                        "Map preview unavailable. Click here to open the location map."
                    )
                except RuntimeError:
                    return

            worker.loaded.connect(apply_map_image)
            worker.failed.connect(apply_map_error)
            worker.finished.connect(
                lambda current=worker: (
                    setattr(self, "_location_map_worker", None)
                    if getattr(self, "_location_map_worker", None) is current else None
                )
            )
            worker.finished.connect(worker.deleteLater)
            self._location_map_worker.start()
        self._add_result_section("ISP, COMPANY & ASN", {
            "Internet service provider": result.get("isp"),
            "Company / Organization": result.get("organization"),
            "ASN": result.get("asn"),
            "ASN number": result.get("asn_number"),
            "Network / Domain": result.get("network") or result.get("domain"),
            "IP range / CIDR": result.get("ip_range") or result.get("range"),
            "Hostname": result.get("hostname"),
            "Hosted domains": result.get("hosted_domains"),
            "AS type": result.get("as_type"),
            "Registered network name": result.get("network_name"),
            "Network owner / registrant": result.get("network_owner"),
            "Network handle": result.get("network_handle"),
            "Network allocation type": result.get("network_type"),
            "Registered CIDR": result.get("rdap_cidr"),
            "Registered IP range start": result.get("network_start_address"),
            "Registered IP range end": result.get("network_end_address"),
            "Parent network": result.get("parent_network"),
            "Allocation / registration date": result.get("allocation_date"),
            "Last network record update": result.get("last_network_update"),
            "RDAP record status": result.get("rdap_status"),
            "RDAP registry": result.get("rdap_registry"),
            "Abuse contact": result.get("abuse_contact"),
        })
        # Individual provider payloads stay internal. The user sees only the
        # consolidated IPVerity assessment and evidence-backed observations.
        self._add_result_section("IPVERITY EVIDENCE COVERAGE", {
            "Checks completed": result.get("provider_count"),
            "Evidence consistency": result.get("comparison_status"),
            "Coverage summary": result.get("provider_field_coverage_summary"),
            "Verification": result.get("verification_coverage"),
        })
        proxycheck = result.get("proxycheck") if isinstance(result.get("proxycheck"), dict) else {}
        if proxycheck.get("status") == "available":
            operator = proxycheck.get("operator") if isinstance(proxycheck.get("operator"), dict) else {}
            self._add_result_section("ADDITIONAL NETWORK INTELLIGENCE", {
                "Independent network-risk score (0–100)": proxycheck.get("risk_score"),
                "Detection confidence": proxycheck.get("confidence"),
                "Network allocation": proxycheck.get("network_type"),
                "Network operator": operator.get("name"),
                "Anonymous infrastructure": proxycheck.get("is_anonymous"),
                "Scraper indicator": proxycheck.get("is_scraper"),
                "Compromised infrastructure indicator": proxycheck.get("is_compromised"),
                "Provider warning": proxycheck.get("warning"),
            })
        self._add_result_section("PRIVACY & ANONYMIZATION DETECTION", {
            "VPN detected": result.get("is_vpn"),
            "Proxy detected": result.get("is_proxy"),
            "Proxy type": result.get("proxy_type") or (
                "Residential proxy" if result.get("is_residential_proxy") is True else None
            ),
            "Tor detected": result.get("is_tor"),
            "Relay detected": result.get("is_relay"),
            "Hosting detected": result.get("is_hosting"),
            "Residential proxy detected": result.get("is_residential_proxy"),
            "Anycast": result.get("is_anycast"),
        })
        reputation = result.get("reputation")
        if isinstance(reputation, dict):
            self._add_community_reputation_evidence(reputation)
        self._add_risk_scorecard(result)
        self._add_result_section("IPVERITY FINAL RISK ASSESSMENT", {
            "IPVerity risk score (0 low – 100 high)": result.get("risk_score"),
            "IP quality classification": result.get("quality_level"),
            "Assessment summary": result.get("risk_summary"),
            "Assessment findings": " ".join(result.get("risk_reasons") or []),
            "Evidence limitations": " ".join(result.get("risk_evidence_notes") or []),
            "Assessment method": result.get("risk_method"),
            "Important limitation": result.get("risk_disclaimer"),
        })




    def export_ip_lookup_csv_report(self) -> None:
        if not self._last_lookup_result:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export IP lookup report", "ipverity-ip-report.csv", "CSV files (*.csv)"
        )
        if not path:
            return
        if not path.casefold().endswith(".csv"):
            path += ".csv"
        self._start_report_export(
            "lookup_csv", dict(self._last_lookup_result), path,
            "IP lookup CSV report exported · {path}",
        )

    def export_ip_lookup_pdf_report(self) -> None:
        if not self._last_lookup_result:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export IP lookup report", "ipverity-ip-report.pdf", "PDF files (*.pdf)"
        )
        if not path:
            return
        if not path.casefold().endswith(".pdf"):
            path += ".pdf"
        self._start_report_export(
            "lookup_pdf", dict(self._last_lookup_result), path,
            "IP lookup PDF report exported · {path}",
        )

    def show_error(self, message: str) -> None:
        self.status.setText(f"Lookup failed: {message}")
        self.lookup_button.setEnabled(True)
        self.lookup_copy_button.setEnabled(bool(getattr(self, "_last_lookup_result", None)))

    def _copy_latest_lookup_summary(self) -> None:
        """Copy the consolidated user-facing assessment without raw provider payloads."""
        result = getattr(self, "_last_lookup_result", None)
        if not isinstance(result, dict) or not result:
            return
        fields = (
            ("ip", "IP address"),
            ("version", "IP version"),
            ("checked_at", "Checked at (UTC)"),
            ("risk_score", "IPVerity risk score"),
            ("quality_level", "Risk classification"),
            ("risk_summary", "Assessment summary"),
            ("risk_method", "Assessment method"),
            ("risk_disclaimer", "Assessment limitation"),
            ("continent", "Continent"),
            ("country", "Country"),
            ("country_code", "Country code"),
            ("region", "Region / State"),
            ("region_code", "Region code"),
            ("city", "City"),
            ("postal", "Postal code"),
            ("capital", "Capital"),
            ("timezone", "Timezone"),
            ("latitude", "Latitude"),
            ("longitude", "Longitude"),
            ("isp", "Internet service provider"),
            ("organization", "Company / Organization"),
            ("asn", "ASN"),
            ("asn_number", "ASN number"),
            ("network", "Network"),
            ("domain", "Domain"),
            ("ip_range", "IP range"),
            ("hostname", "Hostname"),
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
            ("abuse_contact", "Abuse contact"),
            ("provider_count", "Checks completed"),
            ("comparison_status", "Evidence consistency"),
            ("provider_field_coverage_summary", "Coverage summary"),
            ("verification_coverage", "Verification coverage"),
            ("is_proxy", "Proxy detected"),
            ("proxy_type", "Proxy type"),
            ("is_vpn", "VPN detected"),
            ("is_tor", "Tor detected"),
            ("is_hosting", "Hosting detected"),
            ("is_residential_proxy", "Residential proxy detected"),
        )
        lines = ["IPVerity — IP Intelligence & Quality Analysis"]
        for key, label in fields:
            value = result.get(key)
            if value is None or value == "":
                continue
            if isinstance(value, bool):
                value = "Detected" if value else "Not detected"
            elif isinstance(value, (list, tuple)):
                value = ", ".join(str(item) for item in value if item not in (None, ""))
            lines.append(f"{label}: {value}")
        for key, label in (
            ("risk_reasons", "Assessment findings"),
            ("risk_evidence_notes", "Evidence limitations"),
        ):
            values = result.get(key)
            if isinstance(values, (list, tuple)) and values:
                lines.append(f"{label}: " + " | ".join(str(item) for item in values))
        reputation = result.get("reputation")
        if isinstance(reputation, dict):
            for key, label in (
                ("status", "Reputation status"),
                ("evidence_count", "Reputation evidence count"),
                ("abuse_confidence_score", "Abuse confidence score"),
            ):
                value = reputation.get(key)
                if value not in (None, ""):
                    lines.append(f"{label}: {value}")
        QApplication.clipboard().setText("\n".join(lines))
        self.statusBar().showMessage("Consolidated IP lookup summary copied to clipboard.", 5000)


    def _reset_lookup_history_page(self, *_args: Any) -> None:
        self.lookup_history_page = 0
        self.refresh_history()

    def _toggle_history_date_filter(self, enabled: bool) -> None:
        self.lookup_history_page = 0
        self.lookup_history_start_date.setEnabled(enabled)
        self.lookup_history_end_date.setEnabled(enabled)
        self.refresh_history()

    def _filtered_lookup_history(self) -> tuple[list[dict[str, Any]], bool]:
        page_size = self.lookup_history_page_size
        query = self.lookup_history_search.text() if hasattr(self, "lookup_history_search") else ""
        start_date = end_date = None
        invalid_date_range = False
        if hasattr(self, "lookup_history_date_filter") and self.lookup_history_date_filter.isChecked():
            start_date = self.lookup_history_start_date.date().toString("yyyy-MM-dd")
            end_date = self.lookup_history_end_date.date().toString("yyyy-MM-dd")
            invalid_date_range = start_date > end_date
        if invalid_date_range:
            self._lookup_history_has_next = False
            self._lookup_history_total = 0
            return [], True
        rows, total = search_lookup_history(
            query=query, start_date=start_date, end_date=end_date,
            limit=page_size + 1, offset=self.lookup_history_page * page_size,
        )
        self._lookup_history_has_next = len(rows) > page_size
        self._lookup_history_total = total
        return rows[:page_size], False

    def refresh_history(self) -> None:
        """Load history in a worker; keep all widget access on the UI thread."""
        if getattr(self, "_is_shutting_down", False):
            return
        lookup_query = self.lookup_history_search.text().strip()
        lookup_start = lookup_end = None
        if self.lookup_history_date_filter.isChecked():
            lookup_start = self.lookup_history_start_date.date().toString("yyyy-MM-dd")
            lookup_end = self.lookup_history_end_date.date().toString("yyyy-MM-dd")
        proxy_query = self.proxy_history_search.text().strip()
        proxy_start = proxy_end = None
        if self.proxy_history_date_filter.isChecked():
            proxy_start = self.proxy_history_start_date.date().toString("yyyy-MM-dd")
            proxy_end = self.proxy_history_end_date.date().toString("yyyy-MM-dd")

        self._history_refresh_generation += 1
        request = {
            "generation": self._history_refresh_generation,
            "lookup_query": lookup_query,
            "lookup_start_date": lookup_start,
            "lookup_end_date": lookup_end,
            "lookup_offset": self.lookup_history_page * self.lookup_history_page_size,
            "lookup_page_size": self.lookup_history_page_size,
            "proxy_query": proxy_query,
            "proxy_start_date": proxy_start,
            "proxy_end_date": proxy_end,
            "proxy_offset": self.proxy_history_page * self.proxy_history_page_size,
            "proxy_page_size": self.proxy_history_page_size,
        }
        worker = self._history_refresh_worker
        if worker is not None and worker.isRunning():
            self._history_refresh_request = request
            self._history_refresh_pending = True
            return
        self._start_history_refresh_worker(request)

    def _start_history_refresh_worker(self, request: dict[str, Any]) -> None:
        if getattr(self, "_is_shutting_down", False):
            return
        worker = _HistoryRefreshWorker(
            request["generation"],
            request["lookup_query"],
            request["lookup_start_date"],
            request["lookup_end_date"],
            request["lookup_offset"],
            request["lookup_page_size"],
            request["proxy_query"],
            request["proxy_start_date"],
            request["proxy_end_date"],
            request["proxy_offset"],
            request["proxy_page_size"],
            self,
        )
        self._history_refresh_worker = worker
        worker.succeeded.connect(self._apply_history_refresh)
        worker.failed.connect(self._history_refresh_failed)
        worker.finished.connect(lambda current=worker: self._finish_history_refresh(current))
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def _finish_history_refresh(self, worker: _HistoryRefreshWorker) -> None:
        if self._history_refresh_worker is worker:
            self._history_refresh_worker = None
        if self._history_refresh_pending and not getattr(self, "_is_shutting_down", False):
            request = self._history_refresh_request
            self._history_refresh_request = None
            self._history_refresh_pending = False
            if request is not None:
                self._start_history_refresh_worker(request)

    def _history_refresh_failed(self, message: str) -> None:
        self.history_label.setText("History unavailable: " + str(message)[:220])

    def _start_history_table_render(self, tasks: list[tuple[QTableWidget, list[list[Any]]]]) -> None:
        """Render history tables in bounded UI batches so large trend sets yield to navigation."""
        previous_timer = getattr(self, "_history_render_timer", None)
        if previous_timer is not None:
            previous_timer.stop()
        for table in getattr(self, "_history_render_tables", []):
            try:
                table.setUpdatesEnabled(True)
                table.setSortingEnabled(True)
            except RuntimeError:
                pass
        self._history_render_tables = [table for table, _rows in tasks]
        self._history_render_queue = [
            {"table": table, "rows": rows, "index": 0}
            for table, rows in tasks
        ]
        self._history_render_task_index = 0
        for table, rows in tasks:
            table.setSortingEnabled(False)
            table.setUpdatesEnabled(False)
            table.setRowCount(len(rows))
        timer = previous_timer or QTimer(self)
        if previous_timer is None:
            timer.setInterval(0)
            timer.timeout.connect(self._render_history_table_chunk)
            self._history_render_timer = timer
        if self._history_render_queue:
            timer.start()
        else:
            for table in self._history_render_tables:
                table.setUpdatesEnabled(True)
                table.setSortingEnabled(True)
            self._history_render_tables = []

    def _render_history_table_chunk(self) -> None:
        """Populate at most 50 history rows per event-loop turn."""
        queue = getattr(self, "_history_render_queue", [])
        task_index = int(getattr(self, "_history_render_task_index", 0))
        remaining = 50
        while task_index < len(queue) and remaining > 0:
            task = queue[task_index]
            rows = task["rows"]
            start = task["index"]
            stop = min(start + remaining, len(rows))
            table = task["table"]
            for row_index in range(start, stop):
                for column, value in enumerate(rows[row_index]):
                    table.setItem(
                        row_index, column,
                        QTableWidgetItem(str(value) if value is not None else "—"),
                    )
            rendered = stop - start
            task["index"] = stop
            remaining -= rendered
            if stop >= len(rows):
                table.setUpdatesEnabled(True)
                table.setSortingEnabled(True)
                task_index += 1
        self._history_render_task_index = task_index
        if task_index >= len(queue):
            timer = getattr(self, "_history_render_timer", None)
            if timer is not None:
                timer.stop()
            self._history_render_queue = []
            self._history_render_tables = []

    def _apply_history_refresh(self, payload: object) -> None:
        if not isinstance(payload, dict):
            self._history_refresh_failed("History worker returned an invalid result.")
            return
        if payload.get("generation") != self._history_refresh_generation:
            return
        try:
            lookup_rows = payload["lookup_rows"]
            proxy_rows = payload["proxy_rows"]
            trends = payload["trends"]
            self._lookup_history_has_next = bool(payload["lookup_has_next"])
            self._lookup_history_total = int(payload["lookup_total"])

            lookup_table = self.lookup_history_table
            self.lookup_history_page_label.setText(f"Page {self.lookup_history_page + 1}")
            self.lookup_history_previous.setEnabled(self.lookup_history_page > 0)
            self.lookup_history_next.setEnabled(bool(payload["lookup_has_next"]))
            if payload["lookup_invalid"]:
                self.history_label.setText("Invalid date range: start date must be on or before end date.")
            else:
                total = int(payload["lookup_total"])
                self.history_label.setText(
                    f"Showing {len(lookup_rows)} of {total} matching lookup records."
                    if lookup_rows else "No matching lookup records."
                )
            lookup_render_rows = []
            for result in lookup_rows:
                reputation = result.get("reputation") or {}
                reputation_status = str(reputation.get("status") or "not checked").replace("_", " ").title()
                reputation_score = reputation.get("abuse_confidence_score")
                reputation_text = (
                    f"{reputation_status} · {reputation_score}%"
                    if reputation_score is not None else reputation_status
                )
                risk_score = result.get("risk_score")
                risk_level = result.get("risk_level")
                risk_text = (
                    f"{risk_score} · {str(risk_level).title()}"
                    if result.get("risk_assessment_status") != "unrated"
                    and isinstance(risk_score, int) and not isinstance(risk_score, bool)
                    and risk_level else "Not scored"
                )
                lookup_render_rows.append([
                    result.get("checked_at"), result.get("ip"), result.get("source"),
                    result.get("isp") or result.get("organization"), risk_text, reputation_text,
                    result.get("history_id"),
                ])

            trend_table = self.lookup_risk_trend_table
            self.lookup_risk_trend_label.setText(
                f"Comparing earliest and latest valid scores for {len(trends)} IP address(es) in the current history filter."
                if trends else
                "No comparable IP history yet. Run another lookup for an IP with a previous saved score to see its trend. Unavailable scores are excluded."
            )
            trend_render_rows = [[
                trend["ip"], trend["samples"], trend["first_score"],
                trend["latest_score"], f'{trend["change"]:+d} points',
                trend["direction"], trend["latest_level"], trend["latest_checked"],
            ] for trend in trends]

            proxy_table = self.proxy_history_table
            proxy_total = int(payload["proxy_total"])
            self.proxy_history_page_label.setText(
                f"Page {self.proxy_history_page + 1} · {proxy_total:,} matches"
            )
            self.proxy_history_previous.setEnabled(self.proxy_history_page > 0)
            self.proxy_history_next.setEnabled(
                (self.proxy_history_page + 1) * self.proxy_history_page_size < proxy_total
            )
            proxy_render_rows = [[
                result.get("history_checked_at"), result.get("proxy"), result.get("status"),
                result.get("exit_ip"), result.get("country"),
                result.get("isp") or result.get("organization"), result.get("risk_score"),
            ] for result in proxy_rows]
            if payload["proxy_invalid"]:
                self.proxy_history_page_label.setText("Invalid date range: start date must be on or before end date.")

            self._start_history_table_render([
                (lookup_table, lookup_render_rows),
                (trend_table, trend_render_rows),
                (proxy_table, proxy_render_rows),
            ])
        except Exception as exc:
            for table_name in ("lookup_history_table", "lookup_risk_trend_table", "proxy_history_table"):
                table = getattr(self, table_name, None)
                if table is not None:
                    try:
                        table.setUpdatesEnabled(True)
                        table.setSortingEnabled(True)
                    except RuntimeError:
                        pass
            self._history_refresh_failed(str(exc))

    def previous_lookup_history_page(self) -> None:
        if self.lookup_history_page > 0:
            self.lookup_history_page -= 1
            self.refresh_history()

    def next_lookup_history_page(self) -> None:
        if getattr(self, "_lookup_history_has_next", False):
            self.lookup_history_page += 1
            self.refresh_history()

    def delete_selected_lookup_history(self) -> None:
        table = self.lookup_history_table
        row = table.currentRow()
        if row < 0:
            QMessageBox.information(self, "Select a record", "Select one lookup history row to delete.")
            return
        id_item = table.item(row, 6)
        if id_item is None:
            QMessageBox.warning(self, "Record unavailable", "The selected history record ID is unavailable. Refresh and try again.")
            return
        try:
            history_id = int(id_item.text())
        except (TypeError, ValueError):
            QMessageBox.warning(self, "Record unavailable", "The selected history record ID is invalid. Refresh and try again.")
            return
        answer = QMessageBox.question(
            self, "Delete lookup record",
            "Permanently delete only this selected IP lookup record?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.lookup_history_delete_button = getattr(self, "lookup_history_delete_button", None)
        if self.lookup_history_delete_button is not None:
            self.lookup_history_delete_button.setEnabled(False)
        self._start_thread(
            _DeleteLookupHistoryWorker(history_id, self),
            self._lookup_history_delete_succeeded,
            self._lookup_history_delete_failed,
        )

    def _lookup_history_delete_succeeded(self, history_id: int) -> None:
        if getattr(self, "lookup_history_delete_button", None) is not None:
            self.lookup_history_delete_button.setEnabled(True)
        self.history_label.setText(f"Deleted lookup history record #{history_id}.")
        self.refresh_history()

    def _lookup_history_delete_failed(self, message: str) -> None:
        if getattr(self, "lookup_history_delete_button", None) is not None:
            self.lookup_history_delete_button.setEnabled(True)
        QMessageBox.warning(self, "History record not deleted", str(message))
        self.refresh_history()

    def _reset_proxy_history_page(self, *_args: Any) -> None:
        self.proxy_history_page = 0
        self.refresh_history()

    def _toggle_proxy_history_date_filter(self, enabled: bool) -> None:
        self.proxy_history_start_date.setEnabled(enabled)
        self.proxy_history_end_date.setEnabled(enabled)
        self._reset_proxy_history_page()

    def previous_proxy_history_page(self) -> None:
        if self.proxy_history_page > 0:
            self.proxy_history_page -= 1
            self.refresh_history()

    def next_proxy_history_page(self) -> None:
        self.proxy_history_page += 1
        self.refresh_history()

    def export_lookup_history_csv(self) -> None:
        query = self.lookup_history_search.text().strip()
        start_date = end_date = None
        if self.lookup_history_date_filter.isChecked():
            start_date = self.lookup_history_start_date.date().toString("yyyy-MM-dd")
            end_date = self.lookup_history_end_date.date().toString("yyyy-MM-dd")
            if start_date > end_date:
                QMessageBox.warning(self, "Invalid date range", "Choose a start date on or before the end date.")
                return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export lookup history", "ipverity-lookup-history.csv", "CSV files (*.csv)"
        )
        if not path:
            return
        if not path.casefold().endswith(".csv"):
            path += ".csv"
        self._start_history_export("lookup", query, start_date, end_date, path)

    def export_lookup_history_pdf(self) -> None:
        query = self.lookup_history_search.text().strip()
        start_date = end_date = None
        if self.lookup_history_date_filter.isChecked():
            start_date = self.lookup_history_start_date.date().toString("yyyy-MM-dd")
            end_date = self.lookup_history_end_date.date().toString("yyyy-MM-dd")
            if start_date > end_date:
                QMessageBox.warning(self, "Invalid date range", "Choose a start date on or before the end date.")
                return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export detailed lookup report", "ipverity-lookup-report.pdf", "PDF files (*.pdf)"
        )
        if not path:
            return
        if not path.casefold().endswith(".pdf"):
            path += ".pdf"
        self._start_history_export("lookup_pdf", query, start_date, end_date, path)

    def export_proxy_history_csv(self) -> None:
        query = self.proxy_history_search.text().strip()
        start_date = end_date = None
        if self.proxy_history_date_filter.isChecked():
            start_date = self.proxy_history_start_date.date().toString("yyyy-MM-dd")
            end_date = self.proxy_history_end_date.date().toString("yyyy-MM-dd")
            if start_date > end_date:
                QMessageBox.warning(
                    self, "Invalid date range",
                    "Choose a start date on or before the end date.",
                )
                return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export proxy history", "ipverity-proxy-history.csv", "CSV files (*.csv)"
        )
        if not path:
            return
        if not path.casefold().endswith(".csv"):
            path += ".csv"
        self._start_history_export("proxy", query, start_date, end_date, path)

    def _start_history_export(
        self, export_kind: str, query: str, start_date: str | None,
        end_date: str | None, path: str,
    ) -> None:
        if getattr(self, "_is_shutting_down", False):
            return
        current = getattr(self, "_history_export_worker", None)
        if current is not None and current.isRunning():
            self.history_label.setText("A history export is already running. Please wait.")
            return
        worker = _HistoryExportWorker(
            export_kind, query, start_date, end_date, path, self,
        )
        self._history_export_worker = worker
        worker.succeeded.connect(self._history_export_succeeded)
        worker.empty.connect(self._history_export_empty)
        worker.failed.connect(self._history_export_failed)
        worker.finished.connect(lambda current=worker: self._finish_history_export(current))
        worker.finished.connect(worker.deleteLater)
        self.history_label.setText("Preparing history export in the background…")
        worker.start()

    def _finish_history_export(self, worker: _HistoryExportWorker) -> None:
        if getattr(self, "_history_export_worker", None) is worker:
            self._history_export_worker = None

    def _history_export_succeeded(self, export_kind: str, count: int) -> None:
        label = "lookup" if export_kind in {"lookup", "lookup_pdf"} else "proxy"
        format_label = "PDF report" if export_kind == "lookup_pdf" else "CSV"
        self.history_label.setText(
            f"Exported {count:,} matching credential-safe {label} history records to {format_label}."
        )

    def _history_export_empty(self, export_kind: str) -> None:
        message = (
            "There are no matching IP lookups to export."
            if export_kind in {"lookup", "lookup_pdf"}
            else "There are no matching proxy checks to export."
        )
        QMessageBox.information(self, "No history", message)
        self.history_label.setText(message)

    def _history_export_failed(self, export_kind: str, message: str) -> None:
        title = "History export failed" if export_kind in {"lookup", "lookup_pdf"} else "Proxy history export failed"
        QMessageBox.critical(self, title, str(message))
        self.history_label.setText(title + ": " + str(message)[:180])

    def add_authenticated_proxy(self) -> None:
        host = self.auth_proxy_host.text().strip()
        username = self.auth_proxy_username.text()
        password = self.auth_proxy_password.text()
        if not host or not username or not password:
            QMessageBox.warning(
                self, "Missing proxy details",
                "Host, username and password are required. Port and protocol are selected above.",
            )
            return
        from urllib.parse import quote
        scheme = self.auth_proxy_protocol.currentText().lower()
        host_value = f"[{host}]" if ":" in host and not host.startswith("[") else host
        entry = (
            f"{scheme}://{quote(username, safe='')}:{quote(password, safe='')}"
            f"@{host_value}:{self.auth_proxy_port.value()}"
        )
        existing = self.auth_proxy_input.toPlainText().rstrip()
        self.auth_proxy_input.setPlainText((existing + "\n" if existing else "") + entry)
        self.auth_proxy_password.clear()
        self.auth_proxy_status.setText(
            "Authenticated endpoint added to this workspace. It was not added to Bulk Proxy Checker."
        )

    def _update_proxy_input_summary(self, *_args: Any) -> None:
        """Refresh the visible count without starting proxy checks or network work."""
        raw = self.proxy_input.toPlainText()
        count = count_proxy_batch_entries(raw)
        self.proxy_input_summary.setText(
            f"{count:,} non-empty entries detected · hard maximum 5,000; "
            "plan and service limits are checked before starting."
        )

    def start_proxy_check(self, resume: bool = False) -> None:
        if not resume:
            self._proxy_duplicate_count = 0
        resume_endpoints = list(getattr(self, "_proxy_pending_endpoints", [])) if resume else None
        raw = self.proxy_input.toPlainText()
        entry_count = len(resume_endpoints or []) if resume else count_proxy_batch_entries(raw)
        if not resume:
            self._proxy_source_lines = raw.splitlines()
        if resume and not resume_endpoints:
            self.proxy_status.setText("There are no pending proxies to resume.")
            self.proxy_resume_button.setEnabled(False)
            return
        if not resume and not raw.strip():
            self.proxy_status.setText("Paste at least one proxy entry first.")
            return
        if not resume:
            configured_provider_keys = []
            for getter in (
                get_abuseipdb_key, get_ipqualityscore_key, get_ffraud_key,
                get_proxycheck_key, get_private_device_token,
            ):
                try:
                    configured_provider_keys.append(getter())
                except CredentialStoreError:
                    continue
            has_intelligence_key = has_supported_api_key(*configured_provider_keys)
            batch_limit = proxy_batch_limit(has_api_key=has_intelligence_key)
            if entry_count > batch_limit:
                plan_name = "configured-key" if has_intelligence_key else "Free Plan (no API key)"
                message = (
                    f"{plan_name} limit: maximum {batch_limit:,} proxy entries per batch. "
                    "Complete this batch, then start another batch to continue."
                )
                self.proxy_status.setText(message)
                QMessageBox.information(self, "Bulk batch limit", message)
                return
        if resume:
            self._proxy_resume_base_results = [dict(item) for item in self._proxy_results]
            self._proxy_resume_inflight_endpoints = list(resume_endpoints or [])
            self._proxy_pending_endpoints = []
        else:
            self._proxy_results = []
            self._proxy_resume_base_results = []
            self._proxy_resume_inflight_endpoints = []
            self._proxy_pending_endpoints = []
            self.proxy_table.setRowCount(0)
            # Keep the chosen filters active while new results stream in.
            self.refresh_proxy_failure_filter_options()
        self.proxy_start_button.setEnabled(False)
        self.proxy_cancel_button.setEnabled(True)
        self.proxy_export_button.setEnabled(False)
        self.proxy_working_export_button.setEnabled(False)
        self.proxy_copy_working_button.setEnabled(False)
        self.proxy_adspower_export_button.setEnabled(False)
        self.proxy_quality_export_button.setEnabled(False)
        self.proxy_quality_pdf_button.setEnabled(False)
        self.proxy_failed_export_button.setEnabled(False)
        self.proxy_failure_summary_button.setEnabled(False)
        self.proxy_pdf_button.setEnabled(False)
        self.proxy_progress.setValue(0)
        self.proxy_progress.setFormat("Starting…")
        self.proxy_resume_button.setEnabled(False)
        self.proxy_status.setText(
            f"Resuming {len(resume_endpoints):,} pending proxies…" if resume
            else f"Auto-optimizing and checking up to {entry_count:,} authorized proxy entries…"
        )
        # Start the elapsed-time clock for live throughput and ETA reporting.
        self._proxy_run_started_at = time.perf_counter()
        # Tune concurrency and bounded timeouts from the batch size automatically.
        auto_settings = recommend_proxy_settings(entry_count)
        self.proxy_concurrency.setValue(auto_settings["concurrency"])
        self.proxy_timeout.setValue(auto_settings["timeout"])
        self.proxy_connect_timeout.setValue(auto_settings["connect_timeout"])
        self.proxy_retry_attempts.setValue(auto_settings["retry_attempts"])
        concurrency = auto_settings["concurrency"]
        try:
            ipqs_api_key = get_ipqualityscore_key() if self.proxy_enrich_exit_ips.isChecked() else None
        except CredentialStoreError:
            ipqs_api_key = None
        try:
            ffraud_api_key = get_ffraud_key() if self.proxy_enrich_exit_ips.isChecked() else None
        except CredentialStoreError:
            ffraud_api_key = None
        try:
            proxycheck_api_key = get_proxycheck_key() if self.proxy_enrich_exit_ips.isChecked() else None
        except CredentialStoreError:
            proxycheck_api_key = None
        try:
            private_device_token = get_private_device_token() if self.proxy_enrich_exit_ips.isChecked() else None
        except CredentialStoreError:
            private_device_token = None
        worker = ProxyBatchWorker(
            raw, concurrency,
            endpoints_override=resume_endpoints,
            timeout=self.proxy_timeout.value(),
            connect_timeout=self.proxy_connect_timeout.value(),
            enrich_exit_ips=self.proxy_enrich_exit_ips.isChecked(),
            retry_attempts=self.proxy_retry_attempts.value(),
            ipqs_api_key=ipqs_api_key,
            ffraud_api_key=ffraud_api_key,
            proxycheck_api_key=proxycheck_api_key,
            private_device_token=private_device_token,
            default_scheme="http",
        )
        worker.progress.connect(self.update_proxy_progress)
        worker.results_batch_ready.connect(self.show_proxy_live_results)
        worker.duplicate_count_ready.connect(self.update_proxy_duplicate_count)
        worker.stage.connect(self.update_proxy_stage)
        worker.connectivity_ready.connect(self.show_proxy_connectivity_results)
        worker.cancelled_with_results.connect(self.show_proxy_cancelled_with_results)
        self._start_thread(worker, self.show_proxy_results, self.show_proxy_error)

    def apply_proxy_speed_preset(self, preset: str) -> None:
        """Apply transparent speed/reliability trade-offs for bulk proxy checks."""
        settings = {
            # Use a longer response window and bounded retries so slower
            # residential/mobile gateways are not prematurely discarded.
            "Quick": {"concurrency": 150, "timeout": 8.0, "connect_timeout": 4.0, "retry_attempts": 1},
            "Balanced": {"concurrency": 75, "timeout": 12.0, "connect_timeout": 6.0, "retry_attempts": 1},
            "Thorough": {"concurrency": 40, "timeout": 20.0, "connect_timeout": 10.0, "retry_attempts": 2},
        }
        selected = settings.get(preset)
        if selected is None:
            return
        self.proxy_concurrency.setValue(selected["concurrency"])
        self.proxy_timeout.setValue(selected["timeout"])
        self.proxy_connect_timeout.setValue(selected["connect_timeout"])
        self.proxy_retry_attempts.setValue(selected["retry_attempts"])

    def resume_proxy_check(self) -> None:
        """Retry only endpoints that were still pending when the last run stopped."""
        self.start_proxy_check(resume=True)

    def update_proxy_duplicate_count(self, count: int) -> None:
        self._proxy_duplicate_count = max(0, int(count))

    def update_proxy_stage(self, message: str) -> None:
        self.proxy_status.setText(message)

    def _proxy_result_matches_current_filters(self, result: dict[str, Any]) -> bool:
        """Check one live result without scanning or rebuilding the existing table."""
        query = self.proxy_search.text().strip().casefold()
        status_filter = self.proxy_status_filter.currentText().casefold()
        protocol_filter = self.proxy_protocol_filter.currentText().casefold()
        failure_filter = self.proxy_failure_filter.currentData()
        ip_version_filter = self.proxy_ip_version_filter.currentText()
        country_filter = self.proxy_country_filter.currentText()
        proxy_type_filter = self.proxy_type_filter.currentText()
        format_filter = self.proxy_format_filter.currentText()
        if status_filter != "all statuses" and str(result.get("status", "")).casefold() != status_filter:
            return False
        if failure_filter:
            category = normalize_proxy_failure_reason(
                result.get("failure_category") or result.get("error_code")
            )
            if category != failure_filter:
                return False
        if protocol_filter not in ("any protocol", "all protocols") and str(result.get("protocol", "")).casefold() != protocol_filter:
            return False
        proxy_value = str(result.get("proxy") or "")
        proxy_ip_version = result.get("proxy_ip_version") or proxy_ip_version_from_display(proxy_value)
        if not proxy_ip_version_matches_filter(proxy_ip_version, ip_version_filter):
            return False
        if country_filter != "Any country" and str(result.get("country") or "Unknown") != country_filter:
            return False
        if proxy_type_filter != "Any proxy type":
            actual_type = str(result.get("proxy_type") or "Unverified")
            if actual_type.casefold() != proxy_type_filter.casefold():
                return False
        if format_filter != "Any format" and result.get("input_format", "Unknown") != format_filter:
            return False
        risk = None if result.get("risk_assessment_status") == "unrated" else result.get("risk_score")
        if not proxy_risk_matches_filter(risk, self.proxy_risk_filter.value()):
            return False
        try:
            if int(result.get("quality_score", 0) or 0) < self.proxy_min_quality_filter.value():
                return False
        except (TypeError, ValueError):
            if self.proxy_min_quality_filter.value() > 0:
                return False
        max_latency = self.proxy_max_latency_filter.value()
        if max_latency > 0:
            try:
                if float(result.get("latency_ms")) > max_latency:
                    return False
            except (TypeError, ValueError):
                return False
        searchable = " ".join(str(result.get(key, "")) for key in (
            "proxy", "exit_ip", "proxy_type", "country", "region", "city", "isp", "organization", "asn"
        )).casefold()
        return not query or query in searchable

    def _append_proxy_table_rows(self, results: list[dict[str, Any]]) -> None:
        """Append a batch of matching results with one table resize."""
        matching = [
            result for result in results
            if self._proxy_result_matches_current_filters(result)
        ]
        if not matching:
            return
        table = self.proxy_table
        first_row = table.rowCount()
        # Resize once per batch rather than once per proxy. For 5,000 results
        # this removes thousands of repeated QTableWidget row-count updates.
        table.setRowCount(first_row + len(matching))
        for offset, result in enumerate(matching):
            row = first_row + offset
            values = [
                result.get("proxy"), result.get("protocol"), result.get("status"),
                result.get("exit_ip"), result.get("proxy_type") or "Enriching…",
                result.get("country"), result.get("isp") or result.get("organization"),
                result.get("latency_ms"),
                (f'{result.get("risk_score")}/100' if result.get("risk_assessment_status") != "unrated" and isinstance(result.get("risk_score"), int) else "Not scored"),
                f'{result.get("quality_label", "—")} ({result.get("quality_score", "—")})',
                result.get("quality_rank", "—"), result.get("error_code"),
                str(result.get("failure_category") or "—").replace("_", " ").title(),
                " | ".join([
                    ("Threat feeds: " + str(result.get("public_feed_matches")))
                    if result.get("public_feed_matches") not in (None, "") else "",
                    *[
                        str(hit.get("category")) + ": " + str(hit.get("source")) + " [" + str(hit.get("matched_network")) + "]"
                        for hit in (result.get("vpn_proxy_evidence") or []) if isinstance(hit, dict)
                    ],
                ]).strip(" |") or "No public-list match",
            ]
            for column, value in enumerate(values):
                cell = QTableWidgetItem(str(value) if value is not None else "—")
                if column == 11:
                    attempts = result.get("endpoint_attempts") or []
                    attempted = ", ".join(
                        f'{entry.get("endpoint", "endpoint")}: {entry.get("error_code") or entry.get("status") or "unknown"}'
                        for entry in attempts
                    )
                    details = result.get("recommendation") or ""
                    if attempted:
                        details = f"{details}\nEndpoint attempts: {attempted}".strip()
                    cell.setToolTip(details)
                elif column == 12:
                    cell.setToolTip(result.get("recommendation") or "")
                elif column == 13:
                    cell.setToolTip(
                        "Matched public threat-intelligence and VPN/proxy range evidence. "
                        "The consolidated risk estimate already includes validated reputation signals."
                    )
                table.setItem(row, column, cell)
        table.setToolTip(f"Showing {table.rowCount()} live matching results")

    def _append_proxy_table_row(self, result: dict[str, Any]) -> None:
        """Compatibility wrapper for appending one live result."""
        self._append_proxy_table_rows([result])

    def show_proxy_live_results(self, results: list[dict[str, Any]], completed: int, total: int) -> None:
        """Queue a batch of live outcomes from the worker using fewer Qt signals."""
        if not results:
            return
        self._proxy_results.extend(results)
        # Populate newly observed failure categories during the live run, without
        # rescanning all prior results on every incoming batch.
        known_categories = {
            self.proxy_failure_filter.itemData(index)
            for index in range(1, self.proxy_failure_filter.count())
        }
        has_new_category = any(
            (category := normalize_proxy_failure_reason(
                item.get("failure_category") or item.get("error_code")
            )) and category not in known_categories
            for item in results
        )
        if has_new_category:
            self.refresh_proxy_failure_filter_options()
        self._proxy_live_pending.extend(results)
        if len(self._proxy_live_pending) >= 100:
            self.flush_proxy_live_results()
        elif not self._proxy_live_timer.isActive():
            self._proxy_live_timer.start()

    def flush_proxy_live_results(self) -> None:
        """Append queued live results with painting suspended for the batch."""
        if not self._proxy_live_pending:
            return
        pending, self._proxy_live_pending = self._proxy_live_pending, []
        table = self.proxy_table
        table.setUpdatesEnabled(False)
        try:
            self._append_proxy_table_rows(pending)
        finally:
            table.setUpdatesEnabled(True)
            table.viewport().update()
        table.setToolTip(f"Showing {table.rowCount()} live matching results")

    def update_proxy_progress(self, completed: int, total: int) -> None:
        percent = round((completed / total) * 100) if total else 100
        started_at = getattr(self, "_proxy_run_started_at", None)
        elapsed = max(0.0, time.perf_counter() - started_at) if started_at is not None else 0.0
        rate = completed / elapsed if completed > 0 and elapsed > 0 else 0.0
        if rate > 0 and completed < total:
            remaining_seconds = max(0, round((total - completed) / rate))
            if remaining_seconds >= 3600:
                eta = f"{remaining_seconds // 3600}h {(remaining_seconds % 3600) // 60}m"
            elif remaining_seconds >= 60:
                eta = f"{remaining_seconds // 60}m {remaining_seconds % 60}s"
            else:
                eta = f"{remaining_seconds}s"
            detail = f"{rate:.1f} proxies/s · ETA {eta}"
        elif rate > 0:
            detail = f"{rate:.1f} proxies/s · complete"
        else:
            detail = "Calculating speed…"
        self.proxy_progress.setValue(percent)
        self.proxy_progress.setFormat(f"{completed:,} / {total:,} checked ({percent}%) · {detail}")
        self.proxy_status.setText(
            f"Checking authorized proxies… {completed:,} of {total:,} complete · {detail}"
        )

    def show_proxy_connectivity_results(
        self, results: list[dict[str, Any]], parse_errors: list[tuple[int, str]],
    ) -> None:
        """Render connectivity outcomes while exit-IP enrichment continues."""
        if getattr(self, "_proxy_resume_base_results", None):
            # Keep the base snapshot until enrichment completes or cancellation
            # is handled, so a cancel during enrichment cannot drop prior results.
            self._proxy_results = [*self._proxy_resume_base_results, *results]
        else:
            self._proxy_results = results
        working = sum(item.get("status") == "working" for item in results)
        self.apply_proxy_filters()
        has_results = bool(self._proxy_results)
        has_working = any(item.get("status") == "working" for item in self._proxy_results)
        has_quality = bool(quality_proxy_results(self._proxy_results, 75))
        has_failed = bool(failed_proxy_results(self._proxy_results))
        has_failure_summary = bool(summarize_proxy_failures(self._proxy_results))
        self.proxy_export_button.setEnabled(has_results)
        self.proxy_working_export_button.setEnabled(has_working)
        self.proxy_copy_working_button.setEnabled(has_working)
        self.proxy_adspower_export_button.setEnabled(has_working)
        self.proxy_quality_export_button.setEnabled(has_quality)
        self.proxy_quality_pdf_button.setEnabled(has_quality)
        self.proxy_failed_export_button.setEnabled(has_failed)
        self.proxy_failure_summary_button.setEnabled(has_failure_summary)
        self.proxy_failed_pdf_button.setEnabled(has_failed)
        self.proxy_pdf_button.setEnabled(has_results)
        self.proxy_progress.setValue(100)
        self.proxy_progress.setFormat(
            f"Connectivity complete — enriching {working} working exit IPs…"
        )
        self.proxy_status.setText(
            f"Connectivity stage complete: {len(results)} proxies | "
            f"{working} working | {len(results) - working} failed. "
            "Country, ASN and network intelligence is loading in the background."
        )

    def cancel_proxy_check(self) -> None:
        worker = self._worker
        if isinstance(worker, ProxyBatchWorker):
            worker.cancel()
            if hasattr(self, "auth_proxy_cancel") and self.auth_proxy_cancel.isEnabled():
                self.auth_proxy_cancel.setEnabled(False)
                self.auth_proxy_status.setText("Cancellation requested — stopping active requests…")
            else:
                self.proxy_cancel_button.setEnabled(False)
                self.proxy_status.setText("Cancellation requested — stopping active requests…")

    def show_proxy_cancelled(self) -> None:
        """Compatibility handler for the authenticated-proxy worker path."""
        self.proxy_start_button.setEnabled(True)
        self.proxy_cancel_button.setEnabled(False)
        self.proxy_progress.setFormat("Cancelled")
        self.proxy_status.setText("Proxy check cancelled.")

    def show_proxy_cancelled_with_results(
        self, results: list[dict[str, Any]], parse_errors: list[tuple[int, str]],
        pending_endpoints: list[Any] | None = None,
    ) -> None:
        """Persist and expose completed bulk checks when the operator cancels a batch."""
        results_to_save = [dict(item) for item in results]
        self._proxy_results = [dict(item) for item in results]
        self.refresh_proxy_failure_filter_options()
        self._proxy_pending_endpoints = list(pending_endpoints or [])
        self._proxy_resume_inflight_endpoints = []
        if getattr(self, "_proxy_resume_base_results", None):
            self._proxy_results = [*self._proxy_resume_base_results, *self._proxy_results]
            self._proxy_resume_base_results = []
        self._proxy_results = rank_proxy_results(self._proxy_results)
        self.proxy_resume_button.setEnabled(bool(self._proxy_pending_endpoints))
        self.apply_proxy_filters()
        working = sum(item.get("status") == "working" for item in self._proxy_results)
        completed = len(self._proxy_results)
        self.proxy_start_button.setEnabled(True)
        self.proxy_cancel_button.setEnabled(False)
        self.proxy_progress.setFormat(f"Cancelled — {completed} completed")
        self.proxy_export_button.setEnabled(bool(self._proxy_results))
        self.proxy_working_export_button.setEnabled(any(item.get("status") == "working" for item in self._proxy_results))
        self.proxy_adspower_export_button.setEnabled(any(item.get("status") == "working" for item in self._proxy_results))
        self.proxy_quality_export_button.setEnabled(bool(quality_proxy_results(self._proxy_results, 75)))
        self.proxy_failed_export_button.setEnabled(bool(failed_proxy_results(self._proxy_results)))
        self.proxy_failure_summary_button.setEnabled(bool(summarize_proxy_failures(self._proxy_results)))
        self.proxy_pdf_button.setEnabled(bool(self._proxy_results))
        self.proxy_status.setText(
            f"Cancelled: preserved {completed} completed results | Working: {working} | "
            f"Failed: {completed - working} | Invalid lines: {len(parse_errors)} | "
            f"History save: pending. Pending: {len(self._proxy_pending_endpoints)}. "
            "Use Resume pending to check only the remaining entries."
        )
        if parse_errors:
            details = "\n".join(f"Line {line}: {reason}" for line, reason in parse_errors[:10])
            QMessageBox.information(self, "Invalid proxy entries", details)
        self._start_proxy_history_save(results_to_save, "cancelled")

    def show_proxy_error(self, message: str) -> None:
        """Restore the bulk controls without discarding preserved results."""
        self._proxy_results, self._proxy_pending_endpoints = restore_proxy_resume_snapshot(
            self._proxy_results,
            getattr(self, "_proxy_resume_base_results", []),
            getattr(self, "_proxy_resume_inflight_endpoints", []),
        )
        self._proxy_resume_inflight_endpoints = []
        self._proxy_resume_base_results = []
        self.proxy_resume_button.setEnabled(bool(self._proxy_pending_endpoints))
        self.proxy_start_button.setEnabled(True)
        self.proxy_cancel_button.setEnabled(False)
        self.proxy_export_button.setEnabled(bool(self._proxy_results))
        self.proxy_working_export_button.setEnabled(any(item.get("status") == "working" for item in self._proxy_results))
        has_quality = bool(quality_proxy_results(self._proxy_results, 75))
        has_failed = bool(failed_proxy_results(self._proxy_results))
        has_failure_summary = bool(summarize_proxy_failures(self._proxy_results))
        self.proxy_quality_export_button.setEnabled(has_quality)
        self.proxy_quality_pdf_button.setEnabled(has_quality)
        self.proxy_failed_export_button.setEnabled(has_failed)
        self.proxy_failed_pdf_button.setEnabled(has_failed)
        self.proxy_failure_summary_button.setEnabled(has_failure_summary)
        self.proxy_pdf_button.setEnabled(bool(self._proxy_results))
        self.proxy_status.setText(f"Proxy check failed: {message}. Preserved results remain available.")

    def show_proxy_results(self, results: list[dict[str, Any]], parse_errors: list[tuple[int, str]]) -> None:
        self._proxy_resume_inflight_endpoints = []
        results_to_save = [dict(item) for item in results]
        if getattr(self, "_proxy_resume_base_results", None):
            results = [*self._proxy_resume_base_results, *results]
            self._proxy_resume_base_results = []
        self._proxy_pending_endpoints = []
        self.proxy_resume_button.setEnabled(False)
        self._proxy_results = rank_proxy_results(results)
        self.refresh_proxy_failure_filter_options()
        results = self._proxy_results
        working = sum(result.get("status") == "working" for result in results)
        self.apply_proxy_filters()
        self.proxy_start_button.setEnabled(True)
        self.proxy_cancel_button.setEnabled(False)
        self.proxy_progress.setValue(100)
        self.proxy_progress.setFormat(f"Complete — {len(results)} proxies")
        has_results = bool(results)
        has_working = any(item.get("status") == "working" for item in results)
        has_quality = bool(quality_proxy_results(results, 75))
        has_failed = bool(failed_proxy_results(results))
        has_failure_summary = bool(summarize_proxy_failures(results))
        self.proxy_export_button.setEnabled(has_results)
        self.proxy_working_export_button.setEnabled(has_working)
        self.proxy_copy_working_button.setEnabled(has_working)
        self.proxy_adspower_export_button.setEnabled(has_working)
        self.proxy_quality_export_button.setEnabled(has_quality)
        self.proxy_quality_pdf_button.setEnabled(has_quality)
        self.proxy_failed_export_button.setEnabled(has_failed)
        self.proxy_failure_summary_button.setEnabled(has_failure_summary)
        self.proxy_failed_pdf_button.setEnabled(has_failed)
        self.proxy_pdf_button.setEnabled(has_results)
        retried = sum(int(item.get("retry_count", 0) or 0) > 0 for item in results)
        total_retries = sum(int(item.get("retry_count", 0) or 0) for item in results)
        recovered = sum(item.get("status") == "working" and int(item.get("retry_count", 0) or 0) > 0 for item in results)
        duplicates = int(getattr(self, "_proxy_duplicate_count", 0))
        quality_scores = [int(item["quality_score"]) for item in results if isinstance(item.get("quality_score"), int)]
        average_quality = round(sum(quality_scores) / len(quality_scores)) if quality_scores else 0
        batch_summary = summarize_proxy_results(results)
        failure_reasons = sorted(
            batch_summary["failure_counts"].items(),
            key=lambda item: (-item[1], item[0]),
        )
        failure_detail = (
            " | Top failure reasons: " + ", ".join(
                f"{category.replace('_', ' ')} ({count})"
                for category, count in failure_reasons[:3]
            )
            if failure_reasons else ""
        )
        invalid_count = len(parse_errors)
        checked_valid_count = max(0, len(results) - invalid_count)
        imported_count = len(results)
        self.proxy_status.setText(
            f"Imported entries: {imported_count} | Checked valid entries: {checked_valid_count} | "
            f"Working: {working} | Failed: {len(results) - working} | "
            f"Duplicate entries included: {duplicates} | Invalid lines: {invalid_count} | "
            f"Average quality: {average_quality}/100 | Retried: {retried} ({total_retries} attempts, {recovered} recovered) | "
            f"History save: pending{failure_detail}"
        )
        if parse_errors:
            details = "\n".join(f"Line {line}: {reason}" for line, reason in parse_errors[:10])
            QMessageBox.information(self, "Invalid proxy entries", details)
        self._start_proxy_history_save(results_to_save, "bulk")

    def export_proxy_csv(self) -> None:
        if not self._proxy_results:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export proxy results", "ipverity-proxy-report.csv", "CSV files (*.csv)"
        )
        if not path:
            return
        if not path.casefold().endswith(".csv"):
            path += ".csv"
        export_rows = getattr(self, "_proxy_filtered_results", self._proxy_results)
        self._start_report_export(
            "proxy_csv", list(export_rows), path,
            "CSV report exported: {count} records · {path}",
        )

    def export_working_proxy_csv(self) -> None:
        """Export only working proxies from the current filtered result view in a worker."""
        visible_rows = getattr(self, "_proxy_filtered_results", self._proxy_results)
        working_rows = working_proxy_results(visible_rows)
        if not working_rows:
            QMessageBox.information(self, "No working proxies", "No working proxies match the current filters.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export working proxies", "ipverity-working-proxies.csv", "CSV files (*.csv)"
        )
        if not path:
            return
        if not path.casefold().endswith(".csv"):
            path += ".csv"
        self._start_report_export(
            "proxy_csv", list(working_rows), path,
            "Working proxy CSV exported: {count} records · {path}",
        )

    def _working_proxy_source_lines(self) -> list[str]:
        """Return exact original input lines for the currently visible working results."""
        visible = getattr(self, "_proxy_filtered_results", self._proxy_results)
        working = [item for item in visible if item.get("status") == "working"]
        source_lines = getattr(self, "_proxy_source_lines", None)
        if source_lines is None:
            source_lines = self.proxy_input.toPlainText().splitlines()
        copied: list[str] = []
        for item in working:
            line_number = item.get("source_line_number")
            if isinstance(line_number, int) and 1 <= line_number <= len(source_lines):
                candidate = source_lines[line_number - 1].strip()
                if candidate and not candidate.startswith("#"):
                    copied.append(self._format_proxy_output(candidate))
        return copied

    def _format_proxy_output(self, raw_proxy: str) -> str:
        """Convert a validated source endpoint into the selected output format."""
        selected = self.proxy_output_format.currentText() if hasattr(self, "proxy_output_format") else "Original format"
        if selected == "Original format":
            return raw_proxy
        from urllib.parse import quote
        endpoint = parse_proxy(raw_proxy, default_scheme="http")
        host = f"[{endpoint.host}]" if ":" in endpoint.host else endpoint.host
        host_port = f"{host}:{endpoint.port}"
        if endpoint.username is None:
            return f"{endpoint.scheme}://{host_port}" if selected == "URI" else host_port
        username = quote(endpoint.username, safe="")
        password = quote(endpoint.password or "", safe="")
        if selected == "URI":
            return f"{endpoint.scheme}://{username}:{password}@{host_port}"
        if selected == "user:pass@host:port":
            return f"{username}:{password}@{host_port}"
        return f"{host_port}:{username}:{password}"

    def copy_working_proxies_to_clipboard(self) -> None:
        """Copy filtered working proxies using their exact original input lines."""
        copied = self._working_proxy_source_lines()
        if not copied:
            QMessageBox.information(
                self, "No working proxies",
                "No working proxies with matching original input lines are available.",
            )
            return
        QApplication.clipboard().setText("\n".join(copied))
        self.proxy_status.setText(
            f"Copied {len(copied):,} working proxies in {self.proxy_output_format.currentText()}."
        )

    def export_working_proxies_adspower(self) -> None:
        """Export filtered working proxies as a plain-text list in a background worker."""
        copied = self._working_proxy_source_lines()
        if not copied:
            QMessageBox.information(
                self, "No working proxies",
                "No working proxies with matching original input lines are available.",
            )
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export working proxy list", "ipverity-working-proxies.txt",
            "Text files (*.txt)",
        )
        if not path:
            return
        if not path.casefold().endswith(".txt"):
            path += ".txt"
        self._start_report_export(
            "proxy_txt", list(copied), path,
            f"Working proxy TXT exported: {{count:,}} entries in {self.proxy_output_format.currentText()} · {{path}}",
        )

    def export_quality_proxy_csv(self) -> None:
        """Export working proxies rated Good or Excellent using the report worker."""
        visible_rows = getattr(self, "_proxy_filtered_results", self._proxy_results)
        quality_rows = quality_proxy_results(visible_rows, minimum_score=75)
        if not quality_rows:
            QMessageBox.information(self, "No Good+ proxies", "No Good or Excellent proxies match the current filters.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Good+ proxies", "ipverity-good-quality-proxies.csv", "CSV files (*.csv)"
        )
        if not path:
            return
        if not path.casefold().endswith(".csv"):
            path += ".csv"
        self._start_report_export(
            "proxy_csv", list(quality_rows), path,
            "Good+ proxy CSV exported: {count} records · {path}",
        )

    def export_quality_proxy_pdf(self) -> None:
        """Export only Good or Excellent proxies from the current view in a worker."""
        visible_rows = getattr(self, "_proxy_filtered_results", self._proxy_results)
        quality_rows = quality_proxy_results(visible_rows, minimum_score=75)
        if not quality_rows:
            QMessageBox.information(self, "No Good+ proxies", "No Good or Excellent proxies match the current filters.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Good+ PDF report", "ipverity-good-quality-proxies.pdf", "PDF files (*.pdf)"
        )
        if not path:
            return
        if not path.casefold().endswith(".pdf"):
            path += ".pdf"
        self._start_report_export(
            "proxy_pdf", list(quality_rows), path,
            "Good+ PDF report exported: {count} records · {path}",
        )

    def export_failed_proxy_pdf(self) -> None:
        """Export failed proxies from the current filtered view in a worker."""
        visible_rows = getattr(self, "_proxy_filtered_results", self._proxy_results)
        failed_rows = failed_proxy_results(visible_rows)
        if not failed_rows:
            QMessageBox.information(self, "No failed proxies", "No failed proxies match the current filters.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export failed proxy PDF report", "ipverity-failed-proxies.pdf", "PDF files (*.pdf)"
        )
        if not path:
            return
        if not path.casefold().endswith(".pdf"):
            path += ".pdf"
        self._start_report_export(
            "proxy_pdf", list(failed_rows), path,
            "Failed proxy PDF report exported: {count} records · {path}",
        )

    def export_failed_proxy_csv(self) -> None:
        """Export failed proxies from the current filtered result view using the report worker."""
        visible_rows = getattr(self, "_proxy_filtered_results", self._proxy_results)
        failed_rows = failed_proxy_results(visible_rows)
        if not failed_rows:
            QMessageBox.information(self, "No failed proxies", "No failed proxies match the current filters.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export failed proxies", "ipverity-failed-proxies.csv", "CSV files (*.csv)"
        )
        if not path:
            return
        if not path.casefold().endswith(".csv"):
            path += ".csv"
        self._start_report_export(
            "proxy_csv", list(failed_rows), path,
            "Failed proxy CSV exported: {count} records · {path}",
        )

    def export_proxy_failure_summary_csv(self) -> None:
        """Export aggregate failure breakdown without blocking the UI during file writing."""
        visible_rows = getattr(self, "_proxy_filtered_results", self._proxy_results)
        summary = summarize_proxy_failures(visible_rows)
        if not summary:
            QMessageBox.information(self, "No failure data", "No failed proxies match the current filters.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export failure summary", "ipverity-failure-summary.csv", "CSV files (*.csv)"
        )
        if not path:
            return
        if not path.casefold().endswith(".csv"):
            path += ".csv"
        self._start_report_export(
            "failure_summary_csv", list(summary), path,
            "Failure summary exported: {count:,} failed checks · {path}",
        )

    def export_proxy_pdf(self) -> None:
        if not self._proxy_results:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export PDF report", "ipverity-proxy-report.pdf", "PDF files (*.pdf)"
        )
        if not path:
            return
        if not path.casefold().endswith(".pdf"):
            path += ".pdf"
        export_rows = getattr(self, "_proxy_filtered_results", self._proxy_results)
        self._start_report_export(
            "proxy_pdf", list(export_rows), path,
            "PDF report exported: {count} records · {path}",
        )

    def refresh_proxy_failure_filter_options(self) -> None:
        """Populate failure categories from the current batch without losing selection."""
        if not hasattr(self, "proxy_failure_filter"):
            return
        selected = self.proxy_failure_filter.currentData()
        counts = proxy_failure_reason_counts(getattr(self, "_proxy_results", []))
        combo = self.proxy_failure_filter
        combo.blockSignals(True)
        combo.clear()
        combo.addItem("Any failure reason", "")
        for category, count in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
            label = category.replace("_", " ").replace("-", " ").title()
            combo.addItem(f"{label} ({count})", category)
        selected_index = combo.findData(selected)
        combo.setCurrentIndex(selected_index if selected_index >= 0 else 0)
        combo.blockSignals(False)

    def schedule_proxy_filter_refresh(self, *_args: Any) -> None:
        """Coalesce rapid search edits into one large-table refresh."""
        timer = getattr(self, "_proxy_filter_timer", None)
        if timer is not None:
            timer.start()

    def apply_proxy_filters(self) -> None:
        if not hasattr(self, "proxy_table"):
            return
        # A full filter rebuild includes every item already stored in
        # _proxy_results, so discard queued render work to avoid duplicate rows.
        if hasattr(self, "_proxy_live_timer"):
            self._proxy_live_timer.stop()
            self._proxy_live_pending.clear()
        query = self.proxy_search.text().strip().casefold()
        status_filter = self.proxy_status_filter.currentText().casefold()
        protocol_filter = self.proxy_protocol_filter.currentText().casefold()
        ip_version_filter = self.proxy_ip_version_filter.currentText() if hasattr(self, "proxy_ip_version_filter") else "Any IP version"
        country_filter = self.proxy_country_filter.currentText() if hasattr(self, "proxy_country_filter") else "Any country"
        isp_filter = self.proxy_isp_filter.currentText() if hasattr(self, "proxy_isp_filter") else "Any ISP"
        proxy_type_filter = self.proxy_type_filter.currentText() if hasattr(self, "proxy_type_filter") else "Any proxy type"
        format_filter = self.proxy_format_filter.currentText() if hasattr(self, "proxy_format_filter") else "Any format"
        failure_filter = self.proxy_failure_filter.currentData() if hasattr(self, "proxy_failure_filter") else ""
        max_risk = self.proxy_risk_filter.value()
        min_quality = self.proxy_min_quality_filter.value()
        max_latency = self.proxy_max_latency_filter.value()
        filtered = []
        for result in self._proxy_results:
            if status_filter != "all statuses" and str(result.get("status", "")).casefold() != status_filter:
                continue
            if failure_filter:
                category = normalize_proxy_failure_reason(
                    result.get("failure_category") or result.get("error_code")
                )
                if category != failure_filter:
                    continue
            if protocol_filter not in ("any protocol", "all protocols") and str(result.get("protocol", "")).casefold() != protocol_filter:
                continue
            proxy_ip_version = result.get("proxy_ip_version") or proxy_ip_version_from_display(str(result.get("proxy") or ""))
            if not proxy_ip_version_matches_filter(proxy_ip_version, ip_version_filter):
                continue
            if country_filter.strip().casefold() not in ("", "any country") and str(result.get("country") or "Unknown").casefold() != country_filter.strip().casefold():
                continue
            result_isp = str(result.get("isp") or result.get("organization") or "")
            if isp_filter.strip().casefold() not in ("", "any isp") and isp_filter.strip().casefold() not in result_isp.casefold():
                continue
            if proxy_type_filter != "Any proxy type":
                actual_proxy_type = str(result.get("proxy_type") or (
                    "Unverified" if result.get("risk_assessment_status") == "unrated" else "Not detected"
                ))
                if actual_proxy_type.casefold() != proxy_type_filter.casefold():
                    continue
            proxy_value = str(result.get("proxy") or "")
            if format_filter != "Any format" and result.get("input_format", "Unknown") != format_filter:
                continue
            risk = None if result.get("risk_assessment_status") == "unrated" else result.get("risk_score")
            if not proxy_risk_matches_filter(risk, max_risk):
                continue
            try:
                if int(result.get("quality_score", 0) or 0) < min_quality:
                    continue
            except (TypeError, ValueError):
                if min_quality > 0:
                    continue
            if max_latency > 0:
                try:
                    if float(result.get("latency_ms")) > max_latency:
                        continue
                except (TypeError, ValueError):
                    continue
            searchable = " ".join(str(result.get(key, "")) for key in (
                "proxy", "exit_ip", "proxy_type", "country", "region", "city", "isp", "organization", "asn"
            )).casefold()
            if query and query not in searchable:
                continue
            filtered.append(result)

        def numeric_value(item: dict[str, Any], key: str, default: float) -> float:
            try:
                value = float(item.get(key))
                return value if value >= 0 and value < float("inf") else default
            except (TypeError, ValueError):
                return default

        sort_mode = self.proxy_sort_filter.currentData() if hasattr(self, "proxy_sort_filter") else "quality"
        if sort_mode == "quality":
            filtered.sort(key=lambda item: (
                item.get("status") != "working",
                -numeric_value(item, "quality_score", 0),
                numeric_value(item, "latency_ms", float("inf")),
            ))
        elif sort_mode == "latency":
            filtered.sort(key=lambda item: (
                item.get("status") != "working",
                numeric_value(item, "latency_ms", float("inf")),
            ))
        elif sort_mode == "risk":
            filtered.sort(key=lambda item: (
                item.get("status") != "working",
                numeric_value(item, "risk_score", 101),
            ))
        self._proxy_filtered_results = filtered

        # Allocate the final row count once, then populate cells in bounded
        # slices. Each timer turn yields to Qt so the window remains responsive.
        table = self.proxy_table
        self._proxy_render_timer.stop()
        self._proxy_render_queue = filtered
        self._proxy_render_index = 0
        table.setUpdatesEnabled(False)
        table.setSortingEnabled(False)
        table.setRowCount(len(filtered))
        table.setUpdatesEnabled(True)
        table.viewport().update()
        table.setToolTip(
            f"Preparing {len(filtered):,} filtered results…" if filtered
            else f"Showing 0 of {len(self._proxy_results):,} results"
        )
        if filtered:
            self._proxy_render_timer.start()

        if hasattr(self, "proxy_country_filter"):
            selected_country = self.proxy_country_filter.currentText()
            countries = sorted({str(item.get("country")) for item in self._proxy_results if item.get("country")})
            current_countries = [self.proxy_country_filter.itemText(index) for index in range(1, self.proxy_country_filter.count())]
            if current_countries != countries:
                self.proxy_country_filter.blockSignals(True)
                self.proxy_country_filter.clear()
                self.proxy_country_filter.addItem("Any country")
                self.proxy_country_filter.addItems(countries)
                self.proxy_country_filter.setCurrentText(selected_country)
                self.proxy_country_filter.blockSignals(False)
        if hasattr(self, "proxy_isp_filter"):
            selected_isp = self.proxy_isp_filter.currentText()
            isps = sorted({str(item.get("isp") or item.get("organization")) for item in self._proxy_results if item.get("isp") or item.get("organization")})
            current_isps = [self.proxy_isp_filter.itemText(index) for index in range(1, self.proxy_isp_filter.count())]
            if current_isps != isps:
                self.proxy_isp_filter.blockSignals(True)
                self.proxy_isp_filter.clear()
                self.proxy_isp_filter.addItem("Any ISP")
                self.proxy_isp_filter.addItems(isps)
                self.proxy_isp_filter.setCurrentText(selected_isp)
                self.proxy_isp_filter.blockSignals(False)

    def _render_proxy_filter_chunk(self) -> None:
        """Populate a bounded number of proxy rows, yielding between UI batches."""
        if getattr(self, "_is_shutting_down", False):
            self._proxy_render_queue = []
            self._proxy_render_index = 0
            return
        queue = self._proxy_render_queue
        start = self._proxy_render_index
        if not queue or start >= len(queue):
            self._proxy_render_queue = []
            self._proxy_render_index = 0
            return

        table = self.proxy_table
        stop = min(start + 50, len(queue))
        table.setUpdatesEnabled(False)
        try:
            for row_index in range(start, stop):
                result = queue[row_index]
                values = [
                    result.get("proxy"), result.get("protocol"), result.get("status"),
                    result.get("exit_ip"), result.get("proxy_type") or (
                        "Unverified" if result.get("risk_assessment_status") == "unrated" else "Not detected"
                    ), result.get("country"),
                    result.get("isp") or result.get("organization"),
                    result.get("latency_ms"), result.get("risk_score"),
                    f'{result.get("quality_label", "—")} ({result.get("quality_score", "—")})',
                    result.get("quality_rank", "—"), result.get("error_code"),
                    str(result.get("failure_category") or "—").replace("_", " ").title(),
                    result.get("public_feed_matches", "—"),
                ]
                for column, value in enumerate(values):
                    cell = QTableWidgetItem(str(value) if value is not None else "—")
                    if column == 10:
                        attempts = result.get("endpoint_attempts") or []
                        attempted = ", ".join(
                            f'{entry.get("endpoint", "endpoint")}: {entry.get("error_code") or entry.get("status") or "unknown"}'
                            for entry in attempts
                        )
                        details = result.get("recommendation") or ""
                        if attempted:
                            details = f"{details}\\nEndpoint attempts: {attempted}".strip()
                        cell.setToolTip(details)
                    elif column == 12:
                        cell.setToolTip(result.get("recommendation") or "")
                    elif column == 13:
                        cell.setToolTip(
                            "Count of matched public threat-intelligence records. "
                            "The consolidated risk estimate already includes validated reputation signals."
                        )
                    table.setItem(row_index, column, cell)
        finally:
            table.setUpdatesEnabled(True)
            table.viewport().update()

        self._proxy_render_index = stop
        if stop < len(queue):
            table.setToolTip(
                f"Rendering {stop:,} of {len(queue):,} filtered results…"
            )
            self._proxy_render_timer.start()
        else:
            table.setToolTip(
                f"Showing {len(queue):,} of {len(self._proxy_results):,} results"
            )
            self._proxy_render_queue = []
            self._proxy_render_index = 0

    def reset_proxy_filters(self) -> None:
        self.proxy_search.clear()
        self.proxy_status_filter.setCurrentIndex(0)
        self.proxy_failure_filter.setCurrentIndex(0)
        self.proxy_protocol_filter.setCurrentIndex(0)
        self.proxy_ip_version_filter.setCurrentIndex(0)
        self.proxy_country_filter.setCurrentIndex(0)
        self.proxy_isp_filter.setCurrentIndex(0)
        self.proxy_type_filter.setCurrentIndex(0)
        self.proxy_format_filter.setCurrentIndex(0)
        self.proxy_risk_filter.setValue(100)
        self.proxy_min_quality_filter.setValue(0)
        self.proxy_max_latency_filter.setValue(0)
        self.proxy_sort_filter.setCurrentIndex(0)




def _configure_crash_logging() -> Path:
    """Persist unhandled desktop exceptions for support and crash diagnosis."""
    base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / ".local" / "share"))
    log_dir = base / "CypherX Samii" / "IPVerity" / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / "ipverity.log"
    handler = logging.handlers.RotatingFileHandler(
        log_path, maxBytes=2_000_000, backupCount=3, encoding="utf-8"
    )
    handler.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)s %(name)s: %(message)s"
    ))
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    if not any(
        isinstance(item, logging.handlers.RotatingFileHandler)
        and getattr(item, "baseFilename", None) == str(log_path.resolve())
        for item in root_logger.handlers
    ):
        root_logger.addHandler(handler)

    previous_hook = sys.excepthook

    def _log_uncaught_exception(exc_type, exc_value, exc_traceback) -> None:
        logging.getLogger("ipverity.crash").critical(
            "Uncaught application exception",
            exc_info=(exc_type, exc_value, exc_traceback),
        )
        previous_hook(exc_type, exc_value, exc_traceback)

    if not getattr(sys.excepthook, "_ipverity_wrapped", False):
        _log_uncaught_exception._ipverity_wrapped = True
        sys.excepthook = _log_uncaught_exception

    # Exceptions raised by ordinary Python threads do not pass through
    # sys.excepthook. Preserve the existing hook and record the full traceback.
    previous_thread_hook = threading.excepthook
    if not getattr(previous_thread_hook, "_ipverity_wrapped", False):
        def _log_uncaught_thread_exception(args) -> None:
            logging.getLogger("ipverity.crash").critical(
                "Uncaught exception in Python thread %s",
                getattr(args.thread, "name", "unknown"),
                exc_info=(args.exc_type, args.exc_value, args.exc_traceback),
            )
            previous_thread_hook(args)

        _log_uncaught_thread_exception._ipverity_wrapped = True
        threading.excepthook = _log_uncaught_thread_exception

    # Capture exceptions that Python cannot otherwise propagate (for example,
    # errors raised from object finalizers) without replacing normal reporting.
    previous_unraisable_hook = sys.unraisablehook
    if not getattr(previous_unraisable_hook, "_ipverity_wrapped", False):
        def _log_unraisable_exception(args) -> None:
            logging.getLogger("ipverity.crash").error(
                "Unraisable exception%s%s",
                ": " if args.err_msg else "",
                args.err_msg or "",
                exc_info=(args.exc_type, args.exc_value, args.exc_traceback),
            )
            previous_unraisable_hook(args)

        _log_unraisable_exception._ipverity_wrapped = True
        sys.unraisablehook = _log_unraisable_exception

    # Qt warnings often reveal deleted-object access, invalid widget state and
    # signal/slot lifecycle faults before they become visible application crashes.
    def _log_qt_message(mode, context, message) -> None:
        logger = logging.getLogger("ipverity.qt")
        detail = str(message)
        location = ""
        if context is not None:
            file_name = getattr(context, "file", None)
            line_number = getattr(context, "line", 0)
            function_name = getattr(context, "function", None)
            location = " [%s:%s %s]" % (
                file_name or "unknown", line_number or 0, function_name or ""
            )
        mode_name = getattr(mode, "name", str(mode)).lower()
        if "fatal" in mode_name:
            logger.critical("Qt %s%s", detail, location)
        elif "critical" in mode_name:
            logger.error("Qt %s%s", detail, location)
        elif "warning" in mode_name:
            logger.warning("Qt %s%s", detail, location)
        elif "info" in mode_name:
            logger.info("Qt %s%s", detail, location)
        else:
            logger.debug("Qt %s%s", detail, location)

    qInstallMessageHandler(_log_qt_message)
    logging.getLogger("ipverity").info("Application diagnostic logging initialized")
    return log_path


def main() -> int:
    """Launch the IPVerity desktop application."""
    application = QApplication(sys.argv)
    application.setApplicationName("IPVerity")
    application.setOrganizationName("CypherX Samii Company")
    application.setApplicationVersion(APP_VERSION)
    _configure_crash_logging()
    # Closing the main window must terminate the desktop process, not leave a tray app.
    application.setQuitOnLastWindowClosed(True)
    window = MainWindow()
    window.show()
    return application.exec()
