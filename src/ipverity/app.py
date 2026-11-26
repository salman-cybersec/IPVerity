"""IPVerity desktop UI."""

from __future__ import annotations

import sys
from typing import Any

from PySide6.QtCore import QObject, QThread, Signal
from PySide6.QtWidgets import (
    QApplication, QFormLayout, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QMainWindow, QMessageBox, QPushButton, QTabWidget, QVBoxLayout, QWidget,
)

from ipverity.services.ip_lookup import IPLookupError, lookup_ip
from ipverity.services.risk_score import calculate_risk
from ipverity.storage import recent_lookups, save_lookup


class LookupWorker(QObject):
    finished = Signal(dict)
    failed = Signal(str)

    def __init__(self, address: str) -> None:
        super().__init__()
        self.address = address

    def run(self) -> None:
        try:
            self.finished.emit(lookup_ip(self.address))
        except (ValueError, IPLookupError) as exc:
            self.failed.emit(str(exc))


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("IPVerity | IP Intelligence & Quality Analysis")
        self.resize(1120, 720)
        self.setMinimumSize(900, 600)
        self._thread: QThread | None = None
        self._worker: LookupWorker | None = None
        self._build_ui()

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
        header.addStretch()
        tagline = QLabel("CHECK. ANALYZE. TRUST.")
        tagline.setObjectName("tagline")
        header.addWidget(tagline)
        root_layout.addLayout(header)

        tabs = QTabWidget()
        overview = QWidget()
        overview_layout = QVBoxLayout(overview)
        intro = QLabel("Public IP intelligence")
        intro.setObjectName("sectionTitle")
        description = QLabel("Look up a public IPv4 or IPv6 address and review provider-attributed network details.")
        description.setObjectName("muted")
        overview_layout.addWidget(intro)
        overview_layout.addWidget(description)

        search_row = QHBoxLayout()
        self.ip_input = QLineEdit()
        self.ip_input.setPlaceholderText("Enter public IPv4 or IPv6 address")
        self.ip_input.returnPressed.connect(self.start_lookup)
        self.lookup_button = QPushButton("Analyze IP")
        self.lookup_button.clicked.connect(self.start_lookup)
        search_row.addWidget(self.ip_input, 1)
        search_row.addWidget(self.lookup_button)
        overview_layout.addLayout(search_row)

        self.status = QLabel("Ready — enter an IP address to begin.")
        self.status.setObjectName("muted")
        overview_layout.addWidget(self.status)

        self.result_panel = QFrame()
        self.result_panel.setObjectName("panel")
        self.result_layout = QFormLayout(self.result_panel)
        self.result_layout.setContentsMargins(20, 18, 20, 18)
        self.result_layout.addRow(QLabel("Result"), QLabel("No lookup performed yet."))
        overview_layout.addWidget(self.result_panel)
        overview_layout.addStretch()

        history = QWidget()
        history_layout = QVBoxLayout(history)
        history_title = QLabel("Recent local lookups")
        history_title.setObjectName("sectionTitle")
        history_layout.addWidget(history_title)
        self.history_label = QLabel("Lookup history is stored locally on this device.")
        self.history_label.setObjectName("muted")
        history_layout.addWidget(self.history_label)
        self.refresh_history()
        history_layout.addStretch()

        tabs.addTab(overview, "IP Lookup")
        tabs.addTab(history, "History")
        tabs.addTab(self._placeholder_tab("Bulk proxy analysis is planned for a later milestone. Only test proxies you own or are authorized to assess."), "Bulk Proxy Checker")
        tabs.addTab(self._placeholder_tab("Provider configuration, privacy controls, and export options will be added in later milestones."), "Settings")
        root_layout.addWidget(tabs)
        self.setCentralWidget(root)

        self.setStyleSheet("""
            QMainWindow, QWidget { background: #101827; color: #e8eef8; font-family: Segoe UI; font-size: 10pt; }
            QTabWidget::pane { border: 1px solid #29364a; border-radius: 10px; }
            QTabBar::tab { background: #172235; color: #9fb0c8; padding: 12px 18px; margin-right: 4px; }
            QTabBar::tab:selected { color: #ffffff; background: #263a57; border-bottom: 2px solid #55a6ff; }
            QLineEdit { background: #172235; border: 1px solid #34445c; border-radius: 7px; padding: 12px; color: #ffffff; }
            QPushButton { background: #2878d0; border: 0; border-radius: 7px; padding: 12px 20px; color: white; font-weight: 600; }
            QPushButton:disabled { background: #43536a; color: #aab5c5; }
            QFrame#panel { background: #172235; border: 1px solid #293b54; border-radius: 10px; }
            QLabel#brandTitle { font-size: 26pt; font-weight: 700; color: #ffffff; }
            QLabel#sectionTitle { font-size: 17pt; font-weight: 600; color: #ffffff; }
            QLabel#muted { color: #9fb0c8; }
            QLabel#tagline { color: #70b7ff; font-weight: 700; letter-spacing: 2px; }
        """)
        self.statusBar().showMessage("Local history enabled")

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

    def start_lookup(self) -> None:
        address = self.ip_input.text().strip()
        if not address:
            self.status.setText("Enter an IP address first.")
            return
        self.lookup_button.setEnabled(False)
        self.status.setText("Contacting IP intelligence provider…")
        self._thread = QThread(self)
        self._worker = LookupWorker(address)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.finished.connect(self.show_result)
        self._worker.failed.connect(self.show_error)
        self._worker.finished.connect(self._thread.quit)
        self._worker.failed.connect(self._thread.quit)
        self._thread.finished.connect(self._thread.deleteLater)
        self._thread.finished.connect(self._worker.deleteLater)
        self._thread.start()

    def show_result(self, result: dict[str, Any]) -> None:
        result.update(calculate_risk(result))
        save_lookup(result)
        while self.result_layout.rowCount():
            self.result_layout.removeRow(0)
        for key, value in result.items():
            self.result_layout.addRow(key.replace("_", " ").title(), QLabel(str(value if value is not None else "Not available")))
        self.status.setText(f"Lookup complete — source: {result['source']} — {result['checked_at']}")
        self.lookup_button.setEnabled(True)
        self.refresh_history()

    def show_error(self, message: str) -> None:
        self.status.setText(f"Lookup failed: {message}")
        self.lookup_button.setEnabled(True)

    def refresh_history(self) -> None:
        try:
            rows = recent_lookups(10)
            self.history_label.setText("\n".join(f"{row['checked_at']}  |  {row['ip']}  |  {row['source']}" for row in rows) or "No saved lookups yet.")
        except Exception as exc:
            self.history_label.setText(f"History unavailable: {exc}")


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("IPVerity")
    window = MainWindow()
    window.show()
    return app.exec()
