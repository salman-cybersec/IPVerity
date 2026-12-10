from pathlib import Path


def test_main_navigation_uses_one_guarded_change_handler():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    ui = source.split("def _build_ui", 1)[1].split("def apply_theme", 1)[0]
    assert "self.main_tabs.currentChanged.connect(self._handle_main_tab_changed)" in ui
    assert "self.main_tabs.currentChanged.connect(self._show_license_navigation_notice)" not in ui
    assert "self.main_tabs.currentChanged.connect(self._maybe_load_provider_logos)" not in ui


def test_navigation_handler_logs_destination_and_contains_callback_errors():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    handler = source.split("def _handle_main_tab_changed", 1)[1].split(
        "def _show_license_navigation_notice", 1
    )[0]
    assert "logging.getLogger(\"ipverity.navigation\").info" in handler
    assert "self._show_license_navigation_notice(index)" in handler
    assert "self._maybe_load_provider_logos(index)" in handler
    assert "except Exception:" in handler
    assert "logging.getLogger(\"ipverity.navigation\").exception" in handler
    assert "diagnostic log" in handler


def test_application_initializes_rotating_crash_log_and_uncaught_exception_hook():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    logger = source.split("def _configure_crash_logging", 1)[1].split(
        "def main", 1
    )[0]
    assert "RotatingFileHandler" in logger
    assert "maxBytes=2_000_000" in logger
    assert "backupCount=3" in logger
    assert "sys.excepthook = _log_uncaught_exception" in logger
    assert "Uncaught application exception" in logger
    main = source.split("def main() -> int", 1)[1]
    assert "_configure_crash_logging()" in main
