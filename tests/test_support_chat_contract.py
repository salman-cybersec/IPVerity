from pathlib import Path

from ipverity.app import support_reply_delay_ms


def test_support_reply_delay_uses_five_length_bands():
    assert support_reply_delay_ms("x" * 50) == 5000
    assert support_reply_delay_ms("x" * 51) == 7000
    assert support_reply_delay_ms("x" * 120) == 7000
    assert support_reply_delay_ms("x" * 121) == 8000
    assert support_reply_delay_ms("x" * 250) == 8000
    assert support_reply_delay_ms("x" * 251) == 9000
    assert support_reply_delay_ms("x" * 500) == 9000
    assert support_reply_delay_ms("x" * 501) == 10000


def test_human_contact_escalation_does_not_close_ticket_at_ai_reply_limit():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    method = source.split("def _escalate_support_ticket_to_human", 1)[1].split(
        "def send_support_message", 1
    )[0]
    assert "close_local_support_ticket" not in method
    assert "self._support_ticket_closed = True" not in method
    assert "self._support_human_contact_followup = True" in method
    assert "self._reset_support_idle_timers()" in method
    assert "ticket remains open" in method


def test_support_human_contact_and_regular_inactivity_have_separate_windows():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    reset = source.split("def _reset_support_idle_timers", 1)[1].split(
        "def _prompt_support_idle_close", 1
    )[0]
    prompt = source.split("def _prompt_support_idle_close", 1)[1].split(
        "def start_new_support_ticket", 1
    )[0]
    assert "60 * 1000" in reset
    assert "10 * 60 * 1000" in reset
    assert "3 * 60 * 1000" in prompt
    assert "5 * 60 * 1000" in prompt


def test_minimized_support_notifications_show_reply_and_reopen_originating_ticket():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    display = source.split("def _display_online_support_reply", 1)[1].split(
        "def _handle_online_support_error", 1
    )[0]
    toast = source.split("def _show_support_toast", 1)[1].split(
        "def _open_support_from_toast", 1
    )[0]
    reopen = source.split("def _open_support_from_toast", 1)[1].split(
        "def open_support_dialog", 1
    )[0]
    assert "self._show_support_toast(answer, ticket_id=ticket_id)" in display
    assert "self._support_toast_ticket_id" in toast
    assert "self._support_toast_ticket_id" in reopen
    assert "self._reset_support_idle_timers" not in reopen


def test_support_typing_indicator_remains_active_during_reply_presentation_delay():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    handler = source.split("def _handle_online_support_reply", 1)[1].split(
        "def _display_online_support_reply", 1
    )[0]
    display = source.split("def _display_online_support_reply", 1)[1].split(
        "def _handle_online_support_error", 1
    )[0]
    assert "self._set_support_typing(False)" not in handler
    assert "self._set_support_typing(False)" in display
    assert "support_reply_delay_ms(answer)" in handler


def test_inactivity_notifications_include_latest_assistant_text():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    helper = source.split("def _support_notification_text", 1)[1].split(
        "def _show_support_toast", 1
    )[0]
    prompt = source.split("def _prompt_support_idle_close", 1)[1].split(
        "def start_new_support_ticket", 1
    )[0]
    assert "recent_support_messages(limit=50" in helper
    assert "latest[:115]" in helper
    assert "_support_notification_text(\"Reply within 3 minutes" in prompt
    assert "_support_notification_text(\"Reply within 5 minutes" in prompt


def test_floating_support_control_toggles_dialog_and_stays_visible():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    toggle = source.split("def toggle_support_dialog", 1)[1].split(
        "def open_support_dialog", 1
    )[0]
    position = source.split("def _position_support_button", 1)[1].split(
        "def _resize_support_dialog", 1
    )[0]
    assert "support_quick_button.clicked.connect(self.toggle_support_dialog)" in source
    assert "dialog.hide()" in toggle
    assert "self.open_support_dialog()" in toggle
    assert "button.setVisible(True)" in position
    assert "button.raise_()" in position


def test_support_reply_and_error_restore_send_controls_and_timeline_scrolls_to_latest():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    display = source.split("def _display_online_support_reply", 1)[1].split(
        "def _handle_online_support_error", 1
    )[0]
    error = source.split("def _handle_online_support_error", 1)[1].split(
        "def _clear_support_email_worker", 1
    )[0]
    append = source.split("def _append_support_message", 1)[1].split(
        "def _load_support_history", 1
    )[0]
    assert "self.support_send_button.setVisible(True)" in display
    assert "self.support_send_button.setVisible(True)" in error
    assert "scrollbar.setValue(scrollbar.maximum())" in append


def test_assistance_page_uses_clean_black_and_white_styling():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    builder = source.split("def _build_support_tab", 1)[1].split(
        "def _reset_support_idle_timers", 1
    )[0]
    assert 'page.setObjectName("ipverityAssistancePage")' in builder
    assert "border:1px solid #000000" in builder
    assert 'QLabel#supportTypingBubble' in builder
    assert "setInterval(260)" in builder
    assert 'heading = QLabel("IPVerity Assistance")' in builder


def test_assistance_chat_messages_use_black_text_and_borders():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    append = source.split("def _append_support_message", 1)[1].split(
        "def _load_support_history", 1
    )[0]
    assert 'accent = "#000000"' in append
    assert 'border = "#000000"' in append
    assert "color:#000000;font-size:10pt" in append
