from pathlib import Path
import re


def test_navigation_uses_stable_qt_toolbuttons_with_theme_scoped_styles():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "class HoverMenuButton" not in source
    assert "class AnimatedNavigationButton" not in source
    assert 'button.setObjectName("primaryNavigationButton")' in source
    assert "QToolButton#primaryNavigationButton" in source
    # Match a direct local variable call only; self.back_button.setStyleSheet(...)
    # is an unrelated information-page control and must not fail this contract.
    assert re.search(r"(?m)^\s*button\.setStyleSheet\(", source) is None
    assert "self.setStyleSheet(stylesheet + navigation_style + utility_style)" in source


def test_grouped_navigation_keeps_clickable_menus():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "button = QToolButton()" in source
    assert "button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)" in source
    assert "button.setMenu(menu)" in source
    assert 'button.setToolTip("Click to open " + label + " pages")' in source
