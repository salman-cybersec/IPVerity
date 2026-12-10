from pathlib import Path


def test_navigation_uses_animated_raised_controls_without_dropdown_glyphs():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    button_start = source.index("class AnimatedNavigationButton(HoverMenuButton):")
    button_end = source.index("\nclass ProxyBatchWorker", button_start)
    button = source[button_start:button_end]
    assert 'QPropertyAnimation(self, b"maximumWidth", self)' in button
    assert "setDuration(135)" in button
    assert "self._animate_width(188)" in button
    assert "self._animate_width(164)" in button

    navigation = source.split("nav_style = (", 1)[1].split('add_page_nav("Dashboard"', 1)[0]
    assert "qlineargradient" in navigation
    assert "border-bottom:3px solid" in navigation
    assert "QToolButton::menu-indicator" in navigation
    assert "button = AnimatedNavigationButton()" in navigation
    assert 'label + "  ▾"' not in navigation


def test_grouped_navigation_still_opens_on_hover():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    hover_start = source.index("class HoverMenuButton")
    hover_end = source.index("\nclass AnimatedNavigationButton", hover_start)
    hover_button = source[hover_start:hover_end]
    assert "self.showMenu()" in hover_button
    assert "button.setMenu(menu)" in source
