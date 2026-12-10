from pathlib import Path


def test_navigation_uses_animated_raised_controls_without_dropdown_glyphs():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    assert "class AnimatedNavigationButton(HoverMenuButton)" in source
    button = source.split("class AnimatedNavigationButton", 1)[1].split("class ProxyBatchWorker", 1)[0]
    assert 'QPropertyAnimation(self, b"maximumWidth")' in button
    assert "setDuration(135)" in button
    assert "self._animate_width(188)" in button
    assert "self._animate_width(164)" in button

    navigation = source.split("nav_style = (", 1)[1].split("add_page_nav(\"Dashboard\"", 1)[0]
    assert "qlineargradient" in navigation
    assert "border-bottom:3px solid" in navigation
    assert "QToolButton::menu-indicator" in navigation
    assert 'button = AnimatedNavigationButton()' in navigation
    assert 'label + "  ▾"' not in navigation


def test_grouped_navigation_still_opens_on_hover():
    source = Path("src/ipverity/app.py").read_text(encoding="utf-8")
    hover_button = source.split("class HoverMenuButton", 1)[1].split("class AnimatedNavigationButton", 1)[0]
    assert "self.showMenu()" in hover_button
    assert "button.setMenu(menu)" in source
