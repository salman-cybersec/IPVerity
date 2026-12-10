from pathlib import Path


def test_dashboard_globe_has_readable_country_borders_and_labels():
    source = (
        Path(__file__).resolve().parents[1] / "src" / "ipverity" / "app.py"
    ).read_text(encoding="utf-8")

    assert 'country_edge = QColor("#505967")' in source
    assert "QPen(country_edge, 0.9)" in source
    assert 'font.setPointSizeF(6.2)' in source
    assert 'country.get("rank", 9) <= 5' in source
    assert "placed_label_rects" in source
    assert "label_rect.adjusted(-3, -2, 3, 2).intersects(existing)" in source
    assert "QColor(255, 255, 255, 205)" in source
    assert "bounds.adjusted(3, 3, -3, -3).contains(label_rect)" in source
