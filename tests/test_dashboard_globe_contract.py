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


def test_dashboard_globe_reuses_projected_country_vertices_per_paint():
    source = (
        Path(__file__).resolve().parents[1] / "src" / "ipverity" / "app.py"
    ).read_text(encoding="utf-8")

    projection = source.split("class AnimatedGlobeWidget", 1)[1].split(
        "class ", 1
    )[0]
    assert "sin_x, cos_x = math.sin(self._rotation_x), math.cos(self._rotation_x)" in projection
    assert "projection_cache: dict[tuple[float, float], tuple[QPointF, float]] = {}" in projection
    assert "cached = projection_cache.get(key)" in projection
    assert "projection_cache[key] = result" in projection
    assert "sin_lat, cos_lat = math.sin(lat), math.cos(lat)" in projection
    assert "sin_lon, cos_lon = math.sin(lon), math.cos(lon)" in projection
