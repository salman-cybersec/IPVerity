"""Generate a PNG and Windows ICO using the same Qt brand artwork as the app."""
from __future__ import annotations

import os
import struct
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


def main() -> None:
    from PySide6.QtGui import QGuiApplication
    from ipverity.app import _create_window_icon

    application = QGuiApplication([])
    root = Path(__file__).resolve().parents[1]
    destination = root / "packaging"
    destination.mkdir(parents=True, exist_ok=True)
    pixmap = _create_window_icon().pixmap(256, 256)
    png_path = destination / "ipverity.png"
    if not pixmap.save(str(png_path), "PNG"):
        raise RuntimeError("Could not create packaging/ipverity.png")
    image = png_path.read_bytes()
    ico = (
        struct.pack("<HHH", 0, 1, 1)
        + struct.pack("<BBBBHHII", 0, 0, 0, 0, 1, 32, len(image), 22)
        + image
    )
    (destination / "ipverity.ico").write_bytes(ico)
    print(f"Created {png_path} and {destination / 'ipverity.ico'}")


if __name__ == "__main__":
    main()
