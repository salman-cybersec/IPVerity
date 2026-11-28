"""Generate matching PNG and multi-resolution Windows ICO brand assets."""
from __future__ import annotations

import os
import struct
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


def _png_bytes(pixmap) -> bytes:
    from PySide6.QtCore import QByteArray, QBuffer, QIODevice

    payload = QByteArray()
    buffer = QBuffer(payload)
    if not buffer.open(QIODevice.OpenModeFlag.WriteOnly):
        raise RuntimeError("Could not open in-memory icon buffer")
    if not pixmap.save(buffer, "PNG"):
        raise RuntimeError("Could not encode icon image")
    buffer.close()
    return bytes(payload)


def _write_multisize_ico(icon, path: Path) -> None:
    """Write one ICO containing crisp PNG-backed entries at common Windows sizes."""
    sizes = (16, 24, 32, 48, 64, 128, 256)
    images: list[bytes] = []
    entries: list[bytes] = []
    offset = 6 + 16 * len(sizes)

    for size in sizes:
        pixmap = icon.pixmap(size, size)
        if pixmap.isNull():
            raise RuntimeError(f"Could not render {size}x{size} icon")
        image = _png_bytes(pixmap)
        images.append(image)
        dimension = 0 if size == 256 else size
        entries.append(
            struct.pack(
                "<BBBBHHII",
                dimension, dimension, 0, 0, 1, 32, len(image), offset,
            )
        )
        offset += len(image)

    header = struct.pack("<HHH", 0, 1, len(sizes))
    path.write_bytes(header + b"".join(entries) + b"".join(images))


def main() -> None:
    from PySide6.QtGui import QGuiApplication
    from ipverity.app import _create_window_icon

    application = QGuiApplication([])
    root = Path(__file__).resolve().parents[1]
    destination = root / "packaging"
    destination.mkdir(parents=True, exist_ok=True)

    icon = _create_window_icon()
    pixmap = icon.pixmap(256, 256)
    png_path = destination / "ipverity.png"
    if not pixmap.save(str(png_path), "PNG"):
        raise RuntimeError("Could not create packaging/ipverity.png")

    ico_path = destination / "ipverity.ico"
    _write_multisize_ico(icon, ico_path)
    print(f"Created {png_path} and multi-resolution {ico_path} ({', '.join(map(str, (16, 24, 32, 48, 64, 128, 256)))})")


if __name__ == "__main__":
    main()
