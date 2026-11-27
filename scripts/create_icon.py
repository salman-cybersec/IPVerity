"""Build the Windows ICO from the checked-in IPVerity PNG brand asset."""
from __future__ import annotations

import struct
from pathlib import Path


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    destination = root / "packaging"
    png_path = destination / "ipverity.png"
    ico_path = destination / "ipverity.ico"

    if not png_path.is_file():
        raise FileNotFoundError(f"Required brand icon is missing: {png_path}")

    image = png_path.read_bytes()
    if len(image) < 24 or image[:8] != b"\\x89PNG\\r\\n\\x1a\\n":
        raise RuntimeError(f"{png_path} is not a valid PNG image")

    width, height = struct.unpack(">II", image[16:24])
    if not (1 <= width <= 256 and 1 <= height <= 256):
        raise RuntimeError(
            f"Unsupported icon dimensions {width}x{height}; expected 1–256 pixels"
        )

    # PNG-compressed image payloads are supported by modern Windows ICO readers.
    header = struct.pack("<HHH", 0, 1, 1)
    directory = struct.pack(
        "<BBBBHHII",
        0 if width == 256 else width,
        0 if height == 256 else height,
        0,
        0,
        1,
        32,
        len(image),
        22,
    )
    ico_path.write_bytes(header + directory + image)
    print(f"Validated {png_path} ({width}x{height})")
    print(f"Created {ico_path}")


if __name__ == "__main__":
    main()
