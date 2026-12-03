#!/usr/bin/env python3
"""Replace the stock missing-cover glyph with a static M30 red waveform."""
from __future__ import annotations
import hashlib
import struct
import sys
from pathlib import Path

TABLE_OFFSET = 0x400
RESOURCE = 0
EXPECTED = (0x840, 45000, 150)
EXPECTED_RESOURCE_OFFSETS = (0x840, 0x850)
EXPECTED_RESOURCE_SHA256 = (
    "8213347c2ed4c8170062c5781397ca354278c7ded6377320dee1b35294c12ef4"
)
WIDTH = HEIGHT = 150
EXPECTED_FORMAT_FLAGS = 0x0002
ASSET_PATH = Path(__file__).resolve().parent / "assets/m30-waveform-v3-150.ppm"
ASSET_SHA256 = "35decc2d59b41921e984a631aa5d0dcc60c55bcd0dd19ec9fb4ad3cd5e65046e"


def rgb565(r: int, g: int, b: int) -> int:
    return ((r * 31 // 255) << 11) | ((g * 63 // 255) << 5) | (b * 31 // 255)


def render() -> tuple[bytes, bytes]:
    ppm = ASSET_PATH.read_bytes()
    if hashlib.sha256(ppm).hexdigest() != ASSET_SHA256:
        raise SystemExit(f"waveform asset SHA-256 mismatch: {ASSET_PATH}")

    header = f"P6\n{WIDTH} {HEIGHT}\n255\n".encode("ascii")
    if not ppm.startswith(header):
        raise SystemExit(f"unexpected waveform PPM header: {ASSET_PATH}")

    rgb = ppm[len(header) :]
    if len(rgb) != WIDTH * HEIGHT * 3:
        raise SystemExit(f"unexpected waveform pixel data size: {len(rgb)}")

    pixels = bytearray(WIDTH * HEIGHT * 2)
    for pixel_index in range(WIDTH * HEIGHT):
        red, green, blue = rgb[pixel_index * 3 : pixel_index * 3 + 3]
        struct.pack_into("<H", pixels, pixel_index * 2, rgb565(red, green, blue))

    return bytes(pixels), ppm


def patch(
    src: Path,
    dst: Path,
    preview: Path,
    validate_source: bool = True,
) -> None:
    source_path = src.resolve()
    destination_path = dst.resolve()
    preview_path = preview.resolve()
    same_file_as_source = preview.exists() and preview.samefile(src)
    same_file_as_destination = (
        preview.exists() and dst.exists() and preview.samefile(dst)
    )
    if (
        preview_path in (source_path, destination_path)
        or same_file_as_source
        or same_file_as_destination
    ):
        raise ValueError("preview path must differ from source and patched resource paths")

    original = src.read_bytes()
    off, size, fmt, _ = struct.unpack_from(
        "<IIII",
        original,
        TABLE_OFFSET + RESOURCE * 16,
    )
    width = fmt >> 16
    if (
        size != EXPECTED[1]
        or width != EXPECTED[2]
        or off not in EXPECTED_RESOURCE_OFFSETS
        or fmt & 0xFFFF != EXPECTED_FORMAT_FLAGS
    ):
        raise SystemExit(
            "unexpected missing-cover resource: "
            f"{(off, size, width, fmt & 0xFFFF)!r}"
        )

    if off + size > len(original):
        raise SystemExit("missing-cover resource payload is outside music.sty")

    if validate_source:
        resource_sha256 = hashlib.sha256(original[off:off + size]).hexdigest()
        if resource_sha256 != EXPECTED_RESOURCE_SHA256:
            raise SystemExit(
                "unexpected missing-cover resource payload: "
                f"sha256={resource_sha256}"
            )

    pixels, ppm = render()
    if len(pixels) != size:
        raise AssertionError('rendered bitmap size mismatch')
    data = bytearray(original)
    data[off:off + size] = pixels
    dst.parent.mkdir(parents=True, exist_ok=True)
    preview.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(data)
    preview.write_bytes(ppm)
    if len(data) != len(original):
        raise AssertionError('resource size changed')
    changed = sum(a != b for a, b in zip(original, data))
    print(f'music.sty missing-cover bitmap replaced: {WIDTH}x{HEIGHT}, {changed} changed bytes')
    print(f'wrote {dst} and preview {preview}')


if __name__ == '__main__':
    if len(sys.argv) != 4:
        raise SystemExit('usage: patch_default_art.py INPUT_MUSIC.STY OUTPUT_MUSIC.STY PREVIEW.PPM')
    patch(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]))
