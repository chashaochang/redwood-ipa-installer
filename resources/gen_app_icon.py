#!/usr/bin/env python3
"""Pure-stdlib PNG generator for RedwoodIPAInstaller.app (120x120 @2x & 180x180 @3x).

Generates opaque rounded-friendly square icons (iOS SpringBoard applies the squircle mask).
Zero Pillow or external image library dependencies.
"""
from __future__ import annotations

import argparse
import math
import struct
import zlib
from pathlib import Path


def _png_chunk(tag: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)


def _encode_rgba_png(width: int, height: int, rgba: bytearray) -> bytes:
    stride = width * 4
    raw = bytearray((stride + 1) * height)
    for y in range(height):
        raw[y * (stride + 1)] = 0  # Filter type 0 (None)
        src_off = y * stride
        dst_off = y * (stride + 1) + 1
        raw[dst_off : dst_off + stride] = rgba[src_off : src_off + stride]

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def _clamp01(v: float) -> float:
    return 0.0 if v < 0.0 else (1.0 if v > 1.0 else v)


def _smoothstep(edge0: float, edge1: float, x: float) -> float:
    t = _clamp01((x - edge0) / (edge1 - edge0))
    return t * t * (3.0 - 2.0 * t)


def _sd_round_box(px: float, py: float, bx: float, by: float, r: float) -> float:
    qx = abs(px) - bx + r
    qy = abs(py) - by + r
    dx = max(qx, 0.0)
    dy = max(qy, 0.0)
    return math.hypot(dx, dy) + min(max(qx, qy), 0.0) - r


def _sd_segment(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    pax = px - ax
    pay = py - ay
    bax = bx - ax
    bay = by - ay
    denom = bax * bax + bay * bay
    h = _clamp01((pax * bax + pay * bay) / denom) if denom > 0.0 else 0.0
    return math.hypot(pax - bax * h, pay - bay * h)


def render_icon(size: int) -> bytes:
    rgba = bytearray(size * size * 4)
    inv = 1.0 / float(size)
    aa = 1.35 * inv

    for y in range(size):
        ny = (float(y) + 0.5) * inv - 0.5
        for x in range(size):
            nx = (float(x) + 0.5) * inv - 0.5

            # Vivid iOS blue-indigo diagonal gradient background (opaque for SpringBoard mask)
            t = _clamp01(0.5 * (nx + 0.5) + 0.5 * (ny + 0.5))
            radial = _clamp01(1.0 - math.hypot(nx * 0.9, ny * 0.9) * 0.75)
            r = 18.0 + 38.0 * (1.0 - t) + 22.0 * radial
            g = 96.0 + 82.0 * (1.0 - t) + 18.0 * radial
            b = 232.0 + 18.0 * (1.0 - t)

            # Frosted inner package card
            d_box = _sd_round_box(nx, ny + 0.015, 0.28, 0.28, 0.075)
            box_fill = 1.0 - _smoothstep(-aa, aa, d_box)
            box_ring = 1.0 - _smoothstep(0.0, aa * 1.4, abs(d_box) - 0.012)
            r = r * (1.0 - 0.16 * box_fill) + 255.0 * (0.16 * box_fill)
            g = g * (1.0 - 0.16 * box_fill) + 255.0 * (0.16 * box_fill)
            b = b * (1.0 - 0.16 * box_fill) + 255.0 * (0.16 * box_fill)

            # Crisp white download arrow + tray glyph
            stroke = 0.030
            d_shaft = _sd_segment(nx, ny, 0.0, -0.14, 0.0, 0.08) - stroke
            d_left = _sd_segment(nx, ny, -0.105, -0.015, 0.0, 0.095) - stroke
            d_right = _sd_segment(nx, ny, 0.105, -0.015, 0.0, 0.095) - stroke
            d_tray = _sd_segment(nx, ny, -0.135, 0.165, 0.135, 0.165) - (stroke * 0.9)
            d_glyph = min(d_shaft, d_left, d_right, d_tray)
            glyph_alpha = max(1.0 - _smoothstep(-aa, aa, d_glyph), 0.72 * box_ring)

            r = r * (1.0 - glyph_alpha) + 255.0 * glyph_alpha
            g = g * (1.0 - glyph_alpha) + 255.0 * glyph_alpha
            b = b * (1.0 - glyph_alpha) + 255.0 * glyph_alpha

            off = (y * size + x) * 4
            rgba[off + 0] = int(_clamp01(r / 255.0) * 255.0 + 0.5)
            rgba[off + 1] = int(_clamp01(g / 255.0) * 255.0 + 0.5)
            rgba[off + 2] = int(_clamp01(b / 255.0) * 255.0 + 0.5)
            rgba[off + 3] = 255

    return _encode_rgba_png(size, size, rgba)


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate app icons for RedwoodIPAInstaller.app")
    ap.add_argument("--out-dir", required=True, help="Output directory (.app bundle)")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    for fname, sz in (("AppIcon60x60@2x.png", 120), ("AppIcon60x60@3x.png", 180)):
        p = out_dir / fname
        p.write_bytes(render_icon(sz))
        print(f"generated {p} ({sz}x{sz}, {p.stat().st_size} B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
