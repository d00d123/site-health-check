"""Generate the extension's PNG icons (a shield with a check mark) with no dependencies.

Usage: python3 scripts/make-icons.py
"""
import struct
import zlib
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "icons"
SHIELD = (5, 150, 105)  # emerald-600
CHECK = (255, 255, 255)
SS = 4  # supersampling for anti-aliasing


def in_shield(u, v):
    if v < 0.08 or v > 0.94:
        return False
    half = 0.38
    if abs(u - 0.5) > half:
        return False
    if v <= 0.55:
        # Top edge dips slightly toward the middle, like a classic shield
        return v >= 0.08 + 0.04 * (1 - ((u - 0.5) / half) ** 2)
    t = (v - 0.55) / 0.39
    return abs(u - 0.5) <= half * (1 - t ** 1.6)


def seg_dist(px, py, ax, ay, bx, by):
    dx, dy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    cx, cy = ax + t * dx, ay + t * dy
    return ((px - cx) ** 2 + (py - cy) ** 2) ** 0.5


def in_check(u, v, w):
    return min(seg_dist(u, v, 0.32, 0.50, 0.45, 0.63), seg_dist(u, v, 0.45, 0.63, 0.69, 0.37)) < w


def render(size):
    w = 0.07 if size <= 16 else 0.055
    rows = []
    for y in range(size):
        row = bytearray([0])  # filter type 0
        for x in range(size):
            acc = [0, 0, 0, 0]
            for sy in range(SS):
                for sx in range(SS):
                    u = (x + (sx + 0.5) / SS) / size
                    v = (y + (sy + 0.5) / SS) / size
                    if in_shield(u, v):
                        col = CHECK if in_check(u, v, w) else SHIELD
                        acc[0] += col[0]; acc[1] += col[1]; acc[2] += col[2]; acc[3] += 255
            n = SS * SS
            a = acc[3] / n
            if a:
                cov = acc[3] / 255
                row += bytes([round(acc[0] / cov), round(acc[1] / cov), round(acc[2] / cov), round(a)])
            else:
                row += bytes(4)
        rows.append(bytes(row))
    return b"".join(rows)


def png(size, raw):
    def chunk(tag, data):
        c = tag + data
        return struct.pack(">I", len(data)) + c + struct.pack(">I", zlib.crc32(c) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for s in (16, 32, 48, 128):
        (OUT / f"icon{s}.png").write_bytes(png(s, render(s)))
        print(f"wrote icons/icon{s}.png")
