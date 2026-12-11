"""Write web/icon.svg and web/icon-192.png from one geometry. Standard library only.

usage: python3 tools/gen_icon.py

The mark: a 4 x 4 grid of bits on the dark Acuens tile, one cell in the accent.
The SVG has rounded corners; the PNG (apple-touch-icon) is a full square,
because iOS rounds it itself.
"""
import os
import struct
import zlib

WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "web")
BG, DIM, ON, ACCENT = (0x18, 0x17, 0x15), (0x36, 0x34, 0x2F), (0xF0, 0xEE, 0xE8), (0xD6, 0x8A, 0x50)
GRID = ["1011", "2110", "1101", "0101"]  # 1 = set bit, 2 = accent, 0 = clear bit
CELL, STEP, ORIGIN, RADIUS = 8, 12, 10, 2  # in the 64-unit view box


def cells():
    for r, row in enumerate(GRID):
        for c, v in enumerate(row):
            yield ORIGIN + c * STEP, ORIGIN + r * STEP, {"0": DIM, "1": ON, "2": ACCENT}[v]


def hexc(rgb):
    return "#%02x%02x%02x" % rgb


def svg():
    rects = "\n".join(
        f'  <rect x="{x}" y="{y}" width="{CELL}" height="{CELL}" rx="{RADIUS}" fill="{hexc(col)}"/>' for x, y, col in cells())
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">\n'
            f'  <rect width="64" height="64" rx="14" fill="{hexc(BG)}"/>\n{rects}\n</svg>\n')


def inside(px, py, x, y):
    """Point in a rounded square cell."""
    if not (x <= px <= x + CELL and y <= py <= y + CELL):
        return False
    cx = min(max(px, x + RADIUS), x + CELL - RADIUS)
    cy = min(max(py, y + RADIUS), y + CELL - RADIUS)
    return (px - cx) ** 2 + (py - cy) ** 2 <= RADIUS ** 2


def png(size=192, ss=4):
    scale = 64 / size
    shapes = list(cells())
    rows = []
    palette = {}
    for j in range(size):
        row = bytearray([0])  # filter: none
        for i in range(size):
            acc = [0, 0, 0]
            for sj in range(ss):
                for si in range(ss):
                    px, py = (i + (si + 0.5) / ss) * scale, (j + (sj + 0.5) / ss) * scale
                    col = BG
                    for x, y, c in shapes:
                        if inside(px, py, x, y):
                            col = c
                            break
                    for k in range(3):
                        acc[k] += col[k]
            rgb = tuple(round(a / ss / ss) for a in acc)
            if rgb not in palette:
                palette[rgb] = len(palette)
            row.append(palette[rgb])
        rows.append(bytes(row))
    assert len(palette) <= 256
    plte = b"".join(bytes(c) for c in sorted(palette, key=palette.get))

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 3, 0, 0, 0)  # 8-bit palette
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"PLTE", plte)
            + chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b""))


def main():
    with open(os.path.join(WEB, "icon.svg"), "w", encoding="ascii", newline="\n") as f:
        f.write(svg())
    data = png()
    with open(os.path.join(WEB, "icon-192.png"), "wb") as f:
        f.write(data)
    print(f"web/icon.svg, web/icon-192.png ({len(data)} bytes)")


if __name__ == "__main__":
    main()
