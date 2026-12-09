#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Writes the tray icons (gui/icons/*.ico): a disc in the state's colour
# with a white ring, at 16, 24, 32 and 48 px.  Standard library only; run
# it again after changing a colour.

import os
import struct

STATES = {
    'disconnected': (0x80, 0x80, 0x80),
    'connecting':   (0xE0, 0x9A, 0x10),
    'connected':    (0x2E, 0xA0, 0x43),
}
SIZES = (16, 24, 32, 48)


def coverage(x, y, cx, cy, r):
    """Fraction of pixel (x, y) inside the circle, 4x4 supersampled."""
    inside = 0
    for i in range(4):
        for j in range(4):
            px, py = x + (i + 0.5) / 4, y + (j + 0.5) / 4
            inside += (px - cx) ** 2 + (py - cy) ** 2 <= r * r
    return inside / 16


def image(size, rgb):
    c = size / 2
    outer, ring = size / 2 - 0.5, size / 2 - 0.5 - max(1.5, size / 10)
    inner = ring - max(1.0, size / 12)
    rows = []
    for y in range(size - 1, -1, -1):  # BMP rows go bottom-up
        row = b''
        for x in range(size):
            a_out = coverage(x, y, c, c, outer)
            a_ring = coverage(x, y, c, c, ring)
            a_in = coverage(x, y, c, c, inner)
            # outer edge in the colour, then white ring, then the colour
            white = a_ring - a_in
            r, g, b = (int(rgb[k] * (1 - white) + 255 * white) for k in range(3))
            row += bytes((b, g, r, int(255 * a_out)))
        rows.append(row)
    pixels = b''.join(rows)
    mask_row = ((size + 31) // 32) * 4
    header = struct.pack('<IiiHHIIiiII', 40, size, size * 2, 1, 32, 0,
                         len(pixels), 0, 0, 0, 0)
    return header + pixels + b'\0' * mask_row * size


def ico(rgb):
    images = [image(s, rgb) for s in SIZES]
    out = struct.pack('<HHH', 0, 1, len(images))
    offset = 6 + 16 * len(images)
    for s, data in zip(SIZES, images):
        out += struct.pack('<BBBBHHII', s % 256, s % 256, 0, 0, 1, 32,
                           len(data), offset)
        offset += len(data)
    return out + b''.join(images)


here = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'icons')
os.makedirs(here, exist_ok=True)
for name, rgb in STATES.items():
    with open(os.path.join(here, name + '.ico'), 'wb') as f:
        f.write(ico(rgb))
