#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Writes the icons (gui/icons/*.ico: the window, the tray, the installer):
# the logo, a diamond outline in the state's colour around a diamond, as
# the GUI's orb, at 16 to 256 px.  Standard library only; run it again
# after changing a colour (keep them as gui/canvas.h has them).
#
# Copyright (C) 2026 OpenVPN Inc.
# Author: Lev Stipakov <lev@lestisoftware.fi>

import os
import struct
import zlib

# outline, centre
STATES = {
    'disconnected': ((0x8A, 0x8F, 0x98), (0x8A, 0x8F, 0x98)),
    'connecting':   ((0xF0, 0xC0, 0x60), (0xF0, 0xA3, 0x5E)),
    'connected':    ((0x00, 0xFF, 0x9C), (0x28, 0xD8, 0xFF)),
}
SIZES = (16, 20, 24, 32, 40, 48, 64, 256)
SS = 4  # supersampling, per axis


def inside(px, py, c, r):
    return abs(px - c) + abs(py - c) <= r


def pixels(size, colours):
    """BGRA rows, top first"""
    edge, centre = colours
    c = size / 2
    r_out = size / 2 - 0.25
    # the outline at least 1.6 px, so it holds at 16 px
    r_in = r_out - max(1.6, size * 0.11)
    r_core = r_out * 0.43
    rows = []
    for y in range(size):
        row = b''
        for x in range(size):
            n_edge = n_core = 0
            for i in range(SS):
                for j in range(SS):
                    px, py = x + (i + 0.5) / SS, y + (j + 0.5) / SS
                    if inside(px, py, c, r_core):
                        n_core += 1
                    elif inside(px, py, c, r_out) and not inside(px, py, c, r_in):
                        n_edge += 1
            n = SS * SS
            a = (n_edge + n_core) / n
            if a == 0:
                row += b'\0\0\0\0'
                continue
            # the colour of what covers it, premultiplied not: BMP icons
            # take straight alpha
            rgb = [(edge[k] * n_edge + centre[k] * n_core) / (n_edge + n_core) for k in range(3)]
            row += bytes((int(rgb[2]), int(rgb[1]), int(rgb[0]), int(255 * a + 0.5)))
        rows.append(row)
    return rows


def png(size, colours):
    """The big one, compressed: Windows takes PNG in an icon"""
    def chunk(kind, data):
        return (struct.pack('>I', len(data)) + kind + data +
                struct.pack('>I', zlib.crc32(kind + data) & 0xffffffff))
    raw = b''
    for row in pixels(size, colours):
        rgba = b''.join(bytes((row[i + 2], row[i + 1], row[i], row[i + 3]))
                        for i in range(0, len(row), 4))
        raw += b'\0' + rgba
    return (b'\x89PNG\r\n\x1a\n' +
            chunk(b'IHDR', struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0)) +
            chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b''))


def image(size, colours):
    if size >= 256:
        return png(size, colours)
    pixels_ = b''.join(reversed(pixels(size, colours)))  # BMP: bottom-up
    mask_row = ((size + 31) // 32) * 4
    header = struct.pack('<IiiHHIIiiII', 40, size, size * 2, 1, 32, 0,
                         len(pixels_), 0, 0, 0, 0)
    return header + pixels_ + b'\0' * mask_row * size


def ico(colours):
    images = [image(s, colours) for s in SIZES]
    out = struct.pack('<HHH', 0, 1, len(images))
    offset = 6 + 16 * len(images)
    for s, data in zip(SIZES, images):
        out += struct.pack('<BBBBHHII', s % 256, s % 256, 0, 0, 1, 32,
                           len(data), offset)
        offset += len(data)
    return out + b''.join(images)


here = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'icons')
os.makedirs(here, exist_ok=True)
for name, colours in STATES.items():
    with open(os.path.join(here, name + '.ico'), 'wb') as f:
        f.write(ico(colours))
