#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Draws the example flavour's icon (icon.png, 256 px) and logo (logo.svg):
# a rounded square in an indigo to violet gradient holding a white hexagon
# ring, a node at its centre and three spokes to alternate corners.
# Standard library only; run it again after changing a shape or colour.
#
# Copyright (C) 2026 OpenVPN Inc.
# Author: Lev Stipakov <lev@lestisoftware.fi>

import math
import os
import struct
import zlib

SIZE = 256
SS = 4  # supersampling, per axis
TOP, BOTTOM = (0x2F, 0x6F, 0xEB), (0x7A, 0x3C, 0xF0)
C = SIZE / 2
HEX_R, HEX_W = 78, 15     # the ring: circumradius, stroke
NODE_R, SPOKE_W = 21, 11  # the centre node, the spokes
SQ3 = math.sqrt(3)


def in_badge(x, y, pad=8, rad=58):
    lo, hi = pad, SIZE - pad
    cx = min(max(x, lo + rad), hi - rad)
    cy = min(max(y, lo + rad), hi - rad)
    return (x - cx) ** 2 + (y - cy) ** 2 <= rad * rad


def in_hex(x, y, r):
    """inside a pointy-top hexagon of circumradius @r round the centre"""
    dx, dy = abs(x - C), abs(y - C)
    return dx <= r * SQ3 / 2 and dy <= r - dx / SQ3


def corners():
    """the spokes' ends: three alternate corners, on the ring's centre line"""
    r = HEX_R - HEX_W / SQ3
    return [(C + r * math.cos(math.radians(a)), C + r * math.sin(math.radians(a)))
            for a in (-90, 30, 150)]


def near_segment(x, y, a, b, w):
    (ax, ay), (bx, by) = a, b
    t = ((x - ax) * (bx - ax) + (y - ay) * (by - ay)) / ((bx - ax) ** 2 + (by - ay) ** 2)
    t = min(1, max(0, t))
    px, py = ax + t * (bx - ax), ay + t * (by - ay)
    return (x - px) ** 2 + (y - py) ** 2 <= (w / 2) ** 2


def white(x, y):
    ring = in_hex(x, y, HEX_R) and not in_hex(x, y, HEX_R - HEX_W * 2 / SQ3)
    node = (x - C) ** 2 + (y - C) ** 2 <= NODE_R ** 2
    spoke = any(near_segment(x, y, (C, C), k, SPOKE_W) for k in corners())
    return ring or node or spoke


def png():
    rows = b''
    for y in range(SIZE):
        rows += b'\x00'
        k = y / (SIZE - 1)
        bg = [round(TOP[i] + (BOTTOM[i] - TOP[i]) * k) for i in range(3)]
        for x in range(SIZE):
            cover = lit = 0
            for sy in range(SS):
                for sx in range(SS):
                    px, py = x + (sx + 0.5) / SS, y + (sy + 0.5) / SS
                    if in_badge(px, py):
                        cover += 1
                        lit += white(px, py)
            n = SS * SS
            if not cover:
                rows += b'\x00\x00\x00\x00'
                continue
            f = lit / cover  # white over the gradient, within the badge
            rgb = bytes(round(bg[i] + (255 - bg[i]) * f) for i in range(3))
            rows += rgb + bytes([round(255 * cover / n)])

    def chunk(t, b):
        return struct.pack('>I', len(b)) + t + b + struct.pack('>I', zlib.crc32(t + b) & 0xffffffff)
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', SIZE, SIZE, 8, 6, 0, 0, 0)) +
            chunk(b'IDAT', zlib.compress(rows, 9)) + chunk(b'IEND', b''))


def svg():
    hexagon = lambda r: ' '.join(f'{C + r * math.cos(math.radians(a)):.1f},{C + r * math.sin(math.radians(a)):.1f}'
                                 for a in range(-90, 270, 60))
    mid = HEX_R - HEX_W / SQ3  # the ring's centre line
    spokes = ''.join(f'<line x1="{C}" y1="{C}" x2="{x:.1f}" y2="{y:.1f}"/>' for x, y in corners())
    hx = lambda c: '#%02X%02X%02X' % c
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {SIZE} {SIZE}">'
            f'<defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1">'
            f'<stop offset="0" stop-color="{hx(TOP)}"/><stop offset="1" stop-color="{hx(BOTTOM)}"/>'
            f'</linearGradient></defs>'
            f'<rect x="8" y="8" width="{SIZE - 16}" height="{SIZE - 16}" rx="58" fill="url(#g)"/>'
            f'<polygon points="{hexagon(mid)}" fill="none" stroke="#fff" stroke-width="{HEX_W}" '
            f'stroke-linejoin="round"/>'
            f'<g stroke="#fff" stroke-width="{SPOKE_W}" stroke-linecap="round">{spokes}</g>'
            f'<circle cx="{C}" cy="{C}" r="{NODE_R}" fill="#fff"/></svg>\n')


if __name__ == '__main__':
    here = os.path.dirname(os.path.abspath(__file__))
    open(os.path.join(here, 'icon.png'), 'wb').write(png())
    open(os.path.join(here, 'logo.svg'), 'w', encoding='utf-8', newline='\n').write(svg())
