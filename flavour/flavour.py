# SPDX-License-Identifier: MPL-2.0
# The flavour: a build's branding and mode, from one flavour.json and its
# assets (uvpn's docs/GUI-CONTRACT.md, "The flavour file").  Checks the file
# with the contract's rules, then writes what the build takes from it:
#
#   flavour.py gen DIR OUTDIR [DEPFILE]
#                               flavour.h (the GUI's), flavour.rc (its logo
#                               and icon), flavour.iss (the installer's);
#                               DEPFILE names the files they come from
#   flavour.py vectors FILE     run the contract's flavour.json vectors
#
# A file the rules refuse fails the build, naming the key at fault.
#
# Copyright (C) 2026 OpenVPN Inc.
# Author: Lev Stipakov <lev@lestisoftware.fi>

import hashlib
import json
import os
import re
import struct
import sys
import uuid
from urllib.parse import urlsplit

# The English defaults, and every text key a flavour may set
TEXTS = {
    'sign_in': 'Sign in',
    'sign_out': 'Sign out',
    'remove_device': 'Remove this device',
    'remove_confirm': 'Remove this device? It will need to be set up again the next time you sign in.',
    'remove_confirm_ok': 'Remove',
    'removing': 'Removing this device…',
    'set_up': 'Sign in to set up this device.',
    'signed_out': 'Signed out.',
    'connect': 'Connect',
    'disconnect': 'Disconnect',
    'cancel': 'Cancel',
    'signing_in': 'Signing in…',
    'connecting': 'Connecting…',
    'disconnecting': 'Disconnecting…',
    'in_use': 'In use by another user',
    'unavailable': 'Not available in this session.',
    'not_set_up': 'This app is not set up on this computer. Ask your administrator.',
    'starting': 'Starting\u2026',
    'error.generic': 'Something went wrong.',
    'error.network': 'Cannot reach the server. Check your connection.',
    'error.denied': 'The sign-in was refused.',
    'error.revoked': 'This device was removed. Sign in again.',
    'error.device': 'This device was not accepted.',
    'error.timeout': 'There was no answer. Try again.',
    'error.server': 'The server failed. Try again later.',
    'error.cancelled': '',
    'reason.user': '',
    'reason.signed-out': 'Signed out.',
    'reason.error': 'The connection stopped because of an error.',
    'reason.suspended': 'Your organisation has paused your access.',
    'reason.posture': 'This device does not meet your organisation\'s requirements.',
}
COLOURS = ('accent', 'background', 'text', 'orb-on', 'orb-off')
MODES = ('vanilla', 'managed')

# what STATUS.md's cleaning drops
DROP = re.compile('[\x00-\x1f\x7f-\x9f؜​-‏‪-‮⁠-⁩﻿]')


class Refused(Exception):
    def __init__(self, key, why):
        super().__init__(f'{key}: {why}')
        self.key = key


def text(v, key, lo, hi, one_line=True):
    if not isinstance(v, str):
        raise Refused(key, 'not a string')
    if one_line and ('\n' in v or '\r' in v):
        raise Refused(key, 'more than one line')
    n = len(DROP.sub('', v.replace('\t', ' ')))
    if not lo <= n <= hi:
        raise Refused(key, f'{n} characters, not {lo} to {hi}')
    return v


def check(f):
    """The values a GUI takes from flavour file @f, or Refused"""
    if not isinstance(f, dict):
        raise Refused('format', 'not an object')
    if f.get('format') != 1 or isinstance(f.get('format'), bool):
        raise Refused('format', 'not 1')
    fid = f.get('id')
    if not isinstance(fid, str) or not re.fullmatch('[a-z0-9-]{1,32}', fid):
        raise Refused('id', 'not [a-z0-9-]{1,32}')
    product = text(f.get('product'), 'product', 1, 32)
    mode = f.get('mode', 'vanilla')
    if mode not in MODES:
        raise Refused('mode', 'not vanilla or managed')

    assets = f.get('assets', {})
    if not isinstance(assets, dict):
        raise Refused('assets', 'not an object')
    got = {}
    for k in ('logo', 'icon'):
        v = assets.get(k)
        if v is None:
            if mode == 'managed':
                raise Refused(f'assets.{k}', 'required in managed mode')
            got[k] = None
            continue
        if not isinstance(v, str) or not re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9._-]*\.(svg|png)', v):
            raise Refused(f'assets.{k}', 'not a .svg or .png file name in the flavour\'s folder')
        got[k] = v

    colours = f.get('colours', {})
    if not isinstance(colours, dict):
        raise Refused('colours', 'not an object')
    cols = {}
    for k in COLOURS:
        if k in colours:
            v = colours[k]
            if not isinstance(v, str) or not re.fullmatch('#[0-9A-Fa-f]{6}', v):
                raise Refused(f'colours.{k}', 'not #RRGGBB')
            cols[k] = v

    texts = f.get('texts', {})
    if not isinstance(texts, dict):
        raise Refused('texts', 'not an object')
    flat = {}
    for k, v in texts.items():
        if k in ('error', 'reason'):
            if not isinstance(v, dict):
                raise Refused(f'texts.{k}', 'not an object')
            for c, t in v.items():
                flat[f'{k}.{c}'] = t
        else:
            flat[k] = v
    out = dict(TEXTS)
    for k, v in flat.items():
        known = k in TEXTS or re.fullmatch(r'(error|reason)\.[a-z0-9-]{1,32}', k)
        if not known:
            continue  # a key of a later contract
        text(v, f'texts.{k}', 1, 128)
        if '{' in v or '}' in v:
            raise Refused(f'texts.{k}', 'a placeholder: texts have none')
        out[k] = v

    support = f.get('support')
    if support is not None:
        if not isinstance(support, str):
            raise Refused('support', 'not a string')
        u = urlsplit(support)
        if u.scheme.lower() != 'https' or not u.hostname or not support.lower().startswith('https://'):
            raise Refused('support', 'not https:// with a host name')

    return {'id': fid, 'product': product, 'mode': mode, 'logo': got['logo'],
            'icon': got['icon'], 'colours': cols, 'texts': out, 'support': support}


def c_str(s):
    out = '"'
    for b in s.encode('utf-8'):
        out += chr(b) if 0x20 <= b < 0x7f and chr(b) not in '"\\?' else f'\\x{b:02x}""'
    return out + '"'


def w_str(s):
    out = 'L"'
    for ch in s:
        o = ord(ch)
        if ch in '"\\?':
            out += '\\' + ch
        elif 0x20 <= o < 0x7f:
            out += ch
        elif o <= 0xffff:
            out += f'\\u{o:04x}'
        else:
            out += f'\\U{o:08x}'
    return out + '"'


def png_ico(png, ico):
    """An .ico holding @png as is (Windows Vista and later read PNG entries)"""
    data = open(png, 'rb').read()
    if data[:8] != b'\x89PNG\r\n\x1a\n':
        raise Refused('assets.icon', 'not a PNG file')
    w, h = struct.unpack('>II', data[16:24])
    if w != h or w > 256:
        raise Refused('assets.icon', f'{w}x{h}: the icon must be square, at most 256')
    hdr = struct.pack('<HHH', 0, 1, 1)
    ent = struct.pack('<BBBBHHII', w % 256, h % 256, 0, 0, 1, 32, len(data), 6 + 16)
    with open(ico, 'wb') as o:
        o.write(hdr + ent + data)


def gen(src, outdir, depfile=None):
    path = os.path.join(src, 'flavour.json')
    try:
        fl = check(json.load(open(path, encoding='utf-8')))
        for k in ('logo', 'icon'):
            if fl[k] and not os.path.isfile(os.path.join(src, fl[k])):
                raise Refused(f'assets.{k}', f'{fl[k]}: no such file')
        if fl['icon'] and not fl['icon'].endswith('.png'):
            raise Refused('assets.icon', 'the Windows build needs a PNG icon')
    except Refused as e:
        sys.exit(f'{path}: refused: {e}')
    except ValueError as e:
        sys.exit(f'{path}: not JSON: {e}')

    def colour(k, default):
        v = fl['colours'].get(k)
        return f'0x{v[1:].lower()}' if v else default

    h = ['// Generated by flavour/flavour.py from ' + os.path.basename(os.path.abspath(src)) +
         '/flavour.json: do not edit', '#pragma once', '', '#include <cstdint>', '',
         'namespace flavour {', '',
         f'constexpr char ID[] = {c_str(fl["id"])};',
         f'constexpr char PRODUCT[] = {c_str(fl["product"])};',
         f'constexpr wchar_t PRODUCT_W[] = {w_str(fl["product"])};',
         f'constexpr bool MANAGED = {"true" if fl["mode"] == "managed" else "false"};',
         f'constexpr bool HAS_LOGO = {"true" if fl["logo"] else "false"};',
         f'constexpr bool LOGO_SVG = {"true" if (fl["logo"] or "").endswith(".svg") else "false"};',
         f'constexpr bool HAS_ICON = {"true" if fl["icon"] else "false"};',
         f'constexpr char SUPPORT[] = {c_str(fl["support"] or "")};',
         '',
         '// colours, 0xRRGGBB; uvpn\'s where the flavour sets none',
         f'constexpr uint32_t ACCENT = {colour("accent", "0x00ff9c")};',
         f'constexpr uint32_t ORB_ON = {colour("orb-on", colour("accent", "0x00ff9c"))};',
         f'constexpr uint32_t ORB_OFF = {colour("orb-off", "0x8a8f98")};',
         f'constexpr uint32_t TEXT = {colour("text", "0xffffff")};',
         f'constexpr bool HAS_BACKGROUND = {"true" if "background" in fl["colours"] else "false"};',
         f'constexpr uint32_t BACKGROUND = {colour("background", "0x000000")};',
         '',
         '// the texts, the flavour\'s over the defaults: key, text',
         'struct Text {', '\tconst char *key, *text;', '};',
         'constexpr Text TEXTS[] = {']
    h += [f'\t{{{c_str(k)}, {c_str(v)}}},' for k, v in sorted(fl['texts'].items())]
    h += ['};', '', '} // namespace flavour', '']
    os.makedirs(outdir, exist_ok=True)

    def write(name, body):
        p = os.path.join(outdir, name)
        if not os.path.exists(p) or open(p, encoding='utf-8').read() != body:
            with open(p, 'w', encoding='utf-8', newline='\n') as o:
                o.write(body)

    write('flavour.h', '\n'.join(h))

    # the assets' digests: a new logo or icon changes flavour.rc, and so
    # rebuilds the resources that embed it by path
    rc = ['// Generated by flavour/flavour.py: do not edit']
    for k in ('logo', 'icon'):
        if fl[k]:
            with open(os.path.join(src, fl[k]), 'rb') as f:
                rc.append(f'// {k} sha256 {hashlib.sha256(f.read()).hexdigest()}')
    if fl['logo']:
        rc.append(f'IDR_LOGO RCDATA "{os.path.abspath(os.path.join(src, fl["logo"])).replace(os.sep, "/")}"')
    icon = None
    if fl['icon']:
        icon = os.path.join(outdir, 'flavour.ico')
        png_ico(os.path.join(src, fl['icon']), icon)
        rc.append(f'IDI_FLAVOUR ICON "{os.path.abspath(icon).replace(os.sep, "/")}"')
    write('flavour.rc', '\n'.join(rc) + '\n')

    # the installer: a flavour of its own is its own product, its own AppId
    app_id = '{{6F1B8F2C-5C4E-4E7A-9D0B-2A7C3E9F41D6}' if fl['id'] == 'uvpn' else \
        '{{' + str(uuid.uuid5(uuid.NAMESPACE_URL, 'uvpn-flavour:' + fl['id'])).upper() + '}'
    iss = ['; Generated by flavour/flavour.py: do not edit',
           f'#define FlavourId "{fl["id"]}"',
           f'#define FlavourProduct "{fl["product"].replace(chr(34), "")}"',
           f'#define FlavourAppId "{app_id}"']
    if icon:
        iss.append(f'#define FlavourIcon "{os.path.abspath(icon)}"')
    write('flavour.iss', '\n'.join(iss) + '\n')

    if depfile:
        def make_path(p):
            return os.path.abspath(p).replace(os.sep, '/').replace(' ', '\\ ')
        deps = [path] + [os.path.join(src, fl[k]) for k in ('logo', 'icon') if fl[k]]
        target = os.path.relpath(os.path.join(outdir, 'flavour.h')).replace(os.sep, '/')
        with open(depfile, 'w', encoding='utf-8', newline='\n') as o:
            o.write(target.replace(' ', '\\ ') + ': ' + ' '.join(make_path(d) for d in deps) + '\n')


def vectors(path):
    cases = json.load(open(path, encoding='utf-8'))['cases']
    bad = 0
    for c in cases:
        try:
            got = check(c['json'])
            if 'refused' in c:
                print(f'FAIL {c["name"]}: taken, expected refused at {c["refused"]}')
                bad += 1
                continue
            for k, v in c['ok'].items():
                g = got.get(k)
                if k == 'texts':
                    miss = {t: s for t, s in v.items() if got['texts'].get(t) != s}
                    if miss:
                        print(f'FAIL {c["name"]}: texts {miss}')
                        bad += 1
                elif g != v:
                    print(f'FAIL {c["name"]}: {k} is {g!r}, expected {v!r}')
                    bad += 1
        except Refused as e:
            if c.get('refused') != e.key:
                print(f'FAIL {c["name"]}: refused at {e.key}, expected {c.get("refused", "taken")}')
                bad += 1
    print(f'{len(cases) - bad} of {len(cases)} flavour cases passed')
    return 1 if bad else 0


if __name__ == '__main__':
    if len(sys.argv) in (4, 5) and sys.argv[1] == 'gen':
        gen(*sys.argv[2:])
    elif len(sys.argv) == 3 and sys.argv[1] == 'vectors':
        sys.exit(vectors(sys.argv[2]))
    else:
        sys.exit(__doc__ or 'flavour.py gen DIR OUTDIR | vectors FILE')
