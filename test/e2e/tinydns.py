#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Minimal authoritative DNS for a test: answers A/AAAA for the given names, NXDOMAIN
# for other names in the zone, REFUSED outside it.  usage: tinydns.py BIND_V4 BIND_V6 ZONE NAME=V4,V6 ...
#
# Copyright (C) 2026 OpenVPN Inc.
# Author: Lev Stipakov <lev@lestisoftware.fi>
import socket, struct, sys, threading, ipaddress, os, traceback
bind4, bind6, zone = sys.argv[1], sys.argv[2], sys.argv[3].lower().rstrip('.')
recs = {}
for a in sys.argv[4:]:
    n, v = a.split('='); v4, v6 = v.split(','); recs[n.lower().rstrip('.')] = (v4, v6)
def qname(d, o):
    parts = []
    while d[o]: l = d[o]; parts.append(d[o+1:o+1+l].decode()); o += 1 + l
    return '.'.join(parts).lower(), o + 1
def answer(d, peer):
    tid, flags = struct.unpack('>HH', d[:4]); name, o = qname(d, 12); qt, qc = struct.unpack('>HH', d[o:o+4]); q = d[12:o+4]
    an = b''; rcode = 0
    if not (name == zone or name.endswith('.' + zone)): rcode = 5
    elif name in recs:
        v4, v6 = recs[name]
        if qt == 1: an = b'\xc0\x0c' + struct.pack('>HHIH', 1, 1, 60, 4) + ipaddress.IPv4Address(v4).packed
        if qt == 28: an = b'\xc0\x0c' + struct.pack('>HHIH', 28, 1, 60, 16) + ipaddress.IPv6Address(v6).packed
    else: rcode = 3
    hdr = struct.pack('>HHHHHH', tid, 0x8400 | (flags & 0x0100) | rcode, 1, 1 if an else 0, 0, 0)
    print(f'{name} type {qt} from {peer[0]} -> rcode {rcode} answers {1 if an else 0}', flush=True)
    return hdr + q + an
def serve(fam, addr):
    s = socket.socket(fam, socket.SOCK_DGRAM)
    # IP_FREEBIND / IPV6_FREEBIND: bind before the tunnel has the address (Linux)
    s.setsockopt(socket.IPPROTO_IP if fam == socket.AF_INET else socket.IPPROTO_IPV6,
                 15 if fam == socket.AF_INET else 78, 1)
    s.bind((addr, 53)); print(f'tinydns: listening on {addr}', flush=True)
    while True:
        d, peer = s.recvfrom(512)
        try: s.sendto(answer(d, peer), peer)
        except Exception as e: print('bad query', e, flush=True)
def run(fam, addr):
    # one listener failing ends the process: systemd restarts it, rather
    # than half a DNS server going on quietly
    try: serve(fam, addr)
    except BaseException: traceback.print_exc(); sys.stdout.flush(); os._exit(1)
threading.Thread(target=run, args=(socket.AF_INET6, bind6), daemon=True).start()
run(socket.AF_INET, bind4)
