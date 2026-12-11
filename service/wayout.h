// SPDX-License-Identifier: MPL-2.0
// uvpn-service: which way a server's packets leave the machine, outside the
// tunnel, from a route table given to it: no system calls, so the tests can
// hand it any network.  NetConfig feeds it the real table.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include <functional>
#include <vector>

namespace wayout {

bool same_addr(const SOCKADDR_INET &a, const SOCKADDR_INET &b);

// Is @a in @net/@prefix?
bool covers(const SOCKADDR_INET &net, int prefix, const SOCKADDR_INET &a);

// What a route's interface is now, for @family; false if it has none
struct Iface {
	bool connected = false;
	ULONG metric = 0;
};
using IfaceOf = std::function<bool(const NET_LUID &, ADDRESS_FAMILY, Iface *)>;

// The best route to @remote among @rows that does not use our adapter
// (@ours), and is not one of our own host routes (@own: what is to be
// checked against them), on a connected interface: the longest prefix,
// then the lowest metric (the route's plus its interface's).
bool best(const MIB_IPFORWARD_ROW2 *rows, ULONG n, const IfaceOf &iface, NET_LUID ours,
	  const std::vector<MIB_IPFORWARD_ROW2> &own, const SOCKADDR_INET &remote,
	  MIB_IPFORWARD_ROW2 *out);

// Has our host route @cur to a server gone stale: is there a way out
// (@way, null if none) by another interface or another gateway?  With no
// way out it is kept: there is nothing better.
bool stale(const MIB_IPFORWARD_ROW2 &cur, const MIB_IPFORWARD_ROW2 *way);

// Does the way out to @remote need a host route of ours?  Not when it is a
// host route already (not ours: left alone).
bool needs_host_route(const MIB_IPFORWARD_ROW2 &way, const SOCKADDR_INET &remote);

} // namespace wayout
