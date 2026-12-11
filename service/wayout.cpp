// SPDX-License-Identifier: MPL-2.0
// uvpn-service: which way a server's packets leave the machine (wayout.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "wayout.h"

#include <cstring>

namespace wayout {

bool same_addr(const SOCKADDR_INET &a, const SOCKADDR_INET &b)
{
	if (a.si_family != b.si_family)
		return false;
	if (a.si_family == AF_INET)
		return a.Ipv4.sin_addr.s_addr == b.Ipv4.sin_addr.s_addr;
	return !memcmp(&a.Ipv6.sin6_addr, &b.Ipv6.sin6_addr, sizeof(a.Ipv6.sin6_addr));
}

bool covers(const SOCKADDR_INET &net, int prefix, const SOCKADDR_INET &a)
{
	if (net.si_family != a.si_family)
		return false;
	const BYTE *n, *x;
	int bits;
	if (a.si_family == AF_INET) {
		n = (const BYTE *)&net.Ipv4.sin_addr;
		x = (const BYTE *)&a.Ipv4.sin_addr;
		bits = 32;
	} else {
		n = (const BYTE *)&net.Ipv6.sin6_addr;
		x = (const BYTE *)&a.Ipv6.sin6_addr;
		bits = 128;
	}
	if (prefix < 0 || prefix > bits)
		return false;
	int full = prefix / 8, rest = prefix % 8;
	if (memcmp(n, x, full))
		return false;
	if (!rest)
		return true;
	BYTE mask = (BYTE)(0xff << (8 - rest));
	return (n[full] & mask) == (x[full] & mask);
}

bool best(const MIB_IPFORWARD_ROW2 *rows, ULONG n, const IfaceOf &iface, NET_LUID ours,
	  const std::vector<MIB_IPFORWARD_ROW2> &own, const SOCKADDR_INET &remote,
	  MIB_IPFORWARD_ROW2 *out)
{
	bool found = false;
	ULONG best_metric = 0;
	for (ULONG i = 0; i < n; i++) {
		const MIB_IPFORWARD_ROW2 &r = rows[i];
		if (r.InterfaceLuid.Value == ours.Value || r.Loopback ||
		    !covers(r.DestinationPrefix.Prefix, r.DestinationPrefix.PrefixLength, remote))
			continue;
		bool mine = false;
		for (auto &b : own)
			mine |= b.InterfaceLuid.Value == r.InterfaceLuid.Value &&
				b.DestinationPrefix.PrefixLength == r.DestinationPrefix.PrefixLength &&
				same_addr(b.DestinationPrefix.Prefix, r.DestinationPrefix.Prefix);
		if (mine)
			continue;
		Iface ifc;
		if (!iface(r.InterfaceLuid, remote.si_family, &ifc) || !ifc.connected)
			continue;
		ULONG metric = r.Metric + ifc.metric;
		if (!found || r.DestinationPrefix.PrefixLength > out->DestinationPrefix.PrefixLength ||
		    (r.DestinationPrefix.PrefixLength == out->DestinationPrefix.PrefixLength &&
		     metric < best_metric)) {
			*out = r;
			best_metric = metric;
			found = true;
		}
	}
	return found;
}

bool stale(const MIB_IPFORWARD_ROW2 &cur, const MIB_IPFORWARD_ROW2 *way)
{
	return way && !(cur.InterfaceLuid.Value == way->InterfaceLuid.Value &&
			same_addr(cur.NextHop, way->NextHop));
}

bool needs_host_route(const MIB_IPFORWARD_ROW2 &way, const SOCKADDR_INET &remote)
{
	return way.DestinationPrefix.PrefixLength != (remote.si_family == AF_INET6 ? 128 : 32);
}

} // namespace wayout
