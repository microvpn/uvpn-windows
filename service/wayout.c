/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: which way a server's packets leave the machine (wayout.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "wayout.h"

#include <string.h>

bool wayout_same_addr(const SOCKADDR_INET *a, const SOCKADDR_INET *b)
{
	if (a->si_family != b->si_family)
		return false;
	if (a->si_family == AF_INET)
		return a->Ipv4.sin_addr.s_addr == b->Ipv4.sin_addr.s_addr;
	return !memcmp(&a->Ipv6.sin6_addr, &b->Ipv6.sin6_addr, sizeof(a->Ipv6.sin6_addr));
}

bool wayout_covers(const SOCKADDR_INET *net, int prefix, const SOCKADDR_INET *a)
{
	const BYTE *n, *x;
	int bits, full, rest;
	BYTE mask;

	if (net->si_family != a->si_family)
		return false;
	if (a->si_family == AF_INET) {
		n = (const BYTE *)&net->Ipv4.sin_addr;
		x = (const BYTE *)&a->Ipv4.sin_addr;
		bits = 32;
	} else {
		n = (const BYTE *)&net->Ipv6.sin6_addr;
		x = (const BYTE *)&a->Ipv6.sin6_addr;
		bits = 128;
	}
	if (prefix < 0 || prefix > bits)
		return false;
	full = prefix / 8;
	rest = prefix % 8;
	if (memcmp(n, x, full))
		return false;
	if (!rest)
		return true;
	mask = (BYTE)(0xff << (8 - rest));
	return (n[full] & mask) == (x[full] & mask);
}

static bool is_own(const MIB_IPFORWARD_ROW2 *r, const MIB_IPFORWARD_ROW2 *own, int nown)
{
	for (int i = 0; i < nown; i++)
		if (own[i].InterfaceLuid.Value == r->InterfaceLuid.Value &&
		    own[i].DestinationPrefix.PrefixLength == r->DestinationPrefix.PrefixLength &&
		    wayout_same_addr(&own[i].DestinationPrefix.Prefix, &r->DestinationPrefix.Prefix))
			return true;
	return false;
}

static const MIB_IPINTERFACE_ROW *iface_of(const MIB_IPINTERFACE_ROW *ifaces, ULONG n,
					   NET_LUID luid, ADDRESS_FAMILY family)
{
	for (ULONG i = 0; i < n; i++)
		if (ifaces[i].InterfaceLuid.Value == luid.Value && ifaces[i].Family == family)
			return &ifaces[i];
	return NULL;
}

bool wayout_best(const MIB_IPFORWARD_ROW2 *routes, ULONG nroutes,
		 const MIB_IPINTERFACE_ROW *ifaces, ULONG nifaces, NET_LUID ours,
		 const MIB_IPFORWARD_ROW2 *own, int nown, const SOCKADDR_INET *remote,
		 MIB_IPFORWARD_ROW2 *best)
{
	bool found = false;
	ULONG best_metric = 0;

	for (ULONG i = 0; i < nroutes; i++) {
		const MIB_IPFORWARD_ROW2 *r = &routes[i];
		const MIB_IPINTERFACE_ROW *ifc;
		ULONG metric;
		int len = r->DestinationPrefix.PrefixLength;

		if (r->InterfaceLuid.Value == ours.Value || r->Loopback ||
		    !wayout_covers(&r->DestinationPrefix.Prefix, len, remote) ||
		    is_own(r, own, nown))
			continue;
		ifc = iface_of(ifaces, nifaces, r->InterfaceLuid, remote->si_family);
		if (!ifc || !ifc->Connected)
			continue;
		metric = r->Metric + ifc->Metric;
		if (!found || len > best->DestinationPrefix.PrefixLength ||
		    (len == best->DestinationPrefix.PrefixLength && metric < best_metric)) {
			*best = *r;
			best_metric = metric;
			found = true;
		}
	}
	return found;
}

bool wayout_stale(const MIB_IPFORWARD_ROW2 *cur, const MIB_IPFORWARD_ROW2 *way)
{
	return way && !(cur->InterfaceLuid.Value == way->InterfaceLuid.Value &&
			wayout_same_addr(&cur->NextHop, &way->NextHop));
}

bool wayout_needs_host_route(const MIB_IPFORWARD_ROW2 *way, const SOCKADDR_INET *remote)
{
	return way->DestinationPrefix.PrefixLength != (remote->si_family == AF_INET6 ? 128 : 32);
}
