/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: which way a server's packets leave the machine, outside
 * the tunnel.  Plain functions of the tables given to them, no system
 * calls, so the tests can hand them any network; netcfg.c feeds them the
 * real tables.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_WAYOUT_H
#define UVPN_WAYOUT_H

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

bool wayout_same_addr(const SOCKADDR_INET *a, const SOCKADDR_INET *b);

/* Is @a in @net/@prefix? */
bool wayout_covers(const SOCKADDR_INET *net, int prefix, const SOCKADDR_INET *a);

/*
 * The best route to @remote among @routes: not on our adapter (@ours), not
 * one of our own host routes (@own, the ones being checked), on an
 * interface that @ifaces has as connected; the longest prefix, then the
 * lowest metric (the route's plus its interface's).  False if none.
 */
bool wayout_best(const MIB_IPFORWARD_ROW2 *routes, ULONG nroutes,
		 const MIB_IPINTERFACE_ROW *ifaces, ULONG nifaces, NET_LUID ours,
		 const MIB_IPFORWARD_ROW2 *own, int nown, const SOCKADDR_INET *remote,
		 MIB_IPFORWARD_ROW2 *best);

/*
 * Has our host route @cur to a server gone stale: is there a way out
 * (@way, NULL if none) by another interface or another gateway?  With no
 * way out it is kept: there is nothing better.
 */
bool wayout_stale(const MIB_IPFORWARD_ROW2 *cur, const MIB_IPFORWARD_ROW2 *way);

/* Does the way out to @remote need a host route of ours?  Not when it is
 * a host route already (not ours: left alone). */
bool wayout_needs_host_route(const MIB_IPFORWARD_ROW2 *way, const SOCKADDR_INET *remote);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_WAYOUT_H */
