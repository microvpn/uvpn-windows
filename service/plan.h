/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: what a net-set puts in force, worked out from the set
 * alone: the routes on our adapter, the addresses kept outside the tunnel,
 * and whether a route takes an address in.  No system calls, so
 * test/plan_test.c tests it; netcfg.c makes it so.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_PLAN_H
#define UVPN_PLAN_H

#include <winsock2.h>
#include <ws2tcpip.h>

#include <stdbool.h>

#include "netset.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PLAN_MAX_RDP	16
#define PLAN_MAX_KEPT	(NETSET_MAX_BYPASS + PLAN_MAX_RDP)
/* a set's routes, and the two halves of each of its two redirects */
#define PLAN_MAX_ROUTES (NETSET_MAX_ROUTE + 4)

/* A Remote Desktop connection: the peer, and our address it came to */
struct plan_rdp_peer {
	SOCKADDR_INET remote, local;
};

/* The routes @want puts on the adapter, into @out: its routes, and for a
 * redirect 0.0.0.0/1 + 128.0.0.0/1 (or ::/1 + 8000::/1), so the system's
 * default route stays as it is.  One route the same as another is one. */
int plan_routes(const struct uvpn_netset *want, struct netset_route out[PLAN_MAX_ROUTES]);

/* The addresses kept outside the tunnel, into @out: the servers, and the
 * Remote Desktop peers but one that came to an address of the tunnel's
 * (its replies go back there) */
int plan_kept(const struct uvpn_netset *want, const struct plan_rdp_peer *rdp, int nrdp,
	      SOCKADDR_INET out[PLAN_MAX_KEPT]);

/* Would one of @routes take @a into the tunnel? */
bool plan_covered(const struct netset_route *routes, int nroutes, const SOCKADDR_INET *a);

/* @ip as a socket address */
SOCKADDR_INET plan_sockaddr(const struct netset_ip *ip);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_PLAN_H */
