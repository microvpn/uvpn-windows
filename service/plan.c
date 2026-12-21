/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: what a net-set puts in force (plan.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <string.h>

#include "plan.h"
#include "wayout.h"

SOCKADDR_INET plan_sockaddr(const struct netset_ip *ip)
{
	SOCKADDR_INET a;

	memset(&a, 0, sizeof(a));
	a.si_family = (ADDRESS_FAMILY)ip->fam;
	if (ip->fam == AF_INET)
		memcpy(&a.Ipv4.sin_addr, ip->b, 4);
	else if (ip->fam == AF_INET6)
		memcpy(&a.Ipv6.sin6_addr, ip->b, 16);
	return a;
}

static bool same_ip(const struct netset_ip *a, const struct netset_ip *b)
{
	return a->fam == b->fam && !memcmp(a->b, b->b, a->fam == AF_INET ? 4 : 16);
}

static bool same_route(const struct netset_route *a, const struct netset_route *b)
{
	return a->prefix == b->prefix && same_ip(&a->dst, &b->dst) && same_ip(&a->gw, &b->gw);
}

/* @r into @out, unless it is there (a pushed 0.0.0.0/1 as a redirect's
 * half): PLAN_MAX_ROUTES has room for all */
static void add(struct netset_route *out, int *n, const struct netset_route *r)
{
	for (int i = 0; i < *n; i++)
		if (same_route(&out[i], r))
			return;
	if (*n < PLAN_MAX_ROUTES)
		out[(*n)++] = *r;
}

int plan_routes(const struct uvpn_netset *want, struct netset_route out[PLAN_MAX_ROUTES])
{
	int n = 0;

	for (int i = 0; i < want->nroute; i++)
		add(out, &n, &want->route[i]);
	for (int i = 0; i < want->nredirect; i++)
		for (int half = 0; half < 2; half++) {
			struct netset_route r;

			memset(&r, 0, sizeof(r));
			r.dst.fam = want->redirect[i].fam;
			r.dst.b[0] = half ? 0x80 : 0;
			r.prefix = 1;
			r.gw = want->redirect[i].gw;
			add(out, &n, &r);
		}
	return n;
}

int plan_kept(const struct uvpn_netset *want, const struct plan_rdp_peer *rdp, int nrdp,
	      SOCKADDR_INET out[PLAN_MAX_KEPT])
{
	int k = 0;

	for (int i = 0; i < want->nbypass; i++)
		out[k++] = plan_sockaddr(&want->bypass[i]);
	for (int i = 0; i < nrdp && i < PLAN_MAX_RDP; i++) {
		bool through = false;

		for (int a = 0; a < want->naddr; a++) {
			SOCKADDR_INET ours = plan_sockaddr(&want->addr[a].ip);
			through |= wayout_same_addr(&ours, &rdp[i].local);
		}
		if (!through)
			out[k++] = rdp[i].remote;
	}
	return k;
}

bool plan_covered(const struct netset_route *routes, int nroutes, const SOCKADDR_INET *a)
{
	for (int i = 0; i < nroutes; i++) {
		SOCKADDR_INET dst = plan_sockaddr(&routes[i].dst);

		if (wayout_covers(&dst, routes[i].prefix, a))
			return true;
	}
	return false;
}
