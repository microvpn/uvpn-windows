/* SPDX-License-Identifier: MPL-2.0 */
/*
 * Unit tests for uvpn-service's plan.c: the routes a net-set puts on the
 * adapter, the addresses kept outside the tunnel, and which of them a
 * route takes in.  Run by "meson test".
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <stdio.h>
#include <string.h>

#include "plan.h"

static int failed, checks;

#define CHECK(cond)                                                                  \
	do {                                                                         \
		checks++;                                                            \
		if (!(cond)) {                                                       \
			failed++;                                                    \
			fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #cond); \
		}                                                                    \
	} while (0)

static SOCKADDR_INET ip(const char *s)
{
	SOCKADDR_INET a;

	memset(&a, 0, sizeof(a));
	if (InetPtonA(AF_INET, s, &a.Ipv4.sin_addr) == 1)
		a.si_family = AF_INET;
	else if (InetPtonA(AF_INET6, s, &a.Ipv6.sin6_addr) == 1)
		a.si_family = AF_INET6;
	return a;
}

/* @r as "dst/prefix" or "dst/prefix via gw" */
static const char *text(const struct netset_route *r, char *buf)
{
	char d[NETSET_ADDRLEN], g[NETSET_ADDRLEN];

	sprintf(buf, "%s/%d", netset_ip_str(&r->dst, d), r->prefix);
	if (r->gw.fam)
		sprintf(buf + strlen(buf), " via %s", netset_ip_str(&r->gw, g));
	return buf;
}

static bool has(const struct netset_route *routes, int n, const char *want)
{
	char buf[128];

	for (int i = 0; i < n; i++)
		if (!strcmp(text(&routes[i], buf), want))
			return true;
	return false;
}

static void test_routes(void)
{
	struct netset_route r[PLAN_MAX_ROUTES];
	struct uvpn_netset s;
	int n;

	/* a redirect is its two halves, and the system's default route stays */
	netset_init(&s);
	netset_add_redirect(&s, false, NULL);
	netset_add_redirect(&s, true, NULL);
	n = plan_routes(&s, r);
	CHECK(n == 4);
	CHECK(has(r, n, "0.0.0.0/1") && has(r, n, "128.0.0.0/1"));
	CHECK(has(r, n, "::/1") && has(r, n, "8000::/1"));

	/* a pushed half and a redirect's: one route */
	netset_init(&s);
	netset_add_route(&s, "0.0.0.0", 1, NULL, NULL);
	netset_add_route(&s, "10.9.0.0", 16, NULL, NULL);
	netset_add_redirect(&s, false, NULL);
	n = plan_routes(&s, r);
	CHECK(n == 3);
	CHECK(has(r, n, "10.9.0.0/16"));

	/* through another gateway it is another route */
	netset_init(&s);
	netset_add_route(&s, "0.0.0.0", 1, "10.8.0.1", NULL);
	netset_add_redirect(&s, false, NULL);
	n = plan_routes(&s, r);
	CHECK(n == 3);
	CHECK(has(r, n, "0.0.0.0/1 via 10.8.0.1") && has(r, n, "0.0.0.0/1"));

	/* every route of a full set has room */
	netset_init(&s);
	for (int i = 0; i < NETSET_MAX_ROUTE; i++) {
		char dst[32];

		sprintf(dst, "10.%d.%d.0", i / 256, i % 256);
		netset_add_route(&s, dst, 24, NULL, NULL);
	}
	netset_add_redirect(&s, false, NULL);
	netset_add_redirect(&s, true, NULL);
	CHECK(plan_routes(&s, r) == NETSET_MAX_ROUTE + 4);
}

static void test_kept(void)
{
	SOCKADDR_INET k[PLAN_MAX_KEPT];
	struct plan_rdp_peer rdp[2];
	struct uvpn_netset s;
	int n;

	netset_init(&s);
	netset_add_addr(&s, "10.8.0.2", 24);
	netset_add_bypass(&s, "198.51.100.1");
	netset_add_bypass(&s, "2001:db8::1");
	/* one peer on the LAN, one that came in through the tunnel */
	rdp[0].remote = ip("192.168.1.20");
	rdp[0].local = ip("192.168.1.5");
	rdp[1].remote = ip("10.8.0.7");
	rdp[1].local = ip("10.8.0.2");
	n = plan_kept(&s, rdp, 2, k);
	CHECK(n == 3);
	CHECK(n == 3 && k[0].si_family == AF_INET && k[1].si_family == AF_INET6);
	CHECK(n == 3 && !memcmp(&k[2], &rdp[0].remote, sizeof(k[2])));
}

static void test_covered(void)
{
	struct netset_route r[PLAN_MAX_ROUTES];
	struct uvpn_netset s;
	SOCKADDR_INET a;
	int n;

	netset_init(&s);
	netset_add_route(&s, "10.0.0.0", 8, NULL, NULL);
	n = plan_routes(&s, r);
	a = ip("10.1.2.3");
	CHECK(plan_covered(r, n, &a));
	a = ip("11.0.0.1");
	CHECK(!plan_covered(r, n, &a));
	a = ip("::a01:203"); /* another family */
	CHECK(!plan_covered(r, n, &a));

	/* a redirect takes in all of its family */
	netset_add_redirect(&s, true, NULL);
	n = plan_routes(&s, r);
	a = ip("2001:db8::1");
	CHECK(plan_covered(r, n, &a));
	a = ip("203.0.113.9");
	CHECK(!plan_covered(r, n, &a));
}

int main(void)
{
	test_routes();
	test_kept();
	test_covered();
	printf("%d checks, %d failed\n", checks, failed);
	return failed != 0;
}
