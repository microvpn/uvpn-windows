/* SPDX-License-Identifier: MPL-2.0 */
/*
 * Unit tests for uvpn-service's wayout.c: which way a server's packets
 * leave the machine, from route and interface tables made up here.  Run
 * by "meson test".
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <stdio.h>
#include <string.h>

#include "wayout.h"

static int failed, checks;

#define CHECK(cond)                                                                  \
	do {                                                                         \
		checks++;                                                            \
		if (!(cond)) {                                                       \
			failed++;                                                    \
			fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #cond); \
		}                                                                    \
	} while (0)

#define CHECK_STR(a, b)                                                              \
	do {                                                                         \
		checks++;                                                            \
		if (strcmp((a), (b))) {                                              \
			failed++;                                                    \
			fprintf(stderr, "%s:%d: '%s' vs '%s'\n", __FILE__, __LINE__, (a), (b)); \
		}                                                                    \
	} while (0)

#define WIFI 1
#define LTE  2
#define TUN  9

static const NET_LUID OURS = {TUN};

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

static const char *str(const SOCKADDR_INET *a, char *buf)
{
	buf[0] = '\0';
	if (a->si_family == AF_INET)
		InetNtopA(AF_INET, &a->Ipv4.sin_addr, buf, INET6_ADDRSTRLEN);
	else
		InetNtopA(AF_INET6, &a->Ipv6.sin6_addr, buf, INET6_ADDRSTRLEN);
	return buf;
}

static MIB_IPFORWARD_ROW2 route(ULONG64 luid, const char *dst, int len, const char *hop,
				ULONG metric)
{
	MIB_IPFORWARD_ROW2 r;

	memset(&r, 0, sizeof(r));
	r.InterfaceLuid.Value = luid;
	r.DestinationPrefix.Prefix = ip(dst);
	r.DestinationPrefix.PrefixLength = (UINT8)len;
	r.NextHop = ip(hop);
	r.Metric = metric;
	return r;
}

/* The machine's interfaces: both families of each */
struct ifaces {
	MIB_IPINTERFACE_ROW row[16];
	ULONG n;
};

static void iface(struct ifaces *m, ULONG64 luid, BOOLEAN connected, ULONG metric)
{
	for (int fam = 0; fam < 2; fam++) {
		MIB_IPINTERFACE_ROW *r = NULL;

		for (ULONG i = 0; i < m->n; i++)
			if (m->row[i].InterfaceLuid.Value == luid &&
			    m->row[i].Family == (fam ? AF_INET6 : AF_INET))
				r = &m->row[i];
		if (!r) {
			r = &m->row[m->n++];
			memset(r, 0, sizeof(*r));
		}
		r->InterfaceLuid.Value = luid;
		r->Family = fam ? AF_INET6 : AF_INET;
		r->Connected = connected;
		r->Metric = metric;
	}
}

/* The way out to @server, as "luid dst/len via hop", or "none" */
static const char *way(const MIB_IPFORWARD_ROW2 *t, int nt, const struct ifaces *m,
		       const MIB_IPFORWARD_ROW2 *own, int nown, const char *server)
{
	static char buf[128];
	char d[INET6_ADDRSTRLEN], h[INET6_ADDRSTRLEN];
	SOCKADDR_INET a = ip(server);
	MIB_IPFORWARD_ROW2 b;

	if (!wayout_best(t, nt, m->row, m->n, OURS, own, nown, &a, &b))
		return "none";
	snprintf(buf, sizeof(buf), "%llu %s/%d via %s", (unsigned long long)b.InterfaceLuid.Value,
		 str(&b.DestinationPrefix.Prefix, d), b.DestinationPrefix.PrefixLength,
		 str(&b.NextHop, h));
	return buf;
}

#define N(a) ((int)(sizeof(a) / sizeof((a)[0])))

static void test_covers(void)
{
	SOCKADDR_INET a = ip("10.0.0.1"), mapped = ip("::ffff:10.0.0.1");
	SOCKADDR_INET net, x;

	net = ip("0.0.0.0"), x = ip("34.241.94.77");
	CHECK(wayout_covers(&net, 0, &x));
	net = ip("172.20.0.0"), x = ip("172.20.15.255");
	CHECK(wayout_covers(&net, 20, &x));
	x = ip("172.20.16.1");
	CHECK(!wayout_covers(&net, 20, &x));
	net = ip("34.241.94.77"), x = ip("34.241.94.77");
	CHECK(wayout_covers(&net, 32, &x));
	CHECK(!wayout_covers(&net, 33, &x)); /* no such prefix */
	net = ip("::");
	CHECK(!wayout_covers(&net, 0, &x)); /* another family */
	net = ip("2001:db8::"), x = ip("2001:db8:1::5");
	CHECK(wayout_covers(&net, 32, &x));
	x = ip("2001:db8:8000::1");
	CHECK(!wayout_covers(&net, 33, &x));
	CHECK(wayout_same_addr(&a, &a));
	CHECK(!wayout_same_addr(&a, &mapped));
}

/* A full tunnel at the office: Wi-Fi's default route, our half routes,
 * and the host route we keep to the server */
static void test_office(void)
{
	struct ifaces m = {0};
	MIB_IPFORWARD_ROW2 host = route(WIFI, "34.241.94.77", 32, "192.168.1.1", 0), b;
	MIB_IPFORWARD_ROW2 t[] = {route(WIFI, "0.0.0.0", 0, "192.168.1.1", 0),
				  route(TUN, "0.0.0.0", 1, "10.90.0.1", 0),
				  route(TUN, "128.0.0.0", 1, "10.90.0.1", 0), host};
	SOCKADDR_INET server = ip("34.241.94.77");

	iface(&m, WIFI, TRUE, 25);
	iface(&m, TUN, TRUE, 5);
	/* ours ignored (what is to be checked), the tunnel's too: Wi-Fi's default */
	CHECK_STR(way(t, N(t), &m, &host, 1, "34.241.94.77"), "1 0.0.0.0/0 via 192.168.1.1");
	CHECK(wayout_best(t, N(t), m.row, m.n, OURS, &host, 1, &server, &b));
	CHECK(!wayout_stale(&host, &b)); /* the same way: keep it */
	CHECK(wayout_needs_host_route(&b, &server));
	/* not knowing it is ours, our host route is the way (and not ours to make) */
	CHECK_STR(way(t, N(t), &m, NULL, 0, "34.241.94.77"), "1 34.241.94.77/32 via 192.168.1.1");
	CHECK(wayout_best(t, N(t), m.row, m.n, OURS, NULL, 0, &server, &b));
	CHECK(!wayout_needs_host_route(&b, &server));
}

/* Office Wi-Fi to a phone's hotspot: on the same adapter (another
 * gateway), or on another adapter (the Wi-Fi gone) */
static void test_roam(void)
{
	MIB_IPFORWARD_ROW2 host = route(WIFI, "34.241.94.77", 32, "192.168.1.1", 0), b;
	MIB_IPFORWARD_ROW2 half0 = route(TUN, "0.0.0.0", 1, "10.90.0.1", 0);
	MIB_IPFORWARD_ROW2 half1 = route(TUN, "128.0.0.0", 1, "10.90.0.1", 0);
	SOCKADDR_INET server = ip("34.241.94.77");
	struct ifaces same = {0}, other = {0};

	iface(&same, WIFI, TRUE, 25);
	iface(&same, TUN, TRUE, 5);
	{
		MIB_IPFORWARD_ROW2 t[] = {route(WIFI, "0.0.0.0", 0, "172.20.10.1", 0), half0,
					  half1, host};
		CHECK_STR(way(t, N(t), &same, &host, 1, "34.241.94.77"),
			  "1 0.0.0.0/0 via 172.20.10.1");
		CHECK(wayout_best(t, N(t), same.row, same.n, OURS, &host, 1, &server, &b));
		CHECK(wayout_stale(&host, &b)); /* another gateway: move it */
	}

	iface(&other, WIFI, FALSE, 25);
	iface(&other, LTE, TRUE, 35);
	iface(&other, TUN, TRUE, 5);
	{
		MIB_IPFORWARD_ROW2 t[] = {route(WIFI, "0.0.0.0", 0, "192.168.1.1", 0),
					  route(LTE, "0.0.0.0", 0, "172.20.10.1", 0), half0, half1,
					  host};
		CHECK_STR(way(t, N(t), &other, &host, 1, "34.241.94.77"),
			  "2 0.0.0.0/0 via 172.20.10.1");
		CHECK(wayout_best(t, N(t), other.row, other.n, OURS, &host, 1, &server, &b));
		CHECK(wayout_stale(&host, &b)); /* another adapter: move it */
	}
	{
		/* no network yet: never the tunnel, nor our stale route; ours is kept */
		MIB_IPFORWARD_ROW2 t[] = {half0, half1, host};
		CHECK_STR(way(t, N(t), &other, &host, 1, "34.241.94.77"), "none");
		CHECK(!wayout_stale(&host, NULL));
	}
}

static void test_choice(void)
{
	struct ifaces m = {0};

	iface(&m, WIFI, TRUE, 25);
	iface(&m, LTE, TRUE, 35);
	{
		/* the longest prefix first, whatever the metric */
		MIB_IPFORWARD_ROW2 t[] = {route(WIFI, "0.0.0.0", 0, "192.168.1.1", 0),
					  route(LTE, "34.0.0.0", 8, "172.20.10.1", 500)};
		CHECK_STR(way(t, N(t), &m, NULL, 0, "34.241.94.77"), "2 34.0.0.0/8 via 172.20.10.1");
	}
	{
		/* then the lowest metric, the route's and its interface's */
		MIB_IPFORWARD_ROW2 t[] = {route(WIFI, "0.0.0.0", 0, "192.168.1.1", 20),
					  route(LTE, "0.0.0.0", 0, "172.20.10.1", 0)};
		CHECK_STR(way(t, N(t), &m, NULL, 0, "34.241.94.77"),
			  "2 0.0.0.0/0 via 172.20.10.1"); /* 35 < 45 */
		t[0].Metric = 0;
		CHECK_STR(way(t, N(t), &m, NULL, 0, "34.241.94.77"),
			  "1 0.0.0.0/0 via 192.168.1.1"); /* 25 < 35 */
	}
	{
		/* routes that do not cover it, loopback, interfaces Windows does
		 * not know, a disconnected interface */
		MIB_IPFORWARD_ROW2 t[] = {route(WIFI, "10.0.0.0", 8, "192.168.1.1", 0),
					  route(WIFI, "34.241.94.77", 32, "0.0.0.0", 0),
					  route(7, "0.0.0.0", 0, "10.1.1.1", 0),
					  route(LTE, "0.0.0.0", 0, "172.20.10.1", 0)};
		t[1].Loopback = TRUE;
		CHECK_STR(way(t, N(t), &m, NULL, 0, "34.241.94.77"), "2 0.0.0.0/0 via 172.20.10.1");
		iface(&m, LTE, FALSE, 35);
		CHECK_STR(way(t, N(t), &m, NULL, 0, "34.241.94.77"), "none");
		iface(&m, LTE, TRUE, 35);
	}
	{
		/* only an own route of the same interface and prefix is ours */
		MIB_IPFORWARD_ROW2 ours_wifi = route(WIFI, "34.241.94.77", 32, "192.168.1.1", 0);
		MIB_IPFORWARD_ROW2 t[] = {route(LTE, "34.241.94.77", 32, "172.20.10.1", 0),
					  ours_wifi};
		CHECK_STR(way(t, N(t), &m, &ours_wifi, 1, "34.241.94.77"),
			  "2 34.241.94.77/32 via 172.20.10.1");
	}
	{
		/* IPv6 */
		MIB_IPFORWARD_ROW2 t[] = {route(WIFI, "::", 0, "fe80::1", 0),
					  route(TUN, "::", 1, "fd90::1", 0),
					  route(TUN, "8000::", 1, "fd90::1", 0)};
		MIB_IPFORWARD_ROW2 b = route(WIFI, "2001:db8::5", 128, "fe80::1", 0);
		SOCKADDR_INET a = ip("2001:db8::5");

		CHECK_STR(way(t, N(t), &m, NULL, 0, "2001:db8::5"), "1 ::/0 via fe80::1");
		CHECK(!wayout_needs_host_route(&b, &a));
		b.DestinationPrefix.PrefixLength = 32; /* a /32 is no IPv6 host route */
		CHECK(wayout_needs_host_route(&b, &a));
	}
}

int main(void)
{
	test_covers();
	test_office();
	test_roam();
	test_choice();
	printf("%d checks, %d failed\n", checks, failed);
	return failed ? 1 : 0;
}
