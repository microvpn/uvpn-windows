/* SPDX-License-Identifier: MPL-2.0 */
/*
 * Tests for what uvpn reports of its peers (peers.h): the status made of
 * it, and the lines for the log.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "peers.h"

static int failed;

#define CHECK(cond)                                                                      \
	do {                                                                             \
		if (!(cond)) {                                                           \
			failed++;                                                        \
			fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, \
				#cond);                                                  \
		}                                                                        \
	} while (0)

#define CHECK_STR(a, b)                                                                     \
	do {                                                                                \
		const char *got_ = (a);                                                     \
		if (strcmp(got_, b)) {                                                      \
			failed++;                                                           \
			fprintf(stderr, "%s:%d: '%s', not '%s'\n", __FILE__, __LINE__, got_, \
				b);                                                         \
		}                                                                           \
	} while (0)

static struct peers p;

/* A notice at @now: its line for the log */
static const char *notice(uint64_t now, const char *text)
{
	static struct msg m;
	static char log[PEERS_LOG];

	CHECK(!msg_parse(&m, text, strlen(text)));
	peers_notice(&p, &m, now, log);
	return log;
}

static const char *status(int i, uint64_t now)
{
	static char *s;

	free(s);
	s = peers_status(&p, i, now);
	return s;
}

static void test_states(void)
{
	CHECK_STR(notice(1000, "op=notice-peer\npeer=a\nkind=server\nstate=connecting\n"),
		  "uvpn-service: peer a: connecting");
	CHECK_STR(status(0, 1000), "a kind=server state=connecting");
	CHECK(!peers_any_up(&p));

	CHECK_STR(notice(2000, "op=notice-peer\npeer=a\nkind=server\nstate=up\nremote=h:1\n"
			       "proto=udp\naddr=192.0.2.1\nvpn4=10.8.0.2\nredirect6=1\n"
			       "dns=10.8.0.1\ndomains=x.test\nroutes=10.0.0.0/8\n"),
		  "uvpn-service: peer a: up (h:1/udp)");
	CHECK(peers_any_up(&p));
	CHECK_STR(status(0, 5500),
		  "a kind=server state=up remote=h:1 proto=udp addr=192.0.2.1 vpn4=10.8.0.2 "
		  "rx=0 tx=0 uptime=3 redirect=1 dns=10.8.0.1 domains=x.test routes=10.0.0.0/8");

	/* counters; still up, so its uptime goes on and the log says nothing */
	CHECK_STR(notice(6000, "op=notice-stats\npeer=a\nrx-bytes=7\ntx-bytes=9\n"), "");
	CHECK_STR(notice(6000, "op=notice-stats\npeer=other\nrx-bytes=1\n"), "");
	CHECK_STR(notice(6500, "op=notice-peer\npeer=a\nkind=server\nstate=up\nremote=h:1\n"
			       "domains=x.test\n"),
		  "");
	CHECK_STR(status(0, 7000),
		  "a kind=server state=up remote=h:1 rx=7 tx=9 stats-age=1000 uptime=5");

	/* down: when it tries again, rounded up; the counters start over */
	CHECK_STR(notice(8000, "op=notice-peer\npeer=a\nkind=server\nstate=down\nretry=5\n"),
		  "uvpn-service: peer a: down, retrying in 5 s");
	CHECK_STR(status(0, 8001), "a kind=server state=down retry=5");
	CHECK_STR(status(0, 99000), "a kind=server state=down retry=0");
	CHECK(!peers_any_up(&p));
	notice(9000, "op=notice-peer\npeer=a\nkind=server\nstate=connecting\n");
	CHECK_STR(notice(9000, "op=notice-peer\npeer=a\nkind=server\nstate=down\nretry=0\n"),
		  "uvpn-service: peer a: down, retrying now");
	notice(9500, "op=notice-peer\npeer=a\nkind=server\nstate=up\n");
	CHECK_STR(status(0, 9500), "a kind=server state=up rx=0 tx=0 uptime=0");
}

static void test_list(void)
{
	char text[100];

	peers_clear(&p);
	CHECK(p.n == 0);
	for (int i = 0; i < PEERS_MAX; i++) {
		snprintf(text, sizeof(text), "op=notice-peer\npeer=p%d\nkind=mesh\nstate=up\n", i);
		notice(1, text);
	}
	CHECK_STR(notice(1, "op=notice-peer\npeer=more\nkind=mesh\nstate=up\n"),
		  "uvpn-service: more than 64 peers, not showing the rest");
	CHECK_STR(notice(1, "op=notice-peer\npeer=more\nkind=mesh\nstate=up\n"), ""); /* once */
	CHECK(p.n == PEERS_MAX);

	/* the others keep their order */
	CHECK_STR(notice(1, "op=notice-peer\npeer=p1\nkind=mesh\nstate=removed\n"),
		  "uvpn-service: peer p1 removed");
	CHECK_STR(notice(1, "op=notice-peer\npeer=p1\nkind=mesh\nstate=removed\n"), "");
	CHECK(p.n == PEERS_MAX - 1);
	CHECK(!strncmp(status(0, 1), "p0 ", 3) && !strncmp(status(1, 1), "p2 ", 3));
	CHECK(!strncmp(status(PEERS_MAX - 2, 1), "p63 ", 4));
	peers_clear(&p);
}

int main(void)
{
	test_states();
	test_list();
	printf("peers: %d failed\n", failed);
	return failed != 0;
}
