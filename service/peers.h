/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: what uvpn reports of its peers (its notices, checked by
 * helper.c), kept for the GUI's status.  No I/O, no lock and no clock in it:
 * the caller passes the time (GetTickCount64()).
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_PEERS_H
#define UVPN_PEERS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "msg.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PEERS_MAX 64   /* shown; uvpn does not get to grow the status without bound */
#define PEERS_LOG 512  /* a line for the log */

struct peer {
	char name[129], kind[8], state[12];
	char remote[301], proto[4];
	char *where; /* " remote=... proto=... addr=... vpn4=... vpn6=...", those known */
	char *net;   /* " redirect=1 dns=... domains=... routes=...", what uvpn applies for it */
	char rx[21], tx[21];
	uint64_t up_at;	   /* when it came up; 0: it is not */
	uint64_t stats_at; /* when rx and tx came; 0: never */
	uint64_t retry_at; /* down: when uvpn tries again; 0: unknown */
};

struct peers {
	struct peer list[PEERS_MAX]; /* in the profile's order */
	int n;
	bool full; /* there are more, and the log says so */
};

/* None, as before a tunnel and after it.  Zeroed memory is that too */
void peers_clear(struct peers *p);

/* A notice of uvpn's.  @log: a line for the log, "" for none */
void peers_notice(struct peers *p, const struct msg *m, uint64_t now, char log[PEERS_LOG]);

/* Is one up?  The tunnel counts as connected while one is */
bool peers_any_up(const struct peers *p);

/* The status's peer= for peer @i (common/proto.h); the caller frees it.
 * NULL if out of memory */
char *peers_status(const struct peers *p, int i, uint64_t now);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_PEERS_H */
