/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: what the service configures on the system for a uvpn
 * session.  uvpn sends net-set, the complete settings it wants in force
 * (netset.h in uvpn, docs/PRIVSEP.md there), and netcfg_apply() makes the
 * system match it:
 *
 *   1. the servers outside the tunnel: a host route for each, through the
 *      way it has outside, before any route below would take it in
 *   2. add what is missing: addresses and routes on our adapter (a
 *      redirect is two /1 routes), an NRPT rule per DNS record, the DNS
 *      block (wfp.h)
 *   3. remove what is there but not wanted, as the system lists it
 *   4. the routes again: an address removed takes the route Windows made
 *      for its subnet, which may be one of the set's
 *
 * A failed add stops at 2: the tunnel has too much rather than too little,
 * and uvpn sends the set again.  What is in force is what Windows lists:
 * the adapter is ours alone, our NRPT rules are named uvpn-*, and the DNS
 * block is one WFP session.  The host routes outside the tunnel are the
 * one exception, as they sit among the system's own routes: we keep a list
 * of them, also in the registry, so a crashed run's are removed at the
 * next start.
 *
 * The peers of the Remote Desktop connections (rdp.h) are kept outside the
 * tunnel as the servers are, but one that came in through the tunnel.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_NETCFG_H
#define UVPN_NETCFG_H

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include <stdbool.h>
#include <stddef.h>

#include "netset.h"
#include "plan.h"

#ifdef __cplusplus
extern "C" {
#endif

/* host routes: a new set's go in before the last set's go.  After sets
 * that failed nothing is dropped, so a uvpn that sends failing sets with
 * other servers each time can fill it: then a server is not kept out, and
 * that is logged. */
#define NETCFG_MAX_BYPASS (2 * PLAN_MAX_KEPT)

typedef void (*netcfg_log_fn)(void *ctx, const char *line);

struct netcfg {
	netcfg_log_fn log;
	void *log_ctx;

	/* our adapter, while a session has it (netcfg_begin()) */
	NET_LUID luid;
	bool active;

	/* the last net-set, and the routes it puts on the adapter (its
	 * routes and its redirects' halves): applied again when the network
	 * or the Remote Desktop peers change.  partial: its adds failed part
	 * way, so what the set before needs may still be in use. */
	struct uvpn_netset want;
	struct netset_route routes[PLAN_MAX_ROUTES];
	int nroutes;
	bool partial;

	struct plan_rdp_peer rdp[PLAN_MAX_RDP];
	int nrdp;

	/* our host routes outside the tunnel */
	MIB_IPFORWARD_ROW2 bypass[NETCFG_MAX_BYPASS];
	int nbypass;

	/* the WFP session of the DNS block; NULL: off */
	HANDLE dns_block;

	/* what netcfg_apply() changed on the adapter, in the DNS rules and
	 * the DNS block, each logged (a change of network adds to it until the
	 * next apply).  The host routes outside the tunnel are logged, not
	 * counted. */
	int nchanges;
};

void netcfg_init(struct netcfg *n, netcfg_log_fn log, void *log_ctx);

/* At the service's start: remove what a crashed run left (NRPT rules,
 * host routes, the adapter @guid's addresses and routes) */
void netcfg_wipe_stale(struct netcfg *n, const wchar_t *guid);

/* A new session on the adapter @guid: clear it, set its MTU.  False if
 * there is no such adapter. */
bool netcfg_begin(struct netcfg *n, const wchar_t *guid);

/* Make the system match @want, checked before (netset_check()).  The
 * number of changes, or -1 with what failed in @err. */
int netcfg_apply(struct netcfg *n, const struct uvpn_netset *want, char *err, size_t errlen);

/* The Remote Desktop peers now */
void netcfg_set_rdp(struct netcfg *n, const struct plan_rdp_peer *peers, int npeers);

/* The system's network changed: each host route follows the way out,
 * and the DNS rules are put back where a policy refresh took them */
void netcfg_network_changed(struct netcfg *n);

/* The session is over: remove everything */
void netcfg_end(struct netcfg *n);

/* The adapter's name, index and MTU, for uvpn's hello */
void netcfg_ifinfo(const struct netcfg *n, char *name, size_t name_len, unsigned long *index,
		   unsigned long *mtu);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_NETCFG_H */
