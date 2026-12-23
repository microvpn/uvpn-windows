/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the system's network changed (routes or addresses, as on
 * another Wi-Fi, a cable plugged in, a resume from sleep)
 *
 * Windows tells of each route and address added, changed or removed, from
 * a thread of its own and many in a row; netwatch waits until they stop for
 * a second (five at most), then calls back once, from its own thread.
 * Changes on our adapter are ignored: uvpn makes those itself.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_NETWATCH_H
#define UVPN_NETWATCH_H

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Quiet time before the call, and the longest wait for it */
#define NETWATCH_SETTLE_MS     1000
#define NETWATCH_SETTLE_MAX_MS 5000

typedef void (*netwatch_fn)(void *ctx);

struct netwatch {
	netwatch_fn changed;
	void *ctx;
	DWORD settle_ms, settle_max_ms;
	volatile LONG64 ignore; /* our adapter's LUID; 0: none */
	HANDLE ev;		/* auto-reset: something changed */
	HANDLE quit;		/* manual-reset: netwatch_stop() */
	HANDLE route_h, addr_h; /* Windows' notifications */
	HANDLE thread;
};

void netwatch_init(struct netwatch *w, netwatch_fn changed, void *ctx, DWORD settle_ms,
		   DWORD settle_max_ms);

/* NO_ERROR, or why Windows does not tell of changes.  Without @watch only
 * netwatch_note() tells of them (the tests). */
DWORD netwatch_start(struct netwatch *w, bool watch);
/* No call is made once this returns */
void netwatch_stop(struct netwatch *w);

/* Our adapter, whose changes are not the network's */
void netwatch_ignore(struct netwatch *w, NET_LUID luid);

/* A route or address on @luid changed: what Windows' callbacks call */
void netwatch_note(struct netwatch *w, NET_LUID luid, MIB_NOTIFICATION_TYPE t);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_NETWATCH_H */
