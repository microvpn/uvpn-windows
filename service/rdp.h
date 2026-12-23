/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the peers of this computer's Remote Desktop connections,
 * kept outside the tunnel
 *
 * A user on Remote Desktop (a Cloud PC, a virtual desktop, an office PC
 * used from home) who brings up a tunnel that takes all traffic would cut
 * their own connection: its packets come in on the network, its replies
 * would go into the tunnel.  So each peer of a connection Remote Desktop
 * accepted gets a host route outside the tunnel, as a server does
 * (netcfg_set_rdp(), plan_kept()).  The session looks every second.
 *
 * Every such route sends that address's traffic around the tunnel, so
 * only what cannot be faked counts:
 * - established connections only: a SYN can carry any source address;
 * - owned by the Remote Desktop service's process: anyone can bind port
 *   3389 when it is not listening, and connect out from it;
 * - not to an address of the tunnel's: a client that came in through it
 *   (a helpdesk over the VPN) stays there (netcfg_set_rdp(), plan_kept()).
 * So a client that connects after a tunnel taking all traffic is up does
 * not get through: it connects first.  What stays: a handshake with the
 * listener needs no sign-in, so any host that can reach it gets its own
 * address out while its connection lasts (and one that is the network's
 * gateway, up to PLAN_MAX_RDP addresses it chose).  Azure Virtual Desktop and Windows
 * 365 connect out to a gateway instead ("reverse connect"), which this
 * cannot tell from any other connection, and are not covered.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_RDP_H
#define UVPN_RDP_H

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <stdbool.h>

#include "plan.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A TCP connection, as the system's table has it */
struct rdp_conn {
	SOCKADDR_INET remote, local;
	USHORT local_port; /* host order */
	DWORD state;	   /* MIB_TCP_STATE_* */
	DWORD pid;	   /* its owner */
};

/* Of the @n @conns, the peers of the established ones to local port @port
 * owned by process @pid (0: none, nothing then), into @out; no loopback or
 * link-local address, each once.  How many */
int rdp_pick(const struct rdp_conn *conns, int n, USHORT port, DWORD pid,
	     struct plan_rdp_peer out[PLAN_MAX_RDP]);

/* This computer's peers now, into @out: none while Remote Desktop does not
 * run.  How many */
int rdp_peers(struct plan_rdp_peer out[PLAN_MAX_RDP]);

/* Are these the same peers, in the same order? */
bool rdp_same(const struct plan_rdp_peer *a, int na, const struct plan_rdp_peer *b, int nb);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_RDP_H */
