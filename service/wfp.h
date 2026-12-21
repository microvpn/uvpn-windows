/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the DNS block.  WFP filters that block DNS (TCP and UDP
 * to port 53, IPv4 and IPv6) on every interface but the session's
 * adapter, as OpenVPN's --block-outside-dns does, and loopback, so a
 * resolver on this machine still answers.  Unlike OpenVPN, no program is
 * let through, uvpn included: its name lookups come from the DNS client
 * service anyway, so a VPN server on port 53 is the only thing that would
 * need it, and the block cuts such a server.
 *
 * The filters live in a dynamic WFP session: closing it, or the service
 * process ending for any reason, removes them, so nothing is left to
 * clean up after a crash.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_WFP_H
#define UVPN_WFP_H

#include <winsock2.h>
#include <windows.h>
#include <ifdef.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Block DNS on every interface but @luid: *@engine is the WFP session
 * holding the filters.  @timing gets how long each step took ("engine N
 * ms, sublayer N ms, ..."): BFE serialises changes, and another's can hold
 * ours.  NO_ERROR, or a Win32 error with nothing left in place.
 */
DWORD dns_block_on(HANDLE *engine, NET_LUID luid, char *timing, size_t timing_len);

/* The filters gone: *@engine closed and NULL.  Nothing if it is NULL. */
void dns_block_off(HANDLE *engine);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_WFP_H */
