/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: whose Windows session managed mode's provider runs in.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 *
 * One provider at a time, for one user, as there is one tunnel.  The user
 * is the one at the console, or one signed in over Remote Desktop (a
 * Cloud PC, a virtual desktop, an office PC used from home), whose session
 * is never the console's.  The rule (seat_pick()):
 *
 * - the provider's user keeps it while their session is active (locked
 *   counts as active), and while it is disconnected (Remote Desktop
 *   closed without signing out, or the console switched to another user)
 *   as long as nobody else is active;
 * - otherwise the console's user, if someone is signed in there and
 *   active;
 * - otherwise the active session signed in earliest;
 * - otherwise none.
 */
#ifndef UVPN_SEAT_H
#define UVPN_SEAT_H

#include <stdbool.h>
#include <stdint.h>
#include <windows.h>

#include "svclog.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A Windows session with a user signed in */
struct seat {
	DWORD id;
	char sid[SVCLOG_SID]; /* the user's */
	bool active;	      /* else disconnected */
	uint64_t logon;	      /* when they signed in (FILETIME) */
};

/* Of the @n @seats (with @console the console's session id), the one the
 * provider runs in, given that it runs in session @keep for user @keep_sid
 * now (keep_sid "": nowhere); NULL for none */
const struct seat *seat_pick(const struct seat *seats, int n, DWORD console, DWORD keep,
			     const char *keep_sid);

/* The sessions now, *@n in *@seats, for the caller to free(): active or
 * disconnected, with a user; one whose user cannot be read is left out.
 * False if the list could not be read, or session @keep's user (then nothing
 * should change on that account, for a while); *@seats is what was read */
bool seat_list(struct seat **seats, int *n, DWORD keep);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_SEAT_H */
