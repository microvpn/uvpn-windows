/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: whose Windows session managed mode's provider runs in
 * (seat.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "seat.h"

#include <stdlib.h>
#include <string.h>
#include <wtsapi32.h>

#include "token.h"

const struct seat *seat_pick(const struct seat *seats, int n, DWORD console, DWORD keep,
			     const char *keep_sid)
{
	const struct seat *current = NULL, *at_console = NULL, *first = NULL;

	for (const struct seat *s = seats; s < seats + n; s++) {
		if (keep_sid[0] && s->id == keep && !strcmp(s->sid, keep_sid))
			current = s;
		if (!s->active)
			continue;
		if (s->id == console)
			at_console = s;
		if (!first || s->logon < first->logon)
			first = s;
	}
	if (current && (current->active || !first)) /* no first: nobody is active */
		return current;
	return at_console ? at_console : first;
}

/* The user of @session in @sid, "" for none (the sign-in screen).  False if
 * it could not be told */
static bool user_of(DWORD session, char *sid, size_t len)
{
	HANDLE tok;
	DWORD e;
	bool ok;

	sid[0] = 0;
	if (!WTSQueryUserToken(session, &tok)) {
		e = GetLastError(); /* nobody there, or no such session */
		return e == ERROR_NO_TOKEN || e == ERROR_FILE_NOT_FOUND ||
		       e == ERROR_CTX_WINSTATION_NOT_FOUND;
	}
	ok = token_sid(tok, sid, len);
	CloseHandle(tok);
	return ok;
}

static uint64_t logon_of(DWORD session)
{
	WTSINFOW *info = NULL;
	DWORD n = 0;
	uint64_t t = 0;

	if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, WTSSessionInfo,
					(LPWSTR *)&info, &n) &&
	    n >= sizeof(*info))
		t = (uint64_t)info->LogonTime.QuadPart;
	WTSFreeMemory(info);
	return t;
}

bool seat_list(struct seat **seats, int *n, DWORD keep)
{
	WTS_SESSION_INFOW *list;
	DWORD count;
	bool ok = true;

	*seats = NULL;
	*n = 0;
	if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &list, &count))
		return false;
	*seats = calloc(count + 1, sizeof(**seats));
	for (DWORD i = 0; *seats && i < count; i++) {
		struct seat *s = &(*seats)[*n];

		/* session 0 is the services', never a user's */
		if (list[i].SessionId == 0 ||
		    (list[i].State != WTSActive && list[i].State != WTSDisconnected))
			continue;
		s->id = list[i].SessionId;
		if (!user_of(s->id, s->sid, sizeof(s->sid))) {
			if (s->id == keep)
				ok = false; /* another's: as if it were not there */
			continue;
		}
		if (!s->sid[0])
			continue; /* none: the sign-in screen */
		s->active = list[i].State == WTSActive;
		s->logon = logon_of(s->id);
		(*n)++;
	}
	WTSFreeMemory(list);
	return ok && *seats;
}
