/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: who is asking (caller.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "caller.h"

#include <string.h>

#include "token.h"

/* Is @tok, an impersonation token, in any of the groups that manage profiles? */
static bool is_manager(HANDLE tok)
{
	static const WELL_KNOWN_SID_TYPE groups[] = {
		WinLocalSystemSid,
		WinBuiltinAdministratorsSid,
		WinBuiltinNetworkConfigurationOperatorsSid,
	};

	for (int i = 0; i < ARRAYSIZE(groups); i++) {
		BYTE sid[SECURITY_MAX_SID_SIZE];
		DWORD n = sizeof(sid);
		BOOL member = FALSE;

		if (CreateWellKnownSid(groups[i], NULL, sid, &n) &&
		    CheckTokenMembership(tok, sid, &member) && member)
			return true;
	}
	return false;
}

/* Under UAC an administrator's (or an operator's) GUI runs with those groups
 * for deny only: they are looked for in @tok's linked, full token */
static bool is_manager_in_full(HANDLE tok)
{
	TOKEN_LINKED_TOKEN linked = {0};
	HANDLE dup = NULL;
	bool manager = false;
	DWORD n;

	if (!GetTokenInformation(tok, TokenLinkedToken, &linked, sizeof(linked), &n))
		return false;
	if (DuplicateToken(linked.LinkedToken, SecurityIdentification, &dup)) {
		manager = is_manager(dup);
		CloseHandle(dup);
	}
	CloseHandle(linked.LinkedToken);
	return manager;
}

void caller_identify(HANDLE pipe, struct caller *c)
{
	HANDLE tok = NULL;
	BOOL ok;

	memset(c, 0, sizeof(*c));
	if (!ImpersonateNamedPipeClient(pipe))
		return;
	ok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tok);
	if (!RevertToSelf())
		TerminateProcess(GetCurrentProcess(), 1); /* never go on as the client */
	if (!ok)
		return;
	if (token_sid(tok, c->sid, sizeof(c->sid)))
		c->manager = is_manager(tok) || is_manager_in_full(tok);
	CloseHandle(tok);
}
