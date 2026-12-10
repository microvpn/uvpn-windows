// SPDX-License-Identifier: MPL-2.0
// uvpn-service: who is asking (caller.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include <windows.h>
#include <sddl.h>

#include "caller.h"

// Is @tok (an impersonation token) in any of the groups that manage
// profiles?
namespace {

bool is_manager(HANDLE tok)
{
	for (WELL_KNOWN_SID_TYPE t :
	     {WinLocalSystemSid, WinBuiltinAdministratorsSid, WinBuiltinNetworkConfigurationOperatorsSid}) {
		BYTE sid[SECURITY_MAX_SID_SIZE];
		DWORD n = sizeof(sid);
		BOOL member = FALSE;
		if (CreateWellKnownSid(t, nullptr, sid, &n) && CheckTokenMembership(tok, sid, &member) &&
		    member)
			return true;
	}
	return false;
}

} // namespace

// The client of @pipe, from its token.  Under UAC an administrator's
// (or an operator's) GUI runs with those groups for deny only; they are
// then looked for in the linked, full token.
Caller identify(HANDLE pipe)
{
	Caller c;
	if (!ImpersonateNamedPipeClient(pipe))
		return c;
	HANDLE tok = nullptr;
	BOOL ok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tok);
	if (!RevertToSelf())
		TerminateProcess(GetCurrentProcess(), 1); // never go on as the client
	if (!ok)
		return c;

	BYTE buf[SECURITY_MAX_SID_SIZE + sizeof(TOKEN_USER)];
	DWORD n;
	char *s = nullptr;
	if (GetTokenInformation(tok, TokenUser, buf, sizeof(buf), &n) &&
	    ConvertSidToStringSidA(((TOKEN_USER *)buf)->User.Sid, &s)) {
		c.sid = s;
		LocalFree(s);
	}
	c.manager = is_manager(tok);
	TOKEN_LINKED_TOKEN linked = {};
	if (!c.manager &&
	    GetTokenInformation(tok, TokenLinkedToken, &linked, sizeof(linked), &n)) {
		HANDLE dup = nullptr;
		if (DuplicateToken(linked.LinkedToken, SecurityIdentification, &dup)) {
			c.manager = is_manager(dup);
			CloseHandle(dup);
		}
		CloseHandle(linked.LinkedToken);
	}
	CloseHandle(tok);
	if (c.sid.empty())
		c.manager = false;
	return c;
}
