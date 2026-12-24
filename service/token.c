/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: whose a token is (token.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "token.h"

#include <sddl.h>
#include <stdio.h>

bool token_sid(HANDLE tok, char *sid, size_t len)
{
	union {
		TOKEN_USER user;
		BYTE room[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
	} u;
	DWORD n;
	char *text;

	sid[0] = 0;
	if (!GetTokenInformation(tok, TokenUser, &u, sizeof(u), &n) ||
	    !ConvertSidToStringSidA(u.user.User.Sid, &text))
		return false;
	snprintf(sid, len, "%s", text);
	LocalFree(text);
	return true;
}
