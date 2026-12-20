// SPDX-License-Identifier: MPL-2.0
// uvpn-service: whose Windows session managed mode's provider runs in
// (seat.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include <windows.h>
#include <sddl.h>
#include <wtsapi32.h>

#include "seat.h"

const Seat *pick(const std::vector<Seat> &seats, DWORD console, DWORD keep,
		 const std::string &keep_sid)
{
	const Seat *cur = nullptr, *con = nullptr, *first = nullptr;
	bool anyone = false;
	for (const Seat &s : seats) {
		if (!keep_sid.empty() && s.id == keep && s.sid == keep_sid)
			cur = &s;
		if (!s.active)
			continue;
		anyone = true;
		if (s.id == console)
			con = &s;
		if (!first || s.logon < first->logon)
			first = &s;
	}
	if (cur && (cur->active || !anyone))
		return cur;
	return con ? con : first;
}

namespace {

// The user of @session in @sid, "" for none (the sign-in screen, session
// 0).  False if it could not be told
bool user_of(DWORD session, std::string *sid)
{
	HANDLE tok = nullptr;
	sid->clear();
	if (!WTSQueryUserToken(session, &tok)) {
		DWORD err = GetLastError(); // nobody there, or no such session
		return err == ERROR_NO_TOKEN || err == ERROR_FILE_NOT_FOUND ||
		       err == ERROR_CTX_WINSTATION_NOT_FOUND;
	}
	DWORD len = 0;
	GetTokenInformation(tok, TokenUser, nullptr, 0, &len);
	std::vector<char> buf(len);
	char *s = nullptr;
	bool ok = len && GetTokenInformation(tok, TokenUser, buf.data(), len, &len) &&
		  ConvertSidToStringSidA(((TOKEN_USER *)buf.data())->User.Sid, &s);
	if (ok) {
		*sid = s;
		LocalFree(s);
	}
	CloseHandle(tok);
	return ok;
}

uint64_t logon_of(DWORD session)
{
	WTSINFOW *info = nullptr;
	DWORD n = 0;
	uint64_t t = 0;
	if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, WTSSessionInfo,
					(LPWSTR *)&info, &n) &&
	    n >= sizeof(*info))
		t = (uint64_t)info->LogonTime.QuadPart;
	WTSFreeMemory(info);
	return t;
}

} // namespace

bool seats(std::vector<Seat> *out, DWORD keep)
{
	out->clear();
	WTS_SESSION_INFOW *list = nullptr;
	DWORD n = 0;
	if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &list, &n))
		return false;
	bool ok = true;
	for (DWORD i = 0; i < n; i++) {
		// session 0 is the services', never a user's
		if (list[i].SessionId == 0 ||
		    (list[i].State != WTSActive && list[i].State != WTSDisconnected))
			continue;
		Seat s;
		s.id = list[i].SessionId;
		if (!user_of(s.id, &s.sid)) {
			ok &= s.id != keep; // another's: as if it were not there
			continue;
		}
		if (s.sid.empty())
			continue; // none: the sign-in screen
		s.active = list[i].State == WTSActive;
		s.logon = logon_of(s.id);
		out->push_back(s);
	}
	WTSFreeMemory(list);
	return ok;
}
