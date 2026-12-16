// SPDX-License-Identifier: MPL-2.0
// uvpn-service: starting uvpn without privileges.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
//
// uvpn runs with a restricted token (no privileges, SYSTEM and
// Administrators for deny only, low integrity) on a desktop of its own, in
// a job of its own.  It inherits only its channel to the service, the
// profile and the adapter's device, open; it asks the service, over the
// channel, for what needs privileges (helper.cpp, and docs/PRIVSEP.md in
// uvpn).  For testing the service alone, HKLM\SOFTWARE\uvpn HelperTest=1
// starts "uvpn-service --fake-uvpn" in uvpn's place.

#pragma once

#include <windows.h>

#include <string>

constexpr DWORD CHAN_MAX = 64 * 1024; // a message on uvpn's channel

// A uvpn, started for one session
struct Uvpn {
	HANDLE proc = nullptr;   // the process
	HANDLE thread = nullptr; // its first thread, until resume()
	HANDLE job = nullptr;    // its job: it alone, killed when the job is
	HANDLE chan = nullptr;   // our end of its channel
	HANDLE out = nullptr;    // its stdout and stderr, to read
	// how long its start took, ms: its token, desktop and channel; the
	// process made (suspended)
	ULONGLONG prepare_ms = 0, create_ms = 0;

	// Let it run
	void resume();
	// Kill it, close everything
	void close();
};

// Start uvpn on the profile at @path, suspended.  An error, or "": the
// adapter is then ours (uvpn has its device open).
std::string launch(const std::wstring &path, Uvpn *u);

// A channel: a message-mode pipe open to SYSTEM only, both ends ours and
// overlapped; the client's inheritable
bool make_channel(HANDLE *server, HANDLE *client, std::string *err);
// A handle as a command line takes it
std::wstring handle_arg(HANDLE h);

// An overlapped read or write on the channel, waiting at most @ms for it
// (then failing with ERROR_TIMEOUT).
BOOL chan_io(HANDLE pipe, bool write, void *buf, DWORD len, DWORD *n, DWORD ms = INFINITE);
