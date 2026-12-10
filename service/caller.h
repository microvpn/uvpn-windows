// SPDX-License-Identifier: MPL-2.0
// uvpn-service: who is asking, on the GUI's pipe.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
//
// Any interactive user may connect a profile.  Adding and removing
// profiles is for managers: administrators and Network Configuration
// Operators (S-1-5-32-556, the same SID on every Windows), counted with
// the user's full token, so that the GUI need not run elevated.  A
// session belongs to the user who connected it: only they and managers
// see its log and sign-in, answer its challenge or disconnect it.

#pragma once

#include <windows.h>

#include <string>

struct Caller {
	std::string sid; // empty: unknown, owns nothing
	bool manager = false;

	static Caller service() { return {"S-1-5-18", true}; }
};

// The client of @pipe, from its token; it must have sent something first.
Caller identify(HANDLE pipe);

constexpr char NOT_OWNER[] = "this connection belongs to another user";
constexpr char NOT_MANAGER[] =
	"this needs an administrator or a member of Network Configuration Operators";
