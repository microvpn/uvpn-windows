// SPDX-License-Identifier: MPL-2.0
// uvpn-service: a security descriptor from SDDL, for CreateFile and
// friends.  One that could not be made is not valid(), and must not be
// used: its sa would be the default security, not a refusal.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <windows.h>
#include <sddl.h>

struct Sd {
	PSECURITY_DESCRIPTOR sd = nullptr;
	SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, FALSE};
	explicit Sd(const wchar_t *sddl)
	{
		if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd,
									 nullptr))
			sa.lpSecurityDescriptor = sd;
	}
	~Sd() { LocalFree(sd); }
	bool valid() const { return sd != nullptr; }
	Sd(const Sd &) = delete;
	Sd &operator=(const Sd &) = delete;
};
