// SPDX-License-Identifier: MPL-2.0
// uvpn-service: where it keeps its files, and the profiles (uvpn configs)
// in %ProgramData%\uvpn\config.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <windows.h>

#include <string>
#include <vector>

constexpr size_t MAX_PROFILE = 256 * 1024;

std::wstring data_dir();   // %ProgramData%\uvpn
std::wstring config_dir(); // its config, the profiles
std::wstring log_path();   // the last session's log

// A line for the Application event log, for what cannot go in our log
void event_log(WORD type, const std::wstring &msg);

// Make data_dir() and config_dir() the service's own (see there).  False
// if they cannot be.
bool make_dirs();

// Is @n a name a profile may have (it becomes a file name)?
bool valid_name(const std::string &n);
std::wstring profile_path(const std::string &name);
std::vector<std::string> list_profiles(); // sorted

// Is @text a profile the service may give uvpn?  An error, or "".
std::string check_profile(const std::string &text);

// What uvpn said as it ended by itself (a profile it refused at start, a
// key that does not load): its reason, as one line for the user ("line
// N: ..." when it named the profile's line), printable and short
std::string uvpn_refusal(const std::string &out);
