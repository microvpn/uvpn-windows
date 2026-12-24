// SPDX-License-Identifier: MPL-2.0
// uvpn-service: where it keeps its files, and the profiles (uvpn configs)
// in %ProgramData%\uvpn\config.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <windows.h>

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// For C.  The file @name in data_dir()
void data_file(const wchar_t *name, wchar_t *path, size_t len);
// The profile @name's file; false if there is no such profile
bool profile_find(const char *name, wchar_t *path, size_t len);
// check_profile() of the @n bytes at @text: false with the reason in @err
bool profile_check(const char *text, size_t n, char *err, size_t errlen);

// An error for the Application event log, for what cannot go in our log
void event_log_error(const char *text);

#ifdef __cplusplus
}

#include <string>
#include <vector>

constexpr size_t MAX_PROFILE = 256 * 1024;

std::wstring data_dir();   // %ProgramData%\uvpn
std::wstring config_dir(); // its config, the profiles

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

#endif // __cplusplus
