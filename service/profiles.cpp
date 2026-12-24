// SPDX-License-Identifier: MPL-2.0
// uvpn-service: its files and the profiles (profiles.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include <windows.h>
#include <aclapi.h>
#include <objbase.h>
#include <shlobj.h>

#include <algorithm>

#include "profiles.h"
#include "sd.h"
#include "util.h"

using util::narrow;
using util::widen;

std::wstring data_dir()
{
	PWSTR p = nullptr;
	std::wstring d = L"C:\\ProgramData";
	if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &p)))
		d = p;
	CoTaskMemFree(p);
	return d + L"\\uvpn";
}

std::wstring config_dir() { return data_dir() + L"\\config"; }

void event_log(WORD type, const std::wstring &msg)
{
	HANDLE src = RegisterEventSourceW(nullptr, L"uvpn");
	if (!src)
		return;
	const wchar_t *s = msg.c_str();
	ReportEventW(src, type, 0, 0, nullptr, 1, 0, &s, nullptr);
	DeregisterEventSource(src);
}

void event_log_error(const char *text)
{
	event_log(EVENTLOG_ERROR_TYPE, util::widen(text));
}

namespace {

// Is @d a directory of ours: a real one (no junction or link) owned by
// SYSTEM or the administrators?
bool trusted_dir(const std::wstring &d)
{
	DWORD a = GetFileAttributesW(d.c_str());
	if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY) ||
	    (a & FILE_ATTRIBUTE_REPARSE_POINT))
		return false;
	PSID owner = nullptr;
	PSECURITY_DESCRIPTOR sd = nullptr;
	if (GetNamedSecurityInfoW(d.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner,
				  nullptr, nullptr, nullptr, &sd) != ERROR_SUCCESS)
		return false;
	bool ok = IsWellKnownSid(owner, WinLocalSystemSid) ||
		  IsWellKnownSid(owner, WinBuiltinAdministratorsSid);
	LocalFree(sd);
	return ok;
}

} // namespace

// Our directories, SYSTEM's and readable by SYSTEM and administrators only.
// One that is there but not ours (a user may create it in ProgramData
// before uvpn is installed, keeping it as its owner, or make it a link)
// is moved aside, not taken over: what they put in it, such as links
// where we write profiles or the log, would stay.  False if they cannot
// be made ours.
bool make_dirs()
{
	Sd sd(L"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
	if (!sd.valid()) {
		event_log(EVENTLOG_ERROR_TYPE,
			  L"uvpn-service: the data folders' security descriptor: " +
				  util::widen(util::win_error(GetLastError())));
		return false;
	}
	for (const std::wstring &d : {data_dir(), config_dir()}) {
		if (GetFileAttributesW(d.c_str()) != INVALID_FILE_ATTRIBUTES && !trusted_dir(d)) {
			GUID g;
			wchar_t gs[64];
			CoCreateGuid(&g);
			StringFromGUID2(g, gs, ARRAYSIZE(gs));
			std::wstring aside = d + L".untrusted-" + gs;
			// a junction or link moves as itself, not its target
			if (!MoveFileExW(d.c_str(), aside.c_str(), 0)) {
				event_log(EVENTLOG_ERROR_TYPE,
					  L"uvpn-service: " + d +
						  L" is not the service's and cannot be moved aside: " +
						  util::widen(util::win_error(GetLastError())));
				return false;
			}
			event_log(EVENTLOG_WARNING_TYPE, L"uvpn-service: " + d +
								 L" was not the service's: moved to " +
								 aside);
		}
		CreateDirectoryW(d.c_str(), &sd.sa);
		SetFileSecurityW(d.c_str(),
				 OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION |
					 PROTECTED_DACL_SECURITY_INFORMATION,
				 sd.sd);
		if (!trusted_dir(d)) {
			event_log(EVENTLOG_ERROR_TYPE, L"uvpn-service: cannot make " + d +
							       L" the service's");
			return false;
		}
	}
	return true;
}

bool valid_name(const std::string &n)
{
	if (n.empty() || n.size() > 64 || n.front() == '.' || n.front() == ' ' ||
	    n.back() == '.' || n.back() == ' ')
		return false;
	for (char c : n)
		if (!isalnum((unsigned char)c) && c != '-' && c != '_' && c != '.' && c != ' ')
			return false;
	return true;
}

std::wstring profile_path(const std::string &name)
{
	return config_dir() + L"\\" + widen(name) + L".conf";
}

std::vector<std::string> list_profiles()
{
	std::vector<std::string> v;
	WIN32_FIND_DATAW fd;
	HANDLE h = FindFirstFileW((config_dir() + L"\\*.conf").c_str(), &fd);
	if (h == INVALID_HANDLE_VALUE)
		return v;
	do {
		std::wstring f = fd.cFileName;
		std::string n = narrow(f.substr(0, f.size() - 5));
		if (valid_name(n))
			v.push_back(n);
	} while (FindNextFileW(h, &fd));
	FindClose(h);
	std::sort(v.begin(), v.end());
	return v;
}

void data_file(const wchar_t *name, wchar_t *path, size_t len)
{
	swprintf(path, len, L"%ls\\%ls", data_dir().c_str(), name);
}

bool profile_find(const char *name, wchar_t *path, size_t len)
{
	if (!valid_name(name))
		return false;
	std::wstring p = profile_path(name);
	return p.size() < len && !wcscpy_s(path, len, p.c_str()) &&
	       GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}
