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
#include <cstring>
#include <sstream>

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

namespace {

std::string lower(std::string s)
{
	for (auto &c : s)
		c = (char)tolower((unsigned char)c);
	return s;
}

} // namespace

// A profile must not make uvpn read files (it gets only the profile, as an
// open handle), whoever added it (a Network Configuration Operator is no
// administrator): key material comes inline, and the options the service
// sets itself are refused.
static std::string check_profile(const std::string &text)
{
	if (text.size() > MAX_PROFILE)
		return "the profile is too large";
	if (text.find('\0') != std::string::npos)
		return "the profile is not a text file";
	// uvpn trims with isspace(), which takes these too; no profile needs
	// them, so rather than trim alike everywhere, refuse them
	if (text.find_first_of("\v\f") != std::string::npos)
		return "the profile holds a vertical tab or form feed";
	// uvpn drops every '\r' before it parses (config_read_fp()); read
	// what it reads
	std::string plain = text;
	plain.erase(std::remove(plain.begin(), plain.end(), '\r'), plain.end());
	std::istringstream in(plain);
	std::string line, inline_tag;
	bool in_block = false; // inline_tag may be "", for "<>"
	int n = 0;
	while (std::getline(in, line)) {
		n++;
		std::string where = " (line " + std::to_string(n) + ")";

		// An inline block ends only at a line that is "</tag>" and
		// blanks, before it or after, as uvpn reads it (block_end()); more
		// on that line is an error there too.  Ending a block where uvpn
		// would not is safe (its options are then only data to uvpn), the
		// other way round is not.
		if (in_block) {
			std::string closing = "</" + inline_tag + ">";
			size_t at = line.find_first_not_of(" \t");
			if (at != std::string::npos && line.compare(at, closing.size(), closing) == 0) {
				if (line.find_first_not_of(" \t\r", at + closing.size()) != std::string::npos)
					return "text after " + closing + where;
				in_block = false;
			}
			continue;
		}

		size_t b = line.find_first_not_of(" \t\r");
		if (b == std::string::npos)
			continue;
		size_t e = line.find_last_not_of(" \t\r");
		line = line.substr(b, e - b + 1);
		if (line[0] == '#' || line[0] == ';')
			continue;
		if (line[0] == '<') {
			// <connection>, <pull> and <peer> hold options, checked
			// like the rest; any other block is inline data.  As
			// written: uvpn's tags are case-sensitive, and to it
			// "<PULL>" is a block of data like any other
			if (line == "<connection>" || line == "</connection>" || line == "<pull>" ||
			    line == "</pull>" || line == "<peer>" || line == "</peer>")
				continue;
			// a block opens as in uvpn: "<", not "/", ..., ">"; "<>"
			// too (tag "")
			if (line.size() >= 2 && line.back() == '>' && line[1] != '/')
				inline_tag = line.substr(1, line.size() - 2), in_block = true;
			continue;
		}

		std::istringstream ws(line);
		std::string opt, arg;
		ws >> opt >> arg;
		if (opt.rfind("--", 0) == 0)
			opt = opt.substr(2);
		opt = lower(opt);
		if (opt == "config" || opt == "service" || opt == "tun-fd" || opt == "helper" ||
		    opt == "config-handle" || opt == "dco-handle")
			return "option '" + opt + "' is not allowed in a profile" + where;
		// uvpn runs on the service's adapter whatever the profile says,
		// which suits the usual "dev tun"; a tap device it cannot be
		if ((opt == "dev" || opt == "dev-type") && lower(arg).rfind("tun", 0) != 0)
			return "'" + opt + " " + arg + "' is not supported: uvpn is tun only" + where;
		if (opt == "ca" || opt == "cert" || opt == "key" || opt == "tls-crypt" ||
		    opt == "tls-crypt-v2")
			return "'" + opt + "' must be inline, as <" + opt + ">...</" + opt +
			       ">" + where;
		// a filter DLL: uvpn refuses it on Windows (and would refuse
		// it from the helper as a file anyway); said here, at import
		if (opt == "wire-plugin")
			return "'wire-plugin' is not supported on Windows" + where;
		if (opt == "auth-user-pass" && !arg.empty())
			return "'auth-user-pass FILE' is not supported: put the username "
			       "and password inline in an <auth-user-pass> block" +
			       where;
	}
	// uvpn refuses a block that never ends; so do we, rather than guess
	// where it thinks it ends
	if (in_block)
		return "<" + inline_tag + "> is not closed";
	return {};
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

bool profile_check(const char *text, size_t n, char *err, size_t errlen)
{
	std::string why = check_profile(std::string(text, n));
	snprintf(err, errlen, "%s", why.c_str());
	return why.empty();
}
