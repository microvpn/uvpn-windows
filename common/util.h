// SPDX-License-Identifier: MPL-2.0
// uvpn-windows: small helpers shared by the service and the GUI.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <windows.h>

#include <string>

#include "proto.h"

namespace util {

inline std::wstring widen(const std::string &s)
{
	if (s.empty())
		return {};
	int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
	std::wstring w(n, L'\0');
	MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
	return w;
}

inline std::string narrow(const std::wstring &w)
{
	if (w.empty())
		return {};
	int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0,
				    nullptr, nullptr);
	std::string s(n, '\0');
	WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr,
			    nullptr);
	return s;
}

inline std::string win_error(DWORD e)
{
	wchar_t *buf = nullptr;
	DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
					 FORMAT_MESSAGE_IGNORE_INSERTS,
				 nullptr, e, 0, (LPWSTR)&buf, 0, nullptr);
	std::wstring w = n ? std::wstring(buf, n) : L"";
	LocalFree(buf);
	while (!w.empty() && (w.back() == L'\n' || w.back() == L'\r' || w.back() == L' ' ||
			      w.back() == L'.'))
		w.pop_back();
	return narrow(w) + " (" + std::to_string(e) + ")";
}

// The directory of the running executable, with a trailing backslash.
inline std::wstring exe_dir()
{
	wchar_t buf[MAX_PATH];
	DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
	std::wstring p(buf, n);
	return p.substr(0, p.find_last_of(L'\\') + 1);
}

// Send one request to uvpn-service and return its reply; a transport
// failure comes back as an ok=0 reply.
inline proto::Msg call(const proto::Msg &req, DWORD timeout_ms = 2000)
{
	std::string out = req.encode();
	std::string in(proto::MAX_MSG, '\0');
	DWORD n = 0;
	if (!CallNamedPipeW(proto::PIPE_NAME, out.data(), (DWORD)out.size(), in.data(),
			    (DWORD)in.size(), &n, timeout_ms)) {
		DWORD e = GetLastError();
		if (e == ERROR_FILE_NOT_FOUND)
			return proto::error("uvpn service is not running");
		return proto::error("cannot reach uvpn service: " + win_error(e));
	}
	in.resize(n);
	return proto::Msg::decode(in);
}

} // namespace util
