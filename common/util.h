// SPDX-License-Identifier: MPL-2.0
// uvpn-windows: small helpers shared by the service and the GUI.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <windows.h>
#include <aclapi.h>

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

// Is @pipe's server the service?  Its owner is then SYSTEM (or, for
// --console, Administrators): a pipe another user made while the service
// was stopped is that user's, and is not told anything.
inline bool pipe_is_service(HANDLE pipe)
{
	PSID owner = nullptr;
	PSECURITY_DESCRIPTOR sd = nullptr;
	if (GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr,
			    nullptr, nullptr, &sd) != ERROR_SUCCESS)
		return false;
	bool ok = owner && (IsWellKnownSid(owner, WinLocalSystemSid) ||
			    IsWellKnownSid(owner, WinBuiltinAdministratorsSid));
	LocalFree(sd);
	return ok;
}

// Send one request to uvpn-service and return its reply; a transport
// failure comes back as an ok=0 reply.  @timeout_ms waits for the pipe,
// @reply_ms for the answer.  The server may identify us but
// not act as us (SECURITY_IDENTIFICATION), and gets nothing before it is
// known to be the service.
inline proto::Msg call(const proto::Msg &req, DWORD timeout_ms = 2000, DWORD reply_ms = 30000)
{
	// what the pipe's DACL gives interactive users: not FILE_CREATE_PIPE_INSTANCE
	constexpr DWORD ACCESS = FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES |
				 FILE_WRITE_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
	ULONGLONG until = GetTickCount64() + timeout_ms;
	HANDLE pipe;
	for (;;) {
		pipe = CreateFileW(proto::PIPE_NAME, ACCESS, 0, nullptr, OPEN_EXISTING,
				   FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT |
					   SECURITY_IDENTIFICATION,
				   nullptr);
		if (pipe != INVALID_HANDLE_VALUE)
			break;
		DWORD e = GetLastError();
		ULONGLONG now = GetTickCount64();
		if (e == ERROR_PIPE_BUSY && now < until &&
		    WaitNamedPipeW(proto::PIPE_NAME, (DWORD)(until - now)))
			continue;
		if (e == ERROR_FILE_NOT_FOUND)
			return proto::error("uvpn service is not running");
		return proto::error("cannot reach uvpn service: " + win_error(e));
	}
	if (!pipe_is_service(pipe)) {
		CloseHandle(pipe);
		return proto::error("uvpn service's pipe is not the service's: not using it");
	}
	// the answer within @reply_ms: a service that took the request and is
	// stuck must not hold the caller (the GUI's own thread, for some) for good
	DWORD mode = PIPE_READMODE_MESSAGE;
	std::string out = req.encode();
	std::string in(proto::MAX_MSG, '\0');
	DWORD n = 0;
	OVERLAPPED ov = {};
	ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	BOOL ok = ov.hEvent && SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr);
	DWORD e = ok ? NO_ERROR : GetLastError();
	if (ok && !TransactNamedPipe(pipe, out.data(), (DWORD)out.size(), in.data(),
				     (DWORD)in.size(), nullptr, &ov)) {
		e = GetLastError();
		if (e == ERROR_IO_PENDING) {
			if (WaitForSingleObject(ov.hEvent, reply_ms) == WAIT_TIMEOUT)
				CancelIo(pipe);
			e = NO_ERROR;
		} else {
			ok = FALSE;
		}
	}
	if (ok && !GetOverlappedResult(pipe, &ov, &n, TRUE)) {
		e = GetLastError();
		ok = FALSE;
	}
	if (ov.hEvent)
		CloseHandle(ov.hEvent);
	CloseHandle(pipe);
	if (!ok && e == ERROR_OPERATION_ABORTED) // there, but busy: "late"
		return proto::error("uvpn service did not answer in time").set("late", "1");
	if (!ok)
		return proto::error("cannot reach uvpn service: " + win_error(e));
	in.resize(n);
	return proto::Msg::decode(in);
}

} // namespace util
