// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the GUI's pipe (pipe.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include <windows.h>

#include <cstdio>
#include <string>
#include <thread>

#include "answer.h"
#include "caller.h"
#include "pipe.h"
#include "proto.h"
#include "sd.h"
#include "util.h"

namespace {

// The pipe: SYSTEM, administrators, and interactive users, who may read
// and write but not create instances.  (The tests run as a plain user.)
#ifndef PIPE_SDDL
#define PIPE_SDDL L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;IU)"
#endif

// Instances at once, each served on a thread of its own for up to 10 s (a
// log with wait); a GUI uses two or three.  Windows refuses more (a client
// sees the pipe busy), so that a user opening connections in a loop cannot
// run the service, which is LocalSystem, out of threads.
constexpr DWORD MAX_CLIENTS = 64;

// Blocking ReadFile/WriteFile on an overlapped pipe handle.
BOOL pipe_io(HANDLE pipe, bool write, void *buf, DWORD len, DWORD *n)
{
	OVERLAPPED ov = {};
	ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	BOOL ok = write ? WriteFile(pipe, buf, len, nullptr, &ov)
			: ReadFile(pipe, buf, len, nullptr, &ov);
	if (ok || GetLastError() == ERROR_IO_PENDING || GetLastError() == ERROR_MORE_DATA) {
		if (WaitForSingleObject(ov.hEvent, 5000) != WAIT_OBJECT_0) {
			CancelIo(pipe);
			WaitForSingleObject(ov.hEvent, INFINITE);
		}
		ok = GetOverlappedResult(pipe, &ov, n, FALSE);
	}
	DWORD e = GetLastError();
	CloseHandle(ov.hEvent);
	SetLastError(e);
	return ok;
}

void serve_client(HANDLE pipe, struct control *control, struct provider *provider)
{
	std::string req;
	char buf[16384];
	for (;;) {
		DWORD n = 0;
		BOOL ok = pipe_io(pipe, false, buf, sizeof(buf), &n);
		DWORD e = GetLastError();
		req.append(buf, n);
		if (req.size() > proto::MAX_MSG)
			break;
		if (ok) {
			// a client can be impersonated once we have read from it
			struct caller c;
			caller_identify(pipe, &c);
			struct text reply = {};
			answer(req.data(), req.size(), {c.sid, c.manager}, control, provider, &reply);
			DWORD w;
			if (!reply.failed)
				pipe_io(pipe, true, reply.s, (DWORD)reply.len, &w);
			text_free(&reply);
			FlushFileBuffers(pipe);
			break;
		}
		if (e != ERROR_MORE_DATA)
			break;
	}
	DisconnectNamedPipe(pipe);
	CloseHandle(pipe);
}

} // namespace

bool serve(HANDLE quit, struct control *control, struct provider *provider)
{
	SECURITY_ATTRIBUTES sa; // kept: the pipe is made as long as the service runs
	if (!sd_make(PIPE_SDDL, &sa)) {
		fprintf(stderr, "uvpn-service: the pipe's security descriptor: %s\n",
			util::win_error(GetLastError()).c_str());
		return false;
	}
	bool first = true;
	OVERLAPPED ov = {};
	ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	for (;;) {
		HANDLE pipe = CreateNamedPipeW(
			proto::PIPE_NAME,
			PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
				(first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
			PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT |
				PIPE_REJECT_REMOTE_CLIENTS,
			MAX_CLIENTS, (DWORD)proto::MAX_MSG, (DWORD)proto::MAX_MSG, 0,
			&sa);
		if (pipe == INVALID_HANDLE_VALUE) {
			// ERROR_PIPE_BUSY: MAX_CLIENTS served; one more when one ends
			if (GetLastError() != ERROR_PIPE_BUSY)
				fprintf(stderr, "uvpn-service: cannot create %ls: %s\n",
					proto::PIPE_NAME, util::win_error(GetLastError()).c_str());
			if (first) {
				CloseHandle(ov.hEvent);
				return false;
			}
			if (WaitForSingleObject(quit, 1000) == WAIT_OBJECT_0)
				break;
			continue;
		}
		first = false;

		ResetEvent(ov.hEvent);
		bool connected = ConnectNamedPipe(pipe, &ov) != 0;
		if (!connected) {
			DWORD e = GetLastError();
			if (e == ERROR_PIPE_CONNECTED) {
				connected = true;
			} else if (e == ERROR_IO_PENDING) {
				HANDLE w[2] = {ov.hEvent, quit};
				if (WaitForMultipleObjects(2, w, FALSE, INFINITE) != WAIT_OBJECT_0) {
					CancelIo(pipe);
					CloseHandle(pipe);
					break;
				}
				DWORD n;
				connected = GetOverlappedResult(pipe, &ov, &n, FALSE) != 0;
			}
		}
		if (!connected) {
			CloseHandle(pipe);
			continue;
		}
		std::thread(serve_client, pipe, control, provider).detach();
	}
	CloseHandle(ov.hEvent);
	return true;
}
