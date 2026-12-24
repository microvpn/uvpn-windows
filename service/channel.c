/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the channel to a program it starts (channel.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "channel.h"

#include <objbase.h>
#include <sddl.h>
#include <stdio.h>

#include "winerr.h"

/* @what failed, with the last error: false */
static bool failed(const char *what, char *err, size_t errlen)
{
	char why[300];

	win_error(GetLastError(), why, sizeof(why));
	snprintf(err, errlen, "%s: %s", what, why);
	return false;
}

/* The service's end: under a fresh name, one instance, open to SYSTEM only.
 * We connect its client end ourselves, so nobody else can. */
static HANDLE make_server(const wchar_t *name)
{
	SECURITY_ATTRIBUTES sa = {sizeof(sa), NULL, FALSE};
	HANDLE h;
	DWORD e;

	if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
		    L"D:P(A;;GA;;;SY)", SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL))
		return INVALID_HANDLE_VALUE;
	h = CreateNamedPipeW(name,
			     PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
				     FILE_FLAG_FIRST_PIPE_INSTANCE,
			     PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT |
				     PIPE_REJECT_REMOTE_CLIENTS,
			     1, CHANNEL_MAX, CHANNEL_MAX, 0, &sa);
	e = GetLastError();
	LocalFree(sa.lpSecurityDescriptor);
	SetLastError(e);
	return h;
}

bool channel_make(HANDLE *server, HANDLE *client, char *err, size_t errlen)
{
	SECURITY_ATTRIBUTES inherit = {sizeof(inherit), NULL, TRUE};
	DWORD mode = PIPE_READMODE_MESSAGE;
	wchar_t guid[64], name[128];
	GUID g;

	CoCreateGuid(&g);
	StringFromGUID2(&g, guid, 64);
	swprintf(name, 128, L"\\\\.\\pipe\\uvpn-helper-%ls", guid);
	*server = make_server(name);
	if (*server == INVALID_HANDLE_VALUE)
		return failed("creating the channel", err, errlen);
	*client = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, &inherit, OPEN_EXISTING,
			      FILE_FLAG_OVERLAPPED, NULL);
	if (*client != INVALID_HANDLE_VALUE &&
	    SetNamedPipeHandleState(*client, &mode, NULL, NULL))
		return true;
	failed("opening the channel", err, errlen);
	if (*client != INVALID_HANDLE_VALUE)
		CloseHandle(*client);
	CloseHandle(*server);
	return false;
}

/* The read or write that @ov is of, @started or not, waited for */
static bool finish(HANDLE chan, OVERLAPPED *ov, BOOL started, DWORD *n, DWORD ms)
{
	bool late = false;
	DWORD e;

	if (started || GetLastError() == ERROR_IO_PENDING) {
		late = WaitForSingleObject(ov->hEvent, ms) == WAIT_TIMEOUT;
		if (late)
			CancelIoEx(chan, ov);
		started = GetOverlappedResult(chan, ov, n, TRUE);
	}
	e = late && !started ? ERROR_TIMEOUT : GetLastError();
	CloseHandle(ov->hEvent);
	SetLastError(e);
	return started;
}

bool channel_read(HANDLE chan, void *buf, DWORD len, DWORD *n, DWORD ms)
{
	OVERLAPPED ov = {0};

	ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
	return finish(chan, &ov, ReadFile(chan, buf, len, NULL, &ov), n, ms);
}

bool channel_write(HANDLE chan, const void *buf, DWORD len, DWORD ms)
{
	OVERLAPPED ov = {0};
	DWORD n;

	ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
	return finish(chan, &ov, WriteFile(chan, buf, len, NULL, &ov), &n, ms);
}

bool channel_read_begin(HANDLE chan, OVERLAPPED *ov, void *buf, DWORD len)
{
	return ReadFile(chan, buf, len, NULL, ov) || GetLastError() == ERROR_IO_PENDING;
}

bool channel_read_end(HANDLE chan, OVERLAPPED *ov, DWORD *n)
{
	return GetOverlappedResult(chan, ov, n, TRUE);
}

void channel_close(HANDLE chan, OVERLAPPED *ov)
{
	DWORD n;

	if (ov) {
		CancelIoEx(chan, ov);
		GetOverlappedResult(chan, ov, &n, TRUE); /* it is done with the buffer */
	}
	CloseHandle(chan);
}
