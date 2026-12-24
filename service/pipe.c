/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the GUI's pipe (pipe.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "pipe.h"

#include <stdio.h>
#include <stdlib.h>

#include "answer.h"
#include "caller.h"
#include "pipename.h"
#include "sd.h"
#include "winerr.h"

/* The pipe: SYSTEM, administrators, and interactive users, who may read and
 * write but not create instances.  (The tests run as a plain user.) */
#ifndef PIPE_SDDL
#define PIPE_SDDL L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;IU)"
#endif

/* Instances at once, each served on a thread of its own for up to 10 s (a log
 * with wait); a GUI uses two or three.  Windows refuses more (a client sees the
 * pipe busy), so that a user opening connections in a loop cannot run the
 * service, which is LocalSystem, out of threads. */
#define MAX_CLIENTS 64

#define IO_MS 5000 /* for a client to write its request, or read its reply */

/* ------------------------------------------------------------------ */
/* a client, on a thread of its own */

struct client {
	HANDLE pipe;
	struct control *control;
	struct provider *provider;
};

/* The end of a read or write that began with @begun, in IO_MS or not at all:
 * NO_ERROR, or why not.  *@n is the bytes done */
static DWORD finish_io(HANDLE pipe, OVERLAPPED *ov, BOOL begun, DWORD *n)
{
	DWORD e = begun ? NO_ERROR : GetLastError();

	*n = 0;
	if (e && e != ERROR_IO_PENDING && e != ERROR_MORE_DATA)
		return e;
	if (WaitForSingleObject(ov->hEvent, IO_MS) != WAIT_OBJECT_0)
		CancelIo(pipe);
	return GetOverlappedResult(pipe, ov, n, TRUE) ? NO_ERROR : GetLastError();
}

/* One message into @req, NUL-terminated; false if there is none, or it is too
 * large */
static bool read_message(HANDLE pipe, HANDLE event, struct text *req)
{
	char part[16384];
	DWORD n, e;

	do {
		OVERLAPPED ov = {.hEvent = event};
		BOOL begun = ReadFile(pipe, part, sizeof(part), NULL, &ov);

		e = finish_io(pipe, &ov, begun, &n);
		text_add(req, part, n);
		if (req->failed || req->len > UVPN_PIPE_MSG)
			return false;
	} while (e == ERROR_MORE_DATA);
	return e == NO_ERROR;
}

static void write_message(HANDLE pipe, HANDLE event, const struct text *reply)
{
	OVERLAPPED ov = {.hEvent = event}, gone = {.hEvent = event};
	char none;
	DWORD n;

	finish_io(pipe, &ov, WriteFile(pipe, reply->s, (DWORD)reply->len, NULL, &ov), &n);
	/* hanging up drops what it has not read: wait for it to hang up first,
	 * which ends this read, but not for ever as FlushFileBuffers() would */
	finish_io(pipe, &gone, ReadFile(pipe, &none, 1, NULL, &gone), &n);
}

static DWORD WINAPI client_run(void *arg)
{
	struct client *c = arg;
	struct text req = {0}, reply = {0};
	HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
	struct caller caller;

	if (event && read_message(c->pipe, event, &req)) {
		/* a client can be impersonated once we have read from it */
		caller_identify(c->pipe, &caller);
		answer(req.s, req.len, (struct who){caller.sid, caller.manager}, c->control,
		       c->provider, &reply);
		if (!reply.failed)
			write_message(c->pipe, event, &reply);
	}
	text_free(&req);
	text_free(&reply);
	if (event)
		CloseHandle(event);
	DisconnectNamedPipe(c->pipe);
	CloseHandle(c->pipe);
	free(c);
	return 0;
}

/* @c on its thread; if there can be none it is hung up on */
static void client_start(struct client c)
{
	struct client *mine = malloc(sizeof(*mine));
	HANDLE thread = NULL;

	if (mine) {
		*mine = c;
		thread = CreateThread(NULL, 0, client_run, mine, 0, NULL);
	}
	if (thread) {
		CloseHandle(thread);
		return;
	}
	free(mine);
	CloseHandle(c.pipe);
}

/* ------------------------------------------------------------------ */
/* waiting for one */

static HANDLE make_instance(SECURITY_ATTRIBUTES *sa, bool first)
{
	HANDLE pipe = CreateNamedPipeW(
		UVPN_PIPE_NAME,
		PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
			(first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
		PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
		MAX_CLIENTS, UVPN_PIPE_MSG, UVPN_PIPE_MSG, 0, sa);
	char why[300];

	/* ERROR_PIPE_BUSY: MAX_CLIENTS served; one more when one ends */
	if (pipe == INVALID_HANDLE_VALUE && GetLastError() != ERROR_PIPE_BUSY)
		fprintf(stderr, "uvpn-service: cannot create %ls: %s\n", UVPN_PIPE_NAME,
			win_error(GetLastError(), why, sizeof(why)));
	return pipe;
}

/* Wait for a client on @pipe: false if there is none, as @quit is set or it
 * went away at once */
static bool wait_client(HANDLE pipe, HANDLE event, HANDLE quit)
{
	OVERLAPPED ov = {.hEvent = event};
	HANDLE either[2] = {event, quit};
	DWORD n;

	ResetEvent(event); /* it is the last client's */
	if (ConnectNamedPipe(pipe, &ov))
		return true;
	if (GetLastError() == ERROR_PIPE_CONNECTED) /* before we waited */
		return true;
	if (GetLastError() != ERROR_IO_PENDING)
		return false;
	if (WaitForMultipleObjects(2, either, FALSE, INFINITE) != WAIT_OBJECT_0)
		CancelIo(pipe);
	return GetOverlappedResult(pipe, &ov, &n, TRUE);
}

bool serve(HANDLE quit, struct control *control, struct provider *provider)
{
	HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
	struct client c = {.control = control, .provider = provider};
	SECURITY_ATTRIBUTES sa = {0};
	bool first = true, ours = false;

	if (!event || !sd_make(PIPE_SDDL, &sa)) {
		fprintf(stderr, "uvpn-service: cannot make the pipe: error %lu\n", GetLastError());
		goto out;
	}
	do {
		c.pipe = make_instance(&sa, first);
		if (c.pipe == INVALID_HANDLE_VALUE) {
			if (first)
				break;
			WaitForSingleObject(quit, 1000);
			continue;
		}
		first = false;
		ours = true;
		if (wait_client(c.pipe, event, quit))
			client_start(c);
		else
			CloseHandle(c.pipe);
	} while (WaitForSingleObject(quit, 0) != WAIT_OBJECT_0);
out:
	LocalFree(sa.lpSecurityDescriptor);
	if (event)
		CloseHandle(event);
	return ours;
}
