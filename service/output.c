/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: what uvpn prints (output.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "output.h"

#include <stdio.h>
#include <string.h>

/* @text without uvpn's time stamp ("2026-12-17 13:03:47.794 ") */
static const char *unstamped(const char *text)
{
	return strlen(text) > 24 && text[4] == '-' && text[23] == ' ' ? text + 24 : text;
}

/* For the log: how long uvpn took to start */
static void note_first_line(struct output *o)
{
	char text[100];

	if (o->said_something)
		return;
	o->said_something = true;
	snprintf(text, sizeof(text),
		 "uvpn-service: uvpn's first line came %llu ms after it was let run",
		 GetTickCount64() - o->started);
	svclog_add(o->log, NULL, text);
}

/* The line so far is all there is of it: to the log */
static void end_line(struct output *o)
{
	o->line[o->len] = 0;
	o->len = 0;
	note_first_line(o);
	if (strstr(o->line, "could not") || strstr(o->line, " failed"))
		strcpy_s(o->problem, sizeof(o->problem), unstamped(o->line));
	memcpy(o->last[0], o->last[1], sizeof(o->last[0]));
	strncpy_s(o->last[1], sizeof(o->last[1]), o->line, OUTPUT_LAST);
	svclog_add_uvpn(o->log, o->line);
}

/* The next byte.  A line too long is logged once it is, cut; the rest of it
 * is then dropped, up to its end */
static void take(struct output *o, char c)
{
	if (o->cutting) {
		o->cutting = c != '\n';
	} else if (c == '\n') {
		if (o->len && o->line[o->len - 1] == '\r')
			o->len--;
		end_line(o);
	} else if (o->len == OUTPUT_LINE) {
		memcpy(o->line + o->len, OUTPUT_CUT, strlen(OUTPUT_CUT));
		o->len += strlen(OUTPUT_CUT);
		end_line(o);
		o->cutting = true;
	} else {
		o->line[o->len++] = c ? c : '?'; /* for people: no NUL */
	}
}

static DWORD WINAPI reader(void *arg)
{
	struct output *o = arg;
	char buf[4096];
	DWORD n;

	while (!o->stop && ReadFile(o->rd, buf, sizeof(buf), &n, NULL))
		for (DWORD i = 0; i < n; i++)
			take(o, buf[i]);
	if (o->len)
		end_line(o); /* its last, without a newline */
	return 0;
}

bool output_start(struct output *o, HANDLE rd, struct svclog *log)
{
	DWORD e;

	memset(o, 0, sizeof(*o));
	o->rd = rd;
	o->log = log;
	o->started = GetTickCount64();
	o->thread = CreateThread(NULL, 0, reader, o, 0, NULL);
	if (o->thread)
		return true;
	e = GetLastError();
	CloseHandle(rd);
	SetLastError(e);
	return false;
}

void output_finish(struct output *o, DWORD ms)
{
	if (!o->thread)
		return;
	if (WaitForSingleObject(o->thread, ms) == WAIT_TIMEOUT) {
		/* Someone else holds the pipe open.  Only the read is
		 * cancelled, not a write to the log; again and again, as the
		 * thread may be just about to read */
		InterlockedExchange(&o->stop, 1);
		do
			CancelIoEx(o->rd, NULL);
		while (WaitForSingleObject(o->thread, 20) == WAIT_TIMEOUT);
	}
	CloseHandle(o->thread);
	CloseHandle(o->rd);
	o->thread = o->rd = NULL;
}
