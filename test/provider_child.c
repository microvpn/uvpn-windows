/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service tests: a stand-in for a provider, started by provider_test.cpp
 * as the service starts one.  The test steers it, a line of stdin at a time:
 *
 *	say MESSAGE	send it to the service ("|" is a line break)
 *	flood N MESSAGE	send it N times
 *	big N		send one message of N bytes
 *	close		close the channel, and stay
 *	exit CODE
 *
 * Each message of the service's is a line of its stdout, "|" for the line
 * breaks.  Told ev=shutdown it exits.  How it was started changes that:
 * "stays" does not exit, "deaf" never reads its channel.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "provider_child.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static HANDLE chan;
static bool stays;

/* One message written or read whole: its length, -1 on an error */
static int transfer(bool writing, char *buf, DWORD len)
{
	OVERLAPPED ov = {0};
	DWORD n = 0;
	BOOL ok;

	ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
	ok = writing ? WriteFile(chan, buf, len, NULL, &ov) : ReadFile(chan, buf, len, NULL, &ov);
	if (ok || GetLastError() == ERROR_IO_PENDING)
		ok = GetOverlappedResult(chan, &ov, &n, TRUE);
	CloseHandle(ov.hEvent);
	return ok ? (int)n : -1;
}

static void swap(char *s, char from, char to)
{
	for (; *s; s++)
		if (*s == from)
			*s = to;
}

static DWORD WINAPI hear(void *unused)
{
	static char buf[65536];
	int n;

	(void)unused;
	while ((n = transfer(false, buf, sizeof(buf) - 1)) > 0) {
		buf[n] = 0;
		swap(buf, '\n', '|');
		printf("%s\n", buf);
		fflush(stdout);
		if (!strncmp(buf, "ev=shutdown", 11) && !stays)
			ExitProcess(0);
	}
	return 0;
}

static void say(char *msg, int times)
{
	swap(msg, '|', '\n');
	while (times-- > 0)
		transfer(true, msg, (DWORD)strlen(msg));
}

int provider_child(HANDLE channel, const char *how)
{
	static char line[65536];
	char *msg;

	chan = channel;
	stays = !strcmp(how, "stays");
	if (strcmp(how, "deaf"))
		CloseHandle(CreateThread(NULL, 0, hear, NULL, 0, NULL));
	while (fgets(line, sizeof(line), stdin)) {
		line[strcspn(line, "\r\n")] = 0;
		if (!strncmp(line, "say ", 4))
			say(line + 4, 1);
		else if (!strncmp(line, "flood ", 6))
			say((msg = strchr(line + 6, ' ')) + 1, atoi(line + 6));
		else if (!strncmp(line, "big ", 4))
			transfer(true, calloc(1, atoi(line + 4)), atoi(line + 4));
		else if (!strcmp(line, "close"))
			CloseHandle(chan);
		else if (!strncmp(line, "exit ", 5))
			ExitProcess(atoi(line + 5));
	}
	return 99;
}
