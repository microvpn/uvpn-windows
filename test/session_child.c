/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service tests: a stand-in for uvpn, started by session_test.cpp as
 * uvpn is, with the channel and an output pipe.  Its scenario says how it
 * behaves.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <windows.h>

#include <stdio.h>
#include <string.h>

#include "channel.h"
#include "session_child.h"

static HANDLE chan;

/* One message written or read whole: its length, -1 on an error */
static int transfer(int writing, char *buf, DWORD len)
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

static void send_msg(const char *text)
{
	char buf[1024];

	strcpy(buf, text);
	transfer(1, buf, (DWORD)strlen(buf));
}

/* The next message is read, and dropped */
static int read_msg(char *buf, DWORD len)
{
	int n = transfer(0, buf, len - 1);

	buf[n > 0 ? n : 0] = 0;
	return n;
}

static void request(const char *text)
{
	char reply[4096];

	send_msg(text);
	read_msg(reply, sizeof(reply));
}

static void peer_up(void)
{
	request("op=hello\nid=1\nversion=3\n");
	request("op=notice-peer\nid=2\npeer=a\nkind=server\nstate=up\n");
	printf("peer a is up\n");
	fflush(stdout);
}

/* Until the service asks to stop, or the channel closes */
static void wait_shutdown(void)
{
	char msg[4096];

	while (read_msg(msg, sizeof(msg)) > 0)
		if (!strncmp(msg, "ev=shutdown", 11))
			return;
}

int session_child(HANDLE channel, const char *scenario)
{
	chan = channel;
	setvbuf(stdout, NULL, _IOFBF, 4096);

	if (!strcmp(scenario, "polite")) {
		peer_up();
		wait_shutdown();
		printf("goodbye\n");
		fflush(stdout);
		return 0;
	}
	if (!strcmp(scenario, "never-up")) {
		request("op=hello\nid=1\nversion=3\n");
		Sleep(INFINITE);
	}
	if (!strcmp(scenario, "ignores-stop")) {
		peer_up();
		Sleep(INFINITE);
	}
	if (!strcmp(scenario, "closes-channel")) {
		peer_up();
		CloseHandle(chan);
		Sleep(INFINITE);
	}
	if (!strcmp(scenario, "never-reads")) {
		peer_up();
		for (;;) /* until its replies fill the channel */
			send_msg("op=hello\nid=3\nversion=3\n");
	}
	if (!strcmp(scenario, "crashes")) {
		peer_up();
		return 5;
	}
	if (!strcmp(scenario, "asks")) {
		char msg[4096];

		request("op=hello\nid=1\nversion=3\n");
		for (int i = 0; i < 2; i++) { /* two questions */
			request("op=notice-auth-pending\nid=2\nname=a\ntimeout=60\n"
				"challenge=code?\necho=0\n");
			read_msg(msg, sizeof(msg));
			for (char *c = msg; *c; c++)
				*c = *c == '\n' ? '|' : *c;
			printf("got %s\n", msg);
			fflush(stdout);
		}
		Sleep(INFINITE);
	}
	if (!strcmp(scenario, "too-large")) {
		static char big[CHANNEL_MAX + 1];

		peer_up();
		memset(big, 'x', sizeof(big));
		transfer(1, big, sizeof(big));
		Sleep(INFINITE);
	}
	if (!strcmp(scenario, "floods") || !strcmp(scenario, "floods-early")) {
		if (!strcmp(scenario, "floods"))
			peer_up();
		for (;;) /* and never looks for the stop */
			request("op=hello\nid=3\nversion=3\n");
	}
	if (!strcmp(scenario, "net-set")) {
		char reply[4096];

		request("op=hello\nid=1\nversion=3\n");
		send_msg("op=net-set\nid=2\naddr=10.8.0.2/24\n");
		printf("asked for a net-set\n");
		fflush(stdout);
		read_msg(reply, sizeof(reply));
		request("op=notice-peer\nid=3\npeer=a\nkind=server\nstate=up\n");
		wait_shutdown();
		return 0;
	}
	if (!strcmp(scenario, "last-lines")) {
		for (int i = 0; i < 3000; i++)
			printf("line %d\n", i);
		printf("reading the key failed"); /* and no end of line */
		fflush(stdout);
		return 3;
	}
	if (!strcmp(scenario, "refuses")) {
		printf("config: bad option\nconfig-handle:3: in option 'ca'\n");
		fflush(stdout);
		return 1;
	}
	return 99;
}
