/* SPDX-License-Identifier: MPL-2.0 */
/*
 * Tests for the log (svclog.h): who sees which line, what a new tunnel
 * keeps, the limits, and waiting for a line.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <windows.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "svclog.h"

static int failed;

#define CHECK(cond)                                                                      \
	do {                                                                             \
		if (!(cond)) {                                                           \
			failed++;                                                        \
			fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, \
				#cond);                                                  \
		}                                                                        \
	} while (0)

#define PATH L"uvpn-svclog-test.log" /* in the build folder, and PATH.1 */

static struct svclog l;
static uint64_t next, epoch;

/* What @sid reads from @since on; valid until the next read */
static const char *read_as(const char *sid, bool manager, uint64_t since)
{
	static char *text;

	free(text);
	text = svclog_read(&l, since, 0, sid, manager, &next, &epoch);
	return text;
}

/* @text without the times our lines start with */
static bool is(const char *text, const char *want)
{
	static char s[4096];
	size_t at = 0;

	while (*text) {
		const char *end = strchr(text, '\n') + 1;

		if (end - text > 24 && text[4] == '-' && text[23] == ' ')
			text += 24;
		memcpy(s + at, text, end - text);
		at += end - text;
		text = end;
	}
	s[at] = 0;
	if (strcmp(s, want))
		fprintf(stderr, "got:\n%swant:\n%s", s, want);
	return !strcmp(s, want);
}

static LONGLONG file_size(const wchar_t *path)
{
	WIN32_FILE_ATTRIBUTE_DATA d;

	if (!GetFileAttributesExW(path, GetFileExInfoStandard, &d))
		return -1;
	return (LONGLONG)d.nFileSizeHigh << 32 | d.nFileSizeLow;
}

static void test_who_sees(void)
{
	svclog_init(&l, 100);
	CHECK(is(read_as("A", false, 0), "") && next == 1 && epoch == 100);
	svclog_begin(&l, 101, "A", PATH);
	svclog_add(&l, NULL, "uvpn-service: one");
	svclog_add(&l, "B", "provider: two");
	svclog_add_uvpn(&l, "three");
	CHECK(is(read_as("A", false, 0), "uvpn-service: one\nthree\n"));
	CHECK(next == 4 && epoch == 101);
	CHECK(is(read_as("B", false, 0), "provider: two\n") && next == 4);
	CHECK(is(read_as("C", false, 0), "") && next == 4); /* past what is not theirs */
	CHECK(is(read_as("", false, 0), ""));		    /* unknown: nothing */
	CHECK(is(read_as("C", true, 0), "uvpn-service: one\nprovider: two\nthree\n"));
	CHECK(is(read_as("A", false, 3), "three\n") && next == 4);
	CHECK(is(read_as("A", false, 9), "") && next == 9);
}

/* uvpn's lines do not pass for ours */
static void test_uvpn_as_ours(void)
{
	svclog_begin(&l, 102, "A", PATH);
	svclog_add_uvpn(&l, "uvpn-service: x");
	svclog_add_uvpn(&l, "provider: y");
	svclog_add_uvpn(&l, "2026-12-23 10:00:00.000 provider: z");
	CHECK(is(read_as("A", false, 0), "uvpn: uvpn-service: x\nuvpn: provider: y\n"
		 "uvpn: 2026-12-23 10:00:00.000 provider: z\n"));
}

/* A new tunnel keeps the provider's lines since the last one ended */
static void test_lead(void)
{
	svclog_begin(&l, 103, "A", PATH);
	svclog_add(&l, "A", "provider: during");
	svclog_add_uvpn(&l, "last words");
	svclog_end(&l);
	CHECK(is(read_as("A", false, 0), "provider: during\nlast words\n")); /* still there */
	svclog_add(&l, "A", "provider: sign-in");
	svclog_add(&l, NULL, "uvpn-service: between");
	svclog_add(&l, "A", "provider: signed in");
	uint64_t before = next + 3;
	svclog_begin(&l, 104, "A", PATH);
	CHECK(is(read_as("A", false, 0), "provider: sign-in\nprovider: signed in\n"));
	CHECK(next == before && epoch == 104); /* numbers never go back */
	svclog_add_uvpn(&l, "hello");
	CHECK(is(read_as("A", false, before), "hello\n"));
	CHECK(file_size(PATH) == 24 + 18 + 24 + 20 + 6); /* in the file too */
}

/* The oldest lines go; a reader behind them goes on from the first */
static void test_ring(void)
{
	char line[32];

	svclog_begin(&l, 105, "A", PATH);
	read_as("A", false, 0);
	uint64_t first = next;
	for (int i = 0; i < SVCLOG_LINES + 10; i++) {
		snprintf(line, sizeof(line), "%d", i);
		svclog_add_uvpn(&l, line);
	}
	CHECK(!strncmp(read_as("A", false, first), "10\n11\n", 6));
	CHECK(next == first + SVCLOG_LINES + 10);
}

/* What a new tunnel keeps, with the ring wrapped; each provider's lines are
 * its own user's still */
static void test_lead_wrapped(void)
{
	svclog_begin(&l, 109, "A", PATH);
	for (int i = 0; i < SVCLOG_LINES + 10; i++)
		svclog_add_uvpn(&l, "x");
	svclog_end(&l);
	svclog_add(&l, "A", "provider: for A");
	svclog_add(&l, "B", "provider: for B");
	CHECK(l.first != 0);
	svclog_begin(&l, 110, "B", PATH);
	CHECK(is(read_as("A", false, 0), "provider: for A\n"));
	CHECK(is(read_as("B", false, 0), "provider: for B\n"));
	CHECK(l.count == 2);
	svclog_end(&l);
}

/* A reply is cut at a line; the next goes on from there.  The file, over
 * its limit, goes on in a new one */
static void test_limits(void)
{
	static char line[4001];
	const int lines = SVCLOG_FILE_MAX / 4001 + 10;
	size_t got = 0;

	memset(line, 'x', 4000);
	svclog_begin(&l, 106, "A", PATH);
	CHECK(file_size(PATH L".1") == -1);
	read_as("A", false, 0);
	uint64_t since = next;
	for (int i = 0; i < lines; i++)
		svclog_add_uvpn(&l, line);
	for (;;) {
		size_t len = strlen(read_as("A", false, since));

		CHECK(len <= SVCLOG_REPLY && len % 4001 == 0);
		if (!len)
			break;
		got += len;
		since = next;
	}
	CHECK(got == (size_t)lines * 4001);
	CHECK(file_size(PATH L".1") > SVCLOG_FILE_MAX);
	CHECK(file_size(PATH) + file_size(PATH L".1") == (LONGLONG)lines * 4001);
	svclog_begin(&l, 107, "A", PATH);
	CHECK(file_size(PATH L".1") == -1); /* the last tunnel's */
}

static DWORD WINAPI add_later(void *arg)
{
	Sleep(200);
	if (arg)
		svclog_add_uvpn(&l, arg);
	else
		svclog_stop_waiting(&l);
	return 0;
}

/* How long a read from @since waits, up to 5 s, while @line comes (NULL:
 * the service stops) after 200 ms */
static ULONGLONG waited(uint64_t since, char *line)
{
	HANDLE t = CreateThread(NULL, 0, add_later, line, 0, NULL);
	ULONGLONG t0 = GetTickCount64();

	free(svclog_read(&l, since, 5000, "A", false, &next, &epoch));
	t0 = GetTickCount64() - t0;
	WaitForSingleObject(t, INFINITE);
	CloseHandle(t);
	return t0;
}

static DWORD WINAPI begin_later(void *arg)
{
	(void)arg;
	Sleep(200);
	svclog_begin(&l, 111, "A", PATH);
	return 0;
}

/* A new tunnel starts the log over: whoever waits is told */
static void test_wait_new_tunnel(void)
{
	HANDLE t = CreateThread(NULL, 0, begin_later, NULL, 0, NULL);
	ULONGLONG t0 = GetTickCount64();

	read_as("A", false, 0);
	free(svclog_read(&l, next, 5000, "A", false, &next, &epoch));
	CHECK(epoch == 111 && GetTickCount64() - t0 < 2000);
	WaitForSingleObject(t, INFINITE);
	CloseHandle(t);
}

static void test_wait(void)
{
	svclog_begin(&l, 108, "A", PATH);
	read_as("A", false, 0);
	ULONGLONG ms = waited(next, "a line");
	CHECK(ms >= 100 && ms < 2000);
	CHECK(waited(next - 1, "another") < 100); /* there is one */
	read_as("A", false, 0);
	ms = waited(next, NULL);
	CHECK(ms >= 100 && ms < 2000);
	CHECK(waited(next, "x") < 100); /* stopping: no more waits */
}

int main(void)
{
	test_who_sees();
	test_uvpn_as_ours();
	test_lead();
	test_ring();
	test_lead_wrapped();
	test_limits();
	test_wait_new_tunnel();
	test_wait();
	printf("svclog: %d failed\n", failed);
	return failed != 0;
}
