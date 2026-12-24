/* SPDX-License-Identifier: MPL-2.0 */
/*
 * Tests for uvpn's output (output.h): its lines in the log, and what is kept
 * for why it ended.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <windows.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "output.h"

static int failed;

#define CHECK(cond)                                                                      \
	do {                                                                             \
		if (!(cond)) {                                                           \
			failed++;                                                        \
			fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, \
				#cond);                                                  \
		}                                                                        \
	} while (0)

static struct svclog l;
static struct output o;
static HANDLE wr; /* uvpn's end */

static void begin(void)
{
	static uint64_t epoch;
	HANDLE rd;

	svclog_begin(&l, ++epoch, "A", L"uvpn-output-test.log");
	CHECK(CreatePipe(&rd, &wr, NULL, 0));
	CHECK(output_start(&o, rd, &l));
}

static void print(const char *text, size_t len)
{
	DWORD n;

	CHECK(WriteFile(wr, text, (DWORD)len, &n, NULL) && n == len);
}

static void say(const char *text)
{
	print(text, strlen(text));
}

static void end(void)
{
	CloseHandle(wr);
	output_finish(&o, 5000);
}

/* Does the log end with @want? */
static bool log_ends(const char *want)
{
	uint64_t next, epoch;
	char *text = svclog_read(&l, 0, 0, "A", false, &next, &epoch);
	size_t len = strlen(text), n = strlen(want);
	bool ok = len >= n && !strcmp(text + len - n, want);

	if (!ok)
		fprintf(stderr, "got:\n%.2000s\nwant:\n%.2000s\n", text, want);
	free(text);
	return ok;
}

static void test_lines(void)
{
	begin();
	say("one\r\ntw");
	Sleep(50); /* a line in two reads */
	say("o\n\nnul");
	print("\0here\n", 6);
	say("the end");
	end();
	CHECK(log_ends(" ms after it was let run\none\ntwo\n\nnul?here\nthe end\n"));
	CHECK(!strcmp(o.last[0], "nul?here") && !strcmp(o.last[1], "the end"));
	CHECK(!o.problem[0]);
}

static void test_nothing(void)
{
	begin();
	end();
	CHECK(log_ends(""));
	CHECK(!o.said_something && !o.last[0][0] && !o.last[1][0] && !o.problem[0]);
}

static void test_problem(void)
{
	begin();
	say("2026-12-17 13:03:47.794 reading the key failed\n"
	    "2026-12-17 13:03:47.795 could not start\nbye\nbye\n");
	end();
	CHECK(!strcmp(o.problem, "could not start"));
}

/* A line of the longest length is whole, a longer one is cut */
static void test_long(void)
{
	static char text[3 * OUTPUT_LINE], want[2 * OUTPUT_LINE];

	memset(text, 'x', sizeof(text));
	begin();
	print(text, OUTPUT_LINE);
	say("\nnext\n");
	end();
	snprintf(want, sizeof(want), "%.*s\nnext\n", OUTPUT_LINE, text);
	CHECK(log_ends(want));

	begin();
	print(text, sizeof(text));
	say("\nnext\n");
	end();
	snprintf(want, sizeof(want), "%.*s [cut]\nnext\n", OUTPUT_LINE, text);
	CHECK(log_ends(want));
	CHECK(strlen(o.last[0]) == OUTPUT_LAST);

	begin(); /* the '\r' is one too many */
	print(text, OUTPUT_LINE);
	say("\r\nnext\r\n");
	end();
	CHECK(log_ends(want));

	begin();
	memcpy(text + OUTPUT_LINE - 7, " failed", 7);
	print(text, OUTPUT_LINE);
	end();
	CHECK(strlen(o.problem) == OUTPUT_LINE);
}

/* The pipe stays open: not waited for beyond the limit.  The reader is in its
 * read here; that it may be about to, which output_finish() allows for, no
 * test reaches */
static void test_held_open(void)
{
	ULONGLONG t0;

	begin();
	say("one\n");
	t0 = GetTickCount64();
	output_finish(&o, 200);
	CHECK(GetTickCount64() - t0 < 2000);
	CHECK(log_ends("one\n"));
	CloseHandle(wr);
}

int main(void)
{
	svclog_init(&l, 0);
	test_lines();
	test_nothing();
	test_problem();
	test_long();
	test_held_open();
	printf("output: %d failed\n", failed);
	return failed != 0;
}
