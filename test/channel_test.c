/* SPDX-License-Identifier: MPL-2.0 */
/*
 * Tests for the channel (channel.h), over a pipe of the test's own:
 * channel_make()'s is for SYSTEM only.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <windows.h>

#include <stdio.h>
#include <string.h>

#include "channel.h"

static int failed;

#define CHECK(cond)                                                                      \
	do {                                                                             \
		if (!(cond)) {                                                           \
			failed++;                                                        \
			fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, \
				#cond);                                                  \
		}                                                                        \
	} while (0)

static HANDLE a, b; /* its ends */
static OVERLAPPED ov;
static char buf[16];
static DWORD n;

static void make(void)
{
	DWORD mode = PIPE_READMODE_MESSAGE;
	wchar_t name[64];

	swprintf(name, 64, L"\\\\.\\pipe\\uvpn-channel-test-%lu", GetCurrentProcessId());
	a = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
			     PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 64, 64, 0, NULL);
	b = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
			FILE_FLAG_OVERLAPPED, NULL);
	CHECK(a != INVALID_HANDLE_VALUE && b != INVALID_HANDLE_VALUE);
	CHECK(SetNamedPipeHandleState(b, &mode, NULL, NULL));
}

static bool ready(DWORD ms)
{
	return WaitForSingleObject(ov.hEvent, ms) == WAIT_OBJECT_0;
}

static void test_timeouts(void)
{
	make();
	CHECK(!channel_read(a, buf, sizeof(buf), &n, 50) && GetLastError() == ERROR_TIMEOUT);
	CHECK(channel_write(b, "one", 3, 1000));
	CHECK(channel_read(a, buf, sizeof(buf), &n, 1000) && n == 3 && !memcmp(buf, "one", 3));
	while (channel_write(b, "0123456789", 10, 50)) /* until it is full */
		;
	CHECK(GetLastError() == ERROR_TIMEOUT);
	CloseHandle(b);
	channel_close(a, NULL);
}

static void test_begin_end(void)
{
	make();
	CHECK(channel_read_begin(a, &ov, buf, sizeof(buf)));
	CHECK(!ready(50));
	CHECK(channel_write(b, "one", 3, 1000));
	CHECK(channel_write(b, "two", 3, 1000));
	CHECK(ready(1000) && channel_read_end(a, &ov, &n) && n == 3 && !memcmp(buf, "one", 3));
	CHECK(channel_read_begin(a, &ov, buf, sizeof(buf))); /* there already */
	CHECK(ready(1000) && channel_read_end(a, &ov, &n) && n == 3 && !memcmp(buf, "two", 3));

	/* closed, with a read begun */
	CHECK(channel_read_begin(a, &ov, buf, sizeof(buf)));
	CloseHandle(b);
	CHECK(ready(1000) && !channel_read_end(a, &ov, &n) &&
	      GetLastError() == ERROR_BROKEN_PIPE);
	CHECK(!channel_read_begin(a, &ov, buf, sizeof(buf)));
	channel_close(a, NULL);
}

/* Too large a message fails, whether it comes before the read or after */
static void test_too_large(void)
{
	make();
	CHECK(channel_write(b, "more than sixteen", 17, 1000));
	CHECK(!channel_read_begin(a, &ov, buf, sizeof(buf)) && GetLastError() == ERROR_MORE_DATA);
	CloseHandle(b);
	channel_close(a, NULL);
	make();
	CHECK(channel_read_begin(a, &ov, buf, sizeof(buf)));
	CHECK(channel_write(b, "more than sixteen", 17, 1000));
	CHECK(ready(1000) && !channel_read_end(a, &ov, &n) && GetLastError() == ERROR_MORE_DATA);
	CloseHandle(b);
	channel_close(a, NULL);
}

static void test_close(void)
{
	make();
	CHECK(channel_read_begin(a, &ov, buf, sizeof(buf)));
	channel_close(a, &ov);
	CHECK(!channel_write(b, "x", 1, 1000)); /* the other end sees it */
	CloseHandle(b);
}

int main(void)
{
	ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
	test_timeouts();
	test_begin_end();
	test_too_large();
	test_close();
	printf("channel: %d failed\n", failed);
	return failed != 0;
}
