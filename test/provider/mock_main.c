/* SPDX-License-Identifier: MPL-2.0 */
/*
 * The mock provider on Windows: the core (mock_core.c) behind the channel
 * uvpn-service hands it, --helper HANDLE, a message-mode pipe.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 *
 * For tests only.  The service starts it with nothing but --helper, so it
 * reads the rest next to itself, where only administrators can write:
 *   mock-profile.conf  the profile it hands over on Connect (required)
 *   mock-signin        if there: Sign in in the browser, a page this
 *                      program serves on 127.0.0.1 (Approve or Deny), as a
 *                      real provider waits for its redirect there;
 *                      without it Sign in succeeds at once
 *   mock-state         its controller's answer while the tunnel is up,
 *                      read every POLL_MS: "revoked" or "expired" ends
 *                      the session; none is "ok"
 *
 * One thread: it waits for the channel's read (overlapped, so a write
 * never waits for it), the sign-in listener, and the poll's timeout.
 */

#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <shellapi.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "mock_core.h"

#define POLL_MS 2000 /* a real provider: once a minute, say */

static HANDLE g_chan;

static void emit(void *ctx, const char *msg, size_t len)
{
	OVERLAPPED o = {0};
	DWORD n;
	(void)ctx;
	o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
	if (!o.hEvent)
		return;
	if (WriteFile(g_chan, msg, (DWORD)len, NULL, &o) || GetLastError() == ERROR_IO_PENDING)
		GetOverlappedResult(g_chan, &o, &n, TRUE);
	CloseHandle(o.hEvent);
}

/* The file @name next to this program, whole; NULL if it cannot be read */
static char *read_beside(const wchar_t *name, size_t *len)
{
	wchar_t path[MAX_PATH];
	DWORD n = GetModuleFileNameW(NULL, path, MAX_PATH);
	if (!n || n >= MAX_PATH)
		return NULL;
	wchar_t *slash = wcsrchr(path, L'\\');
	if (!slash || (size_t)(slash + 1 - path) + wcslen(name) >= MAX_PATH)
		return NULL;
	wcscpy(slash + 1, name);
	HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
	if (f == INVALID_HANDLE_VALUE)
		return NULL;
	LARGE_INTEGER size;
	char *buf = NULL;
	DWORD got = 0;
	if (GetFileSizeEx(f, &size) && size.QuadPart < MOCK_MSG_MAX / 2 &&
	    (buf = malloc((size_t)size.QuadPart + 1)) &&
	    ReadFile(f, buf, (DWORD)size.QuadPart, &got, NULL) && got == size.QuadPart) {
		buf[got] = '\0';
		*len = got;
	} else {
		free(buf);
		buf = NULL;
	}
	CloseHandle(f);
	return buf;
}

/* in the user's browser: the GUI let it come to the front at the press */
/* ------------------------------------------------------------------ */
/* Sign-in in the browser: a listener on 127.0.0.1.  It stays open after
 * the first sign-in: its page is also a pretend controller's console,
 * which can remove the device or end the session */

static SOCKET g_listen = INVALID_SOCKET;
static HANDLE g_listen_ev;
static char g_page[64];
static int g_signing; /* a sign-in waits for Approve or Deny */
static struct mock_core *g_core;

static const char *signin(void *ctx, int start)
{
	(void)ctx;
	g_signing = start;
	if (!start)
		return NULL;
	struct sockaddr_in a = {0};
	int alen = sizeof(a);
	a.sin_family = AF_INET;
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (g_listen == INVALID_SOCKET) {
		g_listen = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
		if (g_listen == INVALID_SOCKET ||
		    bind(g_listen, (struct sockaddr *)&a, sizeof(a)) || listen(g_listen, 4) ||
		    getsockname(g_listen, (struct sockaddr *)&a, &alen) ||
		    WSAEventSelect(g_listen, g_listen_ev, FD_ACCEPT)) {
			if (g_listen != INVALID_SOCKET)
				closesocket(g_listen);
			g_listen = INVALID_SOCKET;
			g_signing = 0;
			return NULL;
		}
		snprintf(g_page, sizeof(g_page), "http://127.0.0.1:%u/", ntohs(a.sin_port));
	}
	char line[128];
	wchar_t w[64];
	MultiByteToWideChar(CP_UTF8, 0, g_page, -1, w, 64);
	ULONGLONG t0 = GetTickCount64();
	HINSTANCE r = ShellExecuteW(NULL, L"open", w, NULL, NULL, SW_SHOWNORMAL);
	snprintf(line, sizeof(line), "%s %s in %llu ms",
		 (INT_PTR)r > 32 ? "opened the browser on" : "could not open the browser on", g_page,
		 GetTickCount64() - t0);
	mock_core_log(g_core, line);
	return g_page;
}

static void reply(SOCKET s, const char *status, const char *body)
{
	char r[2048];
	int n = snprintf(r, sizeof(r),
			 "HTTP/1.1 %s\r\nContent-Type: text/html; charset=utf-8\r\n"
			 "Content-Length: %u\r\nConnection: close\r\n\r\n%s",
			 status, (unsigned)strlen(body), body);
	if (n > 0 && n < (int)sizeof(r))
		send(s, r, n, 0);
}

#define PAGE "<!doctype html><body style=\"font-family:sans-serif;margin:3em\">"
#define CONSOLE                                                                         \
	"<h2>Mock controller</h2><p>As an administrator would: "                        \
	"<a href=\"/revoke\">Remove this device</a> &middot; "                           \
	"<a href=\"/expire\">End the session</a></p>"

/* the console's answer, at once, as the next poll would bring it */
static void control(SOCKET s, const char *answer)
{
	if (!mock_core_polling(g_core)) {
		reply(s, "200 OK", PAGE "<p>Not connected: nothing to end.</p>" CONSOLE);
		return;
	}
	mock_core_log(g_core, "the console asks the controller to sign it out");
	mock_core_poll(g_core, answer);
	reply(s, "200 OK", PAGE "<p>Done: the provider signed out.</p>" CONSOLE);
}

/* One request to the listener: the page, its answer or the console.
 * Returns 1 or 0 for Approve or Deny, -1 for anything else */
static int serve(void)
{
	WSANETWORKEVENTS ne;
	WSAEnumNetworkEvents(g_listen, g_listen_ev, &ne);
	SOCKET s = accept(g_listen, NULL, NULL);
	if (s == INVALID_SOCKET)
		return -1;
	/* the accepted socket inherits the event selection: blocking again */
	u_long off = 0;
	DWORD ms = 2000;
	WSAEventSelect(s, NULL, 0);
	ioctlsocket(s, FIONBIO, &off);
	setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&ms, sizeof(ms));
	char req[1024];
	int n = recv(s, req, sizeof(req) - 1, 0);
	int outcome = -1;
	if (n > 0) {
		req[n] = '\0';
		if (!strncmp(req, "GET / ", 6) && g_signing) {
			reply(s, "200 OK",
			      PAGE "<title>Mock sign-in</title>"
				   "<h1>Mock sign-in</h1><p>uvpn's mock provider asks you to sign in.</p>"
				   "<p><a href=\"/approve\">Approve</a> &middot; "
				   "<a href=\"/deny\">Deny</a></p>");
		} else if (!strncmp(req, "GET / ", 6)) {
			reply(s, "200 OK", PAGE "<title>Mock controller</title>" CONSOLE);
		} else if (!strncmp(req, "GET /approve ", 13) && g_signing) {
			reply(s, "200 OK", PAGE "<title>Signed in</title><p>Signed in.</p>" CONSOLE);
			mock_core_log(g_core, "approved in the browser");
			outcome = 1;
		} else if (!strncmp(req, "GET /deny ", 10) && g_signing) {
			reply(s, "200 OK", PAGE "<title>Refused</title>"
						"<p>The sign-in was refused. You can close this tab.</p>");
			mock_core_log(g_core, "denied in the browser");
			outcome = 0;
		} else if (!strncmp(req, "GET /revoke ", 12)) {
			control(s, "revoked");
		} else if (!strncmp(req, "GET /expire ", 12)) {
			control(s, "expired");
		} else {
			reply(s, "404 Not Found", "");
		}
	}
	shutdown(s, SD_SEND);
	closesocket(s);
	return outcome;
}

int wmain(int argc, wchar_t **argv)
{
	if (argc != 3 || wcscmp(argv[1], L"--helper")) {
		fwprintf(stderr, L"usage: uvpn-mock-provider --helper HANDLE\n");
		return 2;
	}
	g_chan = (HANDLE)(ULONG_PTR)_wcstoui64(argv[2], NULL, 10);
	DWORD mode = PIPE_READMODE_MESSAGE;
	if (!SetNamedPipeHandleState(g_chan, &mode, NULL, NULL))
		return 1;

	/* the shell's ShellExecute wants COM, apartment-threaded */
	CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
	WSADATA wsa;
	g_listen_ev = WSACreateEvent();
	if (WSAStartup(MAKEWORD(2, 2), &wsa) || g_listen_ev == WSA_INVALID_EVENT)
		return 1;

	size_t profile_len = 0, flag_len = 0;
	char *profile = read_beside(L"mock-profile.conf", &profile_len);
	char *browser = read_beside(L"mock-signin", &flag_len);
	struct mock_config cfg = {profile, profile_len, browser ? signin : NULL, NULL, NULL};
	free(browser);
	struct mock_core *core = mock_core_new(&cfg, emit, NULL);
	if (!core)
		return 1;
	g_core = core;
	mock_core_start(core);

	char *buf = malloc(MOCK_MSG_MAX);
	OVERLAPPED o = {0};
	o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
	while (buf && o.hEvent && !mock_core_done(core)) {
		DWORD n = 0;
		ResetEvent(o.hEvent);
		if (!ReadFile(g_chan, buf, MOCK_MSG_MAX, NULL, &o) && GetLastError() != ERROR_IO_PENDING)
			break;
		/* the controller, now and then while its tunnel is up; the
		 * browser's sign-in when it comes */
		HANDLE ev[2] = {o.hEvent, g_listen_ev};
		DWORD w;
		while ((w = WaitForMultipleObjects(2, ev, FALSE, POLL_MS)) != WAIT_OBJECT_0) {
			if (w == WAIT_FAILED)
				break;
			if (w == WAIT_OBJECT_0 + 1) {
				WSAResetEvent(g_listen_ev);
				int outcome = g_listen != INVALID_SOCKET ? serve() : -1;
				if (outcome >= 0)
					mock_core_signed_in(core, outcome);
				continue;
			}
			if (w != WAIT_TIMEOUT || !mock_core_polling(core))
				continue;
			size_t len = 0;
			char *answer = read_beside(L"mock-state", &len);
			if (answer)
				answer[strcspn(answer, "\r\n ")] = '\0';
			mock_core_poll(core, answer ? answer : "ok");
			free(answer);
		}
		if (!GetOverlappedResult(g_chan, &o, &n, FALSE))
			break;
		mock_core_input(core, buf, n);
	}
	if (o.hEvent)
		CloseHandle(o.hEvent);
	free(buf);
	mock_core_free(core);
	free(profile);
	if (g_listen != INVALID_SOCKET)
		closesocket(g_listen);
	WSACleanup();
	return 0;
}
