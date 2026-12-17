/* SPDX-License-Identifier: MPL-2.0 */
/*
 * The mock provider on Windows: the core (mock_core.c) behind the channel
 * uvpn-service hands it, --helper HANDLE, a message-mode pipe.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 *
 * For tests and demos only (test/provider/demo.ps1 sets one up).  The
 * service starts it with nothing but --helper, so it reads the rest next
 * to itself, where only administrators can write:
 *   mock-profile.conf  the profile it hands over on Connect, unless the
 *                      user uploaded one on the sign-in page (kept in
 *                      %LOCALAPPDATA%\uvpn-mock\profile.ovpn); with
 *                      neither, Approve waits for an upload
 *   mock-signin        if there: Sign in in the browser, a page this
 *                      program serves on 127.0.0.1 (Approve or Deny), as a
 *                      real provider waits for its redirect there;
 *                      without it Sign in succeeds at once
 *   mock-state         its controller's answer while signed in, read
 *                      every POLL_MS: "revoked" signs out, "suspended"
 *                      stops the tunnel until the answer is "ok"; none
 *                      is the console's (the page's): "ok" unless paused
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

/* The user's own profile, uploaded on the page: kept where the user (who
 * the mock runs as) may write, %LOCALAPPDATA%\uvpn-mock\profile.ovpn */
static int user_profile_path(wchar_t *path, size_t cap, int make_dir)
{
	const wchar_t *base = _wgetenv(L"LOCALAPPDATA");
	if (!base || _snwprintf(path, cap, L"%ls\\uvpn-mock", base) < 0)
		return -1;
	if (make_dir)
		CreateDirectoryW(path, NULL);
	return wcsncat_s(path, cap, L"\\profile.ovpn", _TRUNCATE) ? -1 : 0;
}

static char *read_user_profile(size_t *len)
{
	wchar_t path[MAX_PATH];
	if (user_profile_path(path, MAX_PATH, 0) < 0)
		return NULL;
	HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
	if (f == INVALID_HANDLE_VALUE)
		return NULL;
	LARGE_INTEGER size;
	char *buf = NULL;
	DWORD got = 0;
	if (GetFileSizeEx(f, &size) && size.QuadPart && size.QuadPart < MOCK_MSG_MAX / 2 &&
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

static int save_user_profile(const char *p, size_t len)
{
	wchar_t path[MAX_PATH];
	if (user_profile_path(path, MAX_PATH, 1) < 0)
		return -1;
	HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
	if (f == INVALID_HANDLE_VALUE)
		return -1;
	DWORD n = 0;
	BOOL ok = WriteFile(f, p, (DWORD)len, &n, NULL) && n == len;
	CloseHandle(f);
	return ok ? 0 : -1;
}

static void reply(SOCKET s, const char *status, const char *body)
{
	char head[256];
	int n = snprintf(head, sizeof(head),
			 "HTTP/1.1 %s\r\nContent-Type: text/html; charset=utf-8\r\n"
			 "Content-Length: %u\r\nConnection: close\r\n\r\n",
			 status, (unsigned)strlen(body));
	if (n > 0 && n < (int)sizeof(head)) {
		send(s, head, n, 0);
		send(s, body, (int)strlen(body), 0);
	}
}

#define PAGE "<!doctype html><body style=\"font-family:sans-serif;margin:3em\">"
#define CONSOLE                                                                         \
	"<h2>Mock controller</h2><p>As an administrator would: "                        \
	"<a href=\"/revoke\">Remove this device</a> &middot; "                           \
	"<a href=\"/suspend\">Pause this account</a> &middot; "                          \
	"<a href=\"/lift\">Lift the pause</a></p>"
/* the profile: sent as the request's body by the page's own script */
#define UPLOAD                                                                          \
	"<p><input type=file id=f accept=\".ovpn,.conf\"> "                              \
	"<button onclick=\"up()\">Upload</button> <span id=s></span></p>"                \
	"<script>function up(){var f=document.getElementById('f').files[0];"            \
	"if(!f)return;fetch('/profile',{method:'POST',body:f}).then(function(r){"      \
	"return r.text()}).then(function(t){document.getElementById('s').textContent=t;" \
	"setTimeout(function(){location.reload()},800)})}</script>"

/* The page, with what is known of the profile and its upload */
static void page(SOCKET s, const char *title, const char *top, int signing)
{
	char body[4096];
	char prof[160];
	if (mock_core_has_profile(g_core))
		snprintf(prof, sizeof(prof), "<p>Profile: set. Another one:</p>");
	else
		snprintf(prof, sizeof(prof),
			 "<p><b>No profile yet.</b> Pick the .ovpn file the tunnel should use:</p>");
	snprintf(body, sizeof(body),
		 PAGE "<title>%s</title>%s%s" UPLOAD "%s%s", title, top, prof,
		 signing && mock_core_has_profile(g_core)
			 ? "<p><a href=\"/approve\">Approve</a> &middot; <a href=\"/deny\">Deny</a></p>"
			 : signing ? "<p><a href=\"/deny\">Deny</a></p>"
				   : "",
		 signing ? "" : CONSOLE);
	reply(s, "200 OK", body);
}

/* the console's pause: the controller's answer while no mock-state says
 * otherwise */
static int g_paused;

static const char *console_answer(void)
{
	return g_paused ? "suspended" : "ok";
}

/* the console's change, at once, as the next poll would bring it */
static void control(SOCKET s, const char *what)
{
	if (!mock_core_polling(g_core)) {
		page(s, "Mock controller", "<p>Not signed in: nothing to do.</p>", 0);
		return;
	}
	const char *done;
	if (!strcmp(what, "revoke")) {
		mock_core_log(g_core, "the console removes this device");
		g_paused = 0;
		mock_core_poll(g_core, "revoked");
		done = "<p>Done: the device was removed, and the provider signed out.</p>";
	} else {
		g_paused = !strcmp(what, "suspend");
		mock_core_log(g_core, g_paused ? "the console pauses the account"
					       : "the console lifts the pause");
		mock_core_poll(g_core, console_answer());
		done = g_paused ? "<p>Done: the account is paused, and its tunnel stopped.</p>"
				: "<p>Done: the pause is lifted.</p>";
	}
	page(s, "Mock controller", done, 0);
}

/* @name's value in the request's headers ("" if none), into @out */
static void header(const char *req, const char *name, char *out, size_t cap)
{
	size_t nl = strlen(name);
	out[0] = '\0';
	for (const char *l = strstr(req, "\r\n"); l && l[2] != '\r'; l = strstr(l + 2, "\r\n")) {
		if (!_strnicmp(l + 2, name, nl) && l[2 + nl] == ':') {
			const char *v = l + 3 + nl;
			while (*v == ' ')
				v++;
			size_t n = strcspn(v, "\r\n");
			if (n >= cap)
				n = cap - 1;
			memcpy(out, v, n);
			out[n] = '\0';
			return;
		}
	}
}

/* The profile, POSTed by the page's script: only from the page itself
 * (another site's script carries its own Origin) */
static void upload(SOCKET s, char *req, int have, int head_len)
{
	char origin[96], clen[24];
	header(req, "Origin", origin, sizeof(origin));
	header(req, "Content-Length", clen, sizeof(clen));
	size_t want = strtoul(clen, NULL, 10);
	size_t page_len = strlen(g_page);
	if (page_len < 2 || strncmp(origin, g_page, page_len - 1) || origin[page_len - 1]) {
		reply(s, "403 Forbidden", "Refused: not from this page.");
		return;
	}
	if (!want || want >= MOCK_MSG_MAX / 2) {
		reply(s, "400 Bad Request", "That is empty, or too large for a profile.");
		return;
	}
	char *body = malloc(want);
	if (!body) {
		reply(s, "500 Internal Server Error", "Out of memory.");
		return;
	}
	size_t got = (size_t)(have - head_len);
	if (got > want)
		got = want;
	memcpy(body, req + head_len, got);
	while (got < want) {
		int n = recv(s, body + got, (int)(want - got), 0);
		if (n <= 0)
			break;
		got += (size_t)n;
	}
	if (got < want || save_user_profile(body, want) < 0 ||
	    mock_core_set_profile(g_core, body, want) < 0) {
		reply(s, "500 Internal Server Error", "Could not keep it.");
	} else {
		char line[96];
		snprintf(line, sizeof(line), "a profile of %zu bytes uploaded on the page", want);
		mock_core_log(g_core, line);
		reply(s, "200 OK", "Profile set.");
	}
	free(body);
}

/* One request to the listener: the page, its answer, the console or a
 * profile.  Returns 1 or 0 for Approve or Deny, -1 for anything else */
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
	/* the request's head, whole */
	char req[8192];
	int n = 0, head_len = 0;
	while (n < (int)sizeof(req) - 1) {
		int r = recv(s, req + n, (int)sizeof(req) - 1 - n, 0);
		if (r <= 0)
			break;
		n += r;
		req[n] = '\0';
		char *end = strstr(req, "\r\n\r\n");
		if (end) {
			head_len = (int)(end + 4 - req);
			break;
		}
	}
	int outcome = -1;
	if (head_len) {
		if (!strncmp(req, "GET / ", 6)) {
			page(s, g_signing ? "Mock sign-in" : "Mock controller",
			     g_signing ? "<h1>Mock sign-in</h1><p>uvpn's mock provider asks you to sign in.</p>"
				       : "",
			     g_signing);
		} else if (!strncmp(req, "GET /approve ", 13) && g_signing &&
			   mock_core_has_profile(g_core)) {
			page(s, "Signed in", "<p>Signed in.</p>", 0);
			mock_core_log(g_core, "approved in the browser");
			outcome = 1;
		} else if (!strncmp(req, "GET /deny ", 10) && g_signing) {
			reply(s, "200 OK", PAGE "<title>Refused</title>"
						"<p>The sign-in was refused. You can close this tab.</p>");
			mock_core_log(g_core, "denied in the browser");
			outcome = 0;
		} else if (!strncmp(req, "GET /revoke ", 12)) {
			control(s, "revoke");
		} else if (!strncmp(req, "GET /suspend ", 13)) {
			control(s, "suspend");
		} else if (!strncmp(req, "GET /lift ", 10)) {
			control(s, "lift");
		} else if (!strncmp(req, "POST /profile ", 14)) {
			upload(s, req, n, head_len);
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
	/* the user's uploaded profile, else the one an administrator put beside it */
	char *profile = read_user_profile(&profile_len);
	if (!profile)
		profile = read_beside(L"mock-profile.conf", &profile_len);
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
		/* the controller, now and then while signed in; the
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
			mock_core_poll(core, answer ? answer : console_answer());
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
