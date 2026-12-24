/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the control of the tunnel (control.h)
 *
 * Here is what other threads call.  They touch struct control, under its
 * lock, not the tunnel in it; what is done for a tunnel is in tunnel.c.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "control.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "profiles.h"
#include "setup.h"
#include "tunnel.h"
#include "winerr.h"

static const char NOT_OWNER[] = "this connection belongs to another user";

/* The reason in @err: false */
static bool failed(char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
	return false;
}

void control_say(struct control *ctl, const char *fmt, ...)
{
	char line[1024] = "uvpn-service: ";
	size_t at = strlen(line);
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(line + at, sizeof(line) - at, fmt, ap);
	va_end(ap);
	svclog_add(&ctl->log, NULL, line);
}

/* May @c see and steer the tunnel, this one or the last? */
static bool may(const struct control *ctl, struct who c)
{
	return c.manager || (c.sid[0] && !strcmp(c.sid, ctl->owner));
}

/* ------------------------------------------------------------------ */
/* the service's start and stop */

static void netcfg_says(void *ctx, const char *line)
{
	struct control *ctl = ctx;

	svclog_add(&ctl->log, NULL, line);
}

static void network_changed(void *ctx)
{
	struct control *ctl = ctx;

	SetEvent(ctl->net_changed);
}

/* From the clock, so a restarted service never repeats an epoch a client
 * saw: the log view starts over on a new one */
static uint64_t first_epoch(void)
{
	FILETIME ft;

	GetSystemTimeAsFileTime(&ft);
	return (uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
}

struct control *control_new(void)
{
	struct control *ctl = calloc(1, sizeof(*ctl));

	if (!ctl)
		return NULL;
	InitializeSRWLock(&ctl->lock);
	ctl->tunnel.ctl = ctl;
	ctl->epoch = first_epoch();
	ctl->wake = CreateEventW(NULL, FALSE, FALSE, NULL);
	ctl->net_changed = CreateEventW(NULL, FALSE, FALSE, NULL);
	ctl->tunnel.read.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
	if (!ctl->wake || !ctl->net_changed || !ctl->tunnel.read.hEvent)
		return NULL; /* the service does not start: nothing to free */
	svclog_init(&ctl->log, ctl->epoch);
	netcfg_init(&ctl->tunnel.net, netcfg_says, ctl);
	netwatch_init(&ctl->watch, network_changed, ctl, NETWATCH_SETTLE_MS,
		      NETWATCH_SETTLE_MAX_MS);
	return ctl;
}

void control_init(struct control *ctl)
{
	wchar_t guid[64] = L"", conf[MAX_PATH];
	char why[300];
	DWORD e;

	setup_adapter_guid(guid, 64);
	netcfg_wipe_stale(&ctl->tunnel.net, guid);
	data_file(MANAGED_CONF, conf, MAX_PATH);
	DeleteFileW(conf); /* left by a crash */
	e = netwatch_start(&ctl->watch, true);
	if (e != NO_ERROR)
		control_say(ctl,
			    "cannot watch the network: %s; uvpn finds a change only when its "
			    "server times out",
			    win_error(e, why, sizeof(why)));
}

void control_stop_waiting(struct control *ctl)
{
	AcquireSRWLockExclusive(&ctl->lock);
	ctl->stopping = true;
	ReleaseSRWLockExclusive(&ctl->lock);
	svclog_stop_waiting(&ctl->log);
}

void control_shutdown(struct control *ctl)
{
	char err[CONTROL_ERR];

	netwatch_stop(&ctl->watch);
	control_disconnect(ctl, (struct who){"", true}, NULL, err, sizeof(err));
	/* no tunnel starts any more (stopping), so this one is the last.  Not
	 * for ever: if a call to Windows hangs, uvpn ends with the service */
	if (ctl->thread)
		WaitForSingleObject(ctl->thread, TUNNEL_STOP_MS + 2000);
}

/* ------------------------------------------------------------------ */
/* the status and the log */

/* More text at the end of *@text, which grows; NULL once out of memory */
static void add(char **text, const char *fmt, ...)
{
	size_t at = *text ? strlen(*text) : 0;
	char *more = NULL;
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = _vscprintf(fmt, ap);
	va_end(ap);
	if (*text && n >= 0)
		more = realloc(*text, at + n + 1);
	if (!more) {
		free(*text);
		*text = NULL;
		return;
	}
	va_start(ap, fmt);
	vsnprintf(more + at, n + 1, fmt, ap);
	va_end(ap);
	*text = more;
}

static void add_signin(char **text, const struct signin *a)
{
	add(text, "auth=%llu\nauth-name=%s\n", a->seq, a->name);
	if (a->peer[0])
		add(text, "auth-peer=%s\n", a->peer);
	if (a->url[0])
		add(text, "auth-url=%s\n", a->url);
	else
		add(text, "auth-challenge=%s\nauth-echo=%d\n", a->challenge, a->echo);
}

char *control_status(struct control *ctl, struct who c)
{
	static const char *const names[] = {
		[TUNNEL_DISCONNECTED] = "disconnected",
		[TUNNEL_CONNECTING] = "connecting",
		[TUNNEL_CONNECTED] = "connected",
		[TUNNEL_DISCONNECTING] = "disconnecting",
	};
	uint64_t now = GetTickCount64();
	char *text = calloc(1, 1);

	AcquireSRWLockExclusive(&ctl->lock);
	add(&text, "state=%s\nactive=%s\n", names[ctl->state], ctl->active);
	if (ctl->state == TUNNEL_CONNECTED)
		add(&text, "uptime=%llu\n", (now - ctl->connected_at) / 1000);
	if (ctl->dns_block)
		add(&text, "dns-block=1\n");
	if (may(ctl, c) && peers_signin_pending(&ctl->peers, now))
		add_signin(&text, &ctl->peers.signin);
	for (int i = 0; i < ctl->peers.n; i++) {
		char *peer = peers_status(&ctl->peers, i, now);

		if (peer)
			add(&text, "peer=%s\n", peer);
		free(peer);
	}
	ReleaseSRWLockExclusive(&ctl->lock);
	return text;
}

char *control_log(struct control *ctl, uint64_t since, DWORD wait_ms, struct who c,
		  uint64_t *next, uint64_t *epoch)
{
	return svclog_read(&ctl->log, since, wait_ms, c.sid, c.manager, next, epoch);
}

void control_provider_line(struct control *ctl, const char *line, const char *sid)
{
	char *text = calloc(1, 1);

	add(&text, "provider: %s", line);
	if (text)
		svclog_add(&ctl->log, sid, text);
	free(text);
}

/* ------------------------------------------------------------------ */
/* connect */

/* Start uvpn on the profile at @path, named @label, for @sid.  With the lock
 * held, for as long as Windows takes to make a process: there is no state for a
 * start that may yet fail */
static bool start(struct control *ctl, const char *label, const wchar_t *path,
		  const char *sid, bool managed, char *err, size_t errlen)
{
	/* how long each step takes, for the log: a slow connect is one of them */
	ULONGLONG t0 = GetTickCount64(), found;
	struct uvpn_proc u;
	wchar_t guid[64], log[MAX_PATH];
	char why[300];
	HANDLE thread;
	DWORD e;

	if (!setup_adapter_guid(guid, 64))
		return failed(err, errlen, "the uvpn adapter is missing: reinstall uvpn");
	found = GetTickCount64() - t0;
	if (!launch(path, &u, err, errlen))
		return false;
	thread = CreateThread(NULL, 0, tunnel_run, &ctl->tunnel, CREATE_SUSPENDED, NULL);
	if (!thread) {
		e = GetLastError();
		launch_abandon(&u);
		return failed(err, errlen, "cannot start a thread: %s",
			      win_error(e, why, sizeof(why)));
	}

	ctl->epoch++;
	data_file(TUNNEL_LOG, log, MAX_PATH);
	svclog_begin(&ctl->log, ctl->epoch, sid, log);
	control_say(ctl, "connecting %s", label);
	control_say(ctl,
		    "uvpn started: adapter found in %llu ms, its token and desktop in %llu ms, "
		    "its process in %llu ms",
		    found, u.prepare_ms, u.create_ms);
	ctl->state = TUNNEL_CONNECTING;
	snprintf(ctl->active, sizeof(ctl->active), "%s", label);
	snprintf(ctl->owner, sizeof(ctl->owner), "%s", sid);
	ctl->managed = managed;
	peers_clear(&ctl->peers);
	ctl->stop = STOP_NO;
	ctl->answered = false;

	/* the new thread's from here on.  The last one touches nothing after it
	 * said disconnected */
	ctl->tunnel.uvpn = u;
	wcscpy_s(ctl->tunnel.adapter, 64, guid);
	ctl->tunnel.managed = managed;
	if (ctl->thread)
		CloseHandle(ctl->thread);
	ctl->thread = thread;
	ResumeThread(thread);
	return true;
}

/* May a tunnel start?  If there is one, @busy says so, with its name for a %s */
static bool can_start(const struct control *ctl, const char *busy, char *err, size_t errlen)
{
	if (ctl->stopping)
		return failed(err, errlen, "the service is stopping");
	if (ctl->state != TUNNEL_DISCONNECTED)
		return failed(err, errlen, busy, ctl->active);
	return true;
}

bool control_connect(struct control *ctl, const char *profile, struct who c, char *err,
		     size_t errlen)
{
	wchar_t path[MAX_PATH];
	bool ok;

	if (!c.sid[0])
		return failed(err, errlen, "cannot tell who is asking");
	AcquireSRWLockExclusive(&ctl->lock);
	ok = can_start(ctl, "already connected to '%s': disconnect first", err, errlen);
	if (ok && !profile_find(profile, path, MAX_PATH))
		ok = failed(err, errlen, "no profile '%s'", profile);
	ok = ok && start(ctl, profile, path, c.sid, false, err, errlen);
	ReleaseSRWLockExclusive(&ctl->lock);
	return ok;
}

static bool write_file(const wchar_t *path, const char *text, size_t len, char *err,
		       size_t errlen)
{
	HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
			       FILE_ATTRIBUTE_NORMAL, NULL);
	bool ok = f != INVALID_HANDLE_VALUE;
	char why[300];
	DWORD n = 0, e;

	ok = ok && WriteFile(f, text, (DWORD)len, &n, NULL) && n == len;
	e = GetLastError();
	if (f != INVALID_HANDLE_VALUE)
		CloseHandle(f);
	return ok || failed(err, errlen, "cannot store the profile: %s",
			    win_error(e, why, sizeof(why)));
}

bool control_connect_managed(struct control *ctl, const char *text, size_t len,
			     const char *sid, char *err, size_t errlen)
{
	wchar_t path[MAX_PATH];
	bool ok;

	/* the service's own folder, never the profiles': one at a time */
	data_file(MANAGED_CONF, path, MAX_PATH);
	AcquireSRWLockExclusive(&ctl->lock);
	ok = can_start(ctl, "a tunnel is up: '%s'", err, errlen) &&
	     profile_check(text, len, err, errlen);
	if (ok) {
		/* a label no profile can have (profile_valid_name()) */
		ok = write_file(path, text, len, err, errlen) &&
		     start(ctl, "(managed)", path, sid, true, err, errlen);
		if (!ok)
			DeleteFileW(path); /* its keys: not kept for nothing */
	}
	ReleaseSRWLockExclusive(&ctl->lock);
	return ok;
}

/* ------------------------------------------------------------------ */
/* the tunnel there is */

static void describe(const struct control *ctl, struct tunnel_info *t)
{
	t->state = ctl->state;
	t->managed = ctl->managed;
	strcpy_s(t->owner, sizeof(t->owner), ctl->owner);
	t->epoch = ctl->epoch;
	t->died = ctl->died;
	strcpy_s(t->died_why, sizeof(t->died_why), ctl->died_why);
}

void control_tunnel(struct control *ctl, struct tunnel_info *t)
{
	AcquireSRWLockExclusive(&ctl->lock);
	describe(ctl, t);
	ReleaseSRWLockExclusive(&ctl->lock);
}

bool control_is_active(struct control *ctl, const char *profile)
{
	bool active;

	AcquireSRWLockExclusive(&ctl->lock);
	active = ctl->state != TUNNEL_DISCONNECTED && !_stricmp(ctl->active, profile);
	ReleaseSRWLockExclusive(&ctl->lock);
	return active;
}

/* Leave the tunnel's thread the request to stop.  Again: nothing more */
static void ask_to_stop(struct control *ctl)
{
	if (ctl->state == TUNNEL_DISCONNECTING)
		return;
	/* a cancel: no server is up to say goodbye to, and uvpn may not even be
	 * listening yet */
	ctl->stop = peers_any_up(&ctl->peers) ? STOP_ASK : STOP_KILL;
	control_say(ctl, ctl->stop == STOP_KILL ? "cancelling" : "disconnecting");
	ctl->stop_asked_at = GetTickCount64();
	ctl->state = TUNNEL_DISCONNECTING;
	SetEvent(ctl->wake);
}

bool control_disconnect(struct control *ctl, struct who c, struct tunnel_info *stopped,
			char *err, size_t errlen)
{
	bool ok = true;

	if (stopped)
		memset(stopped, 0, sizeof(*stopped));
	AcquireSRWLockExclusive(&ctl->lock);
	if (ctl->state != TUNNEL_DISCONNECTED) {
		ok = may(ctl, c) || failed(err, errlen, "%s", NOT_OWNER);
		if (ok && stopped)
			describe(ctl, stopped);
		if (ok)
			ask_to_stop(ctl);
	}
	ReleaseSRWLockExclusive(&ctl->lock);
	return ok;
}

bool control_disconnect_managed(struct control *ctl, const char *sid)
{
	bool its;

	AcquireSRWLockExclusive(&ctl->lock);
	its = ctl->state != TUNNEL_DISCONNECTED && ctl->managed && !strcmp(ctl->owner, sid);
	if (its)
		ask_to_stop(ctl);
	ReleaseSRWLockExclusive(&ctl->lock);
	return its;
}

bool control_cr_response(struct control *ctl, const char *text, size_t len, struct who c,
			 char *err, size_t errlen)
{
	bool ok;

	AcquireSRWLockExclusive(&ctl->lock);
	if (!may(ctl, c))
		ok = failed(err, errlen, "%s", NOT_OWNER);
	else if (!ctl->peers.signin.challenge[0] ||
		 !peers_signin_pending(&ctl->peers, GetTickCount64()))
		ok = failed(err, errlen, "no challenge to answer");
	else if (len >= sizeof(ctl->answer) || memchr(text, '\r', len) ||
		 memchr(text, '\n', len) || memchr(text, 0, len))
		ok = failed(err, errlen, "the answer must be one line of at most 511 bytes");
	else
		ok = true;
	if (ok) {
		memcpy(ctl->answer, text, len);
		ctl->answer[len] = 0;
		ctl->answered = true;
		peers_signin_done(&ctl->peers);
		control_say(ctl, "answered the challenge for %s", ctl->peers.signin.name);
		SetEvent(ctl->wake);
	}
	ReleaseSRWLockExclusive(&ctl->lock);
	return ok;
}
