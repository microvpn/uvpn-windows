/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the provider (provider.h)
 *
 * Here is what other threads call.  They touch the shared part of struct
 * provider only, under its lock; the provider itself is its thread's
 * (provider_run.c).
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "provider.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "provider_launch.h"
#include "provider_run.h"

struct provider *provider_new(struct control *ctl)
{
	struct provider *p = calloc(1, sizeof(*p));

	if (!p)
		return NULL;
	p->ctl = ctl;
	InitializeSRWLock(&p->lock);
	return p;
}

void provider_start(struct provider *p)
{
	if (!provider_program(p->program))
		return; /* none is set up: nothing to start, nothing to watch */
	p->quit = CreateEventW(NULL, FALSE, FALSE, NULL);
	p->change = CreateEventW(NULL, FALSE, FALSE, NULL);
	p->wake = CreateEventW(NULL, FALSE, FALSE, NULL);
	WideCharToMultiByte(CP_UTF8, 0, p->program, -1, p->program_text, sizeof(p->program_text),
			    NULL, NULL);
	if (p->quit && p->change && p->wake)
		p->thread = CreateThread(NULL, 0, provider_run, p, 0, NULL);
	if (!p->thread)
		provider_note(p, "", "failed: no thread for it: error %lu", GetLastError());
}

void provider_session_change(struct provider *p)
{
	if (p->change)
		SetEvent(p->change);
}

void provider_shutdown(struct provider *p)
{
	if (!p->thread)
		return;
	AcquireSRWLockExclusive(&p->lock);
	p->stopping = true;
	provider_cancel(p); /* the tunnel first, now */
	ReleaseSRWLockExclusive(&p->lock);
	SetEvent(p->quit);
	WaitForSingleObject(p->thread, INFINITE); /* it takes 5 s and a write at most */
}

/* ------------------------------------------------------------------ */
/* shared with the thread */

void provider_note(struct provider *p, const char *sid, const char *fmt, ...)
{
	char line[4096];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	control_provider_line(p->ctl, line, sid);
}

const char *text_value(const char *text, const char *key, char *v, size_t len)
{
	size_t k = strlen(key), n;

	v[0] = 0;
	while (*text && *text != '\n') {
		n = strcspn(text, "\n");
		if (!strncmp(text, key, k) && text[k] == '=') {
			snprintf(v, len, "%.*s", (int)(n - k - 1), text + k + 1);
			break;
		}
		text += n;
		if (*text)
			text++;
	}
	return v;
}

struct ph_tunnel provider_tunnel(struct provider *p)
{
	struct ph_tunnel t = {PH_DOWN, PH_OTHER, p->login.next != NULL};
	struct tunnel_info now;

	control_tunnel(p->ctl, &now);
	if (now.state == TUNNEL_CONNECTED)
		t.state = PH_UP;
	else if (now.state == TUNNEL_CONNECTING)
		t.state = PH_CONNECTING;
	if (now.state == TUNNEL_DISCONNECTED)
		t.owner = PH_NOBODY;
	else if (now.managed && !strcmp(now.owner, p->login.sid))
		t.owner = PH_SELF;
	return t;
}

void provider_cancel(struct provider *p)
{
	free(p->login.next);
	p->login.next = NULL;
	if (p->login.sid[0])
		control_disconnect_managed(p->ctl, p->login.sid);
}

void provider_tell(struct provider *p, const char *event)
{
	struct events *e = &p->login.events;

	if (!event[0])
		return;
	if (e->n == EVENTS_MAX) {
		provider_note(p, p->login.sid, "too many events for it: one is dropped");
		return;
	}
	snprintf(e->text[e->n++], PH_MSG_MAX, "%s", event);
	SetEvent(p->wake);
}

/* ------------------------------------------------------------------ */
/* the GUI */

/* Under the lock */
static bool is_user(const struct provider *p, struct who c)
{
	return c.sid[0] && !strcmp(p->login.sid, c.sid);
}

bool provider_has(struct provider *p, struct who c)
{
	bool has;

	AcquireSRWLockShared(&p->lock);
	has = is_user(p, c);
	ReleaseSRWLockShared(&p->lock);
	return has;
}

/* Under the lock */
static void user_status(struct provider *p, struct who c, char *text, size_t len)
{
	struct tunnel_info t;
	struct ph_out o;
	const char *owner = "other";

	ph_out_init(&o, text, len);
	ph_status(&p->login.host, GetTickCount64(), &o);
	if (o.failed)
		o.len = 0; /* a bug: phost's status is bounded */
	/* the user's own tunnel, managed or connected by hand, is theirs */
	control_tunnel(p->ctl, &t);
	if (t.state == TUNNEL_DISCONNECTED)
		owner = "none";
	else if (!strcmp(t.owner, c.sid))
		owner = "self";
	snprintf(text + o.len, len - o.len, "tunnel-owner=%s\n", owner);
}

void provider_status(struct provider *p, struct who c, char *text, size_t len)
{
	text[0] = 0;
	if (!p->program[0])
		return;
	AcquireSRWLockExclusive(&p->lock);
	if (is_user(p, c))
		user_status(p, c, text, len);
	else /* set up, for another user; or for nobody, as none is signed in
	      * where it could run (seat.h) */
		snprintf(text, len, "managed=%s\n", p->login.sid[0] ? "other" : "unavailable");
	ReleaseSRWLockExclusive(&p->lock);
}

/* @action, to phost and the provider.  Under the lock; false with the
 * refusal in @err */
static bool press(struct provider *p, const char *action, const struct ph_tunnel *t, char *err,
		  size_t errlen)
{
	struct ph_reply r;
	char status[16];

	ph_press(&p->login.host, action, t, GetTickCount64(), &r);
	err[0] = 0;
	if (!strcmp(text_value(r.text.p, "status", status, sizeof(status)), "error"))
		text_value(r.text.p, "message", err, errlen);
	if (err[0])
		provider_note(p, p->login.sid, "the user pressed %s (refused: %s)", action, err);
	else
		provider_note(p, p->login.sid, "the user pressed %s", action);
	if (r.action == PH_STOP)
		provider_cancel(p);
	if (!r.event.failed)
		provider_tell(p, r.event.p);
	return !err[0];
}

bool provider_press(struct provider *p, const char *action, struct who c, char *err,
		    size_t errlen)
{
	struct ph_tunnel t;
	bool ok = false;

	if (!strcmp(action, "disconnect"))
		return provider_disconnect(p, c, err, errlen);
	AcquireSRWLockExclusive(&p->lock);
	if (!p->program[0]) {
		snprintf(err, errlen, "no provider is set up");
	} else if (!is_user(p, c)) {
		snprintf(err, errlen, "%s",
			 p->login.sid[0] ? "another user has this VPN"
					 : "this VPN is not available in this session");
	} else {
		t = provider_tunnel(p);
		ok = press(p, action, &t, err, errlen);
	}
	ReleaseSRWLockExclusive(&p->lock);
	return ok;
}

bool provider_disconnect(struct provider *p, struct who c, char *err, size_t errlen)
{
	struct ph_tunnel t = {PH_DOWN, PH_NOBODY, false};
	struct tunnel_info stopped;
	char refusal[CONTROL_ERR];
	bool ok;

	if (!p->program[0])
		return control_disconnect(p->ctl, c, NULL, err, errlen);
	AcquireSRWLockExclusive(&p->lock);
	t.starting = p->login.next != NULL;
	/* what was stopped, decided under the control's lock */
	ok = control_disconnect(p->ctl, c, &stopped, err, errlen);
	if (ok && p->login.sid[0] && stopped.state != TUNNEL_DISCONNECTED && stopped.managed &&
	    !strcmp(stopped.owner, p->login.sid))
		t.owner = PH_SELF;
	/* the provider's user, or a manager stopping its tunnel; another user's
	 * own tunnel is none of its business */
	if (is_user(p, c) || t.owner == PH_SELF) {
		press(p, "disconnect", &t, refusal, sizeof(refusal));
		provider_cancel(p); /* whatever phost says */
	}
	ReleaseSRWLockExclusive(&p->lock);
	return ok;
}
