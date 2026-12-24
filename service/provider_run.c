/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the provider's thread (provider_run.h)
 *
 * Everything here is on that thread: provider_run() at the end of the file is
 * its life.  p->login is shared: the thread changes it under the lock.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "provider_run.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "channel.h"
#include "eventlog.h"
#include "profiles.h"
#include "provider_launch.h"
#include "seat.h"

#define REQUEST_MAX	(1024 * 1024 + 4096) /* a message: a profile, and its keys */
#define SEND_MS		2000
#define SHUTDOWN_MS	5000 /* to exit, after ev=shutdown */
#define TICK_MS		500
#define UNREAD_MS	5000 /* how long sessions that cannot be read change nothing */
#define BACKOFF_MAX_MS	60000
#define REPLACE_LOOK_MS 100 /* has the old tunnel gone? */
#ifndef PROVIDER_REPLACE_MS
#define PROVIDER_REPLACE_MS 30000 /* for the old tunnel to go, in a replace */
#endif

/* What the thread waits for, in the order it is looked at when several have
 * happened.  A request comes before its sender's exit; a flood of them holds
 * up neither what is before it nor what the clock does */
enum event {
	EV_QUIT,
	EV_CHANGE,
	EV_WAKE,
	EV_DISK,
	EV_REQUEST,
	EV_LAST_REQUEST, /* the last user's provider's */
	EV_EXIT,
	EV_LAST_EXIT,
	EV_TIME,
};

/* ------------------------------------------------------------------ */
/* the channel */

/* Without its channel it is of no use: ended, and started again */
static void lose_channel(struct run *r)
{
	channel_close(r->chan, NULL);
	r->chan = NULL;
	TerminateJobObject(r->job, 1);
}

/* While its channel is open a read is under way, but for the time from one
 * read's end to the next one's start */
static void read_next(struct run *r)
{
	if (!channel_read_begin(r->chan, &r->read, r->request, REQUEST_MAX))
		lose_channel(r);
}

/* False if it was not sent: the channel is gone, or nobody reads there */
static bool send_text(struct provider *p, struct run *r, const char *text, size_t len)
{
	if (!r->chan || r->deaf)
		return false;
	if (channel_write(r->chan, text, (DWORD)len, SEND_MS))
		return true;
	r->deaf = true; /* no more waits on it */
	provider_note(p, r->sid, "it does not read: nothing more is sent to it");
	return false;
}

/* An event is logged as it is sent, a reply with its request */
static void send_event(struct provider *p, struct run *r, const char *text)
{
	char line[PH_TEXT + 64];
	uint64_t t0 = GetTickCount64(), took;

	if (!text[0] || !r->chan || r->deaf)
		return;
	ph_summary(text, strlen(text), line, sizeof(line));
	send_text(p, r, text, strlen(text));
	took = GetTickCount64() - t0;
	if (took >= 100)
		provider_note(p, r->sid, "-> %s (%llu ms to write)", line, took);
	else
		provider_note(p, r->sid, "-> %s", line);
}

static void send_events(struct provider *p)
{
	struct events e;

	AcquireSRWLockExclusive(&p->lock);
	e = p->login.events;
	p->login.events.n = 0;
	ReleaseSRWLockExclusive(&p->lock);
	for (int i = 0; i < e.n; i++)
		send_event(p, p->run, e.text[i]);
}

/* ------------------------------------------------------------------ */
/* its program: started, restarted, ended */

/* When to start it again, after it ran for @ran_ms */
static void back_off(struct provider *p, uint64_t ran_ms)
{
	if (ran_ms > BACKOFF_MAX_MS)
		p->notes.backoff = 0; /* a minute's run starts it over */
	p->notes.backoff = p->notes.backoff ? p->notes.backoff * 2 : 1000;
	if (p->notes.backoff > BACKOFF_MAX_MS)
		p->notes.backoff = BACKOFF_MAX_MS;
	p->notes.restart_at = GetTickCount64() + p->notes.backoff;
}

static void launch_failed(struct provider *p, const char *why)
{
	char text[MAX_PATH * 3 + 500];

	back_off(p, 0);
	if (!why[0])
		return; /* signed out meanwhile: follow_users() sees */
	snprintf(text, sizeof(text), "cannot start the provider %s: %s",
		 p->program_text, why);
	event_log_error(text);
	provider_note(p, p->login.sid, "cannot start it: %s; again in %llu s", why,
		      p->notes.backoff / 1000);
}

static void launch(struct provider *p)
{
	uint64_t now = GetTickCount64();
	struct provider_proc proc;
	struct run *r = p->run;
	char why[400];

	p->notes.restart_at = 0;
	if (!provider_launch(p->program, p->login.session, p->login.sid, &proc, why,
			     sizeof(why))) {
		launch_failed(p, why);
		return;
	}
	strcpy_s(r->sid, sizeof(r->sid), p->login.sid);
	r->proc = proc.proc;
	r->job = proc.job;
	r->chan = proc.chan;
	r->deaf = false;
	r->started_at = now;
	p->notes.told[0] = 0; /* a new process hears where the tunnel stands */
	provider_note(p, r->sid, "started %s, process %lu, in %llu ms", p->program_text, proc.pid,
		      GetTickCount64() - now);
	read_next(r);
}

/* @r and what it started, gone now if they are not yet */
static void end(struct run *r)
{
	if (r->chan)
		channel_close(r->chan, &r->read);
	r->chan = NULL;
	if (!r->proc)
		return;
	TerminateJobObject(r->job, 1);
	CloseHandle(r->job);
	CloseHandle(r->proc);
	r->job = r->proc = NULL;
}

/* It exited by itself, or was ended for a lost channel */
static void exited(struct provider *p)
{
	DWORD code = 0;

	GetExitCodeProcess(p->run->proc, &code);
	back_off(p, GetTickCount64() - p->run->started_at);
	provider_note(p, p->run->sid, "it exited with code %lu; started again in %llu s", code,
		      p->notes.backoff / 1000);
	end(p->run);
	AcquireSRWLockExclusive(&p->lock);
	ph_restarted(&p->login.host);
	ReleaseSRWLockExclusive(&p->lock);
}

/* ------------------------------------------------------------------ */
/* its user */

/* The provider is now @sid's in @session, or nobody's: the last user's goes,
 * with its tunnel */
static void change_user(struct provider *p, DWORD session, const char *sid)
{
	struct run *leaving = p->run;
	struct events e;
	char bye[PH_MSG_MAX];
	struct ph_out o;

	AcquireSRWLockExclusive(&p->lock);
	provider_cancel(p);
	e = p->login.events; /* the last presses: a sign-out, say */
	memset(&p->login, 0, sizeof(p->login));
	p->login.session = session;
	strcpy_s(p->login.sid, sizeof(p->login.sid), sid);
	ph_init(&p->login.host);
	p->login.host.reads |= PH_READS_DISK;
	ReleaseSRWLockExclusive(&p->lock);

	/* the two runs swap: the one before this has no more time, and its
	 * place is the new user's */
	end(p->last);
	p->run = p->last;
	p->last = leaving;
	memset(&p->notes, 0, sizeof(p->notes));
	if (sid[0])
		launch(p); /* first: the last one may not read what it is told */
	if (!leaving->proc)
		return;
	for (int i = 0; i < e.n; i++)
		send_event(p, leaving, e.text[i]);
	ph_out_init(&o, bye, sizeof(bye));
	ph_event_shutdown(&o);
	send_event(p, leaving, bye);
	leaving->kill_at = GetTickCount64() + SHUTDOWN_MS;
}

/* Whose session the provider runs in may have changed (seat.h) */
static void follow_users(struct provider *p)
{
	uint64_t now = GetTickCount64();
	const struct seat *s;
	struct seat *all;
	int n;
	bool read = seat_list(&all, &n, p->login.session), stopping;

	AcquireSRWLockShared(&p->lock);
	stopping = p->stopping;
	ReleaseSRWLockShared(&p->lock);

	/* could not look: nothing changes on that account, for a while (then it
	 * was a session's logoff that hangs, and it is let go) */
	if (stopping)
		goto out; /* nobody else's starts now */
	if (!read && !p->unread_since)
		p->unread_since = now;
	if (read || now - p->unread_since >= UNREAD_MS) {
		p->unread_since = 0;
		s = seat_pick(all, n, WTSGetActiveConsoleSessionId(), p->login.session,
			      p->login.sid);
		if (s ? s->id != p->login.session || strcmp(s->sid, p->login.sid)
		      : p->login.sid[0] != 0)
			change_user(p, s ? s->id : 0, s ? s->sid : "");
	}
out:
	free(all);
}

/* ------------------------------------------------------------------ */
/* its requests */

/* Under the lock: a start that failed, told to the provider and the GUI */
static void start_failed(struct provider *p, const char *why)
{
	struct ph_tunnel t = provider_tunnel(p);
	char event[PH_MSG_MAX];
	struct ph_out o;

	ph_out_init(&o, event, sizeof(event));
	ph_tunnel_failed(&p->login.host, &t, why, &o);
	provider_tell(p, event);
}

/* Under the lock: the profile, for start_tunnel(), over an older one */
static void take_profile(struct provider *p, const char *profile, size_t len)
{
	struct login *l = &p->login;

	free(l->next);
	l->next = malloc(len);
	if (!l->next) {
		start_failed(p, "out of memory");
		return;
	}
	memcpy(l->next, profile, len);
	l->next_len = len;
	l->next_at = GetTickCount64();
}

/* A request in the log, with its refusal */
static void note_request(struct provider *p, const char *msg, size_t len, const struct ph_reply *r)
{
	char line[PH_TEXT + 64], op[8], status[8], err[32], why[PH_TEXT + 1];

	ph_summary(msg, len, line, sizeof(line));
	if (r->log[0])
		provider_note(p, p->login.sid, "%s", r->log); /* its own line */
	else if (!strcmp(text_value(r->text.p, "status", status, sizeof(status)), "error"))
		provider_note(p, p->login.sid, "<- %s (refused: %s %s)", line,
			      text_value(r->text.p, "errno", err, sizeof(err)),
			      text_value(r->text.p, "message", why, sizeof(why)));
	else if (strcmp(text_value(msg, "op", op, sizeof(op)), "log"))
		provider_note(p, p->login.sid, "<- %s", line);
}

/* Under the lock: @msg, @len bytes, of the user's provider.  The reply is in
 * @r */
static void handle(struct provider *p, const char *msg, size_t len, const char *profile_error,
		   struct ph_reply *r)
{
	struct ph_tunnel t = provider_tunnel(p);

	ph_request(&p->login.host, msg, len, &t, profile_error, GetTickCount64(), r);
	note_request(p, msg, len, r);
	if (r->action == PH_START) {
		take_profile(p, r->profile, r->profile_len);
	} else if (r->action == PH_STOP) {
		provider_cancel(p);
	} else if (r->action == PH_READ_DISK) {
		p->notes.disk_asked = true; /* over an older one: phost gave that up */
		p->notes.disk_read = r->read;
		disk_ask(&p->disk);
	}
}

/* A request of @r's has come */
static void serve(struct provider *p, struct run *r)
{
	struct ph_reply reply;
	char why[CONTROL_ERR], id[33];
	const char *body;
	size_t len;
	DWORD n;
	bool bad;

	if (!channel_read_end(r->chan, &r->read, &n)) {
		lose_channel(r);
		return;
	}
	r->request[n] = 0;
	/* the profile check, the slow part, before the lock */
	ph_body(r->request, n, &body, &len);
	bad = len && !profile_check(body, len, why, sizeof(why));

	AcquireSRWLockExclusive(&p->lock);
	if (r == p->run && !p->stopping) {
		handle(p, r->request, n, bad ? why : NULL, &reply);
	} else {
		text_value(r->request, "id", id, sizeof(id));
		reply.text.failed = 0;
		reply.text.len = snprintf(reply.text.p, sizeof(reply.text.p),
					  "id=%s\nstatus=error\nerrno=ESHUTDOWN\n"
					  "message=stopping\n",
					  id);
	}
	ReleaseSRWLockExclusive(&p->lock);
	if (reply.text.len && !reply.text.failed) /* a disk read's comes when it is done */
		send_text(p, r, reply.text.p, reply.text.len);
	read_next(r);
}

/* What was read of the disks, for the log */
static void note_disks(struct provider *p, const struct disk_answer *a)
{
	char line[4000];
	int at = snprintf(line, sizeof(line), "disk encryption:%s%s", a->err[0] ? " " : "",
			  a->err[0] ? a->err : a->n ? "" : " no volumes");

	for (int i = 0; i < a->n && at < (int)sizeof(line); i++) {
		const struct disk_volume *v = &a->v[i];

		if (v->error[0])
			at += snprintf(line + at, sizeof(line) - at, " %s %s", v->name, v->error);
		else
			at += snprintf(line + at, sizeof(line) - at,
				       " %s protection=%u conversion=%u", v->name, v->protection,
				       v->conversion);
	}
	provider_note(p, p->run->sid, "%s", line);
}

/* The disks were read, maybe some seconds ago */
static void answer_disk(struct provider *p)
{
	struct room { /* 40 KiB: off the stack */
		struct disk_answer a;
		char reply[PH_READ_MAX];
	} *m = malloc(sizeof(*m));
	struct ph_volume v[DISK_VOLUMES];
	struct ph_out o;

	if (!m || !p->notes.disk_asked) {
		free(m); /* out of memory: phost answers in a while */
		return;
	}
	p->notes.disk_asked = false;
	disk_last(&p->disk, &m->a);
	for (int i = 0; i < m->a.n; i++) {
		const struct disk_volume *d = &m->a.v[i];

		v[i] = (struct ph_volume){d->name, d->system, d->protection, d->conversion,
					  d->error[0] ? d->error : NULL};
	}
	ph_out_init(&o, m->reply, sizeof(m->reply));
	AcquireSRWLockExclusive(&p->lock);
	ph_read_done(&p->login.host, p->notes.disk_read, m->a.err[0] ? m->a.err : NULL, v, m->a.n, &o);
	ReleaseSRWLockExclusive(&p->lock);
	if (o.len && !o.failed) { /* else phost dropped it: too late */
		note_disks(p, &m->a);
		send_text(p, p->run, o.p, o.len);
	}
	free(m);
}

/* ------------------------------------------------------------------ */
/* its tunnel */

/* The profile in the slot, over the provider's own tunnel once that one has
 * gone.  Under the lock throughout: see "Starts" in provider_run.h */
static void start_tunnel(struct provider *p)
{
	struct login *l = &p->login;
	struct tunnel_info t;
	char why[CONTROL_ERR] = "";
	bool own;

	AcquireSRWLockExclusive(&p->lock);
	if (!l->next || p->stopping)
		goto out;
	control_tunnel(p->ctl, &t);
	own = t.state != TUNNEL_DISCONNECTED && t.managed && !strcmp(t.owner, l->sid);
	if (own && GetTickCount64() - l->next_at <= PROVIDER_REPLACE_MS) {
		if (t.state != TUNNEL_DISCONNECTING)
			control_disconnect_managed(p->ctl, l->sid);
		goto out; /* looked at again in REPLACE_LOOK_MS */
	}

	if (own) /* and past its time */
		snprintf(why, sizeof(why), "the old tunnel did not stop");
	else if (t.state != TUNNEL_DISCONNECTED)
		snprintf(why, sizeof(why), "another tunnel is up");
	else if (control_connect_managed(p->ctl, l->next, l->next_len, l->sid, why, sizeof(why)))
		ph_tunnel_up(&l->host);
	free(l->next);
	l->next = NULL;
	if (why[0])
		start_failed(p, why);
out:
	ReleaseSRWLockExclusive(&p->lock);
}

/* Under the lock: tell the provider of a change in the tunnel.  A start under
 * way is not its to see: a failure is told, and then the outcome */
static void tell_tunnel(struct provider *p)
{
	struct ph_tunnel t = provider_tunnel(p);
	struct tunnel_info now;
	char is[sizeof(p->notes.told)], event[PH_MSG_MAX];
	struct ph_out o;

	control_tunnel(p->ctl, &now);
	if (t.owner == PH_SELF)
		p->notes.own_epoch = now.epoch;
	/* one that came and went between two looks is a change too */
	snprintf(is, sizeof(is), "%d %d %llu", t.state, t.owner, now.epoch);
	if (p->login.next || !strcmp(is, p->notes.told))
		return;
	strcpy_s(p->notes.told, sizeof(p->notes.told), is);
	ph_out_init(&o, event, sizeof(event));
	if (now.died && now.died == p->notes.own_epoch && t.owner == PH_NOBODY) {
		p->notes.own_epoch = 0; /* its tunnel ended by itself: the GUI says why */
		ph_tunnel_failed(&p->login.host, &t, now.died_why, &o);
	} else {
		ph_event_tunnel(&t, &o);
	}
	provider_tell(p, event);
}

/* ------------------------------------------------------------------ */
/* the thread */

/* Under the lock: what phost has waited for too long */
static void tell_timeouts(struct provider *p)
{
	char event[PH_MSG_MAX], reply[PH_MSG_MAX];
	struct ph_out e, r;

	ph_out_init(&e, event, sizeof(event));
	ph_out_init(&r, reply, sizeof(reply));
	ph_tick(&p->login.host, GetTickCount64(), &e, &r);
	if (e.len) {
		provider_note(p, p->login.sid,
			      "no word from it on the sign-in in %llu minutes: signed out (timeout)",
			      PH_BUSY_MS / 60000);
		provider_tell(p, event);
	}
	if (r.len && !r.failed) {
		provider_note(p, p->login.sid, "disk encryption: no answer in %llu s (ETIMEDOUT)",
			      PH_READ_MS / 1000);
		provider_tell(p, reply);
	}
}

/* Every TICK_MS.  The users not only on a notice: one may come before we
 * listen */
static void tick(struct provider *p)
{
	follow_users(p);
	if (!p->login.sid[0])
		return;
	if (!p->run->proc && p->notes.restart_at && GetTickCount64() >= p->notes.restart_at) {
		send_events(p); /* no channel now: dropped, not for the new one */
		launch(p);
	}
	AcquireSRWLockExclusive(&p->lock);
	tell_timeouts(p);
	tell_tunnel(p);
	ReleaseSRWLockExclusive(&p->lock);
	send_events(p);
}

/* The first of what has happened, or EV_TIME at @until */
static enum event wait_event(struct provider *p, uint64_t until)
{
	const HANDLE all[EV_TIME] = {
		[EV_QUIT] = p->quit,
		[EV_CHANGE] = p->change,
		[EV_WAKE] = p->wake,
		[EV_DISK] = p->disk.done,
		[EV_REQUEST] = p->run->chan ? p->run->read.hEvent : NULL,
		[EV_LAST_REQUEST] = p->last->chan ? p->last->read.hEvent : NULL,
		[EV_EXIT] = p->run->proc,
		[EV_LAST_EXIT] = p->last->proc,
	};
	uint64_t now = GetTickCount64();
	enum event which[EV_TIME];
	HANDLE h[EV_TIME];
	DWORD n = 0, w;

	for (int i = 0; i < EV_TIME; i++) {
		if (!all[i])
			continue;
		which[n] = i;
		h[n++] = all[i];
	}
	w = WaitForMultipleObjects(n, h, FALSE, until > now ? (DWORD)(until - now) : 0);
	if (w == WAIT_FAILED)
		Sleep(REPLACE_LOOK_MS); /* cannot be, but then do not spin */
	return w < n ? which[w] : EV_TIME;
}

/* When the clock has something to do next */
static uint64_t next_time(struct provider *p, uint64_t tick_at)
{
	uint64_t t = tick_at, look = GetTickCount64() + REPLACE_LOOK_MS;

	if (p->last->proc && p->last->kill_at < t)
		t = p->last->kill_at;
	AcquireSRWLockShared(&p->lock);
	if (p->login.next && look < t)
		t = look;
	ReleaseSRWLockShared(&p->lock);
	return t;
}

static bool init(struct provider *p)
{
	p->run = &p->runs[0];
	p->last = &p->runs[1];
	disk_init(&p->disk, disk_read_wmi);
	for (int i = 0; i < 2; i++) {
		p->runs[i].request = malloc(REQUEST_MAX + 1);
		p->runs[i].read.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
		if (!p->runs[i].request || !p->runs[i].read.hEvent)
			return false;
	}
	return true;
}

/* Until the service stops, and the last provider has gone */
DWORD WINAPI provider_run(void *arg)
{
	struct provider *p = arg;
	uint64_t tick_at = 0; /* the first look at the users is now */
	bool quit = false;

	if (!init(p)) {
		provider_note(p, "", "failed: out of memory");
		return 1;
	}
	while (!quit || p->last->proc) {
		switch (wait_event(p, next_time(p, quit ? UINT64_MAX : tick_at))) {
		case EV_QUIT:
			quit = true;
			change_user(p, 0, "");
			break;
		case EV_CHANGE:
			tick_at = 0;
			break;
		case EV_WAKE:
			send_events(p);
			break;
		case EV_DISK:
			answer_disk(p);
			break;
		case EV_REQUEST:
			serve(p, p->run);
			break;
		case EV_LAST_REQUEST:
			serve(p, p->last);
			break;
		case EV_EXIT:
			exited(p);
			break;
		case EV_LAST_EXIT:
			end(p->last);
			break;
		case EV_TIME:
			break;
		}
		start_tunnel(p);
		if (p->last->proc && GetTickCount64() >= p->last->kill_at)
			end(p->last);
		if (!quit && GetTickCount64() >= tick_at) {
			tick(p);
			tick_at = GetTickCount64() + TICK_MS;
		}
	}
	return 0;
}
