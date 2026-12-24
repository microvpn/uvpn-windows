/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: a tunnel, from uvpn's start to its end (tunnel.h)
 *
 * A tunnel is one run of uvpn, with all its peers.
 * Everything here is on the tunnel's own thread: tunnel_run() at the end of
 * the file is its life.  What is in struct tunnel is that thread's; what is
 * reached through t->ctl is shared with others and needs its lock, but for
 * what is made once: the log, the watch and the events.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "tunnel.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "profiles.h"
#include "rdp.h"
#include "refusal.h"
#include "winerr.h"

#define SEND_MS		    2000 /* for uvpn to take a message */
#define CLOSED_WAIT_MS	    3000 /* for it to exit without its channel */
#define OUTPUT_WAIT_MS	    2000 /* for its last lines */
#define RDP_EVERY_MS	    1000
#define SLOW_NET_MS	    1000
#define MAX_REFUSALS_LOGGED 100 /* a tunnel's refused requests */

/* ------------------------------------------------------------------ */
/* uvpn's end, when it does not end by itself */

static void kill_now(struct tunnel *t)
{
	TerminateJobObject(t->uvpn.job, 1);
	t->kill_at = 0;
}

/* uvpn has until @at to exit, or less if it had less already */
static void kill_by(struct tunnel *t, ULONGLONG at)
{
	if (!t->kill_at || at < t->kill_at)
		t->kill_at = at;
}

/* ------------------------------------------------------------------ */
/* the channel */

/* Send uvpn a message.  A uvpn that does not take it in time (and so would
 * hold up its tunnel's end) is killed */
static void send_msg(struct tunnel *t, const char *msg)
{
	char why[300];
	DWORD e;

	if (!t->uvpn.chan || channel_write(t->uvpn.chan, msg, (DWORD)strlen(msg), SEND_MS))
		return;
	e = GetLastError();
	if (e == ERROR_NO_DATA || e == ERROR_BROKEN_PIPE)
		return; /* it closed: the read tells */
	control_say(t->ctl, "uvpn does not read its channel (%s): stopping it",
		    win_error(e, why, sizeof(why)));
	kill_now(t);
}

/* What uvpn wants in force has changed, from @t0 on.  netcfg logs each
 * change; a slow one is worth a line of its own: uvpn waits only so long for
 * the answer (10 s) */
static void net_set_done(struct tunnel *t, ULONGLONG t0)
{
	ULONGLONG ms = GetTickCount64() - t0;

	if (ms >= SLOW_NET_MS)
		control_say(t->ctl, "network settings took %llu ms", ms);
	AcquireSRWLockExclusive(&t->ctl->lock);
	t->ctl->dns_block = t->net.dns_block; /* for the status */
	ReleaseSRWLockExclusive(&t->ctl->lock);
}

/* Without its channel uvpn is of no use: what it asked for is undone, and it
 * has a moment to exit */
static void channel_closed(struct tunnel *t, DWORD e)
{
	ULONGLONG t0 = GetTickCount64();

	if (e == ERROR_MORE_DATA)
		control_say(t->ctl, "message from uvpn too large");
	channel_close(t->uvpn.chan, NULL);
	t->uvpn.chan = NULL;
	helper_clear(&t->helper);
	net_set_done(t, t0);
	kill_by(t, GetTickCount64() + CLOSED_WAIT_MS);
}

/* Wait for uvpn's next request */
static void read_next(struct tunnel *t)
{
	if (!channel_read_begin(t->uvpn.chan, &t->read, t->request, sizeof(t->request)))
		channel_closed(t, GetLastError());
}

/* The read has ended: carry the request out and answer it */
static void serve(struct tunnel *t)
{
	ULONGLONG t0 = GetTickCount64();
	const char *refused;
	char reply[4096];
	DWORD n = 0;

	if (!channel_read_end(t->uvpn.chan, &t->read, &n)) {
		channel_closed(t, GetLastError());
		return;
	}
	refused = helper_handle(&t->helper, t->request, n, reply, sizeof(reply));
	if (!strcmp(t->helper.op, "net-set"))
		net_set_done(t, t0);
	if (refused && ++t->refused <= MAX_REFUSALS_LOGGED)
		control_say(t->ctl, "refused %s: %.200s%s", t->helper.op, refused,
			    t->refused == MAX_REFUSALS_LOGGED ? " (more refusals not logged)"
							      : "");
	send_msg(t, reply);
	read_next(t);
}

/* A notice of uvpn's, from helper_handle(): its peers, and so whether we are
 * connected */
static void notice(void *ctx, const struct msg *m)
{
	struct tunnel *t = ctx;
	struct control *ctl = t->ctl;
	char line[PEERS_LOG];
	bool up;

	AcquireSRWLockExclusive(&ctl->lock);
	peers_notice(&ctl->peers, m, GetTickCount64(), line);
	t->has_peers = ctl->peers.n > 0;
	up = peers_any_up(&ctl->peers);
	if (up && ctl->state == TUNNEL_CONNECTING) {
		ctl->state = TUNNEL_CONNECTED;
		ctl->connected_at = GetTickCount64();
	} else if (!up && ctl->state == TUNNEL_CONNECTED) {
		ctl->state = TUNNEL_CONNECTING;
	}
	ReleaseSRWLockExclusive(&ctl->lock);
	if (line[0])
		svclog_add(&ctl->log, NULL, line);
}

/* ------------------------------------------------------------------ */
/* what else happens meanwhile */

/* What control_disconnect() and control_cr_response() left to do */
static void take_requests(struct tunnel *t)
{
	struct control *ctl = t->ctl;
	char answer[sizeof(ctl->answer)], msg[sizeof(ctl->answer) + 32];
	enum stop stop;
	ULONGLONG asked_at;
	bool answered;

	AcquireSRWLockExclusive(&ctl->lock);
	stop = ctl->stop;
	ctl->stop = STOP_NO;
	asked_at = ctl->stop_asked_at;
	answered = ctl->answered;
	ctl->answered = false;
	strcpy_s(answer, sizeof(answer), ctl->answer);
	SecureZeroMemory(ctl->answer, sizeof(ctl->answer));
	ReleaseSRWLockExclusive(&ctl->lock);

	if (stop != STOP_NO)
		t->stop_taken = true;
	if (stop == STOP_KILL)
		kill_now(t);
	if (stop == STOP_ASK) {
		kill_by(t, asked_at + TUNNEL_STOP_MS);
		send_msg(t, "ev=shutdown\nreason=user\n");
	}
	if (answered) {
		snprintf(msg, sizeof(msg), "ev=cr-response\ntext=%s\n", answer);
		send_msg(t, msg);
		SecureZeroMemory(msg, sizeof(msg));
	}
	SecureZeroMemory(answer, sizeof(answer));
}

/* The Remote Desktop connections' peers stay outside the tunnel (rdp.h) */
static void look_at_rdp(struct tunnel *t)
{
	struct plan_rdp_peer now[PLAN_MAX_RDP];
	int n = rdp_peers(now);

	if (!rdp_same(now, n, t->rdp, t->nrdp)) {
		memcpy(t->rdp, now, sizeof(now));
		t->nrdp = n;
		netcfg_set_rdp(&t->net, now, n);
	}
	t->rdp_at = GetTickCount64() + RDP_EVERY_MS;
}

/* ------------------------------------------------------------------ */
/* its life */

/* The adapter is ours now (uvpn has it open): clear it, as another VPN client
 * may have used it, and let uvpn run */
static void begin(struct tunnel *t)
{
	ULONGLONG t0 = GetTickCount64();
	char why[300];

	netcfg_begin(&t->net, t->adapter);
	netwatch_ignore(&t->ctl->watch, t->net.luid);
	ResetEvent(t->ctl->net_changed); /* a change from before is not this tunnel's */
	control_say(t->ctl, "the adapter cleared in %llu ms", GetTickCount64() - t0);

	t->has_peers = false;
	t->stop_taken = false;
	t->kill_at = 0;
	t->refused = 0;
	t->nrdp = 0;
	t->rdp_at = GetTickCount64() + RDP_EVERY_MS;
	helper_init(&t->helper, &t->net, notice, t);
	launch_resume(&t->uvpn);
	if (!output_start(&t->out, t->uvpn.out, &t->ctl->log))
		control_say(t->ctl, "cannot read uvpn's output: %s",
			    win_error(GetLastError(), why, sizeof(why)));
	t->uvpn.out = NULL; /* closed there */
	read_next(t);
}

/* Why uvpn, which exited with @code, ended by itself: a problem it named;
 * else, if it ended before it had a peer to report, what it said last */
static void why_it_ended(struct tunnel *t, DWORD code, char *why, size_t len)
{
	char said[sizeof(t->out.last)], reason[REFUSAL_LEN] = "";

	snprintf(said, sizeof(said), "%s\n%s", t->out.last[0], t->out.last[1]);
	if (t->out.problem[0])
		uvpn_refusal(t->out.problem, reason);
	else if (code && !t->has_peers && t->out.said_something)
		uvpn_refusal(said, reason);
	if (reason[0])
		snprintf(why, len, "%s (uvpn stopped). See Show log.", reason);
	else
		snprintf(why, len, "uvpn stopped unexpectedly (exit code %lu). See Show log.",
			 code);
}

/* uvpn has exited: undo everything done for it, and only then say so.  A
 * provider starts its next tunnel as soon as it sees this one disconnected */
static void end(struct tunnel *t)
{
	struct control *ctl = t->ctl;
	wchar_t conf[MAX_PATH];
	char why[sizeof(ctl->died_why)];
	DWORD code = 0;

	output_finish(&t->out, OUTPUT_WAIT_MS); /* its last lines first */
	GetExitCodeProcess(t->uvpn.proc, &code);
	control_say(ctl, "uvpn exited with code %lu", code);
	why_it_ended(t, code, why, sizeof(why));

	TerminateJobObject(t->uvpn.job, 1); /* nothing of it is left */
	CloseHandle(t->uvpn.job);
	CloseHandle(t->uvpn.proc);
	if (t->uvpn.chan)
		channel_close(t->uvpn.chan, &t->read);
	memset(&t->uvpn, 0, sizeof(t->uvpn));
	netcfg_end(&t->net);
	if (t->managed) { /* its profile holds its keys */
		data_file(MANAGED_CONF, conf, MAX_PATH);
		DeleteFileW(conf);
	}

	AcquireSRWLockExclusive(&ctl->lock);
	if (!t->stop_taken) {
		ctl->died = ctl->epoch;
		strcpy_s(ctl->died_why, sizeof(ctl->died_why), why);
	}
	svclog_end(&ctl->log);
	peers_clear(&ctl->peers);
	SecureZeroMemory(ctl->answer, sizeof(ctl->answer)); /* one that came too late */
	ctl->dns_block = false;
	ctl->active[0] = 0;
	ctl->managed = false;
	ctl->state = TUNNEL_DISCONNECTED;
	ReleaseSRWLockExclusive(&ctl->lock);
}

/* What the tunnel waits for.  The first that is there wins, so uvpn's
 * requests come last: one that never stops asking holds up nothing.  Last also
 * because the channel is not waited for once it closed */
enum event { EV_REQUEST, EV_EXIT, EV_NETWORK, EV_CHANNEL, EV_TIME };

static enum event wait_event(struct tunnel *t)
{
	const HANDLE h[EV_TIME] = {
		[EV_REQUEST] = t->ctl->wake,
		[EV_EXIT] = t->uvpn.proc,
		[EV_NETWORK] = t->ctl->net_changed,
		[EV_CHANNEL] = t->read.hEvent,
	};
	ULONGLONG now = GetTickCount64(), until = t->rdp_at;
	DWORD w;

	static_assert(EV_CHANNEL == EV_TIME - 1, "the channel is the last handle");

	if (t->kill_at && t->kill_at < until)
		until = t->kill_at;
	w = WaitForMultipleObjects(t->uvpn.chan ? EV_TIME : EV_CHANNEL, h, FALSE,
				   until > now ? (DWORD)(until - now) : 0);
	if (w == WAIT_TIMEOUT)
		return EV_TIME;
	if (w == WAIT_FAILED) { /* cannot be, but then end it, not spin */
		control_say(t->ctl, "failed: the wait for uvpn: error %lu", GetLastError());
		return EV_EXIT;
	}
	return (enum event)(w - WAIT_OBJECT_0);
}

/* The tunnel lasts as long as uvpn's process, not its output (which uvpn may
 * close and run on), nor its channel */
DWORD WINAPI tunnel_run(void *arg)
{
	struct tunnel *t = arg;
	enum event ev;

	begin(t);
	while ((ev = wait_event(t)) != EV_EXIT) {
		if (ev == EV_REQUEST)
			take_requests(t);
		else if (ev == EV_NETWORK)
			netcfg_network_changed(&t->net); /* logs what it moves */
		else if (ev == EV_CHANNEL)
			serve(t);

		/* by the clock on every pass, whatever ended the wait */
		if (t->kill_at && GetTickCount64() >= t->kill_at)
			kill_now(t);
		if (GetTickCount64() >= t->rdp_at)
			look_at_rdp(t);
	}
	end(t);
	return 0;
}
