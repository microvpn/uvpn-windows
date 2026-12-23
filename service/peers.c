/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: what uvpn reports of its peers (peers.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "peers.h"

/* @key's value; "" if it is missing */
static const char *field(const struct msg *m, const char *key)
{
	const char *v = msg_get(m, key);

	return v ? v : "";
}

#define copy(to, from) snprintf(to, sizeof(to), "%s", from)

/* printf to allocated memory; NULL if out of it */
static char *format(const char *fmt, ...)
{
	va_list ap;
	char *s;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(NULL, 0, fmt, ap);
	va_end(ap);
	s = malloc((size_t)n + 1);
	if (!s)
		return NULL;
	va_start(ap, fmt);
	vsnprintf(s, (size_t)n + 1, fmt, ap);
	va_end(ap);
	return s;
}

/* " key=value" for each of @keys (space-separated) that @m has, allocated */
static char *fields(const struct msg *m, const char *keys)
{
	char key[32];
	char *s = format(""), *longer;
	int n;

	for (; s && sscanf(keys, " %31s%n", key, &n) == 1; keys += n) {
		if (!*field(m, key))
			continue;
		longer = format("%s %s=%s", s, key, field(m, key));
		free(s);
		s = longer;
	}
	return s;
}

/* ------------------------------------------------------------------ */
/* the peers */

static struct peer *find(struct peers *p, const char *name)
{
	for (int i = 0; i < p->n; i++)
		if (!strcmp(p->list[i].name, name))
			return &p->list[i];
	return NULL;
}

static void free_texts(struct peer *x)
{
	free(x->where);
	free(x->net);
	x->where = x->net = NULL;
}

static void remove_peer(struct peers *p, struct peer *x)
{
	free_texts(x);
	p->n--;
	memmove(x, x + 1, (size_t)(&p->list[p->n] - x) * sizeof(*x));
	memset(&p->list[p->n], 0, sizeof(*x));
}

/* A new one, last; NULL if there is no room */
static struct peer *add_peer(struct peers *p, const char *name, char *log)
{
	struct peer *x;

	if (p->n == PEERS_MAX) {
		if (!p->full)
			snprintf(log, PEERS_LOG,
				 "uvpn-service: more than %d peers, not showing the rest", PEERS_MAX);
		p->full = true;
		return NULL;
	}
	x = &p->list[p->n++];
	copy(x->name, name);
	return x;
}

static void log_state(const struct peer *x, const char *retry, char *log)
{
	size_t at = 0;

	msg_put(log, PEERS_LOG, &at, "uvpn-service: peer %s: %s", x->name, x->state);
	if (x->remote[0])
		msg_put(log, PEERS_LOG, &at, x->proto[0] ? " (%s/%s)" : " (%s)", x->remote, x->proto);
	if (x->retry_at && atoi(retry))
		msg_put(log, PEERS_LOG, &at, ", retrying in %d s", atoi(retry));
	else if (x->retry_at)
		msg_put(log, PEERS_LOG, &at, ", retrying now");
}

static void notice_peer(struct peers *p, const struct msg *m, uint64_t now, char *log)
{
	const char *name = field(m, "peer"), *state = field(m, "state");
	const char *retry = field(m, "retry");
	struct peer *x = find(p, name);
	bool up = !strcmp(state, "up"), changed;
	char *settings;

	if (!strcmp(state, "removed")) {
		if (x) {
			remove_peer(p, x);
			snprintf(log, PEERS_LOG, "uvpn-service: peer %s removed", name);
		}
		return;
	}
	if (!x)
		x = add_peer(p, name, log);
	if (!x)
		return;

	changed = strcmp(x->state, state) || strcmp(x->remote, field(m, "remote"));
	copy(x->kind, field(m, "kind"));
	copy(x->state, state);
	copy(x->remote, field(m, "remote"));
	copy(x->proto, field(m, "proto"));
	free_texts(x);
	x->where = fields(m, "remote proto addr vpn4 vpn6");
	/* one flag for either family's redirect; domains only with dns */
	settings = fields(m, *field(m, "dns") ? "dns domains routes" : "routes");
	x->net = format("%s%s",
			!strcmp(field(m, "redirect4"), "1") || !strcmp(field(m, "redirect6"), "1")
				? " redirect=1"
				: "",
			settings ? settings : "");
	free(settings);

	/* retry=0 means it is due now */
	x->retry_at = !strcmp(state, "down") && *retry ? now + strtoul(retry, NULL, 10) * 1000ULL : 0;
	if (!up) {
		x->up_at = x->stats_at = 0;
		x->rx[0] = x->tx[0] = 0;
	} else if (!x->up_at) {
		x->up_at = now;
	}
	if (changed)
		log_state(x, retry, log);
}

static void notice_stats(struct peers *p, const struct msg *m, uint64_t now)
{
	struct peer *x = find(p, field(m, "peer"));

	if (!x)
		return;
	copy(x->rx, field(m, "rx-bytes"));
	copy(x->tx, field(m, "tx-bytes"));
	x->stats_at = now;
}

bool peers_any_up(const struct peers *p)
{
	for (int i = 0; i < p->n; i++)
		if (!strcmp(p->list[i].state, "up"))
			return true;
	return false;
}

char *peers_status(const struct peers *p, int i, uint64_t now)
{
	const struct peer *x = &p->list[i];
	char times[160] = "";
	size_t at = 0;

	if (x->retry_at) /* rounded up */
		msg_put(times, sizeof(times), &at, " retry=%llu",
			x->retry_at > now ? (x->retry_at - now + 999) / 1000 : 0);
	if (x->up_at) {
		msg_put(times, sizeof(times), &at, " rx=%s tx=%s", x->rx[0] ? x->rx : "0",
			x->tx[0] ? x->tx : "0");
		if (x->stats_at)
			msg_put(times, sizeof(times), &at, " stats-age=%llu", now - x->stats_at);
		msg_put(times, sizeof(times), &at, " uptime=%llu", (now - x->up_at) / 1000);
	}
	return format("%s kind=%s state=%s%s%s%s", x->name, x->kind, x->state,
		      x->where ? x->where : "", times, x->up_at && x->net ? x->net : "");
}

/* ------------------------------------------------------------------ */
/* the sign-in */

static void notice_signin(struct peers *p, const struct msg *m, uint64_t now, char *log)
{
	struct signin *s = &p->signin;
	unsigned long secs = strtoul(field(m, "timeout"), NULL, 10);

	copy(s->name, field(m, "name"));
	copy(s->peer, field(m, "peer"));
	copy(s->url, field(m, "url"));
	copy(s->challenge, s->url[0] ? "" : field(m, "challenge"));
	s->echo = !strcmp(field(m, "echo"), "1");
	s->until = now + (secs ? secs : 300) * 1000ULL;
	s->seq++;
	snprintf(log, PEERS_LOG, "uvpn-service: %s needs authentication: %s", s->name,
		 s->url[0] ? s->url : "a challenge");
}

/* The peer that waits for the user got through, or gave up */
static bool settles_signin(const struct peers *p, const struct msg *m)
{
	const char *state = field(m, "state");
	const char *who = p->signin.peer[0] ? p->signin.peer : p->signin.name;

	return strcmp(state, "connecting") && strcmp(state, "waiting") &&
	       !strcmp(field(m, "peer"), who);
}

bool peers_signin_pending(const struct peers *p, uint64_t now)
{
	return (p->signin.url[0] || p->signin.challenge[0]) && now < p->signin.until;
}

void peers_signin_done(struct peers *p)
{
	p->signin.url[0] = p->signin.challenge[0] = 0;
}

/* ------------------------------------------------------------------ */

void peers_notice(struct peers *p, const struct msg *m, uint64_t now, char log[PEERS_LOG])
{
	const char *op = field(m, "op");

	log[0] = 0;
	if (!strcmp(op, "notice-peer")) {
		if (settles_signin(p, m))
			peers_signin_done(p);
		notice_peer(p, m, now, log);
	} else if (!strcmp(op, "notice-stats")) {
		notice_stats(p, m, now);
	} else if (!strcmp(op, "notice-auth-pending")) {
		notice_signin(p, m, now, log);
	}
}

void peers_clear(struct peers *p)
{
	for (int i = 0; i < p->n; i++)
		free_texts(&p->list[i]);
	memset(p->list, 0, sizeof(p->list));
	p->n = 0;
	p->full = false;
	peers_signin_done(p); /* its seq goes on: the GUI shows each one once */
}
