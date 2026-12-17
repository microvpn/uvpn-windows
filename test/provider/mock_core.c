/* SPDX-License-Identifier: MPL-2.0 */
/*
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include "mock_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* An owned, growing buffer that stops at MOCK_MSG_MAX */

struct buf {
	char *p;
	size_t len, cap;
	int failed; /* out of memory or over the limit: the message is not sent */
};

static void buf_add(struct buf *b, const char *s, size_t n)
{
	if (b->failed)
		return;
	if (n > MOCK_MSG_MAX - b->len) {
		b->failed = 1;
		return;
	}
	if (b->len + n > b->cap) {
		size_t cap = b->cap ? b->cap : 256;
		while (cap < b->len + n)
			cap *= 2;
		char *p = realloc(b->p, cap);
		if (!p) {
			b->failed = 1;
			return;
		}
		b->p = p;
		b->cap = cap;
	}
	memcpy(b->p + b->len, s, n);
	b->len += n;
}

/* key=value and a line break; a value's own line breaks are dropped */
static void buf_kv(struct buf *b, const char *key, const char *value)
{
	buf_add(b, key, strlen(key));
	buf_add(b, "=", 1);
	for (const char *v = value; *v; v++)
		if (*v != '\n' && *v != '\r')
			buf_add(b, v, 1);
	buf_add(b, "\n", 1);
}

static void buf_kv_u(struct buf *b, const char *key, unsigned long long v)
{
	char s[24];
	snprintf(s, sizeof(s), "%llu", v);
	buf_kv(b, key, s);
}

/* ------------------------------------------------------------------ */
/* Reading a message: the value of @key among its lines, before any body */

static int get(const char *msg, size_t len, const char *key, char *out, size_t cap)
{
	size_t klen = strlen(key), pos = 0;
	if (!cap)
		return 0;
	out[0] = '\0';
	while (pos < len) {
		const char *nl = memchr(msg + pos, '\n', len - pos);
		size_t end = nl ? (size_t)(nl - msg) : len, line = end - pos;
		if (line && msg[end - 1] == '\r')
			line--;
		if (!line)
			return 0; /* the body starts */
		if (line > klen && !memcmp(msg + pos, key, klen) && msg[pos + klen] == '=') {
			size_t n = line - klen - 1;
			if (n >= cap)
				n = cap - 1;
			memcpy(out, msg + pos + klen + 1, n);
			out[n] = '\0';
			return 1;
		}
		pos = end + 1;
	}
	return 0;
}

/* ------------------------------------------------------------------ */

struct mock_core {
	mock_emit_fn emit;
	void *ctx;
	char *profile;
	size_t profile_len;
	char user[64], organisation[64];
	mock_signin_fn signin;
	int signing; /* a sign-in in the browser under way */
	int signed_in, enrolled, done;
	int up; /* its own tunnel is up or on its way */
	int suspended; /* its controller paused the user: no tunnel meanwhile */
	int resume; /* the tunnel was up when it was paused: back when lifted */
	unsigned long long next_id;
};

static char *dup_n(const char *s, size_t n)
{
	char *p = malloc(n + 1);
	if (p) {
		memcpy(p, s, n);
		p[n] = '\0';
	}
	return p;
}

static void copy(char *dst, size_t cap, const char *src)
{
	snprintf(dst, cap, "%s", src ? src : "");
}

struct mock_core *mock_core_new(const struct mock_config *cfg, mock_emit_fn emit, void *ctx)
{
	if (!cfg || !emit)
		return NULL;
	struct mock_core *c = calloc(1, sizeof(*c));
	if (!c)
		return NULL;
	if (mock_core_set_profile(c, cfg->profile, cfg->profile_len) < 0) {
		free(c);
		return NULL;
	}
	c->emit = emit;
	c->ctx = ctx;
	c->signin = cfg->signin;
	copy(c->user, sizeof(c->user), cfg->user ? cfg->user : "Mock User");
	copy(c->organisation, sizeof(c->organisation),
	     cfg->organisation ? cfg->organisation : "Example");
	return c;
}

void mock_core_free(struct mock_core *c)
{
	if (!c)
		return;
	free(c->profile);
	free(c);
}

/* An operation: op= and id= first, the rest from @b's start */
static struct buf op(struct mock_core *c, const char *name)
{
	struct buf b = {0};
	buf_kv(&b, "op", name);
	buf_kv_u(&b, "id", ++c->next_id);
	return b;
}

static void send(struct mock_core *c, struct buf *b)
{
	if (!b->failed)
		c->emit(c->ctx, b->p, b->len);
	free(b->p);
}

static void account(struct mock_core *c, const char *state, const char *error,
		    const char *message)
{
	struct buf b = op(c, "account-set");
	buf_kv(&b, "state", state);
	buf_kv(&b, "enrolled", c->enrolled ? "1" : "0");
	if (c->signed_in) {
		buf_kv(&b, "user", c->user);
		buf_kv(&b, "organisation", c->organisation);
	}
	if (error)
		buf_kv(&b, "error", error);
	if (message)
		buf_kv(&b, "message", message);
	send(c, &b);
}

void mock_core_log(struct mock_core *c, const char *text)
{
	struct buf b = op(c, "log");
	buf_kv(&b, "text", text);
	send(c, &b);
}

void mock_core_start(struct mock_core *c)
{
	account(c, "signed-out", NULL, NULL); /* where we stand */
}

int mock_core_set_profile(struct mock_core *c, const char *profile, size_t len)
{
	char *p = NULL;
	if (profile && len && !(p = dup_n(profile, len)))
		return -1;
	free(c->profile);
	c->profile = p;
	c->profile_len = p ? len : 0;
	return 0;
}

int mock_core_has_profile(const struct mock_core *c)
{
	return c->profile != NULL;
}

/* The profile: connect, or replace the tunnel */
static void tunnel_up(struct mock_core *c)
{
	if (!c->profile) {
		mock_core_log(c, "no profile to connect with: upload one on the sign-in page");
		return;
	}
	struct buf b = op(c, "tunnel-up");
	buf_add(&b, "\n", 1);
	buf_add(&b, c->profile, c->profile_len);
	send(c, &b);
}

/* Signed in: say so, and connect if it does by itself */
static void signed_in(struct mock_core *c)
{
	c->signed_in = 1;
	c->enrolled = 1;
	account(c, "signed-in", NULL, NULL);
	/* signed in is connected: no press needed.  Signed in already and
	 * up, this replaces the tunnel (a refresh) */
	tunnel_up(c);
	/* what a posture report would carry: the host reads it, and logs it */
	struct buf b = op(c, "disk-encryption");
	send(c, &b);
}

/* Paused by its controller: the tunnel stops, the user stays signed in */
static void suspend(struct mock_core *c)
{
	struct buf b = op(c, "tunnel-down");
	buf_kv(&b, "reason", "suspended");
	buf_kv(&b, "message", "An administrator paused this account.");
	send(c, &b);
}

static void stop_signin(struct mock_core *c)
{
	if (c->signing)
		c->signin(c->ctx, 0);
	c->signing = 0;
}

void mock_core_signed_in(struct mock_core *c, int approved)
{
	if (!c->signing)
		return;
	stop_signin(c);
	if (approved)
		signed_in(c);
	else
		account(c, "signed-out", "denied", "The sign-in was refused in the browser.");
}

static void user(struct mock_core *c, const char *action)
{
	if (!strcmp(action, "sign-in")) {
		if (!c->signin) {
			signed_in(c);
			return;
		}
		/* in the browser: open it, and wait for the outcome */
		stop_signin(c);
		const char *page = c->signin(c->ctx, 1);
		if (!page) {
			account(c, "signed-out", "network", "Could not start the sign-in.");
			return;
		}
		c->signing = 1;
		char msg[200];
		snprintf(msg, sizeof(msg), "Continue in your browser: %s", page);
		account(c, "signing-in", NULL, msg);
	} else if (!strcmp(action, "cancel")) {
		/* only a sign-in under way is cancelled; signed in already
		 * (Sign in again while connected), it stays so */
		if (!c->signing)
			return;
		stop_signin(c);
		if (c->signed_in)
			account(c, "signed-in", NULL, NULL);
		else
			account(c, "signed-out", "cancelled", NULL);
	} else if (!strcmp(action, "sign-out")) {
		stop_signin(c);
		c->signed_in = c->suspended = 0;
		account(c, "signed-out", NULL, NULL);
	} else if (!strcmp(action, "remove-device")) {
		stop_signin(c);
		c->signed_in = c->suspended = 0;
		c->enrolled = 0;
		account(c, "signed-out", NULL, NULL);
	} else if (!strcmp(action, "connect") && c->signed_in) {
		if (c->suspended)
			suspend(c); /* not now: why, again */
		else
			tunnel_up(c);
	}
	/* disconnect: the host stopped the tunnel itself, and holds back a
	 * tunnel-up until the user connects or signs in again */
}

void mock_core_input(struct mock_core *c, const char *msg, size_t len)
{
	char ev[32], v[256];
	if (get(msg, len, "ev", ev, sizeof(ev))) {
		if (!strcmp(ev, "shutdown")) {
			c->done = 1;
		} else if (!strcmp(ev, "user") && get(msg, len, "action", v, sizeof(v))) {
			user(c, v);
		} else if (!strcmp(ev, "tunnel") && get(msg, len, "state", v, sizeof(v))) {
			char owner[16];
			get(msg, len, "owner", owner, sizeof(owner));
			/* A tunnel that went down stays down: the user's
			 * Disconnect or Sign out came as ev=user, and a failure
			 * the GUI shows */
			c->up = strcmp(v, "down") && !strcmp(owner, "self");
		}
		return; /* others: nothing to do */
	}
	/* a reply: nothing to do; a refused tunnel-up the GUI shows, and
	 * disk-encryption's the host logs */
}

void mock_core_poll(struct mock_core *c, const char *answer)
{
	if (!c->signed_in || !answer)
		return; /* nothing to ask signed out; no answer: keep going */
	int suspended = !strcmp(answer, "suspended");
	if (strcmp(answer, "ok") && !(suspended && c->suspended)) {
		char line[96];
		snprintf(line, sizeof(line), "the controller says: %.40s", answer);
		mock_core_log(c, line);
	}
	if (!strcmp(answer, "revoked")) {
		/* signed out: the host stops the tunnel */
		c->up = c->suspended = 0;
		c->signed_in = 0;
		c->enrolled = 0;
		account(c, "signed-out", "revoked",
			"This device was removed by an administrator.");
	} else if (suspended && !c->suspended) {
		c->suspended = 1;
		c->resume = c->up;
		c->up = 0;
		suspend(c);
	} else if (!suspended && c->suspended) {
		mock_core_log(c, "the controller lifted the pause");
		c->suspended = 0;
		if (c->resume)
			tunnel_up(c);
	}
}

int mock_core_polling(const struct mock_core *c)
{
	return c->signed_in;
}

int mock_core_done(const struct mock_core *c)
{
	return c->done;
}
