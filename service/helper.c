/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the helper end of uvpn's channel (helper.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "helper.h"

/* a peer's settings in notice-peer, for the status: its DNS servers and
 * domains across its DNS records (8 of 8 each), its routes */
#define MAX_LIST   64
#define MAX_ROUTES 256

/* Why a request is refused: an errno name from the spec's set, and a
 * message for the log */
struct fail {
	const char *err;
	char msg[600];
};

static bool hello(struct helper *h, struct fail *f, char *out, size_t len);
static bool net_set(struct helper *h, struct fail *f, char *out, size_t len);
static bool notice_auth_pending(struct helper *h, struct fail *f);
static bool notice_stats(struct helper *h, struct fail *f);
static bool notice_peer(struct helper *h, struct fail *f);
static bool refuse(struct fail *f, const char *err, const char *fmt, ...);
static const char *parse(struct helper *h, const char *msg, size_t len);
static const char *get(const struct helper *h, const char *key);
static bool parse_int(const char *s, long lo, long hi, long *v);
static void put(char *buf, size_t len, size_t *at, const char *fmt, ...);
static void one_line(char *s);

/* ---------------------------------------------------------------------
 * A request
 */

void helper_init(struct helper *h, struct netcfg *net, helper_notice_fn notice, void *ctx)
{
	memset(h, 0, sizeof(*h));
	h->net = net;
	h->notice = notice;
	h->notice_ctx = ctx;
}

void helper_handle(struct helper *h, const char *req, size_t len, char *reply, size_t reply_len)
{
	struct fail f = {0};
	char extra[512] = "", id[40]; /* extra: an answer's own fields */
	const char *op, *bad = parse(h, req, len);
	size_t at = 0;
	long n;

	op = get(h, "op") ? get(h, "op") : "";
	snprintf(id, sizeof(id), "%s", get(h, "id") ? get(h, "id") : "");

	if (bad)
		refuse(&f, "EINVAL", "%s", bad);
	else if (!parse_int(id, 0, 999999, &n))
		refuse(&f, "EINVAL", "bad id '%.32s'", id);
	else if (!h->net->active)
		refuse(&f, "EIO", "no session");
	else if (!h->hello && strcmp(op, "hello"))
		refuse(&f, "EINVAL", "hello first");
	else if (!strcmp(op, "hello"))
		hello(h, &f, extra, sizeof(extra));
	else if (!strcmp(op, "net-set"))
		net_set(h, &f, extra, sizeof(extra));
	else if (!strcmp(op, "notice-auth-pending"))
		notice_auth_pending(h, &f);
	else if (!strcmp(op, "notice-stats"))
		notice_stats(h, &f);
	else if (!strcmp(op, "notice-peer"))
		notice_peer(h, &f);
	else
		refuse(&f, "EINVAL", "unknown op '%.32s'", op);

	/* passed on as uvpn sent it, once checked */
	if (!f.err && !strncmp(op, "notice-", 7))
		h->notice(h->notice_ctx, req, len);

	one_line(id);
	one_line(f.msg);
	put(reply, reply_len, &at, "id=%s\n", id);
	if (f.err)
		put(reply, reply_len, &at, "status=error\nerrno=%s\nmessage=%s\n", f.err, f.msg);
	else
		put(reply, reply_len, &at, "status=ok\n%s", extra);
}

void helper_clear(struct helper *h)
{
	static const struct uvpn_netset none;
	char err[512];

	/* what a failed remove left, netcfg_end() removes */
	netcfg_apply(h->net, &none, err, sizeof(err));
}

/* ---------------------------------------------------------------------
 * The operations
 */

static bool check_keys(const struct helper *h, struct fail *f, const char *keys);
static bool check_label(const struct helper *h, struct fail *f, const char *key, size_t max,
			bool required);
static bool check_num(const struct helper *h, struct fail *f, const char *key, long lo, long hi,
		      long *v);
static bool check_addr(const struct helper *h, struct fail *f, const char *key, int fam);
static bool check_list(const struct helper *h, struct fail *f, const char *key, int max,
		       bool (*valid)(const char *item));
static bool valid_counter(const char *s);
static bool valid_addr(const char *s);
static bool valid_domain(const char *s);
static bool valid_prefix(const char *s);
static bool word_in(const char *word, const char *words);

/* uvpn and the helper ship together: the version must be exactly ours */
static bool hello(struct helper *h, struct fail *f, char *out, size_t len)
{
	char ifname[256];
	unsigned long ifindex, mtu;
	size_t at = 0;
	long v;

	if (!check_keys(h, f, "version") || !check_num(h, f, "version", 1, 999999, &v))
		return false;
	if (v != HELPER_VERSION)
		return refuse(f, "EINVAL", "protocol version %ld, the helper speaks %d", v,
			      HELPER_VERSION);
	h->hello = true;
	netcfg_ifinfo(h->net, ifname, sizeof(ifname), &ifindex, &mtu);
	one_line(ifname);
	put(out, len, &at, "version=%d\nifname=%s\nifindex=%lu\nmtu=%lu\n", HELPER_VERSION, ifname,
	    ifindex, mtu);
	return true;
}

/* The complete settings uvpn wants in force, one record a line: checked
 * as a whole, then made so.  A failed add stops it: what went in stays,
 * nothing is removed, so the tunnel has too much rather than too little,
 * and uvpn ends the session whose settings failed and sends the set again */
static bool net_set(struct helper *h, struct fail *f, char *out, size_t len)
{
	char err[512] = "";
	size_t at = 0;
	int n;

	if (h->body)
		return refuse(f, "EINVAL", "unexpected body");
	netset_init(&h->want);
	for (int i = 0; i < h->nfields; i++) {
		if (!strcmp(h->key[i], "op") || !strcmp(h->key[i], "id"))
			continue;
		if (netset_parse(&h->want, h->key[i], h->value[i]) < 0)
			return refuse(f, "EINVAL", "bad %.32s '%.64s'", h->key[i], h->value[i]);
	}
	if (netset_check(&h->want, err, sizeof(err)) < 0)
		return refuse(f, "EINVAL", "%s", err);
	n = netcfg_apply(h->net, &h->want, err, sizeof(err));
	if (n < 0)
		return refuse(f, "EIO", "%s (applied in part, nothing removed)", err);
	put(out, len, &at, "changed=%d\n", n);
	return true;
}

static bool notice_auth_pending(struct helper *h, struct fail *f)
{
	return check_keys(h, f, "name url challenge echo timeout peer") &&
	       check_label(h, f, "name", 128, true) && check_label(h, f, "peer", 128, false);
}

/* A peer's counters: there is no total */
static bool notice_stats(struct helper *h, struct fail *f)
{
	static const char *const counters[] = {"rx-bytes", "tx-bytes", "rx-packets",
					       "tx-packets"};

	if (!check_keys(h, f, "rx-bytes tx-bytes rx-packets tx-packets peer") ||
	    !check_label(h, f, "peer", 128, true))
		return false;
	for (int i = 0; i < 4; i++)
		if (get(h, counters[i]) && !valid_counter(get(h, counters[i])))
			return refuse(f, "EINVAL", "bad %s", counters[i]);
	return true;
}

/* A peer's state, and what uvpn applies for it, shown in the status: the
 * helper acts only on net-set */
static bool notice_peer(struct helper *h, struct fail *f)
{
	const char *kind = get(h, "kind"), *state = get(h, "state"), *proto = get(h, "proto");
	long v;

	if (!check_keys(h, f, "peer kind state remote proto addr vpn4 vpn6 retry redirect4 "
			      "redirect6 dns domains routes") ||
	    !check_label(h, f, "peer", 128, true))
		return false;
	if (!kind || !word_in(kind, "server mesh"))
		return refuse(f, "EINVAL", "bad kind");
	if (!state || !word_in(state, "connecting up down waiting removed"))
		return refuse(f, "EINVAL", "bad state");
	if (proto && strcmp(proto, "udp") && strcmp(proto, "tcp"))
		return refuse(f, "EINVAL", "bad proto");
	return check_label(h, f, "remote", 300, false) && check_addr(h, f, "addr", 0) &&
	       check_addr(h, f, "vpn4", AF_INET) && check_addr(h, f, "vpn6", AF_INET6) &&
	       (!get(h, "retry") || check_num(h, f, "retry", 0, 86400, &v)) &&
	       (!get(h, "redirect4") || check_num(h, f, "redirect4", 0, 1, &v)) &&
	       (!get(h, "redirect6") || check_num(h, f, "redirect6", 0, 1, &v)) &&
	       check_list(h, f, "dns", MAX_LIST, valid_addr) &&
	       check_list(h, f, "domains", MAX_LIST, valid_domain) &&
	       check_list(h, f, "routes", MAX_ROUTES, valid_prefix);
}

/* ---------------------------------------------------------------------
 * Checks: each false with the reason in @f
 */

static bool refuse(struct fail *f, const char *err, const char *fmt, ...)
{
	va_list ap;

	f->err = err;
	va_start(ap, fmt);
	vsnprintf(f->msg, sizeof(f->msg), fmt, ap);
	va_end(ap);
	return false;
}

/* Only op, id and @keys (space-separated), each once, and no body */
static bool check_keys(const struct helper *h, struct fail *f, const char *keys)
{
	for (int i = 0; i < h->nfields; i++) {
		const char *k = h->key[i];

		if (!word_in(k, "op id") && !word_in(k, keys))
			return refuse(f, "EINVAL", "unknown key '%.32s'", k);
		for (int j = 0; j < i; j++)
			if (!strcmp(h->key[j], k))
				return refuse(f, "EINVAL", "key '%.32s' given twice", k);
	}
	if (h->body)
		return refuse(f, "EINVAL", "unexpected body");
	return true;
}

/* uvpn's label for a server or a peer, or a remote as the profile has it:
 * printable, no spaces */
static bool check_label(const struct helper *h, struct fail *f, const char *key, size_t max,
			bool required)
{
	const char *s = get(h, key);
	size_t n = s ? strlen(s) : 0;

	if (!s)
		return required ? refuse(f, "EINVAL", "missing '%s'", key) : true;
	for (size_t i = 0; i < n; i++)
		if ((unsigned char)s[i] <= ' ' || (unsigned char)s[i] >= 0x7f)
			n = 0;
	return n && n <= max ? true : refuse(f, "EINVAL", "bad %s", key);
}

static bool check_num(const struct helper *h, struct fail *f, const char *key, long lo, long hi,
		      long *v)
{
	const char *s = get(h, key);

	if (!s)
		return refuse(f, "EINVAL", "missing '%s'", key);
	return parse_int(s, lo, hi, v) ? true : refuse(f, "EINVAL", "bad %s '%.32s'", key, s);
}

static bool parse_addr(const char *s, SOCKADDR_INET *a)
{
	memset(a, 0, sizeof(*a));
	if (strchr(s, '%')) /* no scope ids */
		return false;
	if (InetPtonA(AF_INET, s, &a->Ipv4.sin_addr) == 1)
		a->si_family = AF_INET;
	else if (InetPtonA(AF_INET6, s, &a->Ipv6.sin6_addr) == 1)
		a->si_family = AF_INET6;
	return a->si_family != 0;
}

/* @key's address, if it has one, of family @fam (0: either) */
static bool check_addr(const struct helper *h, struct fail *f, const char *key, int fam)
{
	const char *s = get(h, key);
	SOCKADDR_INET a;

	if (!s || (parse_addr(s, &a) && (!fam || a.si_family == fam)))
		return true;
	return refuse(f, "EINVAL", "bad %s '%.64s'", key, s);
}

/* @key's "a,b,c", if it has one: at most @max items, none empty, each
 * @valid */
static bool check_list(const struct helper *h, struct fail *f, const char *key, int max,
		       bool (*valid)(const char *item))
{
	const char *s = get(h, key), *p;
	int n = 0;

	if (!s)
		return true;
	for (p = s;; p++) {
		const char *end = strchr(p, ',');
		size_t len = end ? (size_t)(end - p) : strlen(p);
		char item[300];

		if (!len || len >= sizeof(item) || ++n > max)
			return refuse(f, "EINVAL", "bad list '%.64s'", s);
		memcpy(item, p, len);
		item[len] = '\0';
		if (!valid(item))
			return refuse(f, "EINVAL", "bad %s '%.64s'", key, item);
		if (!end)
			return true;
		p = end;
	}
}

static bool valid_counter(const char *s)
{
	size_t n = strlen(s);

	return n && n <= 20 && strspn(s, "0123456789") == n;
}

static bool valid_addr(const char *s)
{
	SOCKADDR_INET a;

	return parse_addr(s, &a);
}

/* A domain for an NRPT rule */
static bool valid_domain(const char *s)
{
	size_t n = strlen(s);

	if (!n || n > 253 || !strcmp(s, "."))
		return false;
	for (size_t i = 0; i < n; i++)
		if (!isalnum((unsigned char)s[i]) && !strchr(".-_", s[i]))
			return false;
	return true;
}

/* "address/prefix" */
static bool valid_prefix(const char *s)
{
	const char *slash = strchr(s, '/');
	char addr[INET6_ADDRSTRLEN];
	SOCKADDR_INET a;
	long prefix;

	if (!slash || (size_t)(slash - s) >= sizeof(addr))
		return false;
	memcpy(addr, s, slash - s);
	addr[slash - s] = '\0';
	return parse_addr(addr, &a) &&
	       parse_int(slash + 1, 0, a.si_family == AF_INET6 ? 128 : 32, &prefix);
}

/* ---------------------------------------------------------------------
 * The message
 */

/* @msg's "key=value" lines into h->key/value; a line without '=' is a key
 * with an empty value, an empty line starts a body.  NULL, or why it is
 * refused: all of it is checked, as a notice is passed on whole */
static const char *parse(struct helper *h, const char *msg, size_t len)
{
	char *p = h->buf;

	h->nfields = 0;
	h->body = false;
	if (len > HELPER_MAX_MSG)
		return "message too large";
	if (memchr(msg, '\0', len))
		return "NUL in message";
	memcpy(h->buf, msg, len);
	h->buf[len] = '\0';
	while (*p) {
		char *nl = strchr(p, '\n'), *eq;

		if (nl)
			*nl = '\0';
		if (*p && p[strlen(p) - 1] == '\r')
			p[strlen(p) - 1] = '\0';
		if (!*p) {
			h->body = nl && nl[1];
			break;
		}
		if (h->nfields == HELPER_MAX_FIELDS)
			return "too many fields";
		eq = strchr(p, '=');
		if (eq)
			*eq = '\0';
		h->key[h->nfields] = p;
		h->value[h->nfields++] = eq ? eq + 1 : "";
		if (!nl)
			break;
		p = nl + 1;
	}
	return NULL;
}

/* @key's first value, NULL if none */
static const char *get(const struct helper *h, const char *key)
{
	for (int i = 0; i < h->nfields; i++)
		if (!strcmp(h->key[i], key))
			return h->value[i];
	return NULL;
}

/* Is @word one of the space-separated @words? */
static bool word_in(const char *word, const char *words)
{
	size_t n = strlen(word);
	const char *p = words;

	while (*p) {
		size_t len = strcspn(p, " ");

		if (len == n && !strncmp(p, word, n))
			return true;
		p += len;
		if (*p)
			p++;
	}
	return false;
}

static bool parse_int(const char *s, long lo, long hi, long *v)
{
	size_t n = strlen(s);

	if (!n || n > 6 || strspn(s, "0123456789") != n)
		return false;
	*v = strtol(s, NULL, 10);
	return *v >= lo && *v <= hi;
}

/* printf to @buf at *@at */
static void put(char *buf, size_t len, size_t *at, const char *fmt, ...)
{
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf + *at, len - *at, fmt, ap);
	va_end(ap);
	if (n > 0)
		*at = *at + n < len ? *at + n : len - 1;
}

/* A value for a reply: no CR or LF, so it cannot carry a line of its own */
static void one_line(char *s)
{
	for (; *s; s++)
		if (*s == '\r' || *s == '\n')
			*s = ' ';
}
