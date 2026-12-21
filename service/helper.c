/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the helper end of uvpn's channel (helper.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <winsock2.h>
#include <windows.h>

#include <stdio.h>
#include <string.h>

#include "helper.h"

/* a peer's settings in notice-peer, for the status: its DNS servers and
 * domains across its DNS records (8 of 8 each), its routes */
#define MAX_LIST   64
#define MAX_ROUTES 256

static bool hello(struct helper *h, struct msg_fail *f, char *out, size_t len);
static bool net_set(struct helper *h, struct msg_fail *f, char *out, size_t len);
static bool notice_auth_pending(const struct msg *m, struct msg_fail *f);
static bool notice_stats(const struct msg *m, struct msg_fail *f);
static bool notice_peer(const struct msg *m, struct msg_fail *f);

void helper_init(struct helper *h, struct netcfg *net, helper_notice_fn notice, void *ctx)
{
	memset(h, 0, sizeof(*h));
	h->net = net;
	h->notice = notice;
	h->notice_ctx = ctx;
}

/* @op as one of ours, for the log; "request" if it is none */
static const char *op_name(const char *op)
{
	static const char *const ops[] = {"hello", "net-set", "notice-auth-pending",
					  "notice-stats", "notice-peer"};

	for (size_t i = 0; i < sizeof(ops) / sizeof(ops[0]); i++)
		if (!strcmp(op, ops[i]))
			return ops[i];
	return "request";
}

const char *helper_handle(struct helper *h, const char *req, size_t len, char *reply,
			  size_t reply_len)
{
	const struct msg *m = &h->req;
	struct msg_fail *f = &h->fail;
	char extra[512] = "", id[40]; /* extra: an answer's own fields */
	const char *op, *bad = msg_parse(&h->req, req, len);
	size_t at = 0;
	long n;

	memset(f, 0, sizeof(*f));
	op = msg_get(m, "op") ? msg_get(m, "op") : "";
	h->op = op_name(op);
	snprintf(id, sizeof(id), "%s", msg_get(m, "id") ? msg_get(m, "id") : "");

	if (bad)
		msg_refuse(f, "EINVAL", "%s", bad);
	else if (!msg_int(id, 0, 999999, &n))
		msg_refuse(f, "EINVAL", "bad id '%.32s'", id);
	else if (!h->net->active)
		msg_refuse(f, "EIO", "no session");
	else if (!h->hello && strcmp(op, "hello"))
		msg_refuse(f, "EINVAL", "hello first");
	else if (!strcmp(op, "hello"))
		hello(h, f, extra, sizeof(extra));
	else if (!strcmp(op, "net-set"))
		net_set(h, f, extra, sizeof(extra));
	else if (!strcmp(op, "notice-auth-pending"))
		notice_auth_pending(m, f);
	else if (!strcmp(op, "notice-stats"))
		notice_stats(m, f);
	else if (!strcmp(op, "notice-peer"))
		notice_peer(m, f);
	else
		msg_refuse(f, "EINVAL", "unknown op '%.32s'", op);

	/* passed on once checked */
	if (!f->err && !strncmp(op, "notice-", 7))
		h->notice(h->notice_ctx, m);

	msg_clean(id);
	msg_clean(f->text);
	msg_put(reply, reply_len, &at, "id=%s\n", id);
	if (!f->err) {
		msg_put(reply, reply_len, &at, "status=ok\n%s", extra);
		return NULL;
	}
	msg_put(reply, reply_len, &at, "status=error\nerrno=%s\nmessage=%s\n", f->err, f->text);
	return f->text;
}

void helper_clear(struct helper *h)
{
	static const struct uvpn_netset none;
	char err[512];

	/* what a failed remove left, netcfg_end() removes */
	netcfg_apply(h->net, &none, err, sizeof(err));
}

/* uvpn and the helper ship together: the version must be exactly ours */
static bool hello(struct helper *h, struct msg_fail *f, char *out, size_t len)
{
	char ifname[256];
	unsigned long ifindex, mtu;
	size_t at = 0;
	long v;

	if (!msg_keys(&h->req, f, "version") ||
	    !msg_num(&h->req, f, "version", 1, 999999, &v, true))
		return false;
	if (v != HELPER_VERSION)
		return msg_refuse(f, "EINVAL", "protocol version %ld, the helper speaks %d", v,
				  HELPER_VERSION);
	h->hello = true;
	netcfg_ifinfo(h->net, ifname, sizeof(ifname), &ifindex, &mtu);
	msg_clean(ifname);
	msg_put(out, len, &at, "version=%d\nifname=%s\nifindex=%lu\nmtu=%lu\n", HELPER_VERSION,
		ifname, ifindex, mtu);
	return true;
}

/* The complete settings uvpn wants in force, one record a line: checked
 * as a whole, then made so.  A failed add stops it: what went in stays,
 * nothing is removed, so the tunnel has too much rather than too little,
 * and uvpn ends the session whose settings failed and sends the set again */
static bool net_set(struct helper *h, struct msg_fail *f, char *out, size_t len)
{
	const struct msg *m = &h->req;
	char err[512] = "";
	size_t at = 0;
	int n;

	if (m->body)
		return msg_refuse(f, "EINVAL", "unexpected body");
	netset_init(&h->want);
	for (int i = 0; i < m->nfields; i++) {
		if (!strcmp(m->key[i], "op") || !strcmp(m->key[i], "id"))
			continue;
		if (netset_parse(&h->want, m->key[i], m->value[i]) < 0)
			return msg_refuse(f, "EINVAL", "bad %.32s '%.64s'", m->key[i], m->value[i]);
	}
	if (netset_check(&h->want, err, sizeof(err)) < 0)
		return msg_refuse(f, "EINVAL", "%s", err);
	n = netcfg_apply(h->net, &h->want, err, sizeof(err));
	if (n < 0)
		return msg_refuse(f, "EIO", "%s (applied in part)", err);
	msg_put(out, len, &at, "changed=%d\n", n);
	return true;
}

/* uvpn asks the user to sign in: a URL to open or a challenge */
static bool notice_auth_pending(const struct msg *m, struct msg_fail *f)
{
	long v;

	return msg_keys(m, f, "name url challenge echo timeout peer") &&
	       msg_label(m, f, "name", 128, true) && msg_label(m, f, "peer", 128, false) &&
	       msg_label(m, f, "url", 2048, false) && msg_text(m, f, "challenge", 512) &&
	       msg_word(m, f, "echo", "0 1", false) &&
	       msg_num(m, f, "timeout", 0, 999999, &v, false);
}

/* A peer's counters: there is no total */
static bool notice_stats(const struct msg *m, struct msg_fail *f)
{
	return msg_keys(m, f, "rx-bytes tx-bytes rx-packets tx-packets peer") &&
	       msg_label(m, f, "peer", 128, true) && msg_counter(m, f, "rx-bytes") &&
	       msg_counter(m, f, "tx-bytes") && msg_counter(m, f, "rx-packets") &&
	       msg_counter(m, f, "tx-packets");
}

/* A peer's state, and what uvpn applies for it, shown in the status: the
 * helper acts only on net-set */
static bool notice_peer(const struct msg *m, struct msg_fail *f)
{
	long v;

	return msg_keys(m, f, "peer kind state remote proto addr vpn4 vpn6 retry redirect4 "
			      "redirect6 dns domains routes") &&
	       msg_label(m, f, "peer", 128, true) && msg_word(m, f, "kind", "server mesh", true) &&
	       msg_word(m, f, "state", "connecting up down waiting removed", true) &&
	       msg_word(m, f, "proto", "udp tcp", false) && msg_label(m, f, "remote", 300, false) &&
	       msg_addr(m, f, "addr", 0) && msg_addr(m, f, "vpn4", AF_INET) &&
	       msg_addr(m, f, "vpn6", AF_INET6) && msg_num(m, f, "retry", 0, 86400, &v, false) &&
	       msg_num(m, f, "redirect4", 0, 1, &v, false) &&
	       msg_num(m, f, "redirect6", 0, 1, &v, false) &&
	       msg_list(m, f, "dns", MAX_LIST, msg_is_addr) &&
	       msg_list(m, f, "domains", MAX_LIST, msg_is_domain) &&
	       msg_list(m, f, "routes", MAX_ROUTES, msg_is_prefix);
}
