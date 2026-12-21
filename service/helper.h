/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the helper end of uvpn's channel (docs/PRIVSEP.md in uvpn)
 *
 * uvpn runs without privileges and asks over the channel for what needs
 * them: net-set, the complete network settings it wants in force.  It also
 * sends notices (notice-*) for the connection state and the GUI, which the
 * helper checks and passes on but does not act on.  uvpn is assumed to be
 * compromised: every request is checked, a net-set with uvpn's
 * netset_check(), then netcfg_apply() makes it so (netcfg.h).
 *
 * A message is "key=value" lines (msg.h); a request carries op= and id=,
 * the reply id= and status=ok, or status=error with errno= and message=.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_HELPER_H
#define UVPN_HELPER_H

#include <stdbool.h>
#include <stddef.h>

#include "msg.h"
#include "netcfg.h"
#include "netset.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HELPER_VERSION 3

/* A notice that passed the checks: read its fields with msg_get(), so
 * what is read is what was checked */
typedef void (*helper_notice_fn)(void *ctx, const struct msg *m);

struct helper {
	struct netcfg *net;
	helper_notice_fn notice;
	void *notice_ctx;
	bool hello;

	struct msg req;		 /* the request being handled */
	const char *op;		 /* its op, one of ours, or "request" */
	struct msg_fail fail;	 /* why it was refused */
	struct uvpn_netset want; /* a net-set's, while it is checked */
};

void helper_init(struct helper *h, struct netcfg *net, helper_notice_fn notice, void *ctx);

/* One request, @req: the reply into @reply, NUL-terminated.  NULL if it
 * was carried out, else why it was refused (h->op names what was) */
const char *helper_handle(struct helper *h, const char *req, size_t len, char *reply,
			  size_t reply_len);

/* The channel closed: nothing of the set stays in force */
void helper_clear(struct helper *h);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_HELPER_H */
