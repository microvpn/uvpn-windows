/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service tests: netcfg.h's functions that the helper calls, linked
 * in place of netcfg.c.  netcfg_apply() keeps the set it was given, as
 * net-set's wire form, and fails when told to.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <stdio.h>
#include <string.h>

#include "fake_netcfg.h"

int fake_applied;	 /* netcfg_apply() calls */
char fake_set[16384];	 /* the last set, netset_format()'s */
const char *fake_fail;	 /* non-NULL: netcfg_apply() fails with this */

int netcfg_apply(struct netcfg *n, const struct uvpn_netset *want, char *err, size_t errlen)
{
	(void)n;
	fake_applied++;
	if (netset_format(want, fake_set, sizeof(fake_set)) < 0)
		strcpy(fake_set, "(too large)");
	if (fake_fail) {
		snprintf(err, errlen, "%s", fake_fail);
		return -1;
	}
	return want->naddr + want->nroute + want->nredirect + want->nbypass + want->ndns +
	       want->dns_block;
}

void netcfg_ifinfo(const struct netcfg *n, char *name, size_t name_len, unsigned long *index,
		   unsigned long *mtu)
{
	(void)n;
	snprintf(name, name_len, "uvpn");
	*index = 7;
	*mtu = 1420;
}
