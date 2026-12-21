/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: DNS rules in the Name Resolution Policy Table.  A rule per
 * DNS record of net-set (netset.h in uvpn), sending its domains (all names
 * if none) to its servers.  A rule is named for what it says, uvpn-<hash
 * of the record>, so one that is there is the one wanted, and one that is
 * not wanted is ours by its name.
 *
 * Windows keeps local rules, and group policy ones, which replace the
 * local ones whenever the policy key exists: rules go where they are in
 * force.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_NRPT_H
#define UVPN_NRPT_H

#include <windows.h>

#include <stdbool.h>

#include "netset.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Are the group policy rules in force here? */
bool nrpt_gpo(void);

/* The rule for @d, unless it is there: *@added says which.  NO_ERROR, or
 * a Win32 error. */
DWORD nrpt_add(const struct netset_dns *d, bool *added);

/* Our rules but those for @keep: the number removed */
int nrpt_remove_others(const struct netset_dns *keep, int nkeep);

/* Make the DNS client read the rules again, after a change */
void nrpt_reload(void);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_NRPT_H */
