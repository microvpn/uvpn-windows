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

#define NRPT_NAME_LEN 24 /* "uvpn-" and 16 hex digits, and a NUL */

/* Are the group policy rules in force here, not the local ones?  Asked
 * once for a change and passed to the calls below, so they agree. */
bool nrpt_gpo(void);

/* The name of @d's rule: a hash of it, so a rule there is the one wanted */
void nrpt_name(const struct netset_dns *d, char name[NRPT_NAME_LEN]);

/* The rule for @d, written whole: *@added if it was not there before.
 * NO_ERROR, or a Win32 error (a rule half written is removed). */
DWORD nrpt_add(bool gpo, const struct netset_dns *d, bool *added);

/* Our rules but those for @keep: the names of at most @max removed into
 * @gone, their number */
int nrpt_remove_others(bool gpo, const struct netset_dns *keep, int nkeep,
		       char gone[][NRPT_NAME_LEN], int max);

/* Make the DNS client read the rules again, after a change */
void nrpt_reload(bool gpo);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_NRPT_H */
