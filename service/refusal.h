/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: why uvpn ended by itself, for the user
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_REFUSAL_H
#define UVPN_REFUSAL_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define REFUSAL_LEN 301 /* the longest reason, and its NUL */

/* What uvpn said last, @out (a profile it refused at start, a key that does
 * not load): its reason in @why, as one line ("line N: ..." when it named the
 * profile's line), printable and short */
void uvpn_refusal(const char *out, char why[REFUSAL_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_REFUSAL_H */
