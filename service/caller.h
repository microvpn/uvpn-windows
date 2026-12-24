/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: who is asking, on the GUI's pipe
 *
 * Any interactive user may connect a profile.  Adding and removing profiles is
 * for managers: administrators and Network Configuration Operators
 * (S-1-5-32-556, the same SID on every Windows), counted with the user's full
 * token, so that the GUI need not run elevated.  A tunnel belongs to the user
 * who connected it: only they and managers see its log and sign-in, answer its
 * challenge or disconnect it.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_CALLER_H
#define UVPN_CALLER_H

#include <stdbool.h>
#include <windows.h>

#include "svclog.h"

#ifdef __cplusplus
extern "C" {
#endif

struct caller {
	char sid[SVCLOG_SID]; /* "": unknown, owns nothing */
	bool manager;
};

/* The client of @pipe, from its token; it must have sent something first */
void caller_identify(HANDLE pipe, struct caller *c);

#define NOT_MANAGER "this needs an administrator or a member of Network Configuration Operators"

#ifdef __cplusplus
}
#endif

#endif /* UVPN_CALLER_H */
