/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service tests: the stand-in for uvpn (session_child.c)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_SESSION_CHILD_H
#define UVPN_SESSION_CHILD_H

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Behave as @scenario says, on @channel to the service: an exit code */
int session_child(HANDLE channel, const char *scenario);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_SESSION_CHILD_H */
