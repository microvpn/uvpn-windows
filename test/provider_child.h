/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service tests: the stand-in for a provider (provider_child.c)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef PROVIDER_CHILD_H
#define PROVIDER_CHILD_H

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

int provider_child(HANDLE channel, const char *how);

#ifdef __cplusplus
}
#endif

#endif /* PROVIDER_CHILD_H */
