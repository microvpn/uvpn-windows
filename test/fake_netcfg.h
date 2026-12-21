/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service tests: what fake_netcfg.c was asked
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_FAKE_NETCFG_H
#define UVPN_FAKE_NETCFG_H

#include "netcfg.h"

#ifdef __cplusplus
extern "C" {
#endif

extern int fake_applied;
extern char fake_set[16384];
extern const char *fake_fail;

#ifdef __cplusplus
}
#endif

#endif /* UVPN_FAKE_NETCFG_H */
