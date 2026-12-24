/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: whose a token is
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_TOKEN_H
#define UVPN_TOKEN_H

#include <stdbool.h>
#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The user of @tok, as a SID's text in @sid (SVCLOG_SID is enough); false,
 * and "", if it cannot be read */
bool token_sid(HANDLE tok, char *sid, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_TOKEN_H */
