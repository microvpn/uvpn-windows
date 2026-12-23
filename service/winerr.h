/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: a Win32 error as text
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_WINERR_H
#define UVPN_WINERR_H

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/* "What Windows says of it (number)", in UTF-8, into @buf, which it returns */
const char *win_error(DWORD e, char *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_WINERR_H */
