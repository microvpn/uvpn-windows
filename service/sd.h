/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: a security descriptor from its text (SDDL)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_SD_H
#define UVPN_SD_H

#include <stdbool.h>
#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/* @sa for CreateFile() and friends, from @sddl; its lpSecurityDescriptor is
 * for LocalFree().  False with GetLastError() if it cannot be made: then @sa
 * must not be used, it would be the default security, not a refusal. */
bool sd_make(const wchar_t *sddl, SECURITY_ATTRIBUTES *sa);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_SD_H */
