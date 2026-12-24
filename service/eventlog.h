/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the Application event log, for what cannot go in our own
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_EVENTLOG_H
#define UVPN_EVENTLOG_H

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A line, "uvpn-service: " and @fmt; @type is EVENTLOG_ERROR_TYPE or another
 * of ReportEvent()'s */
void event_log(WORD type, const wchar_t *fmt, ...);

/* An error, @text in UTF-8 */
void event_log_error(const char *text);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_EVENTLOG_H */
