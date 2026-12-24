/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the Application event log (eventlog.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "eventlog.h"

#include <stdarg.h>
#include <stdio.h>

void event_log(WORD type, const wchar_t *fmt, ...)
{
	wchar_t line[2000] = L"uvpn-service: ";
	const size_t n = wcslen(line);
	const wchar_t *text = line;
	HANDLE src;
	va_list ap;

	va_start(ap, fmt);
	_vsnwprintf_s(line + n, ARRAYSIZE(line) - n, _TRUNCATE, fmt, ap);
	va_end(ap);
	src = RegisterEventSourceW(NULL, L"uvpn");
	if (!src)
		return;
	ReportEventW(src, type, 0, 0, NULL, 1, 0, &text, NULL);
	DeregisterEventSource(src);
}

void event_log_error(const char *text)
{
	wchar_t w[1900];

	if (MultiByteToWideChar(CP_UTF8, 0, text, -1, w, ARRAYSIZE(w)))
		event_log(EVENTLOG_ERROR_TYPE, L"%ls", w);
}
