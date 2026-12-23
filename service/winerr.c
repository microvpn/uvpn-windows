/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: a Win32 error as text (winerr.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "winerr.h"

#include <stdio.h>
#include <string.h>

const char *win_error(DWORD e, char *buf, size_t len)
{
	wchar_t w[256] = L"";
	char msg[3 * 256] = "";
	DWORD k = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL,
				 e, 0, w, 256, NULL);

	w[k] = 0; /* k is 0 if it failed, whatever it left */
	while (k && wcschr(L"\r\n .", w[k - 1]))
		w[--k] = L'\0';
	WideCharToMultiByte(CP_UTF8, 0, w, -1, msg, sizeof(msg), NULL, NULL);
	snprintf(buf, len, "%s (%lu)", msg, (unsigned long)e);
	return buf;
}
