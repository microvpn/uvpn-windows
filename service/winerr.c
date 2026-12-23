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
	char msg[256] = "";
	DWORD k = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL,
				 e, 0, msg, sizeof(msg), NULL);

	while (k && strchr("\r\n .", msg[k - 1]))
		msg[--k] = '\0';
	snprintf(buf, len, "%s (%lu)", msg, (unsigned long)e);
	return buf;
}
