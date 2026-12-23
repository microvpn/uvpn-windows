/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the channel to a program it starts (uvpn, a provider): a
 * message-mode pipe, whose other end the program inherits
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_CHANNEL_H
#define UVPN_CHANNEL_H

#include <windows.h>

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CHANNEL_MAX (64 * 1024) /* a message on uvpn's channel */

/* A channel, open to SYSTEM only, both ends ours and overlapped, the
 * client's inheritable.  False with the reason in @err. */
bool channel_make(HANDLE *server, HANDLE *client, char *err, size_t errlen);

/* Read or write a message, waiting at most @ms for it (then failing with
 * ERROR_TIMEOUT).  False with the last error set. */
bool channel_read(HANDLE chan, void *buf, DWORD len, DWORD *n, DWORD ms);
bool channel_write(HANDLE chan, const void *buf, DWORD len, DWORD ms);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_CHANNEL_H */
