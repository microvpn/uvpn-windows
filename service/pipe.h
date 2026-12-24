/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the GUI's pipe, \\.\pipe\uvpn (common/proto.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_PIPE_H
#define UVPN_PIPE_H

#include <stdbool.h>
#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

struct control;
struct provider;

/* Serve clients, one thread each, until @quit is set.  False if the pipe is
 * someone else's (made before the service's first instance): the GUI must not
 * be served by it, nor the service run on without one. */
bool serve(HANDLE quit, struct control *control, struct provider *provider);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_PIPE_H */
