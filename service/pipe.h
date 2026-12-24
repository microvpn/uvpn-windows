// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the GUI's pipe, \\.\pipe\uvpn (common/proto.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <windows.h>

struct control;
struct provider;

// Serve clients, one thread each, until @quit is set.  False if the pipe
// is someone else's (made before the service's first instance): the GUI
// must not be served by it, nor the service run on without one.
bool serve(HANDLE quit, struct control *control, struct provider *provider);
