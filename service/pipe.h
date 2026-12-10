// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the GUI's pipe, \\.\pipe\uvpn (common/proto.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <windows.h>

class Session;

// Serve clients, one thread each, until @quit is set.
void serve(HANDLE quit, Session &session);
