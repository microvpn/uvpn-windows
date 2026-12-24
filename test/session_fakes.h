// SPDX-License-Identifier: MPL-2.0
// uvpn-service tests: what the session did to the fake network
// (session_fakes.cpp).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <winsock2.h>
#include <windows.h>

#include <atomic>

extern std::atomic<int> fake_begun, fake_ended; // netcfg_begin(), netcfg_end() calls
extern std::atomic<bool> fake_applying;         // a net-set is being applied
extern std::atomic<DWORD> fake_apply_ms;        // how long one takes
extern std::atomic<int> fake_net_changes;       // netcfg_network_changed() calls
extern std::atomic<int> fake_rdp;               // Remote Desktop peers there are
extern std::atomic<int> fake_rdp_sets;          // netcfg_set_rdp() calls
extern std::atomic<DWORD> fake_end_ms;          // how long netcfg_end() takes
