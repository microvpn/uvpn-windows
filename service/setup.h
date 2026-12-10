// SPDX-License-Identifier: MPL-2.0
// uvpn-service: install and uninstall (driver, adapter, service).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <string>

namespace setup {

constexpr wchar_t SERVICE_NAME[] = L"uvpn";
constexpr wchar_t REG_KEY[] = L"SOFTWARE\\uvpn";

// --install / --uninstall: 0 on success, else an exit code, with what went
// wrong printed to stderr.
int install();
int uninstall();

// The NetCfgInstanceId ({GUID}) of the adapter --install created, which
// uvpn takes as --dev; empty if there is none.
std::wstring adapter_guid();

// The path of that adapter's ovpn-dco device interface, which libdco opens
// (exclusively: one handle at a time); empty if there is none.
std::wstring adapter_device_path();

} // namespace setup
