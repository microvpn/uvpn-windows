/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: install and uninstall (driver, adapter, service)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_SETUP_H
#define UVPN_SETUP_H

#include <stdbool.h>
#include <stddef.h>

#define SETUP_REG_KEY L"SOFTWARE\\uvpn" /* in HKLM */

#ifdef __cplusplus
extern "C" {
#endif

/* The path of our adapter's ovpn-dco device interface, which libdco opens
 * (exclusively: one handle at a time).  False if there is none. */
bool setup_adapter_device_path(wchar_t *path, size_t len);

/* setup::adapter_guid(); false if there is none */
bool setup_adapter_guid(wchar_t *guid, size_t len);

#ifdef __cplusplus
}

#include <string>

namespace setup {

constexpr wchar_t SERVICE_NAME[] = L"uvpn";
constexpr wchar_t REG_KEY[] = SETUP_REG_KEY;

// --install / --uninstall: 0 on success, else an exit code, with what went
// wrong printed to stderr.
int install();
int uninstall();

// The NetCfgInstanceId ({GUID}) of the adapter --install created, which
// uvpn takes as --dev; empty if there is none.
std::wstring adapter_guid();

// setup_adapter_device_path(); empty if there is none
std::wstring adapter_device_path();

} // namespace setup
#endif

#endif /* UVPN_SETUP_H */
