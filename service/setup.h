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

#ifdef __cplusplus
extern "C" {
#endif

#define SETUP_REG_KEY L"SOFTWARE\\uvpn" /* in HKLM */
#define SERVICE_NAME  L"uvpn"

/* --install and --uninstall: 0, or an exit code, with what went wrong printed
 * to stderr */
int setup_install(void);
int setup_uninstall(void);

/* The path of our adapter's ovpn-dco device interface, which libdco opens
 * (exclusively: one handle at a time).  False if there is none. */
bool setup_adapter_device_path(wchar_t *path, size_t len);

/* The NetCfgInstanceId ({GUID}) of the adapter --install created, which uvpn
 * takes as --dev; false if there is none */
bool setup_adapter_guid(wchar_t *guid, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_SETUP_H */
