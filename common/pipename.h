/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-windows: the service's pipe, for C and C++ (its protocol: proto.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_PIPENAME_H
#define UVPN_PIPENAME_H

#ifndef UVPN_PIPE_NAME /* the tests have one of their own */
#define UVPN_PIPE_NAME L"\\\\.\\pipe\\uvpn"
#endif
#define UVPN_PIPE_VERSION 1
#define UVPN_PIPE_MSG	  (512 * 1024) /* the largest message */

#endif /* UVPN_PIPENAME_H */
