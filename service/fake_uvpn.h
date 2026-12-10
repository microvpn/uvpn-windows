// SPDX-License-Identifier: MPL-2.0
// uvpn-service --fake-uvpn: a stand-in for uvpn, for testing the service
// without it (fake_uvpn.cpp).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

int fake_uvpn(int argc, wchar_t **argv);
