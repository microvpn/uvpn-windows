// SPDX-License-Identifier: MPL-2.0
// uvpn-service: one volume as WMI gives it (disk_wmi.cpp), for its test.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <optional>
#include <string>

#include "disk.h"

// One Win32_EncryptableVolume as WMI gave it, UTF-8; what it left out unset
struct VolumeRow {
	std::string letter, device;
	std::optional<unsigned> type; // VolumeType: 0 the system's, 1 fixed, 2 removable
	std::optional<unsigned> protection, conversion;
	bool locked = false; // GetLockStatus said so
};

// @r as a volume in @v; false for a removable one
bool volume_of(const VolumeRow &r, struct disk_volume *v);
