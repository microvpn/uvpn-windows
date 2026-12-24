// SPDX-License-Identifier: MPL-2.0
// uvpn-service: what a request on the GUI's pipe is answered
// (common/proto.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <string>

#include "control.h"
#include "provider.h"

// The reply to @req, of the user @who
std::string answer(const std::string &req, struct who who, struct control *control,
		   struct provider *provider);
