// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the helper end of uvpn's channel (docs/PRIVSEP.md in uvpn).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
//
// uvpn runs without privileges and asks over the channel for what needs
// them: net-set, the complete network settings it wants in force.  Helper
// checks each request (uvpn is assumed to be compromised): a net-set with
// uvpn's netset_check(), then netcfg_apply() makes it so (netcfg.h).  It
// never acts on anything but the session's adapter, its routes and its DNS
// rules.

#pragma once

#include <functional>
#include <string>
#include <vector>

#include "netcfg.h"
#include "proto.h"

class Helper {
public:
	// A notice from uvpn (op=notice-*), for the connection state and the
	// GUI.  The helper does not act on them.
	using Notice = std::function<void(const proto::Msg &)>;

	Helper(netcfg &net, Notice notice) : net_(net), notice_(std::move(notice)) {}

	// One request: the reply to send back.
	proto::Msg handle(const proto::Msg &req);

	// The channel closed: nothing of the set stays in force
	void clear();

private:
	int net_set(const proto::Msg &req);

	netcfg &net_;
	Notice notice_;
	bool hello_ = false;
};
