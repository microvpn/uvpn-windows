// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the helper end of uvpn's channel (docs/PRIVSEP.md in uvpn).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
//
// uvpn runs without privileges and asks over the channel for what needs
// them: net-set, the complete network settings it wants in force.  Helper
// checks each request (uvpn is assumed to be compromised) and carries it
// out with NetConfig, through uvpn's netset_check() and netset_apply().  It never acts on anything but the
// session's adapter, its routes and its DNS rules.

#pragma once

#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "netops.h"
#include "proto.h"

struct uvpn_netset;

class Helper {
public:
	// A notice from uvpn (op=notice-*), for the connection state and the
	// GUI.  The helper does not act on them.
	using Notice = std::function<void(const proto::Msg &)>;

	Helper(NetOps &net, Notice notice);
	~Helper();

	// One request: the reply to send back.
	proto::Msg handle(const proto::Msg &req);

	// The channel closed: nothing of the set stays in force
	void clear();
	// What the last net-set or clear() changed, one item a change: "+route
	// 10.0.0.0/8", "-address ...", with its time when it was slow
	const std::vector<std::string> &steps() const { return steps_; }

private:
	int net_set(const proto::Msg &req);
	int apply(const uvpn_netset &want);

	NetOps &net_;
	Notice notice_;
	bool hello_ = false;
	std::unique_ptr<uvpn_netset> in_force_; // what net-set put in force
	std::vector<std::string> steps_;    // what the last apply changed
};
