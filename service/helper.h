// uvpn-service: the helper end of uvpn's channel (docs/PRIVSEP.md in uvpn).
//
// uvpn runs without privileges and asks over the channel for what needs
// them.  Helper checks each request (uvpn is assumed to be compromised) and
// carries it out with NetConfig.  It never acts on anything but the
// session's adapter, its routes and its DNS rules.

#pragma once

#include <functional>
#include <string>

#include "netcfg.h"
#include "proto.h"

class Helper {
public:
	// A notice from uvpn (op=notice-*), for the connection state and the
	// GUI.  The helper does not act on them.
	using Notice = std::function<void(const proto::Msg &)>;

	Helper(NetConfig &net, Notice notice) : net_(net), notice_(std::move(notice)) {}

	// One request: the reply to send back.
	proto::Msg handle(const proto::Msg &req);

private:
	NetConfig &net_;
	Notice notice_;
	bool hello_ = false;
};
