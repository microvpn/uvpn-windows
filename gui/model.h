// SPDX-License-Identifier: MPL-2.0
// What the GUI shows, from the service's status (common/proto.h): the
// session, its peers, and what follows from polling them: rates, peaks
// and a minute of traffic for the graph.  No windows here: the unit tests
// drive it with made-up statuses and clocks.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <cstdint>
#include <deque>
#include <string>
#include <vector>

#include "proto.h"

namespace model {

struct Rate {
	double rx = 0, tx = 0; // bytes per second
};

struct Peer {
	std::string name; // "profile" for the one at the top of the profile
	std::string kind, state, remote, proto, addr, vpn4, vpn6;
	uint64_t rx = 0, tx = 0; // bytes, while up
	int stats_age = -1;      // ms since uvpn read rx and tx; -1: not said
	int retry = -1;          // seconds to the next attempt, while down
	int uptime = -1;         // seconds, while up
	bool redirect = false;   // its server carries all traffic
	std::vector<std::string> dns, domains; // no domains: for all names
	std::vector<std::string> routes;       // "10.20.0.0/16": routed to it
	Rate rate;
	// rate is measured: two of uvpn's readings of the counters, not one
	// against nothing.  Until then a GUI says it is measuring, not 0
	bool rated = false;
};

// One peer field of the status: "name key=value key=value"
Peer parse_peer(const std::string &line);

// At most this many DNS servers, domains or routes per peer
constexpr size_t MAX_ITEMS = 64;

// What a server said, as the window may show it: no control characters
// (but newlines, with @lines), no bidirectional or zero-width ones, bad
// UTF-8 replaced, at most @max characters ("…" ending one cut short)
std::string clean(const std::string &s, size_t max, bool lines = false);

class Model {
public:
	static constexpr size_t HISTORY = 60; // seconds in the graph

	// A status (or a failed call) at @now_ms, a monotonic clock.  The rates
	// move on once a second has passed since the last sample: polls may
	// come more often, or late (then each missed second gets the average)
	void update(const proto::Msg &st, uint64_t now_ms);

	bool service_up = false;
	std::string error; // why not, then
	std::string state = "disconnected", active;
	int uptime = -1; // seconds connected, while connected
	bool dns_block = false;
	std::vector<std::string> profiles;
	std::vector<Peer> peers;
	std::string auth_seq, auth_name, auth_peer, auth_url, auth_challenge;
	bool auth_echo = false;

	// managed mode (uvpn's docs/GUI-CONTRACT.md, section 1), cleaned; all
	// empty when the service is not reached or has no provider for us
	bool managed = false;       // managed=1: the provider is ours
	bool managed_other = false; // managed=other: another user's
	bool managed_unavailable = false; // managed=unavailable: nobody's, none signed in where it runs
	std::string account, account_user, account_org, account_error, account_text;
	bool enrolled = false;
	std::string tunnel_owner, tunnel_reason, tunnel_text;

	// over the peers up
	uint64_t rx = 0, tx = 0;
	Rate rate;
	// oldest first, one a second; peak: the most of each in it
	std::deque<Rate> history;
	Rate peak;
	bool rated = false; // a peer's rate is measured

	// when the last sample was taken (the clock of update()); 0: none.  The
	// graph scrolls by the time since
	uint64_t sampled_at() const { return sample_at_; }

	int peers_up() const;

private:
	void sample(uint64_t now_ms);

	// each peer's counters when they last changed hands, by peer name:
	// at is when uvpn read them (when we did, if the service does not say)
	struct Seen {
		std::string name;
		uint64_t rx, tx, at;
		bool real = true; // uvpn's reading; false: the 0 it came up from
	};
	std::vector<Seen> seen_;
	uint64_t sample_at_ = 0; // 0: none yet
};

} // namespace model
