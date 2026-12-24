// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the session, at most one uvpn at a time.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
//
// connect() starts uvpn (launch.c) and two threads that last as long
// as it: one takes its output into the log (output.c), and the watcher
// serves its requests (helper.c), waits for it to exit and then ends the
// session: that is the only place one ends.  The
// other threads only leave it requests (disconnect(), cr_response()).

#pragma once

#include <windows.h>

#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "caller.h"
#include "channel.h"
#include "helper.h"
#include "launch.h"
#include "msg.h"
#include "netcfg.h"
#include "netwatch.h"
#include "output.h"
#include "peers.h"
#include "proto.h"
#include "svclog.h"

class Session {
public:
	// How long uvpn has to stop before it is killed
	static constexpr DWORD STOP_WAIT_MS = 15000;

	Session()
	{
		netcfg_init(&net_, [](void *self, const char *line) {
			static_cast<Session *>(self)->say(line);
		}, this);
		svclog_init(&log_, epoch_);
		netwatch_init(&watch_, [](void *self) {
			SetEvent(static_cast<Session *>(self)->net_changed_);
		}, this, NETWATCH_SETTLE_MS, NETWATCH_SETTLE_MAX_MS);
	}

	// Service start: undo what a crashed run left
	void init();

	// The GUI's requests (common/proto.h)
	proto::Msg status(const Caller &c);
	// Lines from @since on; with @wait_ms, wait that long for one to come.
	// Someone else's session's lines are left out: the reply then has no
	// body, and next skips them.
	proto::Msg log(uint64_t since, DWORD wait_ms, const Caller &c);
	// A line of the provider's (provider.cpp), for its user @sid: in the
	// log as "provider: ...", and carried over into the next tunnel's
	void provider_line(const std::string &line, const std::string &sid);
	proto::Msg connect(const std::string &name, const Caller &c);
	// A provider's managed tunnel (provider.cpp): the profile @text, run
	// for the user @sid.  Checked as an imported profile is
	proto::Msg connect_managed(const std::string &text, const std::string &sid);
	// A tunnel, as providers see it
	struct Tunnel {
		std::string state; // disconnected, connecting, connected, disconnecting
		bool managed = false;
		std::string owner; // the SID that connected it
		uint64_t epoch = 0; // which start: a new one is a new tunnel
		// the last tunnel that ended by itself (uvpn exited, not asked
		// to): its epoch and why
		uint64_t died = 0;
		std::string died_why;
	};
	// The tunnel now
	Tunnel tunnel();
	// Ask uvpn to stop; it is killed if it does not stop in time.
	// @stopped, if given, gets the tunnel it stopped (state "" for none),
	// decided under the session's lock
	proto::Msg disconnect(const Caller &c, Tunnel *stopped = nullptr);
	// The same, but only if the tunnel is @sid's managed one.  True if it was
	bool disconnect_managed(const std::string &sid);
	// The user's answer to the challenge uvpn passed on
	proto::Msg cr_response(const std::string &text, const Caller &c);

	bool is_active(const std::string &name);

	// Service stop: no more waiting for log lines; then shutdown() ends
	// the session and waits for uvpn to be gone
	void stop_waiting();
	void shutdown();

private:
	enum class State { disconnected, connecting, connected, disconnecting };
	static const char *name(State s);

	// disconnect(), and disconnect_managed() with @managed_sid
	proto::Msg stop(const Caller &c, const std::string *managed_sid, Tunnel *stopped);
	// Start uvpn on the profile at @path, named @label, for @sid
	proto::Msg start_locked(const std::string &label, const std::wstring &path,
				const std::string &sid, bool managed);
	// May @c see and steer the session (the current one, or the last)?
	bool may_locked(const Caller &c) const;
	// A line of the service's, "uvpn-service: ...", in the tunnel's log
	void say(const std::string &line) { svclog_add(&log_, nullptr, line.c_str()); }
	void notice(const struct msg &m);
	void update_state_locked();

	// the watcher, and what only it calls
	void watcher();
	void begin();
	void end();
	std::string why_it_ended(DWORD code);
	void take_requests();
	void send(const std::string &msg);
	void net_set_done(ULONGLONG t0);
	// the servers' host routes follow the network
	void network_changed();
	void look_at_rdp();
	void kill_by(ULONGLONG at);
	void read_next();
	void serve();
	void channel_closed(DWORD e);

	svclog log_; // has a lock of its own
	netwatch watch_;
	HANDLE net_changed_ = CreateEventW(nullptr, FALSE, FALSE, nullptr); // it sets this
	HANDLE wake_ = CreateEventW(nullptr, FALSE, FALSE, nullptr); // a request is there

	// Shared: under mu_, which nobody holds while the network is changed or
	// uvpn is sent something
	std::mutex mu_;
	bool stopping_ = false; // stop_waiting()
	State state_ = State::disconnected;
	std::string active_;   // the profile
	std::string owner_;    // the SID of the user who connected the last session
	bool managed_ = false; // a provider's tunnel
	uint64_t epoch_ = first_epoch();
	peers peers_ = {};          // and the sign-in one waits for
	bool dns_block_ = false;    // other DNS is blocked
	uint64_t connected_at_ = 0; // GetTickCount64() when it got connected
	uint64_t died_ = 0;         // Tunnel::died
	std::string died_why_;
	// requests, for the watcher: to stop uvpn, asking it to or at once, and
	// the answer to a sign-in's challenge
	enum class Stop { no, ask, kill } stop_ = Stop::no;
	ULONGLONG stop_asked_ = 0;
	bool answered_ = false;
	std::string answer_;
	HANDLE watcher_ = nullptr; // the last tunnel's

	// The watcher's alone, while a tunnel lasts
	uvpn_proc uvpn_ = {};   // its chan is NULL once that closed
	output out_ = {};       // what uvpn prints
	netcfg net_;            // what is set up for it
	bool stop_taken_ = false; // it was asked to stop: it did not die by itself
	std::wstring adapter_;  // on this one
	ULONGLONG kill_at_ = 0; // when it is killed if it still runs; 0: not
	OVERLAPPED read_ = {0, 0, {}, CreateEventW(nullptr, TRUE, FALSE, nullptr)};
	std::vector<char> request_ = std::vector<char>(CHANNEL_MAX); // being read
	std::unique_ptr<helper> helper_{new helper}; // handles it; large
	unsigned refused_ = 0;                       // requests, of this tunnel
	plan_rdp_peer rdp_[PLAN_MAX_RDP];            // the Remote Desktop peers, last seen
	int nrdp_ = 0;

	// starts from the clock, so a restarted service never repeats an
	// epoch a client saw: the log view starts over on a new one
	static uint64_t first_epoch()
	{
		FILETIME ft;
		GetSystemTimeAsFileTime(&ft);
		return (uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
	}
};
