// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the session, at most one uvpn at a time.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
//
// connect() starts uvpn (launch.c) and two threads that last as long
// as it: one takes its output into the log (output.c), and the watcher
// serves its requests (helper.c), waits for it to exit and then ends the
// session: that is the only place one ends.  Each
// session has an epoch; a thread of an older one finds it changed and does
// nothing.  Everything but the output is done under mu_.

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
				const std::string &sid);
	// May @c see and steer the session (the current one, or the last)?
	bool may_locked(const Caller &c) const;
	// A line of the service's, "uvpn-service: ...", in the tunnel's log
	void say(const std::string &line) { svclog_add(&log_, nullptr, line.c_str()); }
	void log_slow_locked(uint64_t ms);
	void notice_locked(const struct msg &m);
	void update_state_locked();
	void send_locked(const std::string &msg);
	void end_locked();
	// the servers' host routes follow the network
	void network_changed();

	void watcher(HANDLE proc, uint64_t epoch);
	void look_at_rdp();
	void kill_after(DWORD ms);
	void read_next();
	void serve();
	void channel_closed(DWORD e);

	std::mutex mu_;
	bool stopping_ = false;      // stop_waiting()
	State state_ = State::disconnected;
	std::string active_; // the profile
	std::string owner_;  // the SID of the user who connected the last session
	bool managed_ = false; // a provider's tunnel
	// uvpn, while a session lasts.  uvpn_.chan is NULL once it closed
	uvpn_proc uvpn_ = {};
	output out_ = {}; // what it prints; read once the watcher has finished it
	peers peers_ = {};                // and the sign-in one waits for
	ULONGLONG kill_at_ = 0; // when uvpn is killed if it still runs; 0: not
	HANDLE wake_ = CreateEventW(nullptr, FALSE, FALSE, nullptr); // that changed
	HANDLE net_changed_ = CreateEventW(nullptr, FALSE, FALSE, nullptr); // netwatch's
	// the watcher's: the Remote Desktop peers it saw last
	plan_rdp_peer rdp_[PLAN_MAX_RDP];
	int nrdp_ = 0;
	// and uvpn's requests: the one being read, and what handles them
	OVERLAPPED read_ = {0, 0, {}, CreateEventW(nullptr, TRUE, FALSE, nullptr)};
	std::vector<char> request_ = std::vector<char>(CHANNEL_MAX);
	std::unique_ptr<helper> helper_{new helper}; // large
	unsigned refused_ = 0; // of them, this session
	uint64_t connected_at_ = 0; // GetTickCount64() when it got connected
	svclog log_; // has a lock of its own
	// starts from the clock, so a restarted service never repeats an
	// epoch a client saw: the log view starts over on a new one
	static uint64_t first_epoch()
	{
		FILETIME ft;
		GetSystemTimeAsFileTime(&ft);
		return (uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
	}
	uint64_t died_ = 0; // Tunnel::died
	std::string died_why_;
	uint64_t epoch_ = first_epoch();
	// used with mu_ held, as is all of netcfg
	netcfg net_;
	netwatch watch_;
};
