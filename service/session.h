// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the session, at most one uvpn at a time.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
//
// connect() starts uvpn (launch.cpp) and three threads that last as long
// as it: the reader takes its output into the log, the channel thread
// serves its requests (helper.cpp), and the watcher waits for it to exit
// and then ends the session: that is the only place one ends.  Each
// session has an epoch; a thread of an older one finds it changed and does
// nothing.  Everything is done under mu_.

#pragma once

#include <windows.h>

#include <condition_variable>
#include <deque>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include "caller.h"
#include "launch.h"
#include "msg.h"
#include "netcfg.h"
#include "netwatch.h"
#include "proto.h"


class Session {
public:
	// How long uvpn has to stop before it is killed
	static constexpr DWORD STOP_WAIT_MS = 15000;

	Session()
	{
		netcfg_init(&net_, [](void *self, const char *line) {
			static_cast<Session *>(self)->append_locked(line);
		}, this);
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

	// The state of one peer of the profile, in the profile's order
	struct Peer {
		std::string name, kind, state, remote, proto, addr, vpn4, vpn6;
		// what uvpn applies for it (notice-peer): for the status
		std::string redirect, dns, domains, routes;
		std::string rx = "0", tx = "0";
		uint64_t retry_at = 0;
		uint64_t up_at = 0; // GetTickCount64() when it came up
		uint64_t stats_at = 0; // GetTickCount64() when rx and tx came, 0: never
	};

	// disconnect(), and disconnect_managed() with @managed_sid
	proto::Msg stop(const Caller &c, const std::string *managed_sid, Tunnel *stopped);
	// Start uvpn on the profile at @path, named @label, for @sid
	proto::Msg start_locked(const std::string &label, const std::wstring &path,
				const std::string &sid);
	// May @c see and steer the session (the current one, or the last)?
	bool may_locked(const Caller &c) const;
	uint64_t first_seq() const { return log_.empty() ? next_seq_ : log_.front().seq; }
	void append_locked(const std::string &line, const std::string &sid = {});
	void log_slow_locked(uint64_t ms);
	bool auth_pending_locked();
	void auth_clear_locked();
	void notice_locked(const struct msg &m);
	Peer *find_peer_locked(const std::string &name);
	void peer_extras_locked(const Peer &p, std::string &v, uint64_t now) const;
	void peer_locked(const struct msg &m);
	void update_state_locked();
	bool any_up_locked() const;
	void send_locked(const std::string &msg);
	void end_locked();
	// NetWatch: the servers' host routes follow the network
	void network_changed();

	void channel(HANDLE chan, uint64_t epoch);
	void reader(HANDLE rd, uint64_t epoch);
	void watcher(HANDLE proc, uint64_t epoch);

	std::mutex mu_;
	std::condition_variable cv_; // a line was added, or a new session began
	bool stopping_ = false;      // stop_waiting()
	State state_ = State::disconnected;
	std::string active_; // the profile
	std::string owner_;  // the SID of the user who connected the last session
	bool managed_ = false; // a provider's tunnel
	// uvpn, while a session lasts.  uvpn_.chan is the channel thread's to
	// close: it is cleared here when that thread is done with it.
	Uvpn uvpn_;
	uint64_t out_done_ = 0; // the epoch whose output the reader has taken in full
	ULONGLONG started_ = 0;           // when uvpn was let run
	bool first_line_ = false;         // and it has said something since
	std::vector<Peer> peers_;         // every peer of the profile
	bool peers_full_ = false;
	uint64_t connected_at_ = 0; // GetTickCount64() when it got connected
	// the last authentication uvpn asked for: a URL to open or a challenge
	std::string auth_name_, auth_peer_, auth_url_, auth_challenge_;
	bool auth_echo_ = false;
	uint64_t auth_seq_ = 0, auth_until_ = 0;
	// A line, and whose: none for the tunnel's (the tunnel's owner sees
	// them), a SID for its provider's (only that user sees them)
	struct Line {
		uint64_t seq;
		std::string text, sid;
	};
	std::deque<Line> log_;
	uint64_t ended_seq_ = 0; // the first line after the last tunnel ended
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
	// uvpn's last line that says something failed, for why it ended
	std::string last_problem_;
	std::string last_lines_; // uvpn's last two lines: why it ended by itself
	uint64_t next_seq_ = 1, epoch_ = first_epoch();
	std::ofstream file_;
	uint64_t file_bytes_ = 0; // written to file_ since it was last started
	unsigned refused_ = 0;    // uvpn's requests refused this session
	// used with mu_ held, as is all of netcfg
	netcfg net_;
	NetWatch watch_{[this] { network_changed(); }};
};
