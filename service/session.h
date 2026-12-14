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
#include "netcfg.h"
#include "netwatch.h"
#include "proto.h"

class Session {
public:
	// How long uvpn has to stop before it is killed
	static constexpr DWORD STOP_WAIT_MS = 15000;

	// Service start: undo what a crashed run left
	void init();

	// The GUI's requests (common/proto.h)
	proto::Msg status(const Caller &c);
	// Lines from @since on; with @wait_ms, wait that long for one to come.
	// Someone else's session's lines are left out: the reply then has no
	// body, and next skips them.
	proto::Msg log(uint64_t since, DWORD wait_ms, const Caller &c);
	proto::Msg connect(const std::string &name, const Caller &c);
	// Ask uvpn to stop; it is killed if it does not stop in time
	proto::Msg disconnect(const Caller &c);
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
		std::string rx = "0", tx = "0";
		uint64_t retry_at = 0;
		uint64_t up_at = 0; // GetTickCount64() when it came up
		uint64_t stats_at = 0; // GetTickCount64() when rx and tx came, 0: never
	};

	// May @c see and steer the session (the current one, or the last)?
	bool may_locked(const Caller &c) const;
	uint64_t first_seq() const { return log_.empty() ? next_seq_ : log_.front().first; }
	void append_locked(const std::string &line);
	bool auth_pending_locked();
	void auth_clear_locked();
	void notice_locked(const proto::Msg &m);
	Peer *find_peer_locked(const std::string &name);
	void peer_extras_locked(const Peer &p, std::string &v, uint64_t now) const;
	void peer_locked(const proto::Msg &m);
	void update_state_locked();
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
	// uvpn, while a session lasts.  uvpn_.chan is the channel thread's to
	// close: it is cleared here when that thread is done with it.
	Uvpn uvpn_;
	uint64_t out_done_ = 0; // the epoch whose output the reader has taken in full
	std::set<std::string> connected_; // servers uvpn reports up
	ULONGLONG started_ = 0;           // when uvpn was let run
	bool first_line_ = false;         // and it has said something since
	std::vector<Peer> peers_;         // every peer of the profile
	bool peers_full_ = false;
	// the servers up, by name (as in dns-set): the peer each is a remote
	// of, and its address (notice-connected)
	struct Server {
		std::string peer, remote;
	};
	std::map<std::string, Server> servers_;
	uint64_t connected_at_ = 0; // GetTickCount64() when it got connected
	// the last authentication uvpn asked for: a URL to open or a challenge
	std::string auth_name_, auth_peer_, auth_url_, auth_challenge_;
	bool auth_echo_ = false;
	uint64_t auth_seq_ = 0, auth_until_ = 0;
	std::deque<std::pair<uint64_t, std::string>> log_;
	// starts from the clock, so a restarted service never repeats an
	// epoch a client saw: the log view starts over on a new one
	static uint64_t first_epoch()
	{
		FILETIME ft;
		GetSystemTimeAsFileTime(&ft);
		return (uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
	}
	uint64_t next_seq_ = 1, epoch_ = first_epoch();
	std::ofstream file_;
	uint64_t file_bytes_ = 0; // written to file_ since it was last started
	unsigned refused_ = 0;    // uvpn's requests refused this session
	// called with mu_ held, as are all of net_'s methods
	NetConfig net_{[this](const std::string &l) { append_locked(l); }};
	NetWatch watch_{[this] { network_changed(); }};
};
