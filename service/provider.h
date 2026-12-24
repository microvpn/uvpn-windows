// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the provider, the per-user program of managed mode.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
//
// An administrator registers a provider's program in HKLM\SOFTWARE\uvpn,
// value Provider (only administrators can write there).  The service runs
// it for one user: the one at the console, or one signed in over Remote
// Desktop (seat.h says which).  When that changes (a switch of user, a
// sign-out), that one's tunnel is stopped, its provider told to stop, and
// the new user's starts, with their token on their desktop
// (docs/PROVIDER.md).  It talks to the service alone, over
// a channel it inherits (--helper HANDLE).  What it may ask, what the
// user's presses do, the account and the GUI's fields are phost's
// (uvpn's phost/phost.h); this is the rest: the process, the channel, the
// user's session, and the tunnel through the control.  The GUI of
// its user sees it in the status and steers it with the commands of
// GUI-CONTRACT.md; any other user's GUI sees that it is someone else's.
//
// Threads: the watcher follows the users' sessions, restarts a provider that
// exited and tells it of the tunnel; a reader per start of the provider
// serves its requests, one at a time; the worker starts the tunnel.
//
// Starts: tunnel-up puts its profile in the provider's one slot, next,
// over any older one not started yet, and wakes the worker.  The worker
// takes it, stops the provider's own tunnel if one is up (until uvpn can
// reload, a replace is a stop, then a start), and starts the new one.
// While it does, the watcher tells the provider nothing; a start that
// fails is told as ev=tunnel state=down with error=.  A cancel (the
// user's Disconnect, Sign out or Remove this device, tunnel-down, the user
// losing the provider to another, the service stopping) empties the slot, tells the
// worker to give up, and stops the tunnel: all under mu_, so it comes
// before a start, or after and stops it.
//
// Locking: mu_, then a provider's write, then the control's lock: never
// the other way.  The control never calls in.  Nothing is sent to the
// provider with mu_ held: what a press or a failed start has for it goes in
// its events, which the watcher sends.
#pragma once

#include <windows.h>

#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "caller.h"
#include "disk.h"
#include "phost.h"
#include "proto.h"
#include "control.h"

class Providers {
public:
	explicit Providers(struct control *ctl) : control_(ctl) { disk_init(&disk_, disk_read_wmi); }

	// Service start: the provider for the user seat.h picks, and the watcher
	void start();
	// SERVICE_CONTROL_SESSIONCHANGE: a sign-in, sign-out, connect or
	// disconnect may change whose provider runs
	void session_change();
	// Service stop: the tunnel stopped, the provider told, then gone
	void shutdown();

	// The GUI (pipe.cpp)
	// The status's managed fields for @c
	void status(const Caller &c, proto::Msg &m);
	// Is @c the provider's user?  Then the GUI's connect without a name is
	// managed mode's, and the commands below are @c's
	bool has(const Caller &c);
	// The GUI's press for @c: sign-in, cancel, sign-out, remove-device,
	// connect (phost's ph_press)
	proto::Msg press(const std::string &action, const Caller &c);
	// The GUI's disconnect, for every caller: the tunnel's, and for the
	// provider's user also a start not made yet; the provider is told
	// when its tunnel was the one stopped
	proto::Msg disconnect(const Caller &c);

private:
	struct Provider {
		// mu_ guards all of it but chan, chan_launch and deaf (write)
		DWORD session = 0;
		std::string sid;
		HANDLE proc = nullptr, job = nullptr;
		unsigned launch = 0;   // its starts: a reader is of one
		bool stopping = false; // no longer current: its user left, or the service stops
		struct ph_host host;   // what it said, and the account
		std::optional<std::string> next; // a profile to start, the newest
		bool starting = false; // the worker is on it
		bool give_up = false;  // a cancel: the worker stops where it is
		uint64_t started_at = 0, restart_at = 0, backoff = 0;
		std::vector<std::string> events; // for it, in order: the watcher sends them
		std::mutex write;     // guards chan, chan_launch; one message at a time
		HANDLE chan = nullptr; // this start's channel, the reader's to close
		unsigned chan_launch = 0; // whose: a launch number
		bool deaf = false; // under write: a send timed out, it is sent nothing more
		Provider();
	};
	using P = std::shared_ptr<Provider>;

	void follow_users();
	unsigned unread_ = 0; // follow_users()'s alone: ticks the sessions were unread
	void launch_locked(const P &p);
	void stop(const P &p);
	void reader(P p, HANDLE chan, unsigned launch);
	// a request, under mu_: the reply's text
	std::string handle_locked(const P &p, const std::string &msg, const char *profile_error);
	// no start, and the provider's managed tunnel stopped
	void cancel_locked(const P &p);
	// op=disk-encryption: the disks were read
	void answer_disk();
	// is @p the current provider, and @launch its start?
	bool live_locked(const P &p, unsigned launch) const;
	void watch();
	void work();
	// to the provider's channel; with @launch, only if it is that start's;
	// nothing if it is gone or deaf
	void send(const P &p, const std::string &text, unsigned launch = 0);
	// A line of @p's flow, in the log for its user (control_provider_line())
	void note(const P &p, const std::string &line);
	// @event for the watcher to send, and the watcher sending them
	void tell_locked(const P &p, std::string event);
	void send_events(const P &p);
	// the old start's pending read ends: its reader goes
	void end_reader(const P &p);
	struct ph_tunnel tunnel_locked(const P &p);
	bool mine_locked(const Caller &c) const;

	struct control *control_;
	std::mutex mu_;
	std::condition_variable work_; // a profile in a slot, or quitting
	P current_; // the user's of the session seat.h picks, or none
	bool quitting_ = false;
	HANDLE quit_ = nullptr, change_ = nullptr, wake_ = nullptr;
	std::thread watcher_, worker_;
	std::wstring program_; // as registered when the service started
	// the watcher's own
	std::string last_tunnel_;
	uint64_t self_epoch_ = 0; // the epoch of the provider's tunnel, while it was up
	struct disk disk_;
	P disk_for_; // whose read is under way, and its number for phost
	uint32_t disk_read_ = 0;
};
