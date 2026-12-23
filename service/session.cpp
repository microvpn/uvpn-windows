// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the session (session.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "session.h"

#include <algorithm>
#include <chrono>
#include <thread>

#include "channel.h"
#include "helper.h"

#include <memory>
#include "rdp.h"
#include "profiles.h"
#include "setup.h"
#include "util.h"

using proto::Msg;

namespace {

// a provider's profile, in the service's own folder, never among the profiles
std::wstring managed_conf()
{
	return data_dir() + L"\\managed.conf";
}

constexpr size_t MAX_LINE = 4096;            // of uvpn's output; the rest is cut
constexpr unsigned MAX_REFUSALS_LOGGED = 100; // a session's refused requests
constexpr DWORD CHAN_SEND_MS = 2000;

HANDLE dup(HANDLE h)
{
	HANDLE d = nullptr;
	if (h)
		DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &d, 0, FALSE,
				DUPLICATE_SAME_ACCESS);
	return d;
}

} // namespace

const char *Session::name(State s)
{
	switch (s) {
	case State::connecting:
		return "connecting";
	case State::connected:
		return "connected";
	case State::disconnecting:
		return "disconnecting";
	default:
		return "disconnected";
	}
}

void Session::init()
{
	std::lock_guard<std::mutex> l(mu_);
	netcfg_wipe_stale(&net_, setup::adapter_guid().c_str());
	// a provider's profile, its keys, left by a crash
	DeleteFileW(managed_conf().c_str());
	DWORD e = netwatch_start(&watch_, true);
	if (e != NO_ERROR)
		say("uvpn-service: cannot watch the network: " + util::win_error(e) +
			      "; uvpn finds a change only when its server times out");
}

Msg Session::status(const Caller &c)
{
	std::lock_guard<std::mutex> l(mu_);
	Msg m = proto::ok();
	uint64_t now = GetTickCount64();
	m.set("state", name(state_)).set("active", active_);
	if (state_ == State::connected && connected_at_)
		m.set("uptime", std::to_string((now - connected_at_) / 1000));
	if (net_.dns_block)
		m.set("dns-block", "1");
	const signin &a = peers_.signin;
	if (may_locked(c) && peers_signin_pending(&peers_, now)) {
		m.set("auth", std::to_string(a.seq)).set("auth-name", a.name);
		if (a.peer[0])
			m.set("auth-peer", a.peer);
		if (a.url[0])
			m.set("auth-url", a.url);
		else
			m.set("auth-challenge", a.challenge).set("auth-echo", a.echo ? "1" : "0");
	}
	for (auto &p : list_profiles())
		m.set("profile", p);
	for (int i = 0; i < peers_.n; i++) {
		char *v = peers_status(&peers_, i, now);
		if (v)
			m.set("peer", v);
		free(v);
	}
	return m;
}

Msg Session::log(uint64_t since, DWORD wait_ms, const Caller &c)
{
	uint64_t next, epoch;
	char *text = svclog_read(&log_, since, wait_ms, c.sid.c_str(), c.manager, &next, &epoch);
	if (!text)
		return proto::error("out of memory");
	Msg m = proto::ok();
	m.body = text;
	free(text);
	return m.set("next", std::to_string(next)).set("epoch", std::to_string(epoch));
}

Msg Session::connect(const std::string &profile, const Caller &c)
{
	if (c.sid.empty())
		return proto::error("cannot tell who is asking");
	std::lock_guard<std::mutex> l(mu_);
	if (stopping_)
		return proto::error("the service is stopping");
	if (state_ != State::disconnected)
		return proto::error("already connected to '" + active_ + "': disconnect first");
	if (!valid_name(profile) ||
	    GetFileAttributesW(profile_path(profile).c_str()) == INVALID_FILE_ATTRIBUTES)
		return proto::error("no profile '" + profile + "'");
	Msg r = start_locked(profile, profile_path(profile), c.sid);
	if (r.ok())
		managed_ = false;
	return r;
}

Msg Session::connect_managed(const std::string &text, const std::string &sid)
{
	std::lock_guard<std::mutex> l(mu_);
	if (stopping_)
		return proto::error("the service is stopping");
	if (state_ != State::disconnected)
		return proto::error("a tunnel is up: '" + active_ + "'");
	std::string err = check_profile(text);
	if (!err.empty())
		return proto::error(err);
	// the service's own folder, never the profiles': one at a time
	std::wstring path = managed_conf();
	HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
			       FILE_ATTRIBUTE_NORMAL, nullptr);
	DWORD n = 0;
	bool ok = f != INVALID_HANDLE_VALUE &&
		  WriteFile(f, text.data(), (DWORD)text.size(), &n, nullptr) && n == text.size();
	DWORD e = GetLastError();
	if (f != INVALID_HANDLE_VALUE)
		CloseHandle(f);
	if (!ok)
		return proto::error("cannot store the profile: " + util::win_error(e));
	// a label no profile can have (valid_name())
	Msg r = start_locked("(managed)", path, sid);
	if (r.ok())
		managed_ = true;
	else
		DeleteFileW(path.c_str()); // its keys: not kept for nothing
	return r;
}

Session::Tunnel Session::tunnel()
{
	std::lock_guard<std::mutex> l(mu_);
	return {name(state_), state_ != State::disconnected && managed_, owner_, epoch_, died_,
		died_why_};
}

Msg Session::start_locked(const std::string &profile, const std::wstring &path,
			  const std::string &sid)
{
	// how long each step takes, for the log: a slow connect is one of them
	ULONGLONG t0 = GetTickCount64();
	std::wstring guid = setup::adapter_guid();
	if (guid.empty())
		return proto::error("the uvpn adapter is missing: reinstall uvpn");
	ULONGLONG t_adapter = GetTickCount64() - t0;

	uvpn_proc u;
	char err[400];
	if (!launch(path.c_str(), &u, err, sizeof(err)))
		return proto::error(err);
	// The adapter is ours now: clear it (another VPN client may have
	// used it) before uvpn configures it
	t0 = GetTickCount64();
	netcfg_begin(&net_, guid.c_str());
	netwatch_ignore(&watch_, net_.luid);
	ULONGLONG t_net = GetTickCount64() - t0;
	launch_resume(&u);
	started_ = GetTickCount64();
	first_line_ = false;
	last_problem_.clear();
	last_lines_.clear();

	epoch_++;
	svclog_begin(&log_, epoch_, sid.c_str(), log_path().c_str());
	state_ = State::connecting;
	active_ = profile;
	owner_ = sid;
	HANDLE out = u.out; // the reader's to close
	u.out = nullptr;
	uvpn_ = u;
	peers_clear(&peers_);
	refused_ = 0;
	say("uvpn-service: connecting " + profile);
	say("uvpn-service: uvpn started: adapter found in " + std::to_string(t_adapter) +
		      " ms, its token and desktop in " + std::to_string(u.prepare_ms) +
		      " ms, its process in " + std::to_string(u.create_ms) +
		      " ms, the adapter cleared in " + std::to_string(t_net) + " ms");

	std::thread(&Session::reader, this, out, epoch_).detach();
	std::thread(&Session::channel, this, uvpn_.chan, epoch_).detach();
	std::thread(&Session::watcher, this, uvpn_.proc, epoch_).detach();
	return proto::ok();
}

Msg Session::disconnect(const Caller &c, Tunnel *stopped)
{
	return stop(c, nullptr, stopped);
}

bool Session::disconnect_managed(const std::string &sid)
{
	Tunnel stopped;
	stop(Caller::service(), &sid, &stopped);
	return !stopped.state.empty();
}

Msg Session::stop(const Caller &c, const std::string *managed_sid, Tunnel *stopped)
{
	HANDLE proc = nullptr;
	if (stopped)
		*stopped = Tunnel{};
	{
		std::lock_guard<std::mutex> l(mu_);
		if (state_ == State::disconnected || !uvpn_.proc)
			return proto::ok();
		if (managed_sid && !(managed_ && owner_ == *managed_sid))
			return proto::ok(); // not that tunnel: left alone
		if (!may_locked(c))
			return proto::error(NOT_OWNER);
		if (stopped)
			*stopped = {name(state_), managed_, owner_, epoch_};
		if (state_ == State::connecting && !peers_any_up(&peers_)) {
			// a cancel: no server is up to say goodbye to, and uvpn
			// may not even be listening yet.  The watcher sees it end
			// and undoes the network, as for any exit.
			state_ = State::disconnecting;
			say("uvpn-service: cancelling");
			TerminateJobObject(uvpn_.job, 1);
		} else if (state_ != State::disconnecting) {
			state_ = State::disconnecting;
			say("uvpn-service: disconnecting");
			send_locked("ev=shutdown\nreason=user\n");
			proc = dup(uvpn_.proc);
		}
	}
	if (proc)
		std::thread([proc] {
			if (WaitForSingleObject(proc, STOP_WAIT_MS) == WAIT_TIMEOUT)
				TerminateProcess(proc, 1);
			CloseHandle(proc);
		}).detach();
	return proto::ok();
}

Msg Session::cr_response(const std::string &text, const Caller &c)
{
	std::lock_guard<std::mutex> l(mu_);
	if (!may_locked(c))
		return proto::error(NOT_OWNER);
	if (!uvpn_.chan || !peers_.signin.challenge[0] ||
	    !peers_signin_pending(&peers_, GetTickCount64()))
		return proto::error("no challenge to answer");
	if (text.size() > 511 || text.find_first_of("\r\n", 0) != std::string::npos ||
	    text.find('\0') != std::string::npos)
		return proto::error("the answer must be one line of at most 511 bytes");
	send_locked("ev=cr-response\ntext=" + text + "\n");
	peers_signin_done(&peers_);
	say(std::string("uvpn-service: answered the challenge for ") + peers_.signin.name);
	return proto::ok();
}

bool Session::is_active(const std::string &profile)
{
	std::lock_guard<std::mutex> l(mu_);
	return state_ != State::disconnected && !_stricmp(active_.c_str(), profile.c_str());
}

void Session::stop_waiting()
{
	std::lock_guard<std::mutex> l(mu_);
	stopping_ = true;
	svclog_stop_waiting(&log_);
}

void Session::shutdown()
{
	netwatch_stop(&watch_);
	disconnect(Caller::service());
	for (int i = 0; i < (int)(STOP_WAIT_MS / 100) + 20; i++) {
		{
			std::lock_guard<std::mutex> l(mu_);
			if (state_ == State::disconnected)
				return;
		}
		Sleep(100);
	}
}

bool Session::may_locked(const Caller &c) const
{
	return c.manager || (!c.sid.empty() && c.sid == owner_);
}

void Session::provider_line(const std::string &line, const std::string &sid)
{
	svclog_add(&log_, sid.c_str(), ("provider: " + line).c_str());
}

// uvpn's notices
void Session::notice_locked(const struct msg &m)
{
	char line[PEERS_LOG];
	peers_notice(&peers_, &m, GetTickCount64(), line);
	if (line[0])
		say(line);
	update_state_locked();
}

// connecting <-> connected, from the peers uvpn reports
void Session::update_state_locked()
{
	if (state_ != State::connecting && state_ != State::connected)
		return;
	bool up = peers_any_up(&peers_);
	if (up && state_ != State::connected)
		connected_at_ = GetTickCount64();
	state_ = up ? State::connected : State::connecting;
}

// Send a message to uvpn over the channel.  Called with mu_ held, so
// replies and the shutdown event never interleave.  A uvpn that does not
// take it in time (and so would hold up the service) is killed.
void Session::send_locked(const std::string &msg)
{
	if (uvpn_.chan &&
	    !channel_write(uvpn_.chan, msg.data(), (DWORD)msg.size(), CHAN_SEND_MS)) {
		DWORD e = GetLastError();
		if (e != ERROR_NO_DATA && e != ERROR_BROKEN_PIPE) {
			say("uvpn-service: uvpn does not read its channel (" +
				      util::win_error(e) + "): stopping it");
			TerminateJobObject(uvpn_.job, 1);
		}
	}
}

// Routes or addresses outside our adapter changed, and settled: each
// server's host route moves to the new way out (another network, another
// gateway).  uvpn is not told: the driver sends from the new address once
// the old one fails, and the server follows; only the host route, without
// which the tunnel would carry its own packets, is ours to fix.
void Session::network_changed()
{
	std::lock_guard<std::mutex> l(mu_);
	if (state_ != State::disconnected)
		netcfg_network_changed(&net_); // logs what it moves
}

// The session is over: uvpn has exited.  Undo everything done for it.
void Session::end_locked()
{
	TerminateJobObject(uvpn_.job, 1); // nothing of it is left
	CloseHandle(uvpn_.job);
	CloseHandle(uvpn_.proc);
	if (uvpn_.chan)
		CancelIoEx(uvpn_.chan, nullptr); // the channel thread closes it
	uvpn_ = {};
	netcfg_end(&net_);
	peers_clear(&peers_);
	state_ = State::disconnected;
	active_.clear();
	// a provider's profile holds its keys: gone with its tunnel
	if (managed_)
		DeleteFileW(managed_conf().c_str());
	managed_ = false;
	svclog_end(&log_);
}

// netcfg logs each change; a slow net-set is worth a line of its own:
// uvpn waits only so long for the answer (10 s)
void Session::log_slow_locked(uint64_t ms)
{
	if (ms >= 1000)
		say("uvpn-service: network settings took " + std::to_string(ms) + " ms");
}

// Serve uvpn's requests until the channel closes
void Session::channel(HANDLE chan, uint64_t epoch)
{
	std::unique_ptr<helper> h(new helper); // large: the request and a net-set
	helper_init(h.get(), &net_, [](void *self, const struct msg *m) {
		static_cast<Session *>(self)->notice_locked(*m);
	}, this);
	std::vector<char> buf(CHANNEL_MAX);
	char out[4096];
	for (;;) {
		DWORD n = 0;
		if (!channel_read(chan, buf.data(), (DWORD)buf.size(), &n, INFINITE)) {
			DWORD e = GetLastError();
			std::lock_guard<std::mutex> l(mu_);
			if (epoch_ == epoch && e == ERROR_MORE_DATA)
				say("uvpn-service: message from uvpn too large");
			break;
		}
		std::lock_guard<std::mutex> l(mu_);
		if (epoch_ != epoch)
			break;
		ULONGLONG t0 = GetTickCount64();
		const char *refused = helper_handle(h.get(), buf.data(), n, out, sizeof(out));
		if (!strcmp(h->op, "net-set"))
			log_slow_locked(GetTickCount64() - t0);
		if (refused && ++refused_ <= MAX_REFUSALS_LOGGED)
			say(std::string("uvpn-service: refused ") + h->op + ": " +
				      std::string(refused).substr(0, 200) +
				      (refused_ == MAX_REFUSALS_LOGGED ? " (more refusals not logged)"
								       : ""));
		send_locked(out);
	}

	// Without its channel uvpn is of no use: make sure it exits, which
	// ends the session (watcher())
	HANDLE proc = nullptr;
	{
		std::lock_guard<std::mutex> l(mu_);
		if (epoch_ == epoch) {
			ULONGLONG t0 = GetTickCount64();
			helper_clear(h.get()); // what net-set put in force
			log_slow_locked(GetTickCount64() - t0);
		}
		if (uvpn_.chan == chan)
			uvpn_.chan = nullptr; // no more sends; the handle is ours to close
		if (epoch_ == epoch)
			proc = dup(uvpn_.proc);
	}
	CloseHandle(chan);
	if (proc) {
		if (WaitForSingleObject(proc, 3000) == WAIT_TIMEOUT)
			TerminateProcess(proc, 1);
		CloseHandle(proc);
	}
}

// A line of uvpn's output, without its end
void Session::uvpn_line_locked(std::string line)
{
	if (!first_line_) {
		first_line_ = true;
		say("uvpn-service: uvpn's first line came " +
			      std::to_string(GetTickCount64() - started_) +
			      " ms after it was let run");
	}
	// for people only: no events in it
	std::replace(line.begin(), line.end(), '\0', '?');
	if (line.find("could not") != std::string::npos ||
	    line.find(" failed") != std::string::npos) {
		// without uvpn's time stamp ("2026-12-17 13:03:47.794 ")
		bool stamped = line.size() > 24 && line[4] == '-' && line[23] == ' ';
		last_problem_ = stamped ? line.substr(24) : line;
	}
	// the last two, short: what it said as it ended (uvpn_refusal())
	last_lines_ += line.substr(0, 512) + "\n";
	if (std::count(last_lines_.begin(), last_lines_.end(), '\n') > 2)
		last_lines_.erase(0, last_lines_.find('\n') + 1);
	svclog_add_uvpn(&log_, line.c_str());
}

// Take uvpn's output into the log until it closes
void Session::reader(HANDLE rd, uint64_t epoch)
{
	std::string pending;
	char buf[4096];
	DWORD n;
	bool cutting = false; // dropping the rest of a line too long
	while (ReadFile(rd, buf, sizeof(buf), &n, nullptr) && n) {
		pending.append(buf, n);
		size_t nl;
		std::lock_guard<std::mutex> l(mu_);
		for (;;) {
			nl = pending.find('\n');
			if (nl == std::string::npos && pending.size() <= MAX_LINE)
				break;
			std::string line;
			if (nl == std::string::npos || nl > MAX_LINE) {
				line = pending.substr(0, MAX_LINE) + " [cut]";
				pending.erase(0, nl == std::string::npos ? pending.size() : nl + 1);
			} else {
				line = pending.substr(0, nl);
				pending.erase(0, nl + 1);
			}
			bool rest = cutting;
			cutting = nl == std::string::npos;
			if (rest)
				continue; // the end of a line already cut
			if (!line.empty() && line.back() == '\r')
				line.pop_back();
			if (epoch_ != epoch)
				continue;
			uvpn_line_locked(line);
		}
	}
	CloseHandle(rd);

	std::lock_guard<std::mutex> l(mu_);
	if (epoch_ != epoch)
		return;
	std::replace(pending.begin(), pending.end(), '\0', '?');
	if (!pending.empty() && !cutting)
		svclog_add_uvpn(&log_, pending.c_str());
	out_done_ = epoch;
	cv_.notify_all();
}

// The session lasts as long as uvpn's process, not its output (which uvpn
// may close and run on), nor its channel.  uvpn_ stays as it is until
// then: nothing replaces it before state_ is disconnected, which only
// end_locked() sets.
void Session::watcher(HANDLE proc, uint64_t epoch)
{
	// meanwhile, every second: the Remote Desktop connections' peers stay
	// outside the tunnel (rdp.h)
	plan_rdp_peer now[PLAN_MAX_RDP], last[PLAN_MAX_RDP];
	int nlast = 0;
	while (WaitForSingleObject(proc, 1000) == WAIT_TIMEOUT) {
		int n = rdp_peers(now);
		if (rdp_same(now, n, last, nlast))
			continue;
		memcpy(last, now, sizeof(last));
		nlast = n;
		std::lock_guard<std::mutex> l(mu_);
		if (epoch_ == epoch)
			netcfg_set_rdp(&net_, now, n);
	}

	std::unique_lock<std::mutex> l(mu_);
	// let the reader take uvpn's last lines first
	cv_.wait_for(l, std::chrono::seconds(2), [&] { return out_done_ == epoch; });
	if (epoch_ != epoch)
		return;
	DWORD code = 0;
	GetExitCodeProcess(uvpn_.proc, &code);
	say("uvpn-service: uvpn exited with code " + std::to_string(code));
	// not asked to stop: it ended by itself
	if (state_ != State::disconnecting) {
		died_ = epoch;
		// a problem it named; else, if it ended before it had a peer to
		// report, what it said last (a profile it refused, a key that
		// does not load: uvpn_refusal())
		std::string why = !last_problem_.empty() ? uvpn_refusal(last_problem_)
				  : code && !peers_.n && !last_lines_.empty() ? uvpn_refusal(last_lines_)
								  : "";
		died_why_ = why.empty() ? "uvpn stopped unexpectedly (exit code " +
						  std::to_string(code) + "). See Show log."
					: why + " (uvpn stopped). See Show log.";
	}
	end_locked();
}
