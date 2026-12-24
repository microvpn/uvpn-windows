// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the session (session.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "session.h"

#include <algorithm>

#include "channel.h"
#include "profiles.h"
#include "rdp.h"
#include "refusal.h"
#include "setup.h"
#include "util.h"

using proto::Msg;

namespace {

// a provider's profile, in the service's own folder, never among the profiles
std::wstring managed_conf()
{
	return data_dir() + L"\\managed.conf";
}

constexpr unsigned MAX_REFUSALS_LOGGED = 100; // a session's refused requests
constexpr DWORD CHAN_SEND_MS = 2000;
constexpr DWORD RDP_EVERY_MS = 1000;
constexpr DWORD CLOSED_WAIT_MS = 3000; // for uvpn to exit without its channel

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
	if (dns_block_)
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
	return start_locked(profile, profile_path(profile), c.sid, false);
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
	Msg r = start_locked("(managed)", path, sid, true);
	if (!r.ok())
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
			  const std::string &sid, bool managed)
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
	HANDLE thread = CreateThread(nullptr, 0, [](void *self) -> DWORD {
		static_cast<Session *>(self)->watcher();
		return 0;
	}, this, CREATE_SUSPENDED, nullptr);
	if (!thread) {
		DWORD e = GetLastError();
		launch_abandon(&u);
		return proto::error("cannot start a thread: " + util::win_error(e));
	}

	epoch_++;
	svclog_begin(&log_, epoch_, sid.c_str(), log_path().c_str());
	say("uvpn-service: connecting " + profile);
	say("uvpn-service: uvpn started: adapter found in " + std::to_string(t_adapter) +
	    " ms, its token and desktop in " + std::to_string(u.prepare_ms) +
	    " ms, its process in " + std::to_string(u.create_ms) + " ms");
	state_ = State::connecting;
	active_ = profile;
	owner_ = sid;
	managed_ = managed;
	peers_clear(&peers_);
	stop_ = Stop::no;
	answered_ = false;

	// the watcher's from here on.  The last tunnel's has ended: it does
	// nothing after it says disconnected
	uvpn_ = u;
	adapter_ = guid;
	if (watcher_)
		CloseHandle(watcher_);
	watcher_ = thread;
	ResumeThread(thread);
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
	if (stopped)
		*stopped = Tunnel{};
	std::lock_guard<std::mutex> l(mu_);
	if (state_ == State::disconnected)
		return proto::ok();
	if (managed_sid && !(managed_ && owner_ == *managed_sid))
		return proto::ok(); // not that tunnel: left alone
	if (!may_locked(c))
		return proto::error(NOT_OWNER);
	if (stopped)
		*stopped = {name(state_), managed_, owner_, epoch_};
	if (state_ == State::disconnecting)
		return proto::ok();
	// a cancel: no server is up to say goodbye to, and uvpn may not even be
	// listening yet
	bool cancel = !peers_any_up(&peers_);
	say(cancel ? "uvpn-service: cancelling" : "uvpn-service: disconnecting");
	state_ = State::disconnecting;
	stop_ = cancel ? Stop::kill : Stop::ask;
	stop_asked_ = GetTickCount64();
	SetEvent(wake_);
	return proto::ok();
}

Msg Session::cr_response(const std::string &text, const Caller &c)
{
	std::lock_guard<std::mutex> l(mu_);
	if (!may_locked(c))
		return proto::error(NOT_OWNER);
	if (!peers_.signin.challenge[0] ||
	    !peers_signin_pending(&peers_, GetTickCount64()))
		return proto::error("no challenge to answer");
	if (text.size() > 511 || text.find_first_of("\r\n", 0) != std::string::npos ||
	    text.find('\0') != std::string::npos)
		return proto::error("the answer must be one line of at most 511 bytes");
	answer_ = text;
	answered_ = true;
	SetEvent(wake_);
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
	// no tunnel starts any more (stopping_), so this one is the last.  Not
	// for ever: if a call to Windows hangs, uvpn ends with the service
	if (watcher_)
		WaitForSingleObject(watcher_, STOP_WAIT_MS + 2000);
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
void Session::notice(const struct msg &m)
{
	std::lock_guard<std::mutex> l(mu_);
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

// Send a message to uvpn over the channel.  A uvpn that does not take it in
// time (and so would hold up its tunnel's end) is killed.
void Session::send(const std::string &msg)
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
	netcfg_network_changed(&net_); // logs what it moves
}

// What uvpn wants in force has changed, from @t0 on.  netcfg logs each
// change; a slow one is worth a line of its own: uvpn waits only so long for
// the answer (10 s)
void Session::net_set_done(ULONGLONG t0)
{
	ULONGLONG ms = GetTickCount64() - t0;
	if (ms >= 1000)
		say("uvpn-service: network settings took " + std::to_string(ms) + " ms");
	std::lock_guard<std::mutex> l(mu_);
	dns_block_ = net_.dns_block; // for the status
}

// What disconnect() and cr_response() left for the watcher to do
void Session::take_requests()
{
	Stop stop;
	std::string answer;
	bool answered;
	{
		std::lock_guard<std::mutex> l(mu_);
		stop = stop_;
		stop_ = Stop::no;
		answer.swap(answer_);
		answered = answered_;
		answered_ = false;
	}
	if (stop != Stop::no)
		stop_taken_ = true;
	if (stop == Stop::kill)
		TerminateJobObject(uvpn_.job, 1);
	if (stop == Stop::ask) {
		send("ev=shutdown\nreason=user\n");
		kill_by(stop_asked_ + STOP_WAIT_MS);
	}
	if (answered)
		send("ev=cr-response\ntext=" + answer + "\n");
}

// uvpn has until @at to exit, or less if it had less already
void Session::kill_by(ULONGLONG at)
{
	kill_at_ = kill_at_ ? std::min(kill_at_, at) : at;
}

// Wait for uvpn's next request
void Session::read_next()
{
	if (!channel_read_begin(uvpn_.chan, &read_, request_.data(), (DWORD)request_.size()))
		channel_closed(GetLastError());
}

// The read has ended: carry the request out and answer it
void Session::serve()
{
	DWORD n = 0;
	char out[4096];
	if (!channel_read_end(uvpn_.chan, &read_, &n)) {
		channel_closed(GetLastError());
		return;
	}
	ULONGLONG t0 = GetTickCount64();
	const char *refused = helper_handle(helper_.get(), request_.data(), n, out, sizeof(out));
	if (!strcmp(helper_->op, "net-set"))
		net_set_done(t0);
	if (refused && ++refused_ <= MAX_REFUSALS_LOGGED)
		say(std::string("uvpn-service: refused ") + helper_->op + ": " +
		    std::string(refused).substr(0, 200) +
		    (refused_ == MAX_REFUSALS_LOGGED ? " (more refusals not logged)" : ""));
	send(out);
	read_next();
}

// Without its channel uvpn is of no use: what it asked for is undone, and it
// has a moment to exit
void Session::channel_closed(DWORD e)
{
	if (e == ERROR_MORE_DATA)
		say("uvpn-service: message from uvpn too large");
	channel_close(uvpn_.chan, nullptr);
	uvpn_.chan = nullptr;
	ULONGLONG t0 = GetTickCount64();
	helper_clear(helper_.get());
	net_set_done(t0);
	kill_by(GetTickCount64() + CLOSED_WAIT_MS);
}

// The Remote Desktop connections' peers stay outside the tunnel (rdp.h)
void Session::look_at_rdp()
{
	plan_rdp_peer now[PLAN_MAX_RDP];
	int n = rdp_peers(now);
	if (rdp_same(now, n, rdp_, nrdp_))
		return;
	memcpy(rdp_, now, sizeof(rdp_));
	nrdp_ = n;
	netcfg_set_rdp(&net_, now, n);
}

// The adapter is ours now (uvpn has it open): clear it, as another VPN client
// may have used it, and let uvpn run
void Session::begin()
{
	ULONGLONG t0 = GetTickCount64();
	netcfg_begin(&net_, adapter_.c_str());
	netwatch_ignore(&watch_, net_.luid);
	ResetEvent(net_changed_); // a change from before is not this tunnel's
	say("uvpn-service: the adapter cleared in " + std::to_string(GetTickCount64() - t0) +
	    " ms");

	kill_at_ = 0;
	nrdp_ = 0;
	refused_ = 0;
	stop_taken_ = false;
	helper_init(helper_.get(), &net_, [](void *self, const struct msg *m) {
		static_cast<Session *>(self)->notice(*m);
	}, this);
	launch_resume(&uvpn_);
	if (!output_start(&out_, uvpn_.out, &log_))
		say("uvpn-service: cannot read uvpn's output: " +
		    util::win_error(GetLastError()));
	uvpn_.out = nullptr; // closed there
	read_next();
}

// The tunnel's life, on a thread of its own.  It lasts as long as uvpn's
// process, not its output (which uvpn may close and run on), nor its channel.
void Session::watcher()
{
	begin();
	ULONGLONG rdp_at = GetTickCount64() + RDP_EVERY_MS;
	for (;;) {
		// against the clock on every pass, whatever ended the wait
		ULONGLONG now = GetTickCount64(), next = rdp_at;
		if (now >= rdp_at) {
			look_at_rdp();
			next = rdp_at = GetTickCount64() + RDP_EVERY_MS;
		}
		if (kill_at_ && now >= kill_at_) {
			TerminateJobObject(uvpn_.job, 1);
			kill_at_ = 0;
		}
		if (kill_at_)
			next = std::min(next, kill_at_);
		now = GetTickCount64();
		// the first that is set wins: uvpn's requests come last, or a
		// uvpn that never stops asking would hold up the rest
		HANDLE ev[] = {wake_, uvpn_.proc, net_changed_, read_.hEvent};
		DWORD w = WaitForMultipleObjects(uvpn_.chan ? 4 : 3, ev, FALSE,
						 next > now ? (DWORD)(next - now) : 0);
		if (w == WAIT_OBJECT_0)
			take_requests();
		if (w == WAIT_OBJECT_0 + 1)
			break;
		if (w == WAIT_OBJECT_0 + 2)
			network_changed();
		if (w == WAIT_OBJECT_0 + 3)
			serve();
	}

	end();
}

// Why uvpn, which exited with @code, ended by itself
std::string Session::why_it_ended(DWORD code)
{
	// a problem it named; else, if it ended before it had a peer to
	// report, what it said last (a profile it refused, a key that
	// does not load: uvpn_refusal())
	char why[REFUSAL_LEN] = "";
	std::string last;
	for (const char *line : out_.last)
		if (line[0])
			last += std::string(line) + "\n";
	if (out_.problem[0])
		uvpn_refusal(out_.problem, why);
	else if (code && !peers_.n && !last.empty())
		uvpn_refusal(last.c_str(), why);
	if (why[0])
		return std::string(why) + " (uvpn stopped). See Show log.";
	return "uvpn stopped unexpectedly (exit code " + std::to_string(code) + "). See Show log.";
}

// uvpn has exited: undo everything done for it, and only then say so.  A
// provider starts its next tunnel as soon as it sees this one disconnected.
void Session::end()
{
	output_finish(&out_, 2000); // its last lines first
	DWORD code = 0;
	GetExitCodeProcess(uvpn_.proc, &code);
	say("uvpn-service: uvpn exited with code " + std::to_string(code));
	std::string why = why_it_ended(code);

	TerminateJobObject(uvpn_.job, 1); // nothing of it is left
	CloseHandle(uvpn_.job);
	CloseHandle(uvpn_.proc);
	if (uvpn_.chan)
		channel_close(uvpn_.chan, &read_);
	uvpn_ = {};
	netcfg_end(&net_);
	if (managed_) // a provider's profile holds its keys: gone with its tunnel
		DeleteFileW(managed_conf().c_str());

	std::lock_guard<std::mutex> l(mu_);
	if (!stop_taken_) {
		died_ = epoch_;
		died_why_ = why;
	}
	svclog_end(&log_);
	peers_clear(&peers_);
	dns_block_ = false;
	active_.clear();
	managed_ = false;
	state_ = State::disconnected;
}
