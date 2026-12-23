// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the session (session.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "session.h"

#include <algorithm>
#include <chrono>
#include <thread>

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

constexpr size_t LOG_LINES = 5000;
constexpr uint64_t LOG_FILE_MAX = 8 << 20; // a session's log: two files at most this size
constexpr size_t MAX_LINE = 4096;            // of uvpn's output; the rest is cut
constexpr unsigned MAX_REFUSALS_LOGGED = 100; // a session's refused requests
constexpr size_t LOG_REPLY = 256 * 1024;
constexpr DWORD LOG_WAIT_MAX_MS = 10000;
constexpr size_t MAX_PEERS = 64; // shown in the status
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
	if (!watch_.start())
		append_locked("uvpn-service: cannot watch the network: " +
			      util::win_error(GetLastError()) +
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
	if (may_locked(c) && auth_pending_locked()) {
		m.set("auth", std::to_string(auth_seq_)).set("auth-name", auth_name_);
		if (!auth_peer_.empty())
			m.set("auth-peer", auth_peer_);
		if (!auth_url_.empty())
			m.set("auth-url", auth_url_);
		else
			m.set("auth-challenge", auth_challenge_)
				.set("auth-echo", auth_echo_ ? "1" : "0");
	}
	for (auto &p : list_profiles())
		m.set("profile", p);
	for (auto &p : peers_) {
		std::string v = p.name + " kind=" + p.kind + " state=" + p.state;
		for (auto &kv : {std::make_pair("remote", &p.remote), std::make_pair("proto", &p.proto),
				 std::make_pair("addr", &p.addr), std::make_pair("vpn4", &p.vpn4),
				 std::make_pair("vpn6", &p.vpn6)})
			if (!kv.second->empty())
				v += std::string(" ") + kv.first + "=" + *kv.second;
		if (p.state == "down" && p.retry_at)
			v += " retry=" +
			     std::to_string(p.retry_at > now ? (p.retry_at - now + 999) / 1000 : 0);
		if (p.state == "up") {
			v += " rx=" + p.rx + " tx=" + p.tx;
			if (p.stats_at)
				v += " stats-age=" + std::to_string(now > p.stats_at ? now - p.stats_at : 0);
		}
		peer_extras_locked(p, v, now);
		m.set("peer", v);
	}
	return m;
}

// An up peer's uptime, and what uvpn applies for it: the redirect, its
// DNS (no domains: for all names) and its routes
void Session::peer_extras_locked(const Peer &p, std::string &v, uint64_t now) const
{
	if (p.state != "up")
		return;
	if (p.up_at)
		v += " uptime=" + std::to_string((now - p.up_at) / 1000);
	// as uvpn reported them: the helper's records are not per peer
	if (p.redirect == "1")
		v += " redirect=1";
	if (!p.dns.empty()) {
		v += " dns=" + p.dns;
		if (!p.domains.empty())
			v += " domains=" + p.domains;
	}
	if (!p.routes.empty())
		v += " routes=" + p.routes;
}

Msg Session::log(uint64_t since, DWORD wait_ms, const Caller &c)
{
	std::unique_lock<std::mutex> l(mu_);
	uint64_t epoch = epoch_;
	cv_.wait_for(l, std::chrono::milliseconds(std::min<DWORD>(wait_ms, LOG_WAIT_MAX_MS)), [&] {
		return epoch_ != epoch || stopping_ || (!log_.empty() && log_.back().seq >= since);
	});
	Msg m = proto::ok();
	uint64_t next = since;
	bool may = may_locked(c);
	for (auto &e : log_) {
		if (e.seq < since)
			continue;
		bool seen = e.sid.empty() ? may : c.manager || e.sid == c.sid;
		if (seen && m.body.size() + e.text.size() > LOG_REPLY)
			break;
		if (seen) {
			m.body += e.text;
			m.body += '\n';
		}
		next = e.seq + 1;
	}
	if (next < first_seq())
		next = first_seq();
	m.set("next", std::to_string(next)).set("epoch", std::to_string(epoch_));
	return m;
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

	Uvpn u;
	std::string err = launch(path, &u);
	if (!err.empty())
		return proto::error(err);
	// The adapter is ours now: clear it (another VPN client may have
	// used it) before uvpn configures it
	t0 = GetTickCount64();
	netcfg_begin(&net_, guid.c_str());
	watch_.ignore(net_.luid);
	ULONGLONG t_net = GetTickCount64() - t0;
	u.resume();
	started_ = GetTickCount64();
	first_line_ = false;
	last_problem_.clear();
	last_lines_.clear();

	// the provider's lines since the last tunnel ended lead up to this
	// one (its sign-in): kept
	std::deque<Line> lead;
	for (auto &e : log_)
		if (!e.sid.empty() && e.seq >= ended_seq_)
			lead.push_back(std::move(e));
	log_ = std::move(lead);
	epoch_++;
	cv_.notify_all();
	state_ = State::connecting;
	active_ = profile;
	owner_ = sid;
	HANDLE out = u.out; // the reader's to close
	u.out = nullptr;
	uvpn_ = u;
	peers_.clear();
	peers_full_ = false;
	file_.close();
	file_.open(log_path(), std::ios::out | std::ios::trunc | std::ios::binary);
	file_bytes_ = 0;
	refused_ = 0;
	DeleteFileW((log_path() + L".1").c_str()); // the last session's older half
	for (auto &e : log_) {
		file_ << e.text << "\n";
		file_bytes_ += e.text.size() + 1;
	}
	file_.flush();
	append_locked("uvpn-service: connecting " + profile);
	append_locked("uvpn-service: uvpn started: adapter found in " + std::to_string(t_adapter) +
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
		if (state_ == State::connecting && !any_up_locked()) {
			// a cancel: no server is up to say goodbye to, and uvpn
			// may not even be listening yet.  The watcher sees it end
			// and undoes the network, as for any exit.
			state_ = State::disconnecting;
			append_locked("uvpn-service: cancelling");
			TerminateJobObject(uvpn_.job, 1);
		} else if (state_ != State::disconnecting) {
			state_ = State::disconnecting;
			append_locked("uvpn-service: disconnecting");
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
	if (!uvpn_.chan || auth_challenge_.empty() || !auth_pending_locked())
		return proto::error("no challenge to answer");
	if (text.size() > 511 || text.find_first_of("\r\n", 0) != std::string::npos ||
	    text.find('\0') != std::string::npos)
		return proto::error("the answer must be one line of at most 511 bytes");
	send_locked("ev=cr-response\ntext=" + text + "\n");
	auth_challenge_.clear();
	append_locked("uvpn-service: answered the challenge for " + auth_name_);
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
	cv_.notify_all();
}

void Session::shutdown()
{
	watch_.stop();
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
	std::lock_guard<std::mutex> l(mu_);
	append_locked("provider: " + line, sid);
}

void Session::append_locked(const std::string &line, const std::string &sid)
{
	// uvpn stamps its own lines; stamp ours the same way
	std::string stamped = line;
	if (line.rfind("uvpn-service:", 0) == 0 || line.rfind("provider:", 0) == 0) {
		SYSTEMTIME t;
		GetLocalTime(&t);
		char ts[32];
		snprintf(ts, sizeof(ts), "%04u-%02u-%02u %02u:%02u:%02u.%03u ", t.wYear, t.wMonth,
			 t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
		stamped = ts + line;
	}
	log_.push_back({next_seq_++, stamped, sid});
	while (log_.size() > LOG_LINES)
		log_.pop_front();
	if (file_.is_open()) {
		// at most two files of LOG_FILE_MAX: uvpn.log and, before it, uvpn.log.1
		if (file_bytes_ > LOG_FILE_MAX) {
			file_.close();
			MoveFileExW(log_path().c_str(), (log_path() + L".1").c_str(),
				    MOVEFILE_REPLACE_EXISTING);
			file_.open(log_path(), std::ios::out | std::ios::trunc | std::ios::binary);
			file_bytes_ = 0;
		}
		file_ << stamped << "\n";
		file_.flush();
		file_bytes_ += stamped.size() + 1;
	}
	cv_.notify_all();
}

// Is a sign-in uvpn passed on still waiting (not answered, not timed out,
// its server neither up nor gone)?
bool Session::auth_pending_locked()
{
	if (auth_url_.empty() && auth_challenge_.empty())
		return false;
	if (GetTickCount64() < auth_until_)
		return true;
	auth_clear_locked();
	return false;
}

void Session::auth_clear_locked()
{
	auth_url_.clear();
	auth_challenge_.clear();
}

// @key's value in a notice helper.c checked; "" if it is missing
static std::string field(const struct msg &m, const char *key)
{
	const char *v = msg_get(&m, key);
	return v ? v : "";
}

// uvpn's notices
void Session::notice_locked(const struct msg &m)
{
	std::string op = field(m, "op"), name = field(m, "name");
	if (op == "notice-peer") {
		// the peer that waits for the user got through, or gave up
		std::string peer = field(m, "peer"), state = field(m, "state");
		if (state != "connecting" && state != "waiting" &&
		    peer == (auth_peer_.empty() ? auth_name_ : auth_peer_))
			auth_clear_locked();
		peer_locked(m);
	} else if (op == "notice-stats") {
		Peer *p = find_peer_locked(field(m, "peer"));
		if (p && !field(m, "peer").empty()) {
			p->rx = field(m, "rx-bytes").empty() ? "0" : field(m, "rx-bytes");
			p->tx = field(m, "tx-bytes").empty() ? "0" : field(m, "tx-bytes");
			p->stats_at = GetTickCount64();
		}
	} else if (op == "notice-auth-pending") {
		// for the GUI, which shows each new one (auth_seq_) once
		auth_name_ = name;
		auth_peer_ = field(m, "peer");
		auth_url_ = field(m, "url");
		auth_challenge_ = auth_url_.empty() ? field(m, "challenge") : "";
		auth_echo_ = field(m, "echo") == "1";
		unsigned long secs = strtoul(field(m, "timeout").c_str(), nullptr, 10);
		auth_until_ = GetTickCount64() + (secs ? secs : 300) * 1000ULL;
		auth_seq_++;
		append_locked("uvpn-service: " + name + " needs authentication" +
			      (auth_url_.empty() ? std::string(": a challenge") : ": " + auth_url_));
	}
}

Session::Peer *Session::find_peer_locked(const std::string &name)
{
	for (auto &p : peers_)
		if (p.name == name)
			return &p;
	return nullptr;
}

void Session::peer_locked(const struct msg &m)
{
	std::string name = field(m, "peer"), state = field(m, "state");
	Peer *p = find_peer_locked(name);
	if (state == "removed") {
		if (p) {
			peers_.erase(peers_.begin() + (p - peers_.data()));
			append_locked("uvpn-service: peer " + name + " removed");
		}
		update_state_locked();
		return;
	}
	if (!p) {
		// uvpn says how many there are; it does not get to grow the
		// status without bound
		if (peers_.size() >= MAX_PEERS) {
			if (!peers_full_)
				append_locked("uvpn-service: more than " + std::to_string(MAX_PEERS) +
					      " peers, not showing the rest");
			peers_full_ = true;
			return;
		}
		peers_.push_back(Peer{name});
		p = &peers_.back();
	}
	bool changed = p->state != state || p->remote != field(m, "remote");
	if (state != "up")
		p->up_at = 0;
	else if (p->state != "up")
		p->up_at = GetTickCount64();
	p->kind = field(m, "kind");
	p->state = state;
	p->remote = field(m, "remote");
	p->proto = field(m, "proto");
	p->addr = field(m, "addr");
	p->vpn4 = field(m, "vpn4");
	p->vpn6 = field(m, "vpn6");
	// either family's: the status keeps one flag
	p->redirect = field(m, "redirect4") == "1" || field(m, "redirect6") == "1" ? "1" : "";
	p->dns = field(m, "dns");
	p->domains = field(m, "domains");
	p->routes = field(m, "routes");
	// uvpn always plans the next attempt: retry=0 means it is due now (a
	// peer whose name lookup runs is connecting)
	bool has_retry = state == "down" && !field(m, "retry").empty();
	unsigned long retry = strtoul(field(m, "retry").c_str(), nullptr, 10);
	p->retry_at = has_retry ? GetTickCount64() + retry * 1000ULL : 0;
	if (state != "up") {
		p->rx = p->tx = "0";
		p->stats_at = 0;
	}
	if (changed) {
		std::string line = "uvpn-service: peer " + name + ": " + state;
		if (!p->remote.empty())
			line += " (" + p->remote + (p->proto.empty() ? "" : "/" + p->proto) + ")";
		if (has_retry)
			line += retry ? ", retrying in " + std::to_string(retry) + " s"
				      : std::string(", retrying now");
		append_locked(line);
	}
	update_state_locked();
}

// Is a peer up?  The profile counts as connected while one is
bool Session::any_up_locked() const
{
	for (auto &p : peers_)
		if (p.state == "up")
			return true;
	return false;
}

// connecting <-> connected, from the peers uvpn reports
void Session::update_state_locked()
{
	if (state_ != State::connecting && state_ != State::connected)
		return;
	bool up = any_up_locked();
	if (up && state_ != State::connected)
		connected_at_ = GetTickCount64();
	state_ = up ? State::connected : State::connecting;
}

// Send a message to uvpn over the channel.  Called with mu_ held, so
// replies and the shutdown event never interleave.  A uvpn that does not
// take it in time (and so would hold up the service) is killed.
void Session::send_locked(const std::string &msg)
{
	DWORD n;
	if (uvpn_.chan && !chan_io(uvpn_.chan, true, (void *)msg.data(), (DWORD)msg.size(), &n,
				   CHAN_SEND_MS)) {
		DWORD e = GetLastError();
		if (e != ERROR_NO_DATA && e != ERROR_BROKEN_PIPE) {
			append_locked("uvpn-service: uvpn does not read its channel (" +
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
	uvpn_ = Uvpn{};
	netcfg_end(&net_);
	peers_.clear();
	auth_clear_locked();
	state_ = State::disconnected;
	active_.clear();
	// a provider's profile holds its keys: gone with its tunnel
	if (managed_)
		DeleteFileW(managed_conf().c_str());
	managed_ = false;
	ended_seq_ = next_seq_;
}

// netcfg logs each change; a slow net-set is worth a line of its own:
// uvpn waits only so long for the answer (10 s)
void Session::log_slow_locked(uint64_t ms)
{
	if (ms >= 1000)
		append_locked("uvpn-service: network settings took " + std::to_string(ms) + " ms");
}

// Serve uvpn's requests until the channel closes
void Session::channel(HANDLE chan, uint64_t epoch)
{
	std::unique_ptr<helper> h(new helper); // large: the request and a net-set
	helper_init(h.get(), &net_, [](void *self, const struct msg *m) {
		static_cast<Session *>(self)->notice_locked(*m);
	}, this);
	std::vector<char> buf(CHAN_MAX);
	char out[4096];
	for (;;) {
		DWORD n = 0;
		if (!chan_io(chan, false, buf.data(), (DWORD)buf.size(), &n)) {
			DWORD e = GetLastError();
			std::lock_guard<std::mutex> l(mu_);
			if (epoch_ == epoch && e == ERROR_MORE_DATA)
				append_locked("uvpn-service: message from uvpn too large");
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
			append_locked(std::string("uvpn-service: refused ") + h->op + ": " +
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
			if (!first_line_) {
				first_line_ = true;
				append_locked("uvpn-service: uvpn's first line came " +
					      std::to_string(GetTickCount64() - started_) +
					      " ms after it was let run");
			}
			std::replace(line.begin(), line.end(), '\0', '?');
			// for people only: no events in it.  Not to pass for ours either.
			if (line.rfind("uvpn-service:", 0) == 0)
				line = "uvpn: " + line;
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
			append_locked(line);
		}
	}
	CloseHandle(rd);

	std::lock_guard<std::mutex> l(mu_);
	if (epoch_ != epoch)
		return;
	std::replace(pending.begin(), pending.end(), '\0', '?');
	if (!pending.empty() && !cutting)
		append_locked(pending);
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
	std::string peers_key;
	while (WaitForSingleObject(proc, 1000) == WAIT_TIMEOUT) {
		std::vector<rdp::Peer> peers = rdp::peers();
		std::string k = rdp::key(peers);
		if (k == peers_key)
			continue;
		peers_key = k;
		std::lock_guard<std::mutex> l(mu_);
		if (epoch_ == epoch) {
			plan_rdp_peer p[PLAN_MAX_RDP];
			int np = 0;
			for (auto &x : peers)
				if (np < PLAN_MAX_RDP)
					p[np++] = {x.remote, x.local};
			netcfg_set_rdp(&net_, p, np);
		}
	}

	std::unique_lock<std::mutex> l(mu_);
	// let the reader take uvpn's last lines first
	cv_.wait_for(l, std::chrono::seconds(2), [&] { return out_done_ == epoch; });
	if (epoch_ != epoch)
		return;
	DWORD code = 0;
	GetExitCodeProcess(uvpn_.proc, &code);
	append_locked("uvpn-service: uvpn exited with code " + std::to_string(code));
	// not asked to stop: it ended by itself
	if (state_ != State::disconnecting) {
		died_ = epoch;
		// a problem it named; else, if it ended before it had a peer to
		// report, what it said last (a profile it refused, a key that
		// does not load: uvpn_refusal())
		std::string why = !last_problem_.empty() ? uvpn_refusal(last_problem_)
				  : code && peers_.empty() && !last_lines_.empty() ? uvpn_refusal(last_lines_)
								  : "";
		died_why_ = why.empty() ? "uvpn stopped unexpectedly (exit code " +
						  std::to_string(code) + "). See Show log."
					: why + " (uvpn stopped). See Show log.";
	}
	end_locked();
}
