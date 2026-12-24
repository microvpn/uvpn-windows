// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "provider.h"

#include <sddl.h>
#include <userenv.h>
#include <wtsapi32.h>

#include <memory>
#include <vector>

#include "channel.h"
#include "profiles.h"
#include "seat.h"
#include "util.h"

using proto::Msg;

namespace {

constexpr DWORD PROVIDER_MAX = 1024 * 1024 + 4096; // a message: a profile, and its keys
constexpr DWORD SEND_MS = 2000;
constexpr DWORD SHUTDOWN_MS = 5000;  // to exit, after ev=shutdown
constexpr uint64_t BACKOFF_MAX = 60000;
constexpr uint64_t REPLACE_MS = 30000; // for the old tunnel to go, in a replace

// HKLM\SOFTWARE\uvpn Provider: the program, or ""
std::wstring registered()
{
	wchar_t buf[MAX_PATH];
	DWORD len = sizeof(buf);
	if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\uvpn", L"Provider", RRF_RT_REG_SZ, nullptr,
			 buf, &len) != ERROR_SUCCESS)
		return {};
	return buf;
}

std::string token_sid(HANDLE tok)
{
	DWORD len = 0;
	GetTokenInformation(tok, TokenUser, nullptr, 0, &len);
	std::vector<char> buf(len);
	char *s = nullptr;
	std::string sid;
	if (len && GetTokenInformation(tok, TokenUser, buf.data(), len, &len) &&
	    ConvertSidToStringSidA(((TOKEN_USER *)buf.data())->User.Sid, &s)) {
		sid = s;
		LocalFree(s);
	}
	return sid;
}

// phost's text, and its buffer freed
// A message as one line for the log (ph_summary)
std::string summary(const std::string &msg)
{
	char line[PH_TEXT + 64];
	ph_summary(msg.data(), msg.size(), line, sizeof(line));
	return line;
}

// A phost output with its buffer: phost writes into the caller's, of
// PH_MSG_MAX for a reply or an event.  Not copied: o points into b
template <size_t N = PH_MSG_MAX> struct Out {
	char b[N];
	struct ph_out o;
	Out() { ph_out_init(&o, b, N); }
	Out(const Out &) = delete;
	Out &operator=(const Out &) = delete;
};

// What @o holds, "" if it did not fit (a bug: phost's outputs are
// bounded); @o is left empty, for the next
std::string text(struct ph_out &o)
{
	std::string s = !o.failed ? std::string(o.p, o.len) : std::string();
	ph_out_init(&o, o.p, o.cap);
	return s;
}

std::string text(const struct ph_msg &m)
{
	return !m.failed ? std::string(m.p, m.len) : std::string();
}

// a press's refusal, for the GUI; "" if none
std::string refusal(const struct ph_msg &m)
{
	Msg r = Msg::decode(text(m));
	return r.get("status") == "error" ? r.get("message") : std::string();
}

void next_backoff(uint64_t &backoff, uint64_t ran_ms)
{
	if (ran_ms > BACKOFF_MAX)
		backoff = 0; // a minute's run starts it over
	backoff = std::min<uint64_t>(BACKOFF_MAX, backoff ? backoff * 2 : 1000);
}

} // namespace

Providers::Provider::Provider()
{
	ph_init(&host);
	host.reads |= PH_READS_DISK; // disk.h
}

// ---------------------------------------------------------------------
// Lifetime

void Providers::start()
{
	program_ = registered();
	if (program_.empty())
		return; // vanilla: nothing to start, nothing to watch
	quit_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	change_ = CreateEventW(nullptr, FALSE, TRUE, nullptr); // set: look at the sessions now
	watcher_ = std::thread(&Providers::watch, this);
	worker_ = std::thread(&Providers::work, this);
}

void Providers::session_change()
{
	if (change_)
		SetEvent(change_); // the watcher looks at once; this is the control thread
}

void Providers::shutdown()
{
	if (program_.empty())
		return;
	P p;
	{
		std::lock_guard<std::mutex> l(mu_);
		quitting_ = true;
		p = current_;
		current_ = nullptr;
		if (p) {
			p->stopping = true;
			cancel_locked(p); // the tunnel first, now
		}
	}
	SetEvent(quit_);
	work_.notify_all();
	watcher_.join();
	worker_.join();
	disk_.stop(); // its answers take mu_: not under it
	if (p)
		stop(p);
}

// The provider's session (seat.h) has changed: the old one's provider
// goes, with its tunnel; the new one's starts
void Providers::follow_users()
{
	DWORD keep = 0;
	std::string keep_sid;
	{
		std::lock_guard<std::mutex> l(mu_); // only this thread changes it
		if (current_)
			keep = current_->session, keep_sid = current_->sid;
	}
	// could not look: nothing changes on that account, for 5 s at most
	// (then it was a session's logoff that hangs, and it is let go)
	std::vector<Seat> all;
	if (!seats(&all, keep) && ++unread_ < 10)
		return;
	unread_ = 0;
	const Seat *s = pick(all, WTSGetActiveConsoleSessionId(), keep, keep_sid);
	DWORD id = s ? s->id : 0;
	std::string sid = s ? s->sid : std::string();
	P old;
	{
		std::lock_guard<std::mutex> l(mu_);
		bool same = current_ ? current_->session == id && current_->sid == sid : sid.empty();
		if (quitting_ || same)
			return;
		old = current_;
		current_ = nullptr;
		if (old) {
			old->stopping = true;
			cancel_locked(old);
		}
		if (!sid.empty()) {
			current_ = std::make_shared<Provider>();
			current_->session = id;
			current_->sid = sid;
			launch_locked(current_);
		}
	}
	// it may take seconds to exit: not on the watcher
	if (old)
		std::thread(&Providers::stop, this, old).detach();
}

// With the user's own token, on their session's desktop, in a job of its
// own; it inherits its end of the channel and nothing else
void Providers::launch_locked(const P &p)
{
	uint64_t now = GetTickCount64();
	auto failed = [&](const std::string &why) {
		next_backoff(p->backoff, 0);
		p->restart_at = now + p->backoff;
		if (why.empty())
			return;
		event_log(EVENTLOG_ERROR_TYPE, L"uvpn-service: cannot start the provider " +
						       program_ + L": " + util::widen(why));
		note(p, "cannot start it: " + why + "; again in " +
				std::to_string(p->backoff / 1000) + " s");
	};
	p->restart_at = 0;
	HANDLE tok = nullptr;
	if (!WTSQueryUserToken(p->session, &tok)) {
		failed(""); // signed out meanwhile: follow_users() sees
		return;
	}
	// the session's user, still: an id is not a person
	if (token_sid(tok) != p->sid) {
		CloseHandle(tok);
		failed("");
		return;
	}
	HANDLE server = nullptr, client = nullptr;
	char err[400];
	if (!channel_make(&server, &client, err, sizeof(err))) {
		CloseHandle(tok);
		failed(err); // it closed what it made
		return;
	}
	void *env = nullptr;
	SIZE_T size = 0;
	InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
	std::vector<char> attrs(size);
	auto *list = (LPPROC_THREAD_ATTRIBUTE_LIST)attrs.data();
	bool listed = InitializeProcThreadAttributeList(list, 1, 0, &size);
	// no list, no start: it would inherit every inheritable handle we have
	if (!listed ||
	    !UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &client,
				       sizeof(client), nullptr, nullptr) ||
	    !CreateEnvironmentBlock(&env, tok, FALSE)) {
		DWORD e = GetLastError();
		if (listed)
			DeleteProcThreadAttributeList(list);
		CloseHandle(tok);
		CloseHandle(client);
		CloseHandle(server);
		failed(util::win_error(e));
		return;
	}
	STARTUPINFOEXW si = {};
	si.StartupInfo.cb = sizeof(si);
	wchar_t desktop[] = L"winsta0\\default";
	si.StartupInfo.lpDesktop = desktop;
	si.lpAttributeList = list;
	std::wstring cmd = L"\"" + program_ + L"\" --helper " + std::to_wstring((uintptr_t)client);
	PROCESS_INFORMATION pi = {};
	BOOL ok = CreateProcessAsUserW(tok, program_.c_str(), cmd.data(), nullptr, nullptr, TRUE,
				       CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT |
					       CREATE_SUSPENDED | CREATE_NO_WINDOW,
				       env, nullptr, &si.StartupInfo, &pi);
	DWORD e = GetLastError();
	DeleteProcThreadAttributeList(list);
	DestroyEnvironmentBlock(env);
	CloseHandle(tok);
	CloseHandle(client);
	if (!ok) {
		CloseHandle(server);
		failed(util::win_error(e));
		return;
	}
	// it and whatever it starts end together; no job, no start
	HANDLE job = CreateJobObjectW(nullptr, nullptr);
	JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = {};
	li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
	if (!job || !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof(li)) ||
	    !AssignProcessToJobObject(job, pi.hProcess)) {
		e = GetLastError();
		TerminateProcess(pi.hProcess, 1);
		CloseHandle(pi.hProcess);
		CloseHandle(pi.hThread);
		if (job)
			CloseHandle(job);
		CloseHandle(server);
		failed(util::win_error(e));
		return;
	}
	ResumeThread(pi.hThread);
	CloseHandle(pi.hThread);
	p->proc = pi.hProcess;
	p->job = job;
	p->started_at = now;
	ph_restarted(&p->host);
	last_tunnel_.clear(); // a new process hears where the tunnel stands
	// made under mu_: how long the GUI's status may have waited for it
	note(p, "started " + util::narrow(program_) + ", process " +
			std::to_string(pi.dwProcessId) + ", in " +
			std::to_string(GetTickCount64() - now) + " ms");
	unsigned launch = ++p->launch;
	{
		std::lock_guard<std::mutex> w(p->write);
		p->chan = server;
		p->chan_launch = launch;
		p->deaf = false; // with its channel: a late timeout on the old one is not this one's
	}
	std::thread(&Providers::reader, this, p, server, launch).detach();
}

// @p is no longer current: told, then gone.  Without mu_
void Providers::stop(const P &p)
{
	Out<> ev;
	ph_event_shutdown(&ev.o);
	send(p, text(ev.o));
	HANDLE proc, job;
	{
		std::lock_guard<std::mutex> l(mu_);
		proc = p->proc, job = p->job;
		p->proc = p->job = nullptr;
	}
	if (proc && WaitForSingleObject(proc, SHUTDOWN_MS) == WAIT_TIMEOUT)
		TerminateJobObject(job, 1);
	end_reader(p); // a copy of its channel elsewhere keeps no reader of ours
	if (proc)
		CloseHandle(proc);
	if (job)
		CloseHandle(job);
}

// ---------------------------------------------------------------------
// The channel

void Providers::send(const P &p, const std::string &msg, unsigned launch)
{
	std::lock_guard<std::mutex> w(p->write);
	if (!p->chan || p->deaf || (launch && p->chan_launch != launch))
		return; // gone, not reading, or an old start's channel
	uint64_t t0 = GetTickCount64();
	bool sent = channel_write(p->chan, msg.data(), (DWORD)msg.size(), SEND_MS);
	uint64_t took = GetTickCount64() - t0;
	// events; a reply is logged with its request
	if (!launch)
		note(p, "-> " + summary(msg) +
				(took >= 100 ? " (" + std::to_string(took) + " ms to write)" : ""));
	if (!sent) {
		p->deaf = true; // it does not read: no more waits on it
		note(p, "it does not read: nothing more is sent to it");
	}
}

void Providers::note(const P &p, const std::string &line)
{
	control_provider_line(control_, line.c_str(), p->sid.c_str());
}

void Providers::end_reader(const P &p)
{
	std::lock_guard<std::mutex> w(p->write);
	if (p->chan)
		CancelIoEx(p->chan, nullptr); // open while set: its reader clears it, then closes it
}

bool Providers::live_locked(const P &p, unsigned launch) const
{
	return !quitting_ && p == current_ && p->launch == launch;
}

// The tunnel as phost sees it, for @p
struct ph_tunnel Providers::tunnel_locked(const P &p)
{
	struct tunnel_info t;
	control_tunnel(control_, &t);
	struct ph_tunnel r = {};
	r.state = t.state == TUNNEL_CONNECTED	 ? PH_UP
		  : t.state == TUNNEL_CONNECTING ? PH_CONNECTING
						  : PH_DOWN;
	r.owner = t.state == TUNNEL_DISCONNECTED		 ? PH_NOBODY
		  : t.managed && t.owner == p->sid ? PH_SELF
						   : PH_OTHER;
	r.starting = p->starting || p->next;
	return r;
}

// Its requests until the channel closes; then it is of no use, and goes
void Providers::reader(P p, HANDLE chan, unsigned launch)
{
	try {
		std::vector<char> buf(PROVIDER_MAX);
		for (;;) {
			DWORD n = 0;
			if (!channel_read(chan, buf.data(), (DWORD)buf.size(), &n, INFINITE))
				break;
			std::string msg(buf.data(), n);
			// the profile check, the slow part, before the lock
			const char *body;
			size_t blen;
			ph_body(msg.data(), msg.size(), &body, &blen);
			std::string profile_error = blen ? check_profile(std::string(body, blen)) : "";
			std::string reply;
			{
				std::lock_guard<std::mutex> l(mu_);
				if (live_locked(p, launch))
					reply = handle_locked(p, msg,
							      profile_error.empty() ? nullptr
										    : profile_error.c_str());
				else
					reply = "id=" + Msg::decode(msg).get("id").substr(0, 32) +
						"\nstatus=error\nerrno=ESHUTDOWN\nmessage=stopping\n";
			}
			if (!reply.empty()) // a read's comes when it is done
				send(p, reply, launch);
		}
	} catch (...) {
		// out of memory: as a closed channel
	}
	{
		std::lock_guard<std::mutex> w(p->write);
		if (p->chan == chan)
			p->chan = nullptr;
	}
	CloseHandle(chan);
	std::lock_guard<std::mutex> l(mu_);
	if (live_locked(p, launch) && p->job)
		TerminateJobObject(p->job, 1); // the watcher starts it again
}

std::string Providers::handle_locked(const P &p, const std::string &msg, const char *profile_error)
{
	struct ph_tunnel t = tunnel_locked(p);
	struct ph_reply r;
	ph_request(&p->host, msg.data(), msg.size(), &t, profile_error, GetTickCount64(), &r);
	std::string reply = text(r.text);
	Msg rm = Msg::decode(reply);
	std::string refused = rm.get("status") == "error"
				      ? " (refused: " + rm.get("errno") + " " + rm.get("message") + ")"
				      : "";
	if (r.log[0])
		note(p, r.log); // its own line
	else if (Msg::decode(msg).get("op") != "log" || !refused.empty())
		note(p, "<- " + summary(msg) + refused);
	if (r.action == PH_START) {
		p->next = std::string(r.profile, r.profile_len); // over an older one
		work_.notify_one();
	} else if (r.action == PH_STOP) {
		cancel_locked(p);
	} else if (r.action == PH_READ_DISK) {
		read_disk_locked(p, r.read);
	}
	return reply;
}

// op=disk-encryption: Disk reads it on its own thread, maybe from a read
// of the last seconds; phost drops an answer that comes too late
void Providers::read_disk_locked(const P &p, uint32_t read)
{
	disk_.ask([this, p, read](const DiskRead &d) {
		std::vector<struct ph_volume> v;
		std::string said = d.err.empty() ? "" : " " + d.err;
		for (auto &x : d.volumes) {
			v.push_back({x.name.c_str(), x.system ? 1 : 0, x.protection, x.conversion,
				     x.error.empty() ? nullptr : x.error.c_str()});
			said += " " + x.name +
				(x.error.empty() ? " protection=" + std::to_string(x.protection) +
							   " conversion=" + std::to_string(x.conversion)
						 : " " + x.error);
		}
		auto o = std::make_unique<Out<PH_READ_MAX>>(); // 24 KiB, off the stack
		{
			std::lock_guard<std::mutex> l(mu_);
			ph_read_done(&p->host, read, d.err.empty() ? nullptr : d.err.c_str(),
				     v.data(), v.size(), &o->o);
		}
		if (!o->o.len || o->o.failed)
			return; // dropped: phost answered itself, or a newer read is under way
		note(p, "disk encryption:" + (said.empty() ? std::string(" no volumes") : said));
		send(p, text(o->o));
	});
}

void Providers::cancel_locked(const P &p)
{
	p->next.reset();
	p->give_up = true;
	control_disconnect_managed(control_, p->sid.c_str());
}

// The worker: the newest profile in the current provider's slot, started;
// over its own tunnel, after that one has gone, waited for without mu_
void Providers::work()
{
	std::unique_lock<std::mutex> l(mu_);
	for (;;) {
		work_.wait(l, [&] { return quitting_ || (current_ && current_->next); });
		if (quitting_)
			return;
		P p = current_;
		std::string profile = std::move(*p->next);
		p->next.reset();
		p->give_up = false;
		p->starting = true;
		uint64_t since = GetTickCount64();
		std::string why;
		// given up on: a cancel, a newer profile, the user gone, the service stopping
		while (p == current_ && !quitting_ && !p->give_up && !p->next) {
			struct tunnel_info t;
			control_tunnel(control_, &t);
			if (t.state == TUNNEL_DISCONNECTED) {
				char err[CONTROL_ERR];
				if (control_connect_managed(control_, profile.data(), profile.size(),
							    p->sid.c_str(), err, sizeof(err)))
					ph_tunnel_up(&p->host);
				else
					why = err;
				break;
			}
			if (!(t.managed && t.owner == p->sid)) {
				why = "another tunnel is up";
				break;
			}
			if (GetTickCount64() - since > REPLACE_MS) {
				why = "the old tunnel did not stop";
				break;
			}
			// its own, still there: stopped, and waited for
			if (t.state != TUNNEL_DISCONNECTING)
				control_disconnect_managed(control_, p->sid.c_str());
			l.unlock();
			Sleep(100);
			l.lock();
		}
		p->starting = false;
		if (why.empty())
			continue;
		Out<> o;
		struct ph_tunnel t = tunnel_locked(p);
		ph_tunnel_failed(&p->host, &t, why.c_str(), &o.o);
		std::string ev = text(o.o);
		l.unlock();
		send(p, ev);
		l.lock();
	}
}

// Whose provider runs, its restarts and kills, the tunnel's changes
void Providers::watch()
{
	HANDLE ev[] = {quit_, change_};
	while (WaitForMultipleObjects(2, ev, FALSE, 500) != WAIT_OBJECT_0) {
		// every tick, not only on a notice: one may come before we listen
		follow_users();
		P p;
		{
			std::lock_guard<std::mutex> l(mu_);
			p = current_;
			if (p) {
				uint64_t now = GetTickCount64();
				if (p->proc && WaitForSingleObject(p->proc, 0) == WAIT_OBJECT_0) {
					next_backoff(p->backoff, now - p->started_at);
					p->restart_at = now + p->backoff;
					DWORD code = 0;
					GetExitCodeProcess(p->proc, &code);
					note(p, "it exited with code " + std::to_string(code) +
							"; started again in " +
							std::to_string(p->backoff / 1000) + " s");
					CloseHandle(p->proc), p->proc = nullptr;
					CloseHandle(p->job), p->job = nullptr;
					ph_restarted(&p->host);
					p->next.reset(); // a profile it gave, not started yet
					end_reader(p);
				}
				if (!p->proc && p->restart_at && now >= p->restart_at)
					launch_locked(p);
			}
		}
		if (!p)
			continue;
		std::vector<std::string> events;
		{
			std::lock_guard<std::mutex> l(mu_);
			// a sign-in that timed out: the provider stops it
			Out<> o, late;
			ph_tick(&p->host, GetTickCount64(), &o.o, &late.o);
			if (o.o.len) {
				note(p, "no word from it on the sign-in in " +
						std::to_string(PH_BUSY_MS / 60000) +
						" minutes: signed out (timeout)");
				events.push_back(text(o.o));
			}
			// a read with no answer: ETIMEDOUT
			if (late.o.len && !late.o.failed) {
				note(p, "disk encryption: no answer in " +
						std::to_string(PH_READ_MS / 1000) + " s (ETIMEDOUT)");
				events.push_back(text(late.o));
			}
			// a start under way is not the provider's to see: the
			// worker tells a failure, and the next tick the outcome
			struct ph_tunnel t = tunnel_locked(p);
			struct tunnel_info st;
			control_tunnel(control_, &st);
			if (t.owner == PH_SELF)
				self_epoch_ = st.epoch;
			// a tunnel that came and went between two ticks is a change too
			std::string key = std::to_string(t.state) + " " + std::to_string(t.owner) + " " +
					  std::to_string(st.epoch);
			if (!p->starting && !p->next && key != last_tunnel_) {
				last_tunnel_ = key;
				// its tunnel ended by itself: the GUI says why
				if (st.died && st.died == self_epoch_ && t.owner == PH_NOBODY) {
					self_epoch_ = 0;
					ph_tunnel_failed(&p->host, &t, st.died_why, &o.o);
				} else {
					ph_event_tunnel(&t, &o.o);
				}
				events.push_back(text(o.o));
			}
		}
		for (auto &e : events)
			send(p, e);
	}
}

// ---------------------------------------------------------------------
// The GUI

bool Providers::mine_locked(const Caller &c) const
{
	return current_ && !c.sid.empty() && current_->sid == c.sid;
}

bool Providers::has(const Caller &c)
{
	std::lock_guard<std::mutex> l(mu_);
	return mine_locked(c);
}

void Providers::status(const Caller &c, Msg &m)
{
	if (program_.empty())
		return; // vanilla
	std::lock_guard<std::mutex> l(mu_);
	if (!mine_locked(c)) {
		// set up, for another user; or for nobody, as none is signed in
		// where it could run (seat.h)
		m.set("managed", current_ ? "other" : "unavailable");
		return;
	}
	Out<PH_STATUS_MAX> o;
	ph_status(&current_->host, GetTickCount64(), &o.o);
	for (auto &f : Msg::decode(text(o.o)).fields)
		m.fields.push_back(f);
	// the user's own tunnel, managed or connected by hand, is theirs
	struct tunnel_info t;
	control_tunnel(control_, &t);
	m.set("tunnel-owner", t.state == TUNNEL_DISCONNECTED ? "none" : t.owner == c.sid ? "self" : "other");
}

Msg Providers::press(const std::string &action, const Caller &c)
{
	if (action == "disconnect")
		return disconnect(c);
	P p;
	std::string ev, why;
	{
		std::lock_guard<std::mutex> l(mu_);
		if (program_.empty() || !mine_locked(c))
			return proto::error(program_.empty() ? "no provider is set up"
					    : current_	   ? "another user has this VPN"
							   : "this VPN is not available in this session");
		p = current_;
		struct ph_tunnel t = tunnel_locked(p);
		struct ph_reply r;
		ph_press(&p->host, action.c_str(), &t, GetTickCount64(), &r);
		std::string refusal_text = refusal(r.text);
		note(p, "the user pressed " + action +
				(refusal_text.empty() ? "" : " (refused: " + refusal_text + ")"));
		if (r.action == PH_STOP)
			cancel_locked(p);
		why = refusal(r.text);
		ev = text(r.event);
	}
	if (!ev.empty())
		send(p, ev);
	return why.empty() ? proto::ok() : proto::error(why);
}

Msg Providers::disconnect(const Caller &c)
{
	char err[CONTROL_ERR];
	if (program_.empty())
		return control_disconnect(control_, c.who(), nullptr, err, sizeof(err))
			       ? proto::ok()
			       : proto::error(err);
	P p;
	Msg r;
	std::string ev;
	{
		std::lock_guard<std::mutex> l(mu_);
		p = current_;
		bool starting = p && (p->starting || p->next);
		// what was stopped, decided under the control's lock
		struct tunnel_info stopped;
		bool ok = control_disconnect(control_, c.who(), &stopped, err, sizeof(err));
		r = ok ? proto::ok() : proto::error(err);
		bool mine = p && p->sid == c.sid;
		bool its = p && ok && stopped.state != TUNNEL_DISCONNECTED && stopped.managed &&
			   stopped.owner == p->sid;
		// the provider's user, or a manager stopping its tunnel; another
		// user's own tunnel is none of its business
		if (!mine && !its)
			return r;
		struct ph_tunnel t = {PH_DOWN, its ? PH_SELF : PH_NOBODY, starting};
		note(p, "the user pressed disconnect");
		struct ph_reply pr;
		ph_press(&p->host, "disconnect", &t, GetTickCount64(), &pr);
		cancel_locked(p);
		ev = text(pr.event);
	}
	if (!ev.empty())
		send(p, ev);
	return r;
}
