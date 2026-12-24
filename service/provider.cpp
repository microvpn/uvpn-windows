// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "provider.h"

#include <wtsapi32.h>

#include <memory>
#include <vector>

#include "channel.h"
#include "profiles.h"
#include "provider_launch.h"
#include "seat.h"
#include "util.h"

using proto::Msg;

namespace {

constexpr DWORD PROVIDER_MAX = 1024 * 1024 + 4096; // a message: a profile, and its keys
constexpr DWORD SEND_MS = 2000;
constexpr DWORD TICK_MS = 500;
constexpr size_t EVENTS_MAX = 32; // waiting for the watcher
constexpr DWORD SHUTDOWN_MS = 5000;  // to exit, after ev=shutdown
constexpr uint64_t BACKOFF_MAX = 60000;
#ifndef PROVIDER_REPLACE_MS
#define PROVIDER_REPLACE_MS 30000 // for the old tunnel to go, in a replace
#endif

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
	read.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	request.resize(PROVIDER_MAX);
}

Providers::Provider::~Provider()
{
	CloseHandle(read.hEvent);
}

// ---------------------------------------------------------------------
// Lifetime

void Providers::start()
{
	wchar_t program[MAX_PATH];
	if (!provider_program(program))
		return; // vanilla: nothing to start, nothing to watch
	program_ = program;
	quit_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
	wake_ = CreateEventW(nullptr, FALSE, FALSE, nullptr); // set: there are events to send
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
	{
		std::lock_guard<std::mutex> l(mu_);
		quitting_ = true;
		if (current_)
			cancel_locked(current_); // the tunnel first, now
	}
	SetEvent(quit_);
	work_.notify_all();
	watcher_.join();
	worker_.join();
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
	struct seat *all;
	int n;
	bool read = seat_list(&all, &n, keep);
	const struct seat *s = seat_pick(all, n, WTSGetActiveConsoleSessionId(), keep, keep_sid.c_str());
	DWORD id = s ? s->id : 0;
	std::string sid = s ? s->sid : "";
	free(all);
	if (!read && ++unread_ < 10)
		return;
	unread_ = 0;
	P old, p;
	{
		std::lock_guard<std::mutex> l(mu_);
		bool same = current_ ? current_->session == id && current_->sid == sid : sid.empty();
		if (quitting_ || same)
			return;
		old = current_;
		if (old)
			cancel_locked(old);
		if (!sid.empty()) {
			p = std::make_shared<Provider>();
			p->session = id;
			p->sid = sid;
		}
		current_ = p;
	}
	if (p)
		launch(p); // first: the old one may not read what it is told
	if (old)
		leave(old);
}

void Providers::launch(const P &p)
{
	uint64_t now = GetTickCount64();
	struct provider_proc u;
	char why[400];
	p->restart_at = 0;
	if (!provider_launch(program_.c_str(), p->session, p->sid.c_str(), &u, why, sizeof(why))) {
		next_backoff(p->backoff, 0);
		p->restart_at = now + p->backoff;
		if (!why[0])
			return; // signed out meanwhile: follow_users() sees
		event_log(EVENTLOG_ERROR_TYPE, L"uvpn-service: cannot start the provider " + program_ +
						       L": " + util::widen(why));
		note(p, std::string("cannot start it: ") + why + "; again in " +
				std::to_string(p->backoff / 1000) + " s");
		return;
	}
	p->proc = u.proc;
	p->job = u.job;
	p->chan = u.chan;
	p->deaf = false;
	p->started_at = now;
	last_tunnel_.clear(); // a new process hears where the tunnel stands
	{
		std::lock_guard<std::mutex> l(mu_);
		ph_restarted(&p->host);
	}
	note(p, "started " + util::narrow(program_) + ", process " + std::to_string(u.pid) + ", in " +
			std::to_string(GetTickCount64() - now) + " ms");
	read_next(p);
}

// It exited by itself, or was ended for a lost channel
void Providers::exited(const P &p)
{
	uint64_t now = GetTickCount64();
	DWORD code = 0;
	GetExitCodeProcess(p->proc, &code);
	next_backoff(p->backoff, now - p->started_at);
	p->restart_at = now + p->backoff;
	note(p, "it exited with code " + std::to_string(code) + "; started again in " +
			std::to_string(p->backoff / 1000) + " s");
	end(p);
	std::lock_guard<std::mutex> l(mu_);
	ph_restarted(&p->host);
	p->next.reset(); // a profile it gave, not started yet
}

// @p is no longer current.  One that still leaves has no more time
void Providers::leave(const P &p)
{
	if (leaving_)
		end(leaving_);
	leaving_ = nullptr;
	if (!p->proc)
		return;
	send_events(p); // the user's last presses: a sign-out, say
	Out<> ev;
	ph_event_shutdown(&ev.o);
	send(p, text(ev.o));
	p->kill_at = GetTickCount64() + SHUTDOWN_MS;
	leaving_ = p;
}

void Providers::end(const P &p)
{
	close_channel(p, true);
	if (!p->proc)
		return;
	TerminateJobObject(p->job, 1); // it, if it still runs, and what it started
	CloseHandle(p->job);
	CloseHandle(p->proc);
	p->job = p->proc = nullptr;
}

// ---------------------------------------------------------------------
// The channel

void Providers::read_next(const P &p)
{
	if (!channel_read_begin(p->chan, &p->read, p->request.data(), (DWORD)p->request.size()))
		close_channel(p, false);
}

// Without its channel it is of no use: ended, and started again.  @reading:
// a read is under way
void Providers::close_channel(const P &p, bool reading)
{
	if (!p->chan)
		return;
	channel_close(p->chan, reading ? &p->read : nullptr);
	p->chan = nullptr;
	TerminateJobObject(p->job, 1);
}

void Providers::send(const P &p, const std::string &msg, bool reply)
{
	if (!p->chan || p->deaf)
		return;
	uint64_t t0 = GetTickCount64();
	bool sent = channel_write(p->chan, msg.data(), (DWORD)msg.size(), SEND_MS);
	uint64_t took = GetTickCount64() - t0;
	if (!reply) // that is logged with its request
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

void Providers::tell_locked(const P &p, std::string event)
{
	if (event.empty())
		return;
	if (p->events.size() == EVENTS_MAX) {
		note(p, "too many events for it: one is dropped");
		return;
	}
	p->events.push_back(std::move(event));
	SetEvent(wake_);
}

void Providers::send_events(const P &p)
{
	std::vector<std::string> events;
	{
		std::lock_guard<std::mutex> l(mu_);
		events.swap(p->events);
	}
	for (auto &e : events)
		send(p, e);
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

void Providers::serve(const P &p)
{
	DWORD n;
	if (!channel_read_end(p->chan, &p->read, &n)) {
		close_channel(p, false);
		return;
	}
	std::string msg(p->request.data(), n), reply;
	// the profile check, the slow part, before the lock
	const char *body;
	size_t blen;
	ph_body(msg.data(), msg.size(), &body, &blen);
	std::string profile_error = blen ? check_profile(std::string(body, blen)) : "";
	{
		std::lock_guard<std::mutex> l(mu_);
		if (p == current_ && !quitting_)
			reply = handle_locked(p, msg, profile_error.empty() ? nullptr : profile_error.c_str());
		else
			reply = "id=" + Msg::decode(msg).get("id").substr(0, 32) +
				"\nstatus=error\nerrno=ESHUTDOWN\nmessage=stopping\n";
	}
	if (!reply.empty()) // a disk read's comes when it is done
		send(p, reply, true);
	read_next(p);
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
		disk_for_ = p; // over an older one: phost has given that up
		disk_read_ = r.read;
		disk_ask(&disk_);
	}
	return reply;
}

// The disks were read, maybe some seconds ago; phost drops an answer that
// comes too late
void Providers::answer_disk()
{
	auto a = std::make_unique<struct disk_answer>(); // and 24 KiB: off the stack
	auto o = std::make_unique<Out<PH_READ_MAX>>();
	struct ph_volume v[DISK_VOLUMES];
	std::string said;
	P p;

	disk_last(&disk_, a.get());
	said = a->err[0] ? std::string(" ") + a->err : a->n ? "" : " no volumes";
	for (int i = 0; i < a->n; i++) {
		const struct disk_volume &x = a->v[i];
		v[i] = {x.name, x.system, x.protection, x.conversion, x.error[0] ? x.error : nullptr};
		said += std::string(" ") + x.name +
			(x.error[0] ? std::string(" ") + x.error
				    : " protection=" + std::to_string(x.protection) +
					      " conversion=" + std::to_string(x.conversion));
	}
	{
		std::lock_guard<std::mutex> l(mu_);
		p = std::move(disk_for_);
		disk_for_ = nullptr;
		if (!p)
			return;
		ph_read_done(&p->host, disk_read_, a->err[0] ? a->err : nullptr, v, a->n, &o->o);
	}
	if (!o->o.len || o->o.failed)
		return; // dropped: phost answered itself, or a newer read is under way
	note(p, "disk encryption:" + said);
	send(p, text(o->o));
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
			if (GetTickCount64() - since > PROVIDER_REPLACE_MS) {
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
		tell_locked(p, text(o.o));
	}
}

// Every TICK_MS: whose provider runs, its restart, and what it is told of the
// tunnel.  The users not only on a notice: one may come before we listen
void Providers::tick()
{
	follow_users();
	P p = current_; // only this thread changes it
	if (!p)
		return;
	if (!p->proc && p->restart_at && GetTickCount64() >= p->restart_at) {
		send_events(p); // to nobody: they are not for the new one
		launch(p);
	}
	{
		std::lock_guard<std::mutex> l(mu_);
		// a sign-in that timed out: the provider stops it
		Out<> o, late;
		ph_tick(&p->host, GetTickCount64(), &o.o, &late.o);
		if (o.o.len) {
			note(p, "no word from it on the sign-in in " +
					std::to_string(PH_BUSY_MS / 60000) +
					" minutes: signed out (timeout)");
			tell_locked(p, text(o.o));
		}
		// a read with no answer: ETIMEDOUT
		if (late.o.len && !late.o.failed) {
			note(p, "disk encryption: no answer in " +
					std::to_string(PH_READ_MS / 1000) + " s (ETIMEDOUT)");
			tell_locked(p, text(late.o));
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
			tell_locked(p, text(o.o));
		}
	}
	send_events(p);
}

// Until the service stops, and the last provider has gone
void Providers::watch()
{
	uint64_t tick_at = 0;
	bool quit = false;
	while (!quit || leaving_) {
		// a request comes before its sender's exit; one that floods us
		// holds up neither what is before it nor what the clock does
		HANDLE h[8] = {quit_, change_, wake_, disk_.done};
		P cur = current_, old = leaving_;
		DWORD n = 4, cur_read = 8, old_read = 8, cur_exit = 8, old_exit = 8;
		if (cur && cur->chan)
			h[cur_read = n++] = cur->read.hEvent;
		if (old && old->chan)
			h[old_read = n++] = old->read.hEvent;
		if (cur && cur->proc)
			h[cur_exit = n++] = cur->proc;
		if (old)
			h[old_exit = n++] = old->proc;

		uint64_t now = GetTickCount64(), until = tick_at;
		if (old && (quit || old->kill_at < until))
			until = old->kill_at;
		DWORD w = WaitForMultipleObjects(n, h, FALSE, until > now ? (DWORD)(until - now) : 0);
		if (w == 0) {
			quit = true;
			{
				std::lock_guard<std::mutex> l(mu_);
				current_ = nullptr;
			}
			if (cur)
				leave(cur);
			continue;
		}
		if (w == 1)
			tick_at = 0;
		else if (w == 2 && cur)
			send_events(cur);
		else if (w == 3)
			answer_disk();
		else if (w == cur_read)
			serve(cur);
		else if (w == old_read)
			serve(old);
		else if (w == cur_exit)
			exited(cur);

		now = GetTickCount64();
		if (old && (w == old_exit || now >= old->kill_at)) {
			end(old);
			leaving_ = nullptr;
		}
		if (!quit && now >= tick_at) {
			tick();
			tick_at = GetTickCount64() + TICK_MS;
		}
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
	std::string why;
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
		tell_locked(p, text(r.event));
	}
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
		tell_locked(p, text(pr.event));
	}
	return r;
}
