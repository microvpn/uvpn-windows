// SPDX-License-Identifier: MPL-2.0
// Tests for the session (control.h): how a tunnel starts and, above all,
// each way it ends, with a stand-in for uvpn (session_child.c) and for the
// network (session_fakes.cpp).  "uvpn-session-test NAME" runs one test;
// "meson test" runs each as a process of its own, at the same time.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "session_fakes.h"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>

#include "caller.h"
#include "profiles.h"
#include "proto.h"
#include "session_child.h"
#include "tunnel.h" // for its netwatch

namespace {

int g_failed;

#define CHECK(cond)                                                                       \
	do {                                                                              \
		if (!(cond)) {                                                            \
			g_failed++;                                                       \
			fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__,  \
				#cond);                                                   \
		}                                                                         \
	} while (0)

const Caller USER{"S-1-5-21-1", false}, OTHER{"S-1-5-21-2", false};

// The session under test, as pipe.cpp and provider.cpp use it
struct {
	struct control *s = control_new();
	char err[CONTROL_ERR];

	proto::Msg result(bool ok) { return ok ? proto::ok() : proto::error(err); }
	proto::Msg connect(const std::string &name, const Caller &c)
	{
		return result(control_connect(s, name.c_str(), c.who(), err, sizeof(err)));
	}
	proto::Msg connect_managed(const std::string &text, const std::string &sid)
	{
		return result(control_connect_managed(s, text.data(), text.size(), sid.c_str(), err,
						      sizeof(err)));
	}
	proto::Msg disconnect(const Caller &c)
	{
		return result(control_disconnect(s, c.who(), nullptr, err, sizeof(err)));
	}
	proto::Msg cr_response(const std::string &text, const Caller &c)
	{
		return result(control_cr_response(s, text.data(), text.size(), c.who(), err,
						  sizeof(err)));
	}
	proto::Msg status(const Caller &c)
	{
		char *text = control_status(s, c.who());
		proto::Msg m = proto::Msg::decode(text);
		free(text);
		return m;
	}
	std::string log(const Caller &c)
	{
		uint64_t next, epoch;
		char *text = control_log(s, 0, 0, c.who(), &next, &epoch);
		std::string t = text;
		free(text);
		return t;
	}
	tunnel_info tunnel()
	{
		tunnel_info t;
		control_tunnel(s, &t);
		return t;
	}
} session;

std::string state() { return session.status(USER).get("state"); }
std::string log_text() { return session.log(USER); }
bool logged(const char *text) { return log_text().find(text) != std::string::npos; }

// @cond within @ms: how long it took, or -1
template <class F> int wait_for(int ms, F cond)
{
	ULONGLONG t0 = GetTickCount64();
	while (!cond()) {
		if (GetTickCount64() - t0 > (ULONGLONG)ms)
			return -1;
		Sleep(10);
	}
	return (int)(GetTickCount64() - t0);
}

int wait_state(const char *s, int ms)
{
	return wait_for(ms, [&] { return state() == s; });
}

// Connect, with uvpn behaving as @scenario
void connect(const char *scenario)
{
	std::ofstream(profile_path(scenario)) << scenario;
	proto::Msg r = session.connect(scenario, USER);
	if (!r.ok())
		fprintf(stderr, "connect: %s\n", r.get("error").c_str());
	CHECK(r.ok());
	CHECK(wait_for(1000, [] { return fake_begun == 1; }) >= 0);
}

// Gone, and the network undone, once
void check_ended()
{
	CHECK(state() == "disconnected");
	CHECK(fake_ended == 1);
	CHECK(session.status(USER).get("peer").empty());
	CHECK(logged("uvpn exited with code"));
}

// Why it ended is not known: what it said last, long after its start, is not
// the reason
bool died_unexpectedly()
{
	return std::string(session.tunnel().died_why).rfind("uvpn stopped unexpectedly", 0) == 0;
}

void test_disconnect()
{
	connect("polite");
	CHECK(wait_state("connected", 5000) >= 0);
	CHECK(!session.disconnect(OTHER).ok()); // not theirs
	CHECK(session.log(OTHER).empty());
	CHECK(state() == "connected");
	CHECK(session.disconnect(USER).ok());
	CHECK(wait_state("disconnected", 5000) >= 0);
	check_ended();
	CHECK(logged("goodbye"));
	CHECK(session.tunnel().died == 0); // asked to
}

// No server up: uvpn is ended at once
void test_cancel()
{
	connect("never-up");
	Sleep(300);
	CHECK(state() == "connecting");
	CHECK(session.disconnect(USER).ok());
	CHECK(wait_state("disconnected", 3000) >= 0);
	check_ended();
	CHECK(session.tunnel().died == 0);
}

// 15 s to stop, then it is killed
void test_ignores_stop()
{
	connect("ignores-stop");
	CHECK(wait_state("connected", 5000) >= 0);
	CHECK(session.disconnect(USER).ok());
	CHECK(state() == "disconnecting");
	int took = wait_state("disconnected", 20000);
	CHECK(took >= 14000 && took <= 18000);
	check_ended();
	CHECK(session.tunnel().died == 0);
}

// A server's question goes to the owner, their answer to uvpn; an empty one too
void test_asks()
{
	auto asked = [] { return session.status(USER).get("auth-challenge") == "code?"; };
	connect("asks");
	CHECK(wait_for(5000, asked) >= 0);
	CHECK(session.status(OTHER).get("auth").empty());
	CHECK(!session.cr_response("1", OTHER).ok());
	CHECK(!session.cr_response("1\nev=shutdown", USER).ok());
	CHECK(!session.cr_response(std::string("1\0", 2), USER).ok());
	CHECK(!session.cr_response(std::string(512, '1'), USER).ok());
	const std::string longest(511, '1');
	CHECK(session.cr_response(longest, USER).ok());
	CHECK(wait_for(5000, [&] { return logged(("got ev=cr-response|text=" + longest + "|\n").c_str()); }) >= 0);
	CHECK(wait_for(5000, asked) >= 0);
	CHECK(session.cr_response("", USER).ok());
	CHECK(wait_for(2000, [] { return logged("got ev=cr-response|text=|\n"); }) >= 0);
	CHECK(!session.cr_response("1", USER).ok()); // nothing asked now
	CHECK(session.disconnect(USER).ok());
	CHECK(wait_state("disconnected", 5000) >= 0);
	check_ended();
}

// It asks without end: a stop and its deadline are not held up
void test_floods()
{
	connect("floods");
	CHECK(wait_state("connected", 5000) >= 0);
	Sleep(300);
	ULONGLONG t0 = GetTickCount64();
	CHECK(session.disconnect(USER).ok());
	CHECK(GetTickCount64() - t0 < 1000);
	int took = wait_state("disconnected", 20000);
	CHECK(took >= 14000 && took <= 18000);
	check_ended();
}

// The same before a server is up, where a stop is a cancel
void test_floods_early()
{
	connect("floods-early");
	Sleep(300);
	CHECK(session.disconnect(USER).ok());
	CHECK(wait_state("disconnected", 3000) >= 0);
	check_ended();
}

// A message too large is the end of its channel
void test_too_large()
{
	connect("too-large");
	CHECK(wait_state("disconnected", 8000) >= 0);
	check_ended();
	CHECK(logged("message from uvpn too large"));
}

// While a tunnel is up: the network changes, a Remote Desktop peer comes
void test_network()
{
	CHECK(netwatch_start(&session.s->watch, false) == NO_ERROR);
	connect("polite");
	CHECK(wait_state("connected", 5000) >= 0);
	netwatch_note(&session.s->watch, NET_LUID{1}, MibAddInstance);
	CHECK(wait_for(4000, [] { return fake_net_changes == 1; }) >= 0);
	fake_rdp = 1;
	CHECK(wait_for(3000, [] { return fake_rdp_sets == 1; }) >= 0);
	Sleep(1500);
	CHECK(fake_net_changes == 1 && fake_rdp_sets == 1); // each once
	CHECK(session.disconnect(USER).ok());
	CHECK(wait_state("disconnected", 5000) >= 0);
}

// The service stops though a call to Windows hangs
void test_shutdown_stuck()
{
	fake_apply_ms = 60000;
	connect("net-set");
	CHECK(wait_for(5000, [] { return fake_applying.load(); }) >= 0);
	ULONGLONG t0 = GetTickCount64();
	control_stop_waiting(session.s);
	control_shutdown(session.s);
	CHECK(GetTickCount64() - t0 < 20000 && fake_applying);
}

// Without its channel uvpn has 3 s to exit, then it is killed
void test_closes_channel()
{
	connect("closes-channel");
	int took = wait_state("disconnected", 8000);
	CHECK(took >= 2500 && took <= 6000);
	check_ended();
	CHECK(session.tunnel().died != 0); // by itself
	CHECK(died_unexpectedly());
}

// Asked to stop meanwhile, it has no longer
void test_stop_without_channel()
{
	connect("closes-channel");
	Sleep(500);
	CHECK(session.disconnect(USER).ok());
	int took = wait_state("disconnected", 20000);
	CHECK(took >= 0 && took <= 6000);
	check_ended();
}

// Its replies fill the channel: killed, not waited for
void test_never_reads()
{
	connect("never-reads");
	CHECK(wait_state("disconnected", 10000) >= 0);
	check_ended();
	CHECK(logged("does not read its channel"));
	CHECK(session.tunnel().died != 0);
	CHECK(died_unexpectedly());
}

void test_slow_net_set()
{
	fake_apply_ms = 2000;
	connect("net-set");
	CHECK(wait_for(5000, [] { return fake_applying.load(); }) >= 0);
	ULONGLONG t0 = GetTickCount64();
	CHECK(logged("connecting net-set")); // the log does not wait for it
	CHECK(GetTickCount64() - t0 < 1000 && fake_applying);
	// nor does what uvpn prints meanwhile
	CHECK(wait_for(1000, [] { return logged("asked for a net-set"); }) >= 0);
	CHECK(fake_applying);
	t0 = GetTickCount64();
	session.status(USER); // nor does the status
	CHECK(GetTickCount64() - t0 < 500 && fake_applying);
	CHECK(wait_state("connected", 5000) >= 0);
	CHECK(logged("network settings took"));
	CHECK(session.status(USER).get("dns-block") == "1");
	CHECK(session.disconnect(USER).ok());
	CHECK(wait_state("disconnected", 5000) >= 0);
	check_ended();
}

// Disconnect while a net-set is being applied: it ends once that is done
void test_cancel_in_net_set()
{
	fake_apply_ms = 2000;
	connect("net-set");
	CHECK(wait_for(5000, [] { return fake_applying.load(); }) >= 0);
	ULONGLONG t0 = GetTickCount64();
	CHECK(session.disconnect(USER).ok());
	CHECK(state() == "disconnecting"); // seen at once
	CHECK(GetTickCount64() - t0 < 500 && fake_applying);
	CHECK(!session.connect("net-set", USER).ok());
	CHECK(wait_state("disconnected", 6000) >= 0);
	CHECK(!fake_applying); // the network is never undone under it
	check_ended();
}

// It ended by itself: a disconnect while that is cleaned up changes nothing
void test_disconnect_after_crash()
{
	fake_end_ms = 1000;
	connect("crashes");
	CHECK(wait_for(5000, [] { return fake_ended == 1; }) >= 0);
	CHECK(state() == "connected");
	CHECK(session.disconnect(USER).ok());
	CHECK(state() == "disconnecting");
	CHECK(wait_state("disconnected", 5000) >= 0);
	check_ended();
	CHECK(session.tunnel().died != 0);
	CHECK(died_unexpectedly());
}

// All it said is in the log, the last line too, and why it ended
void test_last_lines()
{
	connect("last-lines");
	CHECK(wait_state("disconnected", 8000) >= 0);
	check_ended();
	CHECK(logged("line 0\n"));
	CHECK(logged("line 2999\n"));
	CHECK(logged("reading the key failed\n"));
	CHECK(logged("exited with code 3"));
	CHECK(std::string(session.tunnel().died_why) ==
	      "reading the key failed (uvpn stopped). See Show log.");
}

// Refused at start: its last two lines say why
void test_refuses()
{
	connect("refuses");
	CHECK(wait_state("disconnected", 5000) >= 0);
	check_ended();
	CHECK(std::string(session.tunnel().died_why) ==
	      "line 3: bad option (uvpn stopped). See Show log.");
}

// The service stops with a tunnel up: shutdown() returns once it is gone
void test_shutdown()
{
	control_init(session.s);
	connect("polite");
	CHECK(wait_state("connected", 5000) >= 0);
	control_stop_waiting(session.s);
	control_shutdown(session.s);
	check_ended();
	CHECK(logged("goodbye"));
}

// No tunnel starts once the service is stopping
void test_connect_while_stopping()
{
	control_stop_waiting(session.s);
	std::ofstream(profile_path("polite")) << "polite";
	CHECK(!session.connect("polite", USER).ok());
	CHECK(fake_begun == 0);
}

// A provider's tunnel: its profile is there while it lasts and gone with it,
// also when the next one starts as soon as this one says disconnected
void test_managed()
{
	const std::wstring conf = data_dir() + L"\\managed.conf";
	auto stored = [&] { return GetFileAttributesW(conf.c_str()) != INVALID_FILE_ATTRIBUTES; };
	for (int i = 1; i <= 10; i++) {
		CHECK(session.connect_managed("polite", USER.sid).ok());
		CHECK(stored());
		CHECK(!session.connect_managed("polite", USER.sid).ok());
		CHECK(wait_state("connected", 5000) >= 0);
		CHECK(session.tunnel().managed);
		CHECK(!control_disconnect_managed(session.s, OTHER.sid.c_str())); // not theirs
		CHECK(state() == "connected");
		CHECK(control_disconnect_managed(session.s, USER.sid.c_str()));
		control_disconnect_managed(session.s, USER.sid.c_str()); // again: nothing more,
									  // or it is gone already
		while (state() != "disconnected") // no pause: the next one at once
			;
		CHECK(!stored() && fake_ended == i);
		CHECK(session.tunnel().died == 0);
	}
	// a user's own tunnel is not the provider's to end
	std::ofstream(profile_path("polite")) << "polite";
	CHECK(session.connect("polite", USER).ok());
	CHECK(!session.tunnel().managed);
	CHECK(!control_disconnect_managed(session.s, USER.sid.c_str()));
	CHECK(session.disconnect(USER).ok());
	CHECK(wait_state("disconnected", 5000) >= 0);
}

// One after another, each as soon as the last is gone: none ends another
void test_reconnect()
{
	std::ofstream(profile_path("polite")) << "polite";
	for (int i = 1; i <= 20; i++) {
		CHECK(session.connect("polite", USER).ok());
		CHECK(wait_state("connected", 5000) >= 0);
		CHECK(!session.connect("polite", USER).ok());
		CHECK(session.disconnect(USER).ok());
		CHECK(session.disconnect(USER).ok()); // again: nothing more
		CHECK(wait_state("disconnected", 5000) >= 0);
		CHECK(fake_begun == i && fake_ended == i);
		CHECK(session.tunnel().died == 0);
	}
}

const struct {
	const char *name;
	void (*run)();
} TESTS[] = {
	{"disconnect", test_disconnect},
	{"cancel", test_cancel},
	{"ignores-stop", test_ignores_stop},
	{"asks", test_asks},
	{"floods-early", test_floods_early},
	{"too-large", test_too_large},
	{"network", test_network},
	{"shutdown-stuck", test_shutdown_stuck},
	{"floods", test_floods},
	{"closes-channel", test_closes_channel},
	{"stop-without-channel", test_stop_without_channel},
	{"never-reads", test_never_reads},
	{"slow-net-set", test_slow_net_set},
	{"cancel-in-net-set", test_cancel_in_net_set},
	{"disconnect-after-crash", test_disconnect_after_crash},
	{"last-lines", test_last_lines},
	{"refuses", test_refuses},
	{"reconnect", test_reconnect},
	{"managed", test_managed},
	{"shutdown", test_shutdown},
	{"connect-while-stopping", test_connect_while_stopping},
};

} // namespace

int main(int argc, char **argv)
{
	if (argc == 4 && !strcmp(argv[1], "--child"))
		return session_child((HANDLE)(uintptr_t)strtoull(argv[2], nullptr, 10), argv[3]);
	for (auto &t : TESTS) {
		if (argc != 2 || strcmp(argv[1], t.name))
			continue;
		t.run();
		if (g_failed)
			fprintf(stderr, "log:\n%s\n", log_text().substr(0, 4000).c_str());
		printf("%s: %d failed\n", t.name, g_failed);
		fflush(stdout);
		TerminateProcess(GetCurrentProcess(), g_failed != 0); // its threads still run
	}
	fprintf(stderr, "usage: uvpn-session-test NAME\n");
	return 2;
}
