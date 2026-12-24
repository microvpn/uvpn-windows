// SPDX-License-Identifier: MPL-2.0
// Tests for the provider (provider.h): its program's start, restart and end,
// the tunnel it asks for, and the user's presses, with a stand-in for the
// program (provider_child.c) and for the tunnel (provider_fakes.cpp).
// "uvpn-provider-test NAME" runs one test; "meson test" runs each as a
// process of its own, at the same time.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include <cstdio>
#include <cstring>
#include <string>
#include <thread>

#include "caller.h"
#include "proto.h"
#include "provider.h"
#include "provider_child.h"
#include "provider_fakes.h"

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

const Caller ANN{"ANN", false}, BOB{"BOB", false};

struct provider *g_provider = provider_new(nullptr);

// What the GUI does; a press's refusal, or ""
std::string press(const char *action, const Caller &c = ANN)
{
	char err[CONTROL_ERR];
	return provider_press(g_provider, action, c.who(), err, sizeof(err)) ? ""
									   : std::string("refused: ") + err;
}

std::string status(const char *field, const Caller &c = ANN)
{
	char text[PROVIDER_STATUS];
	provider_status(g_provider, c.who(), text, sizeof(text));
	return proto::Msg::decode(text).get(field);
}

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

bool has(const std::string &all, const std::string &part)
{
	return all.find(part) != std::string::npos;
}

// The @i-th program was sent @msg, within @ms
bool hears(int i, const std::string &msg, int ms = 10000)
{
	return wait_for(ms, [&] { return has(heard(i), msg); }) >= 0;
}

bool logged(const std::string &line, int ms = 10000)
{
	return wait_for(ms, [&] { return has(provider_log(), line); }) >= 0;
}

bool asks(const std::string &all, int ms = 10000)
{
	return wait_for(ms, [&] { return asked() == all; }) >= 0;
}

// The @n-th program starts within @ms
bool starts(int n, int ms = 10000)
{
	return wait_for(ms, [&] { return started() == n; }) >= 0;
}

// The service with ANN signed in, and her provider running and heard from
void start()
{
	fake_seat(1, "ANN");
	provider_start(g_provider);
	CHECK(starts(1));
	order(0, "say op=account-set|id=in|state=signed-in|user=ann|");
	CHECK(logged("op=account-set"));
}

// ... with its tunnel up
void start_with_tunnel()
{
	start();
	order(0, "say op=tunnel-up|id=1||ONE");
	CHECK(asks("connect ONE\n"));
	CHECK(hears(0, "ev=tunnel|state=up|owner=self|"));
}

// ---------------------------------------------------------------------

// The program runs as its user, and is told where the tunnel stands
void test_start()
{
	fake_seat(1, "ANN");
	provider_start(g_provider);
	CHECK(starts(1) && user_of(0) == "ANN");
	CHECK(hears(0, "ev=tunnel|state=down|owner=none|"));
	CHECK(status("managed") == "1" && status("managed", BOB) == "other");
}

// No provider set up: nothing runs, and a disconnect is the tunnel's
void test_none()
{
	fake_registered = false;
	fake_seat(1, "ANN");
	provider_start(g_provider);
	Sleep(700);
	CHECK(started() == 0 && status("managed") == "");
	CHECK(press("disconnect") == "");
	CHECK(asked() == "disconnect\n");
	provider_shutdown(g_provider);
}

void test_tunnel_up()
{
	start_with_tunnel();
	CHECK(has(heard(0), "id=1|status=ok|"));
	CHECK(status("tunnel-owner") == "self");
	order(0, "say op=tunnel-up|id=2||BAD");
	CHECK(hears(0, "id=2|status=error|errno=EINVAL|"));
	order(0, "say op=tunnel-down|id=3|reason=suspended|");
	CHECK(hears(0, "id=3|status=ok|") && asks("connect ONE\ndisconnect\n"));
}

// A new profile waits for the old tunnel to go
void test_replace()
{
	start_with_tunnel();
	fake_slow_stop = true;
	order(0, "say op=tunnel-up|id=2||TWO");
	CHECK(asks("connect ONE\ndisconnect\n"));
	order(0, "say op=tunnel-up|id=3||THREE"); // over it
	CHECK(hears(0, "id=3|status=ok|"));
	Sleep(300);
	CHECK(tunnel_state() == "stopping");
	tunnel_stopped();
	CHECK(asks("connect ONE\ndisconnect\nconnect THREE\n"));
}

// ... but not for ever
void test_replace_stuck()
{
	start_with_tunnel();
	fake_slow_stop = true;
	order(0, "say op=tunnel-up|id=2||TWO");
	CHECK(hears(0, "ev=tunnel|state=down|owner=self|error=the old tunnel did not stop|",
		    PROVIDER_REPLACE_MS + 2000));
	tunnel_stopped();
	Sleep(300);
	CHECK(asked() == "connect ONE\ndisconnect\n");
}

// A disconnect during a start, or before it: no tunnel is left.  (During it,
// the fake's own lock makes the press wait, as control.c's does)
void test_cancel()
{
	start();
	fake_connect_ms = 500;
	order(0, "say op=tunnel-up|id=1||ONE");
	CHECK(wait_for(2000, [] { return fake_connecting.load(); }) >= 0);
	CHECK(press("disconnect") == "");
	Sleep(1000);
	CHECK(tunnel_state() == "down");
	CHECK(asked() == "connect ONE\ndisconnect\n");

	order(0, "say op=tunnel-up|id=2||TWO"); // the user's hold
	CHECK(hears(0, "id=2|status=error|errno=EPERM|"));
	fake_connect_ms = 0;
	CHECK(press("connect") == "");
	order(0, "say op=tunnel-up|id=3||THREE");
	CHECK(asks("connect ONE\ndisconnect\nconnect THREE\n"));

	fake_slow_stop = true;
	order(0, "say op=tunnel-up|id=4||FOUR"); // waits for THREE to go
	CHECK(asks("connect ONE\ndisconnect\nconnect THREE\ndisconnect\n"));
	CHECK(press("disconnect") == "");
	tunnel_stopped();
	Sleep(700);
	CHECK(tunnel_state() == "down" && !has(asked(), "FOUR"));
}

// The provider hears the presses, in their order
void test_presses()
{
	start();
	CHECK(press("sign-out") == "" && press("sign-in") == "" && press("cancel") == "");
	CHECK(hears(0, "action=cancel|"));
	std::string h = heard(0);
	size_t out = h.find("ev=user|action=sign-out|"), in = h.find("ev=user|action=sign-in|"),
	       cancel = h.find("ev=user|action=cancel|");
	CHECK(out < in && in < cancel && cancel != std::string::npos);
	CHECK(press("sign-in", BOB) == "refused: another user has this VPN");
}

// A press while it is being started again is for the new one
void test_press_in_start()
{
	start();
	fake_launch_ms = 700;
	order(0, "exit 0");
	CHECK(wait_for(10000, [] { return fake_launching.load(); }) >= 0);
	CHECK(press("sign-out") == "");
	CHECK(started() == 1);
	CHECK(starts(2) && hears(1, "ev=user|action=sign-out|"));
}

// A profile it gave before it exited is still started
void test_exits_with_profile()
{
	start_with_tunnel();
	fake_slow_stop = true;
	order(0, "say op=tunnel-up|id=2||TWO");
	CHECK(asks("connect ONE\ndisconnect\n"));
	order(0, "exit 0");
	CHECK(logged("it exited with code 0"));
	tunnel_stopped();
	CHECK(asks("connect ONE\ndisconnect\nconnect TWO\n"));
}

// Another's tunnel is not the provider's to replace or stop
void test_other_tunnel()
{
	start();
	tunnel_of("BOB");
	CHECK(hears(0, "ev=tunnel|state=up|owner=other|"));
	order(0, "say op=tunnel-up|id=1||ONE");
	CHECK(hears(0, "id=1|status=error|errno=EBUSY|"));
	order(0, "say op=tunnel-down|id=2|reason=suspended|");
	CHECK(hears(0, "id=2|status=error|errno=EBUSY|"));
	CHECK(asked() == "" && tunnel_state() == "up");
}

// A message over the size: ended, and started again
void test_too_large()
{
	start();
	order(0, "big 1100000");
	CHECK(wait_for(10000, [] { return !runs(0); }) >= 0);
	CHECK(starts(2));
}

// It exits: started again, later each time; the user's hold stays
void test_restart()
{
	start_with_tunnel();
	CHECK(press("disconnect") == "");
	CHECK(hears(0, "ev=user|action=disconnect|"));
	ULONGLONG t0 = GetTickCount64();
	order(0, "exit 3");
	CHECK(logged("it exited with code 3; started again in 1 s"));
	CHECK(status("account") == "starting");
	CHECK(press("sign-out") == ""); // while it is gone: not for the next one
	CHECK(wait_for(10000, [] { return started() == 2; }) >= 0);
	CHECK(GetTickCount64() - t0 >= 1000);
	CHECK(hears(1, "ev=tunnel|state=down|owner=none|"));
	order(1, "say op=tunnel-up|id=1||TWO");
	CHECK(hears(1, "id=1|status=error|errno=EPERM|"));
	CHECK(!has(heard(1), "ev=user"));
	t0 = GetTickCount64();
	order(1, "exit 0");
	CHECK(logged("it exited with code 0; started again in 2 s"));
	CHECK(wait_for(10000, [] { return started() == 3; }) >= 0);
	CHECK(GetTickCount64() - t0 >= 2000);
}

// ... and its tunnel keeps running meanwhile
void test_restart_keeps_tunnel()
{
	start_with_tunnel();
	order(0, "exit 0");
	CHECK(starts(2));
	CHECK(hears(1, "ev=tunnel|state=up|owner=self|"));
	CHECK(asked() == "connect ONE\n");
}

// Without its channel it is of no use: ended, and started again
void test_closes_channel()
{
	start();
	order(0, "close");
	CHECK(wait_for(2000, [] { return !runs(0); }) >= 0);
	CHECK(starts(2));
}

// It never reads: the GUI is answered, and it is sent nothing more
void test_never_reads()
{
	fake_program("deaf");
	start();
	order(0, "flood 5000 op=nonsense|id=01234567890123456789012345678901|");
	bool deaf = false;
	for (int i = 0; i < 80 && !deaf; i++) {
		ULONGLONG t0 = GetTickCount64();
		CHECK(status("managed") == "1");
		CHECK(GetTickCount64() - t0 < 500);
		deaf = logged("it does not read: nothing more is sent to it", 50);
	}
	CHECK(deaf);
	order(0, "say op=tunnel-up|id=1||ONE"); // still served
	CHECK(asks("connect ONE\n"));
	ULONGLONG t0 = GetTickCount64();
	CHECK(press("sign-out") == "");
	CHECK(GetTickCount64() - t0 < 500);
	CHECK(status("account") == "signed-out");
	Sleep(2500); // a write would have given up by now
	CHECK(!has(provider_log(), "-> ev=user"));
}

// It floods the service with requests: the GUI and the stop do not wait
void test_floods()
{
	start();
	order(0, "flood 1000000 op=log|id=1|text=x|");
	CHECK(hears(0, "errno=EAGAIN"));
	ULONGLONG t0 = GetTickCount64();
	CHECK(press("sign-out") == "");
	CHECK(GetTickCount64() - t0 < 500);
	CHECK(hears(0, "ev=user|action=sign-out|", 3000));
	t0 = GetTickCount64();
	provider_shutdown(g_provider);
	CHECK(GetTickCount64() - t0 < 7000 && !runs(0));
}

// Another user: the tunnel goes first, their provider starts at once, and
// the old one has 5 s to go
void test_user_change()
{
	fake_program("stays");
	start_with_tunnel();
	fake_program("");
	ULONGLONG t0 = GetTickCount64();
	fake_seat(2, "BOB");
	provider_session_change(g_provider);
	CHECK(starts(2) && user_of(1) == "BOB");
	CHECK(asked() == "connect ONE\ndisconnect\n");
	CHECK(status("managed") == "other" && status("managed", BOB) == "1");
	CHECK(hears(0, "ev=shutdown|"));
	order(0, "say op=tunnel-up|id=9||TWO");
	CHECK(hears(0, "id=9|status=error|errno=ESHUTDOWN|"));
	CHECK(wait_for(8000, [] { return !runs(0); }) >= 0);
	CHECK(GetTickCount64() - t0 >= 5000);
	CHECK(runs(1) && asked() == "connect ONE\ndisconnect\n");
}

// ... and another, while the first one is still going
void test_user_change_twice()
{
	fake_program("stays");
	start();
	fake_seat(2, "BOB");
	provider_session_change(g_provider);
	CHECK(starts(2));
	fake_seat(3, "CAROL");
	provider_session_change(g_provider);
	CHECK(starts(3) && user_of(2) == "CAROL");
	CHECK(wait_for(1500, [] { return !runs(0); }) >= 0 && runs(1)); // no more time
	CHECK(wait_for(7000, [] { return !runs(0) && !runs(1); }) >= 0);
	CHECK(runs(2));
	fake_seat(0, ""); // nobody
	provider_session_change(g_provider);
	CHECK(wait_for(7000, [] { return !runs(2); }) >= 0);
	CHECK(started() == 3 && status("managed") == "unavailable");
}

// A read of the disks takes long: other requests are answered meanwhile
void test_disk()
{
	fake_disk_ms = 1500;
	start();
	order(0, "say op=disk-encryption|id=7|");
	order(0, "say op=disk-encryption|id=8|");
	CHECK(hears(0, "id=8|status=error|errno=EBUSY|", 1000));
	order(0, "say op=log|id=9|text=meanwhile|");
	CHECK(hears(0, "id=9|status=ok|", 1000));
	CHECK(!has(heard(0), "id=7|"));
	CHECK(hears(0, "id=7|status=ok|"));
	CHECK(has(heard(0), "system=1 protection=1 conversion=1 volume=C:"));
	order(0, "say op=disk-encryption|id=10|"); // from the last read
	CHECK(hears(0, "id=10|status=ok|", 1000) && fake_disk_reads == 1);
}

// ... and the user changes meanwhile: the answer is nobody's
void test_disk_user_change()
{
	fake_disk_ms = 1000;
	start();
	order(0, "say op=disk-encryption|id=7|");
	CHECK(logged("op=disk-encryption"));
	fake_seat(2, "BOB");
	provider_session_change(g_provider);
	CHECK(starts(2));
	Sleep(1500);
	CHECK(!has(heard(0), "id=7|") && !has(heard(1), "id=7|"));
	order(1, "say op=disk-encryption|id=8|");
	CHECK(hears(1, "id=8|status=ok|"));
}

// Its tunnel ended by itself: it is told why
void test_tunnel_died()
{
	start_with_tunnel();
	tunnel_died("uvpn stopped");
	CHECK(hears(0, "ev=tunnel|state=down|owner=none|error=uvpn stopped|"));
}

// The service stops: the tunnel at once, then the provider, 5 s at most
void test_shutdown()
{
	fake_program("stays");
	start_with_tunnel();
	std::thread stop([] { provider_shutdown(g_provider); });
	CHECK(asks("connect ONE\ndisconnect\n", 700));
	CHECK(hears(0, "ev=shutdown|"));
	ULONGLONG t0 = GetTickCount64();
	stop.join();
	CHECK(GetTickCount64() - t0 < 7000);
	CHECK(wait_for(500, [] { return !runs(0); }) >= 0);
}

const struct {
	const char *name;
	void (*run)();
} TESTS[] = {
	{"start", test_start},
	{"none", test_none},
	{"tunnel-up", test_tunnel_up},
	{"replace", test_replace},
	{"replace-stuck", test_replace_stuck},
	{"cancel", test_cancel},
	{"presses", test_presses},
	{"press-in-start", test_press_in_start},
	{"exits-with-profile", test_exits_with_profile},
	{"other-tunnel", test_other_tunnel},
	{"too-large", test_too_large},
	{"disk-user-change", test_disk_user_change},
	{"restart", test_restart},
	{"restart-keeps-tunnel", test_restart_keeps_tunnel},
	{"closes-channel", test_closes_channel},
	{"never-reads", test_never_reads},
	{"floods", test_floods},
	{"user-change", test_user_change},
	{"user-change-twice", test_user_change_twice},
	{"disk", test_disk},
	{"tunnel-died", test_tunnel_died},
	{"shutdown", test_shutdown},
};

} // namespace

int main(int argc, char **argv)
{
	if (argc == 4 && !strcmp(argv[1], "--child"))
		return provider_child((HANDLE)(uintptr_t)strtoull(argv[2], nullptr, 10), argv[3]);
	for (auto &t : TESTS) {
		if (argc != 2 || strcmp(argv[1], t.name))
			continue;
		t.run();
		if (g_failed) {
			fprintf(stderr, "log:\n%s\nasked:\n%s\n", provider_log().substr(0, 3000).c_str(),
				asked().c_str());
			for (int i = 0; i < started(); i++)
				fprintf(stderr, "program %d heard:\n%s\n", i, heard(i).substr(0, 3000).c_str());
		}
		printf("%s: %d failed\n", t.name, g_failed);
		fflush(stdout);
		TerminateProcess(GetCurrentProcess(), g_failed != 0); // its threads still run
	}
	fprintf(stderr, "usage: uvpn-provider-test NAME\n");
	return 2;
}
