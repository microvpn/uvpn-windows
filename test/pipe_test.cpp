// SPDX-License-Identifier: MPL-2.0
// uvpn-service tests: the GUI's pipe.  What each request is answered
// (answer.h), byte for byte, and how clients are served (pipe.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include <windows.h>

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include "answer.h"
#include "caller.h"
#include "pipe.h"
#include "pipename.h"
#include "profiles.h"

namespace {

int g_checks, g_failed;

#define CHECK(c)                                                                          \
	do {                                                                              \
		g_checks++;                                                               \
		if (!(c)) {                                                               \
			g_failed++;                                                       \
			fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
		}                                                                         \
	} while (0)

#define CHECK_EQ(a, b)                                                                    \
	do {                                                                              \
		const std::string va_ = (a), vb_ = (b);                                   \
		g_checks++;                                                               \
		if (va_ != vb_) {                                                         \
			g_failed++;                                                       \
			fprintf(stderr, "%s:%d: %s\n  is  [%s]\n  not [%s]\n", __FILE__,  \
				__LINE__, #a, va_.substr(0, 300).c_str(),                 \
				vb_.substr(0, 300).c_str());                              \
		}                                                                         \
	} while (0)

// What the stand-ins say, and what they were asked
std::string g_status, g_log, g_managed, g_error, g_asked;
bool g_has;

bool result(const std::string &asked, char *err, size_t errlen)
{
	g_asked += asked + ";";
	snprintf(err, errlen, "%s", g_error.c_str());
	return g_error.empty();
}

} // namespace

// ---------------------------------------------------------------------
// control.h, provider.h

char *control_status(struct control *, struct who c)
{
	g_asked += std::string("status ") + c.sid + ";";
	return _strdup(g_status.c_str());
}
char *control_log(struct control *, uint64_t since, DWORD wait_ms, struct who, uint64_t *next,
		  uint64_t *epoch)
{
	g_asked += "log " + std::to_string(since) + " " + std::to_string(wait_ms) + ";";
	*next = 18446744073709551615u;
	*epoch = 3;
	return _strdup(g_log.c_str());
}
bool control_is_active(struct control *, const char *profile) { return !strcmp(profile, "active"); }
bool control_connect(struct control *, const char *profile, struct who, char *err, size_t errlen)
{
	return result(std::string("connect ") + profile, err, errlen);
}
bool control_cr_response(struct control *, const char *text, size_t len, struct who, char *err,
			 size_t errlen)
{
	return result("cr " + std::string(text, len), err, errlen);
}
void provider_status(struct provider *, struct who, char *text, size_t len)
{
	snprintf(text, len, "%s", g_managed.c_str());
}
bool provider_has(struct provider *, struct who) { return g_has; }
bool provider_press(struct provider *, const char *action, struct who, char *err, size_t errlen)
{
	return result(std::string("press ") + action, err, errlen);
}

namespace {

// ---------------------------------------------------------------------
// the answers

const struct who ADMIN = {"S-ADMIN", true}, USER = {"S-USER", false};

std::string ask(std::string req, struct who who = USER)
{
	struct text t = {};
	g_asked.clear();
	answer(req.data(), req.size(), who, nullptr, nullptr, &t);
	std::string reply(t.failed ? "failed" : t.s, t.failed ? 6 : t.len);
	text_free(&t);
	return reply;
}

const std::string OK = "ok=1\n";
std::string error(const std::string &text) { return "ok=0\nerror=" + text + "\n"; }

// The request as it is read
void test_request()
{
	CHECK_EQ(ask("cmd=hello\n"), "ok=1\nversion=1\n");
	CHECK_EQ(ask("cmd=hello"), "ok=1\nversion=1\n");
	CHECK_EQ(ask("cmd=hello\r\n"), "ok=1\nversion=1\n");
	CHECK_EQ(ask("other=1\nword\ncmd=hello\ncmd=status\n"), "ok=1\nversion=1\n");
	CHECK_EQ(ask("\ncmd=hello\n"), error("unknown command ''")); // all of it a body
	CHECK_EQ(ask(""), error("unknown command ''"));
	CHECK_EQ(ask("cmd"), error("unknown command ''"));
	CHECK_EQ(ask("cmd=x=y\n"), error("unknown command 'x=y'"));
	CHECK_EQ(ask("cmd= hello\n"), error("unknown command ' hello'"));
	CHECK_EQ(ask("cmd=a\rb\n"), error("unknown command 'ab'"));
	CHECK(ask(std::string("cmd=hello\0x\n", 12)).rfind("ok=0\nerror=a NUL in ", 0) == 0);
	CHECK(ask(std::string("cmd=connect\nname=a\0b\n", 21)).rfind("ok=0\n", 0) == 0);
	CHECK_EQ(g_asked, "");
}

void test_status()
{
	g_status = "state=connected\nactive=a b\npeer=x kind=server\npeer=y kind=mesh\n";
	CHECK_EQ(ask("cmd=status\n"), OK + g_status);
	CHECK_EQ(g_asked, "status S-USER;");
	CHECK_EQ(ask("cmd=add\nname=two\n\nclient\n", ADMIN), OK);
	CHECK_EQ(ask("cmd=add\nname=one\n\nclient\n", ADMIN), OK);
	g_managed = "managed=1\naccount=signed-in\n";
	CHECK_EQ(ask("cmd=status\n"), OK + g_status + "profile=one\nprofile=two\n" + g_managed);
	// what they should not say does not break the rest
	g_status = "state=a\rb\r\nword\nx=\n\nlost=1\n";
	g_managed = "managed=1";
	CHECK_EQ(ask("cmd=status\n"),
		 "ok=1\nstate=ab\nword=\nx=\nprofile=one\nprofile=two\nmanaged=1\n");
	g_status = "x=" + std::string(UVPN_PIPE_MSG, 'x') + "\n";
	CHECK_EQ(ask("cmd=status\n"), error("reply too large"));
	g_managed.clear();
	CHECK_EQ(ask("cmd=remove\nname=one\n", ADMIN), OK);
	CHECK_EQ(ask("cmd=remove\nname=two\n", ADMIN), OK);
	g_status = "x=" + std::string(UVPN_PIPE_MSG - 5 - 3, 'x') + "\n";
	CHECK_EQ(ask("cmd=status\n"), OK + g_status); // just fits
}

void test_log()
{
	g_log = "12:00 one\r\n12:01 a=b\n\nlast";
	CHECK_EQ(ask("cmd=log\nsince=12345678901\nwait=500\n"),
		 "ok=1\nnext=18446744073709551615\nepoch=3\n\n" + g_log);
	CHECK_EQ(g_asked, "log 12345678901 500;");
	g_log.clear();
	CHECK_EQ(ask("cmd=log\n"), "ok=1\nnext=18446744073709551615\nepoch=3\n");
	CHECK_EQ(g_asked, "log 0 0;");
	CHECK(ask("cmd=log\nsince=x\nwait=\n") != "" && g_asked == "log 0 0;");
}

// Who answers, and an error of theirs
void test_passed_on()
{
	const struct {
		const char *req, *asked;
		bool has; // the provider's user
	} T[] = {
		{"cmd=connect\nname=a b\n", "connect a b;", false},
		{"cmd=connect\nname=a\n", "connect a;", true},
		{"cmd=connect\n", "connect ;", false},
		{"cmd=connect\nname=\n", "press connect;", true},
		{"cmd=disconnect\n", "press disconnect;", false},
		{"cmd=sign-in\n", "press sign-in;", true},
		{"cmd=cancel\n", "press cancel;", true},
		{"cmd=sign-out\n", "press sign-out;", true},
		{"cmd=remove-device\n", "press remove-device;", true},
		{"cmd=cr-response\ntext= p=w \n", "cr  p=w ;", false},
		{"cmd=cr-response\n", "cr ;", false},
	};
	for (auto &t : T) {
		g_has = t.has;
		g_error.clear();
		CHECK_EQ(ask(t.req), OK);
		CHECK_EQ(g_asked, t.asked);
		g_error = "no: 'x'\r\nok=1";
		CHECK_EQ(ask(t.req), error("no: 'x'ok=1"));
	}
	g_error.clear();
	g_has = false;
}

std::string content(const std::string &name)
{
	wchar_t path[MAX_PATH];
	if (!profile_find(name.c_str(), path, MAX_PATH))
		return "none";
	std::ifstream f(path, std::ios::binary);
	return std::string(std::istreambuf_iterator<char>(f), {});
}

void test_profiles()
{
	const std::string no = error(NOT_MANAGER);
	CHECK_EQ(ask("cmd=add\nname=p\n\nclient\n"), no);
	CHECK_EQ(ask("cmd=remove\nname=p\n"), no);
	CHECK_EQ(content("p"), "none");

	const std::string body = "client\r\n\r\n# \xc3\xa4\nname=q\n";
	CHECK_EQ(ask("cmd=add\r\nname=p\r\n\r\n" + body, ADMIN), OK);
	CHECK_EQ(content("p"), body);
	CHECK_EQ(ask("cmd=add\nname=p\n\nother\n", ADMIN), error("a profile named 'p' already exists"));
	CHECK_EQ(content("p"), body);
	wchar_t tmp[MAX_PATH];
	data_file(L"config\\p.conf.tmp", tmp, MAX_PATH);
	CHECK(GetFileAttributesW(tmp) == INVALID_FILE_ATTRIBUTES);
	CHECK_EQ(ask("cmd=add\nname=e\n", ADMIN), OK); // no body: an empty one
	CHECK_EQ(content("e"), "");

	CHECK_EQ(ask("cmd=add\nname=..\\p\n\nclient\n", ADMIN),
		 error("invalid profile name '..\\p': use letters, digits, space, '-', '_' and '.'"));
	CHECK_EQ(ask("cmd=add\nname=c\n\nconfig x\n", ADMIN),
		 error("option 'config' is not allowed in a profile (line 1)"));
	CHECK_EQ(ask(std::string("cmd=add\nname=c\n\na\0b\n", 20), ADMIN),
		 error("the profile is not a text file"));
	CHECK_EQ(content("c"), "none");

	CHECK_EQ(ask("cmd=add\nname=active\n\n", ADMIN), OK);
	CHECK_EQ(ask("cmd=remove\nname=active\n", ADMIN),
		 error("'active' is connected: disconnect first"));
	CHECK_EQ(content("active"), "");
	CHECK_EQ(ask("cmd=remove\nname=a/b\n", ADMIN), error("no profile 'a/b'"));
	CHECK(ask("cmd=remove\nname=none\n", ADMIN).rfind("ok=0\nerror=cannot remove 'none': ", 0) == 0);
	CHECK_EQ(ask("cmd=remove\nname=p\n", ADMIN), OK);
	CHECK_EQ(ask("cmd=remove\nname=e\n", ADMIN), OK);
	CHECK_EQ(content("p"), "none");
	profile_path("active", tmp, MAX_PATH);
	DeleteFileW(tmp);
}

// ---------------------------------------------------------------------
// the pipe

HANDLE dial()
{
	for (int i = 0; i < 1000; i++) {
		HANDLE p = CreateFileW(UVPN_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
				       OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
				       nullptr);
		DWORD mode = PIPE_READMODE_MESSAGE;
		if (p != INVALID_HANDLE_VALUE) {
			SetNamedPipeHandleState(p, &mode, nullptr, nullptr);
			return p;
		}
		Sleep(10);
	}
	return INVALID_HANDLE_VALUE;
}

// @req over the pipe @p: the reply, or "closed"
std::string talk(HANDLE p, const std::string &req)
{
	std::string in(UVPN_PIPE_MSG + 1, '\0');
	DWORD n = 0;
	bool ok = WriteFile(p, req.data(), (DWORD)req.size(), &n, nullptr) &&
		  ReadFile(p, in.data(), (DWORD)in.size(), &n, nullptr);
	CloseHandle(p);
	return ok ? in.substr(0, n) : "closed";
}

void test_serve()
{
	HANDLE quit = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	bool served = false;
	std::thread server([&] { served = serve(quit, nullptr, nullptr); });

	CHECK_EQ(talk(dial(), "cmd=hello\n"), "ok=1\nversion=1\n");
	CHECK(!serve(quit, nullptr, nullptr)); // the name is taken

	// who asks is known: the user running this
	g_status = "state=x\n";
	g_asked.clear();
	CHECK_EQ(talk(dial(), "cmd=status\n"), "ok=1\nstate=x\n");
	CHECK(g_asked.rfind("status S-1-", 0) == 0);

	// more than one read's worth, each way
	const std::string pad = "pad=" + std::string(100000, 'p') + "\n";
	CHECK_EQ(talk(dial(), pad + "cmd=hello\n"), "ok=1\nversion=1\n");
	g_status = pad;
	CHECK_EQ(talk(dial(), "cmd=status\n"), "ok=1\n" + pad);
	const std::string full(UVPN_PIPE_MSG - 10, 'x'); // the largest, and one more byte
	CHECK_EQ(talk(dial(), "cmd=hello\n" + full), "ok=1\nversion=1\n");
	CHECK_EQ(talk(dial(), "cmd=hello\n" + full + "x"), "closed");

	// one that says nothing holds up nobody, and is let go
	ULONGLONG t0 = GetTickCount64();
	HANDLE silent = dial();
	CHECK_EQ(talk(dial(), "cmd=hello\n"), "ok=1\nversion=1\n");
	CHECK(GetTickCount64() - t0 < 4000);
	char c;
	DWORD n;
	CHECK(!ReadFile(silent, &c, 1, &n, nullptr));
	CHECK(GetTickCount64() - t0 >= 4900);
	CloseHandle(silent);

	// as many as are served at once ask and do not read: let go too
	std::vector<HANDLE> deaf;
	for (int i = 0; i < 64; i++) {
		HANDLE p = dial();
		CHECK(p != INVALID_HANDLE_VALUE && WriteFile(p, "cmd=hello\n", 10, &n, nullptr));
		deaf.push_back(p);
	}
	CHECK_EQ(talk(dial(), "cmd=hello\n"), "ok=1\nversion=1\n");
	for (HANDLE p : deaf)
		CloseHandle(p);

	SetEvent(quit);
	server.join();
	CHECK(served);
	CHECK(serve(quit, nullptr, nullptr)); // told to stop before it began
}

} // namespace

int main()
{
	wchar_t dir[MAX_PATH];
	data_file(L"", dir, MAX_PATH);
	CreateDirectoryW(dir, nullptr);
	data_file(L"config", dir, MAX_PATH);
	CreateDirectoryW(dir, nullptr);

	test_request();
	test_profiles();
	test_status();
	test_log();
	test_passed_on();
	test_serve();
	printf("%d checks, %d failed\n", g_checks, g_failed);
	return g_failed != 0;
}
