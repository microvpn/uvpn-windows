// SPDX-License-Identifier: MPL-2.0
// uvpn-service --fake-uvpn (fake_uvpn.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include <winsock2.h>
#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <sstream>
#include <string>
#include <vector>

#include "fake_uvpn.h"
#include "channel.h"
#include "profiles.h"
#include "proto.h"
#include "util.h"

using proto::Msg;
using util::narrow;


// --fake-uvpn --helper H --config-handle H --dco-handle H: stand in for uvpn
// for testing the service without it (HelperTest=1).  It
// reports what its token allows, then sends the requests in the "profile"
// (separated by lines "---"; a block "sleep MS" waits, "spawn" tries to
// start a process, "close-output" closes its output and runs on), prints the
// replies, and waits for ev=shutdown.
int fake_uvpn(int argc, wchar_t **argv)
{
	HANDLE chan = nullptr, cfg = nullptr, dco = nullptr;
	for (int i = 0; i + 1 < argc; i++) {
		HANDLE h = (HANDLE)(uintptr_t)_wcstoui64(argv[i + 1], nullptr, 10);
		if (!wcscmp(argv[i], L"--helper"))
			chan = h;
		else if (!wcscmp(argv[i], L"--config-handle"))
			cfg = h;
		else if (!wcscmp(argv[i], L"--dco-handle"))
			dco = h;
	}
	static bool quiet = false; // after close-output: nowhere to write
	auto say = [](const std::string &s) {
		if (quiet)
			return;
		printf("fake-uvpn: %s\n", s.c_str());
		fflush(stdout);
	};

	// what the token allows
	HANDLE tok;
	OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok);
	BYTE buf[4096];
	DWORD n;
	if (GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof(buf), &n)) {
		auto *tml = (TOKEN_MANDATORY_LABEL *)buf;
		DWORD rid = *GetSidSubAuthority(tml->Label.Sid,
						*GetSidSubAuthorityCount(tml->Label.Sid) - 1);
		say("integrity level 0x" + [&] {
			char b[16];
			snprintf(b, sizeof(b), "%lx", rid);
			return std::string(b);
		}());
	}
	if (GetTokenInformation(tok, TokenPrivileges, buf, sizeof(buf), &n))
		say("privileges: " + std::to_string(((TOKEN_PRIVILEGES *)buf)->PrivilegeCount));
	CloseHandle(tok);
	HANDLE f = CreateFileW((config_dir() + L"\\").c_str(), GENERIC_READ, FILE_SHARE_READ,
			       nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
	say(std::string("open the profile folder: ") +
	    (f == INVALID_HANDLE_VALUE ? util::win_error(GetLastError()) : "ALLOWED"));
	if (f != INVALID_HANDLE_VALUE)
		CloseHandle(f);
	SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
	say(std::string("open the service manager: ") +
	    (scm ? "allowed" : util::win_error(GetLastError())));
	if (scm)
		CloseServiceHandle(scm);
	SOCKET s = INVALID_SOCKET;
	WSADATA wd;
	if (!WSAStartup(MAKEWORD(2, 2), &wd))
		s = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
	say(std::string("UDP socket: ") + (s != INVALID_SOCKET ? "ok" : "FAILED"));
	if (s != INVALID_SOCKET)
		closesocket(s);
	say(std::string("device handle: ") +
	    (dco && GetFileType(dco) != FILE_TYPE_UNKNOWN ? "ok" : "BAD"));

	// the script
	std::string script;
	char rb[4096];
	while (cfg && ReadFile(cfg, rb, sizeof(rb), &n, nullptr) && n)
		script.append(rb, n);
	say("profile: " + std::to_string(script.size()) + " bytes");
	std::vector<std::string> reqs(1);
	std::istringstream in(script);
	std::string line;
	while (std::getline(in, line)) {
		if (!line.empty() && line.back() == '\r')
			line.pop_back();
		if (line == "---")
			reqs.emplace_back();
		else if (!line.empty() && line[0] != '#')
			reqs.back() += line + "\n";
	}
	std::vector<char> reply(64 * 1024);
	for (auto &r : reqs) {
		if (r.empty())
			continue;
		if (r.rfind("sleep ", 0) == 0) {
			Sleep(atoi(r.c_str() + 6));
			continue;
		}
		if (r == "spawn\n") {
			STARTUPINFOW si = {sizeof(si)};
			PROCESS_INFORMATION pi;
			wchar_t cmd[] = L"cmd.exe /c ping -n 600 127.0.0.1";
			if (CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
					   nullptr, nullptr, &si, &pi)) {
				say("spawn: started pid " + std::to_string(pi.dwProcessId));
				CloseHandle(pi.hThread);
				CloseHandle(pi.hProcess);
			} else {
				say("spawn: " + util::win_error(GetLastError()));
			}
			continue;
		}
		if (r == "close-output\n") {
			say("closing output");
			quiet = true;
			fclose(stdout);
			fclose(stderr);
			CloseHandle(GetStdHandle(STD_OUTPUT_HANDLE));
			CloseHandle(GetStdHandle(STD_ERROR_HANDLE));
			continue;
		}
		std::string one = r;
		std::replace(one.begin(), one.end(), '\n', ' ');
		say("> " + one);
		if (!channel_write(chan, r.data(), (DWORD)r.size(), INFINITE) ||
		    !channel_read(chan, reply.data(), (DWORD)reply.size(), &n, INFINITE)) {
			say("channel: " + util::win_error(GetLastError()));
			return 1;
		}
		std::string rep(reply.data(), n);
		std::replace(rep.begin(), rep.end(), '\n', ' ');
		say("< " + rep);
	}
	// until the service says stop
	while (channel_read(chan, reply.data(), (DWORD)reply.size(), &n, INFINITE)) {
		std::string ev(reply.data(), n);
		std::replace(ev.begin(), ev.end(), '\n', ' ');
		say("event: " + ev);
		if (ev.rfind("ev=shutdown", 0) == 0)
			return 0;
	}
	say("channel closed: " + util::win_error(GetLastError()));
	return 0;
}

