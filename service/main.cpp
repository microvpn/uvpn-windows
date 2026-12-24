// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the Windows service that runs uvpn.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
//
//   uvpn-service                  run as the service (started by the SCM)
//   uvpn-service --console        run in the foreground (debugging)
//   uvpn-service --install        driver, adapter, service (admin)
//   uvpn-service --uninstall      undo --install (admin)
//   uvpn-service --ctl CMD ...    talk to the running service:
//       status | connect NAME | disconnect | log | add FILE [NAME] | remove NAME
//       sign-in | cancel | sign-out | remove-device | connect (managed mode)
//
// It keeps profiles (uvpn configs) in %ProgramData%\uvpn\config
// (profiles.cpp), serves the pipe protocol in common/proto.h (pipe.cpp),
// and runs one uvpn.exe at a time on the adapter --install created
// (tunnel.c).  uvpn runs without privileges (launch.c) and asks the
// service, over a channel of its own, for what needs them (helper.cpp, and
// docs/PRIVSEP.md in uvpn).

#include <windows.h>
#include <objbase.h>

#include <cstdio>
#include <fstream>
#include <functional>
#include <sstream>
#include <string>
#include <thread>

#include "fake_uvpn.h"
#include "pipe.h"
#include "profiles.h"
#include "proto.h"
#include "provider.h"
#include "control.h"
#include "setup.h"
#include "util.h"

using proto::Msg;
using util::narrow;

namespace {

HANDLE g_quit; // manual-reset: the service is stopping
struct provider *g_provider; // set while the service runs

// ---------------------------------------------------------------------
// Service plumbing

SERVICE_STATUS_HANDLE g_status_h;
SERVICE_STATUS g_status = {SERVICE_WIN32_OWN_PROCESS};

void report(DWORD state, DWORD wait_hint = 0)
{
	g_status.dwCurrentState = state;
	g_status.dwControlsAccepted =
		state == SERVICE_RUNNING
			? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE
			: 0;
	g_status.dwWaitHint = wait_hint;
	g_status.dwCheckPoint++;
	SetServiceStatus(g_status_h, &g_status);
}

DWORD WINAPI on_control(DWORD code, DWORD, LPVOID, LPVOID)
{
	// a user signed in or out: their provider
	if (code == SERVICE_CONTROL_SESSIONCHANGE) {
		if (g_provider)
			provider_session_change(g_provider);
		return NO_ERROR;
	}
	if (code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN) {
		report(SERVICE_STOP_PENDING, TUNNEL_STOP_MS + 5000);
		SetEvent(g_quit);
		return NO_ERROR;
	}
	return code == SERVICE_CONTROL_INTERROGATE ? NO_ERROR : ERROR_CALL_NOT_IMPLEMENTED;
}

// False if the service cannot run (its directories cannot be its own)
bool run()
{
	CoInitializeEx(nullptr, COINIT_MULTITHREADED);
	if (!make_dirs()) {
		fprintf(stderr, "uvpn-service: cannot set up %ls: see the Application event log\n",
			data_dir().c_str());
		return false;
	}
	// never destroyed: detached threads may use it until the process ends
	struct control *control = control_new();
	if (!control)
		return false;
	control_init(control);
	// likewise
	struct provider *provider = provider_new(control);
	if (!provider)
		return false;
	provider_start(provider);
	g_provider = provider;
	bool served = true;
	std::thread server([&] {
		served = serve(g_quit, control, provider);
		if (!served)
			SetEvent(g_quit);
	});
	WaitForSingleObject(g_quit, INFINITE);
	control_stop_waiting(control);
	server.join();
	g_provider = nullptr;
	provider_shutdown(provider);
	control_shutdown(control);
	if (!served) {
		event_log(EVENTLOG_ERROR_TYPE,
			  std::wstring(L"uvpn-service: ") + proto::PIPE_NAME +
				  L" was made by another program before the service: stopping");
		return false;
	}
	return true;
}

void WINAPI service_main(DWORD, LPWSTR *)
{
	g_status_h = RegisterServiceCtrlHandlerExW(setup::SERVICE_NAME, on_control, nullptr);
	if (!g_status_h)
		return;
	report(SERVICE_START_PENDING, 5000);
	report(SERVICE_RUNNING);
	if (!run())
		g_status.dwWin32ExitCode = ERROR_ACCESS_DENIED;
	report(SERVICE_STOPPED);
}

BOOL WINAPI console_ctrl(DWORD)
{
	SetEvent(g_quit);
	return TRUE;
}

// ---------------------------------------------------------------------
// --ctl

int ctl(int argc, wchar_t **argv)
{
	if (argc < 1) {
		fprintf(stderr, "usage: uvpn-service --ctl status|connect [NAME]|disconnect|log|"
				"add FILE [NAME]|remove NAME|cr-response TEXT|\n"
				"  sign-in|cancel|sign-out|remove-device (managed mode; connect with\n"
				"  no NAME is managed mode's)\n");
		return 2;
	}
	std::string cmd = narrow(argv[0]);
	Msg req;
	req.set("cmd", cmd);
	if ((cmd == "connect" || cmd == "remove") && argc >= 2) {
		req.set("name", narrow(argv[1]));
	} else if (cmd == "cr-response" && argc >= 2) {
		req.set("text", narrow(argv[1]));
	} else if (cmd == "log") {
		req.set("since", "0");
	} else if (cmd == "add" && argc >= 2) {
		std::ifstream f(argv[1], std::ios::binary);
		if (!f) {
			fprintf(stderr, "uvpn-service: cannot read %ls\n", argv[1]);
			return 1;
		}
		req.body.assign(std::istreambuf_iterator<char>(f), {});
		std::wstring name = argc >= 3 ? argv[2] : argv[1];
		if (argc < 3) {
			name = name.substr(name.find_last_of(L"\\/") + 1);
			name = name.substr(0, name.find_last_of(L'.'));
		}
		req.set("name", narrow(name));
	} else if (cmd != "status" && cmd != "disconnect" && cmd != "hello" && cmd != "connect" &&
		   cmd != "sign-in" && cmd != "cancel" && cmd != "sign-out" && cmd != "remove-device") {
		return ctl(0, nullptr);
	}

	Msg r = util::call(req, 5000);
	if (!r.ok()) {
		fprintf(stderr, "uvpn-service: %s\n", r.get("error").c_str());
		return 1;
	}
	if (cmd == "status") {
		printf("state: %s", r.get("state").c_str());
		if (!r.get("active").empty())
			printf(" (%s)", r.get("active").c_str());
		printf("\n");
		if (!r.get("uptime").empty())
			printf("uptime: %s\n", r.get("uptime").c_str());
		if (!r.get("dns-block").empty())
			printf("dns-block: %s\n", r.get("dns-block").c_str());
		for (auto &p : r.all("profile"))
			printf("profile: %s\n", p.c_str());
		for (auto &p : r.all("peer"))
			printf("peer: %s\n", p.c_str());
		if (!r.get("auth").empty())
			printf("auth: %s%s asks: %s\n", r.get("auth-name").c_str(),
			       r.get("auth-peer").empty() ? ""
							  : (" (peer " + r.get("auth-peer") + ")").c_str(),
			       (r.get("auth-url") + r.get("auth-challenge")).c_str());
		// managed mode's (GUI-CONTRACT.md), as they come
		for (auto &f : r.fields)
			if (f.first == "managed" || f.first.rfind("account", 0) == 0 ||
			    f.first.rfind("tunnel-", 0) == 0)
				printf("%s: %s\n", f.first.c_str(), f.second.c_str());
	} else if (cmd == "log") {
		fwrite(r.body.data(), 1, r.body.size(), stdout);
	} else if (cmd == "hello") {
		printf("protocol version %s\n", r.get("version").c_str());
	}
	if (!r.get("warning").empty())
		fprintf(stderr, "warning: %s\n", r.get("warning").c_str());
	return 0;
}

} // namespace

int wmain(int argc, wchar_t **argv)
{
	std::wstring a = argc > 1 ? argv[1] : L"";
	if (a == L"--install")
		return setup::install();
	if (a == L"--uninstall")
		return setup::uninstall();
	if (a == L"--ctl")
		return ctl(argc - 2, argv + 2);
	if (a == L"--fake-uvpn")
		return fake_uvpn(argc - 2, argv + 2);

	g_quit = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	if (a == L"--console") {
		SetConsoleCtrlHandler(console_ctrl, TRUE);
		run();
		return 0;
	}
	if (!a.empty()) {
		fprintf(stderr, "usage: uvpn-service [--console | --install | --uninstall | "
				"--ctl CMD ...]\n");
		return 2;
	}
	SERVICE_TABLE_ENTRYW table[] = {{(LPWSTR)setup::SERVICE_NAME, service_main},
					{nullptr, nullptr}};
	if (!StartServiceCtrlDispatcherW(table)) {
		fprintf(stderr, "uvpn-service: not started by the service manager; "
				"use --console to run in the foreground\n");
		return 1;
	}
	return 0;
}
