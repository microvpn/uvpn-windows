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
#include <string>
#include <thread>

#include "pipe.h"
#include "profiles.h"
#include "proto.h"
#include "provider.h"
#include "control.h"
#include "setup.h"
#include "util.h"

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

} // namespace

int wmain(int argc, wchar_t **argv)
{
	std::wstring a = argc > 1 ? argv[1] : L"";
	if (a == L"--install")
		return setup::install();
	if (a == L"--uninstall")
		return setup::uninstall();

	g_quit = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	if (a == L"--console") {
		SetConsoleCtrlHandler(console_ctrl, TRUE);
		run();
		return 0;
	}
	if (!a.empty()) {
		fprintf(stderr, "usage: uvpn-service [--console | --install | --uninstall]\n");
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
