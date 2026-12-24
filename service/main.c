/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the Windows service that runs uvpn
 *
 *   uvpn-service                  run as the service (started by the SCM)
 *   uvpn-service --console        run in the foreground (debugging)
 *   uvpn-service --install        driver, adapter, service (admin)
 *   uvpn-service --uninstall      undo --install (admin)
 *
 * It keeps profiles (uvpn configs) in %ProgramData%\uvpn\config (profiles.c),
 * serves the pipe protocol in common/proto.h (pipe.c, answer.c), and runs one
 * uvpn.exe at a time on the adapter --install created (control.c, tunnel.c).
 * uvpn runs without privileges (launch.c) and asks the service, over a channel
 * of its own, for what needs them (helper.c, and docs/PRIVSEP.md in uvpn).  In
 * managed mode a provider says when to connect (provider_run.c).
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <windows.h>

#include <objbase.h>
#include <stdio.h>

#include "control.h"
#include "eventlog.h"
#include "pipe.h"
#include "pipename.h"
#include "profiles.h"
#include "provider.h"
#include "setup.h"

static HANDLE g_quit;		    /* manual-reset: the service is stopping */
static struct provider *g_provider; /* set while the service runs */

/* ------------------------------------------------------------------ */
/* running it */

struct server {
	struct control *control;
	struct provider *provider;
	bool served;
};

static DWORD WINAPI server_run(void *arg)
{
	struct server *s = arg;

	s->served = serve(g_quit, s->control, s->provider);
	if (!s->served)
		SetEvent(g_quit);
	return 0;
}

/* Until g_quit.  False if the service cannot run (its directories cannot be
 * its own, or its pipe) */
static bool run(void)
{
	struct server s = {0};
	HANDLE thread;

	CoInitializeEx(NULL, COINIT_MULTITHREADED);
	if (!make_dirs()) {
		fprintf(stderr, "uvpn-service: cannot set up its folders: see the Application event "
				"log\n");
		return false;
	}
	/* neither is ever destroyed: a client's thread may use them until the
	 * process ends */
	s.control = control_new();
	if (!s.control)
		return false;
	control_init(s.control);
	s.provider = provider_new(s.control);
	if (!s.provider)
		return false;
	provider_start(s.provider);
	g_provider = s.provider;

	thread = CreateThread(NULL, 0, server_run, &s, 0, NULL);
	if (thread) {
		WaitForSingleObject(g_quit, INFINITE);
		control_stop_waiting(s.control);
		WaitForSingleObject(thread, INFINITE);
		CloseHandle(thread);
	}
	g_provider = NULL;
	provider_shutdown(s.provider);
	control_shutdown(s.control);
	if (!thread)
		event_log(EVENTLOG_ERROR_TYPE, L"no thread for its pipe: stopping");
	else if (!s.served)
		event_log(EVENTLOG_ERROR_TYPE,
			  L"%ls was made by another program before the service: stopping",
			  UVPN_PIPE_NAME);
	return s.served;
}

/* ------------------------------------------------------------------ */
/* as a service */

static SERVICE_STATUS_HANDLE g_status_h;
static SERVICE_STATUS g_status = {SERVICE_WIN32_OWN_PROCESS};

static void report(DWORD state, DWORD wait_hint)
{
	g_status.dwCurrentState = state;
	g_status.dwControlsAccepted = state == SERVICE_RUNNING
					      ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN |
							SERVICE_ACCEPT_SESSIONCHANGE
					      : 0;
	g_status.dwWaitHint = wait_hint;
	g_status.dwCheckPoint++;
	SetServiceStatus(g_status_h, &g_status);
}

static DWORD WINAPI on_control(DWORD code, DWORD type, void *data, void *ctx)
{
	(void)type;
	(void)data;
	(void)ctx;
	switch (code) {
	case SERVICE_CONTROL_SESSIONCHANGE: /* a user signed in or out: their provider */
		if (g_provider)
			provider_session_change(g_provider);
		return NO_ERROR;
	case SERVICE_CONTROL_STOP:
	case SERVICE_CONTROL_SHUTDOWN:
		report(SERVICE_STOP_PENDING, TUNNEL_STOP_MS + 5000);
		SetEvent(g_quit);
		return NO_ERROR;
	case SERVICE_CONTROL_INTERROGATE:
		return NO_ERROR;
	default:
		return ERROR_CALL_NOT_IMPLEMENTED;
	}
}

static void WINAPI service_main(DWORD argc, wchar_t **argv)
{
	(void)argc;
	(void)argv;
	g_status_h = RegisterServiceCtrlHandlerExW(SERVICE_NAME, on_control, NULL);
	if (!g_status_h)
		return;
	report(SERVICE_START_PENDING, 5000);
	report(SERVICE_RUNNING, 0);
	if (!run())
		g_status.dwWin32ExitCode = ERROR_ACCESS_DENIED;
	report(SERVICE_STOPPED, 0);
}

static int run_as_service(void)
{
	SERVICE_TABLE_ENTRYW table[] = {{SERVICE_NAME, service_main}, {NULL, NULL}};

	if (StartServiceCtrlDispatcherW(table))
		return 0;
	fprintf(stderr, "uvpn-service: not started by the service manager; "
			"use --console to run in the foreground\n");
	return 1;
}

/* ------------------------------------------------------------------ */
/* in the foreground */

static BOOL WINAPI on_ctrl_c(DWORD type)
{
	(void)type;
	SetEvent(g_quit);
	return TRUE;
}

static int run_in_console(void)
{
	SetConsoleCtrlHandler(on_ctrl_c, TRUE);
	run();
	return 0;
}

int wmain(int argc, wchar_t **argv)
{
	const wchar_t *opt = argc > 1 ? argv[1] : L"";

	if (!wcscmp(opt, L"--install"))
		return setup_install();
	if (!wcscmp(opt, L"--uninstall"))
		return setup_uninstall();
	g_quit = CreateEventW(NULL, TRUE, FALSE, NULL);
	if (!wcscmp(opt, L"--console"))
		return run_in_console();
	if (!opt[0])
		return run_as_service();
	fprintf(stderr, "usage: uvpn-service [--console | --install | --uninstall]\n");
	return 2;
}
