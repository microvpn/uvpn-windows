// SPDX-License-Identifier: MPL-2.0
// uvpn-service tests: what the session uses, linked in place of the real
// launch.cpp, netcfg.c, profiles.cpp, setup.cpp and rdp.cpp.  Nothing here
// touches the network, the adapter or %ProgramData%.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "session_fakes.h"

#include <cstdio>
#include <cstdlib>
#include <fstream>

#include "launch.h"
#include "netcfg.h"
#include "profiles.h"
#include "rdp.h"
#include "setup.h"

std::atomic<int> fake_begun, fake_ended;
std::atomic<bool> fake_applying;
std::atomic<DWORD> fake_apply_ms;

// ---------------------------------------------------------------------
// netcfg.h

void netcfg_init(struct netcfg *n, netcfg_log_fn log, void *ctx)
{
	*n = {};
	n->log = log;
	n->log_ctx = ctx;
}

void netcfg_wipe_stale(struct netcfg *, const wchar_t *) {}

bool netcfg_begin(struct netcfg *n, const wchar_t *)
{
	n->active = true;
	fake_begun++;
	return true;
}

int netcfg_apply(struct netcfg *, const struct uvpn_netset *want, char *, size_t)
{
	if (!want->naddr)
		return 0; // helper_clear()'s
	fake_applying = true;
	Sleep(fake_apply_ms);
	fake_applying = false;
	return want->naddr;
}

void netcfg_set_rdp(struct netcfg *, const struct plan_rdp_peer *, int) {}
void netcfg_network_changed(struct netcfg *) {}

void netcfg_end(struct netcfg *n)
{
	n->active = false;
	fake_ended++;
}

void netcfg_ifinfo(const struct netcfg *, char *name, size_t len, unsigned long *index,
		   unsigned long *mtu)
{
	snprintf(name, len, "uvpn");
	*index = 7;
	*mtu = 1420;
}

// ---------------------------------------------------------------------
// profiles.h: a profile is the name of a scenario, in a folder of the
// test's own beside the program: "uvpn-session-test.exe-TEST"

std::wstring data_dir()
{
	static const std::wstring dir = [] {
		wchar_t exe[MAX_PATH];
		GetModuleFileNameW(nullptr, exe, MAX_PATH);
		std::string test = __argv[1];
		std::wstring d = exe + (L"-" + std::wstring(test.begin(), test.end()));
		CreateDirectoryW(d.c_str(), nullptr);
		return d;
	}();
	return dir;
}

std::wstring config_dir() { return data_dir(); }
std::wstring log_path() { return data_dir() + L"\\uvpn.log"; }
bool valid_name(const std::string &n) { return !n.empty(); }
std::vector<std::string> list_profiles() { return {}; }
std::string check_profile(const std::string &) { return {}; }
std::string uvpn_refusal(const std::string &out) { return "refused: " + out; }

std::wstring profile_path(const std::string &name)
{
	return data_dir() + L"\\" + std::wstring(name.begin(), name.end()) + L".conf";
}

// ---------------------------------------------------------------------
// setup.h, rdp.h

std::wstring setup::adapter_guid() { return L"{00000000-0000-0000-0000-000000000000}"; }
int rdp_peers(struct plan_rdp_peer *) { return 0; }
bool rdp_same(const struct plan_rdp_peer *, int na, const struct plan_rdp_peer *, int nb)
{
	return na == nb;
}

// ---------------------------------------------------------------------
// launch.h: this program again, as the profile's scenario

std::string launch(const std::wstring &path, Uvpn *u)
{
	std::string scenario;
	std::ifstream(path) >> scenario;

	std::wstring pipe = L"\\\\.\\pipe\\uvpn-session-test-" +
			    std::to_wstring(GetCurrentProcessId()) + L"-" +
			    std::to_wstring(GetTickCount64());
	SECURITY_ATTRIBUTES inherit{sizeof(inherit), nullptr, TRUE};
	u->chan = CreateNamedPipeW(pipe.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
				   PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, CHAN_MAX, CHAN_MAX,
				   0, nullptr);
	HANDLE client = CreateFileW(pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, &inherit,
				    OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
	DWORD mode = PIPE_READMODE_MESSAGE;
	SetNamedPipeHandleState(client, &mode, nullptr, nullptr);
	HANDLE out;
	CreatePipe(&u->out, &out, &inherit, 0);
	SetHandleInformation(u->out, HANDLE_FLAG_INHERIT, 0);

	wchar_t exe[MAX_PATH];
	GetModuleFileNameW(nullptr, exe, MAX_PATH);
	std::wstring cmd = L"\"" + std::wstring(exe) + L"\" --child " +
			   std::to_wstring((uintptr_t)client) + L" " +
			   std::wstring(scenario.begin(), scenario.end());
	STARTUPINFOW si = {sizeof(si)};
	si.dwFlags = STARTF_USESTDHANDLES;
	si.hStdOutput = si.hStdError = out;
	PROCESS_INFORMATION pi = {};
	BOOL ok = CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE,
				 CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
	CloseHandle(client);
	CloseHandle(out);
	if (!ok)
		return "the test cannot start itself";
	u->proc = pi.hProcess;
	u->thread = pi.hThread;
	u->job = CreateJobObjectW(nullptr, nullptr);
	JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = {};
	li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
	SetInformationJobObject(u->job, JobObjectExtendedLimitInformation, &li, sizeof(li));
	AssignProcessToJobObject(u->job, u->proc);
	return {};
}

void Uvpn::resume()
{
	ResumeThread(thread);
	CloseHandle(thread);
	thread = nullptr;
}

// as launch.cpp's
BOOL chan_io(HANDLE pipe, bool write, void *buf, DWORD len, DWORD *n, DWORD ms)
{
	OVERLAPPED ov = {};
	ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	BOOL ok = write ? WriteFile(pipe, buf, len, nullptr, &ov)
			: ReadFile(pipe, buf, len, nullptr, &ov);
	if (ok || GetLastError() == ERROR_IO_PENDING) {
		bool late = WaitForSingleObject(ov.hEvent, ms) == WAIT_TIMEOUT;
		if (late)
			CancelIoEx(pipe, &ov);
		ok = GetOverlappedResult(pipe, &ov, n, TRUE);
		if (late && !ok)
			SetLastError(ERROR_TIMEOUT);
	}
	DWORD e = GetLastError();
	CloseHandle(ov.hEvent);
	SetLastError(e);
	return ok;
}
