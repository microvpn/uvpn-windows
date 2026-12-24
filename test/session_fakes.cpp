// SPDX-License-Identifier: MPL-2.0
// uvpn-service tests: what the session uses, linked in place of the real
// launch.c, netcfg.c, profiles.cpp, setup.cpp and rdp.c.  Nothing here
// touches the network, the adapter or %ProgramData%.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "session_fakes.h"

#include <cstdio>
#include <cstdlib>
#include <fstream>

#include "channel.h"
#include "launch.h"
#include "netcfg.h"
#include "profiles.h"
#include "rdp.h"
#include "setup.h"

std::atomic<int> fake_begun, fake_ended;
std::atomic<bool> fake_applying;
std::atomic<DWORD> fake_apply_ms, fake_end_ms;
std::atomic<int> fake_net_changes, fake_rdp, fake_rdp_sets;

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

int netcfg_apply(struct netcfg *n, const struct uvpn_netset *want, char *, size_t)
{
	n->dns_block = want->naddr ? INVALID_HANDLE_VALUE : nullptr; // for the status
	if (!want->naddr)
		return 0; // helper_clear()'s
	fake_applying = true;
	Sleep(fake_apply_ms);
	fake_applying = false;
	return want->naddr;
}

void netcfg_set_rdp(struct netcfg *, const struct plan_rdp_peer *, int) { fake_rdp_sets++; }
void netcfg_network_changed(struct netcfg *) { fake_net_changes++; }

void netcfg_end(struct netcfg *n)
{
	n->active = false;
	fake_ended++;
	Sleep(fake_end_ms);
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
bool valid_name(const std::string &n) { return !n.empty(); }
std::vector<std::string> list_profiles() { return {}; }
std::string check_profile(const std::string &) { return {}; }

std::wstring profile_path(const std::string &name)
{
	return data_dir() + L"\\" + std::wstring(name.begin(), name.end()) + L".conf";
}

void data_file(const wchar_t *name, wchar_t *path, size_t len)
{
	swprintf(path, len, L"%ls\\%ls", data_dir().c_str(), name);
}

bool profile_find(const char *name, wchar_t *path, size_t len)
{
	if (!valid_name(name))
		return false;
	std::wstring p = profile_path(name);
	return p.size() < len && !wcscpy_s(path, len, p.c_str()) &&
	       GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}

bool profile_check(const char *text, size_t n, char *err, size_t errlen)
{
	std::string why = check_profile(std::string(text, n));
	snprintf(err, errlen, "%s", why.c_str());
	return why.empty();
}

// ---------------------------------------------------------------------
// setup.h, rdp.h

std::wstring setup::adapter_guid() { return L"{00000000-0000-0000-0000-000000000000}"; }
bool setup_adapter_guid(wchar_t *guid, size_t len)
{
	std::wstring g = setup::adapter_guid();
	return !g.empty() && g.size() < len && !wcscpy_s(guid, len, g.c_str());
}
int rdp_peers(struct plan_rdp_peer *) { return fake_rdp; }
bool rdp_same(const struct plan_rdp_peer *, int na, const struct plan_rdp_peer *, int nb)
{
	return na == nb;
}

// ---------------------------------------------------------------------
// launch.h: this program again, as the profile's scenario

bool launch(const wchar_t *path, struct uvpn_proc *u, char *err, size_t errlen)
{
	*u = {};
	std::string scenario;
	std::ifstream(path) >> scenario;

	std::wstring pipe = L"\\\\.\\pipe\\uvpn-session-test-" +
			    std::to_wstring(GetCurrentProcessId()) + L"-" +
			    std::to_wstring(GetTickCount64());
	SECURITY_ATTRIBUTES inherit{sizeof(inherit), nullptr, TRUE};
	u->chan = CreateNamedPipeW(pipe.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
				   PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, CHANNEL_MAX, CHANNEL_MAX,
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
		return snprintf(err, errlen, "the test cannot start itself"), false;
	u->proc = pi.hProcess;
	u->thread = pi.hThread;
	u->job = CreateJobObjectW(nullptr, nullptr);
	JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = {};
	li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
	SetInformationJobObject(u->job, JobObjectExtendedLimitInformation, &li, sizeof(li));
	AssignProcessToJobObject(u->job, u->proc);
	return true;
}

void launch_resume(struct uvpn_proc *u)
{
	ResumeThread(u->thread);
	CloseHandle(u->thread);
	u->thread = nullptr;
}

void launch_abandon(struct uvpn_proc *) {}
