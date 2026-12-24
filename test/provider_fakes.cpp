// SPDX-License-Identifier: MPL-2.0
// uvpn-service tests: what the provider uses, linked in place of the real
// control.c, provider_launch.c, seat.c, profiles.cpp and disk_wmi.cpp.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "provider_fakes.h"

#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <thread>
#include <vector>

#include "channel.h"
#include "control.h"
#include "disk.h"
#include "eventlog.h"
#include "profiles.h"
#include "provider_launch.h"
#include "seat.h"

namespace {

std::mutex g_mu; // all below, but the tunnel

struct seat g_seat;
std::string g_how, g_log;

struct Program {
	HANDLE proc, orders;
	std::string user, heard;
};
std::vector<Program> g_programs;

// The tunnel, under a lock of its own that a start holds, as control.c's
struct {
	std::mutex mu;
	struct tunnel_info info = {};
	std::string asked;
} g_tunnel;

} // namespace

// ---------------------------------------------------------------------
// seat.h

void fake_seat(DWORD session, const std::string &sid)
{
	std::lock_guard<std::mutex> l(g_mu);
	g_seat = {session, "", true, 1};
	strcpy_s(g_seat.sid, sid.c_str());
}

bool seat_list(struct seat **seats, int *n, DWORD)
{
	std::lock_guard<std::mutex> l(g_mu);
	*seats = (struct seat *)malloc(sizeof(g_seat));
	**seats = g_seat;
	*n = g_seat.sid[0] != 0;
	return true;
}

const struct seat *seat_pick(const struct seat *seats, int n, DWORD, DWORD, const char *)
{
	return n ? seats : nullptr;
}

// ---------------------------------------------------------------------
// provider_launch.h: this program again, as provider_child.c

std::atomic<bool> fake_registered{true}, fake_launching;
std::atomic<DWORD> fake_launch_ms;

void fake_program(const std::string &how)
{
	std::lock_guard<std::mutex> l(g_mu);
	g_how = how;
}

int started()
{
	std::lock_guard<std::mutex> l(g_mu);
	return (int)g_programs.size();
}

std::string heard(int i)
{
	std::lock_guard<std::mutex> l(g_mu);
	return i < (int)g_programs.size() ? g_programs[i].heard : "";
}

std::string user_of(int i)
{
	std::lock_guard<std::mutex> l(g_mu);
	return g_programs[i].user;
}

bool runs(int i)
{
	std::lock_guard<std::mutex> l(g_mu);
	return WaitForSingleObject(g_programs[i].proc, 0) == WAIT_TIMEOUT;
}

void order(int i, const std::string &line)
{
	HANDLE to;
	{
		std::lock_guard<std::mutex> l(g_mu);
		to = g_programs[i].orders;
	}
	DWORD n;
	std::string s = line + "\n";
	WriteFile(to, s.data(), (DWORD)s.size(), &n, nullptr);
}

bool provider_program(wchar_t program[MAX_PATH])
{
	wcscpy_s(program, MAX_PATH, fake_registered ? L"provider.exe" : L"");
	return fake_registered;
}

bool provider_launch(const wchar_t *, DWORD, const char *sid, struct provider_proc *p, char *err,
		     size_t errlen)
{
	static std::atomic<int> count;
	fake_launching = true;
	Sleep(fake_launch_ms);
	fake_launching = false;
	std::wstring pipe = L"\\\\.\\pipe\\uvpn-provider-test-" +
			    std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(count++);
	SECURITY_ATTRIBUTES inherit{sizeof(inherit), nullptr, TRUE};
	*p = {};
	p->chan = CreateNamedPipeW(pipe.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
				   PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, CHANNEL_MAX, CHANNEL_MAX,
				   0, nullptr);
	HANDLE client = CreateFileW(pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, &inherit,
				    OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
	DWORD mode = PIPE_READMODE_MESSAGE;
	SetNamedPipeHandleState(client, &mode, nullptr, nullptr);
	HANDLE in, orders, out, output;
	CreatePipe(&in, &orders, &inherit, 0);
	CreatePipe(&output, &out, &inherit, 0);
	SetHandleInformation(orders, HANDLE_FLAG_INHERIT, 0);
	SetHandleInformation(output, HANDLE_FLAG_INHERIT, 0);

	std::lock_guard<std::mutex> l(g_mu);
	wchar_t exe[MAX_PATH];
	GetModuleFileNameW(nullptr, exe, MAX_PATH);
	std::wstring cmd = L"\"" + std::wstring(exe) + L"\" --child " +
			   std::to_wstring((uintptr_t)client) + L" \"" +
			   std::wstring(g_how.begin(), g_how.end()) + L"\"";
	STARTUPINFOW si = {sizeof(si)};
	si.dwFlags = STARTF_USESTDHANDLES;
	si.hStdInput = in;
	si.hStdOutput = si.hStdError = out;
	PROCESS_INFORMATION pi = {};
	BOOL ok = CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE,
				 CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
	CloseHandle(client);
	CloseHandle(in);
	CloseHandle(out);
	if (!ok)
		return snprintf(err, errlen, "the test cannot start itself"), false;
	p->job = CreateJobObjectW(nullptr, nullptr);
	JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = {};
	li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
	SetInformationJobObject(p->job, JobObjectExtendedLimitInformation, &li, sizeof(li));
	AssignProcessToJobObject(p->job, pi.hProcess);
	p->proc = pi.hProcess;
	p->pid = pi.dwProcessId;

	Program g = {nullptr, orders, sid, ""}; // our own handle: the provider closes its
	DuplicateHandle(GetCurrentProcess(), pi.hProcess, GetCurrentProcess(), &g.proc, 0, FALSE,
			DUPLICATE_SAME_ACCESS);
	size_t i = g_programs.size();
	g_programs.push_back(g);
	std::thread([output, i] {
		char buf[4096];
		DWORD n;
		while (ReadFile(output, buf, sizeof(buf), &n, nullptr) && n) {
			std::lock_guard<std::mutex> l(g_mu);
			for (DWORD k = 0; k < n; k++)
				if (buf[k] != '\r')
					g_programs[i].heard += buf[k];
		}
	}).detach();
	ResumeThread(pi.hThread);
	CloseHandle(pi.hThread);
	return true;
}

// ---------------------------------------------------------------------
// control.h: a tunnel that is up at once, and down when asked

std::atomic<DWORD> fake_connect_ms;
std::atomic<bool> fake_connecting, fake_slow_stop;

namespace {

// Under its lock
bool stop_tunnel(const char *sid)
{
	struct tunnel_info &t = g_tunnel.info;
	if (t.state == TUNNEL_DISCONNECTED || !t.managed || strcmp(t.owner, sid))
		return false;
	if (t.state != TUNNEL_DISCONNECTING)
		g_tunnel.asked += "disconnect\n";
	t.state = fake_slow_stop ? TUNNEL_DISCONNECTING : TUNNEL_DISCONNECTED;
	return true;
}

} // namespace

bool control_connect_managed(struct control *, const char *text, size_t len, const char *sid,
			     char *err, size_t errlen)
{
	std::lock_guard<std::mutex> l(g_tunnel.mu);
	struct tunnel_info &t = g_tunnel.info;
	if (t.state != TUNNEL_DISCONNECTED)
		return snprintf(err, errlen, "already connected"), false;
	fake_connecting = true;
	Sleep(fake_connect_ms);
	g_tunnel.asked += "connect " + std::string(text, len) + "\n";
	t.state = TUNNEL_CONNECTED;
	t.managed = true;
	strcpy_s(t.owner, sid);
	t.epoch++;
	fake_connecting = false;
	return true;
}

void control_tunnel(struct control *, struct tunnel_info *t)
{
	std::lock_guard<std::mutex> l(g_tunnel.mu);
	*t = g_tunnel.info;
}

bool control_disconnect_managed(struct control *, const char *sid)
{
	std::lock_guard<std::mutex> l(g_tunnel.mu);
	return stop_tunnel(sid);
}

bool control_disconnect(struct control *, struct who c, struct tunnel_info *stopped, char *,
			size_t)
{
	std::lock_guard<std::mutex> l(g_tunnel.mu);
	if (stopped)
		*stopped = g_tunnel.info;
	if (!stop_tunnel(c.sid) && !stopped)
		g_tunnel.asked += "disconnect\n"; // no provider: any tunnel's
	return true;
}

void control_provider_line(struct control *, const char *line, const char *)
{
	std::lock_guard<std::mutex> l(g_mu);
	g_log += std::string(line) + "\n";
}

std::string asked()
{
	std::lock_guard<std::mutex> l(g_tunnel.mu);
	return g_tunnel.asked;
}

std::string tunnel_state()
{
	std::lock_guard<std::mutex> l(g_tunnel.mu);
	return g_tunnel.info.state == TUNNEL_DISCONNECTED     ? "down"
	       : g_tunnel.info.state == TUNNEL_DISCONNECTING ? "stopping"
							     : "up";
}

void tunnel_stopped()
{
	std::lock_guard<std::mutex> l(g_tunnel.mu);
	g_tunnel.info.state = TUNNEL_DISCONNECTED;
}

void tunnel_died(const std::string &why)
{
	std::lock_guard<std::mutex> l(g_tunnel.mu);
	g_tunnel.info.state = TUNNEL_DISCONNECTED;
	g_tunnel.info.died = g_tunnel.info.epoch;
	strcpy_s(g_tunnel.info.died_why, why.c_str());
}

void tunnel_of(const std::string &sid)
{
	std::lock_guard<std::mutex> l(g_tunnel.mu);
	g_tunnel.info.state = TUNNEL_CONNECTED;
	g_tunnel.info.managed = false;
	strcpy_s(g_tunnel.info.owner, sid.c_str());
	g_tunnel.info.epoch++;
}

std::string provider_log()
{
	std::lock_guard<std::mutex> l(g_mu);
	return g_log;
}

// ---------------------------------------------------------------------
// profiles.h, eventlog.h, disk.h

void event_log_error(const char *) {}
bool profile_check(const char *text, size_t n, char *err, size_t errlen)
{
	snprintf(err, errlen, "a bad profile");
	return std::string(text, n) != "BAD";
}

std::atomic<DWORD> fake_disk_ms;
std::atomic<int> fake_disk_reads;

void disk_read_wmi(struct disk_answer *a, DWORD)
{
	Sleep(fake_disk_ms);
	fake_disk_reads++;
	*a = {"", 1, {{"C:", true, 1, 1, ""}}};
}
