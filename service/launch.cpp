// SPDX-License-Identifier: MPL-2.0
// uvpn-service: starting uvpn without privileges (launch.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include <winsock2.h>
#include <windows.h>
#include <objbase.h>

#include <mutex>
#include <string>
#include <vector>

#include "launch.h"
#include "profiles.h"
#include "sd.h"
#include "setup.h"
#include "util.h"

std::wstring handle_arg(HANDLE h)
{
	return std::to_wstring((unsigned long long)(uintptr_t)h);
}

namespace {

DWORD reg_dword(const wchar_t *name)
{
	DWORD v = 0, len = sizeof(v);
	RegGetValueW(HKEY_LOCAL_MACHINE, setup::REG_KEY, name, RRF_RT_REG_DWORD, nullptr, &v,
		     &len);
	return v;
}

// The desktop uvpn runs on.  Every process connects to a
// window station and desktop when user32 starts, and the service's own
// allow SYSTEM only, which uvpn's token no longer counts as: it would fail
// to start (STATUS_DLL_INIT_FAILED).  So uvpn gets a window station and
// desktop of its own, made once, which its token may use (at low
// integrity).  Empty if they cannot be made.
std::wstring uvpn_desktop()
{
	static std::mutex mu;
	static std::wstring desktop;
	std::lock_guard<std::mutex> l(mu);
	if (!desktop.empty())
		return desktop;
	Sd sd(L"D:P(A;;GA;;;SY)(A;;GA;;;WD)S:(ML;;NW;;;LW)");
	if (!sd.valid())
		return {};
	HWINSTA ws = CreateWindowStationW(L"uvpn", 0, WINSTA_ALL_ACCESS, &sd.sa);
	if (!ws)
		return {};
	HWINSTA prev = GetProcessWindowStation();
	// a desktop is made in the process's window station
	if (!SetProcessWindowStation(ws)) {
		CloseWindowStation(ws);
		return {};
	}
	HDESK d = CreateDesktopW(L"uvpn", nullptr, nullptr, 0, GENERIC_ALL, &sd.sa);
	SetProcessWindowStation(prev);
	if (!d) {
		CloseWindowStation(ws);
		return {};
	}
	// both stay open for the life of the service
	desktop = L"uvpn\\uvpn";
	return desktop;
}

// The token uvpn runs with: the service's, with every privilege removed,
// SYSTEM and Administrators only for deny, at low integrity.  uvpn can then
// use the handles it inherits and open sockets, and little else.
HANDLE restricted_token(std::string *err)
{
	HANDLE self = nullptr, tok = nullptr;
	if (!OpenProcessToken(GetCurrentProcess(),
			      TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY |
				      TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
			      &self)) {
		*err = "OpenProcessToken: " + util::win_error(GetLastError());
		return nullptr;
	}
	BYTE sys[SECURITY_MAX_SID_SIZE], adm[SECURITY_MAX_SID_SIZE], low[SECURITY_MAX_SID_SIZE];
	DWORD n1 = sizeof(sys), n2 = sizeof(adm), n3 = sizeof(low);
	CreateWellKnownSid(WinLocalSystemSid, nullptr, sys, &n1);
	CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adm, &n2);
	CreateWellKnownSid(WinLowLabelSid, nullptr, low, &n3);
	SID_AND_ATTRIBUTES deny[2] = {{sys, 0}, {adm, 0}};
	BOOL ok = CreateRestrictedToken(self, DISABLE_MAX_PRIVILEGE, 2, deny, 0, nullptr, 0,
					nullptr, &tok);
	DWORD e = GetLastError();
	CloseHandle(self);
	if (!ok) {
		*err = "CreateRestrictedToken: " + util::win_error(e);
		return nullptr;
	}
	TOKEN_MANDATORY_LABEL tml = {{low, SE_GROUP_INTEGRITY}};
	if (!SetTokenInformation(tok, TokenIntegrityLevel, &tml,
				 sizeof(tml) + GetLengthSid(low))) {
		*err = "setting the integrity level: " + util::win_error(GetLastError());
		CloseHandle(tok);
		return nullptr;
	}
	return tok;
}

// Whether uvpn runs its data plane in userspace (udco) on ovpn-dco's packet
// mode, the default, or in the driver: HKLM\SOFTWARE\uvpn, DWORD PacketMode
// = 0 for the driver.  uvpn learns it from its environment,
// LIBDCO_BACKEND=userspace, as libdco picks its backend on Linux.
bool packet_mode()
{
	DWORD v = 1, len = sizeof(v);
	RegGetValueW(HKEY_LOCAL_MACHINE, setup::REG_KEY, L"PacketMode", RRF_RT_REG_DWORD, nullptr,
		     &v, &len);
	return v != 0;
}

// Our environment, plus @add ("NAME=value"), for CreateProcess
std::vector<wchar_t> environment_with(const std::wstring &add)
{
	std::vector<wchar_t> env;
	wchar_t *cur = GetEnvironmentStringsW();
	for (const wchar_t *p = cur; p && *p; p += wcslen(p) + 1) {
		// one LIBDCO_BACKEND, ours
		if (!_wcsnicmp(p, L"LIBDCO_BACKEND=", 15))
			continue;
		env.insert(env.end(), p, p + wcslen(p) + 1);
	}
	if (cur)
		FreeEnvironmentStringsW(cur);
	env.insert(env.end(), add.begin(), add.end());
	env.push_back(0);
	env.push_back(0);
	return env;
}

// The channel: a message-mode pipe under a fresh name, one instance, open
// to SYSTEM only.  We connect its client end ourselves, for uvpn to
// inherit, so nobody else can.
} // namespace

bool make_channel(HANDLE *server, HANDLE *client, std::string *err)
{
	GUID g;
	wchar_t gs[64];
	CoCreateGuid(&g);
	StringFromGUID2(g, gs, ARRAYSIZE(gs));
	std::wstring name = L"\\\\.\\pipe\\uvpn-helper-" + std::wstring(gs);
	Sd sd(L"D:P(A;;GA;;;SY)");
	if (!sd.valid()) {
		*err = "the channel's security descriptor: " + util::win_error(GetLastError());
		return false;
	}
	*server = CreateNamedPipeW(name.c_str(),
				   PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
					   FILE_FLAG_FIRST_PIPE_INSTANCE,
				   PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT |
					   PIPE_REJECT_REMOTE_CLIENTS,
				   1, CHAN_MAX, CHAN_MAX, 0, &sd.sa);
	if (*server == INVALID_HANDLE_VALUE) {
		*err = "creating the channel: " + util::win_error(GetLastError());
		return false;
	}
	SECURITY_ATTRIBUTES inh{sizeof(inh), nullptr, TRUE};
	// overlapped, as uvpn uses it
	*client = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, &inh, OPEN_EXISTING,
			      FILE_FLAG_OVERLAPPED, nullptr);
	DWORD mode = PIPE_READMODE_MESSAGE;
	if (*client == INVALID_HANDLE_VALUE ||
	    !SetNamedPipeHandleState(*client, &mode, nullptr, nullptr)) {
		*err = "opening the channel: " + util::win_error(GetLastError());
		if (*client != INVALID_HANDLE_VALUE)
			CloseHandle(*client);
		CloseHandle(*server);
		return false;
	}
	return true;
}

namespace {

// What starting uvpn takes, besides its output pipe
struct Start {
	std::wstring cmd;
	std::wstring desktop; // uvpn's own
	HANDLE token = nullptr;
	std::vector<HANDLE> inherit; // closed once uvpn has them
	HANDLE chan = nullptr; // our end of the channel
	bool packet = false;   // uvpn's data plane in userspace, on packet mode

	void close_inherited()
	{
		for (HANDLE h : inherit)
			CloseHandle(h);
		inherit.clear();
		if (token)
			CloseHandle(token);
		token = nullptr;
	}
	void close()
	{
		close_inherited();
		if (chan)
			CloseHandle(chan);
		chan = nullptr;
	}
};

// uvpn without privileges: it inherits the channel, the profile and the
// adapter's device, open, and runs with a restricted token on a desktop
// of its own
std::string prepare(const std::wstring &path, Start *st)
{
	std::string err;
	HANDLE client;
	if (!make_channel(&st->chan, &client, &err))
		return err;
	st->inherit.push_back(client);

	SECURITY_ATTRIBUTES inh{sizeof(inh), nullptr, TRUE};
	HANDLE cfg = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
				 &inh, OPEN_EXISTING, 0, nullptr);
	if (cfg == INVALID_HANDLE_VALUE) {
		DWORD e = GetLastError();
		st->close();
		return "cannot open the profile: " + util::win_error(e);
	}
	st->inherit.push_back(cfg);

	std::wstring dev = setup::adapter_device_path();
	HANDLE dco = dev.empty() ? INVALID_HANDLE_VALUE
				 : CreateFileW(dev.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
					       &inh, OPEN_EXISTING,
					       FILE_ATTRIBUTE_SYSTEM | FILE_FLAG_OVERLAPPED,
					       nullptr);
	if (dco == INVALID_HANDLE_VALUE) {
		DWORD e = dev.empty() ? ERROR_FILE_NOT_FOUND : GetLastError();
		st->close();
		if (e == ERROR_ACCESS_DENIED || e == ERROR_SHARING_VIOLATION)
			return "the uvpn adapter is in use (by another VPN client?)";
		return "cannot open the uvpn adapter: " + util::win_error(e);
	}
	st->inherit.push_back(dco);
	st->packet = packet_mode();

	st->token = restricted_token(&err);
	if (!st->token) {
		st->close();
		return err;
	}
	st->desktop = uvpn_desktop();
	if (st->desktop.empty()) {
		DWORD e = GetLastError();
		st->close();
		return "cannot make a desktop for uvpn: " + util::win_error(e);
	}

	std::wstring exe = reg_dword(L"HelperTest")
				   ? L"\"" + util::exe_dir() + L"uvpn-service.exe\" --fake-uvpn"
				   : L"\"" + util::exe_dir() + L"uvpn.exe\"";
	st->cmd = exe + L" --helper " + handle_arg(client) + L" --config-handle " +
		  handle_arg(cfg) + L" --dco-handle " + handle_arg(dco);
	return {};
}

} // namespace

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

void Uvpn::resume()
{
	if (thread) {
		ResumeThread(thread);
		CloseHandle(thread);
		thread = nullptr;
	}
}

void Uvpn::close()
{
	if (job)
		TerminateJobObject(job, 1);
	else if (proc)
		TerminateProcess(proc, 1);
	for (HANDLE *h : {&thread, &proc, &job, &chan, &out})
		if (*h) {
			CloseHandle(*h);
			*h = nullptr;
		}
}

std::string launch(const std::wstring &path, Uvpn *u)
{
	Start st;
	ULONGLONG t0 = GetTickCount64();
	std::string err = prepare(path, &st);
	u->prepare_ms = GetTickCount64() - t0;
	if (!err.empty())
		return err;
	u->chan = st.chan;
	st.chan = nullptr;

	// uvpn's stdout and stderr go to one pipe we read
	SECURITY_ATTRIBUTES inh{sizeof(inh), nullptr, TRUE};
	HANDLE wr;
	if (!CreatePipe(&u->out, &wr, &inh, 0)) {
		DWORD e = GetLastError();
		st.close();
		u->close();
		return "CreatePipe: " + util::win_error(e);
	}
	SetHandleInformation(u->out, HANDLE_FLAG_INHERIT, 0);
	HANDLE nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &inh,
				 OPEN_EXISTING, 0, nullptr);

	STARTUPINFOEXW si = {};
	si.StartupInfo.cb = sizeof(si);
	si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
	si.StartupInfo.hStdInput = nul;
	si.StartupInfo.hStdOutput = wr;
	si.StartupInfo.hStdError = wr;
	si.StartupInfo.lpDesktop = st.desktop.data();
	// inherit only these
	std::vector<HANDLE> inherit = {nul, wr};
	inherit.insert(inherit.end(), st.inherit.begin(), st.inherit.end());
	// without the list, uvpn would inherit every inheritable handle we
	// have: no list, no uvpn
	SIZE_T attr_size = 0;
	InitializeProcThreadAttributeList(nullptr, 1, 0, &attr_size);
	std::vector<BYTE> attr(attr_size);
	si.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)attr.data();
	BOOL ok = InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attr_size);
	bool have_list = ok;
	ok = ok && UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
					     inherit.data(), inherit.size() * sizeof(HANDLE), nullptr,
					     nullptr);

	std::vector<wchar_t> env;
	if (st.packet)
		env = environment_with(L"LIBDCO_BACKEND=userspace");
	PROCESS_INFORMATION pi;
	std::wstring cmdline = st.cmd; // CreateProcessW may write to it
	// No console: uvpn writes to the pipe, reads NUL.  A console, even a
	// hidden one (CREATE_NO_WINDOW), is a conhost.exe started for it on
	// its desktop, which took most of a second of every connect.
	DWORD flags = DETACHED_PROCESS | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT |
		      CREATE_UNICODE_ENVIRONMENT;
	t0 = GetTickCount64();
	ok = ok && CreateProcessAsUserW(st.token, nullptr, cmdline.data(), nullptr, nullptr, TRUE,
					flags, env.empty() ? nullptr : env.data(),
					util::exe_dir().c_str(), &si.StartupInfo,
					&pi);
	DWORD e = GetLastError();
	u->create_ms = GetTickCount64() - t0;
	if (have_list)
		DeleteProcThreadAttributeList(si.lpAttributeList);
	CloseHandle(wr);
	CloseHandle(nul);
	st.close(); // uvpn has its own copies now
	if (!ok) {
		u->close();
		return "cannot start uvpn.exe: " + util::win_error(e);
	}
	u->proc = pi.hProcess;
	u->thread = pi.hThread;

	// A job of its own for this uvpn: one process (it may start no other,
	// which would outlive the session holding the adapter), killed when
	// the session ends, or with the service if that crashes (closing the
	// last handle kills the job).
	u->job = CreateJobObjectW(nullptr, nullptr);
	JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = {};
	li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
					      JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
					      JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
	li.BasicLimitInformation.ActiveProcessLimit = 1;
	if (!u->job ||
	    !SetInformationJobObject(u->job, JobObjectExtendedLimitInformation, &li, sizeof(li)) ||
	    !AssignProcessToJobObject(u->job, u->proc)) {
		e = GetLastError();
		if (u->job) {
			CloseHandle(u->job);
			u->job = nullptr;
		}
		u->close();
		return "cannot confine uvpn.exe: " + util::win_error(e);
	}
	return {};
}
