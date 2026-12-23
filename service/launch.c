/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: starting uvpn without privileges (launch.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "launch.h"

#include <sddl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "channel.h"
#include "setup.h"
#include "winerr.h"

/* What uvpn inherits, all of it */
enum { IN_CHAN, IN_PROFILE, IN_ADAPTER, IN_NUL, IN_OUT, INHERITED };

/* @what failed with @e: false */
static bool failed(const char *what, DWORD e, char *err, size_t errlen)
{
	char why[300];

	snprintf(err, errlen, "%s: %s", what, win_error(e, why, sizeof(why)));
	return false;
}

static DWORD reg_dword(const wchar_t *name, DWORD otherwise)
{
	DWORD v, len = sizeof(v);

	return RegGetValueW(HKEY_LOCAL_MACHINE, SETUP_REG_KEY, name, RRF_RT_REG_DWORD, NULL, &v,
			    &len) == ERROR_SUCCESS
		       ? v
		       : otherwise;
}

/* ------------------------------------------------------------------ */
/* what uvpn is given */

static bool open_profile(const wchar_t *path, HANDLE *profile, char *err, size_t errlen)
{
	SECURITY_ATTRIBUTES inherit = {sizeof(inherit), NULL, TRUE};

	*profile = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, &inherit, OPEN_EXISTING, 0,
			       NULL);
	return *profile != INVALID_HANDLE_VALUE ||
	       failed("cannot open the profile", GetLastError(), err, errlen);
}

static bool open_adapter(HANDLE *adapter, char *err, size_t errlen)
{
	SECURITY_ATTRIBUTES inherit = {sizeof(inherit), NULL, TRUE};
	wchar_t path[1024];
	DWORD e;

	if (!setup_adapter_device_path(path, 1024))
		return failed("cannot open the uvpn adapter", ERROR_FILE_NOT_FOUND, err, errlen);
	*adapter = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, &inherit, OPEN_EXISTING,
			       FILE_ATTRIBUTE_SYSTEM | FILE_FLAG_OVERLAPPED, NULL);
	if (*adapter != INVALID_HANDLE_VALUE)
		return true;
	e = GetLastError();
	if (e != ERROR_ACCESS_DENIED && e != ERROR_SHARING_VIOLATION)
		return failed("cannot open the uvpn adapter", e, err, errlen);
	snprintf(err, errlen, "the uvpn adapter is in use (by another VPN client?)");
	return false;
}

/* NUL to read, and one pipe for stdout and stderr, whose end @read is ours */
static bool open_output(HANDLE *nul, HANDLE *out, HANDLE *read, char *err, size_t errlen)
{
	SECURITY_ATTRIBUTES inherit = {sizeof(inherit), NULL, TRUE};

	if (!CreatePipe(read, out, &inherit, 0))
		return failed("CreatePipe", GetLastError(), err, errlen);
	SetHandleInformation(*read, HANDLE_FLAG_INHERIT, 0);
	*nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &inherit,
			   OPEN_EXISTING, 0, NULL);
	return *nul != INVALID_HANDLE_VALUE || failed("NUL", GetLastError(), err, errlen);
}

/* The token uvpn runs with: the service's, with every privilege removed,
 * SYSTEM and Administrators only for deny, at low integrity.  uvpn can then
 * use the handles it inherits and open sockets, and little else. */
static bool restricted_token(HANDLE *token, char *err, size_t errlen)
{
	BYTE sys[SECURITY_MAX_SID_SIZE], adm[SECURITY_MAX_SID_SIZE], low[SECURITY_MAX_SID_SIZE];
	DWORD nsys = sizeof(sys), nadm = sizeof(adm), nlow = sizeof(low), e;
	SID_AND_ATTRIBUTES deny[2] = {{sys, 0}, {adm, 0}};
	TOKEN_MANDATORY_LABEL label = {{low, SE_GROUP_INTEGRITY}};
	HANDLE self;
	BOOL ok;

	if (!OpenProcessToken(GetCurrentProcess(),
			      TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY |
				      TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
			      &self))
		return failed("OpenProcessToken", GetLastError(), err, errlen);
	CreateWellKnownSid(WinLocalSystemSid, NULL, sys, &nsys);
	CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, adm, &nadm);
	CreateWellKnownSid(WinLowLabelSid, NULL, low, &nlow);
	ok = CreateRestrictedToken(self, DISABLE_MAX_PRIVILEGE, 2, deny, 0, NULL, 0, NULL, token);
	e = GetLastError();
	CloseHandle(self);
	if (!ok)
		return failed("CreateRestrictedToken", e, err, errlen);
	return SetTokenInformation(*token, TokenIntegrityLevel, &label,
				   sizeof(label) + GetLengthSid(low)) ||
	       failed("setting the integrity level", GetLastError(), err, errlen);
}

/* A window station "uvpn" with a desktop "uvpn", open to every token at low
 * integrity and up */
static bool make_desktop(void)
{
	SECURITY_ATTRIBUTES sa = {sizeof(sa), NULL, FALSE};
	HWINSTA ours = GetProcessWindowStation(), ws;
	HDESK desk = NULL;
	DWORD e;

	if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
		    L"D:P(A;;GA;;;SY)(A;;GA;;;WD)S:(ML;;NW;;;LW)", SDDL_REVISION_1,
		    &sa.lpSecurityDescriptor, NULL))
		return false;
	ws = CreateWindowStationW(L"uvpn", 0, WINSTA_ALL_ACCESS, &sa);
	/* a desktop is made in the process's window station */
	if (ws && SetProcessWindowStation(ws)) {
		desk = CreateDesktopW(L"uvpn", NULL, NULL, 0, GENERIC_ALL, &sa);
		e = GetLastError();
		SetProcessWindowStation(ours);
	} else {
		e = GetLastError();
	}
	if (ws && !desk)
		CloseWindowStation(ws);
	LocalFree(sa.lpSecurityDescriptor);
	SetLastError(e);
	return desk != NULL;
}

/* The desktop uvpn runs on.  Every process connects to a window station and
 * desktop when user32 starts, and the service's own allow SYSTEM only, which
 * uvpn's token no longer counts as: it would fail to start
 * (STATUS_DLL_INIT_FAILED).  So uvpn gets its own, made once and open for
 * the life of the service.  The session starts one uvpn at a time, so no
 * lock. */
static bool have_desktop(char *err, size_t errlen)
{
	static bool made;

	if (!made)
		made = make_desktop();
	return made || failed("cannot make a desktop for uvpn", GetLastError(), err, errlen);
}

/* ------------------------------------------------------------------ */
/* the process */

/* Our environment with @add ("NAME=value") for LIBDCO_BACKEND, allocated */
static wchar_t *environment_with(const wchar_t *add)
{
	wchar_t *cur = GetEnvironmentStringsW(), *env, *to;
	const wchar_t *p = cur;

	if (!cur)
		return NULL;
	while (*p)
		p += wcslen(p) + 1;
	env = to = malloc((p - cur + wcslen(add) + 2) * sizeof(*env));
	for (p = cur; env && *p; p += wcslen(p) + 1) {
		if (!_wcsnicmp(p, L"LIBDCO_BACKEND=", 15))
			continue;
		wcscpy(to, p);
		to += wcslen(p) + 1;
	}
	if (env) {
		wcscpy(to, add);
		to[wcslen(add) + 1] = 0;
	}
	FreeEnvironmentStringsW(cur);
	return env;
}

/* uvpn's command line, and the folder it runs in: ours */
static bool command_line(const HANDLE *in, wchar_t *cmd, size_t len, wchar_t dir[MAX_PATH])
{
	bool fake = reg_dword(L"HelperTest", 0) != 0;
	DWORD n = GetModuleFileNameW(NULL, dir, MAX_PATH);

	if (!n || n == MAX_PATH) { /* cut short, it names another folder */
		SetLastError(ERROR_FILENAME_EXCED_RANGE);
		return false;
	}
	wcsrchr(dir, L'\\')[1] = 0;
	swprintf(cmd, len, L"\"%ls%ls --helper %llu --config-handle %llu --dco-handle %llu", dir,
		 fake ? L"uvpn-service.exe\" --fake-uvpn" : L"uvpn.exe\"",
		 (unsigned long long)(uintptr_t)in[IN_CHAN],
		 (unsigned long long)(uintptr_t)in[IN_PROFILE],
		 (unsigned long long)(uintptr_t)in[IN_ADAPTER]);
	return true;
}

/* uvpn, suspended, inheriting @in only */
static bool create_process(HANDLE token, HANDLE *in, struct uvpn_proc *u)
{
	/* No console: uvpn writes to the pipe, reads NUL.  A console, even a
	 * hidden one (CREATE_NO_WINDOW), is a conhost.exe started for it on
	 * its desktop, which took most of a second of every connect. */
	const DWORD flags = DETACHED_PROCESS | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT |
			    CREATE_UNICODE_ENVIRONMENT;
	/* uvpn's data plane in userspace (udco) on ovpn-dco's packet mode, the
	 * default, or in the driver: PacketMode = 0 */
	bool packet = reg_dword(L"PacketMode", 1) != 0;
	wchar_t desktop[] = L"uvpn\\uvpn", cmd[MAX_PATH + 256], dir[MAX_PATH];
	wchar_t *env = packet ? environment_with(L"LIBDCO_BACKEND=userspace") : NULL;
	STARTUPINFOEXW si = {0};
	PROCESS_INFORMATION pi;
	SIZE_T size = 0;
	DWORD e;
	BOOL ok;

	si.StartupInfo.cb = sizeof(si);
	si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
	si.StartupInfo.hStdInput = in[IN_NUL];
	si.StartupInfo.hStdOutput = si.StartupInfo.hStdError = in[IN_OUT];
	si.StartupInfo.lpDesktop = desktop;
	if (!command_line(in, cmd, MAX_PATH + 256, dir)) {
		free(env);
		return false;
	}

	/* without the list, uvpn would inherit every inheritable handle we
	 * have: no list, no uvpn */
	InitializeProcThreadAttributeList(NULL, 1, 0, &size);
	si.lpAttributeList = malloc(size);
	if (!si.lpAttributeList || (packet && !env)) {
		free(si.lpAttributeList);
		free(env);
		SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return false;
	}
	ok = InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &size);
	if (ok) {
		ok = UpdateProcThreadAttribute(si.lpAttributeList, 0,
					       PROC_THREAD_ATTRIBUTE_HANDLE_LIST, in,
					       INHERITED * sizeof(*in), NULL, NULL) &&
		     CreateProcessAsUserW(token, NULL, cmd, NULL, NULL, TRUE, flags, env, dir,
					  &si.StartupInfo, &pi);
		e = GetLastError();
		DeleteProcThreadAttributeList(si.lpAttributeList);
	} else {
		e = GetLastError();
	}
	free(si.lpAttributeList);
	free(env);
	if (ok) {
		u->proc = pi.hProcess;
		u->thread = pi.hThread;
	}
	SetLastError(e);
	return ok;
}

/* A job of its own for this uvpn: one process (it may start no other, which
 * would outlive the session holding the adapter), killed when the session
 * ends, or with the service if that crashes (closing the last handle kills
 * the job) */
static bool confine(struct uvpn_proc *u)
{
	JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = {0};

	li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
					      JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
					      JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
	li.BasicLimitInformation.ActiveProcessLimit = 1;
	u->job = CreateJobObjectW(NULL, NULL);
	return u->job &&
	       SetInformationJobObject(u->job, JobObjectExtendedLimitInformation, &li,
				       sizeof(li)) &&
	       AssignProcessToJobObject(u->job, u->proc);
}

static void close_handle(HANDLE *h)
{
	if (*h && *h != INVALID_HANDLE_VALUE)
		CloseHandle(*h);
	*h = NULL;
}

/* A start that failed: kill it, close everything */
static void abandon(struct uvpn_proc *u)
{
	if (u->proc)
		TerminateProcess(u->proc, 1);
	close_handle(&u->thread);
	close_handle(&u->proc);
	close_handle(&u->job);
	close_handle(&u->chan);
	close_handle(&u->out);
}

static bool start(HANDLE token, HANDLE *in, struct uvpn_proc *u, char *err, size_t errlen)
{
	ULONGLONG t0 = GetTickCount64();
	bool ok = create_process(token, in, u);

	u->create_ms = GetTickCount64() - t0;
	if (!ok)
		return failed("cannot start uvpn.exe", GetLastError(), err, errlen);
	return confine(u) || failed("cannot confine uvpn.exe", GetLastError(), err, errlen);
}

bool launch(const wchar_t *path, struct uvpn_proc *u, char *err, size_t errlen)
{
	ULONGLONG t0 = GetTickCount64();
	HANDLE in[INHERITED] = {0}, token = NULL;
	bool ok;

	memset(u, 0, sizeof(*u));
	ok = channel_make(&u->chan, &in[IN_CHAN], err, errlen);
	if (!ok) {
		u->chan = in[IN_CHAN] = NULL; /* it closed what it made */
		return false;
	}
	ok = open_profile(path, &in[IN_PROFILE], err, errlen) &&
	     open_adapter(&in[IN_ADAPTER], err, errlen) &&
	     open_output(&in[IN_NUL], &in[IN_OUT], &u->out, err, errlen) &&
	     restricted_token(&token, err, errlen) && have_desktop(err, errlen);
	u->prepare_ms = GetTickCount64() - t0;
	ok = ok && start(token, in, u, err, errlen);

	/* uvpn has its own copies now */
	for (int i = 0; i < INHERITED; i++)
		close_handle(&in[i]);
	close_handle(&token);
	if (!ok)
		abandon(u);
	return ok;
}

void launch_resume(struct uvpn_proc *u)
{
	ResumeThread(u->thread);
	close_handle(&u->thread);
}
