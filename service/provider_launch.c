/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: starting a provider's program as its user (provider_launch.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "provider_launch.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <userenv.h>
#include <wtsapi32.h>

#include "channel.h"
#include "setup.h"
#include "svclog.h"
#include "token.h"
#include "winerr.h"

bool provider_program(wchar_t program[MAX_PATH])
{
	DWORD len = MAX_PATH * sizeof(*program);

	if (RegGetValueW(HKEY_LOCAL_MACHINE, SETUP_REG_KEY, L"Provider", RRF_RT_REG_SZ, NULL,
			 program, &len) != ERROR_SUCCESS)
		program[0] = 0;
	return program[0] != 0;
}

/* The token of @sid in @session; NULL if that is not its user (any more): a
 * session's id is not a person */
static HANDLE user_token(DWORD session, const char *sid)
{
	char now[SVCLOG_SID];
	HANDLE tok;

	if (!WTSQueryUserToken(session, &tok))
		return NULL;
	if (token_sid(tok, now, sizeof(now)) && !strcmp(now, sid))
		return tok;
	CloseHandle(tok);
	return NULL;
}

/* An attribute list that lets @inherit be inherited and nothing else; NULL
 * with the last error set.  @inherit must stay as long as the list */
static LPPROC_THREAD_ATTRIBUTE_LIST inherit_only(HANDLE *inherit)
{
	LPPROC_THREAD_ATTRIBUTE_LIST list;
	SIZE_T size = 0;
	DWORD e;

	InitializeProcThreadAttributeList(NULL, 1, 0, &size);
	list = malloc(size);
	if (!list) {
		SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return NULL;
	}
	if (InitializeProcThreadAttributeList(list, 1, 0, &size)) {
		if (UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit,
					      sizeof(*inherit), NULL, NULL))
			return list;
		e = GetLastError();
		DeleteProcThreadAttributeList(list);
	} else {
		e = GetLastError();
	}
	free(list);
	SetLastError(e);
	return NULL;
}

/* @program with the token @tok, suspended, its channel's end @chan */
static bool create_process(const wchar_t *program, HANDLE tok, HANDLE chan, PROCESS_INFORMATION *pi)
{
	const DWORD flags = CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT |
			    CREATE_SUSPENDED | CREATE_NO_WINDOW;
	wchar_t desktop[] = L"winsta0\\default", cmd[MAX_PATH + 64];
	STARTUPINFOEXW si = {0};
	void *env = NULL;
	DWORD e;
	BOOL ok;

	swprintf(cmd, MAX_PATH + 64, L"\"%ls\" --helper %llu", program,
		 (unsigned long long)(uintptr_t)chan);
	si.StartupInfo.cb = sizeof(si);
	si.StartupInfo.lpDesktop = desktop;
	/* no list, no start: it would inherit every inheritable handle we have */
	si.lpAttributeList = inherit_only(&chan);
	if (!si.lpAttributeList)
		return false;
	ok = CreateEnvironmentBlock(&env, tok, FALSE) &&
	     CreateProcessAsUserW(tok, program, cmd, NULL, NULL, TRUE, flags, env, NULL,
				  &si.StartupInfo, pi);
	e = GetLastError();
	if (env)
		DestroyEnvironmentBlock(env);
	DeleteProcThreadAttributeList(si.lpAttributeList);
	free(si.lpAttributeList);
	SetLastError(e);
	return ok;
}

/* A job for it and whatever it starts: they end together, and with the
 * service if that crashes; NULL with the last error set */
static HANDLE make_job(HANDLE proc)
{
	JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = {0};
	HANDLE job = CreateJobObjectW(NULL, NULL);
	DWORD e;

	li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
	if (job &&
	    SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof(li)) &&
	    AssignProcessToJobObject(job, proc))
		return job;
	e = GetLastError();
	if (job)
		CloseHandle(job);
	SetLastError(e);
	return NULL;
}

/* False with the last error set */
static bool start(const wchar_t *program, HANDLE tok, HANDLE chan, struct provider_proc *p)
{
	PROCESS_INFORMATION pi;
	DWORD e;

	if (!create_process(program, tok, chan, &pi))
		return false;
	p->job = make_job(pi.hProcess);
	if (!p->job) { /* no job, no start */
		e = GetLastError();
		TerminateProcess(pi.hProcess, 1);
		CloseHandle(pi.hThread);
		CloseHandle(pi.hProcess);
		SetLastError(e);
		return false;
	}
	ResumeThread(pi.hThread);
	CloseHandle(pi.hThread);
	p->proc = pi.hProcess;
	p->pid = pi.dwProcessId;
	return true;
}

bool provider_launch(const wchar_t *program, DWORD session, const char *sid,
		     struct provider_proc *p, char *err, size_t errlen)
{
	HANDLE tok = user_token(session, sid), client;
	bool ok;

	memset(p, 0, sizeof(*p));
	err[0] = 0;
	if (!tok)
		return false;
	if (!channel_make(&p->chan, &client, err, errlen)) {
		CloseHandle(tok); /* the channel closed what it made */
		p->chan = NULL;
		return false;
	}
	ok = start(program, tok, client, p);
	if (!ok) {
		win_error(GetLastError(), err, errlen);
		CloseHandle(p->chan);
		p->chan = NULL;
	}
	CloseHandle(client); /* it has its own */
	CloseHandle(tok);
	return ok;
}
