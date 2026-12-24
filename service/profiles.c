/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: its files and the profiles (profiles.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "profiles.h"

#include <aclapi.h>
#include <objbase.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "eventlog.h"
#include "sd.h"

#define CONFIG L"config" /* the profiles' directory */

/* ------------------------------------------------------------------ */
/* where they are */

/* %ProgramData%\uvpn; DATA_DIR in the tests */
static void data_dir(wchar_t *dir, size_t len)
{
#ifdef DATA_DIR
	swprintf(dir, len, L"%ls", DATA_DIR);
#else
	PWSTR base = NULL;
	bool ok = SUCCEEDED(SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, NULL, &base));

	swprintf(dir, len, L"%ls\\uvpn", ok ? base : L"C:\\ProgramData");
	CoTaskMemFree(base);
#endif
}

void data_file(const wchar_t *name, wchar_t *path, size_t len)
{
	wchar_t dir[MAX_PATH];

	data_dir(dir, MAX_PATH);
	swprintf(path, len, name[0] ? L"%ls\\%ls" : L"%ls", dir, name);
}

/* ------------------------------------------------------------------ */
/* the directories */

/* Is @dir a directory of ours: a real one (no junction or link) owned by
 * SYSTEM or the administrators? */
static bool is_ours(const wchar_t *dir)
{
	DWORD a = GetFileAttributesW(dir);
	PSECURITY_DESCRIPTOR sd = NULL;
	PSID owner = NULL;
	bool ours;

	if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY) ||
	    (a & FILE_ATTRIBUTE_REPARSE_POINT))
		return false;
	if (GetNamedSecurityInfoW(dir, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, NULL,
				  NULL, NULL, &sd) != ERROR_SUCCESS)
		return false;
	ours = IsWellKnownSid(owner, WinLocalSystemSid) ||
	       IsWellKnownSid(owner, WinBuiltinAdministratorsSid);
	LocalFree(sd);
	return ours;
}

static bool move_aside(const wchar_t *dir)
{
	wchar_t aside[MAX_PATH + 64], unique[64];
	GUID g;

	CoCreateGuid(&g);
	StringFromGUID2(&g, unique, ARRAYSIZE(unique));
	swprintf(aside, ARRAYSIZE(aside), L"%ls.untrusted-%ls", dir, unique);
	/* a junction or link moves as itself, not its target */
	if (!MoveFileExW(dir, aside, 0)) {
		event_log(EVENTLOG_ERROR_TYPE,
			  L"%ls is not the service's and cannot be moved aside: error %lu", dir,
			  GetLastError());
		return false;
	}
	event_log(EVENTLOG_WARNING_TYPE, L"%ls was not the service's: moved to %ls", dir, aside);
	return true;
}

/* @dir made ours, SYSTEM's and readable by SYSTEM and administrators only.
 * One that is there but not ours (a user may create it in ProgramData before
 * uvpn is installed, keeping it as its owner, or make it a link) is moved
 * aside, not taken over: what they put in it, such as links where we write
 * profiles or the log, would stay. */
static bool make_ours(const wchar_t *dir, SECURITY_ATTRIBUTES *sa)
{
	if (GetFileAttributesW(dir) != INVALID_FILE_ATTRIBUTES && !is_ours(dir) &&
	    !move_aside(dir))
		return false;
	CreateDirectoryW(dir, sa);
	SetFileSecurityW(dir,
			 OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION |
				 PROTECTED_DACL_SECURITY_INFORMATION,
			 sa->lpSecurityDescriptor);
	if (is_ours(dir))
		return true;
	event_log(EVENTLOG_ERROR_TYPE, L"cannot make %ls the service's", dir);
	return false;
}

bool make_dirs(void)
{
	wchar_t data[MAX_PATH], config[MAX_PATH];
	SECURITY_ATTRIBUTES sa;
	bool ok;

	if (!sd_make(L"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", &sa)) {
		event_log(EVENTLOG_ERROR_TYPE,
			  L"the data folders' security descriptor: error %lu", GetLastError());
		return false;
	}
	data_file(L"", data, MAX_PATH);
	data_file(CONFIG, config, MAX_PATH);
	ok = make_ours(data, &sa) && make_ours(config, &sa);
	LocalFree(sa.lpSecurityDescriptor);
	return ok;
}

/* ------------------------------------------------------------------ */
/* the profiles */

bool profile_valid_name(const char *name)
{
	static const char may[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
				  "-_. ";
	size_t len = strlen(name);

	return len && len < PROFILE_NAME && strspn(name, may) == len && name[0] != '.' &&
	       name[0] != ' ' && name[len - 1] != '.' && name[len - 1] != ' ';
}

bool profile_path(const char *name, wchar_t *path, size_t len)
{
	wchar_t dir[MAX_PATH];

	if (!profile_valid_name(name))
		return false;
	data_file(CONFIG, dir, MAX_PATH);
	return _snwprintf_s(path, len, _TRUNCATE, L"%ls\\%hs.conf", dir, name) > 0;
}

bool profile_find(const char *name, wchar_t *path, size_t len)
{
	return profile_path(name, path, len) &&
	       GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}

/* The name of the profile in @file, "NAME.conf"; false if it is none */
static bool name_of(wchar_t *file, profile_name name)
{
	wchar_t *ext = wcsrchr(file, L'.');

	if (!ext || _wcsicmp(ext, L".conf")) /* "*.conf" matches short names too */
		return false;
	*ext = 0;
	return WideCharToMultiByte(CP_UTF8, 0, file, -1, name, PROFILE_NAME, NULL, NULL) &&
	       profile_valid_name(name);
}

static int by_name(const void *a, const void *b)
{
	return strcmp(a, b);
}

int profile_list(profile_name **names)
{
	profile_name *all = NULL, *more;
	wchar_t files[MAX_PATH];
	WIN32_FIND_DATAW fd;
	int n = 0;
	HANDLE h;

	*names = NULL;
	data_file(CONFIG L"\\*.conf", files, MAX_PATH);
	h = FindFirstFileW(files, &fd);
	if (h == INVALID_HANDLE_VALUE)
		return 0;
	do {
		more = realloc(all, (n + 1) * sizeof(*all));
		if (!more)
			break;
		all = more;
		if (name_of(fd.cFileName, all[n]))
			n++;
	} while (FindNextFileW(h, &fd));
	FindClose(h);
	if (n)
		qsort(all, n, sizeof(*all), by_name);
	*names = all;
	return n;
}
