/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the log (svclog.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <windows.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "svclog.h"

/* ------------------------------------------------------------------ */
/* the file */

static void file_open(struct svclog *l)
{
	HANDLE f = CreateFileW(l->path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
			       CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);

	l->file = f == INVALID_HANDLE_VALUE ? NULL : f;
	l->file_bytes = 0;
}

static void file_close(struct svclog *l)
{
	if (l->file)
		CloseHandle(l->file);
	l->file = NULL;
}

/* Where the older half goes */
static void old_path(const struct svclog *l, wchar_t *path, size_t len)
{
	swprintf(path, len, L"%ls.1", l->path);
}

static void file_write(struct svclog *l, const char *text)
{
	wchar_t old[MAX_PATH + 2];
	DWORD n;

	if (l->file && l->file_bytes > SVCLOG_FILE_MAX) {
		file_close(l);
		old_path(l, old, MAX_PATH + 2);
		MoveFileExW(l->path, old, MOVEFILE_REPLACE_EXISTING);
		file_open(l);
	}
	if (!l->file)
		return;
	WriteFile(l->file, text, (DWORD)strlen(text), &n, NULL);
	WriteFile(l->file, "\n", 1, &n, NULL);
	l->file_bytes += strlen(text) + 1;
}

/* ------------------------------------------------------------------ */
/* the lines */

static struct svclog_line *line_at(struct svclog *l, int i)
{
	return &l->lines[(l->first + i) % SVCLOG_LINES];
}

static uint64_t next_seq(const struct svclog *l)
{
	return l->first_seq + l->count;
}

static void drop_first(struct svclog *l)
{
	free(line_at(l, 0)->text);
	line_at(l, 0)->text = NULL;
	l->first = (l->first + 1) % SVCLOG_LINES;
	l->first_seq++;
	l->count--;
}

/* @text is the log's from here on */
static void add(struct svclog *l, const char *sid, char *text)
{
	struct svclog_line *line;

	if (!text)
		return; /* out of memory: a line less */
	AcquireSRWLockExclusive(&l->lock);
	if (l->count == SVCLOG_LINES)
		drop_first(l);
	line = line_at(l, l->count++);
	line->text = text;
	snprintf(line->sid, sizeof(line->sid), "%s", sid ? sid : "");
	file_write(l, text);
	ReleaseSRWLockExclusive(&l->lock);
	WakeAllConditionVariable(&l->changed);
}

/* @prefix and @text, allocated */
static char *join(const char *prefix, const char *text)
{
	size_t len = strlen(prefix) + strlen(text) + 1;
	char *s = malloc(len);

	if (s)
		snprintf(s, len, "%s%s", prefix, text);
	return s;
}

void svclog_add(struct svclog *l, const char *sid, const char *text)
{
	char stamp[32];
	SYSTEMTIME t;

	GetLocalTime(&t);
	snprintf(stamp, sizeof(stamp), "%04u-%02u-%02u %02u:%02u:%02u.%03u ", t.wYear, t.wMonth,
		 t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
	add(l, sid, join(stamp, text));
}

/* Is @what near the start of @text: first, or after a time stamp? */
static bool starts_as(const char *text, const char *what)
{
	const char *at = strstr(text, what);

	return at && at - text < 40;
}

void svclog_add_uvpn(struct svclog *l, const char *text)
{
	bool as_ours = starts_as(text, "uvpn-service:") || starts_as(text, "provider:");

	add(l, NULL, join(as_ours ? "uvpn: " : "", text));
}

/* ------------------------------------------------------------------ */
/* a tunnel */

void svclog_init(struct svclog *l, uint64_t epoch)
{
	memset(l, 0, sizeof(*l));
	InitializeSRWLock(&l->lock);
	InitializeConditionVariable(&l->changed);
	l->first_seq = l->ended_seq = 1;
	l->epoch = epoch;
}

/* The provider's lines since the last tunnel ended stay, numbered anew up
 * to the same next number; the rest go */
static void keep_lead(struct svclog *l)
{
	uint64_t next = next_seq(l);
	int kept = 0;

	for (int i = 0; i < l->count; i++) {
		struct svclog_line *line = line_at(l, i);

		if (line->sid[0] && l->first_seq + i >= l->ended_seq) {
			struct svclog_line keep = *line;

			line->text = NULL;
			*line_at(l, kept++) = keep;
		} else {
			free(line->text);
			line->text = NULL;
		}
	}
	l->count = kept;
	l->first_seq = next - kept;
}

void svclog_begin(struct svclog *l, uint64_t epoch, const char *owner, const wchar_t *path)
{
	wchar_t old[MAX_PATH + 2];

	AcquireSRWLockExclusive(&l->lock);
	keep_lead(l);
	l->epoch = epoch;
	snprintf(l->owner, sizeof(l->owner), "%s", owner);

	file_close(l);
	swprintf(l->path, MAX_PATH, L"%ls", path);
	old_path(l, old, MAX_PATH + 2);
	DeleteFileW(old); /* the last tunnel's */
	file_open(l);
	for (int i = 0; i < l->count; i++)
		file_write(l, line_at(l, i)->text);
	ReleaseSRWLockExclusive(&l->lock);
	WakeAllConditionVariable(&l->changed);
}

void svclog_end(struct svclog *l)
{
	AcquireSRWLockExclusive(&l->lock);
	l->ended_seq = next_seq(l);
	ReleaseSRWLockExclusive(&l->lock);
}

/* ------------------------------------------------------------------ */
/* reading */

static void wait_for_line(struct svclog *l, uint64_t since, DWORD wait_ms)
{
	uint64_t epoch = l->epoch;
	ULONGLONG now = GetTickCount64();
	ULONGLONG until = now + (wait_ms < SVCLOG_WAIT_MS ? wait_ms : SVCLOG_WAIT_MS);

	while (!l->stopping && l->epoch == epoch && next_seq(l) <= since && now < until) {
		SleepConditionVariableSRW(&l->changed, &l->lock, (DWORD)(until - now), 0);
		now = GetTickCount64();
	}
}

static bool may_see(const struct svclog *l, const struct svclog_line *line, const char *sid,
		    bool manager)
{
	const char *whose = line->sid[0] ? line->sid : l->owner;

	return manager || (sid[0] && !strcmp(sid, whose));
}

char *svclog_read(struct svclog *l, uint64_t since, DWORD wait_ms, const char *sid,
		  bool manager, uint64_t *next, uint64_t *epoch)
{
	char *text = malloc(SVCLOG_REPLY + 1);
	size_t at = 0;
	int i;

	if (!text)
		return NULL;
	AcquireSRWLockExclusive(&l->lock);
	wait_for_line(l, since, wait_ms);
	i = since > l->first_seq ? (int)min(since - l->first_seq, (uint64_t)l->count) : 0;
	for (; i < l->count; i++) {
		const struct svclog_line *line = line_at(l, i);
		size_t len = strlen(line->text);

		if (!may_see(l, line, sid, manager))
			continue;
		if (at + len + 1 > SVCLOG_REPLY)
			break; /* the next read's */
		memcpy(text + at, line->text, len);
		text[at + len] = '\n';
		at += len + 1;
	}
	text[at] = 0;
	*next = max(since, l->first_seq + i);
	*epoch = l->epoch;
	ReleaseSRWLockExclusive(&l->lock);
	return text;
}

void svclog_stop_waiting(struct svclog *l)
{
	AcquireSRWLockExclusive(&l->lock);
	l->stopping = true;
	ReleaseSRWLockExclusive(&l->lock);
	WakeAllConditionVariable(&l->changed);
}
