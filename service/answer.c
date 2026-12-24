/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: what a request on the GUI's pipe is answered (answer.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "answer.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "caller.h"
#include "pipename.h"
#include "profiles.h"
#include "winerr.h"

/* ------------------------------------------------------------------ */
/* the request */

struct request {
	/* the values of the keys there are, "" for one that is not there */
	const char *cmd, *name, *text, *since, *wait;
	const char *body; /* what is after the first empty line */
	size_t body_len;
};

/* @line, "key=value", or a key alone: the first of a key counts */
static void read_field(struct request *r, char *line)
{
	const struct {
		const char *key, **value;
	} fields[] = {
		{"cmd", &r->cmd},     {"name", &r->name}, {"text", &r->text},
		{"since", &r->since}, {"wait", &r->wait},
	};
	char *value = strchr(line, '=');

	if (value)
		*value++ = 0;
	for (int i = 0; i < ARRAYSIZE(fields); i++)
		if (!strcmp(line, fields[i].key) && !*fields[i].value)
			*fields[i].value = value ? value : "";
}

/* False if there is a NUL before the body: C would read less than is there */
static bool read_request(struct request *r, char *req, size_t len)
{
	const char **values[] = {&r->cmd, &r->name, &r->text, &r->since, &r->wait};
	char *end = req + len, *next;
	size_t n;

	memset(r, 0, sizeof(*r));
	r->body = end;
	for (char *line = req; line < end; line = next) {
		next = memchr(line, '\n', end - line);
		next = next ? next + 1 : end;
		n = next - line;
		if (n && line[n - 1] == '\n')
			n--;
		if (n && line[n - 1] == '\r')
			n--;
		if (!n) {
			r->body = next;
			break;
		}
		if (memchr(line, 0, n))
			return false;
		line[n] = 0;
		read_field(r, line);
	}
	r->body_len = end - r->body;
	for (int i = 0; i < ARRAYSIZE(values); i++)
		if (!*values[i])
			*values[i] = "";
	return true;
}

/* ------------------------------------------------------------------ */
/* the reply */

/* "key=value", on one line whatever is in @value */
static void add_field(struct text *t, const char *key, const char *value)
{
	text_printf(t, "%s=", key);
	while (*value) {
		size_t n = strcspn(value, "\r\n");

		text_add(t, value, n);
		value += n;
		value += strspn(value, "\r\n");
	}
	text_add(t, "\n", 1);
}

/* The "key=value" lines at @lines, up to an empty one, as what follows it
 * would be the reply's body */
static void add_fields(struct text *t, char *lines)
{
	for (char *line = lines, *next; line && *line; line = next) {
		char *value;

		next = strchr(line, '\n');
		if (next)
			*next++ = 0;
		if (!line[strspn(line, "\r")])
			return;
		value = strchr(line, '=');
		if (value)
			*value++ = 0;
		else
			line[strcspn(line, "\r")] = 0;
		add_field(t, line, value ? value : "");
	}
}

/* An error, in place of what the reply had */
static void refuse(struct text *t, const char *fmt, ...)
{
	char why[CONTROL_ERR + 200];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(why, sizeof(why), fmt, ap);
	va_end(ap);
	text_free(t);
	text_printf(t, "ok=0\n");
	add_field(t, "error", why);
}

static void add_ok(struct text *t)
{
	text_printf(t, "ok=1\n");
}

/* ------------------------------------------------------------------ */
/* the requests */

/* @len bytes at @text into a new file @path: NO_ERROR, or why not */
static DWORD write_new(const wchar_t *path, const char *text, size_t len)
{
	wchar_t tmp[MAX_PATH + 4];
	DWORD n, e = NO_ERROR;
	HANDLE h;

	swprintf(tmp, ARRAYSIZE(tmp), L"%ls.tmp", path);
	h = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
	if (h == INVALID_HANDLE_VALUE)
		return GetLastError();
	if (!WriteFile(h, text, (DWORD)len, &n, NULL))
		e = GetLastError();
	CloseHandle(h);
	if (!e && !MoveFileExW(tmp, path, 0)) /* not over one that is there */
		e = GetLastError();
	if (e)
		DeleteFileW(tmp);
	return e;
}

static void add_profile(const struct request *r, struct text *reply)
{
	char why[CONTROL_ERR];
	wchar_t path[MAX_PATH];
	DWORD e;

	if (!profile_path(r->name, path, MAX_PATH)) {
		refuse(reply,
		       "invalid profile name '%s': use letters, digits, space, '-', '_' and '.'",
		       r->name);
		return;
	}
	if (!profile_check(r->body, r->body_len, why, sizeof(why))) {
		refuse(reply, "%s", why);
		return;
	}
	e = write_new(path, r->body, r->body_len);
	if (e == ERROR_ALREADY_EXISTS)
		refuse(reply, "a profile named '%s' already exists", r->name);
	else if (e)
		refuse(reply, "cannot write the profile: %s", win_error(e, why, sizeof(why)));
	else
		add_ok(reply);
}

static void remove_profile(const char *name, struct control *control, struct text *reply)
{
	char why[CONTROL_ERR];
	wchar_t path[MAX_PATH];

	if (!profile_path(name, path, MAX_PATH))
		refuse(reply, "no profile '%s'", name);
	else if (control_is_active(control, name))
		refuse(reply, "'%s' is connected: disconnect first", name);
	else if (!DeleteFileW(path))
		refuse(reply, "cannot remove '%s': %s", name,
		       win_error(GetLastError(), why, sizeof(why)));
	else
		add_ok(reply);
}

static void status(struct who who, struct control *control, struct provider *provider,
		   struct text *reply)
{
	char managed[PROVIDER_STATUS]; /* managed mode's, for a provider's user */
	char *tunnel = control_status(control, who);
	profile_name *names;
	int n;

	if (!tunnel) {
		refuse(reply, "out of memory");
		return;
	}
	add_ok(reply);
	add_fields(reply, tunnel);
	free(tunnel);
	n = profile_list(&names);
	for (int i = 0; i < n; i++)
		add_field(reply, "profile", names[i]);
	free(names);
	provider_status(provider, who, managed, sizeof(managed));
	add_fields(reply, managed);
}

/* Lines from r->since on; with r->wait, wait that many ms for one to come.
 * Someone else's lines are left out: the reply then has no body, and next
 * skips them. */
static void log_lines(const struct request *r, struct who who, struct control *control,
		      struct text *reply)
{
	uint64_t next, epoch;
	char *lines = control_log(control, strtoull(r->since, NULL, 10),
				  strtoul(r->wait, NULL, 10), who, &next, &epoch);

	if (!lines) {
		refuse(reply, "out of memory");
		return;
	}
	add_ok(reply);
	text_printf(reply, "next=%llu\nepoch=%llu\n", next, epoch);
	if (lines[0])
		text_printf(reply, "\n%s", lines);
	free(lines);
}

/* Is @cmd a button of managed mode's (uvpn's docs/GUI-CONTRACT.md)?
 * disconnect is for every tunnel; connect is it with no name, for the
 * provider's user */
static bool is_press(const struct request *r, struct who who, struct provider *provider)
{
	static const char *const presses[] = {"disconnect", "sign-in", "cancel", "sign-out",
					      "remove-device"};

	for (int i = 0; i < ARRAYSIZE(presses); i++)
		if (!strcmp(r->cmd, presses[i]))
			return true;
	return !strcmp(r->cmd, "connect") && !r->name[0] && provider_has(provider, who);
}

static void handle(const struct request *r, struct who who, struct control *control,
		   struct provider *provider, struct text *reply)
{
	const char *cmd = r->cmd;
	char err[CONTROL_ERR];
	bool ok;

	if (!strcmp(cmd, "hello")) {
		text_printf(reply, "ok=1\nversion=%d\n", UVPN_PIPE_VERSION);
		return;
	}
	if (!strcmp(cmd, "status")) {
		status(who, control, provider, reply);
		return;
	}
	if (!strcmp(cmd, "log")) {
		log_lines(r, who, control, reply);
		return;
	}
	if (!strcmp(cmd, "add") || !strcmp(cmd, "remove")) {
		if (!who.manager)
			refuse(reply, "%s", NOT_MANAGER);
		else if (!strcmp(cmd, "add"))
			add_profile(r, reply);
		else
			remove_profile(r->name, control, reply);
		return;
	}

	/* done, or not, with the reason in @err */
	if (is_press(r, who, provider)) {
		ok = provider_press(provider, cmd, who, err, sizeof(err));
	} else if (!strcmp(cmd, "connect")) {
		ok = control_connect(control, r->name, who, err, sizeof(err));
	} else if (!strcmp(cmd, "cr-response")) {
		ok = control_cr_response(control, r->text, strlen(r->text), who, err, sizeof(err));
	} else {
		refuse(reply, "unknown command '%s'", cmd);
		return;
	}
	if (ok)
		add_ok(reply);
	else
		refuse(reply, "%s", err);
}

void answer(char *req, size_t len, struct who who, struct control *control,
	    struct provider *provider, struct text *reply)
{
	struct request r;

	if (read_request(&r, req, len))
		handle(&r, who, control, provider, reply);
	else
		refuse(reply, "a NUL in the request");
	if (reply->len > UVPN_PIPE_MSG)
		refuse(reply, "reply too large");
}
