/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: may a profile be given to uvpn? (profiles.h)
 *
 * A profile must not make uvpn read files (it gets only the profile, as an
 * open handle), whoever added it (a Network Configuration Operator is no
 * administrator): key material comes inline, and the options the service
 * sets itself are refused.  It is read as uvpn reads it (its src/config.c).
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "profiles.h"

#define BLANKS " \t"

struct check {
	int line;
	const char *tag; /* of the inline block we are in; NULL: in none */
	char *err;	 /* why it is refused */
	size_t errlen;
};

/* Is @s one of @list, which ends with NULL? */
static bool one_of(const char *s, const char *const *list)
{
	for (; *list; list++)
		if (!strcmp(s, *list))
			return true;
	return false;
}

/* The reason in c->err, with the line; returns false */
static bool refuse(struct check *c, const char *fmt, ...)
{
	va_list ap;
	size_t n;

	va_start(ap, fmt);
	vsnprintf(c->err, c->errlen, fmt, ap);
	va_end(ap);
	n = strlen(c->err);
	snprintf(c->err + n, c->errlen - n, " (line %d)", c->line);
	return false;
}

/* A line of an inline block: data, up to a line that is "</tag>" and blanks,
 * before it or after, as uvpn reads it (block_end()).  More on that line is an
 * error there too.  Ending a block where uvpn would not is safe (its options
 * are then only data to uvpn), the other way round is not. */
static bool check_block_line(struct check *c, const char *line)
{
	size_t len = strlen(c->tag);

	line += strspn(line, BLANKS);
	if (strncmp(line, "</", 2) || strncmp(line + 2, c->tag, len) || line[2 + len] != '>')
		return true;
	line += 2 + len + 1;
	if (line[strspn(line, BLANKS)])
		return refuse(c, "text after </%s>", c->tag);
	c->tag = NULL;
	return true;
}

/* A line that starts with '<', trimmed */
static void open_block(struct check *c, char *line)
{
	/* These hold options, checked like the rest; any other block is inline
	 * data.  As written: uvpn's tags are case-sensitive, and to it "<PULL>"
	 * is a block of data like any other */
	static const char *const options[] = {"<connection>", "</connection>", "<pull>",
					      "</pull>",      "<peer>",	       "</peer>", NULL};
	size_t len = strlen(line);

	if (one_of(line, options))
		return;
	/* as in uvpn: "<", not "/", ..., ">"; "<>" too (tag "") */
	if (len >= 2 && line[len - 1] == '>' && line[1] != '/') {
		line[len - 1] = 0;
		c->tag = line + 1;
	}
}

/* An option with its arguments, trimmed: @opt is cut to its first word, and
 * arg is the second, or "" */
static bool check_option(struct check *c, char *opt)
{
	static const char *const service[] = {"config",	       "service",    "tun-fd", "helper",
					      "config-handle", "dco-handle", NULL};
	static const char *const files[] = {"ca", "cert", "key", "tls-crypt", "tls-crypt-v2", NULL};
	char *arg = opt + strcspn(opt, BLANKS);

	if (*arg)
		*arg++ = 0;
	arg += strspn(arg, BLANKS);
	arg[strcspn(arg, BLANKS)] = 0;
	if (!strncmp(opt, "--", 2))
		opt += 2;
	for (char *p = opt; *p; p++)
		if (*p >= 'A' && *p <= 'Z')
			*p += 'a' - 'A';

	if (one_of(opt, service))
		return refuse(c, "option '%s' is not allowed in a profile", opt);
	/* uvpn runs on the service's adapter whatever the profile says, which
	 * suits the usual "dev tun"; a tap device it cannot be */
	if ((!strcmp(opt, "dev") || !strcmp(opt, "dev-type")) && _strnicmp(arg, "tun", 3))
		return refuse(c, "'%s %.200s' is not supported: uvpn is tun only", opt, arg);
	if (one_of(opt, files))
		return refuse(c, "'%s' must be inline, as <%s>...</%s>", opt, opt, opt);
	/* a filter DLL: uvpn refuses it on Windows (and would refuse it from the
	 * helper as a file anyway); said here, at import */
	if (!strcmp(opt, "wire-plugin"))
		return refuse(c, "'wire-plugin' is not supported on Windows");
	if (!strcmp(opt, "auth-user-pass") && *arg)
		return refuse(c, "'auth-user-pass FILE' is not supported: put the username and "
				 "password inline in an <auth-user-pass> block");
	return true;
}

static bool check_line(struct check *c, char *line)
{
	size_t len;

	if (c->tag)
		return check_block_line(c, line);
	line += strspn(line, BLANKS);
	for (len = strlen(line); len && strchr(BLANKS, line[len - 1]); len--)
		line[len - 1] = 0;
	if (!line[0] || line[0] == '#' || line[0] == ';')
		return true;
	if (line[0] == '<') {
		open_block(c, line);
		return true;
	}
	return check_option(c, line);
}

/* @text is changed as it is read.  After its last '\n' comes one more line, an
 * empty one: nothing is refused there */
static bool check_lines(struct check *c, char *text)
{
	for (char *line = text, *next; line; line = next) {
		next = strchr(line, '\n');
		if (next)
			*next++ = 0;
		c->line++;
		if (!check_line(c, line))
			return false;
	}
	/* uvpn refuses a block that never ends; so do we, rather than guess where
	 * it thinks it ends */
	if (c->tag) {
		snprintf(c->err, c->errlen, "<%.200s> is not closed", c->tag);
		return false;
	}
	return true;
}

/* A copy of @text without its '\r's: uvpn drops them before it reads
 * (config_read_fp()) */
static char *without_cr(const char *text, size_t n)
{
	char *copy = malloc(n + 1), *to = copy;

	if (!copy)
		return NULL;
	for (size_t i = 0; i < n; i++)
		if (text[i] != '\r')
			*to++ = text[i];
	*to = 0;
	return copy;
}

bool profile_check(const char *text, size_t n, char *err, size_t errlen)
{
	struct check c = {.err = err, .errlen = errlen};
	const char *why = NULL;
	char *copy;
	bool ok;

	err[0] = 0;
	if (n > MAX_PROFILE)
		why = "the profile is too large";
	else if (memchr(text, 0, n))
		why = "the profile is not a text file";
	/* uvpn trims with isspace(), which takes these too; no profile needs them,
	 * so rather than trim alike everywhere, refuse them */
	else if (memchr(text, '\v', n) || memchr(text, '\f', n))
		why = "the profile holds a vertical tab or form feed";
	if (why) {
		snprintf(err, errlen, "%s", why);
		return false;
	}
	copy = without_cr(text, n);
	if (!copy) {
		snprintf(err, errlen, "out of memory");
		return false;
	}
	ok = check_lines(&c, copy);
	free(copy);
	return ok;
}
