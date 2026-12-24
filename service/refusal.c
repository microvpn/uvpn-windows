/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: why uvpn ended by itself (refusal.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "refusal.h"

#include <stdbool.h>
#include <string.h>

struct span {
	const char *s;
	size_t len;
};

static bool skip(struct span *l, const char *prefix)
{
	size_t n = strlen(prefix);

	if (l->len < n || memcmp(l->s, prefix, n))
		return false;
	l->s += n;
	l->len -= n;
	return true;
}

/* The next line of @out, without its end and its time ("YYYY-MM-DD
 * HH:MM:SS.mmm "); false after the last */
static bool next_line(const char **out, struct span *l)
{
	size_t n = strcspn(*out, "\n");

	if (!**out)
		return false;
	l->s = *out;
	l->len = n;
	*out += n + ((*out)[n] == '\n');
	if (l->len && l->s[l->len - 1] == '\r')
		l->len--;
	if (l->len > 24 && l->s[4] == '-' && l->s[10] == ' ' && l->s[19] == '.' &&
	    l->s[23] == ' ') {
		l->s += 24;
		l->len -= 24;
	}
	return true;
}

/* "config-handle:N: ..." is line N of the profile: N into @num, the rest
 * stays in @l */
static bool at_line(struct span *l, struct span *num)
{
	struct span rest = *l;
	size_t digits = 0;

	if (!skip(&rest, "config-handle:"))
		return false;
	while (digits < rest.len && rest.s[digits] >= '0' && rest.s[digits] <= '9')
		digits++;
	num->s = rest.s;
	num->len = digits;
	rest.s += digits;
	rest.len -= digits;
	if (!digits || !skip(&rest, ": "))
		return false;
	*l = rest;
	return true;
}

/* @text at the end of @why.  It quotes the profile, and comes from a process
 * that may be compromised: printable ASCII, and short */
static void add(char why[REFUSAL_LEN], struct span text)
{
	size_t at = strlen(why);

	for (size_t i = 0; i < text.len; i++) {
		if (at == REFUSAL_LEN - 1) {
			memcpy(why + at - 3, "...", 3);
			break;
		}
		why[at++] = text.s[i] >= 0x20 && text.s[i] < 0x7f ? text.s[i] : '?';
	}
	why[at] = 0;
}

void uvpn_refusal(const char *out, char why[REFUSAL_LEN])
{
	struct span line, before = {0}, last = {0}, num;
	bool numbered;

	why[0] = 0;
	while (next_line(&out, &line)) {
		if (!line.len)
			continue;
		before = last;
		last = line;
	}
	if (!last.len) {
		strcpy_s(why, REFUSAL_LEN, "uvpn refused the profile");
		return;
	}
	numbered = at_line(&last, &num);
	if (numbered && before.len && skip(&last, "in option "))
		last = before; /* what was wrong with that option */
	skip(&last, "config: ");
	skip(&last, "uvpn: ");
	if (numbered) {
		add(why, (struct span){"line ", 5});
		add(why, num);
		add(why, (struct span){": ", 2});
	}
	add(why, last);
}
