/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: a text that grows (text.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "text.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Room for @more bytes and a NUL: at least twice what there was, not to be back
 * for each line */
static bool grow(struct text *t, size_t more)
{
	size_t need = t->len + more + 1, size = t->size * 2;
	char *s;

	if (t->failed)
		return false;
	if (need <= t->size)
		return true;
	if (size < need)
		size = need;
	s = realloc(t->s, size);
	if (!s) {
		t->failed = true;
		return false;
	}
	t->s = s;
	t->size = size;
	return true;
}

void text_add(struct text *t, const char *s, size_t len)
{
	if (!grow(t, len))
		return;
	memcpy(t->s + t->len, s, len);
	t->len += len;
	t->s[t->len] = 0;
}

void text_printf(struct text *t, const char *fmt, ...)
{
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = _vscprintf(fmt, ap);
	va_end(ap);
	if (n < 0 || !grow(t, n))
		return;
	va_start(ap, fmt);
	vsnprintf(t->s + t->len, (size_t)n + 1, fmt, ap);
	va_end(ap);
	t->len += n;
}

void text_free(struct text *t)
{
	free(t->s);
	*t = (struct text){0};
}
