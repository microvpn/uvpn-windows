/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: messages of "key=value" lines (msg.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "msg.h"

/* ---------------------------------------------------------------------
 * Reading and writing
 */

const char *msg_parse(struct msg *m, const char *text, size_t len)
{
	char *p = m->buf;

	m->nfields = 0;
	m->body = false;
	if (len > MSG_MAX)
		return "message too large";
	if (memchr(text, '\0', len))
		return "NUL in message";
	memcpy(m->buf, text, len);
	m->buf[len] = '\0';
	while (*p) {
		char *nl = strchr(p, '\n'), *eq;

		if (nl)
			*nl = '\0';
		if (*p && p[strlen(p) - 1] == '\r')
			p[strlen(p) - 1] = '\0';
		if (!*p) {
			m->body = nl && nl[1];
			break;
		}
		if (m->nfields == MSG_MAX_FIELDS)
			return "too many fields";
		eq = strchr(p, '=');
		if (eq)
			*eq = '\0';
		m->key[m->nfields] = p;
		m->value[m->nfields++] = eq ? eq + 1 : "";
		if (!nl)
			break;
		p = nl + 1;
	}
	return NULL;
}

const char *msg_get(const struct msg *m, const char *key)
{
	for (int i = 0; i < m->nfields; i++)
		if (!strcmp(m->key[i], key))
			return m->value[i];
	return NULL;
}

void msg_put(char *buf, size_t len, size_t *at, const char *fmt, ...)
{
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf + *at, len - *at, fmt, ap);
	va_end(ap);
	if (n > 0)
		*at = *at + n < len ? *at + n : len - 1;
}

void msg_clean(char *s)
{
	for (; *s; s++)
		if ((unsigned char)*s < ' ' || (unsigned char)*s >= 0x7f)
			*s = ' ';
}

/* ---------------------------------------------------------------------
 * Checks
 */

bool msg_refuse(struct msg_fail *f, const char *err, const char *fmt, ...)
{
	va_list ap;

	f->err = err;
	va_start(ap, fmt);
	vsnprintf(f->text, sizeof(f->text), fmt, ap);
	va_end(ap);
	return false;
}

/* Is @word one of the space-separated @words? */
static bool word_in(const char *word, const char *words)
{
	size_t n = strlen(word);
	const char *p = words;

	while (*p) {
		size_t len = strcspn(p, " ");

		if (len == n && !strncmp(p, word, n))
			return true;
		p += len;
		if (*p)
			p++;
	}
	return false;
}

/* @key missing: a failure if it is @required */
static bool missing(struct msg_fail *f, const char *key, bool required)
{
	return !required || msg_refuse(f, "EINVAL", "missing '%s'", key);
}

/* @s printable ASCII, and spaces if @spaces */
static bool printable(const char *s, bool spaces)
{
	for (; *s; s++)
		if ((unsigned char)*s < ' ' || (unsigned char)*s >= 0x7f || (*s == ' ' && !spaces))
			return false;
	return true;
}

bool msg_keys(const struct msg *m, struct msg_fail *f, const char *keys)
{
	for (int i = 0; i < m->nfields; i++) {
		const char *k = m->key[i];

		if (!word_in(k, "op id") && !word_in(k, keys))
			return msg_refuse(f, "EINVAL", "unknown key '%.32s'", k);
		for (int j = 0; j < i; j++)
			if (!strcmp(m->key[j], k))
				return msg_refuse(f, "EINVAL", "key '%.32s' given twice", k);
	}
	if (m->body)
		return msg_refuse(f, "EINVAL", "unexpected body");
	return true;
}

bool msg_label(const struct msg *m, struct msg_fail *f, const char *key, size_t max,
	       bool required)
{
	const char *s = msg_get(m, key);

	if (!s)
		return missing(f, key, required);
	if (!*s || strlen(s) > max || !printable(s, false))
		return msg_refuse(f, "EINVAL", "bad %s", key);
	return true;
}

bool msg_text(const struct msg *m, struct msg_fail *f, const char *key, size_t max)
{
	const char *s = msg_get(m, key);

	if (s && (strlen(s) > max || !printable(s, true)))
		return msg_refuse(f, "EINVAL", "bad %s", key);
	return true;
}

bool msg_num(const struct msg *m, struct msg_fail *f, const char *key, long lo, long hi,
	     long *v, bool required)
{
	const char *s = msg_get(m, key);

	if (!s)
		return missing(f, key, required);
	if (!msg_int(s, lo, hi, v))
		return msg_refuse(f, "EINVAL", "bad %s '%.32s'", key, s);
	return true;
}

bool msg_word(const struct msg *m, struct msg_fail *f, const char *key, const char *words,
	      bool required)
{
	const char *s = msg_get(m, key);

	if (!s)
		return missing(f, key, required);
	if (!word_in(s, words))
		return msg_refuse(f, "EINVAL", "bad %s", key);
	return true;
}

static bool parse_addr(const char *s, SOCKADDR_INET *a)
{
	memset(a, 0, sizeof(*a));
	if (strchr(s, '%')) /* no scope ids */
		return false;
	if (InetPtonA(AF_INET, s, &a->Ipv4.sin_addr) == 1)
		a->si_family = AF_INET;
	else if (InetPtonA(AF_INET6, s, &a->Ipv6.sin6_addr) == 1)
		a->si_family = AF_INET6;
	return a->si_family != 0;
}

bool msg_addr(const struct msg *m, struct msg_fail *f, const char *key, int fam)
{
	const char *s = msg_get(m, key);
	SOCKADDR_INET a;

	if (s && (!parse_addr(s, &a) || (fam && a.si_family != fam)))
		return msg_refuse(f, "EINVAL", "bad %s '%.64s'", key, s);
	return true;
}

bool msg_counter(const struct msg *m, struct msg_fail *f, const char *key)
{
	const char *s = msg_get(m, key);
	size_t n = s ? strlen(s) : 0;

	if (s && (!n || n > 20 || strspn(s, "0123456789") != n))
		return msg_refuse(f, "EINVAL", "bad %s", key);
	return true;
}

bool msg_list(const struct msg *m, struct msg_fail *f, const char *key, int max,
	      bool (*valid)(const char *item))
{
	const char *s = msg_get(m, key), *p = s;
	int n = 0;

	if (!s)
		return true;
	for (;;) {
		const char *end = strchr(p, ',');
		size_t len = end ? (size_t)(end - p) : strlen(p);
		char item[300];

		if (!len || len >= sizeof(item) || ++n > max)
			return msg_refuse(f, "EINVAL", "bad list '%.64s'", s);
		memcpy(item, p, len);
		item[len] = '\0';
		if (!valid(item))
			return msg_refuse(f, "EINVAL", "bad %s '%.64s'", key, item);
		if (!end)
			return true;
		p = end + 1;
	}
}

bool msg_is_addr(const char *s)
{
	SOCKADDR_INET a;

	return parse_addr(s, &a);
}

bool msg_is_domain(const char *s)
{
	size_t n = strlen(s);

	if (!n || n > 253 || !strcmp(s, "."))
		return false;
	for (size_t i = 0; i < n; i++)
		if (!isalnum((unsigned char)s[i]) && !strchr(".-_", s[i]))
			return false;
	return true;
}

bool msg_is_prefix(const char *s)
{
	const char *slash = strchr(s, '/');
	char addr[INET6_ADDRSTRLEN];
	SOCKADDR_INET a;
	long prefix;

	if (!slash || (size_t)(slash - s) >= sizeof(addr))
		return false;
	memcpy(addr, s, slash - s);
	addr[slash - s] = '\0';
	return parse_addr(addr, &a) &&
	       msg_int(slash + 1, 0, a.si_family == AF_INET6 ? 128 : 32, &prefix);
}

bool msg_int(const char *s, long lo, long hi, long *v)
{
	size_t n = strlen(s);

	if (!n || n > 6 || strspn(s, "0123456789") != n)
		return false;
	*v = strtol(s, NULL, 10);
	return *v >= lo && *v <= hi;
}
