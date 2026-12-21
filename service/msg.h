/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: messages of "key=value" lines, as uvpn's channel carries
 * them (docs/PRIVSEP.md in uvpn).  A line without '=' is a key with an
 * empty value; an empty line starts a body.  Parsing, a field's value,
 * checks of a field's form, and writing a reply: nothing of what a
 * message means (helper.c).
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_MSG_H
#define UVPN_MSG_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MSG_MAX	       (64 * 1024)
#define MSG_MAX_FIELDS 512

struct msg {
	char buf[MSG_MAX + 1];
	const char *key[MSG_MAX_FIELDS], *value[MSG_MAX_FIELDS];
	int nfields;
	bool body;
};

/* Why a message is refused: an errno name, and a text for the log */
struct msg_fail {
	const char *err;
	char text[600];
};

/* @text into @m: NULL, or why it is refused.  One with a NUL byte or
 * larger than MSG_MAX is, as whoever reads it whole would see more than
 * was checked. */
const char *msg_parse(struct msg *m, const char *text, size_t len);

/* @key's first value; NULL if none */
const char *msg_get(const struct msg *m, const char *key);

/* @f filled in: false */
bool msg_refuse(struct msg_fail *f, const char *err, const char *fmt, ...);

/*
 * Checks: true, or false with EINVAL and the reason in @f.  A field that
 * is not @required may be missing; when there, its value must pass.
 */

/* Only op, id and @keys (space-separated), each once, and no body */
bool msg_keys(const struct msg *m, struct msg_fail *f, const char *keys);
/* A label: printable, no spaces, @max bytes at most */
bool msg_label(const struct msg *m, struct msg_fail *f, const char *key, size_t max,
	       bool required);
/* Text: printable, spaces too, @max bytes at most; may be missing */
bool msg_text(const struct msg *m, struct msg_fail *f, const char *key, size_t max);
/* A number in @lo..@hi, into *@v */
bool msg_num(const struct msg *m, struct msg_fail *f, const char *key, long lo, long hi,
	     long *v, bool required);
/* One of the space-separated @words */
bool msg_word(const struct msg *m, struct msg_fail *f, const char *key, const char *words,
	      bool required);
/* An IP address, of family @fam (0: either) */
bool msg_addr(const struct msg *m, struct msg_fail *f, const char *key, int fam);
/* A counter: up to 20 digits */
bool msg_counter(const struct msg *m, struct msg_fail *f, const char *key);
/* "a,b,c": at most @max items, none empty, each @valid.  An empty list
 * is refused: uvpn leaves the key out (helper_win.c) */
bool msg_list(const struct msg *m, struct msg_fail *f, const char *key, int max,
	      bool (*valid)(const char *item));

/* Items for msg_list() */
bool msg_is_addr(const char *s);
bool msg_is_domain(const char *s); /* for an NRPT rule */
bool msg_is_prefix(const char *s); /* "address/prefix" */

/* @s a number in @lo..@hi, into *@v */
bool msg_int(const char *s, long lo, long hi, long *v);

/* printf to @buf at *@at, NUL-terminated */
void msg_put(char *buf, size_t len, size_t *at, const char *fmt, ...);

/* @s fit for a value or a log line: all but printable ASCII replaced
 * with spaces, so it carries no line of its own, no control byte and no
 * invalid UTF-8 */
void msg_clean(char *s);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_MSG_H */
