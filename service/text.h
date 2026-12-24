/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: a text that grows
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_TEXT_H
#define UVPN_TEXT_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* All zeros is an empty one.  Once out of memory it is @failed: adding to it
 * does nothing, so that only its end is to be checked */
struct text {
	char *s; /* for free(); NUL-terminated, NULL while nothing was added */
	size_t len, size; /* of the text, and of the room there is */
	bool failed;
};

void text_add(struct text *t, const char *s, size_t len);
/* printf at the end */
void text_printf(struct text *t, const char *fmt, ...);
void text_free(struct text *t);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_TEXT_H */
