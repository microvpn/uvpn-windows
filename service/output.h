/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: what uvpn prints
 *
 * A thread reads uvpn's stdout and stderr, a pipe, and puts each line in the
 * log, which has a lock of its own.  It remembers the lines that may say why
 * uvpn ended.  It lasts as long as one uvpn, and needs no lock: others look
 * at what it kept only once output_finish() has ended it.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_OUTPUT_H
#define UVPN_OUTPUT_H

#include <windows.h>

#include <stdbool.h>

#include "svclog.h"

#ifdef __cplusplus
extern "C" {
#endif

#define OUTPUT_LINE 4096 /* the longest line; the rest of it is cut */
#define OUTPUT_LAST 512	 /* what is kept of each of the last lines */
#define OUTPUT_CUT  " [cut]" /* how a line cut short ends */

struct output {
	HANDLE rd; /* the pipe */
	HANDLE thread;
	volatile LONG stop; /* output_finish() waits no longer */

	/* the thread's alone */
	struct svclog *log;  /* where the lines go */
	ULONGLONG started;   /* when uvpn was let run */
	bool said_something; /* uvpn has, since */
	bool cutting;	     /* dropping the rest of a line too long */
	size_t len;	     /* of the line so far */
	char line[OUTPUT_LINE + sizeof(OUTPUT_CUT)];

	/* what it kept: read after output_finish().  The last two lines,
	 * newest last; the last one that says something failed, or "" */
	char last[2][OUTPUT_LAST + 1];
	char problem[OUTPUT_LINE + sizeof(OUTPUT_CUT)];
};

/* Take what uvpn, just let run, writes to @rd into @log.  @rd is then
 * ours to close.  False with the last error if there is no thread. */
bool output_start(struct output *o, HANDLE rd, struct svclog *log);

/* uvpn has exited: wait at most @ms for the rest of its output, and end the
 * thread */
void output_finish(struct output *o, DWORD ms);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_OUTPUT_H */
