/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the log "Show log" reads, and uvpn.log
 *
 * It holds the last tunnel's lines: uvpn's output, the service's own and
 * the provider's.  A new tunnel starts it over (svclog_begin()), but for
 * the provider's lines since the last tunnel ended: they lead up to the new
 * one (its sign-in).
 *
 * Who sees a line: the service's managers see all.  The user who connected
 * the tunnel sees its lines; a provider's line is seen by that provider's
 * user only.
 *
 * It has a lock of its own, so any thread may add and read lines.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_SVCLOG_H
#define UVPN_SVCLOG_H

#include <windows.h>

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SVCLOG_LINES	5000		  /* kept in memory */
#define SVCLOG_FILE_MAX (8 * 1024 * 1024) /* of uvpn.log; the older half is uvpn.log.1 */
#define SVCLOG_REPLY	(256 * 1024)	  /* text in one svclog_read() */
#define SVCLOG_WAIT_MS	10000		  /* the longest wait in one */
#define SVCLOG_SID	192

struct svclog_line {
	char *text;
	char sid[SVCLOG_SID]; /* whose provider's line; "" for the tunnel's */
};

struct svclog {
	SRWLOCK lock;		    /* guards all below */
	CONDITION_VARIABLE changed; /* a line, a new tunnel, or stopping */
	bool stopping;		    /* svclog_stop_waiting() */

	/* the lines, a ring: line i is lines[(first + i) % SVCLOG_LINES],
	 * numbered first_seq + i */
	struct svclog_line lines[SVCLOG_LINES];
	int first, count;
	uint64_t first_seq;
	uint64_t ended_seq; /* the first line after the last tunnel ended */

	uint64_t epoch;		/* which tunnel, for the reader: it starts over */
	char owner[SVCLOG_SID]; /* the user who connected it */

	HANDLE file; /* uvpn.log; NULL before the first tunnel */
	wchar_t path[MAX_PATH];
	uint64_t file_bytes;
};

/* @epoch: what readers get before the first tunnel */
void svclog_init(struct svclog *l, uint64_t epoch);

/* A new tunnel, connected by the user @owner: the lines and the file at
 * @path start over */
void svclog_begin(struct svclog *l, uint64_t epoch, const char *owner, const wchar_t *path);
/* It has ended.  Its lines stay, to be read */
void svclog_end(struct svclog *l);

/* A line of ours, stamped with the time.  @sid: the user whose provider's
 * it is; NULL for the tunnel's */
void svclog_add(struct svclog *l, const char *sid, const char *text);
/* A line of uvpn's output, which stamps its own.  One that would pass for
 * ours is marked "uvpn: " */
void svclog_add_uvpn(struct svclog *l, const char *text);

/* The lines from number @since on that @sid may see, or all for a
 * @manager; if there is none yet, waits up to @wait_ms for one.  Each ends
 * with '\n'.  The caller frees the text; NULL if out of memory.  @next: the
 * number to go on from, past the lines left out */
char *svclog_read(struct svclog *l, uint64_t since, DWORD wait_ms, const char *sid,
		  bool manager, uint64_t *next, uint64_t *epoch);

/* The service stops: whoever waits in svclog_read() returns, and no one
 * waits again */
void svclog_stop_waiting(struct svclog *l);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_SVCLOG_H */
