/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the inside of the provider, for provider.c and
 * provider_run.c only
 *
 * provider.c is what other threads call; provider_run.c is the provider's own
 * thread, which starts its program, serves it, starts the tunnel for it, and
 * sees it out.
 *
 * Starts: tunnel-up puts its profile in the user's one slot, next, over any
 * older one not started yet.  The thread stops the provider's own tunnel if
 * one is up (until uvpn can reload, a replace is a stop, then a start), and
 * starts the new one once that has gone.  Meanwhile it tells the provider
 * nothing; a start that fails is told as ev=tunnel state=down with error=.
 * A cancel (the user's Disconnect, Sign out or Remove this device,
 * tunnel-down, the user losing the provider to another, the service stopping)
 * empties the slot and stops the tunnel, under the lock, and a start holds
 * the lock from its look at the slot to its end: a cancel comes before it, or
 * after and stops it.
 *
 * Locking: ours, then the control's: never the other way.  The control never
 * calls in.  Nothing is sent to the provider under the lock: what a press or
 * a failed start has for it goes in the user's events, which the thread
 * sends.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_PROVIDER_RUN_H
#define UVPN_PROVIDER_RUN_H

#include <stdint.h>

#include "disk.h"
#include "phost.h"
#include "provider.h"

#define EVENTS_MAX 16

/* Messages for the provider, in order */
struct events {
	int n;
	char text[EVENTS_MAX][PH_MSG_MAX];
};

/* What a user has of the provider: another user's starts anew, a restart of
 * the program keeps it */
struct login {
	DWORD session;
	char sid[SVCLOG_SID]; /* "": nobody has the provider */
	struct ph_host host;  /* what it said, and the account */
	char *next;	      /* a profile to start, the newest; or NULL */
	size_t next_len;
	uint64_t next_at; /* when it came */
	struct events events;
};

/* What the thread knows of the user's provider: another user's starts anew */
struct notes {
	uint64_t restart_at; /* when to start it again; 0: not */
	uint64_t backoff;
	bool disk_asked;    /* it waits for the read of the disks ... */
	uint32_t disk_read; /* ... of this number, phost's */
	char told[64];	    /* the tunnel as it was last told */
	uint64_t own_epoch; /* the epoch of its tunnel, while that was up */
};

/* One start of the program */
struct run {
	char sid[SVCLOG_SID]; /* its user */
	HANDLE proc, job;     /* NULL: it does not run */
	HANDLE chan;	      /* our end of its channel; NULL once that closed */
	OVERLAPPED read;      /* the read of its next request */
	char *request;
	bool deaf; /* a send timed out: it is sent nothing more */
	uint64_t started_at;
	uint64_t kill_at; /* told to go: it has until then */
};

struct provider {
	/* Made once; each is for any thread */
	struct control *ctl;
	wchar_t program[MAX_PATH]; /* as registered when the service started; "" */
	char program_text[MAX_PATH * 3]; /* the same in UTF-8, for the log */
	HANDLE quit;   /* the service stops */
	HANDLE change; /* look at the sessions now */
	HANDLE wake;   /* there are events to send */
	HANDLE thread;

	/* Shared: under the lock */
	SRWLOCK lock;
	bool stopping; /* the service */
	struct login login;

	/* The thread's alone */
	struct run runs[2], *run; /* the user's ... */
	struct run *last;	  /* ... and the last user's, on its way out */
	struct notes notes;
	struct disk disk;
	uint64_t unread_since; /* the sessions could not be read; 0: they were */
};

/* The thread, @arg the struct provider, until the service stops */
DWORD WINAPI provider_run(void *arg);

/* A line of the provider's flow, in the log for its user @sid */
void provider_note(struct provider *p, const char *sid, const char *fmt, ...);
/* The value of @key in the lines of @text, up to an empty one, in @v; "" if
 * it has none */
const char *text_value(const char *text, const char *key, char *v, size_t len);

/* Under the lock: */
/* The tunnel, as phost sees it for the user */
struct ph_tunnel provider_tunnel(struct provider *p);
/* No start, and the provider's managed tunnel stopped */
void provider_cancel(struct provider *p);
/* @event for the thread to send; "" is none */
void provider_tell(struct provider *p, const char *event);

#endif /* UVPN_PROVIDER_RUN_H */
