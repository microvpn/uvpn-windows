/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: when the disks' encryption is read (disk.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "disk.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Under the lock */
static void answered(struct disk *d)
{
	d->have = true;
	d->at = GetTickCount64();
	d->reading = false;
	SetEvent(d->done);
}

/* One read: a thread's whole life */
static DWORD WINAPI read_run(void *arg)
{
	struct disk *d = arg;
	struct disk_answer *a = calloc(1, sizeof(*a)); /* 18 KiB: off the stack */

	if (a)
		d->read(a, DISK_TIMEOUT_MS);
	AcquireSRWLockExclusive(&d->lock);
	if (a)
		d->last = *a;
	else
		d->last = (struct disk_answer){.err = "EIO"};
	answered(d);
	ReleaseSRWLockExclusive(&d->lock);
	free(a);
	return 0;
}

void disk_init(struct disk *d, disk_read_fn read)
{
	memset(d, 0, sizeof(*d));
	InitializeSRWLock(&d->lock);
	d->done = CreateEventW(NULL, FALSE, FALSE, NULL);
	d->read = read;
}

void disk_ask(struct disk *d)
{
	HANDLE thread;

	AcquireSRWLockExclusive(&d->lock);
	if (d->reading) {
		; /* its answer is this one's too */
	} else if (d->have && GetTickCount64() - d->at < DISK_KEEP_MS) {
		SetEvent(d->done);
	} else {
		d->reading = true;
		thread = CreateThread(NULL, 0, read_run, d, 0, NULL);
		if (thread) {
			CloseHandle(thread);
		} else {
			d->last = (struct disk_answer){.err = "EIO"};
			answered(d);
		}
	}
	ReleaseSRWLockExclusive(&d->lock);
}

void disk_last(struct disk *d, struct disk_answer *a)
{
	AcquireSRWLockExclusive(&d->lock);
	*a = d->last;
	ReleaseSRWLockExclusive(&d->lock);
}
