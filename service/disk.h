/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: each fixed volume's disk encryption (BitLocker), read for
 * the provider (uvpn's docs/PROVIDER.md, op=disk-encryption), which runs
 * as the user and cannot read it itself
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 *
 * The facts as WMI gives them (Win32_EncryptableVolume), never a verdict.
 * A read can take seconds, so it has a thread of its own, one at a time; its
 * answer is kept DISK_KEEP_MS, so that a provider asking often does not make
 * the service read often.
 */
#ifndef UVPN_DISK_H
#define UVPN_DISK_H

#include <stdbool.h>
#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DISK_TIMEOUT_MS 10000 /* a read takes at most this, then is ETIMEDOUT */
#define DISK_KEEP_MS	10000
#define DISK_VOLUMES	65 /* one more than phost passes on: it says so */

struct disk_volume {
	char name[260]; /* C:, or the volume's path when it has no letter */
	bool system;	/* the volume Windows boots from */
	unsigned protection, conversion; /* ProtectionStatus, ConversionStatus */
	char error[16]; /* not read: a code (locked, unreadable); "" if read */
};

struct disk_answer {
	char err[16]; /* ENOTSUP (no BitLocker), ETIMEDOUT, EIO; "" if read */
	int n;
	struct disk_volume v[DISK_VOLUMES];
};

typedef void (*disk_read_fn)(struct disk_answer *a, DWORD timeout_ms);

/* The read itself, with WMI (disk_wmi.cpp) */
void disk_read_wmi(struct disk_answer *a, DWORD timeout_ms);

/* It must outlive a read under way: it is never freed */
struct disk {
	HANDLE done; /* set when there is an answer to an ask */
	/* the rest is disk.c's */
	SRWLOCK lock;
	disk_read_fn read;
	bool reading, have;
	ULONGLONG at; /* when the last answer came */
	struct disk_answer last;
};

void disk_init(struct disk *d, disk_read_fn read);
/* Ask: d->done is set once disk_last() has the answer, at once if the last
 * one is recent.  Asks during a read get its answer, all of them together */
void disk_ask(struct disk *d);
void disk_last(struct disk *d, struct disk_answer *a);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_DISK_H */
