/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: starting uvpn without privileges
 *
 * uvpn runs with a restricted token (no privileges, SYSTEM and
 * Administrators for deny only, low integrity) on a desktop of its own, in
 * a job of its own.  It inherits only its channel to the service, the
 * profile and the adapter's device, open, and its standard handles; it asks
 * the service, over the channel, for what needs privileges (helper.c, and
 * docs/PRIVSEP.md in uvpn).
 *
 * For testing the service alone, HKLM\SOFTWARE\uvpn HelperTest=1 starts
 * "uvpn-service --fake-uvpn" in uvpn's place.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_LAUNCH_H
#define UVPN_LAUNCH_H

#include <windows.h>

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A uvpn, started for one session */
struct uvpn_proc {
	HANDLE proc;   /* the process */
	HANDLE thread; /* its first thread, until launch_resume() */
	HANDLE job;    /* its job: it alone, killed when the job is */
	HANDLE chan;   /* our end of its channel */
	HANDLE out;    /* its stdout and stderr, to read */
	/* how long its start took: what it is given; the process itself */
	ULONGLONG prepare_ms, create_ms;
};

/* Start uvpn on the profile at @path, suspended.  The adapter is then ours
 * (uvpn has its device open).  False with the reason in @err. */
bool launch(const wchar_t *path, struct uvpn_proc *u, char *err, size_t errlen);

/* Let it run */
void launch_resume(struct uvpn_proc *u);

/* Not wanted after all: end it, close everything */
void launch_abandon(struct uvpn_proc *u);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_LAUNCH_H */
