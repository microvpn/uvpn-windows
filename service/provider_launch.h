/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: starting a provider's program as its user
 *
 * It runs with the user's own token, on their session's desktop, in a job of
 * its own, and inherits its end of the channel (--helper HANDLE) and nothing
 * else.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_PROVIDER_LAUNCH_H
#define UVPN_PROVIDER_LAUNCH_H

#include <stdbool.h>
#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A provider's program, started */
struct provider_proc {
	HANDLE proc; /* the process */
	HANDLE job;  /* its job: it and whatever it starts, killed when the job is */
	HANDLE chan; /* our end of its channel */
	DWORD pid;
};

/* The provider's program as registered (HKLM\SOFTWARE\uvpn, Provider), at
 * most MAX_PATH; false, and "", if there is none */
bool provider_program(wchar_t program[MAX_PATH]);

/* Start @program for the user @sid in Windows session @session.  False with
 * the reason in @err; "" if that user is no longer there */
bool provider_launch(const wchar_t *program, DWORD session, const char *sid,
		     struct provider_proc *p, char *err, size_t errlen);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_PROVIDER_LAUNCH_H */
