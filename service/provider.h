/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the provider, the per-user program of managed mode
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 *
 * An administrator registers a provider's program in HKLM\SOFTWARE\uvpn,
 * value Provider (only administrators can write there).  The service runs it
 * for one user: the one at the console, or one signed in over Remote Desktop
 * (seat.h says which).  When that changes (a switch of user, a sign-out),
 * that one's tunnel is stopped, its provider told to stop, and the new user's
 * starts, with their token on their desktop (docs/PROVIDER.md).  It talks to
 * the service alone, over a channel it inherits (--helper HANDLE).  What it
 * may ask, what the user's presses do, the account and the GUI's fields are
 * phost's (uvpn's phost/phost.h); this is the rest: the process, the channel,
 * the user's session, and the tunnel through the control.  The GUI of its
 * user sees it in the status and steers it with the commands of
 * GUI-CONTRACT.md; any other user's GUI sees that it is someone else's.
 *
 * These functions are for any thread, and quick: they leave the rest to the
 * provider's own thread (provider_run.c).  Those that can fail give the
 * reason in @err, for the GUI.
 */
#ifndef UVPN_PROVIDER_H
#define UVPN_PROVIDER_H

#include <stdbool.h>
#include <stddef.h>

#include "control.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PROVIDER_STATUS 4096 /* room for provider_status()'s text */

struct provider;

/* The service's one provider; it is never freed.  NULL if out of memory */
struct provider *provider_new(struct control *ctl);
/* Service start: the provider for the user seat.h picks, and its thread */
void provider_start(struct provider *p);
/* SERVICE_CONTROL_SESSIONCHANGE: a sign-in, sign-out, connect or disconnect
 * may change whose provider runs */
void provider_session_change(struct provider *p);
/* Service stop: the tunnel stopped, the provider told, then gone */
void provider_shutdown(struct provider *p);

/* The status's managed fields for @c, "key=value" lines; "" if there is no
 * provider */
void provider_status(struct provider *p, struct who c, char *text, size_t len);
/* Is @c the provider's user?  Then the GUI's connect without a name is
 * managed mode's, and the presses below are @c's */
bool provider_has(struct provider *p, struct who c);
/* The GUI's press for @c: sign-in, cancel, sign-out, remove-device, connect
 * (phost's ph_press) */
bool provider_press(struct provider *p, const char *action, struct who c, char *err,
		    size_t errlen);
/* The GUI's disconnect, for every caller: the tunnel's, and for the
 * provider's user also a start not made yet; the provider is told when its
 * tunnel was the one stopped */
bool provider_disconnect(struct provider *p, struct who c, char *err, size_t errlen);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_PROVIDER_H */
