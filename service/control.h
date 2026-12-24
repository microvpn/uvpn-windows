/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the control of the tunnel
 *
 * A tunnel is one run of uvpn, with all its peers; there is at most one.  The
 * control is there as long as the service: the GUI and the provider start and
 * stop the tunnel through it, and ask it how the tunnel is.
 *
 * These functions are for any thread, and quick: none waits for the network
 * or for uvpn, but control_log() if asked to and control_shutdown().  The
 * tunnel itself is one thread's, from uvpn's start to its end (tunnel.c);
 * they start it, and leave it requests.
 *
 * Those that can fail return false with the reason, for the user, in @err.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_CONTROL_H
#define UVPN_CONTROL_H

#include <windows.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "svclog.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TUNNEL_STOP_MS 15000 /* how long uvpn has to stop before it is killed */
#define CONTROL_ERR	700   /* room for any @err */

enum tunnel_state {
	TUNNEL_DISCONNECTED,
	TUNNEL_CONNECTING,
	TUNNEL_CONNECTED,
	TUNNEL_DISCONNECTING,
};

/* Who asks: a user's SID, "" if unknown (they own nothing).  A manager may
 * see and steer anyone's tunnel */
struct who {
	const char *sid;
	bool manager;
};

/* The tunnel, as providers see it */
struct tunnel_info {
	enum tunnel_state state;
	bool managed;		/* a provider's */
	char owner[SVCLOG_SID]; /* the SID that connected it */
	uint64_t epoch;		/* which start: a new one is a new tunnel */
	/* the last tunnel that ended by itself (uvpn exited, not asked to):
	 * its epoch and why */
	uint64_t died;
	char died_why[400];
};

/* The service's one control; it is never freed.  NULL if out of memory */
struct control *control_new(void);
/* Service start: undo what a crashed run left */
void control_init(struct control *ctl);

/* The status's fields for @c, as in common/proto.h, "key=value" lines; the
 * caller frees it.  NULL if out of memory */
char *control_status(struct control *ctl, struct who c);
/* svclog_read(), for @c */
char *control_log(struct control *ctl, uint64_t since, DWORD wait_ms, struct who c,
		  uint64_t *next, uint64_t *epoch);
/* A line of the provider's (provider_run.c), for its user @sid: in the log as
 * "provider: ...", and carried over into the next tunnel's */
void control_provider_line(struct control *ctl, const char *line, const char *sid);

bool control_connect(struct control *ctl, const char *profile, struct who c, char *err,
		     size_t errlen);
/* A provider's managed tunnel: the profile, @len bytes at @text, run for the
 * user @sid.  Checked as an imported profile is */
bool control_connect_managed(struct control *ctl, const char *text, size_t len,
			     const char *sid, char *err, size_t errlen);
void control_tunnel(struct control *ctl, struct tunnel_info *t);
bool control_is_active(struct control *ctl, const char *profile);

/* Ask uvpn to stop; it is killed if it does not stop in time.  @stopped, if
 * given, gets the tunnel it stopped as it was then, disconnected for none */
bool control_disconnect(struct control *ctl, struct who c, struct tunnel_info *stopped,
			char *err, size_t errlen);
/* The same, but only if the tunnel is @sid's managed one.  True if it was */
bool control_disconnect_managed(struct control *ctl, const char *sid);
/* The user's answer, @len bytes, to the challenge uvpn passed on */
bool control_cr_response(struct control *ctl, const char *text, size_t len, struct who c,
			 char *err, size_t errlen);

/* Service stop: no more waiting for log lines, no more tunnels; then
 * control_shutdown() ends the tunnel and waits for uvpn to be gone */
void control_stop_waiting(struct control *ctl);
void control_shutdown(struct control *ctl);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_CONTROL_H */
