/* SPDX-License-Identifier: MPL-2.0 */
/*
 * The mock provider's core: what it decides, with no Windows in it.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 *
 * A demo of managed mode, for trying the GUI and for the e2e test; not a
 * model of a real provider (docs/PROVIDER.md says what one does).  The
 * core takes the host's messages (replies and events) and emits its own,
 * whole, through a callback; the shell (mock_main.c) carries them over
 * the inherited pipe.
 *
 * It talks to no controller.  Sign in succeeds at once, or in the browser
 * when the shell offers it, and connects: signed in is connected.  Connect
 * after the user's Disconnect sends the profile again; nothing else does:
 * a tunnel that went down stays down.  While signed in it polls a
 * pretend controller (the shell's answer): revoked signs it out, and the
 * host stops the tunnel; suspended stops the tunnel (tunnel-down) and
 * keeps it signed in, and the lifting of it brings the tunnel back.
 *
 * A message is "key=value" lines, then, for a profile, an empty line and
 * the body.  Plain C, owned and bounded buffers: nothing is read past a
 * length it was given.
 */
#ifndef MOCK_CORE_H
#define MOCK_CORE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MOCK_MSG_MAX (1024 * 1024 + 4096)

struct mock_core;

/* One whole message to the host */
typedef void (*mock_emit_fn)(void *ctx, const char *msg, size_t len);
/* Sign-in in the browser, the provider's own job: @start 1 starts it (a
 * listener on loopback, the browser opened on its page) and returns the
 * page, NULL if it could not; @start 0 stops one under way.  The shell
 * calls mock_core_signed_in with the outcome */
typedef const char *(*mock_signin_fn)(void *ctx, int start);

struct mock_config {
	const char *profile;  /* the profile tunnel-up hands over, or NULL */
	size_t profile_len;
	mock_signin_fn signin; /* NULL: Sign in succeeds at once */
	const char *user;     /* the account's user and organisation, or NULL */
	const char *organisation;
};

/* NULL if out of memory */
struct mock_core *mock_core_new(const struct mock_config *cfg, mock_emit_fn emit, void *ctx);
void mock_core_free(struct mock_core *c);

/* The first message: the account, signed out */
void mock_core_start(struct mock_core *c);
/* A message from the host: a reply or an event */
void mock_core_input(struct mock_core *c, const char *msg, size_t len);

/* The browser's sign-in ended: approved, or not */
void mock_core_signed_in(struct mock_core *c, int approved);

/* Its controller's answer to a poll, which the shell makes now and then
 * while the core is signed in (mock_core_polling): "ok", "revoked" or
 * "suspended"; NULL if it could not be reached, which stops nothing */
void mock_core_poll(struct mock_core *c, const char *answer);
/* Whether it polls now: it is signed in */
int mock_core_polling(const struct mock_core *c);
/* The profile tunnel-up hands over from now on (a copy; NULL: none).
 * -1 if out of memory, and the old one stays */
int mock_core_set_profile(struct mock_core *c, const char *profile, size_t len);
int mock_core_has_profile(const struct mock_core *c);
/* A line of its own for the host's log (op=log) */
void mock_core_log(struct mock_core *c, const char *text);

/* The host said shutdown: the shell ends */
int mock_core_done(const struct mock_core *c);

#ifdef __cplusplus
}
#endif

#endif
