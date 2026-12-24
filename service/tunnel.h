/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the inside of the control and its tunnel, for control.c and
 * tunnel.c only
 *
 * control.c is what other threads call.  tunnel.c is the tunnel's thread: all
 * that is done for a tunnel is done there.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_TUNNEL_H
#define UVPN_TUNNEL_H

#include "channel.h"
#include "control.h"
#include "helper.h"
#include "launch.h"
#include "netcfg.h"
#include "netwatch.h"
#include "output.h"
#include "peers.h"
#include "svclog.h"

/* each a data_file() */
#define TUNNEL_LOG  L"uvpn.log"     /* the last tunnel's log */
#define MANAGED_CONF L"managed.conf" /* a provider's profile, with its keys */

enum stop { STOP_NO, STOP_ASK, STOP_KILL };

struct control;

/* A tunnel, while there is one: its thread's alone, but for ctl.  start() in
 * control.c sets uvpn, adapter and managed before it lets the thread run */
struct tunnel {
	struct control *ctl;   /* what is shared: under its lock */
	struct uvpn_proc uvpn; /* its chan is NULL once that closed */
	wchar_t adapter[64];   /* what it runs on */
	bool managed;	       /* its profile is a provider's */
	bool has_peers;	       /* it told of one */
	struct netcfg net;     /* what is set up there */
	struct output out;     /* what uvpn prints */
	bool stop_taken;       /* it was asked to stop: it did not die by itself */
	ULONGLONG kill_at;     /* when it is killed if it still runs; 0: not */
	OVERLAPPED read;       /* the read of its next request */
	char request[CHANNEL_MAX];
	struct helper helper;  /* handles it */
	unsigned refused;      /* requests, of this tunnel */
	ULONGLONG rdp_at;      /* when to look at the Remote Desktop peers */
	struct plan_rdp_peer rdp[PLAN_MAX_RDP]; /* as last seen */
	int nrdp;
};

/* The control: what the tunnel's thread and the others share */
struct control {
	/* Made once; each is for any thread */
	struct svclog log;
	struct netwatch watch;
	HANDLE net_changed; /* set by it */
	HANDLE wake;	    /* set when there is a request */

	/* Shared: under the lock, which nobody holds while the network is
	 * changed or uvpn is sent something */
	SRWLOCK lock;
	bool stopping; /* the service: no tunnel starts */
	enum tunnel_state state;
	char active[512];	/* the profile, or "" */
	char owner[SVCLOG_SID]; /* who connected the last tunnel */
	bool managed;		/* it is a provider's */
	uint64_t epoch;		/* which it is, for clients */
	struct peers peers;	/* and the sign-in one waits for */
	bool dns_block;		/* other DNS is blocked */
	uint64_t connected_at;	/* GetTickCount64() when it got connected */
	uint64_t died;		/* struct tunnel_info */
	char died_why[400];
	/* requests, for the tunnel's thread */
	enum stop stop;
	ULONGLONG stop_asked_at;
	bool answered; /* a sign-in's challenge, with: */
	char answer[512];
	/* the last tunnel's, for control_shutdown() */
	HANDLE thread;

	struct tunnel tunnel; /* its thread's: not under the lock */
};

/* The tunnel's thread, @arg its struct tunnel: uvpn is started and suspended,
 * and the state is connecting.  It ends as the state gets disconnected */
DWORD WINAPI tunnel_run(void *arg);

/* A line of ours in the tunnel's log: "uvpn-service: ..." */
void control_say(struct control *ctl, const char *fmt, ...);

#endif /* UVPN_TUNNEL_H */
