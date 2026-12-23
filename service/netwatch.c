/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the system's network changed (netwatch.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "netwatch.h"

#include <string.h>

void netwatch_init(struct netwatch *w, netwatch_fn changed, void *ctx, DWORD settle_ms,
		   DWORD settle_max_ms)
{
	memset(w, 0, sizeof(*w));
	w->changed = changed;
	w->ctx = ctx;
	w->settle_ms = settle_ms;
	w->settle_max_ms = settle_max_ms;
}

void netwatch_ignore(struct netwatch *w, NET_LUID luid)
{
	InterlockedExchange64(&w->ignore, (LONG64)luid.Value);
}

/* On Windows' thread: only take note, the waiting is run()'s */
void netwatch_note(struct netwatch *w, NET_LUID luid, MIB_NOTIFICATION_TYPE t)
{
	LONG64 ours = w->ignore;

	if (t == MibInitialNotification || (ours && (LONG64)luid.Value == ours) || !w->ev)
		return;
	SetEvent(w->ev);
}

static void WINAPI on_route(void *ctx, MIB_IPFORWARD_ROW2 *row, MIB_NOTIFICATION_TYPE t)
{
	if (row)
		netwatch_note(ctx, row->InterfaceLuid, t);
}

static void WINAPI on_addr(void *ctx, MIB_UNICASTIPADDRESS_ROW *row, MIB_NOTIFICATION_TYPE t)
{
	if (row)
		netwatch_note(ctx, row->InterfaceLuid, t);
}

/* Until settle_ms pass with no change, or settle_max_ms in all.  False if
 * asked to stop meanwhile. */
static bool settle(struct netwatch *w)
{
	HANDLE h[2] = {w->quit, w->ev};
	ULONGLONG until = GetTickCount64() + w->settle_max_ms;
	DWORD r;

	do
		r = WaitForMultipleObjects(2, h, FALSE, w->settle_ms);
	while (r == WAIT_OBJECT_0 + 1 && GetTickCount64() < until);
	return r != WAIT_OBJECT_0;
}

static DWORD WINAPI run(void *arg)
{
	struct netwatch *w = arg;
	HANDLE h[2] = {w->quit, w->ev};

	while (WaitForMultipleObjects(2, h, FALSE, INFINITE) == WAIT_OBJECT_0 + 1 && settle(w))
		w->changed(w->ctx);
	return 0;
}

/* Windows' notifications: NO_ERROR, or why there are none */
static DWORD subscribe(struct netwatch *w)
{
	DWORD e = NotifyRouteChange2(AF_UNSPEC, on_route, w, FALSE, &w->route_h);

	if (e == NO_ERROR)
		e = NotifyUnicastIpAddressChange(AF_UNSPEC, on_addr, w, FALSE, &w->addr_h);
	return e;
}

DWORD netwatch_start(struct netwatch *w, bool watch)
{
	DWORD e = NO_ERROR;

	w->ev = CreateEventW(NULL, FALSE, FALSE, NULL);
	w->quit = CreateEventW(NULL, TRUE, FALSE, NULL);
	if (!w->ev || !w->quit)
		e = GetLastError();
	if (e == NO_ERROR && watch)
		e = subscribe(w);
	if (e == NO_ERROR) {
		w->thread = CreateThread(NULL, 0, run, w, 0, NULL);
		if (!w->thread)
			e = GetLastError();
	}
	if (e != NO_ERROR)
		netwatch_stop(w);
	return e;
}

void netwatch_stop(struct netwatch *w)
{
	/* no callback runs once these return: after them, the events can go */
	if (w->route_h)
		CancelMibChangeNotify2(w->route_h);
	if (w->addr_h)
		CancelMibChangeNotify2(w->addr_h);
	if (w->thread) {
		SetEvent(w->quit);
		WaitForSingleObject(w->thread, INFINITE);
		CloseHandle(w->thread);
	}
	if (w->ev)
		CloseHandle(w->ev);
	if (w->quit)
		CloseHandle(w->quit);
	w->route_h = w->addr_h = w->thread = w->ev = w->quit = NULL;
}
