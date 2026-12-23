// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the system's network changed (netwatch.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "netwatch.h"

bool NetWatch::start(bool watch)
{
	ev_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
	quit_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	if (!ev_ || !quit_)
		return false;
	DWORD e = watch ? NotifyRouteChange2(AF_UNSPEC, on_route, this, FALSE, &route_h_) : NO_ERROR;
	if (watch && e == NO_ERROR)
		e = NotifyUnicastIpAddressChange(AF_UNSPEC, on_addr, this, FALSE, &addr_h_);
	if (e != NO_ERROR) {
		stop();
		SetLastError(e); // for the caller's log
		return false;
	}
	thread_ = std::thread([this] { run(); });
	return true;
}

void NetWatch::stop()
{
	// No callback runs once these return: after them, the events can go
	if (route_h_)
		CancelMibChangeNotify2(route_h_);
	if (addr_h_)
		CancelMibChangeNotify2(addr_h_);
	route_h_ = addr_h_ = nullptr;
	if (thread_.joinable()) {
		SetEvent(quit_);
		thread_.join();
	}
	if (ev_)
		CloseHandle(ev_);
	if (quit_)
		CloseHandle(quit_);
	ev_ = quit_ = nullptr;
}

void WINAPI NetWatch::on_route(void *ctx, MIB_IPFORWARD_ROW2 *row, MIB_NOTIFICATION_TYPE t)
{
	if (row)
		static_cast<NetWatch *>(ctx)->note(row->InterfaceLuid, t);
}

void WINAPI NetWatch::on_addr(void *ctx, MIB_UNICASTIPADDRESS_ROW *row, MIB_NOTIFICATION_TYPE t)
{
	if (row)
		static_cast<NetWatch *>(ctx)->note(row->InterfaceLuid, t);
}

// On Windows' thread: only take note, the waiting is run()'s
void NetWatch::note(const NET_LUID &luid, MIB_NOTIFICATION_TYPE t)
{
	if (t == MibInitialNotification)
		return;
	ULONG64 ours = ignore_;
	if ((ours && luid.Value == ours) || !ev_)
		return;
	SetEvent(ev_);
}

void NetWatch::run()
{
	for (;;) {
		HANDLE h[2] = {quit_, ev_};
		if (WaitForMultipleObjects(2, h, FALSE, INFINITE) != WAIT_OBJECT_0 + 1)
			return;
		// until a second passes with no change, or five in all
		ULONGLONG until = GetTickCount64() + settle_max_ms_;
		DWORD w;
		while ((w = WaitForMultipleObjects(2, h, FALSE, settle_ms_)) == WAIT_OBJECT_0 + 1 &&
		       GetTickCount64() < until)
			;
		if (w == WAIT_OBJECT_0)
			return;
		changed_();
	}
}
