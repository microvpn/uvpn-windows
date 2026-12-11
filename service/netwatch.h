// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the system's network changed (routes or addresses, as on
// another Wi-Fi, a cable plugged in, a resume from sleep).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
//
// Windows tells of each route and address added, changed or removed, from a
// thread of its own and many in a row; NetWatch waits until they stop for a
// second (five at most), then calls back once, from its own thread.  Changes
// on our adapter are ignored: uvpn makes those itself.

#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include <atomic>
#include <functional>
#include <thread>

class NetWatch {
public:
	using Changed = std::function<void()>;

	// Quiet time before @changed is called, and the longest wait for it
	static constexpr DWORD SETTLE_MS = 1000;
	static constexpr DWORD SETTLE_MAX_MS = 5000;

	explicit NetWatch(Changed changed, DWORD settle_ms = SETTLE_MS,
			  DWORD settle_max_ms = SETTLE_MAX_MS)
		: changed_(std::move(changed)), settle_ms_(settle_ms), settle_max_ms_(settle_max_ms)
	{
	}
	~NetWatch() { stop(); }

	// False if Windows would not tell of changes (logged by the caller).
	// Without @watch, only note() tells of them (the tests).
	bool start(bool watch = true);
	void stop();

	// Our adapter, whose changes are not the network's; 0: none
	void ignore(NET_LUID luid) { ignore_ = luid.Value; }

	// A route or address on @luid changed: what Windows' callbacks call
	void note(const NET_LUID &luid, MIB_NOTIFICATION_TYPE t);

private:
	static void WINAPI on_route(void *ctx, MIB_IPFORWARD_ROW2 *row, MIB_NOTIFICATION_TYPE t);
	static void WINAPI on_addr(void *ctx, MIB_UNICASTIPADDRESS_ROW *row,
				   MIB_NOTIFICATION_TYPE t);
	void run();

	Changed changed_;
	DWORD settle_ms_, settle_max_ms_;
	std::atomic<ULONG64> ignore_{0};
	HANDLE ev_ = nullptr;   // auto-reset: something changed
	HANDLE quit_ = nullptr; // manual-reset: stop()
	HANDLE route_h_ = nullptr, addr_h_ = nullptr;
	std::thread thread_;
};
