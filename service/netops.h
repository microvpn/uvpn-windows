// SPDX-License-Identifier: MPL-2.0
// uvpn-service: what the helper (helper.cpp) may do to the system for a
// uvpn session, behind an interface: NetConfig (netcfg.cpp) does it, a test
// can stand in for it.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <string>
#include <vector>

class NetOps {
public:
	virtual ~NetOps() = default;

	// Is there a session (an adapter to work on)?
	virtual bool active() const = 0;

	// The session's adapter, for hello
	struct IfInfo {
		std::string name;
		unsigned long index = 0;
		unsigned long mtu = 1500;
	};
	virtual IfInfo ifinfo() const = 0;

	// net-set's records (netset.h in uvpn), each added or removed by
	// netset_apply(): NO_ERROR, or a Win32 error.  Adding makes the
	// record the one for its key (an address; a route's destination; a
	// family's redirect; a DNS record's domains), replacing one there.
	// The set was checked as a whole before (netset_check()).
	virtual DWORD addr(bool add, const SOCKADDR_INET &a, int prefix) = 0;
	// A peer's transport address: kept outside the tunnel while a route
	// or redirect would take it in
	virtual DWORD bypass(bool add, const SOCKADDR_INET &a) = 0;
	// @gw: null for on-link
	virtual DWORD route(bool add, const SOCKADDR_INET &dst, int prefix,
			    const SOCKADDR_INET *gw) = 0;
	// The default route of a family (@v6) into the tunnel, via @gw (null:
	// on-link)
	virtual DWORD redirect(bool add, bool v6, const SOCKADDR_INET *gw) = 0;
	// @domains: none for all names
	virtual DWORD dns(bool add, const std::vector<std::string> &servers,
			  const std::vector<std::string> &domains) = 0;
	// DNS (port 53) blocked outside the adapter
	virtual DWORD dns_block(bool add) = 0;
	// After a net-set: host routes outside the tunnel for exactly the
	// bypass addresses a route or redirect covers
	virtual void settle() = 0;
};
