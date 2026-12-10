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

	// The operations: NO_ERROR, or a Win32 error.  Arguments are checked
	// by the caller (helper.cpp).
	virtual DWORD set_mtu(ULONG mtu) = 0;
	virtual DWORD addr_add(const SOCKADDR_INET &a, int prefix) = 0;
	virtual DWORD addr_del(const SOCKADDR_INET &a, int prefix) = 0;
	virtual DWORD route_add(const SOCKADDR_INET &dst, int prefix, const SOCKADDR_INET *gw,
				ULONG metric) = 0;
	virtual DWORD route_del(const SOCKADDR_INET &dst, int prefix) = 0;
	// @gw: the tunnel's gateway per family (v4, v6), unused if !@fam
	virtual DWORD redirect_on(const std::vector<SOCKADDR_INET> &remotes,
				  const SOCKADDR_INET gw[2], const bool fam[2]) = 0;
	virtual void redirect_off() = 0;
	// uvpn connects to the server @a (notice-peer addr): a route through
	// the tunnel that covers it, now or later, gets a host route to it
	// outside the tunnel first, as redirect_on()'s do
	virtual void server_seen(const SOCKADDR_INET &a) = 0;
	virtual DWORD dns_set(const std::string &name, const std::vector<std::string> &servers,
			      const std::vector<std::string> &domains) = 0;
	virtual bool dns_clear(const std::string &name) = 0;
	// The DNS block for @name: DNS (port 53) is blocked outside the
	// adapter while any name has a block
	virtual DWORD dns_block(const std::string &name) = 0;
	virtual bool dns_unblock(const std::string &name) = 0;

	// What this session added, for the helper's checks
	struct Addr {
		SOCKADDR_INET a;
		int prefix;
	};
	virtual const std::vector<Addr> &addrs() const = 0;
	virtual size_t route_count() const = 0;
	virtual bool redirecting() const = 0;
	virtual size_t dns_count() const = 0;
	virtual bool has_dns(const std::string &name) const = 0;
	virtual size_t block_count() const = 0;
	virtual bool has_block(const std::string &name) const = 0;
};
