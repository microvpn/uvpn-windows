// SPDX-License-Identifier: MPL-2.0
// uvpn-service: what the service configures on the system for a uvpn
// session: addresses, routes and MTU on the adapter, redirect-gateway and
// DNS (NRPT).  helper.cpp drives it from uvpn's net-set (docs/PRIVSEP.md
// in uvpn), a record at a time; everything is undone by end().
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
//
// redirect() adds 0.0.0.0/1 + 128.0.0.0/1 (::/1 + 8000::/1) on the adapter.
// Each bypass address (a peer's transport address) that a redirect or a
// route covers gets a host route through the path it has outside the
// tunnel, first, so the tunnel does not carry itself; so does each peer of
// a Remote Desktop connection (rdp.h), so that it is not cut.
// dns() adds an NRPT rule sending the domains (all names if none) to the
// servers.
// dns_block() blocks DNS outside the adapter (wfp.h).

#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "netops.h"
#include "rdp.h"
#include "wfp.h"

class NetConfig : public NetOps {
public:
	using Log = std::function<void(const std::string &)>;

	explicit NetConfig(Log log) : log_(std::move(log)) {}

	// Remove what a previous run left: NRPT rules, bypass routes, and
	// addresses and routes on the adapter @guid (if not empty).
	void wipe_stale(const std::wstring &guid);

	// A new session on the adapter @guid: clear it.  False if there is
	// no such adapter.
	bool begin(const std::wstring &guid);

	// The session is over: undo everything, clear the adapter.
	void end();

	// NetOps (see there)
	bool active() const override { return have_luid_; }
	IfInfo ifinfo() const override;
	DWORD addr(bool add, const SOCKADDR_INET &a, int prefix) override;
	DWORD bypass(bool add, const SOCKADDR_INET &a) override;
	DWORD route(bool add, const SOCKADDR_INET &dst, int prefix,
		    const SOCKADDR_INET *gw) override;
	DWORD redirect(bool add, bool v6, const SOCKADDR_INET *gw) override;
	DWORD dns(bool add, const std::vector<std::string> &servers,
		  const std::vector<std::string> &domains) override;
	DWORD dns_block(bool add) override;
	void settle() override;

	// Our adapter, while a session has it (begin())
	NET_LUID luid() const { return luid_; }
	// The peers of the Remote Desktop connections now (rdp.h): kept
	// outside the tunnel as the servers are, but one that came in through
	// the tunnel (to an address of ours; kept())
	void rdp(const std::vector<::rdp::Peer> &peers);

	// The system's network changed: each server's host route follows it
	void network_changed() { keep_servers_out(); }

	// For the status: is DNS outside the tunnel blocked?
	bool dns_blocked() const { return wfp_.is_on(); }

private:
	struct Addr {
		SOCKADDR_INET a;
		int prefix;
	};
	struct Route {
		MIB_IPFORWARD_ROW2 row;
	};

	DWORD set_mtu(ULONG mtu);
	DWORD addr_add(const SOCKADDR_INET &a, int prefix);
	DWORD addr_del(const SOCKADDR_INET &a, int prefix);
	DWORD route_add(const SOCKADDR_INET &dst, int prefix, const SOCKADDR_INET *gw);
	DWORD route_del(const SOCKADDR_INET &dst, int prefix);
	bool has_route(const SOCKADDR_INET &dst, int prefix) const;
	bool half_routes(int v6, const SOCKADDR_INET *gw, bool add);
	MIB_IPFORWARD_ROW2 half_row(int v6, int i, const SOCKADDR_INET *gw) const;
	bool redirect_has(const MIB_IPFORWARD_ROW2 &row) const;
	bool routes_have(const MIB_IPFORWARD_ROW2 &row) const;
	bool covered(const SOCKADDR_INET &a) const;
	DWORD bypass_add(const SOCKADDR_INET &remote);
	void bypass_del(const SOCKADDR_INET &remote);
	bool route_outside(const SOCKADDR_INET &remote, MIB_IPFORWARD_ROW2 *best) const;
	DWORD no_dad();
	void keep_servers_out();
	// The addresses kept outside the tunnel: servers_, and rdp_'s peers
	// but those that came in on an address of the tunnel's (looked at
	// each time, as addrs_ changes)
	std::vector<SOCKADDR_INET> kept() const;
	void bypass_del_all();
	void bypass_save();
	DWORD dns_set(const std::string &key, const std::vector<std::string> &servers,
		      const std::vector<std::string> &domains);
	bool dns_clear(const std::string &key);

	Log log_;
	NET_LUID luid_ = {};
	bool have_luid_ = false;
	std::vector<Addr> addrs_;
	std::vector<Route> routes_;
	bool redirect_[2] = {false, false};
	SOCKADDR_INET redirect_gw_[2] = {}; // family only: on-link
	std::vector<MIB_IPFORWARD_ROW2> bypass_; // host routes outside the tunnel
	std::vector<SOCKADDR_INET> servers_;     // net-set's bypass addresses
	std::vector<::rdp::Peer> rdp_;           // Remote Desktop peers (rdp.h)
	std::map<std::string, std::wstring> nrpt_; // a record's domains: its rule's key
	int nrpt_seq_ = 0;
	DnsBlock wfp_;
};
