// SPDX-License-Identifier: MPL-2.0
// uvpn-service: what the service configures on the system for a uvpn
// session: addresses, routes and MTU on the adapter, redirect-gateway and
// DNS (NRPT).  helper.cpp drives it from uvpn's requests (docs/PRIVSEP.md
// in uvpn); everything is undone by end().
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
//
// redirect_on() adds a host route to each server through the path it has
// now (so the tunnel does not carry itself), then 0.0.0.0/1 + 128.0.0.0/1
// (::/1 + 8000::/1) on the adapter via the server's VPN address.  A pushed
// route that covers a server (a server's own network) gets the same host
// route.
// dns_set() adds an NRPT rule sending the domains (all names if none) to
// the servers.
// dns_block() blocks DNS outside the adapter (wfp.h) while any name has a
// block.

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
	DWORD set_mtu(ULONG mtu) override;
	DWORD addr_add(const SOCKADDR_INET &a, int prefix) override;
	DWORD addr_del(const SOCKADDR_INET &a, int prefix) override;
	DWORD route_add(const SOCKADDR_INET &dst, int prefix, const SOCKADDR_INET *gw,
			ULONG metric) override;
	DWORD route_del(const SOCKADDR_INET &dst, int prefix) override;
	DWORD redirect_on(const std::vector<SOCKADDR_INET> &remotes, const SOCKADDR_INET gw[2],
			  const bool fam[2]) override;
	void redirect_off() override;
	void server_seen(const SOCKADDR_INET &a) override;
	DWORD dns_set(const std::string &name, const std::vector<std::string> &servers,
		      const std::vector<std::string> &domains) override;
	bool dns_clear(const std::string &name) override;
	DWORD dns_block(const std::string &name) override;
	bool dns_unblock(const std::string &name) override;
	const std::vector<Addr> &addrs() const override { return addrs_; }
	size_t route_count() const override { return routes_.size(); }
	bool redirecting() const override { return redirect_[0] || redirect_[1]; }
	size_t dns_count() const override { return nrpt_.size(); }
	bool has_dns(const std::string &name) const override { return nrpt_.count(name) != 0; }
	size_t block_count() const override { return blocks_.size(); }
	bool has_block(const std::string &name) const override { return blocks_.count(name) != 0; }

	bool has_route(const SOCKADDR_INET &dst, int prefix) const;

	// Our adapter, while a session has it (begin())
	NET_LUID luid() const { return luid_; }
	// The system's network changed: each server's host route follows it
	void network_changed() { keep_servers_out(); }

	// For the status: is a redirect in force for the server at @remote (an
	// address, as notice-connected has it)?  The DNS set for a server name
	// (null if none), and whether DNS outside the tunnel is blocked
	struct Dns {
		std::vector<std::string> servers, domains; // no domain: all names
	};
	bool redirect_for(const std::string &remote) const;
	const Dns *dns_of(const std::string &name) const
	{
		auto it = dns_.find(name);
		return it == dns_.end() ? nullptr : &it->second;
	}
	bool dns_blocked() const { return wfp_.is_on(); }
	// The routes added via @vpn, a peer's VPN address (uvpn routes what a
	// server pushes via the server's), as "dst/prefix", in the order added.
	// The host route to the address itself has no gateway: not among them.
	std::vector<std::string> routes_via(const std::string &vpn) const;

private:
	struct Route {
		MIB_IPFORWARD_ROW2 row;
	};

	bool half_routes(int v6, const SOCKADDR_INET &gw, bool add);
	DWORD bypass_add(const SOCKADDR_INET &remote);
	bool route_outside(const SOCKADDR_INET &remote, MIB_IPFORWARD_ROW2 *best) const;
	DWORD no_dad();
	void keep_servers_out();
	void bypass_del_all();
	void bypass_save();

	Log log_;
	NET_LUID luid_ = {};
	bool have_luid_ = false;
	std::vector<Addr> addrs_;
	std::vector<Route> routes_;
	bool redirect_[2] = {false, false};
	SOCKADDR_INET redirect_gw_[2] = {};
	std::vector<std::string> redirect_remotes_; // redirect_on()'s, as addr_str()
	std::vector<MIB_IPFORWARD_ROW2> bypass_;
	std::vector<SOCKADDR_INET> servers_; // server_seen()
	std::map<std::string, std::wstring> nrpt_; // name: the rule's key
	std::map<std::string, Dns> dns_;          // name: what dns_set() set
	int nrpt_seq_ = 0;
	std::set<std::string> blocks_; // names with dns_block()
	DnsBlock wfp_;
};
