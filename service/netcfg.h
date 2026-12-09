// uvpn-service: what the service configures on the system for a uvpn
// session: addresses, routes and MTU on the adapter, redirect-gateway and
// DNS (NRPT).  helper.cpp drives it from uvpn's requests (docs/PRIVSEP.md
// in uvpn); everything is undone by end().
//
// redirect_on() adds a host route to each server through the path it has
// now (so the tunnel does not carry itself), then 0.0.0.0/1 + 128.0.0.0/1
// (::/1 + 8000::/1) on the adapter via the server's VPN address.  A pushed
// route that covers a server (a server's own network) gets the same host
// route.
// dns_set() adds an NRPT rule sending the domains (all names if none) to
// the servers.

#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include <functional>
#include <map>
#include <string>
#include <vector>

class NetConfig {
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

	bool active() const { return have_luid_; }
	NET_LUID luid() const { return luid_; }

	// The operations: NO_ERROR, or a Win32 error.  Arguments are checked
	// by the caller (helper.cpp).
	DWORD set_mtu(ULONG mtu);
	DWORD addr_add(const SOCKADDR_INET &a, int prefix);
	DWORD addr_del(const SOCKADDR_INET &a, int prefix);
	DWORD route_add(const SOCKADDR_INET &dst, int prefix, const SOCKADDR_INET *gw,
			ULONG metric);
	DWORD route_del(const SOCKADDR_INET &dst, int prefix);
	// @gw: the tunnel's gateway per family (v4, v6), unused if !@fam
	DWORD redirect_on(const std::vector<SOCKADDR_INET> &remotes, const SOCKADDR_INET gw[2],
			  const bool fam[2]);
	void redirect_off();
	// uvpn connects to the server @a (notice-peer addr): a route through
	// the tunnel that covers it, now or later, gets a host route to it
	// outside the tunnel first, as redirect_on()'s do
	void server_seen(const SOCKADDR_INET &a);
	DWORD dns_set(const std::string &name, const std::vector<std::string> &servers,
		      const std::vector<std::string> &domains);
	bool dns_clear(const std::string &name);

	// What this session added, for the helper's checks
	struct Addr {
		SOCKADDR_INET a;
		int prefix;
	};
	const std::vector<Addr> &addrs() const { return addrs_; }
	size_t route_count() const { return routes_.size(); }
	bool has_route(const SOCKADDR_INET &dst, int prefix) const;
	bool redirecting() const { return redirect_[0] || redirect_[1]; }
	size_t dns_count() const { return nrpt_.size(); }
	bool has_dns(const std::string &name) const { return nrpt_.count(name) != 0; }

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
	std::vector<MIB_IPFORWARD_ROW2> bypass_;
	std::vector<SOCKADDR_INET> servers_; // server_seen()
	std::map<std::string, std::wstring> nrpt_; // name: the rule's key
	int nrpt_seq_ = 0;
};
