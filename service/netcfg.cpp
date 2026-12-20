// SPDX-License-Identifier: MPL-2.0
// uvpn-service: addresses, routes, redirect-gateway, DNS (NRPT) and
// the DNS block for a uvpn session; see netcfg.h.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <objbase.h>

#include <algorithm>
#include <sstream>

#include "netcfg.h"
#include "setup.h"
#include "util.h"
#include "wayout.h"

using util::narrow;
using util::widen;
using wayout::covers;
using wayout::same_addr;

namespace {

// NRPT: local rules, and the group policy ones, which replace the local
// ones whenever the policy key exists.
constexpr wchar_t NRPT_LOCAL[] =
	L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig";
constexpr wchar_t NRPT_GPO[] =
	L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\DnsPolicyConfig";
constexpr wchar_t NRPT_PREFIX[] = L"uvpn-";
constexpr wchar_t REG_BYPASS[] = L"BypassRoutes";

const char *const HALF[2][2] = {{"0.0.0.0", "128.0.0.0"}, {"::", "8000::"}};

// The adapter's MTU for a session, as Linux's ovpn module sets it: 1500 less
// the worst-case overhead (IPv6 40 + TCP 20 + OpenVPN 4 + packet id 4 +
// tag 16 = 84), so tunnel packets need no IP fragmentation, which NATs and
// some networks drop.  TCP inside the tunnel derives its MSS from it.
// op=mtu from uvpn still overrides it.
constexpr ULONG SESSION_MTU = 1416;

bool parse_addr(const std::string &s, SOCKADDR_INET *a)
{
	memset(a, 0, sizeof(*a));
	if (InetPtonA(AF_INET, s.c_str(), &a->Ipv4.sin_addr) == 1) {
		a->si_family = AF_INET;
		return true;
	}
	if (InetPtonA(AF_INET6, s.c_str(), &a->Ipv6.sin6_addr) == 1) {
		a->si_family = AF_INET6;
		return true;
	}
	return false;
}

bool has_addr(const std::vector<SOCKADDR_INET> &v, const SOCKADDR_INET &a)
{
	for (auto &x : v)
		if (same_addr(x, a))
			return true;
	return false;
}

std::string addr_str(const SOCKADDR_INET &a)
{
	char buf[INET6_ADDRSTRLEN] = "";
	if (a.si_family == AF_INET)
		inet_ntop(AF_INET, &a.Ipv4.sin_addr, buf, sizeof(buf));
	else if (a.si_family == AF_INET6)
		inet_ntop(AF_INET6, &a.Ipv6.sin6_addr, buf, sizeof(buf));
	return buf;
}

bool nrpt_gpo()
{
	HKEY k;
	if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, NRPT_GPO, 0, KEY_READ, &k) != ERROR_SUCCESS)
		return false;
	RegCloseKey(k);
	return true;
}

// Tell the DNS client that the group policy rules changed, as OpenVPN's
// interactive service does: publish WNF_GPOL_SYSTEM_CHANGES.  (A policy
// refresh would re-apply the real policy instead, dropping our rules.)
void gpo_changed()
{
	using publish_fn = LONG(NTAPI *)(INT64 state, INT64 type, INT64 buf, ULONG len,
					 INT64 scope);
	HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
	auto publish = ntdll ? (publish_fn)(void *)GetProcAddress(ntdll, "RtlPublishWnfStateData")
			     : nullptr;
	if (publish)
		publish(0x0D891E2AA3BC0875, 0, 0, 0, 0);
}

// Make the DNS client re-read the rules.
void nrpt_apply(bool gpo)
{
	if (gpo)
		gpo_changed();
	SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
	if (!scm)
		return;
	SC_HANDLE svc = OpenServiceW(scm, L"Dnscache", SERVICE_PAUSE_CONTINUE);
	if (svc) {
		SERVICE_STATUS st;
		ControlService(svc, SERVICE_CONTROL_PARAMCHANGE, &st);
		CloseServiceHandle(svc);
	}
	CloseServiceHandle(scm);
}

// Delete our rules under @base; true if there were any.
bool nrpt_wipe(const wchar_t *base)
{
	HKEY k;
	if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, base, 0, KEY_READ | KEY_WRITE, &k) != ERROR_SUCCESS)
		return false;
	std::vector<std::wstring> ours;
	wchar_t name[256];
	for (DWORD i = 0;; i++) {
		DWORD n = ARRAYSIZE(name);
		if (RegEnumKeyExW(k, i, name, &n, nullptr, nullptr, nullptr, nullptr) !=
		    ERROR_SUCCESS)
			break;
		if (!wcsncmp(name, NRPT_PREFIX, wcslen(NRPT_PREFIX)))
			ours.push_back(name);
	}
	for (auto &n : ours)
		RegDeleteTreeW(k, n.c_str());
	RegCloseKey(k);
	return !ours.empty();
}

bool guid_luid(const std::wstring &guid, NET_LUID *luid)
{
	GUID g;
	return !guid.empty() && CLSIDFromString(guid.c_str(), &g) == NOERROR &&
	       ConvertInterfaceGuidToLuid(&g, luid) == NO_ERROR;
}

// Remove the addresses and routes configured on the adapter @luid: only
// one session at a time holds it, so anything there is stale (a crashed
// run, or another VPN client that used the adapter).
void flush(const NET_LUID &luid)
{
	MIB_IPFORWARD_TABLE2 *routes;
	if (GetIpForwardTable2(AF_UNSPEC, &routes) == NO_ERROR) {
		for (ULONG i = 0; i < routes->NumEntries; i++) {
			MIB_IPFORWARD_ROW2 *r = &routes->Table[i];
			if (r->InterfaceLuid.Value == luid.Value &&
			    r->Protocol == MIB_IPPROTO_NETMGMT)
				DeleteIpForwardEntry2(r);
		}
		FreeMibTable(routes);
	}
	MIB_UNICASTIPADDRESS_TABLE *addrs;
	if (GetUnicastIpAddressTable(AF_UNSPEC, &addrs) == NO_ERROR) {
		for (ULONG i = 0; i < addrs->NumEntries; i++) {
			MIB_UNICASTIPADDRESS_ROW *a = &addrs->Table[i];
			if (a->InterfaceLuid.Value == luid.Value &&
			    a->PrefixOrigin == IpPrefixOriginManual)
				DeleteUnicastIpAddressEntry(a);
		}
		FreeMibTable(addrs);
	}
}

} // namespace

// ---------------------------------------------------------------------
// Session

void NetConfig::wipe_stale(const std::wstring &guid)
{
	bool any = nrpt_wipe(NRPT_LOCAL);
	any |= nrpt_wipe(NRPT_GPO);
	if (any) {
		nrpt_apply(nrpt_gpo());
		log_("uvpn-service: removed DNS rules left by an earlier run");
	}

	// bypass routes a crashed run left: "luid dst/len nexthop" each
	wchar_t buf[8192];
	DWORD len = sizeof(buf);
	if (RegGetValueW(HKEY_LOCAL_MACHINE, setup::REG_KEY, REG_BYPASS, RRF_RT_REG_MULTI_SZ,
			 nullptr, buf, &len) == ERROR_SUCCESS) {
		for (const wchar_t *p = buf; *p; p += wcslen(p) + 1) {
			std::istringstream in(narrow(p));
			std::string luid, dst, hop;
			in >> luid >> dst >> hop;
			size_t slash = dst.find('/');
			MIB_IPFORWARD_ROW2 row;
			InitializeIpForwardEntry(&row);
			row.InterfaceLuid.Value = strtoull(luid.c_str(), nullptr, 16);
			row.DestinationPrefix.PrefixLength =
				(UINT8)atoi(dst.c_str() + slash + 1);
			if (slash == std::string::npos ||
			    !parse_addr(dst.substr(0, slash), &row.DestinationPrefix.Prefix) ||
			    !parse_addr(hop, &row.NextHop))
				continue;
			if (DeleteIpForwardEntry2(&row) == NO_ERROR)
				log_("uvpn-service: removed route to " + dst +
				     " left by an earlier run");
		}
	}
	RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, setup::REG_KEY, REG_BYPASS);

	NET_LUID luid;
	if (guid_luid(guid, &luid))
		flush(luid);
}

bool NetConfig::begin(const std::wstring &guid)
{
	end();
	have_luid_ = guid_luid(guid, &luid_);
	if (!have_luid_)
		return false;
	flush(luid_);

	// earlier uvpn builds set the servers on the adapter; NRPT does it now
	GUID g;
	CLSIDFromString(guid.c_str(), &g);
	for (int v6 = 0; v6 < 2; v6++) {
		DNS_INTERFACE_SETTINGS s = {DNS_INTERFACE_SETTINGS_VERSION1};
		s.Flags = DNS_SETTING_NAMESERVER | (v6 ? DNS_SETTING_IPV6 : 0);
		s.NameServer = (PWSTR)L"";
		SetInterfaceDnsSettings(g, &s);
	}

	if (DWORD err = set_mtu(SESSION_MTU))
		log_("uvpn-service: failed: adapter MTU " + std::to_string(SESSION_MTU) + ": " +
		     util::win_error(err));
	if (DWORD err = no_dad())
		log_("uvpn-service: failed: turning off duplicate address detection: " +
		     util::win_error(err));
	return true;
}

// No duplicate address detection on the adapter.  The tunnel is point to
// point, so no other host can hold our address, and while Windows probes
// (three seconds for IPv4, one for IPv6) the address is tentative and
// carries nothing: the connection would be up but pass no traffic.
DWORD NetConfig::no_dad()
{
	DWORD ret = NO_ERROR;
	for (int v6 = 0; v6 < 2; v6++) {
		MIB_IPINTERFACE_ROW row;
		InitializeIpInterfaceEntry(&row);
		row.Family = v6 ? AF_INET6 : AF_INET;
		row.InterfaceLuid = luid_;
		DWORD err = GetIpInterfaceEntry(&row);
		if (err == NO_ERROR && row.DadTransmits != 0) {
			row.DadTransmits = 0;
			row.SitePrefixLength = 0; // must be 0 for IPv4, ignored otherwise
			err = SetIpInterfaceEntry(&row);
		}
		if (err != NO_ERROR && err != ERROR_NOT_FOUND && ret == NO_ERROR)
			ret = err; // NOT_FOUND: the family is off on the adapter
	}
	return ret;
}

void NetConfig::end()
{
	for (int v6 = 0; v6 < 2; v6++)
		redirect(false, v6 != 0, nullptr);
	std::vector<std::string> keys;
	for (auto &n : nrpt_)
		keys.push_back(n.first);
	for (auto &k : keys)
		dns_clear(k);
	dns_block(false);
	bypass_del_all(); // anything a failed step left
	if (have_luid_)
		flush(luid_); // our routes and addresses
	routes_.clear();
	addrs_.clear();
	servers_.clear();
	rdp_.clear();
	have_luid_ = false;
}

// ---------------------------------------------------------------------
// The adapter: MTU, addresses, routes

NetOps::IfInfo NetConfig::ifinfo() const
{
	IfInfo i;
	NET_LUID luid = luid_;
	wchar_t alias[NDIS_IF_MAX_STRING_SIZE + 1] = L"";
	NET_IFINDEX index = 0;
	ConvertInterfaceLuidToAlias(&luid, alias, ARRAYSIZE(alias));
	ConvertInterfaceLuidToIndex(&luid, &index);
	MIB_IPINTERFACE_ROW row;
	InitializeIpInterfaceEntry(&row);
	row.Family = AF_INET;
	row.InterfaceLuid = luid;
	if (GetIpInterfaceEntry(&row) == NO_ERROR)
		i.mtu = row.NlMtu;
	i.name = util::narrow(alias);
	i.index = index;
	return i;
}

DWORD NetConfig::set_mtu(ULONG mtu)
{
	DWORD ret = NO_ERROR;
	for (int v6 = 0; v6 < 2; v6++) {
		if (v6 && mtu < 1280)
			continue; // IPv6 needs at least 1280
		MIB_IPINTERFACE_ROW row;
		InitializeIpInterfaceEntry(&row);
		row.Family = v6 ? AF_INET6 : AF_INET;
		row.InterfaceLuid = luid_;
		DWORD err = GetIpInterfaceEntry(&row);
		if (err == NO_ERROR) {
			row.NlMtu = mtu;
			row.SitePrefixLength = 0; // must be 0 for IPv4, ignored otherwise
			err = SetIpInterfaceEntry(&row);
		}
		if (err != NO_ERROR && err != ERROR_NOT_FOUND && ret == NO_ERROR)
			ret = err; // NOT_FOUND: the family is off on the adapter
	}
	return ret;
}

DWORD NetConfig::addr_add(const SOCKADDR_INET &a, int prefix)
{
	MIB_UNICASTIPADDRESS_ROW row;
	InitializeUnicastIpAddressEntry(&row);
	row.InterfaceLuid = luid_;
	row.Address = a;
	row.OnLinkPrefixLength = (UINT8)prefix;
	DWORD err = CreateUnicastIpAddressEntry(&row);
	if (err == NO_ERROR)
		addrs_.push_back({a, prefix});
	return err;
}

DWORD NetConfig::addr_del(const SOCKADDR_INET &a, int prefix)
{
	auto it = std::find_if(addrs_.begin(), addrs_.end(), [&](const Addr &x) {
		return same_addr(x.a, a) && x.prefix == prefix;
	});
	if (it == addrs_.end())
		return ERROR_NOT_FOUND;
	MIB_UNICASTIPADDRESS_ROW row;
	InitializeUnicastIpAddressEntry(&row);
	row.InterfaceLuid = luid_;
	row.Address = a;
	DWORD err = DeleteUnicastIpAddressEntry(&row);
	addrs_.erase(it);
	return err == ERROR_NOT_FOUND ? NO_ERROR : err;
}

DWORD NetConfig::route_add(const SOCKADDR_INET &dst, int prefix, const SOCKADDR_INET *gw)
{
	MIB_IPFORWARD_ROW2 row;
	InitializeIpForwardEntry(&row);
	row.InterfaceLuid = luid_;
	row.DestinationPrefix.Prefix = dst;
	row.DestinationPrefix.PrefixLength = (UINT8)prefix;
	if (gw)
		row.NextHop = *gw;
	else
		row.NextHop.si_family = dst.si_family; // on-link
	row.Protocol = MIB_IPPROTO_NETMGMT;
	row.Metric = 0; // on top of the interface metric
	// a peer in it stays outside the tunnel (the route to a server's own
	// network): else the tunnel would carry itself
	for (auto &s : kept())
		if (covers(dst, prefix, s))
			bypass_add(s);
	DWORD err = CreateIpForwardEntry2(&row);
	// the same route as one of the redirect's halves (a pushed 0.0.0.0/1
	// via its gateway): one route on the system, which both now hold
	if (err == ERROR_OBJECT_ALREADY_EXISTS && redirect_has(row))
		err = NO_ERROR;
	if (err == NO_ERROR)
		routes_.push_back({row});
	return err;
}

// net-set's records.  An add replaces the record of the same key; a
// remove of one not there is done.

DWORD NetConfig::addr(bool add, const SOCKADDR_INET &a, int prefix)
{
	for (auto &x : addrs_)
		if (same_addr(x.a, a)) {
			if (add && x.prefix == prefix)
				return NO_ERROR;
			DWORD err = addr_del(x.a, x.prefix);
			if (err != NO_ERROR)
				return err;
			break;
		}
	return add ? addr_add(a, prefix) : NO_ERROR;
}

DWORD NetConfig::route(bool add, const SOCKADDR_INET &dst, int prefix, const SOCKADDR_INET *gw)
{
	if (has_route(dst, prefix)) {
		DWORD err = route_del(dst, prefix);
		if (err != NO_ERROR)
			return err;
	}
	return add ? route_add(dst, prefix, gw) : NO_ERROR;
}

DWORD NetConfig::bypass(bool add, const SOCKADDR_INET &a)
{
	for (auto it = servers_.begin(); it != servers_.end(); ++it)
		if (same_addr(*it, a)) {
			if (add)
				return NO_ERROR;
			servers_.erase(it);
			if (!has_addr(kept(), a)) // a Remote Desktop peer stays out
				bypass_del(a);
			return NO_ERROR;
		}
	if (!add)
		return NO_ERROR;
	servers_.push_back(a);
	// covered already: out before anything else changes.  No way out (no
	// network) is no failure: settle() tries again, and so does a change
	// of network
	if (covered(a))
		bypass_add(a);
	return NO_ERROR;
}

void NetConfig::settle()
{
	keep_servers_out();
	for (size_t i = bypass_.size(); i-- > 0;) {
		SOCKADDR_INET a = bypass_[i].DestinationPrefix.Prefix;
		bool keep = false;
		for (auto &s : kept())
			keep |= same_addr(s, a) && covered(s);
		if (!keep)
			bypass_del(a);
	}
}

void NetConfig::rdp(const std::vector<::rdp::Peer> &peers)
{
	rdp_ = peers;
	settle(); // out what is now kept, and a gone peer's route away
}

std::vector<SOCKADDR_INET> NetConfig::kept() const
{
	std::vector<SOCKADDR_INET> v = servers_;
	for (auto &p : rdp_) {
		bool through = false; // came in on the tunnel: its replies go back there
		for (auto &a : addrs_)
			through |= same_addr(a.a, p.local);
		if (!through && !has_addr(v, p.remote))
			v.push_back(p.remote);
	}
	return v;
}

// Would a redirect or a route of ours take @a into the tunnel?
bool NetConfig::covered(const SOCKADDR_INET &a) const
{
	if (redirect_[a.si_family == AF_INET6])
		return true;
	for (auto &r : routes_)
		if (covers(r.row.DestinationPrefix.Prefix, r.row.DestinationPrefix.PrefixLength, a))
			return true;
	return false;
}

// A host route outside the tunnel for each bypass address a redirect or a
// route covers, following the way out when the network changes
void NetConfig::keep_servers_out()
{
	for (auto &s : kept())
		if (covered(s))
			bypass_add(s);
}

bool NetConfig::has_route(const SOCKADDR_INET &dst, int prefix) const
{
	for (auto &r : routes_)
		if (r.row.DestinationPrefix.PrefixLength == prefix &&
		    same_addr(r.row.DestinationPrefix.Prefix, dst))
			return true;
	return false;
}

DWORD NetConfig::route_del(const SOCKADDR_INET &dst, int prefix)
{
	DWORD ret = ERROR_NOT_FOUND;
	for (auto it = routes_.begin(); it != routes_.end();) {
		if (it->row.DestinationPrefix.PrefixLength == prefix &&
		    same_addr(it->row.DestinationPrefix.Prefix, dst)) {
			DWORD err = redirect_has(it->row) ? NO_ERROR // the redirect's too
							  : DeleteIpForwardEntry2(&it->row);
			ret = err == ERROR_NOT_FOUND ? NO_ERROR : err;
			it = routes_.erase(it);
		} else {
			++it;
		}
	}
	return ret;
}

// ---------------------------------------------------------------------
// Redirect gateway

bool NetConfig::half_routes(int v6, const SOCKADDR_INET *gw, bool add)
{
	for (int i = 0; i < 2; i++) {
		MIB_IPFORWARD_ROW2 row = half_row(v6, i, gw);
		if (!add) {
			if (!routes_have(row)) // else also a pushed route, which stays
				DeleteIpForwardEntry2(&row);
			continue;
		}
		DWORD err = CreateIpForwardEntry2(&row);
		if (err != NO_ERROR && err != ERROR_OBJECT_ALREADY_EXISTS) {
			log_("uvpn-service: failed: route " + std::string(HALF[v6][i]) + "/1" +
			     (gw ? " via " + addr_str(*gw) : std::string()) + ": " +
			     util::win_error(err));
			if (i)
				half_routes(v6, gw, false);
			SetLastError(err);
			return false;
		}
	}
	return true;
}

// A half of a family's default route on our adapter, via @gw (null:
// on-link)
MIB_IPFORWARD_ROW2 NetConfig::half_row(int v6, int i, const SOCKADDR_INET *gw) const
{
	MIB_IPFORWARD_ROW2 row;
	InitializeIpForwardEntry(&row);
	row.InterfaceLuid = luid_;
	parse_addr(HALF[v6][i], &row.DestinationPrefix.Prefix);
	row.DestinationPrefix.PrefixLength = 1;
	if (gw)
		row.NextHop = *gw;
	else
		row.NextHop.si_family = v6 ? AF_INET6 : AF_INET; // on-link
	row.Protocol = MIB_IPPROTO_NETMGMT;
	row.Metric = 0;
	return row;
}

namespace {
// The same route on our adapter: destination, prefix, next hop
bool same_route(const MIB_IPFORWARD_ROW2 &a, const MIB_IPFORWARD_ROW2 &b)
{
	return a.DestinationPrefix.PrefixLength == b.DestinationPrefix.PrefixLength &&
	       same_addr(a.DestinationPrefix.Prefix, b.DestinationPrefix.Prefix) &&
	       same_addr(a.NextHop, b.NextHop);
}
} // namespace

// Is @row one of the half routes of a redirect in force?
bool NetConfig::redirect_has(const MIB_IPFORWARD_ROW2 &row) const
{
	int v6 = row.DestinationPrefix.Prefix.si_family == AF_INET6;
	if (!redirect_[v6] || row.DestinationPrefix.PrefixLength != 1)
		return false;
	const SOCKADDR_INET *gw = redirect_gw_[v6].si_family ? &redirect_gw_[v6] : nullptr;
	for (int i = 0; i < 2; i++)
		if (same_route(row, half_row(v6, i, gw)))
			return true;
	return false;
}

// Is @row a route of net-set's?
bool NetConfig::routes_have(const MIB_IPFORWARD_ROW2 &row) const
{
	for (auto &r : routes_)
		if (same_route(r.row, row))
			return true;
	return false;
}

DWORD NetConfig::redirect(bool add, bool v6, const SOCKADDR_INET *gw)
{
	const char *fam = v6 ? "6" : "4";
	if (redirect_[v6]) {
		half_routes(v6, redirect_gw_[v6].si_family ? &redirect_gw_[v6] : nullptr, false);
		redirect_[v6] = false;
		if (!add)
			log_(std::string("uvpn-service: IPv") + fam +
			     " traffic no longer goes through the tunnel");
	}
	if (!add)
		return NO_ERROR;
	// the peers first: the half routes would make the tunnel the best
	// route to them
	for (auto &s : kept())
		if ((s.si_family == AF_INET6) == v6)
			bypass_add(s);
	if (!half_routes(v6, gw, true)) {
		DWORD err = GetLastError();
		return err ? err : ERROR_GEN_FAILURE;
	}
	redirect_[v6] = true;
	redirect_gw_[v6] = {};
	if (gw)
		redirect_gw_[v6] = *gw;
	log_(std::string("uvpn-service: IPv") + fam + " traffic goes through the tunnel" +
	     (gw ? ", via " + addr_str(*gw) : std::string()));
	return NO_ERROR;
}

// The best route to @remote that does not use our adapter: the longest
// prefix on a connected interface, then the lowest metric.
bool NetConfig::route_outside(const SOCKADDR_INET &remote, MIB_IPFORWARD_ROW2 *best) const
{
	MIB_IPFORWARD_TABLE2 *t;
	if (GetIpForwardTable2(remote.si_family, &t) != NO_ERROR)
		return false;
	auto iface = [](const NET_LUID &luid, ADDRESS_FAMILY family, wayout::Iface *i) {
		MIB_IPINTERFACE_ROW ifr;
		InitializeIpInterfaceEntry(&ifr);
		ifr.Family = family;
		ifr.InterfaceLuid = luid;
		if (GetIpInterfaceEntry(&ifr) != NO_ERROR)
			return false;
		i->connected = ifr.Connected != FALSE;
		i->metric = ifr.Metric;
		return true;
	};
	bool found = wayout::best(t->Table, t->NumEntries, iface, luid_, bypass_, remote, best);
	FreeMibTable(t);
	return found;
}

// A host route to @remote via the path it has outside the tunnel.  One made
// before is made again if that path has changed since (another network:
// its gateway may be gone, and the tunnel would then carry its own packets).
DWORD NetConfig::bypass_add(const SOCKADDR_INET &remote)
{
	MIB_IPFORWARD_ROW2 best;
	bool have_best = route_outside(remote, &best);
	for (auto it = bypass_.begin(); it != bypass_.end(); ++it) {
		if (!same_addr(it->DestinationPrefix.Prefix, remote))
			continue;
		if (!wayout::stale(*it, have_best ? &best : nullptr))
			return NO_ERROR; // as it should be (or nothing better)
		log_("uvpn-service: the way to " + addr_str(remote) + " has changed (via " +
		     addr_str(it->NextHop) + " before)");
		DeleteIpForwardEntry2(&*it);
		bypass_.erase(it);
		bypass_save();
		break;
	}
	if (!have_best) {
		log_("uvpn-service: no route to " + addr_str(remote) + " outside the tunnel");
		return ERROR_NETWORK_UNREACHABLE;
	}
	if (!wayout::needs_host_route(best, remote))
		return NO_ERROR; // a host route there already: not ours, leave it
	MIB_IPFORWARD_ROW2 row;
	InitializeIpForwardEntry(&row);
	row.InterfaceLuid = best.InterfaceLuid;
	row.DestinationPrefix.Prefix = remote;
	row.DestinationPrefix.PrefixLength = remote.si_family == AF_INET6 ? 128 : 32;
	row.NextHop = best.NextHop;
	row.Protocol = MIB_IPPROTO_NETMGMT;
	row.Metric = 0;
	DWORD err = CreateIpForwardEntry2(&row);
	if (err == ERROR_OBJECT_ALREADY_EXISTS)
		return NO_ERROR; // not ours: leave it alone
	if (err != NO_ERROR) {
		log_("uvpn-service: failed: route to " + addr_str(remote) + ": " +
		     util::win_error(err));
		return err;
	}
	bypass_.push_back(row);
	bypass_save();
	std::string hop = addr_str(row.NextHop);
	log_("uvpn-service: " + addr_str(remote) + " stays outside the tunnel" +
	     (hop.empty() || hop == "0.0.0.0" || hop == "::" ? "" : ", via " + hop));
	return NO_ERROR;
}

void NetConfig::bypass_del(const SOCKADDR_INET &remote)
{
	for (auto it = bypass_.begin(); it != bypass_.end(); ++it)
		if (same_addr(it->DestinationPrefix.Prefix, remote)) {
			DeleteIpForwardEntry2(&*it);
			bypass_.erase(it);
			bypass_save();
			return;
		}
}

void NetConfig::bypass_del_all()
{
	if (bypass_.empty())
		return;
	for (auto &r : bypass_)
		DeleteIpForwardEntry2(&r);
	bypass_.clear();
	bypass_save();
}

// Record the bypass routes, so a crashed run's are removed at the next start.
void NetConfig::bypass_save()
{
	if (bypass_.empty()) {
		RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, setup::REG_KEY, REG_BYPASS);
		return;
	}
	std::wstring multi;
	for (auto &r : bypass_) {
		char luid[32];
		snprintf(luid, sizeof(luid), "%llx", (unsigned long long)r.InterfaceLuid.Value);
		multi += widen(std::string(luid) + " " + addr_str(r.DestinationPrefix.Prefix) +
			       "/" + std::to_string(r.DestinationPrefix.PrefixLength) + " " +
			       addr_str(r.NextHop));
		multi += L'\0';
	}
	multi += L'\0';
	HKEY k;
	if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, setup::REG_KEY, 0, nullptr, 0, KEY_SET_VALUE,
			    nullptr, &k, nullptr) != ERROR_SUCCESS)
		return;
	RegSetValueExW(k, REG_BYPASS, 0, REG_MULTI_SZ, (const BYTE *)multi.data(),
		       (DWORD)(multi.size() * sizeof(wchar_t)));
	RegCloseKey(k);
}

// ---------------------------------------------------------------------
// DNS: one NRPT rule per record, keyed by its domains

DWORD NetConfig::dns(bool add, const std::vector<std::string> &servers,
		     const std::vector<std::string> &domains)
{
	std::string key;
	for (auto &d : domains)
		key += d + " ";
	if (add)
		return dns_set(key, servers, domains);
	dns_clear(key);
	return NO_ERROR;
}

DWORD NetConfig::dns_set(const std::string &key, const std::vector<std::string> &servers,
			 const std::vector<std::string> &domains)
{
	dns_clear(key); // replaced
	std::wstring names; // REG_MULTI_SZ
	if (domains.empty()) {
		names = std::wstring(L".") + L'\0';
	} else {
		for (auto &d : domains) {
			std::string n = d.front() == '.' ? d : "." + d;
			if (n.size() > 1 && n.back() == '.')
				n.pop_back();
			names += widen(n) + L'\0';
		}
	}
	names += L'\0';
	std::wstring dns;
	for (auto &a : servers) {
		if (!dns.empty())
			dns += L';';
		dns += widen(a);
	}

	bool gpo = nrpt_gpo();
	std::wstring rule = std::wstring(gpo ? NRPT_GPO : NRPT_LOCAL) + L"\\" + NRPT_PREFIX +
			   std::to_wstring(GetCurrentProcessId()) + L"-" +
			   std::to_wstring(++nrpt_seq_);
	HKEY k;
	LSTATUS st = RegCreateKeyExW(HKEY_LOCAL_MACHINE, rule.c_str(), 0, nullptr, 0,
				     KEY_SET_VALUE, nullptr, &k, nullptr);
	if (st != ERROR_SUCCESS) {
		log_("uvpn-service: failed: DNS rule: " + util::win_error(st));
		return st;
	}
	DWORD version = 2, options = 8; // 8: generic DNS servers
	RegSetValueExW(k, L"Version", 0, REG_DWORD, (const BYTE *)&version, sizeof(version));
	RegSetValueExW(k, L"ConfigOptions", 0, REG_DWORD, (const BYTE *)&options,
		       sizeof(options));
	RegSetValueExW(k, L"Name", 0, REG_MULTI_SZ, (const BYTE *)names.data(),
		       (DWORD)(names.size() * sizeof(wchar_t)));
	RegSetValueExW(k, L"GenericDNSServers", 0, REG_SZ, (const BYTE *)dns.c_str(),
		       (DWORD)((dns.size() + 1) * sizeof(wchar_t)));
	RegSetValueExW(k, L"IPSECCARestriction", 0, REG_SZ, (const BYTE *)L"", sizeof(wchar_t));
	RegCloseKey(k);
	nrpt_[key] = rule;
	nrpt_apply(gpo);
	std::string doms;
	for (auto &d : domains)
		doms += (doms.empty() ? "" : ",") + d;
	log_("uvpn-service: DNS " + narrow(dns) + " for " +
	     (domains.empty() ? std::string("all names") : doms) +
	     (gpo ? " (in the group policy rules, which are in force here)" : ""));
	return NO_ERROR;
}

bool NetConfig::dns_clear(const std::string &key)
{
	auto it = nrpt_.find(key);
	if (it == nrpt_.end())
		return false;
	RegDeleteTreeW(HKEY_LOCAL_MACHINE, it->second.c_str());
	RegDeleteKeyW(HKEY_LOCAL_MACHINE, it->second.c_str());
	nrpt_apply(it->second.rfind(NRPT_GPO, 0) == 0);
	nrpt_.erase(it);
	return true;
}


// ---------------------------------------------------------------------
// The DNS block

DWORD NetConfig::dns_block(bool add)
{
	if (add == wfp_.is_on())
		return NO_ERROR;
	if (!add) {
		wfp_.off();
		log_("uvpn-service: DNS outside the tunnel no longer blocked");
		return NO_ERROR;
	}
	if (DWORD err = wfp_.on(luid_)) {
		log_("uvpn-service: failed: blocking DNS outside the tunnel: " +
		     util::win_error(err) + " (" + wfp_.timing() + ")");
		return err;
	}
	log_("uvpn-service: DNS outside the tunnel blocked (" + wfp_.timing() + ")");
	return NO_ERROR;
}
