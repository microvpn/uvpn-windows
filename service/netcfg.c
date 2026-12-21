/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the network settings of a uvpn session (netcfg.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <objbase.h>

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include "netcfg.h"
#include "nrpt.h"
#include "plan.h"
#include "wayout.h"
#include "wfp.h"

/* The adapter's MTU for a session, as Linux's ovpn module sets it: 1500
 * less the worst-case overhead (IPv6 40 + TCP 20 + OpenVPN 4 + packet id
 * 4 + tag 16 = 84), so tunnel packets need no IP fragmentation, which NATs
 * and some networks drop.  TCP inside the tunnel derives its MSS from it. */
#define SESSION_MTU 1416

/* The host routes outside the tunnel, for a crashed run's to be removed */
#define REG_KEY	   L"SOFTWARE\\uvpn"
#define REG_BYPASS L"BypassRoutes"

static void say(struct netcfg *n, const char *fmt, ...);
static void keep_out(struct netcfg *n);
static int ensure_addrs(struct netcfg *n, const struct netset_addr *addrs, int naddrs, char *err,
			size_t len);
static int ensure_routes(struct netcfg *n, const struct netset_route *routes, int nroutes,
			 char *err, size_t len);
static int ensure_dns(struct netcfg *n, bool gpo, const struct netset_dns *dns, int ndns,
		      char *err, size_t len);
static int ensure_dns_block(struct netcfg *n, bool on, char *err, size_t len);
static void remove_dns_block(struct netcfg *n);
static void remove_extra_dns(struct netcfg *n, bool gpo, const struct netset_dns *keep,
			     int nkeep);
static void remove_extra_routes(struct netcfg *n, const struct netset_route *keep, int nkeep);
static void remove_extra_addrs(struct netcfg *n, const struct netset_addr *keep, int nkeep);
static void drop_unneeded_bypass(struct netcfg *n);
static void log_redirects(struct netcfg *n, const bool before[2]);

/* ---------------------------------------------------------------------
 * Applying a net-set
 */

int netcfg_apply(struct netcfg *n, const struct uvpn_netset *want, char *err, size_t errlen)
{
	bool redirected[2] = {false, false};
	bool gpo = nrpt_gpo(); /* asked once, so the DNS steps agree */

	n->nchanges = 0;
	if (!n->active) {
		snprintf(err, errlen, "no session");
		return -1;
	}
	for (int i = 0; i < n->want.nredirect; i++)
		redirected[n->want.redirect[i].fam == AF_INET6] = true;

	/* What to keep in force: the set, and the routes it puts on the
	 * adapter (a redirect is two /1 routes).  Until the adds are
	 * through, the last set is in force in part. */
	n->want = *want;
	n->nroutes = plan_routes(want, n->routes);
	n->partial = true;

	/* 1. The servers outside the tunnel first: the routes below would
	 * take them in */
	keep_out(n);

	/* 2. Add what is missing.  A failure stops here, nothing removed:
	 * too much in the tunnel, never too little, and uvpn sends the set
	 * again */
	if (ensure_addrs(n, want->addr, want->naddr, err, errlen) < 0 ||
	    ensure_routes(n, n->routes, n->nroutes, err, errlen) < 0 ||
	    ensure_dns(n, gpo, want->dns, want->ndns, err, errlen) < 0 ||
	    ensure_dns_block(n, want->dns_block, err, errlen) < 0)
		return -1;
	n->partial = false;

	/* 3. Remove what is there but not wanted */
	if (!want->dns_block)
		remove_dns_block(n);
	remove_extra_dns(n, gpo, want->dns, want->ndns);
	remove_extra_routes(n, n->routes, n->nroutes);
	remove_extra_addrs(n, want->addr, want->naddr);
	drop_unneeded_bypass(n);

	/* 4. An address removed takes the route Windows made for its subnet,
	 * which a route of the set may be: it goes in again */
	if (ensure_routes(n, n->routes, n->nroutes, err, errlen) < 0)
		return -1;

	log_redirects(n, redirected);
	return n->nchanges;
}

void netcfg_set_rdp(struct netcfg *n, const struct plan_rdp_peer *peers, int npeers)
{
	n->nrdp = npeers < PLAN_MAX_RDP ? npeers : PLAN_MAX_RDP;
	memcpy(n->rdp, peers, n->nrdp * sizeof(*peers));
	netcfg_network_changed(n);
}

void netcfg_network_changed(struct netcfg *n)
{
	char err[512];
	bool gpo;

	if (!n->active)
		return;
	gpo = nrpt_gpo();
	keep_out(n);
	/* the DNS rules too: a policy refresh drops ours from the group
	 * policy key, and the key come or gone puts the other one in force */
	if (ensure_dns(n, gpo, n->want.dns, n->want.ndns, err, sizeof(err)) < 0)
		say(n, "failed: %s", err);
	/* after a set that failed part way, what the last one needs may
	 * still be in use: it stays until uvpn sends the set again */
	if (n->partial)
		return;
	remove_extra_dns(n, gpo, n->want.dns, n->want.ndns);
	drop_unneeded_bypass(n);
}

/* ---------------------------------------------------------------------
 * Small things
 */

static void say(struct netcfg *n, const char *fmt, ...)
{
	char line[512] = "uvpn-service: ";
	size_t used = strlen(line);
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(line + used, sizeof(line) - used, fmt, ap);
	va_end(ap);
	n->log(n->log_ctx, line);
}

static const char *win_error(DWORD e, char *buf, size_t len)
{
	char msg[256] = "";
	DWORD k = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL,
				 e, 0, msg, sizeof(msg), NULL);

	while (k && strchr("\r\n .", msg[k - 1]))
		msg[--k] = '\0';
	snprintf(buf, len, "%s (%lu)", msg, (unsigned long)e);
	return buf;
}

/* A change: logged, and counted for netcfg_apply().  The host routes
 * outside the tunnel are said, not counted: they follow the network. */
#define changed(n, ...) ((n)->nchanges++, say((n), __VA_ARGS__))

/* What failed, in @err: -1 */
static int failed(DWORD e, char *err, size_t len, const char *fmt, ...)
{
	char what[160], why[300];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(what, sizeof(what), fmt, ap);
	va_end(ap);
	snprintf(err, len, "%s: %s", what, win_error(e, why, sizeof(why)));
	return -1;
}

static const char *str(const SOCKADDR_INET *a, char buf[INET6_ADDRSTRLEN])
{
	buf[0] = '\0';
	if (a->si_family == AF_INET)
		InetNtopA(AF_INET, &a->Ipv4.sin_addr, buf, INET6_ADDRSTRLEN);
	else if (a->si_family == AF_INET6)
		InetNtopA(AF_INET6, &a->Ipv6.sin6_addr, buf, INET6_ADDRSTRLEN);
	return buf;
}

static bool is_unspecified(const SOCKADDR_INET *a)
{
	static const BYTE zero[16];

	if (a->si_family == AF_INET)
		return a->Ipv4.sin_addr.s_addr == 0;
	return a->si_family != AF_INET6 || !memcmp(&a->Ipv6.sin6_addr, zero, 16);
}

/* ---------------------------------------------------------------------
 * The session's adapter
 */

void netcfg_init(struct netcfg *n, netcfg_log_fn log, void *log_ctx)
{
	memset(n, 0, sizeof(*n));
	n->log = log;
	n->log_ctx = log_ctx;
}

static bool guid_luid(const wchar_t *guid, NET_LUID *luid)
{
	GUID g;

	return guid && *guid && CLSIDFromString(guid, &g) == NOERROR &&
	       ConvertInterfaceGuidToLuid(&g, luid) == NO_ERROR;
}

/* SESSION_MTU and no duplicate address detection, for both families:
 * NOT_FOUND is a family that is off on the adapter */
static DWORD set_iface(const NET_LUID *luid)
{
	DWORD ret = NO_ERROR;

	for (int v6 = 0; v6 < 2; v6++) {
		MIB_IPINTERFACE_ROW row;
		DWORD err;

		InitializeIpInterfaceEntry(&row);
		row.Family = v6 ? AF_INET6 : AF_INET;
		row.InterfaceLuid = *luid;
		err = GetIpInterfaceEntry(&row);
		if (err == NO_ERROR) {
			row.NlMtu = SESSION_MTU; /* above IPv6's 1280 */
			row.DadTransmits = 0;
			row.SitePrefixLength = 0; /* must be 0 for IPv4, ignored otherwise */
			err = SetIpInterfaceEntry(&row);
		}
		if (err != NO_ERROR && err != ERROR_NOT_FOUND && ret == NO_ERROR)
			ret = err;
	}
	return ret;
}

/* Our addresses and routes on the adapter, all of them */
static void clear_adapter(struct netcfg *n)
{
	remove_extra_routes(n, NULL, 0);
	remove_extra_addrs(n, NULL, 0);
}

bool netcfg_begin(struct netcfg *n, const wchar_t *guid)
{
	GUID g;
	DWORD err;
	char why[300];

	netcfg_end(n);
	if (!guid_luid(guid, &n->luid))
		return false;
	n->active = true;

	/* only one session at a time holds the adapter: anything on it is
	 * stale (a crashed run, or another VPN client that used it) */
	clear_adapter(n);

	/* earlier uvpn builds set the servers on the adapter; NRPT does it now */
	CLSIDFromString(guid, &g);
	for (int v6 = 0; v6 < 2; v6++) {
		DNS_INTERFACE_SETTINGS s = {DNS_INTERFACE_SETTINGS_VERSION1};

		s.Flags = DNS_SETTING_NAMESERVER | (v6 ? DNS_SETTING_IPV6 : 0);
		s.NameServer = (PWSTR)L"";
		SetInterfaceDnsSettings(g, &s);
	}

	/* No duplicate address detection: the tunnel is point to point, so
	 * no other host can hold our address, and while Windows probes (three
	 * seconds for IPv4, one for IPv6) the address is tentative and
	 * carries nothing: connected, but passing no traffic */
	err = set_iface(&n->luid);
	if (err != NO_ERROR)
		say(n, "failed: adapter MTU %d, no duplicate address detection: %s", SESSION_MTU,
		    win_error(err, why, sizeof(why)));
	return true;
}

void netcfg_ifinfo(const struct netcfg *n, char *name, size_t name_len, unsigned long *index,
		   unsigned long *mtu)
{
	wchar_t alias[NDIS_IF_MAX_STRING_SIZE + 1] = L"";
	NET_IFINDEX i = 0;
	MIB_IPINTERFACE_ROW row;

	ConvertInterfaceLuidToAlias(&n->luid, alias, ARRAYSIZE(alias));
	ConvertInterfaceLuidToIndex(&n->luid, &i);
	if (!WideCharToMultiByte(CP_UTF8, 0, alias, -1, name, (int)name_len, NULL, NULL))
		name[0] = '\0';
	*index = i;
	*mtu = 1500;
	InitializeIpInterfaceEntry(&row);
	row.Family = AF_INET;
	row.InterfaceLuid = n->luid;
	if (GetIpInterfaceEntry(&row) == NO_ERROR)
		*mtu = row.NlMtu;
}

/* ---------------------------------------------------------------------
 * Addresses on the adapter
 */

static int ensure_addrs(struct netcfg *n, const struct netset_addr *addrs, int naddrs, char *err,
			size_t len)
{
	char s[NETSET_ADDRLEN];

	for (int i = 0; i < naddrs; i++) {
		const struct netset_addr *a = &addrs[i];
		MIB_UNICASTIPADDRESS_ROW row, cur;
		DWORD e;

		InitializeUnicastIpAddressEntry(&row);
		row.InterfaceLuid = n->luid;
		row.Address = plan_sockaddr(&a->ip);
		row.OnLinkPrefixLength = (UINT8)a->prefix;
		e = CreateUnicastIpAddressEntry(&row);
		if (e == ERROR_OBJECT_ALREADY_EXISTS) {
			/* there, maybe with another prefix: then that changes */
			cur = row;
			if (GetUnicastIpAddressEntry(&cur) == NO_ERROR &&
			    cur.OnLinkPrefixLength == row.OnLinkPrefixLength)
				continue;
			cur.OnLinkPrefixLength = row.OnLinkPrefixLength;
			e = SetUnicastIpAddressEntry(&cur);
		}
		if (e != NO_ERROR)
			return failed(e, err, len, "address %s/%d", netset_ip_str(&a->ip, s), a->prefix);
		changed(n, "+address %s/%d", netset_ip_str(&a->ip, s), a->prefix);
	}
	return 0;
}

static void remove_extra_addrs(struct netcfg *n, const struct netset_addr *keep, int nkeep)
{
	MIB_UNICASTIPADDRESS_TABLE *t;
	char s[INET6_ADDRSTRLEN];

	if (GetUnicastIpAddressTable(AF_UNSPEC, &t) != NO_ERROR)
		return;
	for (ULONG i = 0; i < t->NumEntries; i++) {
		MIB_UNICASTIPADDRESS_ROW *r = &t->Table[i];
		bool wanted = false;

		if (r->InterfaceLuid.Value != n->luid.Value ||
		    r->PrefixOrigin != IpPrefixOriginManual)
			continue;
		for (int k = 0; k < nkeep; k++) {
			SOCKADDR_INET a = plan_sockaddr(&keep[k].ip);
			wanted |= wayout_same_addr(&a, &r->Address);
		}
		if (!wanted && DeleteUnicastIpAddressEntry(r) == NO_ERROR)
			changed(n, "-address %s", str(&r->Address, s));
	}
	FreeMibTable(t);
}

/* ---------------------------------------------------------------------
 * Routes on the adapter
 */

/* @r as a row on our adapter: on-link when it has no gateway */
static MIB_IPFORWARD_ROW2 route_row(const struct netcfg *n, const struct netset_route *r)
{
	MIB_IPFORWARD_ROW2 row;

	InitializeIpForwardEntry(&row);
	row.InterfaceLuid = n->luid;
	row.DestinationPrefix.Prefix = plan_sockaddr(&r->dst);
	row.DestinationPrefix.PrefixLength = (UINT8)r->prefix;
	row.NextHop = plan_sockaddr(&r->gw);
	row.NextHop.si_family = (ADDRESS_FAMILY)r->dst.fam;
	row.Protocol = MIB_IPPROTO_NETMGMT;
	row.Metric = 0; /* on top of the interface metric */
	return row;
}

static void route_text(const MIB_IPFORWARD_ROW2 *row, char *buf, size_t len)
{
	char d[INET6_ADDRSTRLEN], g[INET6_ADDRSTRLEN];

	snprintf(buf, len, "%s/%d%s%s", str(&row->DestinationPrefix.Prefix, d),
		 row->DestinationPrefix.PrefixLength, is_unspecified(&row->NextHop) ? "" : " via ",
		 is_unspecified(&row->NextHop) ? "" : str(&row->NextHop, g));
}

static int ensure_routes(struct netcfg *n, const struct netset_route *routes, int nroutes,
			 char *err, size_t len)
{
	char text[128];

	for (int i = 0; i < nroutes; i++) {
		MIB_IPFORWARD_ROW2 row = route_row(n, &routes[i]);
		DWORD e = CreateIpForwardEntry2(&row);

		if (e == ERROR_OBJECT_ALREADY_EXISTS)
			continue; /* ours, or Windows' for an address's subnet */
		route_text(&row, text, sizeof(text));
		if (e != NO_ERROR)
			return failed(e, err, len, "route %s", text);
		changed(n, "+route %s", text);
	}
	return 0;
}

static void remove_extra_routes(struct netcfg *n, const struct netset_route *keep, int nkeep)
{
	MIB_IPFORWARD_TABLE2 *t;
	char text[128];

	if (GetIpForwardTable2(AF_UNSPEC, &t) != NO_ERROR)
		return;
	for (ULONG i = 0; i < t->NumEntries; i++) {
		MIB_IPFORWARD_ROW2 *r = &t->Table[i];
		bool wanted = false;

		/* ours: not the routes Windows makes for an address */
		if (r->InterfaceLuid.Value != n->luid.Value || r->Protocol != MIB_IPPROTO_NETMGMT)
			continue;
		for (int k = 0; k < nkeep && !wanted; k++) {
			MIB_IPFORWARD_ROW2 w = route_row(n, &keep[k]);

			wanted = w.DestinationPrefix.PrefixLength == r->DestinationPrefix.PrefixLength &&
				 wayout_same_addr(&w.DestinationPrefix.Prefix,
						  &r->DestinationPrefix.Prefix) &&
				 wayout_same_addr(&w.NextHop, &r->NextHop);
		}
		if (wanted)
			continue;
		route_text(r, text, sizeof(text));
		if (DeleteIpForwardEntry2(r) == NO_ERROR)
			changed(n, "-route %s", text);
	}
	FreeMibTable(t);
}

static void log_redirects(struct netcfg *n, const bool before[2])
{
	bool now[2] = {false, false};

	for (int i = 0; i < n->want.nredirect; i++)
		now[n->want.redirect[i].fam == AF_INET6] = true;
	for (int v6 = 0; v6 < 2; v6++)
		if (now[v6] != before[v6])
			say(n, "IPv%d traffic %s through the tunnel", v6 ? 6 : 4,
			    now[v6] ? "goes" : "no longer goes");
}

/* ---------------------------------------------------------------------
 * DNS: an NRPT rule per DNS record (nrpt.h)
 */

static void dns_text(const struct netset_dns *d, char *buf, size_t len)
{
	size_t at = 0;
	char s[NETSET_ADDRLEN];

	buf[0] = '\0';
	for (int i = 0; i < d->nservers && at < len; i++)
		at += snprintf(buf + at, len - at, "%s%s", i ? "," : "",
			       netset_ip_str(&d->servers[i], s));
	if (at < len)
		at += snprintf(buf + at, len - at, " for %s", d->ndomains ? "" : "all names");
	for (int i = 0; i < d->ndomains && at < len; i++)
		at += snprintf(buf + at, len - at, "%s%s", i ? "," : "", d->domains[i]);
}

static int ensure_dns(struct netcfg *n, bool gpo, const struct netset_dns *dns, int ndns,
		      char *err, size_t len)
{
	char text[600], name[NRPT_NAME_LEN];
	bool any = false;
	int ret = 0;

	for (int i = 0; i < ndns; i++) {
		bool added;
		DWORD e = nrpt_add(gpo, &dns[i], &added);

		dns_text(&dns[i], text, sizeof(text));
		if (e != NO_ERROR) {
			ret = failed(e, err, len, "DNS %s", text);
			break;
		}
		nrpt_name(&dns[i], name);
		if (added)
			changed(n, "+DNS rule %s: %s%s", name, text,
				gpo ? " (in the group policy rules, in force here)" : "");
		any |= added;
	}
	if (any)
		nrpt_reload(gpo);
	return ret;
}

static void remove_extra_dns(struct netcfg *n, bool gpo, const struct netset_dns *keep,
			     int nkeep)
{
	char gone[64][NRPT_NAME_LEN];
	int ngone = nrpt_remove_others(gpo, keep, nkeep, gone, 64);

	for (int i = 0; i < ngone; i++)
		changed(n, "-DNS rule %s", gone[i]);
	if (ngone)
		nrpt_reload(gpo);
}

/* ---------------------------------------------------------------------
 * The DNS block (wfp.h)
 */

static int ensure_dns_block(struct netcfg *n, bool on, char *err, size_t len)
{
	char timing[200];
	DWORD e;

	if (!on || n->dns_block)
		return 0;
	e = dns_block_on(&n->dns_block, n->luid, timing, sizeof(timing));
	if (e != NO_ERROR)
		return failed(e, err, len, "DNS block (%s)", timing);
	changed(n, "+DNS block, outside the tunnel (%s)", timing);
	return 0;
}

static void remove_dns_block(struct netcfg *n)
{
	if (!n->dns_block)
		return;
	dns_block_off(&n->dns_block);
	changed(n, "-DNS block");
}

/* ---------------------------------------------------------------------
 * The servers outside the tunnel: a host route for each address kept
 * outside that a route of ours covers, through the way it has outside, so
 * the tunnel does not carry itself.  It follows that way when the network
 * changes.
 */

/* The host routes, as rows, for a crashed run's to be removed */
static void bypass_save(const struct netcfg *n)
{
	if (!n->nbypass)
		RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, REG_KEY, REG_BYPASS);
	else
		RegSetKeyValueW(HKEY_LOCAL_MACHINE, REG_KEY, REG_BYPASS, REG_BINARY, n->bypass,
				n->nbypass * sizeof(n->bypass[0]));
}

static void bypass_del(struct netcfg *n, int i)
{
	DeleteIpForwardEntry2(&n->bypass[i]);
	n->bypass[i] = n->bypass[--n->nbypass];
	bypass_save(n);
}

/* The best way to @remote that does not use our adapter (wayout.h) */
static bool way_out(const struct netcfg *n, const SOCKADDR_INET *remote, MIB_IPFORWARD_ROW2 *way)
{
	MIB_IPFORWARD_TABLE2 *routes;
	MIB_IPINTERFACE_TABLE *ifaces;
	bool found = false;

	if (GetIpForwardTable2(remote->si_family, &routes) != NO_ERROR)
		return false;
	if (GetIpInterfaceTable(remote->si_family, &ifaces) == NO_ERROR) {
		found = wayout_best(routes->Table, routes->NumEntries, ifaces->Table,
				    ifaces->NumEntries, n->luid, n->bypass, n->nbypass, remote, way);
		FreeMibTable(ifaces);
	}
	FreeMibTable(routes);
	return found;
}

/* A host route to @remote through the way it has outside.  One made
 * before is made again if that way has changed (another network: its
 * gateway may be gone).  No way out (no network) is no failure: a change
 * of network tries again. */
static void bypass_add(struct netcfg *n, const SOCKADDR_INET *remote)
{
	MIB_IPFORWARD_ROW2 way, row;
	bool have_way = way_out(n, remote, &way);
	char a[INET6_ADDRSTRLEN], h[INET6_ADDRSTRLEN], why[300];
	DWORD e;

	for (int i = 0; i < n->nbypass; i++) {
		if (!wayout_same_addr(&n->bypass[i].DestinationPrefix.Prefix, remote))
			continue;
		if (!wayout_stale(&n->bypass[i], have_way ? &way : NULL))
			return; /* as it should be (or nothing better) */
		say(n, "the way to %s has changed (via %s before)", str(remote, a),
		    str(&n->bypass[i].NextHop, h));
		bypass_del(n, i);
		break;
	}
	if (!have_way) {
		say(n, "no route to %s outside the tunnel", str(remote, a));
		return;
	}
	if (!wayout_needs_host_route(&way, remote))
		return; /* a host route there already: not ours, leave it */
	if (n->nbypass == NETCFG_MAX_BYPASS) {
		say(n, "failed: no room to keep %s outside the tunnel", str(remote, a));
		return;
	}

	InitializeIpForwardEntry(&row);
	row.InterfaceLuid = way.InterfaceLuid;
	row.DestinationPrefix.Prefix = *remote;
	row.DestinationPrefix.PrefixLength = remote->si_family == AF_INET6 ? 128 : 32;
	row.NextHop = way.NextHop;
	row.Protocol = MIB_IPPROTO_NETMGMT;
	row.Metric = 0;
	e = CreateIpForwardEntry2(&row);
	if (e == ERROR_OBJECT_ALREADY_EXISTS)
		return; /* not ours: leave it alone */
	if (e != NO_ERROR) {
		say(n, "failed: route to %s: %s", str(remote, a), win_error(e, why, sizeof(why)));
		return;
	}
	n->bypass[n->nbypass++] = row;
	bypass_save(n);
	say(n, "%s stays outside the tunnel%s%s", str(remote, a),
	    is_unspecified(&row.NextHop) ? "" : ", via ",
	    is_unspecified(&row.NextHop) ? "" : str(&row.NextHop, h));
}

static void keep_out(struct netcfg *n)
{
	SOCKADDR_INET k[PLAN_MAX_KEPT];
	int nk = plan_kept(&n->want, n->rdp, n->nrdp, k);

	for (int i = 0; i < nk; i++)
		if (plan_covered(n->routes, n->nroutes, &k[i]))
			bypass_add(n, &k[i]);
}

static void drop_unneeded_bypass(struct netcfg *n)
{
	SOCKADDR_INET k[PLAN_MAX_KEPT];
	int nk = plan_kept(&n->want, n->rdp, n->nrdp, k);

	for (int i = n->nbypass - 1; i >= 0; i--) {
		const SOCKADDR_INET *a = &n->bypass[i].DestinationPrefix.Prefix;
		bool needed = false;

		for (int j = 0; j < nk; j++)
			needed |= wayout_same_addr(&k[j], a) &&
				  plan_covered(n->routes, n->nroutes, a);
		if (!needed)
			bypass_del(n, i);
	}
}

/* ---------------------------------------------------------------------
 * The end of a session, and of a crashed run
 */

static void remove_bypasses(struct netcfg *n)
{
	while (n->nbypass)
		bypass_del(n, n->nbypass - 1);
}

void netcfg_end(struct netcfg *n)
{
	remove_bypasses(n);
	remove_dns_block(n);
	remove_extra_dns(n, nrpt_gpo(), NULL, 0);
	if (n->active)
		clear_adapter(n);
	netset_init(&n->want);
	n->nroutes = 0;
	n->nrdp = 0;
	n->active = false;
	n->partial = false;
}

/* The host routes a crashed run recorded */
static void load_bypass(struct netcfg *n)
{
	DWORD len = sizeof(n->bypass);
	char a[INET6_ADDRSTRLEN];

	if (RegGetValueW(HKEY_LOCAL_MACHINE, REG_KEY, REG_BYPASS, RRF_RT_REG_BINARY, NULL,
			 n->bypass, &len) != ERROR_SUCCESS)
		return;
	n->nbypass = len / sizeof(n->bypass[0]);
	for (int i = 0; i < n->nbypass; i++)
		say(n, "removing the route to %s left by an earlier run",
		    str(&n->bypass[i].DestinationPrefix.Prefix, a));
}

/* What a crashed run left: its host routes (recorded), its NRPT rules,
 * the adapter's addresses and routes */
void netcfg_wipe_stale(struct netcfg *n, const wchar_t *guid)
{
	load_bypass(n);
	remove_bypasses(n);
	bypass_save(n); /* none: the record goes (0.2.0's, as text, too) */
	remove_extra_dns(n, nrpt_gpo(), NULL, 0);
	if (guid_luid(guid, &n->luid))
		clear_adapter(n);
}
