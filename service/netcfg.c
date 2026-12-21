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
#include "wayout.h"
#include "wfp.h"

/* The adapter's MTU for a session, as Linux's ovpn module sets it: 1500
 * less the worst-case overhead (IPv6 40 + TCP 20 + OpenVPN 4 + packet id
 * 4 + tag 16 = 84), so tunnel packets need no IP fragmentation, which NATs
 * and some networks drop.  TCP inside the tunnel derives its MSS from it. */
#define SESSION_MTU 1416

/* NRPT: local rules, and the group policy ones, which replace the local
 * ones whenever the policy key exists */
#define NRPT_LOCAL  L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig"
#define NRPT_GPO    L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\DnsPolicyConfig"
#define NRPT_PREFIX L"uvpn-"
#define RULE_LEN    24 /* "uvpn-" and 16 hex digits */

/* The host routes outside the tunnel, for a crashed run's to be removed */
#define REG_KEY	   L"SOFTWARE\\uvpn"
#define REG_BYPASS L"BypassRoutes"

static void routes_of(struct netcfg *n, const struct uvpn_netset *want);
static void rule_names(const struct uvpn_netset *want, wchar_t names[][RULE_LEN]);
static void keep_out(struct netcfg *n);
static int ensure_addrs(struct netcfg *n, const struct uvpn_netset *want, char *err, size_t len);
static int ensure_routes(struct netcfg *n, char *err, size_t len);
static int ensure_dns(struct netcfg *n, const struct uvpn_netset *want,
		      wchar_t names[][RULE_LEN], char *err, size_t len);
static int ensure_dns_block(struct netcfg *n, bool on, char *err, size_t len);
static void remove_dns_block(struct netcfg *n);
static int remove_extra_dns(struct netcfg *n, wchar_t names[][RULE_LEN], int nnames);
static void remove_extra_routes(struct netcfg *n);
static void remove_extra_addrs(struct netcfg *n, const struct netset_addr *addrs, int naddrs);
static void drop_unneeded_bypass(struct netcfg *n);
static void log_redirects(struct netcfg *n, const bool before[2]);

/* ---------------------------------------------------------------------
 * Applying a net-set
 */

int netcfg_apply(struct netcfg *n, const struct uvpn_netset *want, char *err, size_t errlen)
{
	wchar_t rules[NETSET_MAX_DNS][RULE_LEN];
	bool redirected[2] = {false, false};

	n->nchanges = 0;
	if (!n->active) {
		snprintf(err, errlen, "no session");
		return -1;
	}
	for (int i = 0; i < n->want.nredirect; i++)
		redirected[n->want.redirect[i].fam == AF_INET6] = true;

	/* What to keep in force: the set, and the routes it puts on the
	 * adapter (a redirect is two /1 routes) */
	n->want = *want;
	routes_of(n, want);
	rule_names(want, rules);

	/* 1. The servers outside the tunnel first: the routes below would
	 * take them in */
	keep_out(n);

	/* 2. Add what is missing.  A failure stops here, nothing removed:
	 * too much in the tunnel, never too little, and uvpn sends the set
	 * again */
	if (ensure_addrs(n, want, err, errlen) < 0 || ensure_routes(n, err, errlen) < 0 ||
	    ensure_dns(n, want, rules, err, errlen) < 0 ||
	    ensure_dns_block(n, want->dns_block, err, errlen) < 0)
		return -1;

	/* 3. Remove what is there but not wanted */
	if (!want->dns_block)
		remove_dns_block(n);
	remove_extra_dns(n, rules, want->ndns);
	remove_extra_routes(n);
	remove_extra_addrs(n, want->addr, want->naddr);
	drop_unneeded_bypass(n);

	log_redirects(n, redirected);
	return n->nchanges;
}

void netcfg_set_rdp(struct netcfg *n, const struct netcfg_rdp_peer *peers, int npeers)
{
	n->nrdp = npeers < NETCFG_MAX_RDP ? npeers : NETCFG_MAX_RDP;
	memcpy(n->rdp, peers, n->nrdp * sizeof(*peers));
	netcfg_network_changed(n);
}

void netcfg_network_changed(struct netcfg *n)
{
	if (!n->active)
		return;
	keep_out(n);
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

/* A change: logged, and counted for netcfg_apply() */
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

static SOCKADDR_INET sockaddr_of(const struct netset_ip *ip)
{
	SOCKADDR_INET a;

	memset(&a, 0, sizeof(a));
	a.si_family = (ADDRESS_FAMILY)ip->fam;
	if (ip->fam == AF_INET)
		memcpy(&a.Ipv4.sin_addr, ip->b, 4);
	else if (ip->fam == AF_INET6)
		memcpy(&a.Ipv6.sin6_addr, ip->b, 16);
	return a;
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

static bool same_ip(const struct netset_ip *a, const struct netset_ip *b)
{
	return a->fam == b->fam && !memcmp(a->b, b->b, a->fam == AF_INET ? 4 : 16);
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
	remove_extra_routes(n);
	remove_extra_addrs(n, NULL, 0);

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

static int ensure_addrs(struct netcfg *n, const struct uvpn_netset *want, char *err, size_t len)
{
	char s[NETSET_ADDRLEN];

	for (int i = 0; i < want->naddr; i++) {
		const struct netset_addr *a = &want->addr[i];
		MIB_UNICASTIPADDRESS_ROW row, cur;
		DWORD e;

		InitializeUnicastIpAddressEntry(&row);
		row.InterfaceLuid = n->luid;
		row.Address = sockaddr_of(&a->ip);
		row.OnLinkPrefixLength = (UINT8)a->prefix;
		e = CreateUnicastIpAddressEntry(&row);
		if (e == ERROR_OBJECT_ALREADY_EXISTS) {
			/* there, maybe with another prefix: then it is replaced */
			cur = row;
			if (GetUnicastIpAddressEntry(&cur) == NO_ERROR &&
			    cur.OnLinkPrefixLength == row.OnLinkPrefixLength)
				continue;
			DeleteUnicastIpAddressEntry(&cur);
			e = CreateUnicastIpAddressEntry(&row);
		}
		if (e != NO_ERROR)
			return failed(e, err, len, "address %s/%d", netset_ip_str(&a->ip, s), a->prefix);
		changed(n, "+address %s/%d", netset_ip_str(&a->ip, s), a->prefix);
	}
	return 0;
}

static void remove_extra_addrs(struct netcfg *n, const struct netset_addr *addrs, int naddrs)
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
		for (int k = 0; k < naddrs; k++) {
			SOCKADDR_INET a = sockaddr_of(&addrs[k].ip);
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

static bool same_route(const struct netset_route *a, const struct netset_route *b)
{
	return a->prefix == b->prefix && same_ip(&a->dst, &b->dst) && same_ip(&a->gw, &b->gw);
}

static void add_route(struct netcfg *n, const struct netset_route *r)
{
	for (int i = 0; i < n->nroutes; i++)
		if (same_route(&n->routes[i], r))
			return; /* a pushed 0.0.0.0/1 as a redirect's half: one route */
	if (n->nroutes < NETCFG_MAX_ROUTES)
		n->routes[n->nroutes++] = *r;
}

static void routes_of(struct netcfg *n, const struct uvpn_netset *want)
{
	n->nroutes = 0;
	for (int i = 0; i < want->nroute; i++)
		add_route(n, &want->route[i]);
	/* a redirect: 0.0.0.0/1 + 128.0.0.0/1, or ::/1 + 8000::/1, so the
	 * system's default route stays as it is */
	for (int i = 0; i < want->nredirect; i++)
		for (int half = 0; half < 2; half++) {
			struct netset_route r;

			memset(&r, 0, sizeof(r));
			r.dst.fam = want->redirect[i].fam;
			r.dst.b[0] = half ? 0x80 : 0;
			r.prefix = 1;
			r.gw = want->redirect[i].gw;
			add_route(n, &r);
		}
}

/* @r as a row on our adapter: on-link when it has no gateway */
static MIB_IPFORWARD_ROW2 route_row(const struct netcfg *n, const struct netset_route *r)
{
	MIB_IPFORWARD_ROW2 row;

	InitializeIpForwardEntry(&row);
	row.InterfaceLuid = n->luid;
	row.DestinationPrefix.Prefix = sockaddr_of(&r->dst);
	row.DestinationPrefix.PrefixLength = (UINT8)r->prefix;
	row.NextHop = sockaddr_of(&r->gw);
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

static int ensure_routes(struct netcfg *n, char *err, size_t len)
{
	char text[128];

	for (int i = 0; i < n->nroutes; i++) {
		MIB_IPFORWARD_ROW2 row = route_row(n, &n->routes[i]);
		DWORD e = CreateIpForwardEntry2(&row);

		if (e == ERROR_OBJECT_ALREADY_EXISTS)
			continue;
		route_text(&row, text, sizeof(text));
		if (e != NO_ERROR)
			return failed(e, err, len, "route %s", text);
		changed(n, "+route %s", text);
	}
	return 0;
}

static void remove_extra_routes(struct netcfg *n)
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
		for (int k = 0; k < n->nroutes && !wanted; k++) {
			MIB_IPFORWARD_ROW2 w = route_row(n, &n->routes[k]);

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
 * DNS: an NRPT rule per DNS record, named for what it says, so a rule
 * that is there already is the one wanted
 */

static void rule_names(const struct uvpn_netset *want, wchar_t names[][RULE_LEN])
{
	for (int i = 0; i < want->ndns; i++) {
		const struct netset_dns *d = &want->dns[i];
		unsigned long long h = 14695981039346656037ULL; /* FNV-1a */
		const unsigned char *p;

		for (int k = 0; k < d->nservers; k++)
			for (p = (const unsigned char *)&d->servers[k];
			     p < (const unsigned char *)(&d->servers[k] + 1); p++)
				h = (h ^ *p) * 1099511628211ULL;
		for (int k = 0; k < d->ndomains; k++)
			for (p = (const unsigned char *)d->domains[k];; p++) {
				h = (h ^ *p) * 1099511628211ULL;
				if (!*p)
					break;
			}
		swprintf(names[i], RULE_LEN, NRPT_PREFIX L"%016llx", h);
	}
}

static bool nrpt_gpo(void)
{
	HKEY k;

	if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, NRPT_GPO, 0, KEY_READ, &k) != ERROR_SUCCESS)
		return false;
	RegCloseKey(k);
	return true;
}

/* Make the DNS client read the rules again.  For the group policy ones,
 * as OpenVPN's interactive service does: publish WNF_GPOL_SYSTEM_CHANGES
 * (a policy refresh would apply the real policy instead, dropping ours) */
static void nrpt_reload(bool gpo)
{
	typedef LONG(NTAPI * publish_fn)(INT64, INT64, INT64, ULONG, INT64);
	SC_HANDLE scm, svc;

	if (gpo) {
		HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
		publish_fn publish =
			ntdll ? (publish_fn)(void *)GetProcAddress(ntdll, "RtlPublishWnfStateData")
			      : NULL;
		if (publish)
			publish(0x0D891E2AA3BC0875, 0, 0, 0, 0);
	}
	scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
	if (!scm)
		return;
	svc = OpenServiceW(scm, L"Dnscache", SERVICE_PAUSE_CONTINUE);
	if (svc) {
		SERVICE_STATUS st;
		ControlService(svc, SERVICE_CONTROL_PARAMCHANGE, &st);
		CloseServiceHandle(svc);
	}
	CloseServiceHandle(scm);
}

/* The rule @name under @base for @d: "." for all names, else each domain
 * as ".example.com"; the servers "a;b" */
static DWORD write_rule(const wchar_t *base, const wchar_t *name, const struct netset_dns *d)
{
	wchar_t path[256], names[NETSET_MAX_DNS_DOMAINS * (NETSET_DOMLEN + 2) + 4];
	wchar_t servers[NETSET_MAX_DNS_SERVERS * (NETSET_ADDRLEN + 1) + 1] = L"";
	DWORD version = 2, options = 8; /* 8: generic DNS servers */
	size_t at = 0;
	HKEY k;
	LSTATUS e;

	if (!d->ndomains) {
		names[at++] = L'.';
		names[at++] = L'\0';
	}
	for (int i = 0; i < d->ndomains; i++) {
		const char *s = d->domains[i];
		size_t len = strlen(s);

		while (len > 1 && s[len - 1] == '.')
			len--;
		if (s[0] != '.')
			names[at++] = L'.';
		for (size_t c = 0; c < len; c++)
			names[at++] = (wchar_t)(unsigned char)s[c];
		names[at++] = L'\0';
	}
	names[at++] = L'\0';
	for (int i = 0; i < d->nservers; i++) {
		char s[NETSET_ADDRLEN];
		wchar_t w[NETSET_ADDRLEN];

		netset_ip_str(&d->servers[i], s);
		swprintf(w, NETSET_ADDRLEN, L"%hs", s);
		if (i)
			wcscat(servers, L";");
		wcscat(servers, w);
	}

	swprintf(path, ARRAYSIZE(path), L"%s\\%s", base, name);
	e = RegCreateKeyExW(HKEY_LOCAL_MACHINE, path, 0, NULL, 0, KEY_SET_VALUE, NULL, &k, NULL);
	if (e != ERROR_SUCCESS)
		return e;
	RegSetValueExW(k, L"Version", 0, REG_DWORD, (const BYTE *)&version, sizeof(version));
	RegSetValueExW(k, L"ConfigOptions", 0, REG_DWORD, (const BYTE *)&options, sizeof(options));
	RegSetValueExW(k, L"Name", 0, REG_MULTI_SZ, (const BYTE *)names,
		       (DWORD)(at * sizeof(wchar_t)));
	RegSetValueExW(k, L"GenericDNSServers", 0, REG_SZ, (const BYTE *)servers,
		       (DWORD)((wcslen(servers) + 1) * sizeof(wchar_t)));
	RegSetValueExW(k, L"IPSECCARestriction", 0, REG_SZ, (const BYTE *)L"", sizeof(wchar_t));
	RegCloseKey(k);
	return ERROR_SUCCESS;
}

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

static int ensure_dns(struct netcfg *n, const struct uvpn_netset *want,
		      wchar_t names[][RULE_LEN], char *err, size_t len)
{
	bool gpo = nrpt_gpo(), added = false;
	const wchar_t *base = gpo ? NRPT_GPO : NRPT_LOCAL;
	char text[600];
	int ret = 0;

	for (int i = 0; i < want->ndns; i++) {
		wchar_t path[256];
		HKEY k;
		DWORD e;

		swprintf(path, ARRAYSIZE(path), L"%s\\%s", base, names[i]);
		if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &k) == ERROR_SUCCESS) {
			RegCloseKey(k);
			continue; /* there already */
		}
		dns_text(&want->dns[i], text, sizeof(text));
		e = write_rule(base, names[i], &want->dns[i]);
		if (e != ERROR_SUCCESS) {
			ret = failed(e, err, len, "DNS %s", text);
			break;
		}
		added = true;
		changed(n, "+DNS %s%s", text, gpo ? " (in the group policy rules, in force here)" : "");
	}
	if (added)
		nrpt_reload(gpo);
	return ret;
}

/* Our rules under @base but @names (none: all of ours) */
static int remove_rules(const wchar_t *base, wchar_t names[][RULE_LEN], int nnames)
{
	wchar_t gone[64][RULE_LEN];
	int ngone = 0;
	HKEY k;

	if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, base, 0, KEY_READ | KEY_WRITE, &k) != ERROR_SUCCESS)
		return 0;
	for (DWORD i = 0; ngone < 64; i++) {
		wchar_t name[256];
		DWORD len = ARRAYSIZE(name);
		bool wanted = false;

		if (RegEnumKeyExW(k, i, name, &len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
			break;
		if (wcsncmp(name, NRPT_PREFIX, wcslen(NRPT_PREFIX)) || len >= RULE_LEN)
			continue;
		for (int w = 0; w < nnames; w++)
			wanted |= !wcscmp(name, names[w]);
		if (!wanted)
			wcscpy(gone[ngone++], name);
	}
	for (int i = 0; i < ngone; i++)
		RegDeleteTreeW(k, gone[i]);
	RegCloseKey(k);
	return ngone;
}

/* Our rules but the wanted ones in the base in force: the number removed */
static int remove_extra_dns(struct netcfg *n, wchar_t names[][RULE_LEN], int nnames)
{
	bool gpo = nrpt_gpo();
	int local = remove_rules(NRPT_LOCAL, names, gpo ? 0 : nnames);
	int policy = remove_rules(NRPT_GPO, names, gpo ? nnames : 0);

	for (int i = 0; i < local + policy; i++)
		changed(n, "-DNS rule");
	if (local + policy)
		nrpt_reload(policy > 0);
	return local + policy;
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

/* The addresses kept outside: the servers, and the Remote Desktop peers
 * but one that came in on an address of the tunnel's (its replies go
 * back there) */
static int kept(const struct netcfg *n, SOCKADDR_INET out[NETCFG_MAX_KEPT])
{
	int k = 0;

	for (int i = 0; i < n->want.nbypass; i++)
		out[k++] = sockaddr_of(&n->want.bypass[i]);
	for (int i = 0; i < n->nrdp; i++) {
		bool through = false;

		for (int a = 0; a < n->want.naddr; a++) {
			SOCKADDR_INET ours = sockaddr_of(&n->want.addr[a].ip);
			through |= wayout_same_addr(&ours, &n->rdp[i].local);
		}
		if (!through)
			out[k++] = n->rdp[i].remote;
	}
	return k;
}

/* Would a route of ours take @a into the tunnel? */
static bool covered(const struct netcfg *n, const SOCKADDR_INET *a)
{
	for (int i = 0; i < n->nroutes; i++) {
		SOCKADDR_INET dst = sockaddr_of(&n->routes[i].dst);
		if (wayout_covers(&dst, n->routes[i].prefix, a))
			return true;
	}
	return false;
}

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
	if (!wayout_needs_host_route(&way, remote) || n->nbypass == NETCFG_MAX_KEPT)
		return; /* a host route there already: not ours, leave it */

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
	SOCKADDR_INET k[NETCFG_MAX_KEPT];
	int nk = kept(n, k);

	for (int i = 0; i < nk; i++)
		if (covered(n, &k[i]))
			bypass_add(n, &k[i]);
}

static void drop_unneeded_bypass(struct netcfg *n)
{
	SOCKADDR_INET k[NETCFG_MAX_KEPT];
	int nk = kept(n, k);

	for (int i = n->nbypass - 1; i >= 0; i--) {
		const SOCKADDR_INET *a = &n->bypass[i].DestinationPrefix.Prefix;
		bool needed = false;

		for (int j = 0; j < nk; j++)
			needed |= wayout_same_addr(&k[j], a) && covered(n, a);
		if (!needed)
			bypass_del(n, i);
	}
}

/* ---------------------------------------------------------------------
 * The end of a session, and of a crashed run
 */

void netcfg_end(struct netcfg *n)
{
	while (n->nbypass)
		bypass_del(n, n->nbypass - 1);
	remove_dns_block(n);
	remove_extra_dns(n, NULL, 0);
	n->nroutes = 0;
	if (n->active) {
		remove_extra_routes(n);
		remove_extra_addrs(n, NULL, 0);
	}
	netset_init(&n->want);
	n->nrdp = 0;
	n->active = false;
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
	n->active = guid_luid(guid, &n->luid);
	netcfg_end(n);
	bypass_save(n); /* none: the record goes (0.2.0's, as text, too) */
}
