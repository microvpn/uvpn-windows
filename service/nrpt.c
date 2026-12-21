/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: DNS rules in the Name Resolution Policy Table (nrpt.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <windows.h>

#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include "nrpt.h"

#define LOCAL	 L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig"
#define GPO	 L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\DnsPolicyConfig"
#define PREFIX	 L"uvpn-"
#define NAME_LEN NRPT_NAME_LEN

bool nrpt_gpo(void)
{
	HKEY k;

	if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, GPO, 0, KEY_READ, &k) != ERROR_SUCCESS)
		return false;
	RegCloseKey(k);
	return true;
}

/* The rule's name: a hash (FNV-1a) of the record's servers and domains */
static void rule_name_w(const struct netset_dns *d, wchar_t name[NAME_LEN])
{
	unsigned long long h = 14695981039346656037ULL;
	const unsigned char *p;

	for (int i = 0; i < d->nservers; i++)
		for (p = (const unsigned char *)&d->servers[i];
		     p < (const unsigned char *)(&d->servers[i] + 1); p++)
			h = (h ^ *p) * 1099511628211ULL;
	for (int i = 0; i < d->ndomains; i++)
		for (p = (const unsigned char *)d->domains[i];; p++) {
			h = (h ^ *p) * 1099511628211ULL;
			if (!*p)
				break;
		}
	swprintf(name, NAME_LEN, PREFIX L"%016llx", h);
}

void nrpt_name(const struct netset_dns *d, char name[NRPT_NAME_LEN])
{
	wchar_t w[NAME_LEN];

	rule_name_w(d, w);
	snprintf(name, NRPT_NAME_LEN, "%ls", w);
}

/* The values of a rule for @d: "." for all names, else each domain as
 * ".example.com"; the servers "a;b" */
static LSTATUS write_values(HKEY k, const struct netset_dns *d)
{
	wchar_t names[NETSET_MAX_DNS_DOMAINS * (NETSET_DOMLEN + 2) + 4];
	wchar_t servers[NETSET_MAX_DNS_SERVERS * (NETSET_ADDRLEN + 1) + 1] = L"";
	DWORD version = 2, options = 8; /* 8: generic DNS servers */
	size_t at = 0;
	LSTATUS e;

	if (!d->ndomains) {
		names[at++] = L'.';
		names[at++] = L'\0';
	}
	for (int i = 0; i < d->ndomains; i++) {
		names[at++] = L'.'; /* netset_check(): no dot at either end */
		for (const char *c = d->domains[i]; *c; c++)
			names[at++] = (wchar_t)(unsigned char)*c;
		names[at++] = L'\0';
	}
	names[at++] = L'\0';
	for (int i = 0; i < d->nservers; i++) {
		char s[NETSET_ADDRLEN];
		wchar_t w[NETSET_ADDRLEN];

		swprintf(w, NETSET_ADDRLEN, L"%hs", netset_ip_str(&d->servers[i], s));
		if (i)
			wcscat(servers, L";");
		wcscat(servers, w);
	}

	e = RegSetValueExW(k, L"Version", 0, REG_DWORD, (const BYTE *)&version, sizeof(version));
	if (e == ERROR_SUCCESS)
		e = RegSetValueExW(k, L"ConfigOptions", 0, REG_DWORD, (const BYTE *)&options,
				   sizeof(options));
	if (e == ERROR_SUCCESS)
		e = RegSetValueExW(k, L"Name", 0, REG_MULTI_SZ, (const BYTE *)names,
				   (DWORD)(at * sizeof(wchar_t)));
	if (e == ERROR_SUCCESS)
		e = RegSetValueExW(k, L"GenericDNSServers", 0, REG_SZ, (const BYTE *)servers,
				   (DWORD)((wcslen(servers) + 1) * sizeof(wchar_t)));
	if (e == ERROR_SUCCESS)
		e = RegSetValueExW(k, L"IPSECCARestriction", 0, REG_SZ, (const BYTE *)L"",
				   sizeof(wchar_t));
	return e;
}

/* The base key the rules go under.  The local one is made if it is not
 * there; the group policy one never is: made by us, it would be a policy
 * no one set, and Windows would ignore every local rule (other VPNs') */
static LSTATUS open_base(bool gpo, REGSAM access, HKEY *k)
{
	if (gpo)
		return RegOpenKeyExW(HKEY_LOCAL_MACHINE, GPO, 0, access, k);
	return RegCreateKeyExW(HKEY_LOCAL_MACHINE, LOCAL, 0, NULL, 0, access, NULL, k, NULL);
}

DWORD nrpt_add(bool gpo, const struct netset_dns *d, bool *added)
{
	wchar_t name[NAME_LEN];
	DWORD how = 0;
	HKEY base, k;
	LSTATUS e;

	*added = false;
	rule_name_w(d, name);
	e = open_base(gpo, KEY_READ | KEY_WRITE, &base); /* write: to delete, too */
	if (e != ERROR_SUCCESS)
		return e;
	e = RegCreateKeyExW(base, name, 0, NULL, 0, KEY_SET_VALUE, NULL, &k, &how);
	if (e == ERROR_SUCCESS) {
		e = write_values(k, d); /* again if it was there: then it is whole */
		RegCloseKey(k);
		if (e != ERROR_SUCCESS)
			RegDeleteTreeW(base, name); /* a rule half written is no rule */
		*added = e == ERROR_SUCCESS && how == REG_CREATED_NEW_KEY;
	}
	RegCloseKey(base);
	return e;
}

/* Our rules under the group policy key or the local one but @keep's (none:
 * all of ours): their names into @gone, the number removed */
static int remove_under(bool gpo, const struct netset_dns *keep, int nkeep,
			char gone[][NRPT_NAME_LEN], int max)
{
	wchar_t found[64][NAME_LEN];
	int nfound = 0, ngone = 0;
	HKEY k;

	if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, gpo ? GPO : LOCAL, 0, KEY_READ | KEY_WRITE, &k) !=
	    ERROR_SUCCESS)
		return 0;
	for (DWORD i = 0; nfound < 64; i++) {
		wchar_t name[256], kept[NAME_LEN];
		DWORD len = ARRAYSIZE(name);
		bool wanted = false;

		if (RegEnumKeyExW(k, i, name, &len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
			break;
		if (wcsncmp(name, PREFIX, wcslen(PREFIX)) || len >= NAME_LEN)
			continue;
		for (int w = 0; w < nkeep && !wanted; w++) {
			rule_name_w(&keep[w], kept);
			wanted = !wcscmp(name, kept);
		}
		if (!wanted)
			wcscpy(found[nfound++], name);
	}
	for (int i = 0; i < nfound && ngone < max; i++)
		if (RegDeleteTreeW(k, found[i]) == ERROR_SUCCESS)
			snprintf(gone[ngone++], NRPT_NAME_LEN, "%ls", found[i]);
	RegCloseKey(k);
	return ngone;
}

int nrpt_remove_others(bool gpo, const struct netset_dns *keep, int nkeep,
		       char gone[][NRPT_NAME_LEN], int max)
{
	/* the wanted ones too where they are not in force */
	int n = remove_under(false, keep, gpo ? 0 : nkeep, gone, max);

	return n + remove_under(true, keep, gpo ? nkeep : 0, gone + n, max - n);
}

/* For the group policy rules, as OpenVPN's interactive service does:
 * publish WNF_GPOL_SYSTEM_CHANGES (a policy refresh would apply the real
 * policy instead, dropping ours).  Then the DNS client's PARAMCHANGE. */
void nrpt_reload(bool gpo)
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
