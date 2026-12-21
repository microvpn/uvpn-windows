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
#define NAME_LEN 24 /* PREFIX and 16 hex digits */

bool nrpt_gpo(void)
{
	HKEY k;

	if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, GPO, 0, KEY_READ, &k) != ERROR_SUCCESS)
		return false;
	RegCloseKey(k);
	return true;
}

/* The rule's name: a hash (FNV-1a) of the record's servers and domains */
static void rule_name(const struct netset_dns *d, wchar_t name[NAME_LEN])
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

		swprintf(w, NETSET_ADDRLEN, L"%hs", netset_ip_str(&d->servers[i], s));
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

DWORD nrpt_add(const struct netset_dns *d, bool *added)
{
	const wchar_t *base = nrpt_gpo() ? GPO : LOCAL;
	wchar_t name[NAME_LEN], path[256];
	HKEY k;

	rule_name(d, name);
	swprintf(path, ARRAYSIZE(path), L"%s\\%s", base, name);
	*added = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &k) != ERROR_SUCCESS;
	if (!*added) {
		RegCloseKey(k);
		return NO_ERROR;
	}
	return write_rule(base, name, d);
}

/* Our rules under @base but @keep's (none: all of ours): the number removed */
static int remove_under(const wchar_t *base, const struct netset_dns *keep, int nkeep)
{
	wchar_t gone[64][NAME_LEN];
	int ngone = 0;
	HKEY k;

	if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, base, 0, KEY_READ | KEY_WRITE, &k) != ERROR_SUCCESS)
		return 0;
	for (DWORD i = 0; ngone < 64; i++) {
		wchar_t name[256], kept[NAME_LEN];
		DWORD len = ARRAYSIZE(name);
		bool wanted = false;

		if (RegEnumKeyExW(k, i, name, &len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
			break;
		if (wcsncmp(name, PREFIX, wcslen(PREFIX)) || len >= NAME_LEN)
			continue;
		for (int w = 0; w < nkeep && !wanted; w++) {
			rule_name(&keep[w], kept);
			wanted = !wcscmp(name, kept);
		}
		if (!wanted)
			wcscpy(gone[ngone++], name);
	}
	for (int i = 0; i < ngone; i++)
		RegDeleteTreeW(k, gone[i]);
	RegCloseKey(k);
	return ngone;
}

int nrpt_remove_others(const struct netset_dns *keep, int nkeep)
{
	bool gpo = nrpt_gpo();

	/* the wanted ones too where they are not in force */
	return remove_under(LOCAL, keep, gpo ? 0 : nkeep) + remove_under(GPO, keep, gpo ? nkeep : 0);
}

/* For the group policy rules, as OpenVPN's interactive service does:
 * publish WNF_GPOL_SYSTEM_CHANGES (a policy refresh would apply the real
 * policy instead, dropping ours).  Then the DNS client's PARAMCHANGE. */
void nrpt_reload(void)
{
	typedef LONG(NTAPI * publish_fn)(INT64, INT64, INT64, ULONG, INT64);
	SC_HANDLE scm, svc;

	if (nrpt_gpo()) {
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
