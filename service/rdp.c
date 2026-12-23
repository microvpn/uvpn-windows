/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the Remote Desktop connections' peers (rdp.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "rdp.h"

#include <iphlpapi.h>

#include <stdlib.h>
#include <string.h>

#include "wayout.h"

/* Never a peer on the network: loopback, link-local or unspecified */
static bool local_only(const SOCKADDR_INET *a)
{
	const IN6_ADDR *a6 = &a->Ipv6.sin6_addr;

	if (a->si_family == AF_INET) {
		ULONG v4 = ntohl(a->Ipv4.sin_addr.s_addr);

		return v4 >> 24 == 127 || v4 >> 16 == 0xa9fe || !v4;
	}
	return IN6_IS_ADDR_LOOPBACK(a6) || IN6_IS_ADDR_LINKLOCAL(a6) ||
	       IN6_IS_ADDR_UNSPECIFIED(a6);
}

static bool have_peer(const struct plan_rdp_peer *peers, int n, const SOCKADDR_INET *remote)
{
	for (int i = 0; i < n; i++)
		if (wayout_same_addr(&peers[i].remote, remote))
			return true;
	return false;
}

int rdp_pick(const struct rdp_conn *conns, int n, USHORT port, DWORD pid,
	     struct plan_rdp_peer out[PLAN_MAX_RDP])
{
	int found = 0;

	if (!pid)
		return 0;
	for (int i = 0; i < n && found < PLAN_MAX_RDP; i++) {
		const struct rdp_conn *c = &conns[i];

		if (c->pid != pid || c->local_port != port || c->state != MIB_TCP_STATE_ESTAB ||
		    local_only(&c->remote) || have_peer(out, found, &c->remote))
			continue;
		out[found].remote = c->remote;
		out[found++].local = c->local;
	}
	return found;
}

bool rdp_same(const struct plan_rdp_peer *a, int na, const struct plan_rdp_peer *b, int nb)
{
	if (na != nb)
		return false;
	for (int i = 0; i < na; i++)
		if (!wayout_same_addr(&a[i].remote, &b[i].remote) ||
		    !wayout_same_addr(&a[i].local, &b[i].local))
			return false;
	return true;
}

/* ------------------------------------------------------------------ */
/* what the system says */

/* The listener's port (HKLM\...\WinStations\RDP-Tcp, PortNumber; 3389) */
static USHORT listen_port(void)
{
	DWORD v = 3389, len = sizeof(v);

	RegGetValueW(HKEY_LOCAL_MACHINE,
		     L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
		     L"PortNumber", RRF_RT_REG_DWORD, NULL, &v, &len);
	return v && v < 65536 ? (USHORT)v : 3389;
}

/* The Remote Desktop service's process, 0 if it does not run */
static DWORD service_pid(void)
{
	SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
	SC_HANDLE svc = scm ? OpenServiceW(scm, L"TermService", SERVICE_QUERY_STATUS) : NULL;
	SERVICE_STATUS_PROCESS st;
	DWORD pid = 0, n;

	if (svc &&
	    QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (BYTE *)&st, sizeof(st), &n) &&
	    st.dwCurrentState == SERVICE_RUNNING)
		pid = st.dwProcessId;
	if (svc)
		CloseServiceHandle(svc);
	if (scm)
		CloseServiceHandle(scm);
	return pid;
}

/* The system's TCP connections of family @af; the caller frees them.  NULL
 * if it does not say */
static void *tcp_table(ULONG af)
{
	void *table = NULL;
	DWORD size = 0, e;

	while ((e = GetExtendedTcpTable(table, &size, FALSE, af,
					TCP_TABLE_OWNER_PID_CONNECTIONS, 0)) ==
	       ERROR_INSUFFICIENT_BUFFER) {
		free(table);
		table = malloc(size);
		if (!table)
			return NULL;
	}
	if (e == NO_ERROR)
		return table;
	free(table);
	return NULL;
}

static struct rdp_conn conn4(const MIB_TCPROW_OWNER_PID *r)
{
	struct rdp_conn c = {0};

	c.remote.si_family = c.local.si_family = AF_INET;
	c.remote.Ipv4.sin_addr.s_addr = r->dwRemoteAddr;
	c.local.Ipv4.sin_addr.s_addr = r->dwLocalAddr;
	c.local_port = ntohs((USHORT)r->dwLocalPort);
	c.state = r->dwState;
	c.pid = r->dwOwningPid;
	return c;
}

static struct rdp_conn conn6(const MIB_TCP6ROW_OWNER_PID *r)
{
	struct rdp_conn c = {0};

	c.remote.si_family = c.local.si_family = AF_INET6;
	memcpy(&c.remote.Ipv6.sin6_addr, r->ucRemoteAddr, 16);
	memcpy(&c.local.Ipv6.sin6_addr, r->ucLocalAddr, 16);
	c.local_port = ntohs((USHORT)r->dwLocalPort);
	c.state = r->dwState;
	c.pid = r->dwOwningPid;
	return c;
}

int rdp_peers(struct plan_rdp_peer out[PLAN_MAX_RDP])
{
	DWORD pid = service_pid();
	MIB_TCPTABLE_OWNER_PID *t4;
	MIB_TCP6TABLE_OWNER_PID *t6;
	struct rdp_conn *conns;
	DWORD n4, n6;
	int n = 0, found = 0;

	if (!pid)
		return 0; /* Remote Desktop is off: nothing to look at */
	t4 = tcp_table(AF_INET);
	t6 = tcp_table(AF_INET6);
	n4 = t4 ? t4->dwNumEntries : 0;
	n6 = t6 ? t6->dwNumEntries : 0;
	conns = malloc((n4 + n6 + 1) * sizeof(*conns));
	if (conns) {
		for (DWORD i = 0; i < n4; i++)
			conns[n++] = conn4(&t4->table[i]);
		for (DWORD i = 0; i < n6; i++)
			conns[n++] = conn6(&t6->table[i]);
		found = rdp_pick(conns, n, listen_port(), pid, out);
	}
	free(conns);
	free(t4);
	free(t6);
	return found;
}
