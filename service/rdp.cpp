// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the Remote Desktop connections' peers (rdp.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "rdp.h"

#include <iphlpapi.h>

#include "wayout.h"

namespace rdp {

namespace {

bool local_only(const SOCKADDR_INET &a)
{
	if (a.si_family == AF_INET) {
		BYTE b0 = a.Ipv4.sin_addr.S_un.S_un_b.s_b1, b1 = a.Ipv4.sin_addr.S_un.S_un_b.s_b2;
		return b0 == 127 || (b0 == 169 && b1 == 254) || a.Ipv4.sin_addr.S_un.S_addr == 0;
	}
	const IN6_ADDR &x = a.Ipv6.sin6_addr;
	return IN6_IS_ADDR_LOOPBACK(&x) || IN6_IS_ADDR_LINKLOCAL(&x) || IN6_IS_ADDR_UNSPECIFIED(&x);
}

// The listener's port (HKLM\...\WinStations\RDP-Tcp, PortNumber; 3389)
USHORT port()
{
	DWORD v = 3389, len = sizeof(v);
	RegGetValueW(HKEY_LOCAL_MACHINE,
		     L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
		     L"PortNumber", RRF_RT_REG_DWORD, nullptr, &v, &len);
	return v && v < 65536 ? (USHORT)v : 3389;
}

// The Remote Desktop service's process, 0 if it does not run
DWORD service_pid()
{
	SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
	if (!scm)
		return 0;
	DWORD pid = 0;
	SC_HANDLE svc = OpenServiceW(scm, L"TermService", SERVICE_QUERY_STATUS);
	if (svc) {
		SERVICE_STATUS_PROCESS st;
		DWORD n;
		if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (BYTE *)&st, sizeof(st), &n) &&
		    st.dwCurrentState == SERVICE_RUNNING)
			pid = st.dwProcessId;
		CloseServiceHandle(svc);
	}
	CloseServiceHandle(scm);
	return pid;
}

} // namespace

std::vector<Peer> pick(const std::vector<Conn> &conns, USHORT port, DWORD pid)
{
	std::vector<Peer> v;
	if (!pid)
		return v;
	for (auto &c : conns) {
		if (c.pid != pid || c.local_port != port || c.state != MIB_TCP_STATE_ESTAB ||
		    local_only(c.remote))
			continue;
		bool seen = false;
		for (auto &p : v)
			seen |= wayout_same_addr(&p.remote, &c.remote);
		if (!seen && v.size() < MAX_PEERS)
			v.push_back({c.remote, c.local});
	}
	return v;
}

std::vector<Peer> peers()
{
	DWORD pid = service_pid();
	if (!pid)
		return {}; // Remote Desktop is off: nothing to look at
	std::vector<Conn> conns;
	for (ULONG af : {AF_INET, AF_INET6}) {
		std::vector<char> buf;
		DWORD size = 0, err;
		do {
			buf.resize(size);
			err = GetExtendedTcpTable(buf.data(), &size, FALSE, af,
						  TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
		} while (err == ERROR_INSUFFICIENT_BUFFER);
		if (err != NO_ERROR)
			continue;
		if (af == AF_INET) {
			auto *t = (MIB_TCPTABLE_OWNER_PID *)buf.data();
			for (DWORD i = 0; i < t->dwNumEntries; i++) {
				auto &r = t->table[i];
				Conn c = {};
				c.remote.si_family = c.local.si_family = AF_INET;
				c.remote.Ipv4.sin_addr.S_un.S_addr = r.dwRemoteAddr;
				c.local.Ipv4.sin_addr.S_un.S_addr = r.dwLocalAddr;
				c.local_port = ntohs((USHORT)r.dwLocalPort);
				c.state = r.dwState;
				c.pid = r.dwOwningPid;
				conns.push_back(c);
			}
		} else {
			auto *t = (MIB_TCP6TABLE_OWNER_PID *)buf.data();
			for (DWORD i = 0; i < t->dwNumEntries; i++) {
				auto &r = t->table[i];
				Conn c = {};
				c.remote.si_family = c.local.si_family = AF_INET6;
				memcpy(&c.remote.Ipv6.sin6_addr, r.ucRemoteAddr, 16);
				memcpy(&c.local.Ipv6.sin6_addr, r.ucLocalAddr, 16);
				c.local_port = ntohs((USHORT)r.dwLocalPort);
				c.state = r.dwState;
				c.pid = r.dwOwningPid;
				conns.push_back(c);
			}
		}
	}
	return pick(conns, port(), pid);
}

std::string key(const std::vector<Peer> &peers)
{
	auto str = [](const SOCKADDR_INET &a) {
		char s[INET6_ADDRSTRLEN] = "";
		if (a.si_family == AF_INET)
			inet_ntop(AF_INET, &a.Ipv4.sin_addr, s, sizeof(s));
		else
			inet_ntop(AF_INET6, &a.Ipv6.sin6_addr, s, sizeof(s));
		return std::string(s);
	};
	std::string k;
	for (auto &p : peers)
		k += str(p.remote) + ">" + str(p.local) + " ";
	return k;
}

} // namespace rdp
