// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the peers of this computer's Remote Desktop connections,
// kept outside the tunnel.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
//
// A user on Remote Desktop (a Cloud PC, a virtual desktop, an office PC
// used from home) who brings up a tunnel that takes all traffic would cut
// their own connection: its packets come in on the network, its replies
// would go into the tunnel.  So each peer of a connection Remote Desktop
// accepted gets a host route outside the tunnel, as a server does
// (NetConfig::rdp()).  The session looks every second.
//
// Every such route sends that address's traffic around the tunnel, so
// only what cannot be faked counts:
// - established connections only: a SYN can carry any source address;
// - owned by the Remote Desktop service's process: anyone can bind port
//   3389 when it is not listening, and connect out from it;
// - not to an address of the tunnel's: a client that came in through it
//   (a helpdesk over the VPN) stays there (NetConfig::rdp()).
// So a client that connects after a tunnel taking all traffic is up does
// not get through: it connects first.  What stays: a handshake with the
// listener needs no sign-in, so any host that can reach it gets its own
// address out while its connection lasts (and one that is the network's
// gateway, up to MAX_PEERS addresses it chose).  Azure Virtual Desktop and Windows
// 365 connect out to a gateway instead ("reverse connect"), which this
// cannot tell from any other connection, and are not covered.

#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <string>
#include <vector>

namespace rdp {

// At most this many peers
constexpr size_t MAX_PEERS = 16;

// A TCP connection, as the system's table has it
struct Conn {
	SOCKADDR_INET remote, local;
	USHORT local_port; // host order
	DWORD state;       // MIB_TCP_STATE_*
	DWORD pid;         // its owner
};

// A peer, and the local address its connection came in on
struct Peer {
	SOCKADDR_INET remote, local;
};

// Of @conns, the peers of the established ones to local port @port owned
// by process @pid (0: none, nothing then); no loopback or link-local
// address, each once, MAX_PEERS at most
std::vector<Peer> pick(const std::vector<Conn> &conns, USHORT port, DWORD pid);

// This computer's peers now: none while Remote Desktop does not run
std::vector<Peer> peers();

// @peers as text, to see whether they changed
std::string key(const std::vector<Peer> &peers);

} // namespace rdp
