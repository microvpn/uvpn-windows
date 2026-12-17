// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the DNS block.  WFP filters that block DNS (TCP and UDP
// to port 53, IPv4 and IPv6) on every interface but the session's adapter,
// as OpenVPN's --block-outside-dns does, and loopback, so a resolver on this
// machine still answers.  Unlike OpenVPN, no program is let through, uvpn
// included: its name lookups come from the DNS client service anyway, so a
// VPN server on port 53 is the only thing that would need it, and the block
// cuts such a server.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
//
// The filters live in a dynamic WFP session: closing it, or the service
// process ending for any reason, removes them, so nothing is left to clean
// up after a crash.

#pragma once

#include <winsock2.h>
#include <windows.h>
#include <ifdef.h>

#include <string>

class DnsBlock {
public:
	~DnsBlock() { off(); }

	// Block DNS on every interface but @luid.  NO_ERROR or a Win32 error;
	// on error nothing is left in place.
	DWORD on(const NET_LUID &luid);
	void off();
	bool is_on() const { return engine_ != nullptr; }
	// How long the last on() took, step by step: "engine N ms, sublayer
	// N ms, filters N+N+... ms"
	const std::string &timing() const { return timing_; }

private:
	std::string timing_;
	HANDLE engine_ = nullptr;
};
