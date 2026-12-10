// SPDX-License-Identifier: MPL-2.0
// What the GUI says about the model, as text (UTF-8), and in which order:
// no windows here, so another platform's GUI can share it.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "model.h"

namespace format {

std::string rate(double bytes_per_s); // "847 KB/s", "5.1 MB/s"
std::string bytes(uint64_t n);        // "24.5 MB"
std::string duration(int secs);       // "1:11:24", "0:42"

// A peer's DNS on at most two lines: two servers at most, then how many
// more; then as many whole domains as @fits takes, then how many more.
// @fits says whether a candidate line fits the space (in two lines)
std::string dns(const model::Peer &p, const std::function<bool(const std::string &)> &fits);
// All of it, for a tooltip: a server or domain a line
std::string dns_full(const model::Peer &p);

// The name a row shows: the peer at the top of the profile is the
// profile's server, which status calls "profile"
std::string name(const model::Peer &p, const std::string &active);

// The tag of a peer's row, how its traffic goes: "FULL TUNNEL", "SPLIT
// TUNNEL" (a server up, for its own networks), "MESH"; or nothing
std::string tag(const model::Peer &p);
// The right side of a row that is not up: "connecting…", "retry in 7 s", …
std::string state(const model::Peer &p);

// What the session does for the whole system, in a line: "Full tunnel
// via serverC · DNS locked to the tunnel"; empty if nothing
std::string banner(const model::Model &m);

// The order of the rows: the server carrying all traffic, servers up,
// mesh peers up, connecting, the rest; then by name.  Not by traffic: rows
// would jump about.
std::vector<const model::Peer *> sorted(const std::vector<model::Peer> &peers);

} // namespace format
