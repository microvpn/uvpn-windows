// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "format.h"

#include <algorithm>
#include <cstdio>

namespace format {

namespace {

// 1024 a step, one decimal under @decimals_under ("9.4 MB", "12 MB"), none
// in bytes
std::string scaled(double v, const char *const *units, size_t n, double decimals_under)
{
	size_t i = 0;
	while (v >= 1000 && i + 1 < n) {
		v /= 1024;
		i++;
	}
	char s[32];
	snprintf(s, sizeof(s), i && v < decimals_under ? "%.1f %s" : "%.0f %s", v, units[i]);
	return s;
}

std::string join(const std::vector<std::string> &v, size_t n)
{
	std::string s;
	for (size_t i = 0; i < v.size() && i < n; i++)
		s += (i ? ", " : "") + v[i];
	return s;
}

int rank(const model::Peer &p)
{
	if (p.redirect)
		return 0;
	if (p.state == "up")
		return p.kind == "mesh" ? 2 : 1;
	if (p.state == "connecting")
		return 3;
	return 4;
}

} // namespace

std::string rate(double b)
{
	static const char *const u[] = {"B/s", "KB/s", "MB/s", "GB/s"};
	return scaled(b, u, 4, 10); // they change every second: short
}

std::string bytes(uint64_t n)
{
	static const char *const u[] = {"B", "KB", "MB", "GB", "TB"};
	return scaled((double)n, u, 5, 100);
}

std::string duration(int s)
{
	char b[32];
	if (s < 0)
		s = 0;
	if (s >= 3600)
		snprintf(b, sizeof(b), "%d:%02d:%02d", s / 3600, s / 60 % 60, s % 60);
	else
		snprintf(b, sizeof(b), "%d:%02d", s / 60, s % 60);
	return b;
}

std::string dns(const model::Peer &p, const std::function<bool(const std::string &)> &fits)
{
	if (p.dns.empty())
		return {};
	const size_t SERVERS = 2; // an IPv4 and an IPv6, usually
	std::string head = "DNS " + join(p.dns, SERVERS);
	if (p.dns.size() > SERVERS)
		head += " +" + std::to_string(p.dns.size() - SERVERS);
	if (p.domains.empty())
		return head + " for all names";
	// the first domain always, then as many as fit
	std::string best;
	for (size_t k = 1; k <= p.domains.size(); k++) {
		std::string line = head + " for " + join(p.domains, k);
		if (k < p.domains.size())
			line += "  +" + std::to_string(p.domains.size() - k) + " more";
		if (k > 1 && !fits(line))
			break;
		best = line;
	}
	return best;
}

std::string dns_full(const model::Peer &p)
{
	std::string s;
	for (auto &d : p.dns)
		s += (s.empty() ? "" : "\n") + d;
	if (!p.dns.empty())
		s += p.domains.empty() ? "\nfor all names" : "\nfor:";
	for (auto &d : p.domains)
		s += "\n  " + d;
	return s;
}

std::string name(const model::Peer &p, const std::string &active)
{
	return p.name == "profile" && !active.empty() ? active : p.name;
}

std::string tag(const model::Peer &p)
{
	if (p.kind == "mesh")
		return "MESH";
	if (p.redirect)
		return "FULL TUNNEL";
	// a server up that carries its own networks only; what it does for DNS
	// is in its details
	return p.state == "up" ? "SPLIT TUNNEL" : "";
}

std::string state(const model::Peer &p)
{
	if (p.state == "connecting")
		return "connecting\xe2\x80\xa6";
	if (p.state == "down" && p.retry == 0)
		return "retrying\xe2\x80\xa6";
	if (p.state == "down" && p.retry > 0)
		return "retry in " + std::to_string(p.retry) + " s";
	if (p.state == "waiting")
		return "waiting";
	return p.state;
}

std::string banner(const model::Model &m)
{
	std::string s;
	for (auto &p : m.peers)
		if (p.redirect && p.state == "up")
			s = "Full tunnel via " + name(p, m.active);
	if (m.dns_block)
		s += (s.empty() ? "" : " \xc2\xb7 ") + std::string("DNS locked to the tunnel");
	return s;
}

std::vector<const model::Peer *> sorted(const std::vector<model::Peer> &peers)
{
	std::vector<const model::Peer *> v;
	for (auto &p : peers)
		v.push_back(&p);
	std::stable_sort(v.begin(), v.end(), [](const model::Peer *a, const model::Peer *b) {
		if (rank(*a) != rank(*b))
			return rank(*a) < rank(*b);
		return a->name < b->name;
	});
	return v;
}

} // namespace format
