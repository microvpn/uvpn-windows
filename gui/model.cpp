// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "model.h"

#include <algorithm>
#include <cstdlib>

namespace model {

namespace {

std::vector<std::string> split(const std::string &s, char sep)
{
	std::vector<std::string> v;
	size_t pos = 0;
	while (pos <= s.size() && !s.empty()) {
		size_t end = s.find(sep, pos);
		if (end == std::string::npos)
			end = s.size();
		if (end > pos)
			v.push_back(s.substr(pos, end - pos));
		pos = end + 1;
	}
	return v;
}

int to_int(const std::string &s)
{
	return s.empty() ? -1 : (int)strtol(s.c_str(), nullptr, 10);
}

} // namespace

Peer parse_peer(const std::string &line)
{
	Peer p;
	std::vector<std::string> f = split(line, ' ');
	if (f.empty())
		return p;
	p.name = f[0];
	for (size_t i = 1; i < f.size(); i++) {
		size_t eq = f[i].find('=');
		if (eq == std::string::npos)
			continue;
		std::string k = f[i].substr(0, eq), v = f[i].substr(eq + 1);
		if (k == "kind")
			p.kind = v;
		else if (k == "state")
			p.state = v;
		else if (k == "remote")
			p.remote = v;
		else if (k == "proto")
			p.proto = v;
		else if (k == "addr")
			p.addr = v;
		else if (k == "vpn4")
			p.vpn4 = v;
		else if (k == "vpn6")
			p.vpn6 = v;
		else if (k == "rx")
			p.rx = strtoull(v.c_str(), nullptr, 10);
		else if (k == "tx")
			p.tx = strtoull(v.c_str(), nullptr, 10);
		else if (k == "stats-age")
			p.stats_age = to_int(v);
		else if (k == "retry")
			p.retry = to_int(v);
		else if (k == "uptime")
			p.uptime = to_int(v);
		else if (k == "redirect")
			p.redirect = v == "1";
		else if (k == "dns")
			p.dns = split(v, ',');
		else if (k == "domains")
			p.domains = split(v, ',');
		else if (k == "routes")
			p.routes = split(v, ',');
	}
	return p;
}

int Model::peers_up() const
{
	int n = 0;
	for (auto &p : peers)
		n += p.state == "up";
	return n;
}

void Model::update(const proto::Msg &st, uint64_t now_ms)
{
	std::string old_active = active;
	bool was_idle = !service_up || state == "disconnected";

	// what the last status had per peer, for their rates until the next
	// sample
	std::vector<Peer> old = std::move(peers);
	peers.clear();

	service_up = st.ok();
	if (!service_up) {
		error = st.get("error");
		state = "disconnected";
		active.clear();
		uptime = -1;
		dns_block = false;
		auth_seq.clear();
	} else {
		error.clear();
		state = st.get("state");
		active = st.get("active");
		uptime = to_int(st.get("uptime"));
		dns_block = st.get("dns-block") == "1";
		profiles = st.all("profile");
		for (auto &l : st.all("peer"))
			peers.push_back(parse_peer(l));
		auth_seq = st.get("auth");
	}
	if (auth_seq.empty()) {
		auth_name.clear();
		auth_peer.clear();
		auth_url.clear();
		auth_challenge.clear();
		auth_echo = false;
	} else {
		auth_name = st.get("auth-name");
		auth_peer = st.get("auth-peer");
		auth_url = st.get("auth-url");
		auth_challenge = st.get("auth-challenge");
		auth_echo = st.get("auth-echo") == "1";
	}

	rx = tx = 0;
	for (auto &p : peers) {
		if (p.state != "up")
			continue;
		rx += p.rx;
		tx += p.tx;
		for (auto &o : old)
			if (o.name == p.name && o.state == "up")
				p.rate = o.rate;
	}

	// a session starts over: a new graph
	bool idle = !service_up || state == "disconnected";
	if (idle || was_idle || active != old_active) {
		history.clear();
		seen_.clear();
		sample_at_ = 0;
		rate = peak = Rate{};
		for (auto &p : peers)
			p.rate = Rate{};
	}
	if (!idle)
		sample(now_ms);
}

// A rate is the bytes between two readings of a peer's counters over the
// time between them.  uvpn reads them every 2 s or so, and we ask every
// second: dividing by our own interval would make every other second 0 and
// the next double.  Between readings a peer keeps its rate; with none for
// STALE_MS it has none.
void Model::sample(uint64_t now_ms)
{
	constexpr uint64_t STALE_MS = 5000;
	if (sample_at_ && now_ms - sample_at_ < 1000)
		return;
	rate = Rate{};
	std::vector<Seen> seen;
	for (auto &p : peers) {
		if (p.state != "up") {
			p.rate = Rate{};
			continue;
		}
		uint64_t at = now_ms - std::min<uint64_t>(p.stats_age > 0 ? p.stats_age : 0, now_ms);
		const Seen *s = nullptr;
		for (auto &o : seen_)
			if (o.name == p.name)
				s = &o;
		// a peer not up at the last sample started from 0 since then
		Seen zero{p.name, 0, 0, sample_at_};
		if (!s) {
			if (!sample_at_) {
				p.rate = Rate{};
				seen.push_back({p.name, p.rx, p.tx, at});
				continue;
			}
			s = &zero;
		}
		// a new reading: uvpn's, or with no age from the service, ours
		bool fresh = p.stats_age >= 0 ? at > s->at + 500 : at > s->at;
		if (fresh) {
			double secs = (at - s->at) / 1000.0;
			// counters that went back: it came up again, from 0
			p.rate.rx = (p.rx >= s->rx ? p.rx - s->rx : p.rx) / secs;
			p.rate.tx = (p.tx >= s->tx ? p.tx - s->tx : p.tx) / secs;
			seen.push_back({p.name, p.rx, p.tx, at});
		} else {
			if (now_ms - s->at > STALE_MS)
				p.rate = Rate{};
			seen.push_back(*s);
		}
		rate.rx += p.rate.rx;
		rate.tx += p.rate.tx;
	}
	seen_ = std::move(seen);
	if (sample_at_) {
		// each second since the last sample, at the average
		size_t n = std::min((size_t)((now_ms - sample_at_) / 1000), HISTORY);
		for (size_t i = 0; i < n; i++)
			history.push_back(rate);
		while (history.size() > HISTORY)
			history.pop_front();
		peak = Rate{};
		for (auto &r : history) {
			peak.rx = std::max(peak.rx, r.rx);
			peak.tx = std::max(peak.tx, r.tx);
		}
	}
	sample_at_ = now_ms;
}

} // namespace model
