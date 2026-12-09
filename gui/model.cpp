// SPDX-License-Identifier: MPL-2.0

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

void Model::sample(uint64_t now_ms)
{
	if (sample_at_ && now_ms - sample_at_ < 1000)
		return;
	if (sample_at_) {
		double secs = (now_ms - sample_at_) / 1000.0;
		rate = Rate{};
		for (auto &p : peers) {
			p.rate = Rate{};
			if (p.state != "up")
				continue;
			// a peer not up at the last sample started from 0, and so
			// does one whose counters went back (it came up again)
			uint64_t prx = 0, ptx = 0;
			for (auto &s : seen_)
				if (s.name == p.name) {
					prx = s.rx;
					ptx = s.tx;
				}
			p.rate.rx = (p.rx >= prx ? p.rx - prx : p.rx) / secs;
			p.rate.tx = (p.tx >= ptx ? p.tx - ptx : p.tx) / secs;
			rate.rx += p.rate.rx;
			rate.tx += p.rate.tx;
		}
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
	seen_.clear();
	for (auto &p : peers)
		if (p.state == "up")
			seen_.push_back({p.name, p.rx, p.tx});
	sample_at_ = now_ms;
}

} // namespace model
