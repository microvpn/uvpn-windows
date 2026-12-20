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

bool digits(const std::string &s)
{
	return !s.empty() && s.size() <= 18 &&
	       std::all_of(s.begin(), s.end(), [](char c) { return c >= '0' && c <= '9'; });
}

// A number is decimal digits only; anything else is absent: -1
int to_int(const std::string &s)
{
	return digits(s) && s.size() <= 9 ? (int)strtol(s.c_str(), nullptr, 10) : -1;
}

// A counter: 0 when absent or not digits
uint64_t to_u64(const std::string &s)
{
	return digits(s) ? strtoull(s.c_str(), nullptr, 10) : 0;
}

// Characters that change how the text around them looks: the
// bidirectional controls, which can make "evil.com/x.example" read as
// another host, and the zero-width ones
bool invisible(uint32_t c)
{
	return c == 0x061c || (c >= 0x200b && c <= 0x200f) || (c >= 0x202a && c <= 0x202e) ||
	       (c >= 0x2060 && c <= 0x2069) || c == 0xfeff;
}

// The next code point of UTF-8 @s at @i (advanced), or U+FFFD for each
// maximal subpart of an ill-formed sequence (Unicode, chapter 3): the bytes
// that could still have begun a well-formed one, never the byte that
// shows it cannot.  Overlong forms, surrogates and values above U+10FFFF
// fail at their second byte, as Swift's and Python's decoders do.
uint32_t next_cp(const std::string &s, size_t &i)
{
	unsigned char b = (unsigned char)s[i++];
	if (b < 0x80)
		return b;
	int n;
	unsigned char lo = 0x80, hi = 0xbf; // the second byte's range
	if (b >= 0xc2 && b < 0xe0) {
		n = 1;
	} else if (b >= 0xe0 && b < 0xf0) {
		n = 2;
		if (b == 0xe0)
			lo = 0xa0; // no overlong
		else if (b == 0xed)
			hi = 0x9f; // no surrogate
	} else if (b >= 0xf0 && b < 0xf5) {
		n = 3;
		if (b == 0xf0)
			lo = 0x90; // no overlong
		else if (b == 0xf4)
			hi = 0x8f; // nothing above U+10FFFF
	} else {
		return 0xfffd;
	}
	uint32_t c = b & (0x3f >> n);
	for (int k = 0; k < n; k++) {
		if (i >= s.size())
			return 0xfffd;
		unsigned char x = (unsigned char)s[i];
		if (x < (k ? 0x80 : lo) || x > (k ? 0xbf : hi))
			return 0xfffd;
		c = (c << 6) | (x & 0x3f);
		i++;
	}
	return c;
}

void put_cp(std::string &o, uint32_t c)
{
	if (c < 0x80) {
		o += (char)c;
	} else if (c < 0x800) {
		o += (char)(0xc0 | (c >> 6));
		o += (char)(0x80 | (c & 0x3f));
	} else if (c < 0x10000) {
		o += (char)(0xe0 | (c >> 12));
		o += (char)(0x80 | ((c >> 6) & 0x3f));
		o += (char)(0x80 | (c & 0x3f));
	} else {
		o += (char)(0xf0 | (c >> 18));
		o += (char)(0x80 | ((c >> 12) & 0x3f));
		o += (char)(0x80 | ((c >> 6) & 0x3f));
		o += (char)(0x80 | (c & 0x3f));
	}
}

std::vector<std::string> clean_all(std::vector<std::string> v, size_t max_each)
{
	if (v.size() > MAX_ITEMS)
		v.resize(MAX_ITEMS);
	for (auto &s : v)
		s = clean(s, max_each);
	return v;
}

} // namespace

std::string clean(const std::string &s, size_t max, bool lines)
{
	std::string o;
	size_t n = 0, i = 0;
	while (i < s.size()) {
		uint32_t c = next_cp(s, i);
		if (c == '\t')
			c = ' ';
		if ((c < 0x20 && !(lines && c == '\n')) || (c >= 0x7f && c < 0xa0) || invisible(c))
			continue;
		if (n == max) {
			o += "\xe2\x80\xa6"; // …
			break;
		}
		put_cp(o, c);
		n++;
	}
	return o;
}

Peer parse_peer(const std::string &line)
{
	Peer p;
	std::vector<std::string> f = split(line, ' ');
	if (f.empty())
		return p;
	p.name = clean(f[0], 64);
	for (size_t i = 1; i < f.size(); i++) {
		size_t eq = f[i].find('=');
		if (eq == std::string::npos)
			continue;
		std::string k = f[i].substr(0, eq), v = f[i].substr(eq + 1);
		if (k == "kind")
			p.kind = clean(v, 16);
		else if (k == "state")
			p.state = clean(v, 16);
		else if (k == "remote")
			p.remote = clean(v, 256);
		else if (k == "proto")
			p.proto = clean(v, 16);
		else if (k == "addr")
			p.addr = clean(v, 64);
		else if (k == "vpn4")
			p.vpn4 = clean(v, 64);
		else if (k == "vpn6")
			p.vpn6 = clean(v, 64);
		else if (k == "rx")
			p.rx = to_u64(v);
		else if (k == "tx")
			p.tx = to_u64(v);
		else if (k == "stats-age")
			p.stats_age = to_int(v);
		else if (k == "retry")
			p.retry = to_int(v);
		else if (k == "uptime")
			p.uptime = to_int(v);
		else if (k == "redirect")
			p.redirect = v == "1";
		else if (k == "dns")
			p.dns = clean_all(split(v, ','), 64);
		else if (k == "domains")
			p.domains = clean_all(split(v, ','), 253);
		else if (k == "routes")
			p.routes = clean_all(split(v, ','), 64);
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
		error = clean(st.get("error"), 512, true);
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
	managed = service_up && st.get("managed") == "1";
	managed_other = service_up && st.get("managed") == "other";
	managed_unavailable = service_up && st.get("managed") == "unavailable";
	account = clean(st.get("account"), 16);
	enrolled = st.get("account-enrolled") == "1";
	account_user = clean(st.get("account-user"), 64);
	account_org = clean(st.get("account-org"), 64);
	account_error = clean(st.get("account-error"), 32);
	account_text = clean(st.get("account-text"), 512, true);
	tunnel_owner = clean(st.get("tunnel-owner"), 16);
	tunnel_reason = clean(st.get("tunnel-reason"), 32);
	tunnel_text = clean(st.get("tunnel-text"), 512, true);
	if (auth_seq.empty()) {
		auth_name.clear();
		auth_peer.clear();
		auth_url.clear();
		auth_challenge.clear();
		auth_echo = false;
	} else {
		auth_name = clean(st.get("auth-name"), 64);
		auth_peer = clean(st.get("auth-peer"), 64);
		auth_url = clean(st.get("auth-url"), 2048);
		auth_challenge = clean(st.get("auth-challenge"), 1024, true);
		auth_echo = st.get("auth-echo") == "1";
	}

	rx = tx = 0;
	for (auto &p : peers) {
		if (p.state != "up")
			continue;
		rx += p.rx;
		tx += p.tx;
		for (auto &o : old)
			if (o.name == p.name && o.state == "up") {
				p.rate = o.rate;
				p.rated = o.rated;
			}
	}

	// a session starts over: a new graph
	bool idle = !service_up || state == "disconnected";
	if (idle || was_idle || active != old_active) {
		history.clear();
		seen_.clear();
		sample_at_ = 0;
		rate = peak = Rate{};
		rated = false;
		for (auto &p : peers) {
			p.rate = Rate{};
			p.rated = false;
		}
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
	// Samples keep to a grid of whole seconds from the first: a poll a
	// little early (the timer's and the service's jitter) still counts, and
	// a sample is stamped a whole second after the one before, not when its
	// poll came.  The graph scrolls by the time since, so it moves evenly;
	// timed by the polls, one coming a few ms early was skipped and the
	// graph stood still for a second
	constexpr uint64_t EARLY_MS = 100;
	if (sample_at_ && now_ms + EARLY_MS < sample_at_ + 1000)
		return;
	rate = Rate{};
	rated = false;
	std::vector<Seen> seen;
	for (auto &p : peers) {
		if (p.state != "up") {
			p.rate = Rate{};
			p.rated = false;
			continue;
		}
		uint64_t at = now_ms - std::min<uint64_t>(p.stats_age > 0 ? p.stats_age : 0, now_ms);
		const Seen *s = nullptr;
		for (auto &o : seen_)
			if (o.name == p.name)
				s = &o;
		// a peer not up at the last sample started from 0 since then
		Seen zero{p.name, 0, 0, sample_at_, false};
		if (!s) {
			if (!sample_at_) {
				p.rate = Rate{};
				p.rated = false;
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
			// against a reading of uvpn's, not the 0 it came up from
			p.rated = s->real;
			seen.push_back({p.name, p.rx, p.tx, at});
		} else {
			if (now_ms > s->at + STALE_MS)
				p.rate = Rate{};
			seen.push_back(*s);
		}
		rate.rx += p.rate.rx;
		rate.tx += p.rate.tx;
		rated |= p.rated;
	}
	seen_ = std::move(seen);
	if (sample_at_) {
		// each second since the last sample, at the average
		size_t n = std::min((size_t)((now_ms + EARLY_MS - sample_at_) / 1000), HISTORY);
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
	// on the grid; after a gap of seconds, from now
	if (sample_at_ && now_ms + EARLY_MS < sample_at_ + 3000)
		sample_at_ += 1000 * ((now_ms + EARLY_MS - sample_at_) / 1000);
	else
		sample_at_ = now_ms;
}

} // namespace model
