// SPDX-License-Identifier: MPL-2.0
// Unit tests for the GUI's model (gui/model.h): parsing the status, and the
// rates, peaks and graph it derives from polls.  Run by "meson test".
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include <cmath>
#include <cstdio>
#include <string>

#include "format.h"
#include "model.h"
#include "proto.h"

using proto::Msg;

namespace {

int g_failed, g_checks;

#define CHECK(cond)                                                                    \
	do {                                                                           \
		g_checks++;                                                            \
		if (!(cond)) {                                                         \
			g_failed++;                                                    \
			fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, \
				#cond);                                                \
		}                                                                      \
	} while (0)

bool near(double a, double b) { return std::fabs(a - b) < 1e-6; }

Msg status(const std::string &state, std::initializer_list<std::string> peers)
{
	Msg m = proto::ok();
	m.set("state", state).set("active", "work");
	for (auto &p : peers)
		m.set("peer", p);
	return m;
}

std::string up(const std::string &name, uint64_t rx, uint64_t tx)
{
	return name + " kind=server state=up remote=1.2.3.4:1194 proto=udp rx=" +
	       std::to_string(rx) + " tx=" + std::to_string(tx);
}

void test_parse()
{
	model::Peer p = model::parse_peer(
		"serverA kind=server state=up remote=10.0.0.1:1194 proto=udp addr=10.0.0.1 "
		"vpn4=10.88.0.2 vpn6=fd88::2 rx=1000 tx=2000 uptime=42 "
		"dns=10.88.0.1,fd88::1 domains=a.vpn,b.vpn");
	CHECK(p.name == "serverA" && p.kind == "server" && p.state == "up");
	CHECK(p.remote == "10.0.0.1:1194" && p.proto == "udp" && p.vpn6 == "fd88::2");
	CHECK(p.rx == 1000 && p.tx == 2000 && p.uptime == 42 && !p.redirect);
	CHECK(p.dns.size() == 2 && p.dns[1] == "fd88::1");
	CHECK(p.domains.size() == 2 && p.domains[0] == "a.vpn");

	p = model::parse_peer("profile kind=server state=up rx=1 tx=2 redirect=1 dns=1.1.1.1");
	CHECK(p.redirect && p.dns.size() == 1 && p.domains.empty());
	p = model::parse_peer("m kind=mesh state=down retry=7");
	CHECK(p.state == "down" && p.retry == 7 && p.uptime == -1);

	model::Model m;
	Msg st = status("connected", {up("profile", 0, 0)});
	st.set("uptime", "90").set("dns-block", "1").set("profile", "work").set("profile", "home");
	m.update(st, 1000);
	CHECK(m.service_up && m.state == "connected" && m.active == "work");
	CHECK(m.uptime == 90 && m.dns_block && m.profiles.size() == 2 && m.peers_up() == 1);

	m.update(proto::error("uvpn-service is not running"), 2000);
	CHECK(!m.service_up && m.error == "uvpn-service is not running");
	CHECK(m.state == "disconnected" && m.peers.empty() && m.history.empty());
}

void test_rates()
{
	model::Model m;
	m.update(status("connected", {up("a", 0, 0), up("b", 0, 0)}), 10000);
	CHECK(m.history.empty()); // the first sample: nothing to compare with

	// polled again within the second: no sample
	m.update(status("connected", {up("a", 500, 0), up("b", 0, 0)}), 10500);
	CHECK(m.history.empty());

	m.update(status("connected", {up("a", 1000, 100), up("b", 3000, 0)}), 11000);
	CHECK(m.history.size() == 1);
	CHECK(near(m.rate.rx, 4000) && near(m.rate.tx, 100));
	CHECK(near(m.peers[0].rate.rx, 1000) && near(m.peers[1].rate.rx, 3000));
	CHECK(m.rx == 4000 && m.tx == 100);

	// a poll within the second keeps the peers' rates
	m.update(status("connected", {up("a", 1100, 100), up("b", 3000, 0)}), 11400);
	CHECK(near(m.peers[0].rate.rx, 1000) && near(m.rate.rx, 4000));

	// three seconds late: three samples at the average
	m.update(status("connected", {up("a", 7000, 100), up("b", 3000, 0)}), 14000);
	CHECK(m.history.size() == 4);
	CHECK(near(m.history.back().rx, 2000) && near(m.history[1].rx, 2000));
	CHECK(near(m.peak.rx, 4000) && near(m.peak.tx, 100));

	// b went down and came up again: its counters start over
	m.update(status("connected", {up("a", 7000, 100),
				      "b kind=server state=down retry=5"}),
		 15000);
	CHECK(near(m.rate.rx, 0) && m.peers_up() == 1 && m.rx == 7000);
	m.update(status("connected", {up("a", 7000, 100), up("b", 200, 0)}), 16000);
	CHECK(near(m.peers[1].rate.rx, 200) && near(m.rate.rx, 200));

	// a minute at most
	m.update(status("connected", {up("a", 7000, 100), up("b", 200, 0)}), 200000);
	CHECK(m.history.size() == model::Model::HISTORY);
	CHECK(near(m.peak.rx, 0));

	// disconnected, then a new session: a new graph
	m.update(status("disconnected", {}), 201000);
	CHECK(m.history.empty() && near(m.rate.rx, 0));
	m.update(status("connecting", {}), 202000);
	m.update(status("connected", {up("a", 5000, 0)}), 203000);
	m.update(status("connected", {up("a", 6000, 0)}), 204000);
	CHECK(m.history.size() == 2 && near(m.history[0].rx, 5000) && near(m.rate.rx, 1000));
}

// uvpn reads the counters every 2 s; we ask every second, and the service
// says how old they are: a steady rate stays steady
void test_stats_age()
{
	auto at = [](const std::string &name, uint64_t rx, int age) {
		return up(name, rx, 0) + " stats-age=" + std::to_string(age);
	};
	model::Model m;
	m.update(status("connected", {at("a", 0, 300)}), 10000);	// read at 9700
	m.update(status("connected", {at("a", 0, 1300)}), 11000);	// the same
	m.update(status("connected", {at("a", 2000, 300)}), 12000);	// read at 11700
	CHECK(near(m.rate.rx, 1000));
	m.update(status("connected", {at("a", 2000, 1300)}), 13000);	// held, not 0
	CHECK(near(m.rate.rx, 1000));
	m.update(status("connected", {at("a", 4000, 300)}), 14000);	// not 2000
	CHECK(near(m.rate.rx, 1000));
	CHECK(near(m.peak.rx, 1000));
	// a reading 2.5 s after the last: over 2.5 s
	m.update(status("connected", {at("a", 4000, 1300)}), 15000);
	m.update(status("connected", {at("a", 9000, 800)}), 17000);	// read at 16200
	CHECK(near(m.rate.rx, 2000));
	// no reading for over 5 s: no rate
	m.update(status("connected", {at("a", 9000, 5800)}), 22000);
	CHECK(near(m.rate.rx, 0));
}

void test_format()
{
	CHECK(format::rate(0) == "0 B/s");
	CHECK(format::rate(999) == "999 B/s");
	CHECK(format::rate(867328) == "847 KB/s");
	CHECK(format::rate(5.1 * 1024 * 1024) == "5.1 MB/s");
	CHECK(format::bytes(25690112) == "24.5 MB");
	CHECK(format::bytes(512) == "512 B");
	CHECK(format::duration(42) == "0:42");
	CHECK(format::duration(4284) == "1:11:24");
	CHECK(format::duration(-3) == "0:00");

	model::Peer p = model::parse_peer("s kind=server state=up dns=1.1.1.1");
	auto all = [](const std::string &) { return true; };
	CHECK(format::dns(p, all) == "DNS 1.1.1.1 for all names");
	CHECK(format::dns(model::parse_peer("s state=up"), all).empty());

	// two servers at most; the domains that fit, the first one always
	p = model::parse_peer("s state=up dns=10.0.0.1,10.0.0.2,fd::1,fd::2 domains=a.vpn,b.vpn,longer.example.vpn");
	CHECK(format::dns(p, all) == "DNS 10.0.0.1, 10.0.0.2 +2 for a.vpn, b.vpn, longer.example.vpn");
	auto short_ = [](const std::string &l) { return l.size() <= 52; };
	CHECK(format::dns(p, short_) == "DNS 10.0.0.1, 10.0.0.2 +2 for a.vpn, b.vpn  +1 more");
	auto none = [](const std::string &) { return false; };
	CHECK(format::dns(p, none) == "DNS 10.0.0.1, 10.0.0.2 +2 for a.vpn  +2 more");
	CHECK(format::dns_full(p) == "10.0.0.1\n10.0.0.2\nfd::1\nfd::2\nfor:\n  a.vpn\n  b.vpn\n  longer.example.vpn");

	CHECK(format::tag(model::parse_peer("s kind=server state=up redirect=1 domains=x")) == "FULL TUNNEL");
	CHECK(format::tag(model::parse_peer("s kind=server state=up domains=x")) == "SPLIT TUNNEL");
	CHECK(format::tag(model::parse_peer("s kind=server state=up dns=1.1.1.1")) == "SPLIT TUNNEL");
	CHECK(format::tag(model::parse_peer("m kind=mesh state=up")) == "MESH");
	CHECK(format::tag(model::parse_peer("s kind=server state=down")).empty());
	CHECK(format::state(model::parse_peer("m kind=mesh state=down retry=7")) == "retry in 7 s");
	CHECK(format::name(model::parse_peer("profile kind=server state=up"), "work") == "work");
	CHECK(format::name(model::parse_peer("nas kind=mesh state=up"), "work") == "nas");

	model::Model m;
	proto::Msg st = status("connected", {up("profile", 0, 0) + " redirect=1", up("b", 0, 0)});
	m.update(st.set("dns-block", "1"), 1000);
	CHECK(format::banner(m) == "Full tunnel via work \xc2\xb7 DNS locked to the tunnel");
	m.update(status("connected", {up("b", 0, 0)}), 2000);
	CHECK(format::banner(m).empty());

	std::vector<model::Peer> peers;
	for (const char *l : {"zed kind=mesh state=down", "nas kind=mesh state=up",
			      "b kind=server state=up", "c kind=server state=up redirect=1",
			      "ci kind=mesh state=connecting", "a kind=server state=up"})
		peers.push_back(model::parse_peer(l));
	std::string order;
	for (auto *q : format::sorted(peers))
		order += q->name + " ";
	CHECK(order == "c a b nas ci zed ");
}

} // namespace

int main()
{
	test_parse();
	test_rates();
	test_stats_age();
	test_format();
	printf("%d checks, %d failed\n", g_checks, g_failed);
	return g_failed ? 1 : 0;
}
