// SPDX-License-Identifier: MPL-2.0
// Unit tests for the GUI's model (gui/model.h): parsing the status, and the
// rates, peaks and graph it derives from polls.  Run by "meson test".
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "format.h"
#include "map_sim.h"
#include "model.h"
#include "managed.h"
#include "motion.h"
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
	// uvpn always plans the next attempt: 0 is now, or a name lookup
	CHECK(format::state(model::parse_peer("m kind=server state=down retry=0")) ==
	      "retrying\xe2\x80\xa6");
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

// The map: bodies come and go with the status, settle where they rest, and
// carry the routes and DNS the status gives
void test_map()
{
	model::Model m;
	m.update(status("connected", {"profile kind=server state=up vpn4=10.8.0.1 rx=0 tx=0 "
				      "dns=10.8.0.53 domains=corp.example,fi.corp.example "
				      "routes=10.20.0.0/16,10.21.0.0/16",
				      "lab kind=mesh state=connecting",
				      "edge kind=server state=up redirect=1 dns=10.9.0.1"}),
		 1000);
	CHECK(m.peers[0].routes.size() == 2 && m.peers[0].routes[1] == "10.21.0.0/16");
	CHECK(m.peers[1].routes.empty());

	map::Sim s;
	s.update(m);
	CHECK(s.connected && s.bodies.size() == 3);
	CHECK(s.bodies[0].label == "work"); // the profile's own server: the profile's name
	CHECK(!s.bodies[0].all_names && s.bodies[2].all_names && s.bodies[2].redirect);
	uint32_t lab = s.bodies[1].id;
	// it settles: the one up at its distance, the one carrying all traffic
	// nearer; nothing flies off
	for (int i = 0; i < 1200; i++)
		s.step(1 / 60.0f, false);
	auto dist = [&](const map::Body &b) { return hypotf(b.p.x - s.client.x, b.p.y - s.client.y); };
	CHECK(dist(s.bodies[0]) > 200 && dist(s.bodies[0]) < 330);
	CHECK(dist(s.bodies[2]) < dist(s.bodies[0]));
	CHECK(s.bodies[0].alpha > 0.95f);
	// what is under the mouse
	CHECK(s.pick(s.client).what == map::Sim::What::client);
	CHECK(s.pick(s.bodies[0].p).what == map::Sim::What::body && s.pick(s.bodies[0].p).id == s.bodies[0].id);
	CHECK(s.pick({5000, 5000}).what == map::Sim::What::none);
	// held, it stays where the mouse is; let go, it comes back
	map::Vec far = {900, 900};
	s.hold(s.bodies[0].id, far);
	s.step(0.1f, false);
	CHECK(s.bodies[0].p.x == 900 && s.bodies[0].p.y == 900);
	s.release(s.bodies[0].id, {});
	for (int i = 0; i < 1200; i++)
		s.step(1 / 60.0f, false);
	CHECK(dist(s.bodies[0]) < 330);

	// traffic: particles, as many as the rate calls for, and no more than the cap
	m.update(status("connected", {"profile kind=server state=up rx=0 tx=0",
				      "lab kind=mesh state=up rx=0 tx=0"}),
		 2000);
	m.update(status("connected", {"profile kind=server state=up rx=50000000 tx=1000000",
				      "lab kind=mesh state=up rx=0 tx=0"}),
		 3000);
	s.update(m);
	for (int i = 0; i < 120; i++)
		s.step(1 / 60.0f, true);
	CHECK(!s.particles.empty() && s.particles.size() <= map::Sim::MAX_PARTICLES);
	bool from_lab = false;
	for (auto &q : s.particles)
		from_lab |= q.body == lab;
	CHECK(!from_lab); // no traffic, no sparks
	// edge left the status: it fades and goes
	for (int i = 0; i < 600; i++)
		s.step(1 / 60.0f, true);
	CHECK(s.bodies.size() == 2);

	// a belt past a few routes, and it can be pointed at
	std::string many = "profile kind=server state=up routes=";
	for (int i = 0; i < 12; i++)
		many += (i ? "," : "") + std::string("10.100.") + std::to_string(i) + ".0/24";
	m.update(status("connected", {many}), 4000);
	s.update(m);
	for (int i = 0; i < 600; i++)
		s.step(1 / 60.0f, false);
	const map::Body &b = s.bodies[0];
	float R = s.orbits(b).routes;
	CHECK(b.peer.routes.size() == 12);
	// on the belt's long axis, tilted as drawn
	map::Vec on = {b.p.x + cosf(0.45f) * R, b.p.y + sinf(0.45f) * R};
	CHECK(s.pick(on).what == map::Sim::What::belt);

	// disconnected: everything goes
	m.update(status("disconnected", {}), 5000);
	s.update(m);
	CHECK(!s.connected);
	for (int i = 0; i < 900; i++)
		s.step(1 / 60.0f, true);
	CHECK(s.bodies.empty() && s.particles.empty());

	// left open for a week: the clock still moves by each frame
	s.t = 7 * 86400.0;
	double before = s.t;
	s.step(1 / 60.0f, true);
	CHECK(s.t - before > 0.016 && s.t - before < 0.017);
}

// What servers say, as the window shows it
void test_clean()
{
	using model::clean;
	CHECK(clean("plain", 64) == "plain");
	CHECK(clean("a\x01" "b\x7f" "c\td", 64) == "abc d");       // controls go, a tab is a space
	CHECK(clean("one\ntwo", 64) == "onetwo");                    // no newline in a label
	CHECK(clean("one\ntwo", 64, true) == "one\ntwo");             // but in a message
	CHECK(clean("x\xe2\x80\xae" "moc.live", 64) == "xmoc.live"); // U+202E, right-to-left override
	CHECK(clean("a\xe2\x80\x8b" "b", 64) == "ab");                // U+200B, zero width
	CHECK(clean("\xc2\x85" "c", 64) == "c");                      // U+0085, a C1 control
	CHECK(clean("caf\xc3\xa9", 64) == "caf\xc3\xa9");             // é stays
	CHECK(clean("\xff" "a\xc0\xaf", 64) == "\xef\xbf\xbd" "a\xef\xbf\xbd\xef\xbf\xbd"); // bad UTF-8
	CHECK(clean("abcdef", 3) == "abc\xe2\x80\xa6");               // cut, with …
	CHECK(clean("abc", 3) == "abc");

	// a peer: its fields and lists cleaned and capped
	std::string domains;
	for (int i = 0; i < 100; i++)
		domains += (i ? "," : "") + std::string("d") + std::to_string(i) + ".vpn";
	model::Peer p = model::parse_peer("ev\xe2\x80\xaeil kind=server remote=h\x1bost:1194 domains=" +
					  domains);
	CHECK(p.name == "evil" && p.remote == "host:1194");
	CHECK(p.domains.size() == model::MAX_ITEMS && p.domains[0] == "d0.vpn");
}

// Busy peers share the particles: none takes them all
void test_map_share()
{
	model::Model m;
	std::vector<std::string> zero, busy;
	for (int i = 0; i < 10; i++) {
		std::string n = "p" + std::to_string(i);
		zero.push_back(n + " kind=mesh state=up rx=0 tx=0");
		busy.push_back(n + " kind=mesh state=up rx=900000000 tx=900000000");
	}
	Msg a = status("connected", {}), b = status("connected", {});
	for (auto &l : zero)
		a.set("peer", l);
	for (auto &l : busy)
		b.set("peer", l);
	m.update(a, 1000);
	m.update(b, 2000);
	map::Sim s;
	s.update(m);
	for (int i = 0; i < 600; i++)
		s.step(1 / 60.0f, true);
	size_t share = map::Sim::MAX_PARTICLES / 10, most = 0, least = SIZE_MAX;
	for (auto &body : s.bodies) {
		size_t n = 0;
		for (auto &q : s.particles)
			n += q.body == body.id;
		most = std::max(most, n);
		least = std::min(least, n);
	}
	CHECK(s.particles.size() <= map::Sim::MAX_PARTICLES);
	CHECK(most <= share && least > 0);
}

// --- the status contract's test vectors (uvpn: docs/STATUS.md) ----------
//
// test/vectors/clean.json, peer.json and managed.json in the uvpn
// submodule; meson passes their folder in UVPN_VECTORS.  Every GUI of
// uvpn's runs the same cases.

namespace {

// Just enough JSON for the vectors: objects, arrays, strings (\uXXXX and
// surrogate pairs too), numbers as text, true, false, null
struct Json {
	enum Kind { NUL, BOOL, NUM, STR, ARR, OBJ } kind = NUL;
	bool b = false;
	std::string s; // STR, or NUM as written
	std::vector<Json> a;
	std::map<std::string, Json> o;

	const Json &operator[](const std::string &k) const
	{
		static const Json none;
		auto it = o.find(k);
		return it == o.end() ? none : it->second;
	}
	bool has(const std::string &k) const { return o.count(k) != 0; }
};

struct JsonReader {
	const std::string &t;
	size_t i = 0;
	bool bad = false;

	void ws()
	{
		while (i < t.size() && strchr(" \t\r\n", t[i]))
			i++;
	}
	bool eat(char c)
	{
		ws();
		if (i < t.size() && t[i] == c) {
			i++;
			return true;
		}
		return false;
	}
	uint32_t hex4()
	{
		if (i + 4 > t.size()) {
			bad = true;
			return 0;
		}
		uint32_t v = (uint32_t)strtoul(t.substr(i, 4).c_str(), nullptr, 16);
		i += 4;
		return v;
	}
	static void put(std::string &o, uint32_t c)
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
	std::string str()
	{
		std::string o;
		while (i < t.size() && t[i] != '"') {
			char c = t[i++];
			if (c != '\\') {
				o += c;
				continue;
			}
			if (i >= t.size())
				break;
			c = t[i++];
			switch (c) {
			case 'n': o += '\n'; break;
			case 't': o += '\t'; break;
			case 'r': o += '\r'; break;
			case 'b': o += '\b'; break;
			case 'f': o += '\f'; break;
			case 'u': {
				uint32_t u = hex4();
				if (u >= 0xd800 && u < 0xdc00 && t.compare(i, 2, "\\u") == 0) {
					i += 2;
					u = 0x10000 + ((u - 0xd800) << 10) + (hex4() - 0xdc00);
				}
				put(o, u);
				break;
			}
			default: o += c;
			}
		}
		if (i >= t.size())
			bad = true;
		i++;
		return o;
	}
	Json value()
	{
		Json v;
		ws();
		if (i >= t.size()) {
			bad = true;
		} else if (eat('{')) {
			v.kind = Json::OBJ;
			if (eat('}'))
				return v;
			do {
				if (!eat('"')) {
					bad = true;
					break;
				}
				std::string k = str();
				if (!eat(':')) {
					bad = true;
					break;
				}
				v.o[k] = value();
			} while (eat(','));
			bad |= !eat('}');
		} else if (eat('[')) {
			v.kind = Json::ARR;
			if (eat(']'))
				return v;
			do
				v.a.push_back(value());
			while (eat(','));
			bad |= !eat(']');
		} else if (eat('"')) {
			v.kind = Json::STR;
			v.s = str();
		} else if (t.compare(i, 4, "true") == 0) {
			v.kind = Json::BOOL;
			v.b = true;
			i += 4;
		} else if (t.compare(i, 5, "false") == 0) {
			v.kind = Json::BOOL;
			i += 5;
		} else if (t.compare(i, 4, "null") == 0) {
			i += 4;
		} else {
			v.kind = Json::NUM;
			while (i < t.size() && strchr("+-.0123456789eE", t[i]))
				v.s += t[i++];
			bad |= v.s.empty();
		}
		return v;
	}
};

// The cases of @file in uvpn's vectors (UVPN_VECTORS); none, and a failed
// check, if it cannot be read
std::vector<Json> vector_cases(const char *file)
{
	const char *dir = getenv("UVPN_VECTORS");
	std::string path = std::string(dir ? dir : "UVPN_VECTORS") + "/" + file;
	std::ifstream f(path, std::ios::binary);
	std::stringstream ss;
	ss << f.rdbuf();
	std::string text = ss.str();
	JsonReader r{text};
	Json j = r.value();
	bool ok = dir && f && !r.bad && j["cases"].kind == Json::ARR && !j["cases"].a.empty();
	if (!ok)
		fprintf(stderr, "cannot read the contract's vectors at %s\n", path.c_str());
	CHECK(ok);
	return ok ? j["cases"].a : std::vector<Json>{};
}

std::string unhex(const std::string &h)
{
	std::string s;
	for (size_t i = 0; i + 1 < h.size(); i += 2)
		s += (char)strtoul(h.substr(i, 2).c_str(), nullptr, 16);
	return s;
}

} // namespace

void test_clean_vectors()
{
	for (auto &c : vector_cases("clean.json")) {
		std::string got = model::clean(unhex(c["in_hex"].s),
					       strtoul(c["max"].s.c_str(), nullptr, 10), c["lines"].b);
		if (got != c["out"].s)
			fprintf(stderr, "clean.json: \"%s\" differs\n", c["name"].s.c_str());
		CHECK(got == c["out"].s);
	}
}

// GUI-CONTRACT.md's managed screens: each case's steps, in order, against
// one model
void test_managed_vectors()
{
	for (auto &c : vector_cases("managed.json")) {
		model::Model m;
		uint64_t now = 1000;
		int step = 0;
		for (auto &s : c["steps"].a) {
			step++;
			proto::Msg st;
			if (s["status"].kind == Json::NUL) {
				st.set("ok", "0").set("error", s["error"].s);
			} else {
				st.set("ok", "1");
				for (auto &kv : s["status"].o) {
					if (kv.second.kind == Json::ARR)
						for (auto &x : kv.second.a)
							st.set(kv.first, x.s);
					else
						st.set(kv.first, kv.second.s);
				}
			}
			m.update(st, now += 1000);
			managed::View v = managed::view(m);
			const Json &e = s["expect"];
			std::vector<std::string> buttons;
			for (auto &b : e["buttons"].a)
				buttons.push_back(b.s);
			bool same = managed::name(v.screen) == e["screen"].s && v.line == e["line"].s &&
				    v.under == e["under"].s && v.buttons == buttons;
			if (!same)
				fprintf(stderr, "managed.json: \"%s\", step %d: %s, line '%s'\n",
					c["name"].s.c_str(), step, managed::name(v.screen), v.line.c_str());
			CHECK(same);
		}
	}
}

void test_peer_vectors()
{
	for (auto &c : vector_cases("peer.json")) {
		model::Peer p = model::parse_peer(c["line"].s);
		const Json &e = c["expect"];
		auto text = [&](const char *k) { return e[k].s; };
		auto num = [&](const char *k, long long none) {
			return e.has(k) ? strtoll(e[k].s.c_str(), nullptr, 10) : none;
		};
		auto list = [&](const char *k) {
			std::vector<std::string> v;
			for (auto &x : e[k].a)
				v.push_back(x.s);
			return v;
		};
		bool same = p.name == text("name") && p.kind == text("kind") &&
			    p.state == text("state") && p.remote == text("remote") &&
			    p.proto == text("proto") && p.addr == text("addr") &&
			    p.vpn4 == text("vpn4") && p.vpn6 == text("vpn6") &&
			    (long long)p.rx == num("rx", 0) && (long long)p.tx == num("tx", 0) &&
			    p.stats_age == num("stats_age", -1) && p.retry == num("retry", -1) &&
			    p.uptime == num("uptime", -1) && p.redirect == e["redirect"].b &&
			    p.dns == list("dns") && p.domains == list("domains") &&
			    p.routes == list("routes");
		if (!same)
			fprintf(stderr, "peer.json: \"%s\" differs\n", c["name"].s.c_str());
		CHECK(same);
	}
}

// A rate counts as measured after two of uvpn's readings, never one
// against the 0 a peer came up from
// Samples keep to a grid of whole seconds whatever the polls' jitter: the
// graph scrolls by the time since the last, so it must not stall
void test_sample_grid()
{
	model::Model m;
	uint64_t now = 10000;
	m.update(status("connected", {up("a", 0, 0)}), now);
	CHECK(m.sampled_at() == 10000);
	// polls a little early and a little late, as the timer and the service
	// make them: every one is a sample, a second after the last
	int jitter[] = {984, 1016, 999, 985, 1015, 1000, 990, 1010};
	uint64_t rx = 0;
	for (int j : jitter) {
		now += j;
		rx += 1000;
		size_t before = m.history.size();
		m.update(status("connected", {up("a", rx, 0)}), now);
		CHECK(m.history.size() == before + 1);
	}
	CHECK(m.sampled_at() == 18000 && now == 17999);
	// a poll half a second late: one sample, still on the grid
	now += 1500;
	m.update(status("connected", {up("a", rx, 0)}), now);
	CHECK(m.history.size() == 9 && m.sampled_at() == 19000);
	// a poll within the second: none
	now += 400;
	m.update(status("connected", {up("a", rx, 0)}), now);
	CHECK(m.history.size() == 9 && m.sampled_at() == 19000);
	// a gap of seconds: one a second missed, then from now
	now += 4000;
	m.update(status("connected", {up("a", rx, 0)}), now);
	CHECK(m.history.size() == 13 && m.sampled_at() == now);
}

void test_rated()
{
	auto at = [](const std::string &name, uint64_t rx, int age) {
		return up(name, rx, 0) + " stats-age=" + std::to_string(age);
	};
	model::Model m;
	m.update(status("connected", {at("a", 0, 300)}), 10000); // the first reading
	CHECK(!m.peers[0].rated && !m.rated);
	m.update(status("connected", {at("a", 0, 1300)}), 11000); // still the same one
	CHECK(!m.peers[0].rated && !m.rated);
	m.update(status("connected", {at("a", 2000, 300)}), 12000); // a second
	CHECK(m.peers[0].rated && m.rated && near(m.rate.rx, 1000));

	// b came up since the last sample: its first reading is against 0,
	// and not new enough to count (read at 12200, the sample at 12000)
	m.update(status("connected", {at("a", 2000, 1300), at("b", 500, 800)}), 13000);
	CHECK(!m.peers[1].rated && m.rated);
	// a new reading, but still against that 0, carried over
	m.update(status("connected", {at("a", 4000, 300), at("b", 700, 300)}), 14000);
	CHECK(!m.peers[1].rated);
	// against its own reading now
	m.update(status("connected", {at("a", 4000, 1300), at("b", 1700, 300)}), 15000);
	CHECK(m.peers[1].rated && near(m.peers[1].rate.rx, 1000));
	// a poll between readings keeps it
	m.update(status("connected", {at("a", 4000, 2300), at("b", 1700, 1300)}), 16000);
	CHECK(m.peers[1].rated);

	// down, and up again: measuring again
	m.update(status("connected", {at("a", 4000, 3300), "b kind=server state=down retry=5"}), 17000);
	CHECK(!m.peers[1].rated);
	m.update(status("connected", {at("a", 4000, 4300), at("b", 100, 300)}), 18000);
	CHECK(!m.peers[1].rated);

	// a session that starts over has nothing measured
	m.update(status("disconnected", {}), 19000);
	m.update(status("connected", {at("a", 0, 300)}), 20000);
	CHECK(!m.rated && !m.peers[0].rated);
}

void test_motion()
{
	using namespace motion;
	CHECK(ease(0) == 0 && ease(1) == 1 && ease(-1) == 0 && ease(2) == 1);
	CHECK(near(ease(0.5), 0.875));
	CHECK(progress(1000, 0, 1000) == 1 && progress(1000, 400, 900) == 0);
	CHECK(progress(1000, 400, 1400) == 1);

	// a number rolls from where it is to the new value
	Tween t;
	t.set(100, 0, true); // the first value: there at once
	CHECK(t.value(0) == 100 && !t.moving(0));
	t.set(200, 1000, true);
	CHECK(t.value(1000) == 100 && t.moving(1000));
	CHECK(t.value(1200) > 150 && t.value(1200) < 200);
	CHECK(t.value(1400) == 200 && !t.moving(1400));
	t.set(300, 2000, true);
	t.set(400, 2200, true); // changed midway: from where it had got to
	CHECK(t.value(2200) > 200 && t.value(2200) < 300);
	CHECK(t.value(2600) == 400);
	t.set(400, 2700, true); // the same value: nothing starts again
	CHECK(!t.moving(2700));
	t.set(0, 3000, false); // no animation: there at once
	CHECK(t.value(3000) == 0 && !t.moving(3000));

	// rows: in groups, at most every 1.5 s; rows that come or go at once
	Order o;
	using V = std::vector<std::string>;
	CHECK(!o.apply({"a", "b"}, 0) && o.shown() == V({"a", "b"}));
	CHECK(!o.apply({"b", "a"}, 100) && o.waiting() && o.shown() == V({"a", "b"}));
	CHECK(!o.apply({"b", "a"}, 1499) && o.shown() == V({"a", "b"}));
	CHECK(o.apply({"b", "a"}, 1500) && !o.waiting() && o.shown() == V({"b", "a"}));
	CHECK(!o.apply({"b", "a"}, 1600)); // the same: nothing to do
	CHECK(!o.apply({"c", "b", "a"}, 1700) && o.shown() == V({"c", "b", "a"})); // c came
	CHECK(!o.apply({"b", "c", "a"}, 1800) && o.waiting());
	CHECK(o.apply({"b", "c", "a"}, 3200) && o.shown() == V({"b", "c", "a"}));
	CHECK(!o.apply({"a", "b"}, 3300) && o.shown() == V({"a", "b"})); // c went
	// a change that comes back before its turn never moves anything
	CHECK(!o.apply({"b", "a"}, 3400) && o.waiting());
	CHECK(!o.apply({"a", "b"}, 3500) && !o.waiting() && o.shown() == V({"a", "b"}));

	// the height: once it has held still for 200 ms
	Settle s;
	double h = 0;
	CHECK(!s.settled(0, &h) && !s.waiting(0));
	s.set(500, 1000);
	CHECK(!s.settled(1100, &h) && s.waiting(1100) && h == 0);
	s.set(560, 1150); // still changing
	CHECK(!s.settled(1300, &h) && s.waiting(1300));
	s.set(560, 1300); // the same: the wait goes on from 1150
	CHECK(s.settled(1350, &h) && h == 560 && !s.waiting(1350));
}

int main()
{
	test_parse();
	test_rates();
	test_stats_age();
	test_format();
	test_map();
	test_clean();
	test_map_share();
	test_clean_vectors();
	test_peer_vectors();
	test_managed_vectors();
	test_rated();
	test_sample_grid();
	test_motion();
	printf("%d checks, %d failed\n", g_checks, g_failed);
	return g_failed ? 1 : 0;
}
