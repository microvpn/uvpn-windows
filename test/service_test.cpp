// SPDX-License-Identifier: MPL-2.0
// Unit tests for uvpn-service: what it takes from uvpn (Helper, which
// assumes uvpn is compromised), from users (profiles and their names), the
// message format both use, and how a server's way out of the machine
// follows the network (wayout, NetWatch), and the disk encryption read
// for the provider (Disk).  Run by "meson test".
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <atomic>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "disk.h"
#include "helper.h"
#include "netops.h"
#include "netwatch.h"
#include "profiles.h"
#include "rdp.h"
#include "seat.h"
#include "proto.h"
#include "wayout.h"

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

#define CHECK_EQ(a, b)                                                                     \
	do {                                                                               \
		g_checks++;                                                                \
		auto va_ = (a);                                                            \
		auto vb_ = (b);                                                            \
		if (!(va_ == vb_)) {                                                       \
			g_failed++;                                                        \
			fprintf(stderr, "%s:%d: %s == %s failed: '%s' vs '%s'\n", __FILE__, \
				__LINE__, #a, #b, std::string(va_).c_str(),                \
				std::string(vb_).c_str());                                 \
		}                                                                          \
	} while (0)

std::string str(const SOCKADDR_INET &a)
{
	char s[INET6_ADDRSTRLEN] = "";
	if (a.si_family == AF_INET)
		InetNtopA(AF_INET, &a.Ipv4.sin_addr, s, sizeof(s));
	else
		InetNtopA(AF_INET6, &a.Ipv6.sin6_addr, s, sizeof(s));
	return s;
}

// ---------------------------------------------------------------------
// A NetOps that records what it is asked, and fails a call when told to

struct FakeNet : NetOps {
	bool up = true;
	std::string fail_on; // a call starting with this fails
	std::vector<std::string> calls;
	int settled = 0;

	DWORD did(const std::string &c)
	{
		calls.push_back(c);
		return !fail_on.empty() && c.rfind(fail_on, 0) == 0 ? ERROR_ACCESS_DENIED
								    : NO_ERROR;
	}
	static std::string pm(bool add) { return add ? "+" : "-"; }

	bool active() const override { return up; }
	IfInfo ifinfo() const override { return {"uvpn", 7, 1420}; }
	DWORD addr(bool add, const SOCKADDR_INET &a, int prefix) override
	{
		return did(pm(add) + "addr " + str(a) + "/" + std::to_string(prefix));
	}
	DWORD bypass(bool add, const SOCKADDR_INET &a) override
	{
		return did(pm(add) + "bypass " + str(a));
	}
	DWORD route(bool add, const SOCKADDR_INET &dst, int prefix,
		    const SOCKADDR_INET *gw) override
	{
		return did(pm(add) + "route " + str(dst) + "/" + std::to_string(prefix) +
			   (gw ? " via " + str(*gw) : ""));
	}
	DWORD redirect(bool add, bool v6, const SOCKADDR_INET *gw) override
	{
		return did(pm(add) + "redirect " + (v6 ? "6" : "4") +
			   (gw ? " via " + str(*gw) : ""));
	}
	DWORD dns(bool add, const std::vector<std::string> &servers,
		  const std::vector<std::string> &domains) override
	{
		std::string c = pm(add) + "dns";
		for (auto &x : servers)
			c += " " + x;
		for (auto &d : domains)
			c += " " + d;
		return did(c);
	}
	DWORD dns_block(bool add) override { return did(pm(add) + "dns-block"); }
	void settle() override { settled++; }
};

// A helper with a session, after hello
struct Rig {
	FakeNet net;
	std::vector<Msg> notices;
	Helper h{net, [this](const Msg &m) { notices.push_back(m); }};
	int id = 0;

	// @text: "op=...\nkey=value\n...", without the id
	Msg send(const std::string &text)
	{
		return h.handle(Msg::decode("id=" + std::to_string(++id) + "\n" + text));
	}
	// The errno of the reply, or "ok"
	std::string run(const std::string &text)
	{
		Msg r = send(text);
		return r.get("status") == "ok" ? "ok" : r.get("errno");
	}
	// A net-set of @records ("key=value\n" each): the reply's changed=, or
	// its errno; the calls it made are in net.calls
	std::string set(const std::string &records)
	{
		net.calls.clear();
		Msg r = send("op=net-set\n" + records);
		return r.get("status") == "ok" ? r.get("changed") : r.get("errno");
	}
	Rig(bool hello = true)
	{
		if (hello)
			send("op=hello\nversion=3\n");
	}
};

std::string calls(const FakeNet &n)
{
	std::string s;
	for (auto &c : n.calls)
		s += (s.empty() ? "" : "; ") + c;
	return s;
}

// ---------------------------------------------------------------------

void test_msg()
{
	Msg m;
	m.set("a", "1").set("b", "x=y").set("a", "2");
	m.body = "line 1\nline 2\n";
	Msg d = Msg::decode(m.encode());
	CHECK_EQ(d.get("a"), "1");
	CHECK_EQ(d.all("a").size() == 2 ? d.all("a")[1] : "", "2");
	CHECK_EQ(d.get("b"), "x=y");
	CHECK_EQ(d.body, "line 1\nline 2\n");

	// a value cannot carry a line of its own: no smuggled keys
	Msg evil;
	evil.set("text", "hi\nop=dns-set\r\nname=x");
	Msg e = Msg::decode(evil.encode());
	CHECK_EQ(e.fields.size() == 1 ? e.fields[0].first : "", "text");
	CHECK(e.get("op").empty());

	// CRLF lines, a key without '=', the first empty line starts the body
	Msg c = Msg::decode("k=v\r\nflag\r\n\r\nbody\n\nmore");
	CHECK_EQ(c.get("k"), "v");
	CHECK(c.fields.size() == 2 && c.fields[1].first == "flag");
	CHECK_EQ(c.body, "body\n\nmore");
}

void test_helper_basics()
{
	{
		Rig r(false);
		CHECK_EQ(r.run("op=net-set\naddr=10.8.0.2/24\n"), "EINVAL"); // hello first
		CHECK_EQ(r.run("op=hello\nversion=2\n"), "EINVAL");
		CHECK_EQ(r.run("op=hello\nversion=4\n"), "EINVAL");
		Msg h = r.send("op=hello\nversion=3\n");
		CHECK_EQ(h.get("status"), "ok");
		CHECK_EQ(h.get("version"), "3");
		CHECK_EQ(h.get("ifname"), "uvpn");
		CHECK_EQ(h.get("ifindex"), "7");
		CHECK_EQ(h.get("mtu"), "1420");
		CHECK(r.net.calls.empty());
	}
	{
		Rig r;
		// the id comes back, and must be a number
		CHECK_EQ(r.h.handle(Msg::decode("id=42\nop=net-set\n")).get("id"), "42");
		CHECK_EQ(r.h.handle(Msg::decode("id=x\nop=net-set\n")).get("errno"), "EINVAL");
		CHECK_EQ(r.h.handle(Msg::decode("op=net-set\n")).get("errno"), "EINVAL");
		CHECK_EQ(r.h.handle(Msg::decode("id=1234567\nop=net-set\n")).get("errno"),
			 "EINVAL");
		CHECK_EQ(r.run("op=frobnicate\n"), "EINVAL");
		// protocol 2's operations are gone
		for (const char *op : {"link-up", "mtu", "addr-add", "route-add", "redirect-on",
				       "dns-set", "dns-block"})
			CHECK_EQ(r.run(std::string("op=") + op + "\n"), "EINVAL");
		CHECK(r.net.calls.empty());
		// no session: nothing to act on
		r.net.up = false;
		CHECK_EQ(r.run("op=net-set\n"), "EIO");
	}
}

// A set is taken whole: one bad record, and nothing of it is applied
void test_netset_refused()
{
	Rig r;
	const char *bad[] = {
		"frob=1\n",                                    // a key it does not know
		"addr=10.8.0.2\n",                             // no prefix
		"addr=10.8.0.2/24 \n",                         // not in its form
		"addr=127.0.0.1/8\n",                          // not unicast
		"addr=10.8.0.2/24\nroute=10.9.0.0/16 via 10.7.0.1\n", // gateway off the tunnel
		"addr=10.8.0.2/24\nroute=224.0.0.0/4 via 10.8.0.1\n", // wholly multicast
		"addr=10.8.0.2/24\nroute=10.9.0.1/16 via 10.8.0.1\n", // host bits
		"redirect=4 via 10.8.0.1\n",                   // no address of the family
		"addr=10.8.0.2/24\ndns=192.0.2.53\n",          // a DNS server outside
		"addr=10.8.0.2/24\ndns=10.8.0.1 a.example\ndns-block=1\n", // block, no all-names
		"addr=10.8.0.2/24\ndns=10.8.0.1 a.example\ndns=10.8.0.1 a.example\n",
	};
	for (const char *b : bad) {
		CHECK_EQ(r.set(b), "EINVAL");
		CHECK_EQ(calls(r.net), "");
	}
	CHECK_EQ(r.run("op=net-set\naddr=10.8.0.2/24\n\nbody"), "EINVAL");
	// none of it is in force: the next set adds all of its own
	CHECK_EQ(r.set("addr=10.8.0.2/24\n"), "1");
	CHECK_EQ(calls(r.net), "+addr 10.8.0.2/24");
}

// Records in order, the difference to what is in force, adds before removes
void test_netset_apply()
{
	Rig r;
	std::string first = "addr=10.8.0.2/24\naddr=fd00::2/64\nbypass=203.0.113.7\n"
			    "route=10.9.0.0/16 via 10.8.0.1\nredirect=4 via 10.8.0.1\n"
			    "dns=10.8.0.1\ndns-block=1\n";
	CHECK_EQ(r.set(first), "7");
	CHECK_EQ(calls(r.net), "+addr 10.8.0.2/24; +addr fd00::2/64; +bypass 203.0.113.7; "
			       "+route 10.9.0.0/16 via 10.8.0.1; +redirect 4 via 10.8.0.1; "
			       "+dns 10.8.0.1; +dns-block");
	CHECK(r.net.settled == 1);
	// the same set again: nothing to do
	CHECK_EQ(r.set(first), "0");
	CHECK_EQ(calls(r.net), "");
	// a split tunnel instead: the new adds, then removes in reverse
	CHECK_EQ(r.set("addr=10.8.0.2/24\naddr=fd00::2/64\nbypass=203.0.113.7\n"
		       "route=10.9.0.0/16 via 10.8.0.1\nroute=10.10.0.0/16 via 10.8.0.1\n"
		       "dns=10.8.0.1 corp.example\n"),
		 "5");
	CHECK_EQ(calls(r.net), "+route 10.10.0.0/16 via 10.8.0.1; +dns 10.8.0.1 corp.example; "
			       "-dns-block; -dns 10.8.0.1; -redirect 4 via 10.8.0.1");
	// a record of the same key replaces the one there: no remove
	CHECK_EQ(r.set("addr=10.8.0.2/24\naddr=fd00::2/64\nbypass=203.0.113.7\n"
		       "route=10.9.0.0/16 via 10.8.0.5\nroute=10.10.0.0/16 via 10.8.0.1\n"
		       "dns=10.8.0.1,10.8.0.5 corp.example\n"),
		 "2");
	CHECK_EQ(calls(r.net), "+route 10.9.0.0/16 via 10.8.0.5; +dns 10.8.0.1 10.8.0.5 corp.example");
	// the channel closes: nothing stays
	r.net.calls.clear();
	r.h.clear();
	CHECK_EQ(calls(r.net), "-dns 10.8.0.1 10.8.0.5 corp.example; "
			       "-route 10.10.0.0/16 via 10.8.0.1; -route 10.9.0.0/16 via 10.8.0.5; "
			       "-bypass 203.0.113.7; -addr fd00::2/64; -addr 10.8.0.2/24");
}

// A pushed route of any width goes in: a full tunnel by halves, IPv6's
// global and private ranges, next to a redirect with the same halves
void test_netset_wide()
{
	Rig r;
	CHECK_EQ(r.set("addr=10.8.0.2/24\naddr=fd00::2/64\n"
		       "route=0.0.0.0/1 via 10.8.0.1\nroute=128.0.0.0/1 via 10.8.0.1\n"
		       "route=2000::/3\nroute=fc00::/7\nredirect=4 via 10.8.0.1\n"),
		 "7");
	CHECK_EQ(calls(r.net), "+addr 10.8.0.2/24; +addr fd00::2/64; "
			       "+route 0.0.0.0/1 via 10.8.0.1; +route 128.0.0.0/1 via 10.8.0.1; "
			       "+route 2000::/3; +route fc00::/7; +redirect 4 via 10.8.0.1");
	// the redirect goes, the pushed halves stay
	CHECK_EQ(r.set("addr=10.8.0.2/24\naddr=fd00::2/64\n"
		       "route=0.0.0.0/1 via 10.8.0.1\nroute=128.0.0.0/1 via 10.8.0.1\n"
		       "route=2000::/3\nroute=fc00::/7\n"),
		 "1");
	CHECK_EQ(calls(r.net), "-redirect 4 via 10.8.0.1");
}

// A failed add stops the set: what went in stays, nothing is removed
void test_netset_partial()
{
	Rig r;
	CHECK_EQ(r.set("addr=10.8.0.2/24\nroute=10.9.0.0/16 via 10.8.0.1\n"), "2");
	r.net.fail_on = "+dns";
	r.net.calls.clear();
	Msg m = r.send("op=net-set\naddr=10.8.0.2/24\nroute=10.9.0.0/16 via 10.8.0.1\n"
		       "route=10.10.0.0/16 via 10.8.0.1\nredirect=4 via 10.8.0.1\ndns=10.8.0.1\n");
	CHECK_EQ(m.get("status"), "error");
	CHECK_EQ(m.get("errno"), "EIO");
	CHECK(m.get("message").find("DNS") != std::string::npos);
	CHECK_EQ(calls(r.net), "+route 10.10.0.0/16 via 10.8.0.1; +redirect 4 via 10.8.0.1; "
			       "+dns 10.8.0.1");
	// in force: the old set and the adds that went in, which the next set
	// (the session's settings gone) removes
	r.net.fail_on.clear();
	CHECK_EQ(r.set("addr=10.8.0.2/24\nroute=10.9.0.0/16 via 10.8.0.1\n"), "2");
	CHECK_EQ(calls(r.net), "-redirect 4 via 10.8.0.1; -route 10.10.0.0/16 via 10.8.0.1");
	// a failed remove stays in force, to be tried again
	r.net.fail_on = "-route";
	CHECK_EQ(r.set("addr=10.8.0.2/24\n"), "0");
	r.net.fail_on.clear();
	CHECK_EQ(r.set("addr=10.8.0.2/24\n"), "1");
	CHECK_EQ(calls(r.net), "-route 10.9.0.0/16 via 10.8.0.1");
}

void test_helper_notices()
{
	Rig r;
	// protocol 2's, gone: a peer's state is notice-peer's
	CHECK_EQ(r.run("op=notice-connected\nname=a\npeer=a\n"), "EINVAL");
	CHECK_EQ(r.run("op=notice-disconnected\nname=a\npeer=a\n"), "EINVAL");
	CHECK_EQ(r.run("op=notice-auth-pending\nname=bad name\nurl=https://a.example\n"),
		 "EINVAL");
	CHECK_EQ(r.run("op=notice-stats\npeer=a\nrx-bytes=12x\n"), "EINVAL");
	CHECK_EQ(r.run("op=notice-stats\npeer=a\nrx-bytes=123456789012345678901\n"), "EINVAL");
	CHECK_EQ(r.run("op=notice-stats\nrx-bytes=10\n"), "EINVAL"); // no total
	CHECK_EQ(r.run("op=notice-peer\npeer=a\nkind=bogus\nstate=up\n"), "EINVAL");
	CHECK_EQ(r.run("op=notice-peer\npeer=a\nkind=server\nstate=bogus\n"), "EINVAL");
	CHECK_EQ(r.run("op=notice-peer\npeer=a\nkind=server\nstate=up\nproto=sctp\n"), "EINVAL");
	CHECK_EQ(r.run("op=notice-peer\npeer=a\nkind=server\nstate=up\nvpn4=fd00::5\n"),
		 "EINVAL");
	CHECK_EQ(r.run("op=notice-peer\npeer=a\nkind=server\nstate=up\nvpn6=10.8.0.5\n"),
		 "EINVAL");
	CHECK_EQ(r.run("op=notice-peer\npeer=a\nkind=server\nstate=down\nretry=86401\n"),
		 "EINVAL");
	CHECK_EQ(r.run("op=notice-peer\nkind=server\nstate=up\n"), "EINVAL"); // no peer
	// a peer's settings, for the status
	CHECK_EQ(r.run("op=notice-peer\npeer=a\nkind=server\nstate=up\nredirect4=2\n"), "EINVAL");
	CHECK_EQ(r.run("op=notice-peer\npeer=a\nkind=server\nstate=up\nredirect=1\n"), "EINVAL");
	CHECK_EQ(r.run("op=notice-peer\npeer=a\nkind=server\nstate=up\ndns=10.8.0.1,\n"),
		 "EINVAL");
	CHECK_EQ(r.run("op=notice-peer\npeer=a\nkind=server\nstate=up\ndns=a.example\n"),
		 "EINVAL");
	CHECK_EQ(r.run("op=notice-peer\npeer=a\nkind=server\nstate=up\ndomains=a b\n"),
		 "EINVAL");
	CHECK_EQ(r.run("op=notice-peer\npeer=a\nkind=server\nstate=up\nroutes=10.9.0.0\n"),
		 "EINVAL");
	CHECK_EQ(r.run("op=notice-peer\npeer=a\nkind=server\nstate=up\nroutes=10.9.0.0/33\n"),
		 "EINVAL");
	CHECK(r.notices.empty()); // the refused ones go nowhere

	CHECK_EQ(r.run("op=notice-auth-pending\nname=a\npeer=a\nurl=https://a.example\n"
		       "timeout=60\n"),
		 "ok");
	CHECK_EQ(r.run("op=notice-stats\npeer=a\nrx-bytes=10\ntx-bytes=20\n"), "ok");
	CHECK_EQ(r.run("op=notice-peer\npeer=a\nkind=server\nstate=up\nproto=udp\n"
		       "addr=203.0.113.7\nvpn4=10.8.0.2\nvpn6=fd00::2\nremote=a.example:1194\n"
		       "redirect4=1\nredirect6=0\ndns=10.8.0.1,fd00::1\ndomains=corp.example,lab.example\n"
		       "routes=10.9.0.0/16,fd01::/64\n"),
		 "ok");
	CHECK_EQ(r.notices.size() == 3 ? r.notices[2].get("op") : "", "notice-peer");
	// notices change nothing on the system
	CHECK(r.net.calls.empty());
}

void test_valid_name()
{
	for (const char *n : {"corp", "Corp VPN-2_x.y", "a"})
		CHECK(valid_name(n));
	for (const char *n : {"", ".hidden", "trailing.", " lead", "trail ", "a/b", "a\\b",
			      "..\\x", "a:b", "con*", "a\tb"})
		CHECK(!valid_name(n));
	CHECK(valid_name(std::string(64, 'a')));
	CHECK(!valid_name(std::string(65, 'a')));
	CHECK(!valid_name(std::string("a\0b", 3)));
}

// The options uvpn's names_file() (subprojects/uvpn/src/config.c) names:
// each strcmp(opt, "...") in its body
std::vector<std::string> uvpn_file_options()
{
	std::ifstream f(UVPN_CONFIG_C);
	std::string src((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
	size_t b = src.find("static bool names_file(");
	size_t e = b == std::string::npos ? b : src.find("\n}", b);
	std::vector<std::string> names;
	if (e == std::string::npos)
		return names;
	const std::string body = src.substr(b, e - b), key = "strcmp(opt, \"";
	for (size_t p = body.find(key); p != std::string::npos; p = body.find(key, p)) {
		p += key.size();
		names.push_back(body.substr(p, body.find('"', p) - p));
	}
	return names;
}

void test_check_profile()
{
	const std::string ok = "client\nremote vpn.example 1194\ndev tun\n"
			       "<ca>\n-----BEGIN CERTIFICATE-----\n</ca>\n"
			       "<peer>\nname b\nremote b.example\n<tls-crypt>\nx\n</tls-crypt>\n</peer>\n";
	CHECK_EQ(check_profile(ok), "");
	CHECK_EQ(check_profile("dev tun0\n# config x\n; ca x\n  \n"), "");
	CHECK_EQ(check_profile("auth-user-pass\n"), "");

	auto refused = [](const std::string &p) { return !check_profile(p).empty(); };
	// what would make uvpn read a file, or override the service
	for (const char *o : {"config x", "--config x", "CONFIG x", "  config x  ", "service x",
			      "tun-fd 3", "helper 5", "config-handle 5", "dco-handle 5", "ca ca.pem",
			      "cert c.pem", "key k.pem", "tls-crypt t.key", "tls-crypt-v2 t.key",
			      "auth-user-pass creds.txt", "dev tap", "dev-type tap",
			      "wire-plugin xor.dll", "<pull>\nwire-plugin xor.dll\n</pull>"})
		CHECK(refused(std::string("client\n") + o + "\n"));
	// options in <peer>, <pull> and <connection> blocks count too
	CHECK(refused("<peer>\nconfig x\n</peer>\n"));
	CHECK(refused("<connection>\nca x.pem\n</connection>\n"));
	CHECK(refused("<pull>\nremote b.example\ncert c.pem\n</pull>\n"));
	// uvpn's tags are case-sensitive: "<PULL>" is a block it skips, so
	// what is in it is data
	CHECK_EQ(check_profile("<PULL>\nauth-user-pass creds.txt\n</PULL>\n"), "");
	CHECK_EQ(check_profile("<pull>\nname b\nremote b.example\n<ca>\nconfig x\n</ca>\n</pull>\n"), "");

	// in an inline block they are data, as uvpn reads them ...
	CHECK_EQ(check_profile("<ca>\nconfig x\n</ca>\n"), "");
	// ... until the block's end, which may have blanks after it ...
	CHECK(refused("<ca>\n</ca> \t\nconfig x\n"));
	// ... but nothing else
	CHECK(refused("<ca>\n</ca> config x\n"));
	CHECK(refused("<ca>\n</ca>x\n"));
	// the end must be as the start was written; otherwise the block goes
	// on, and one that never ends is refused, as uvpn does
	CHECK(refused("<CA>\n</ca>\nconfig x\n"));
	CHECK(refused("<CA>\n</CA>\nconfig x\n"));
	CHECK(refused("<ca>\nx\n"));
	// blanks before the end, as uvpn allows them: the block ends there
	CHECK(refused("<ca>\n </ca>\nhelper 5\n"));
	CHECK(refused("<ca>\n\t</ca>\ndco-handle 7\n"));
	CHECK(refused("<ca>\n</ca>\n<cert>\n  </cert>\ndev tap\n"));
	// and opens as in uvpn: its tags are case-sensitive, so "<PULL>" is
	// a data block there, whose end ends what the check took for <ca>
	CHECK(refused("<PULL>\n<ca>\n</PULL>\nhelper 5\n</ca>\n"));
	CHECK(refused("<Peer>\n<ca>\n</Peer>\ndco-handle 7\n</ca>\n"));
	// "<>" is a block (tag "") to uvpn
	CHECK(refused("<>\n<ca>\n</>\nhelper 5\n</ca>\n"));
	CHECK(refused("<>\n"));
	// uvpn trims \v and \f as blanks: refused outright
	CHECK(refused("\v<x>\n<ca>\n</x>\nhelper 5\n</ca>\n"));
	CHECK(refused("client\f\n"));
	// the real ones still pass through to their options
	CHECK_EQ(check_profile("<pull>\nremote a 1194\n</pull>\n<ca>\nx\n </ca>\n"), "");
	CHECK(refused("<pull>\nhelper 5\n</pull>\n"));

	// uvpn drops every CR before it reads: so do we
	CHECK(refused("client\r\nconfig x\r\n"));
	CHECK(refused("con\rfig x\n"));
	CHECK(refused("<ca>\r\n</ca>\r\nconfig x\r\n"));
	CHECK(refused("<ca>\n</c\ra>\nconfig x\n"));

	// every option uvpn's names_file() lists, refused here too: a new one
	// there fails this until it is added to check_profile().  Only that
	// list: options uvpn refuses elsewhere (config, tun-fd in
	// apply_option()) are checked above by name, and one that loads a file
	// without being in names_file() is missed by both sides
	std::vector<std::string> named = uvpn_file_options();
	CHECK(named.size() >= 6); // the list was found where it was
	for (const auto &o : named)
		CHECK(refused("client\n" + o + " some.file\n"));

	CHECK(refused(std::string("client\n\0config x\n", 18)));
	CHECK(refused(std::string(MAX_PROFILE + 1, '#')));
	CHECK_EQ(check_profile(std::string(MAX_PROFILE, '#')), "");
}

// ---------------------------------------------------------------------
// wayout: a server's way out of the machine, from a route table

SOCKADDR_INET ip(const char *s)
{
	SOCKADDR_INET a = {};
	if (InetPtonA(AF_INET, s, &a.Ipv4.sin_addr) == 1)
		a.si_family = AF_INET;
	else if (InetPtonA(AF_INET6, s, &a.Ipv6.sin6_addr) == 1)
		a.si_family = AF_INET6;
	return a;
}

MIB_IPFORWARD_ROW2 route(ULONG64 luid, const char *dst, int len, const char *hop, ULONG metric = 0)
{
	MIB_IPFORWARD_ROW2 r = {};
	r.InterfaceLuid.Value = luid;
	r.DestinationPrefix.Prefix = ip(dst);
	r.DestinationPrefix.PrefixLength = (UINT8)len;
	r.NextHop = ip(hop);
	r.Metric = metric;
	return r;
}

// The machine: its interfaces (by LUID) and their state
struct Ifaces {
	std::map<ULONG64, wayout::Iface> by_luid;
	wayout::IfaceOf of()
	{
		return [this](const NET_LUID &l, ADDRESS_FAMILY, wayout::Iface *i) {
			auto it = by_luid.find(l.Value);
			if (it == by_luid.end())
				return false;
			*i = it->second;
			return true;
		};
	}
	void set(ULONG64 luid, bool connected, ULONG metric = 25) { by_luid[luid] = {connected, metric}; }
};

constexpr ULONG64 WIFI = 1, LTE = 2, TUN = 9;
const NET_LUID OURS = {TUN};

std::string way(const std::vector<MIB_IPFORWARD_ROW2> &t, Ifaces &m,
		const std::vector<MIB_IPFORWARD_ROW2> &own, const char *server)
{
	MIB_IPFORWARD_ROW2 b;
	if (!wayout::best(t.data(), (ULONG)t.size(), m.of(), OURS, own, ip(server), &b))
		return "none";
	return std::to_string(b.InterfaceLuid.Value) + " " + str(b.DestinationPrefix.Prefix) + "/" +
	       std::to_string(b.DestinationPrefix.PrefixLength) + " via " + str(b.NextHop);
}

void test_wayout_covers()
{
	using wayout::covers;
	CHECK(covers(ip("0.0.0.0"), 0, ip("34.241.94.77")));
	CHECK(covers(ip("172.20.0.0"), 20, ip("172.20.15.255")));
	CHECK(!covers(ip("172.20.0.0"), 20, ip("172.20.16.1")));
	CHECK(covers(ip("34.241.94.77"), 32, ip("34.241.94.77")));
	CHECK(!covers(ip("34.241.94.77"), 33, ip("34.241.94.77"))); // no such prefix
	CHECK(!covers(ip("::"), 0, ip("34.241.94.77")));             // another family
	CHECK(covers(ip("2001:db8::"), 32, ip("2001:db8:1::5")));
	CHECK(!covers(ip("2001:db8::"), 33, ip("2001:db8:8000::1")));
	CHECK(wayout::same_addr(ip("10.0.0.1"), ip("10.0.0.1")));
	CHECK(!wayout::same_addr(ip("10.0.0.1"), ip("::ffff:10.0.0.1")));
}

// A full tunnel at the office: Wi-Fi's default route, our half routes, and
// the host route we keep to the server
void test_wayout_office()
{
	Ifaces m;
	m.set(WIFI, true);
	m.set(TUN, true, 5);
	auto host = route(WIFI, "34.241.94.77", 32, "192.168.1.1");
	std::vector<MIB_IPFORWARD_ROW2> t = {
		route(WIFI, "0.0.0.0", 0, "192.168.1.1"), route(TUN, "0.0.0.0", 1, "10.90.0.1"),
		route(TUN, "128.0.0.0", 1, "10.90.0.1"), host};
	// ours ignored (what is to be checked), the tunnel's too: Wi-Fi's default
	CHECK_EQ(way(t, m, {host}, "34.241.94.77"), "1 0.0.0.0/0 via 192.168.1.1");
	MIB_IPFORWARD_ROW2 b;
	CHECK(wayout::best(t.data(), (ULONG)t.size(), m.of(), OURS, {host}, ip("34.241.94.77"), &b));
	CHECK(!wayout::stale(host, &b)); // the same way: keep it
	CHECK(wayout::needs_host_route(b, ip("34.241.94.77")));
	// without knowing it is ours, our host route is the way (and not ours to make)
	CHECK_EQ(way(t, m, {}, "34.241.94.77"), "1 34.241.94.77/32 via 192.168.1.1");
	CHECK(wayout::best(t.data(), (ULONG)t.size(), m.of(), OURS, {}, ip("34.241.94.77"), &b));
	CHECK(!wayout::needs_host_route(b, ip("34.241.94.77")));
}

// Office Wi-Fi to a phone's hotspot: on the same adapter (another gateway),
// or on another adapter (the Wi-Fi gone)
void test_wayout_roam()
{
	auto host = route(WIFI, "34.241.94.77", 32, "192.168.1.1");
	auto half0 = route(TUN, "0.0.0.0", 1, "10.90.0.1");
	auto half1 = route(TUN, "128.0.0.0", 1, "10.90.0.1");
	MIB_IPFORWARD_ROW2 b;

	Ifaces same;
	same.set(WIFI, true);
	same.set(TUN, true, 5);
	std::vector<MIB_IPFORWARD_ROW2> t = {route(WIFI, "0.0.0.0", 0, "172.20.10.1"), half0, half1, host};
	CHECK_EQ(way(t, same, {host}, "34.241.94.77"), "1 0.0.0.0/0 via 172.20.10.1");
	CHECK(wayout::best(t.data(), (ULONG)t.size(), same.of(), OURS, {host}, ip("34.241.94.77"), &b));
	CHECK(wayout::stale(host, &b)); // another gateway: move it

	Ifaces other;
	other.set(WIFI, false);
	other.set(LTE, true, 35);
	other.set(TUN, true, 5);
	t = {route(WIFI, "0.0.0.0", 0, "192.168.1.1"), route(LTE, "0.0.0.0", 0, "172.20.10.1"), half0,
	     half1, host};
	CHECK_EQ(way(t, other, {host}, "34.241.94.77"), "2 0.0.0.0/0 via 172.20.10.1");
	CHECK(wayout::best(t.data(), (ULONG)t.size(), other.of(), OURS, {host}, ip("34.241.94.77"), &b));
	CHECK(wayout::stale(host, &b)); // another adapter: move it

	// no network yet: never the tunnel, nor our stale route; ours is kept
	t = {half0, half1, host};
	CHECK_EQ(way(t, other, {host}, "34.241.94.77"), "none");
	CHECK(!wayout::stale(host, nullptr));
}

void test_wayout_choice()
{
	Ifaces m;
	m.set(WIFI, true, 25);
	m.set(LTE, true, 35);
	// the longest prefix first, whatever the metric
	std::vector<MIB_IPFORWARD_ROW2> t = {route(WIFI, "0.0.0.0", 0, "192.168.1.1", 0),
					     route(LTE, "34.0.0.0", 8, "172.20.10.1", 500)};
	CHECK_EQ(way(t, m, {}, "34.241.94.77"), "2 34.0.0.0/8 via 172.20.10.1");
	// then the lowest metric, the route's and its interface's
	t = {route(WIFI, "0.0.0.0", 0, "192.168.1.1", 20), route(LTE, "0.0.0.0", 0, "172.20.10.1", 0)};
	CHECK_EQ(way(t, m, {}, "34.241.94.77"), "2 0.0.0.0/0 via 172.20.10.1"); // 35 < 45
	t = {route(WIFI, "0.0.0.0", 0, "192.168.1.1", 0), route(LTE, "0.0.0.0", 0, "172.20.10.1", 0)};
	CHECK_EQ(way(t, m, {}, "34.241.94.77"), "1 0.0.0.0/0 via 192.168.1.1"); // 25 < 35
	// routes that do not cover it, loopback, interfaces Windows does not know
	auto lo = route(WIFI, "34.241.94.77", 32, "0.0.0.0");
	lo.Loopback = TRUE;
	t = {route(WIFI, "10.0.0.0", 8, "192.168.1.1"), lo, route(7, "0.0.0.0", 0, "10.1.1.1"),
	     route(LTE, "0.0.0.0", 0, "172.20.10.1")};
	CHECK_EQ(way(t, m, {}, "34.241.94.77"), "2 0.0.0.0/0 via 172.20.10.1");
	// a disconnected interface is no way out
	m.set(LTE, false);
	CHECK_EQ(way(t, m, {}, "34.241.94.77"), "none");
	// only an own route of the same interface and prefix is ours
	m.set(LTE, true);
	auto ours_wifi = route(WIFI, "34.241.94.77", 32, "192.168.1.1");
	t = {route(LTE, "34.241.94.77", 32, "172.20.10.1"), ours_wifi};
	CHECK_EQ(way(t, m, {ours_wifi}, "34.241.94.77"), "2 34.241.94.77/32 via 172.20.10.1");
	// IPv6
	t = {route(WIFI, "::", 0, "fe80::1"), route(TUN, "::", 1, "fd90::1"),
	     route(TUN, "8000::", 1, "fd90::1")};
	CHECK_EQ(way(t, m, {}, "2001:db8::5"), "1 ::/0 via fe80::1");
	MIB_IPFORWARD_ROW2 b = route(WIFI, "2001:db8::5", 128, "fe80::1");
	CHECK(!wayout::needs_host_route(b, ip("2001:db8::5")));
	b.DestinationPrefix.PrefixLength = 32; // a /32 is no IPv6 host route
	CHECK(wayout::needs_host_route(b, ip("2001:db8::5")));
}

// ---------------------------------------------------------------------
// NetWatch: changes, settled, become one call; ours are not the network's

bool wait_for(const std::atomic<int> &n, int want, DWORD ms)
{
	for (ULONGLONG end = GetTickCount64() + ms; GetTickCount64() < end; Sleep(5))
		if (n >= want)
			return true;
	return n >= want;
}

void test_netwatch()
{
	const NET_LUID wifi = {WIFI}, tun = {TUN};
	std::atomic<int> n{0};
	NetWatch w([&] { n++; }, 50, 300); // settle 50 ms, 300 at most
	CHECK(w.start(false));

	w.note(wifi, MibAddInstance);
	CHECK(wait_for(n, 1, 1000));
	Sleep(150);
	CHECK(n == 1); // once

	// a burst is one change
	for (int i = 0; i < 5; i++) {
		w.note(wifi, i % 2 ? MibDeleteInstance : MibParameterNotification);
		Sleep(10);
	}
	CHECK(wait_for(n, 2, 1000));
	Sleep(150);
	CHECK(n == 2);

	// changes that never stop are still told of, every 300 ms at most
	ULONGLONG end = GetTickCount64() + 800;
	while (GetTickCount64() < end) {
		w.note(wifi, MibParameterNotification);
		Sleep(10);
	}
	CHECK(n >= 3);
	CHECK(wait_for(n, 4, 1000));
	Sleep(150);
	int settled = n;

	// our adapter's changes, and the first notification, are not the network's
	w.ignore(tun);
	w.note(tun, MibAddInstance);
	w.note(wifi, MibInitialNotification);
	Sleep(200);
	CHECK(n == settled);
	w.note(wifi, MibAddInstance); // others still are
	CHECK(wait_for(n, settled + 1, 1000));
	Sleep(150);

	// stopped while waiting: no call, and no hang
	settled = n;
	w.note(wifi, MibAddInstance);
	ULONGLONG t0 = GetTickCount64();
	w.stop();
	CHECK(GetTickCount64() - t0 < 1000);
	Sleep(150);
	CHECK(n == settled);
	w.note(wifi, MibAddInstance); // after stop(): nothing
	Sleep(100);
	CHECK(n == settled);
}

// ---------------------------------------------------------------------
// Disk encryption: WMI's rows as volumes, and Disk's one read at a time

void test_volume_of()
{
	VolumeRow r;
	r.letter = "C:", r.device = "\\\\?\\Volume{1}\\", r.type = 0, r.protection = 1,
	r.conversion = 1;
	auto v = volume_of(r); // on
	CHECK(v && v->name == "C:" && v->system && v->protection == 1 && v->conversion == 1 &&
	      v->error.empty());
	r.type = 1, r.protection = 0, r.conversion = 0; // off, a data volume
	v = volume_of(r);
	CHECK(v && !v->system && v->protection == 0 && v->conversion == 0 && v->error.empty());
	r.protection = 0, r.conversion = 2; // encrypting: the numbers, never a verdict
	v = volume_of(r);
	CHECK(v && v->protection == 0 && v->conversion == 2 && v->error.empty());
	r.protection = 2, r.locked = true; // locked
	v = volume_of(r);
	CHECK(v && v->error == "locked");
	r.locked = false, r.protection.reset(); // WMI left it out
	v = volume_of(r);
	CHECK(v && v->error == "unreadable");
	r.protection = 1, r.conversion.reset();
	CHECK(volume_of(r)->error == "unreadable");
	r.letter.clear(), r.conversion = 1; // no letter: its path
	v = volume_of(r);
	CHECK(v && v->name == r.device && v->error.empty());
	r.type = 2; // removable: left out
	CHECK(!volume_of(r));
	r.type.reset(); // no type (older Windows): fixed, not the system's
	v = volume_of(r);
	CHECK(v && !v->system);
}

void test_disk()
{
	// the answers, as given
	for (const char *err : {"ENOTSUP", "ETIMEDOUT", "EIO"}) {
		Disk d([&](DWORD) { DiskRead r; r.err = err; return r; });
		std::atomic<int> n{0};
		std::string got;
		d.ask([&](const DiskRead &r) { got = r.err; ++n; });
		CHECK(wait_for(n, 1, 1000) && got == err);
	}

	// one read, kept: asks within the cache are answered from it
	std::atomic<int> reads{0}, n{0};
	DWORD timeout = 0;
	{
		Disk d(
			[&](DWORD t) {
				timeout = t;
				++reads;
				DiskRead r;
				r.volumes.push_back({"C:", true, 1, 1, ""});
				return r;
			},
			300, 1234);
		size_t vols = 0;
		d.ask([&](const DiskRead &r) { vols = r.volumes.size(); ++n; });
		CHECK(wait_for(n, 1, 1000) && vols == 1 && timeout == 1234);
		d.ask([&](const DiskRead &) { ++n; });
		CHECK(wait_for(n, 2, 1000) && reads == 1);
		Sleep(400); // past the cache: read again
		d.ask([&](const DiskRead &) { ++n; });
		CHECK(wait_for(n, 3, 1000) && reads == 2);
	}

	// asks during a slow read wait for it: one read for them all
	reads = 0, n = 0;
	{
		Disk d(
			[&](DWORD) {
				++reads;
				Sleep(200);
				return DiskRead{};
			},
			0);
		d.ask([&](const DiskRead &) { ++n; });
		Sleep(50);
		for (int i = 0; i < 5; i++)
			d.ask([&](const DiskRead &) { ++n; });
		CHECK(wait_for(n, 6, 2000));
		CHECK(reads <= 2); // the first, then one for the five
	}

	// stopped during a read: it waits for it, and answers no one
	n = 0;
	{
		Disk d([&](DWORD) {
			Sleep(200);
			return DiskRead{};
		});
		d.ask([&](const DiskRead &) { ++n; });
		Sleep(50);
		d.stop();
		CHECK(n == 0);
		d.ask([&](const DiskRead &) { ++n; }); // after stop(): nothing
		Sleep(100);
		CHECK(n == 0);
	}
}

} // namespace

// Whose session the provider runs in (seat.h)
void test_pick()
{
	auto id = [](const Seat *s) { return s ? (int)s->id : -1; };
	// console 1 (alice), remote 2 (bob, signed in earlier), remote 3 (carol)
	Seat alice{1, "A", true, 300}, bob{2, "B", true, 100}, carol{3, "C", true, 200};
	const DWORD CON = 1, NONE = 0xFFFFFFFF;

	// nobody yet: the console's user, else the earliest active
	CHECK(id(pick({}, CON, 0, "")) == -1);
	CHECK(id(pick({alice, bob, carol}, CON, 0, "")) == 1);
	CHECK(id(pick({bob, carol}, CON, 0, "")) == 2);     // nobody at the console
	CHECK(id(pick({carol, bob}, NONE, 0, "")) == 2);    // no console at all
	// a remote user alone: theirs (a Cloud PC; the console at the lock screen)
	CHECK(id(pick({carol}, CON, 0, "")) == 3);

	// whoever has it keeps it while active, even with the console's user there
	CHECK(id(pick({alice, bob, carol}, CON, 3, "C")) == 3);
	// a session id is not a person: another user in session 3 is not carol
	Seat dave{3, "D", true, 400};
	CHECK(id(pick({alice, dave}, CON, 3, "C")) == 1);

	// disconnected (RDP closed): kept while nobody else is active ...
	Seat carol_away = carol;
	carol_away.active = false;
	CHECK(id(pick({carol_away}, CON, 3, "C")) == 3);
	// ... and lost to someone active, the console's user first
	CHECK(id(pick({carol_away, bob}, CON, 3, "C")) == 2);
	CHECK(id(pick({carol_away, bob, alice}, CON, 3, "C")) == 1);
	// a disconnected session is never picked anew
	CHECK(id(pick({carol_away}, CON, 0, "")) == -1);
	// signed out: gone from the list, so it goes
	CHECK(id(pick({bob}, CON, 3, "C")) == 2);
}

// The Remote Desktop connections' peers (rdp.h)
void test_rdp_pick()
{
	auto v4 = [](const char *s) {
		SOCKADDR_INET a = {};
		a.si_family = AF_INET;
		inet_pton(AF_INET, s, &a.Ipv4.sin_addr);
		return a;
	};
	auto v6 = [](const char *s) {
		SOCKADDR_INET a = {};
		a.si_family = AF_INET6;
		inet_pton(AF_INET6, s, &a.Ipv6.sin6_addr);
		return a;
	};
	const DWORD EST = MIB_TCP_STATE_ESTAB, SYN = MIB_TCP_STATE_SYN_RCVD,
		    WAIT = MIB_TCP_STATE_TIME_WAIT, RDP = 1234, USER = 5678;
	SOCKADDR_INET me = v4("10.0.0.5"), me6 = v6("2001:db8:1::5");
	std::vector<rdp::Conn> c = {
		{v4("198.51.100.9"), me, 443, EST, RDP},   // another port: not ours
		{v4("203.0.113.5"), me, 3389, SYN, RDP},   // a SYN can come from anyone: no
		{v4("192.0.2.7"), me, 3389, EST, RDP},     // a client
		{v4("192.0.2.7"), me, 3389, EST, RDP},     // its second connection: once
		{v4("192.0.2.8"), me, 3389, WAIT, RDP},    // closing: no
		{v4("198.51.100.1"), me, 3389, EST, USER}, // a user's own socket on 3389: no
		{v4("127.0.0.1"), me, 3389, EST, RDP},     // loopback: no
		{v4("169.254.1.1"), me, 3389, EST, RDP},   // link-local: no
		{v6("2001:db8::1"), me6, 3389, EST, RDP},
		{v6("fe80::1"), me6, 3389, EST, RDP},      // link-local: no
	};
	CHECK_EQ(rdp::key(rdp::pick(c, 3389, RDP)),
		 std::string("192.0.2.7>10.0.0.5 2001:db8::1>2001:db8:1::5 "));
	CHECK_EQ(rdp::key(rdp::pick(c, 3390, RDP)), std::string());
	// Remote Desktop not running: nothing, whatever holds the port
	CHECK_EQ(rdp::key(rdp::pick(c, 3389, 0)), std::string());

	std::vector<rdp::Conn> many;
	for (int i = 0; i < 40; i++) {
		std::string a = "192.0.2." + std::to_string(i + 1);
		many.push_back({v4(a.c_str()), me, 3389, EST, RDP});
	}
	CHECK(rdp::pick(many, 3389, RDP).size() == rdp::MAX_PEERS);
}

int main()
{
	test_msg();
	test_helper_basics();
	test_netset_refused();
	test_netset_apply();
	test_netset_wide();
	test_netset_partial();
	test_helper_notices();
	test_valid_name();
	test_check_profile();
	test_pick();
	test_rdp_pick();
	test_wayout_covers();
	test_wayout_office();
	test_wayout_roam();
	test_wayout_choice();
	test_netwatch();
	test_volume_of();
	test_disk();
	printf("%d checks, %d failed\n", g_checks, g_failed);
	return g_failed ? 1 : 0;
}
