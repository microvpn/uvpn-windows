// SPDX-License-Identifier: MPL-2.0
// Unit tests for uvpn-service: what it takes from uvpn (Helper, which
// assumes uvpn is compromised), from users (profiles and their names), and
// the message format both use.  Run by "meson test".
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <cstdio>
#include <set>
#include <string>
#include <vector>

#include "helper.h"
#include "netops.h"
#include "profiles.h"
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
// A NetOps that records what it is asked, and fails when told to

struct FakeNet : NetOps {
	bool up = true;
	DWORD fail = NO_ERROR; // every operation returns this
	std::vector<std::string> calls;
	std::vector<Addr> addrs_;
	size_t routes = 0;
	bool redirect = false;
	std::set<std::string> dns, blocks;

	DWORD did(const std::string &c)
	{
		calls.push_back(c);
		return fail;
	}

	bool active() const override { return up; }
	IfInfo ifinfo() const override { return {"uvpn", 7, 1420}; }
	DWORD set_mtu(ULONG mtu) override { return did("mtu " + std::to_string(mtu)); }
	DWORD addr_add(const SOCKADDR_INET &a, int prefix) override
	{
		if (!fail)
			addrs_.push_back({a, prefix});
		return did("addr-add " + str(a) + "/" + std::to_string(prefix));
	}
	DWORD addr_del(const SOCKADDR_INET &a, int prefix) override
	{
		return did("addr-del " + str(a) + "/" + std::to_string(prefix));
	}
	DWORD route_add(const SOCKADDR_INET &dst, int prefix, const SOCKADDR_INET *gw,
			ULONG metric) override
	{
		if (!fail)
			routes++;
		return did("route-add " + str(dst) + "/" + std::to_string(prefix) +
			   (gw ? " via " + str(*gw) : "") + " metric " + std::to_string(metric));
	}
	DWORD route_del(const SOCKADDR_INET &dst, int prefix) override
	{
		return did("route-del " + str(dst) + "/" + std::to_string(prefix));
	}
	DWORD redirect_on(const std::vector<SOCKADDR_INET> &remotes, const SOCKADDR_INET gw[2],
			  const bool fam[2]) override
	{
		std::string c = "redirect-on";
		for (int v6 = 0; v6 < 2; v6++)
			if (fam[v6])
				c += " gw " + str(gw[v6]);
		for (auto &r : remotes)
			c += " remote " + str(r);
		redirect = !fail;
		return did(c);
	}
	void redirect_off() override
	{
		redirect = false;
		did("redirect-off");
	}
	void server_seen(const SOCKADDR_INET &a) override { did("server " + str(a)); }
	DWORD dns_set(const std::string &name, const std::vector<std::string> &servers,
		      const std::vector<std::string> &domains) override
	{
		std::string c = "dns-set " + name;
		for (auto &s : servers)
			c += " server " + s;
		for (auto &d : domains)
			c += " domain " + d;
		if (!fail)
			dns.insert(name);
		return did(c);
	}
	bool dns_clear(const std::string &name) override
	{
		did("dns-clear " + name);
		return dns.erase(name) != 0;
	}
	DWORD dns_block(const std::string &name) override
	{
		if (!fail)
			blocks.insert(name);
		return did("dns-block " + name);
	}
	bool dns_unblock(const std::string &name) override
	{
		did("dns-unblock " + name);
		return blocks.erase(name) != 0;
	}
	const std::vector<Addr> &addrs() const override { return addrs_; }
	size_t route_count() const override { return routes; }
	bool redirecting() const override { return redirect; }
	size_t dns_count() const override { return dns.size(); }
	bool has_dns(const std::string &name) const override { return dns.count(name) != 0; }
	size_t block_count() const override { return blocks.size(); }
	bool has_block(const std::string &name) const override { return blocks.count(name) != 0; }
};

// A helper with a session, after hello, with 10.8.0.2/24 and fd00::2/64 on
// the tunnel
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
	Rig(bool hello = true)
	{
		if (!hello)
			return;
		send("op=hello\nversion=2\n");
		send("op=addr-add\naddr=10.8.0.2\nprefix=24\n");
		send("op=addr-add\naddr=fd00::2\nprefix=64\n");
		net.calls.clear();
	}
};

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
		CHECK_EQ(r.run("op=mtu\nmtu=1400\n"), "EINVAL"); // hello first
		CHECK_EQ(r.run("op=hello\nversion=1\n"), "EINVAL");
		CHECK_EQ(r.run("op=hello\nversion=3\n"), "EINVAL");
		Msg h = r.send("op=hello\nversion=2\n");
		CHECK_EQ(h.get("status"), "ok");
		CHECK_EQ(h.get("ifname"), "uvpn");
		CHECK_EQ(h.get("ifindex"), "7");
		CHECK_EQ(h.get("mtu"), "1420");
		CHECK(r.net.calls.empty());
	}
	{
		Rig r;
		// the id comes back, and must be a number
		CHECK_EQ(r.h.handle(Msg::decode("id=42\nop=link-up\n")).get("id"), "42");
		CHECK_EQ(r.h.handle(Msg::decode("id=x\nop=link-up\n")).get("errno"), "EINVAL");
		CHECK_EQ(r.h.handle(Msg::decode("op=link-up\n")).get("errno"), "EINVAL");
		CHECK_EQ(r.h.handle(Msg::decode("id=1234567\nop=link-up\n")).get("errno"),
			 "EINVAL");
		CHECK_EQ(r.run("op=frobnicate\n"), "EINVAL");
		// keys: none unknown, none twice, no body
		CHECK_EQ(r.run("op=mtu\nmtu=1400\nextra=1\n"), "EINVAL");
		CHECK_EQ(r.run("op=mtu\nmtu=1400\nmtu=1500\n"), "EINVAL");
		CHECK_EQ(r.run("op=mtu\nmtu=1400\n\nbody"), "EINVAL");
		CHECK_EQ(r.run("op=mtu\n"), "EINVAL");
		CHECK(r.net.calls.empty());
		// no session: nothing to act on
		r.net.up = false;
		CHECK_EQ(r.run("op=link-up\n"), "EIO");
	}
}

void test_helper_mtu_addr()
{
	Rig r;
	CHECK_EQ(r.run("op=mtu\nmtu=575\n"), "EINVAL");
	CHECK_EQ(r.run("op=mtu\nmtu=65536\n"), "EINVAL");
	CHECK_EQ(r.run("op=mtu\nmtu=-1\n"), "EINVAL");
	CHECK_EQ(r.run("op=mtu\nmtu=1400x\n"), "EINVAL");
	CHECK_EQ(r.run("op=mtu\nmtu=1400\n"), "ok");
	CHECK_EQ(r.net.calls.back(), "mtu 1400");

	for (const char *a : {"0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255",
			      "169.254.1.1", "::", "::1", "ff02::1", "fe80::1", "::ffff:10.0.0.1",
			      "fe80::1%3", "10.0.0.1 ", "10.0.0", "host.example"})
		CHECK_EQ(r.run(std::string("op=addr-add\naddr=") + a + "\nprefix=24\n"), "EINVAL");
	CHECK_EQ(r.run("op=addr-add\naddr=10.9.0.2\nprefix=0\n"), "EINVAL");
	CHECK_EQ(r.run("op=addr-add\naddr=10.9.0.2\nprefix=33\n"), "EINVAL");
	CHECK_EQ(r.run("op=addr-add\naddr=fd01::2\nprefix=129\n"), "EINVAL");
	CHECK(r.net.calls.size() == 1); // the mtu
	CHECK_EQ(r.run("op=addr-add\naddr=fd01::2\nprefix=128\n"), "ok");
	CHECK_EQ(r.run("op=addr-del\naddr=fd01::2\nprefix=128\n"), "ok");
	CHECK_EQ(r.net.calls.back(), "addr-del fd01::2/128");

	// at most 16 addresses (two from the rig, one above)
	for (int i = 0; i < 13; i++)
		CHECK_EQ(r.run("op=addr-add\naddr=10.10.0." + std::to_string(i + 1) +
			       "\nprefix=32\n"),
			 "ok");
	CHECK_EQ(r.run("op=addr-add\naddr=10.10.1.1\nprefix=32\n"), "ENOSPC");

	// the system's errors, as errno names
	r.net.fail = ERROR_ACCESS_DENIED;
	CHECK_EQ(r.run("op=mtu\nmtu=1400\n"), "EPERM");
	r.net.fail = ERROR_OBJECT_ALREADY_EXISTS;
	CHECK_EQ(r.run("op=mtu\nmtu=1400\n"), "EEXIST");
	r.net.fail = ERROR_NOT_FOUND;
	CHECK_EQ(r.run("op=mtu\nmtu=1400\n"), "ENOENT");
	r.net.fail = ERROR_GEN_FAILURE;
	CHECK_EQ(r.run("op=mtu\nmtu=1400\n"), "EIO");
}

void test_helper_routes()
{
	Rig r;
	// no default route, however it is spelled: that is redirect-on's
	CHECK_EQ(r.run("op=route-add\ndst=0.0.0.0\nprefix=0\n"), "EPERM");
	CHECK_EQ(r.run("op=route-add\ndst=1.2.3.4\nprefix=0\n"), "EPERM");
	CHECK_EQ(r.run("op=route-add\ndst=::\nprefix=0\n"), "EPERM");
	// nor routes to what is not for the tunnel
	CHECK_EQ(r.run("op=route-add\ndst=127.0.0.0\nprefix=8\n"), "EINVAL");
	CHECK_EQ(r.run("op=route-add\ndst=224.0.0.0\nprefix=4\n"), "EINVAL");
	CHECK_EQ(r.run("op=route-add\ndst=fe80::\nprefix=64\n"), "EINVAL");
	// 1.2.3.4/1 is 0.0.0.0/1: half the default route, masked to what it is
	CHECK_EQ(r.run("op=route-add\ndst=1.2.3.4\nprefix=1\n"), "EINVAL");
	// a gateway must be on the tunnel, of the route's family
	CHECK_EQ(r.run("op=route-add\ndst=10.20.0.0\nprefix=16\ngateway=192.168.1.1\n"),
		 "EINVAL");
	CHECK_EQ(r.run("op=route-add\ndst=10.20.0.0\nprefix=16\ngateway=fd00::1\n"), "EINVAL");
	CHECK_EQ(r.run("op=route-add\ndst=10.20.0.0\nprefix=16\nmetric=10000\n"), "EINVAL");
	CHECK(r.net.calls.empty());

	CHECK_EQ(r.run("op=route-add\ndst=10.20.3.4\nprefix=16\ngateway=10.8.0.1\nmetric=5\n"),
		 "ok");
	CHECK_EQ(r.net.calls.back(), "route-add 10.20.0.0/16 via 10.8.0.1 metric 5");
	CHECK_EQ(r.run("op=route-add\ndst=fd10::\nprefix=48\n"), "ok");
	CHECK_EQ(r.net.calls.back(), "route-add fd10::/48 metric 0");
	CHECK_EQ(r.run("op=route-del\ndst=10.20.3.4\nprefix=16\n"), "ok");
	CHECK_EQ(r.net.calls.back(), "route-del 10.20.0.0/16");

	// at most 256
	r.net.routes = 256;
	CHECK_EQ(r.run("op=route-add\ndst=10.30.0.0\nprefix=16\n"), "ENOSPC");
}

void test_helper_redirect()
{
	Rig r;
	CHECK_EQ(r.run("op=redirect-off\n"), "ENOENT");
	const std::string gw = "op=redirect-on\nipv4=1\ngw4=10.8.0.1\n";
	CHECK_EQ(r.run("op=redirect-on\nremote=1.2.3.4\n"), "EINVAL"); // no family
	CHECK_EQ(r.run(gw), "EINVAL");                                    // no remote
	CHECK_EQ(r.run("op=redirect-on\nipv4=1\ngw4=192.168.1.1\nremote=1.2.3.4\n"), "EINVAL");
	CHECK_EQ(r.run("op=redirect-on\nipv4=1\nremote=1.2.3.4\n"), "EINVAL"); // no gw4
	CHECK_EQ(r.run("op=redirect-on\nipv4=1\ngw4=fd00::1\nremote=1.2.3.4\n"), "EINVAL");
	CHECK_EQ(r.run("op=redirect-on\nipv4=2\ngw4=10.8.0.1\nremote=1.2.3.4\n"), "EINVAL");
	CHECK_EQ(r.run(gw + "remote=127.0.0.1\n"), "EINVAL");
	CHECK_EQ(r.run(gw + "remote=server.example\n"), "EINVAL");
	std::string nine = gw;
	for (int i = 1; i <= 9; i++)
		nine += "remote=1.2.3." + std::to_string(i) + "\n";
	CHECK_EQ(r.run(nine), "EINVAL");
	CHECK(r.net.calls.empty());

	CHECK_EQ(r.run("op=redirect-on\nipv4=1\nipv6=1\ngw4=10.8.0.1\ngw6=fd00::1\n"
		       "remote=1.2.3.4\nremote=2001:db8::1\n"),
		 "ok");
	CHECK_EQ(r.net.calls.back(),
		 "redirect-on gw 10.8.0.1 gw fd00::1 remote 1.2.3.4 remote 2001:db8::1");
	CHECK_EQ(r.run("op=redirect-off\n"), "ok");
	CHECK_EQ(r.net.calls.back(), "redirect-off");
}

void test_helper_dns()
{
	Rig r;
	CHECK_EQ(r.run("op=dns-set\nname=a b\nserver=10.8.0.1\n"), "EINVAL");
	CHECK_EQ(r.run("op=dns-set\nname=a\n"), "EINVAL"); // no server
	CHECK_EQ(r.run("op=dns-set\nname=a\nserver=127.0.0.1\n"), "EINVAL");
	CHECK_EQ(r.run("op=dns-set\nname=a\nserver=dns.example\n"), "EINVAL");
	for (const char *d : {".", "a b.vpn", "a;b", "x\"y", ""})
		CHECK_EQ(r.run(std::string("op=dns-set\nname=a\nserver=10.8.0.1\ndomain=") + d +
			       "\n"),
			 "EINVAL");
	std::string many = "op=dns-set\nname=a\nserver=10.8.0.1\n";
	for (int i = 0; i < 9; i++)
		many += "domain=d" + std::to_string(i) + ".vpn\n";
	CHECK_EQ(r.run(many), "EINVAL");
	CHECK(r.net.calls.empty());

	CHECK_EQ(r.run("op=dns-set\nname=serverA\nserver=10.8.0.1\nserver=fd00::1\n"
		       "domain=serverA.vpn\n"),
		 "ok");
	CHECK_EQ(r.net.calls.back(),
		 "dns-set serverA server 10.8.0.1 server fd00::1 domain serverA.vpn");
	// at most 8 names; setting one again is no new one
	for (int i = 1; i < 8; i++)
		CHECK_EQ(r.run("op=dns-set\nname=n" + std::to_string(i) + "\nserver=10.8.0.1\n"),
			 "ok");
	CHECK_EQ(r.run("op=dns-set\nname=n9\nserver=10.8.0.1\n"), "ENOSPC");
	CHECK_EQ(r.run("op=dns-set\nname=serverA\nserver=10.8.0.9\n"), "ok");
	CHECK_EQ(r.run("op=dns-clear\nname=serverA\n"), "ok");
	CHECK_EQ(r.run("op=dns-clear\nname=serverA\n"), "ENOENT");
}

void test_helper_dns_block()
{
	Rig r;
	CHECK_EQ(r.run("op=dns-block\nname=a b\n"), "EINVAL");
	CHECK_EQ(r.run("op=dns-block\n"), "EINVAL"); // no name
	CHECK_EQ(r.run("op=dns-unblock\nname=serverA\n"), "ENOENT");
	CHECK_EQ(r.run("op=dns-block\nname=serverA\n"), "ok");
	CHECK_EQ(r.net.calls.back(), "dns-block serverA");
	// a block needs no DNS rule, and is not one
	CHECK(!r.net.has_dns("serverA"));
	CHECK_EQ(r.run("op=dns-clear\nname=serverA\n"), "ENOENT");
	// at most 8 names; blocking one again is no new one
	for (int i = 1; i < 8; i++)
		CHECK_EQ(r.run("op=dns-block\nname=n" + std::to_string(i) + "\n"), "ok");
	CHECK_EQ(r.run("op=dns-block\nname=n9\n"), "ENOSPC");
	CHECK_EQ(r.run("op=dns-block\nname=serverA\n"), "ok");
	CHECK_EQ(r.run("op=dns-unblock\nname=serverA\n"), "ok");
	CHECK_EQ(r.run("op=dns-unblock\nname=serverA\n"), "ENOENT");
	// a failure comes back as an error
	r.net.fail = ERROR_ACCESS_DENIED;
	CHECK_EQ(r.run("op=dns-block\nname=serverA\n"), "EPERM");
	CHECK(!r.net.has_block("serverA"));
}

void test_helper_notices()
{
	Rig r;
	CHECK_EQ(r.run("op=notice-connected\nname=bad name\n"), "EINVAL");
	CHECK_EQ(r.run("op=notice-connected\n"), "EINVAL");
	CHECK_EQ(r.run("op=notice-connected\nname=a\npeer=b c\n"), "EINVAL");
	CHECK_EQ(r.run("op=notice-stats\nrx-bytes=12x\n"), "EINVAL");
	CHECK_EQ(r.run("op=notice-stats\nrx-bytes=123456789012345678901\n"), "EINVAL");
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
	CHECK(r.notices.empty()); // the refused ones go nowhere
	CHECK(r.net.calls.empty());

	CHECK_EQ(r.run("op=notice-connected\nname=serverA\npeer=profile\nremote=a.example\n"),
		 "ok");
	CHECK_EQ(r.run("op=notice-stats\npeer=profile\nrx-bytes=10\ntx-bytes=20\n"), "ok");
	CHECK_EQ(r.run("op=notice-peer\npeer=profile\nkind=server\nstate=up\nproto=udp\n"
		       "addr=203.0.113.7\nvpn4=10.8.0.2\nvpn6=fd00::2\nremote=a.example:1194\n"),
		 "ok");
	CHECK_EQ(r.notices.size() == 3 ? r.notices[2].get("op") : "", "notice-peer");
	// the server's address is kept out of the tunnel
	CHECK_EQ(r.net.calls.empty() ? "" : r.net.calls.back(), "server 203.0.113.7");
	// but not a special one
	r.net.calls.clear();
	CHECK_EQ(r.run("op=notice-peer\npeer=p\nkind=mesh\nstate=up\naddr=127.0.0.1\n"), "ok");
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
			      "auth-user-pass creds.txt", "dev tap", "dev-type tap"})
		CHECK(refused(std::string("client\n") + o + "\n"));
	// options in <peer> and <connection> blocks count too
	CHECK(refused("<peer>\nconfig x\n</peer>\n"));
	CHECK(refused("<connection>\nca x.pem\n</connection>\n"));

	// in an inline block they are data, as uvpn reads them ...
	CHECK_EQ(check_profile("<ca>\nconfig x\n</ca>\n"), "");
	// ... until the block's end, which may have blanks after it ...
	CHECK(refused("<ca>\n</ca> \t\nconfig x\n"));
	// ... but nothing else
	CHECK(refused("<ca>\n</ca> config x\n"));
	CHECK(refused("<ca>\n</ca>x\n"));
	// the end must be as the start was written; otherwise the block goes
	// on for uvpn too
	CHECK_EQ(check_profile("<CA>\n</ca>\nconfig x\n"), "");
	CHECK(refused("<CA>\n</CA>\nconfig x\n"));

	// uvpn drops every CR before it reads: so do we
	CHECK(refused("client\r\nconfig x\r\n"));
	CHECK(refused("con\rfig x\n"));
	CHECK(refused("<ca>\r\n</ca>\r\nconfig x\r\n"));
	CHECK(refused("<ca>\n</c\ra>\nconfig x\n"));

	CHECK(refused(std::string("client\n\0config x\n", 18)));
	CHECK(refused(std::string(MAX_PROFILE + 1, '#')));
	CHECK_EQ(check_profile(std::string(MAX_PROFILE, '#')), "");
}

} // namespace

int main()
{
	test_msg();
	test_helper_basics();
	test_helper_mtu_addr();
	test_helper_routes();
	test_helper_redirect();
	test_helper_dns();
	test_helper_dns_block();
	test_helper_notices();
	test_valid_name();
	test_check_profile();
	printf("%d checks, %d failed\n", g_checks, g_failed);
	return g_failed ? 1 : 0;
}
