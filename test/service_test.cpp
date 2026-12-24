// SPDX-License-Identifier: MPL-2.0
// Unit tests for uvpn-service: what it takes from uvpn (Helper, which
// assumes uvpn is compromised), from users (profiles and their names), the
// message format both use, the network watcher (netwatch), and the disk
// encryption read for the provider (Disk).  wayout has its own,
// wayout_test.c.  Run by "meson test".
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
#include <memory>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "disk_wmi.h"
#include "helper.h"
#include "fake_netcfg.h"
#include "netwatch.h"
#include "control.h"
#include "profiles.h"
#include "rdp.h"
#include "refusal.h"
#include "seat.h"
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

// ---------------------------------------------------------------------
// A helper with a session, after hello.  netcfg is fake_netcfg.c: it keeps
// the set it is given (fake_set) and fails when told to (fake_fail).

struct Rig {
	netcfg net = {};
	std::vector<std::string> notices; // their ops
	std::unique_ptr<helper> h{new helper};
	int id = 0;

	// A whole request, and the reply
	Msg handle(const std::string &req)
	{
		char out[4096];
		helper_handle(h.get(), req.data(), req.size(), out, sizeof(out));
		return Msg::decode(out);
	}
	// @text: "op=...\nkey=value\n...", without the id
	Msg send(const std::string &text) { return handle("id=" + std::to_string(++id) + "\n" + text); }
	// The errno of the reply, or "ok"
	std::string run(const std::string &text)
	{
		Msg r = send(text);
		return r.get("status") == "ok" ? "ok" : r.get("errno");
	}
	// A net-set of @records ("key=value\n" each): the reply's changed=, or
	// its errno
	std::string set(const std::string &records)
	{
		Msg r = send("op=net-set\n" + records);
		return r.get("status") == "ok" ? r.get("changed") : r.get("errno");
	}
	Rig(bool hello = true)
	{
		helper_init(h.get(), &net, [](void *self, const struct msg *m) {
			static_cast<Rig *>(self)->notices.push_back(msg_get(m, "op"));
		}, this);
		net.active = true;
		fake_applied = 0;
		fake_set[0] = '\0';
		fake_fail = nullptr;
		if (hello)
			send("op=hello\nversion=3\n");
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
		CHECK_EQ(r.run("op=net-set\naddr=10.8.0.2/24\n"), "EINVAL"); // hello first
		CHECK_EQ(r.run("op=hello\nversion=2\n"), "EINVAL");
		CHECK_EQ(r.run("op=hello\nversion=4\n"), "EINVAL");
		Msg h = r.send("op=hello\nversion=3\n");
		CHECK_EQ(h.get("status"), "ok");
		CHECK_EQ(h.get("version"), "3");
		CHECK_EQ(h.get("ifname"), "uvpn");
		CHECK_EQ(h.get("ifindex"), "7");
		CHECK_EQ(h.get("mtu"), "1420");
		CHECK(fake_applied == 0);
	}
	{
		Rig r;
		// the id comes back, and must be a number
		CHECK_EQ(r.handle(("id=42\nop=net-set\n")).get("id"), "42");
		CHECK_EQ(r.handle(("id=x\nop=net-set\n")).get("errno"), "EINVAL");
		CHECK_EQ(r.handle(("op=net-set\n")).get("errno"), "EINVAL");
		CHECK_EQ(r.handle(("id=1234567\nop=net-set\n")).get("errno"),
			 "EINVAL");
		CHECK_EQ(r.run("op=frobnicate\n"), "EINVAL");
		// protocol 2's operations are gone
		for (const char *op : {"link-up", "mtu", "addr-add", "route-add", "redirect-on",
				       "dns-set", "dns-block"})
			CHECK_EQ(r.run(std::string("op=") + op + "\n"), "EINVAL");
		CHECK(fake_applied == 1); // id=42's, an empty set
		// a notice goes on whole, so all of it is checked: nothing hides
		// behind a NUL or past the end
		CHECK_EQ(r.handle(std::string("id=7\nop=notice-stats\npeer=a\n\0op=x\n", 33))
				 .get("errno"),
			 "EINVAL");
		CHECK_EQ(r.handle("id=8\nop=notice-stats\npeer=a\n" +
				  std::string(MSG_MAX, '#'))
				 .get("errno"),
			 "EINVAL");
		CHECK(r.notices.empty());
		// nor can a value of the request carry a line of its own into the reply
		Msg m = r.handle("id=9\nop=frob\rstatus=ok\n");
		CHECK_EQ(m.get("status"), "error");
		CHECK(m.all("status").size() == 1);
		// what is refused is named for the log by our name for it, and the
		// reason carries no control bytes
		CHECK_EQ(r.handle("id=10\nop=\x1b[2Jx\n").get("message"), "unknown op ' [2Jx'");
		CHECK_EQ(r.handle("id=12\nop=\xff\xfe\n").get("message"), "unknown op '  '");
		CHECK_EQ(std::string(r.h->op), "request");
		r.handle("id=11\nop=notice-stats\n");
		CHECK_EQ(std::string(r.h->op), "notice-stats");
		// no session: nothing to act on
		r.net.active = false;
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
	for (const char *b : bad)
		CHECK_EQ(r.set(b), "EINVAL");
	CHECK_EQ(r.run("op=net-set\naddr=10.8.0.2/24\n\nbody"), "EINVAL");
	CHECK(fake_applied == 0);
}

// A good set goes to netcfg_apply() whole, as uvpn sent it
void test_netset_apply()
{
	Rig r;
	std::string set = "addr=10.8.0.2/24\naddr=fd00::2/64\n"
			  "route=10.9.0.0/16 via 10.8.0.1\nredirect=4 via 10.8.0.1\n"
			  "bypass=203.0.113.7\ndns=10.8.0.1\ndns-block=1\n";
	CHECK_EQ(r.set(set), "7");
	CHECK(fake_applied == 1);
	CHECK_EQ(std::string(fake_set), set);
	// the channel closes: nothing stays
	helper_clear(r.h.get());
	CHECK(fake_applied == 2);
	CHECK_EQ(std::string(fake_set), "");
}

// A failed apply is an EIO with what failed
void test_netset_partial()
{
	Rig r;
	fake_fail = "DNS 10.8.0.1 for all names: Access is denied (5)";
	Msg m = r.send("op=net-set\naddr=10.8.0.2/24\ndns=10.8.0.1\n");
	CHECK_EQ(m.get("status"), "error");
	CHECK_EQ(m.get("errno"), "EIO");
	CHECK_EQ(m.get("message"), "DNS 10.8.0.1 for all names: Access is denied (5) "
				   "(applied in part)");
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
	// an empty list is refused: uvpn leaves the key out
	CHECK_EQ(r.run("op=notice-peer\npeer=a\nkind=server\nstate=up\ndns=\n"), "EINVAL");
	// what a sign-in shows the user
	CHECK_EQ(r.run("op=notice-auth-pending\nname=a\nurl=https://a.example/x y\n"), "EINVAL");
	CHECK_EQ(r.run("op=notice-auth-pending\nname=a\nurl=" + std::string(2049, 'u') + "\n"),
		 "EINVAL");
	CHECK_EQ(r.run("op=notice-auth-pending\nname=a\nchallenge=PIN\r\x1b[2J\n"), "EINVAL");
	CHECK_EQ(r.run("op=notice-auth-pending\nname=a\nchallenge=" + std::string(513, 'c') + "\n"),
		 "EINVAL");
	CHECK_EQ(r.run("op=notice-auth-pending\nname=a\nchallenge=x\necho=yes\n"), "EINVAL");
	CHECK_EQ(r.run("op=notice-auth-pending\nname=a\nurl=https://a.example\ntimeout=-1\n"),
		 "EINVAL");
	CHECK(r.notices.empty()); // the refused ones go nowhere
	CHECK_EQ(r.run("op=notice-auth-pending\nname=a\nchallenge=Enter your PIN\necho=0\n"),
		 "ok");
	r.notices.clear();

	CHECK_EQ(r.run("op=notice-auth-pending\nname=a\npeer=a\nurl=https://a.example\n"
		       "timeout=60\n"),
		 "ok");
	CHECK_EQ(r.run("op=notice-stats\npeer=a\nrx-bytes=10\ntx-bytes=20\n"), "ok");
	CHECK_EQ(r.run("op=notice-peer\npeer=a\nkind=server\nstate=up\nproto=udp\n"
		       "addr=203.0.113.7\nvpn4=10.8.0.2\nvpn6=fd00::2\nremote=a.example:1194\n"
		       "redirect4=1\nredirect6=0\ndns=10.8.0.1,fd00::1\ndomains=corp.example,lab.example\n"
		       "routes=10.9.0.0/16,fd01::/64\n"),
		 "ok");
	CHECK_EQ(r.notices.size() == 3 ? r.notices[2] : "", "notice-peer");
	// notices change nothing on the system
	CHECK(fake_applied == 0);
}

void test_valid_name()
{
	for (const char *n : {"corp", "Corp VPN-2_x.y", "a"})
		CHECK(profile_valid_name(n));
	for (const char *n : {"", ".hidden", "trailing.", " lead", "trail ", "a/b", "a\\b",
			      "..\\x", "a:b", "con*", "a\tb"})
		CHECK(!profile_valid_name(n));
	CHECK(profile_valid_name(std::string(64, 'a').c_str()));
	CHECK(!profile_valid_name(std::string(65, 'a').c_str()));
}

// The profiles there are: sorted, and only what may be one
void test_profile_list()
{
	wchar_t dir[MAX_PATH], path[MAX_PATH];
	data_file(L"", dir, MAX_PATH);
	CreateDirectoryW(dir, nullptr);
	data_file(L"config", dir, MAX_PATH);
	CreateDirectoryW(dir, nullptr);
	const std::wstring in = std::wstring(dir) + L"\\";
	const wchar_t *files[] = {L"b.conf", L"a b.conf", L"B.CONF.conf", L".x.conf", L"c+d.conf",
				  L"\u00e4.conf", L"e.conf.tmp", L"f.config", L"g.txt"};
	for (const wchar_t *f : files)
		std::ofstream(in + f) << "x";
	profile_name *names;
	int n = profile_list(&names);
	std::string all;
	for (int i = 0; i < n; i++)
		all += std::string(names[i]) + "|";
	free(names);
	CHECK_EQ(all, "B.CONF|a b|b|");
	CHECK(profile_find("a b", path, MAX_PATH) && in + L"a b.conf" == path);
	CHECK(!profile_find("a", path, MAX_PATH));
	CHECK(profile_path("a", path, MAX_PATH) && in + L"a.conf" == path);
	CHECK(!profile_path("..", path, MAX_PATH) && !profile_path("a", path, 5));
	for (const wchar_t *f : files)
		DeleteFileW((in + f).c_str());
	CHECK(profile_list(&names) == 0);
	free(names);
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

// Why @text is refused, or ""
std::string check_profile(const std::string &text)
{
	char why[CONTROL_ERR];
	return profile_check(text.data(), text.size(), why, sizeof(why)) ? "" : why;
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

	// what is wrong, and where: every line counts
	CHECK_EQ(check_profile("client\n\n<ca>\nx\n</ca>\n--CoNfIg x"),
		 "option 'config' is not allowed in a profile (line 6)");
	CHECK_EQ(check_profile("DEV\ttap0"), "'dev tap0' is not supported: uvpn is tun only (line 1)");
	CHECK_EQ(check_profile("dev"), "'dev ' is not supported: uvpn is tun only (line 1)");
	CHECK_EQ(check_profile("<ca>\n</ca> x"), "text after </ca> (line 2)");
	CHECK_EQ(check_profile("<ca>\nx"), "<ca> is not closed");
	CHECK_EQ(check_profile(std::string("\v\0", 2)), "the profile is not a text file");
	// one "--" goes, no more; a longer word is another option
	CHECK_EQ(check_profile("----config x\nconfigs x\nconfig\xe4 x\n"), "");
	CHECK_EQ(check_profile(std::string(5000, 'c') + "onfig x\n"), "");
	// what opens a block, and what does not
	CHECK(refused("<a b>\n</a b>\nconfig x\n"));
	CHECK(refused("<ca>x>\n</ca>\nconfig x\n"));
	CHECK(refused("< pull>\n</pull>\nconfig x\n"));
	for (const char *o : {"<ca> x", "<ca", "<", "</ca>", "</>"})
		CHECK_EQ(check_profile(std::string(o) + "\nconfig x\n"),
			 "option 'config' is not allowed in a profile (line 2)");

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

// What uvpn said as it ended, for the user
std::string refusal(const std::string &out)
{
	char why[REFUSAL_LEN];
	uvpn_refusal(out.c_str(), why);
	return why;
}

void test_uvpn_refusal()
{
	const char *t = "2026-12-20 13:54:16.224 ";
	std::string ignored = std::string(t) + "config-handle:1: ignoring unsupported option 'client'\n";
	// a reason, then the line it is about
	CHECK_EQ(refusal(ignored + t + "config: 'ca FILE' is not allowed in a profile from the "
					   "helper: give it inline\n" + t +
			      "config-handle:3: in option 'ca'\n"),
		 "line 3: 'ca FILE' is not allowed in a profile from the helper: give it inline");
	// a reason without a line (a block's, or the whole profile's)
	CHECK_EQ(refusal(ignored + t + "uvpn: tls-crypt is required\n"), "tls-crypt is required");
	CHECK_EQ(refusal(std::string(t) + "config: <pull>: unknown directive 'x'\r\n"),
		 "<pull>: unknown directive 'x'");
	// a line of its own
	CHECK_EQ(refusal(std::string(t) + "config-handle:7: bad fingerprint\n"),
		 "line 7: bad fingerprint");
	// nothing said: still a reason
	CHECK_EQ(refusal(""), "uvpn refused the profile");
	CHECK_EQ(refusal("\n\n"), "uvpn refused the profile");
	// printable and short, whatever it sends
	CHECK_EQ(refusal(std::string(t) + "config: 'dev \x1b[31m\xe2\x80\xae'\n"), "'dev ?[31m???'");
	CHECK(refusal(std::string(t) + std::string(5000, 'x') + "\n").size() == 300);
	const std::string cut = refusal(std::string(301, 'x'));
	CHECK(cut == std::string(297, 'x') + "...");
	CHECK(refusal(std::string(300, 'x')) == std::string(300, 'x'));
	// named, but nothing before it to say why
	CHECK_EQ(refusal("config-handle:3: in option 'ca'\n"), "line 3: in option 'ca'");
	// a line number that is not one is text
	CHECK_EQ(refusal("config-handle:x: y\n"), "config-handle:x: y");
}

// ---------------------------------------------------------------------
// netwatch: changes, settled, become one call; ours are not the network's

bool wait_for(const std::atomic<int> &n, int want, DWORD ms)
{
	for (ULONGLONG end = GetTickCount64() + ms; GetTickCount64() < end; Sleep(5))
		if (n >= want)
			return true;
	return n >= want;
}

void test_netwatch()
{
	const NET_LUID wifi = {1}, tun = {9}; // Wi-Fi, our adapter
	std::atomic<int> n{0};
	netwatch w;
	netwatch_init(&w, [](void *n) { ++*(std::atomic<int> *)n; }, &n, 50,
		      300); // settle 50 ms, 300 at most
	CHECK(netwatch_start(&w, false) == NO_ERROR);

	netwatch_note(&w, wifi, MibAddInstance);
	CHECK(wait_for(n, 1, 1000));
	Sleep(150);
	CHECK(n == 1); // once

	// a burst is one change
	for (int i = 0; i < 5; i++) {
		netwatch_note(&w, wifi, i % 2 ? MibDeleteInstance : MibParameterNotification);
		Sleep(10);
	}
	CHECK(wait_for(n, 2, 1000));
	Sleep(150);
	CHECK(n == 2);

	// changes that never stop are still told of, every 300 ms at most
	ULONGLONG end = GetTickCount64() + 800;
	while (GetTickCount64() < end) {
		netwatch_note(&w, wifi, MibParameterNotification);
		Sleep(10);
	}
	CHECK(n >= 3);
	CHECK(wait_for(n, 4, 1000));
	Sleep(150);
	int settled = n;

	// our adapter's changes, and the first notification, are not the network's
	netwatch_ignore(&w, tun);
	netwatch_note(&w, tun, MibAddInstance);
	netwatch_note(&w, wifi, MibInitialNotification);
	Sleep(200);
	CHECK(n == settled);
	netwatch_note(&w, wifi, MibAddInstance); // others still are
	CHECK(wait_for(n, settled + 1, 1000));
	Sleep(150);

	// stopped while waiting: no call, and no hang
	settled = n;
	netwatch_note(&w, wifi, MibAddInstance);
	ULONGLONG t0 = GetTickCount64();
	netwatch_stop(&w);
	CHECK(GetTickCount64() - t0 < 1000);
	Sleep(150);
	CHECK(n == settled);
	netwatch_note(&w, wifi, MibAddInstance); // after stop(): nothing
	Sleep(100);
	CHECK(n == settled);
}

// ---------------------------------------------------------------------
// Disk encryption: WMI's rows as volumes, and Disk's one read at a time

void test_volume_of()
{
	VolumeRow r;
	struct disk_volume v;
	r.letter = "C:", r.device = "\\\\?\\Volume{1}\\", r.type = 0, r.protection = 1,
	r.conversion = 1;
	CHECK(volume_of(r, &v) && !strcmp(v.name, "C:") && v.system && v.protection == 1 && v.conversion == 1 &&
	      !v.error[0]);
	r.type = 1, r.protection = 0, r.conversion = 0; // off, a data volume
	CHECK(volume_of(r, &v) && !v.system && v.protection == 0 && v.conversion == 0 && !v.error[0]);
	r.protection = 0, r.conversion = 2; // encrypting: the numbers, never a verdict
	CHECK(volume_of(r, &v) && v.protection == 0 && v.conversion == 2 && !v.error[0]);
	r.protection = 2, r.locked = true; // locked
	CHECK(volume_of(r, &v) && !strcmp(v.error, "locked"));
	r.locked = false, r.protection.reset(); // WMI left it out
	CHECK(volume_of(r, &v) && !strcmp(v.error, "unreadable"));
	r.protection = 1, r.conversion.reset();
	CHECK(volume_of(r, &v) && !strcmp(v.error, "unreadable"));
	r.letter.clear(), r.conversion = 1; // no letter: its path
	CHECK(volume_of(r, &v) && r.device == v.name && !v.error[0]);
	r.type = 2; // removable: left out
	CHECK(!volume_of(r, &v));
	r.type.reset(); // no type (older Windows): fixed, not the system's
	CHECK(volume_of(r, &v) && !v.system);
}

std::atomic<int> g_reads;

void slow_read(struct disk_answer *a, DWORD timeout_ms)
{
	Sleep(300);
	g_reads++;
	CHECK(timeout_ms == DISK_TIMEOUT_MS);
	strcpy_s(a->err, "ENOTSUP");
}

void test_disk()
{
	static struct disk d; // a read under way needs it
	auto a = std::make_unique<struct disk_answer>();

	disk_init(&d, slow_read);
	ULONGLONG t0 = GetTickCount64();
	disk_ask(&d);
	Sleep(50);
	disk_ask(&d); // during the read: answered by it
	CHECK(GetTickCount64() - t0 < 250);
	CHECK(WaitForSingleObject(d.done, 2000) == WAIT_OBJECT_0 && g_reads == 1);
	disk_last(&d, a.get());
	CHECK(!strcmp(a->err, "ENOTSUP") && a->n == 0);
	CHECK(WaitForSingleObject(d.done, 400) == WAIT_TIMEOUT); // once for both

	disk_ask(&d); // recent: at once, without a read
	CHECK(WaitForSingleObject(d.done, 0) == WAIT_OBJECT_0 && g_reads == 1);
	d.at -= DISK_KEEP_MS; // no longer
	disk_ask(&d);
	CHECK(WaitForSingleObject(d.done, 2000) == WAIT_OBJECT_0 && g_reads == 2);
}

} // namespace

// Whose session the provider runs in (seat.h)
void test_pick()
{
	auto id = [](std::vector<struct seat> v, DWORD console, DWORD keep, const char *sid) {
		const struct seat *s = seat_pick(v.data(), (int)v.size(), console, keep, sid);
		return s ? (int)s->id : -1;
	};
	// console 1 (alice), remote 2 (bob, signed in earlier), remote 3 (carol)
	struct seat alice{1, "A", true, 300}, bob{2, "B", true, 100}, carol{3, "C", true, 200};
	const DWORD CON = 1, NONE = 0xFFFFFFFF;

	// nobody yet: the console's user, else the earliest active
	CHECK(id({}, CON, 0, "") == -1);
	CHECK(id({alice, bob, carol}, CON, 0, "") == 1);
	CHECK(id({bob, carol}, CON, 0, "") == 2);     // nobody at the console
	CHECK(id({carol, bob}, NONE, 0, "") == 2);    // no console at all
	// a remote user alone: theirs (a Cloud PC; the console at the lock screen)
	CHECK(id({carol}, CON, 0, "") == 3);

	// whoever has it keeps it while active, even with the console's user there
	CHECK(id({alice, bob, carol}, CON, 3, "C") == 3);
	// a session id is not a person: another user in session 3 is not carol
	struct seat dave{3, "D", true, 400};
	CHECK(id({alice, dave}, CON, 3, "C") == 1);

	// disconnected (RDP closed): kept while nobody else is active ...
	struct seat carol_away = carol;
	carol_away.active = false;
	CHECK(id({carol_away}, CON, 3, "C") == 3);
	// ... and lost to someone active, the console's user first
	CHECK(id({carol_away, bob}, CON, 3, "C") == 2);
	CHECK(id({carol_away, bob, alice}, CON, 3, "C") == 1);
	// a disconnected session is never picked anew
	CHECK(id({carol_away}, CON, 0, "") == -1);
	// signed out: gone from the list, so it goes
	CHECK(id({bob}, CON, 3, "C") == 2);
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
	std::vector<rdp_conn> c = {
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
	const plan_rdp_peer want[] = {{v4("192.0.2.7"), me}, {v6("2001:db8::1"), me6}},
			    other[] = {{v4("192.0.2.7"), me}, {v6("2001:db8::1"), me}};
	plan_rdp_peer got[PLAN_MAX_RDP];
	int n = rdp_pick(c.data(), (int)c.size(), 3389, RDP, got);
	CHECK(rdp_same(got, n, want, 2));
	CHECK(!rdp_same(got, n, want, 1) && !rdp_same(got, n, other, 2));
	CHECK(rdp_pick(c.data(), (int)c.size(), 3390, RDP, got) == 0);
	// Remote Desktop not running: nothing, whatever holds the port
	CHECK(rdp_pick(c.data(), (int)c.size(), 3389, 0, got) == 0);

	std::vector<rdp_conn> many;
	for (int i = 0; i < 40; i++) {
		std::string a = "192.0.2." + std::to_string(i + 1);
		many.push_back({v4(a.c_str()), me, 3389, EST, RDP});
	}
	CHECK(rdp_pick(many.data(), (int)many.size(), 3389, RDP, got) == PLAN_MAX_RDP);
}

int main()
{
	test_msg();
	test_helper_basics();
	test_netset_refused();
	test_netset_apply();
	test_netset_partial();
	test_helper_notices();
	test_valid_name();
	test_profile_list();
	test_check_profile();
	test_uvpn_refusal();
	test_pick();
	test_rdp_pick();
	test_netwatch();
	test_volume_of();
	test_disk();
	printf("%d checks, %d failed\n", g_checks, g_failed);
	return g_failed ? 1 : 0;
}
