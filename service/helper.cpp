// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the helper end of uvpn's channel; see helper.h.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>

#include <set>

#include "helper.h"
#include "util.h"

using proto::Msg;

namespace {

constexpr int VERSION = 2;
constexpr size_t MAX_ADDRS = 16, MAX_ROUTES = 256, MAX_REMOTES = 8;
constexpr size_t MAX_DNS_NAMES = 8, MAX_DNS_SERVERS = 8, MAX_DNS_DOMAINS = 8;

// An error reply: an errno name from the spec's set and a message for the log
struct Fail {
	const char *err;
	std::string msg;
};

const char *errno_of(DWORD e)
{
	switch (e) {
	case ERROR_OBJECT_ALREADY_EXISTS:
	case ERROR_ALREADY_EXISTS:
		return "EEXIST";
	case ERROR_NOT_FOUND:
	case ERROR_FILE_NOT_FOUND:
		return "ENOENT";
	case ERROR_ACCESS_DENIED:
		return "EPERM";
	case ERROR_INVALID_PARAMETER:
		return "EINVAL";
	default:
		return "EIO";
	}
}

bool parse_addr(const std::string &s, SOCKADDR_INET *a)
{
	memset(a, 0, sizeof(*a));
	if (s.find('%') != std::string::npos) // no scope ids
		return false;
	if (InetPtonA(AF_INET, s.c_str(), &a->Ipv4.sin_addr) == 1) {
		a->si_family = AF_INET;
		return true;
	}
	if (InetPtonA(AF_INET6, s.c_str(), &a->Ipv6.sin6_addr) == 1) {
		a->si_family = AF_INET6;
		return true;
	}
	return false;
}

int max_prefix(const SOCKADDR_INET &a)
{
	return a.si_family == AF_INET6 ? 128 : 32;
}

// Not usable on the tunnel: unspecified, loopback, multicast, link-local
// (and IPv4 broadcast, IPv4-mapped IPv6).
bool special(const SOCKADDR_INET &a)
{
	if (a.si_family == AF_INET) {
		const uint8_t *b = (const uint8_t *)&a.Ipv4.sin_addr;
		uint32_t v = (uint32_t)b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3];
		return v == 0 || b[0] == 127 || b[0] >= 224 || (b[0] == 169 && b[1] == 254);
	}
	const IN6_ADDR *s = &a.Ipv6.sin6_addr;
	return IN6_IS_ADDR_UNSPECIFIED(s) || IN6_IS_ADDR_LOOPBACK(s) ||
	       IN6_IS_ADDR_MULTICAST(s) || IN6_IS_ADDR_LINKLOCAL(s) || IN6_IS_ADDR_V4MAPPED(s);
}

// @a with the bits past @prefix cleared
SOCKADDR_INET masked(SOCKADDR_INET a, int prefix)
{
	uint8_t *b = a.si_family == AF_INET ? (uint8_t *)&a.Ipv4.sin_addr
					    : (uint8_t *)&a.Ipv6.sin6_addr;
	int len = a.si_family == AF_INET ? 4 : 16;
	for (int i = 0; i < len; i++) {
		int keep = prefix - i * 8;
		b[i] &= keep >= 8 ? 0xff : keep <= 0 ? 0 : (uint8_t)(0xff << (8 - keep));
	}
	return a;
}

bool same_net(const SOCKADDR_INET &a, const SOCKADDR_INET &b, int prefix)
{
	if (a.si_family != b.si_family)
		return false;
	SOCKADDR_INET x = masked(a, prefix), y = masked(b, prefix);
	return a.si_family == AF_INET
		       ? x.Ipv4.sin_addr.s_addr == y.Ipv4.sin_addr.s_addr
		       : !memcmp(&x.Ipv6.sin6_addr, &y.Ipv6.sin6_addr, sizeof(x.Ipv6.sin6_addr));
}

bool parse_int(const std::string &s, long lo, long hi, long *v)
{
	if (s.empty() || s.size() > 6)
		return false;
	for (char c : s)
		if (c < '0' || c > '9')
			return false;
	*v = strtol(s.c_str(), nullptr, 10);
	return *v >= lo && *v <= hi;
}

// The request's fields, checked against the keys @op takes.  Throws Fail.
class Req {
public:
	Req(const Msg &m, const std::vector<const char *> &keys,
	    const std::vector<const char *> &lists = {})
		: m_(m)
	{
		std::set<std::string> ok(keys.begin(), keys.end()), many(lists.begin(), lists.end()),
			seen;
		ok.insert(many.begin(), many.end());
		ok.insert("op");
		ok.insert("id");
		for (auto &f : m.fields) {
			if (!ok.count(f.first))
				throw Fail{"EINVAL", "unknown key '" + f.first + "'"};
			if (!many.count(f.first) && !seen.insert(f.first).second)
				throw Fail{"EINVAL", "key '" + f.first + "' given twice"};
		}
		if (!m.body.empty())
			throw Fail{"EINVAL", "unexpected body"};
	}

	bool has(const char *k) const
	{
		for (auto &f : m_.fields)
			if (f.first == k)
				return true;
		return false;
	}
	std::string str(const char *k) const
	{
		if (!has(k))
			throw Fail{"EINVAL", std::string("missing '") + k + "'"};
		return m_.get(k);
	}
	std::vector<std::string> all(const char *k) const { return m_.all(k); }
	SOCKADDR_INET addr(const char *k) const { return addr_of(k, str(k)); }
	static SOCKADDR_INET addr_of(const char *k, const std::string &s)
	{
		SOCKADDR_INET a;
		if (!parse_addr(s, &a))
			throw Fail{"EINVAL", std::string("bad ") + k + " '" + s + "'"};
		return a;
	}
	long num(const char *k, long lo, long hi) const
	{
		long v;
		if (!parse_int(str(k), lo, hi, &v))
			throw Fail{"EINVAL", std::string("bad ") + k + " '" + m_.get(k) + "'"};
		return v;
	}
	bool flag(const char *k) const { return has(k) && num(k, 0, 1) == 1; }

private:
	const Msg &m_;
};

void check(DWORD err, const std::string &what)
{
	if (err != NO_ERROR)
		throw Fail{errno_of(err), what + ": " + util::win_error(err)};
}

// A domain for an NRPT rule
bool valid_domain(const std::string &d)
{
	if (d.empty() || d.size() > 253 || d == ".")
		return false;
	for (char c : d)
		if (!isalnum((unsigned char)c) && c != '.' && c != '-' && c != '_')
			return false;
	return true;
}

// uvpn's label for a server or a peer, or a remote as the profile has it:
// printable, no spaces
bool valid_label(const std::string &n, size_t max = 128)
{
	if (n.empty() || n.size() > max)
		return false;
	for (char c : n)
		if ((unsigned char)c <= ' ' || (unsigned char)c >= 0x7f)
			return false;
	return true;
}

// a counter
bool parse_u64(const std::string &s)
{
	if (s.empty() || s.size() > 20)
		return false;
	for (char c : s)
		if (c < '0' || c > '9')
			return false;
	return true;
}

// The peer a notice is about
void check_peer(const Req &r)
{
	if (r.has("peer") && !valid_label(r.str("peer")))
		throw Fail{"EINVAL", "bad peer"};
}

} // namespace

Msg Helper::handle(const Msg &req)
{
	std::string op = req.get("op"), id = req.get("id");
	Msg reply;
	reply.set("id", id);
	try {
		long idn;
		if (!parse_int(id, 0, 999999, &idn))
			throw Fail{"EINVAL", "bad id '" + id + "'"};
		if (!net_.active())
			throw Fail{"EIO", "no session"};
		if (op != "hello" && !hello_)
			throw Fail{"EINVAL", "hello first"};
		// a notice's keys, and the peer it is about
		auto keys = [](std::vector<const char *> k) {
			k.push_back("peer");
			return k;
		};

		if (op == "hello") {
			// uvpn and the helper ship together: the version must
			// be exactly ours
			Req r(req, {"version"});
			if (r.num("version", 1, 999999) != VERSION)
				throw Fail{"EINVAL", "protocol version " + r.str("version") +
							     ", the helper speaks " +
							     std::to_string(VERSION)};
			hello_ = true;
			NetOps::IfInfo i = net_.ifinfo();
			reply.set("status", "ok")
				.set("version", std::to_string(VERSION))
				.set("ifname", i.name)
				.set("ifindex", std::to_string(i.index))
				.set("mtu", std::to_string(i.mtu));
			return reply;
		}

		if (op == "link-up") {
			Req r(req, {});
			// the adapter is up as long as uvpn holds its device
		} else if (op == "mtu") {
			Req r(req, {"mtu"});
			check(net_.set_mtu((ULONG)r.num("mtu", 576, 65535)), "mtu");
		} else if (op == "addr-add" || op == "addr-del") {
			Req r(req, {"addr", "prefix"});
			SOCKADDR_INET a = r.addr("addr");
			int prefix = (int)r.num("prefix", 1, max_prefix(a));
			if (special(a))
				throw Fail{"EINVAL", "address " + r.str("addr") + " not allowed"};
			if (op == "addr-add") {
				if (net_.addrs().size() >= MAX_ADDRS)
					throw Fail{"ENOSPC", "too many addresses"};
				check(net_.addr_add(a, prefix), "address " + r.str("addr"));
			} else {
				check(net_.addr_del(a, prefix), "address " + r.str("addr"));
			}
		} else if (op == "route-add") {
			Req r(req, {"dst", "prefix", "gateway", "metric"});
			SOCKADDR_INET dst = r.addr("dst");
			int prefix = (int)r.num("prefix", 0, max_prefix(dst));
			if (prefix == 0)
				throw Fail{"EPERM", "the default route is not allowed: use redirect-on"};
			dst = masked(dst, prefix);
			if (special(dst))
				throw Fail{"EINVAL", "route to " + r.str("dst") + " not allowed"};
			SOCKADDR_INET gw;
			bool have_gw = r.has("gateway");
			if (have_gw) {
				gw = r.addr("gateway");
				bool inside = false;
				for (auto &x : net_.addrs())
					inside |= same_net(x.a, gw, x.prefix);
				if (gw.si_family != dst.si_family || !inside)
					throw Fail{"EINVAL", "gateway " + r.str("gateway") +
								     " is not on the tunnel"};
			}
			ULONG metric = r.has("metric") ? (ULONG)r.num("metric", 0, 9999) : 0;
			if (net_.route_count() >= MAX_ROUTES)
				throw Fail{"ENOSPC", "too many routes"};
			check(net_.route_add(dst, prefix, have_gw ? &gw : nullptr, metric),
			      "route " + r.str("dst") + "/" + std::to_string(prefix));
		} else if (op == "route-del") {
			Req r(req, {"dst", "prefix"});
			SOCKADDR_INET dst = r.addr("dst");
			int prefix = (int)r.num("prefix", 0, max_prefix(dst));
			check(net_.route_del(masked(dst, prefix), prefix),
			      "route " + r.str("dst") + "/" + std::to_string(prefix));
		} else if (op == "redirect-on") {
			Req r(req, {"gw4", "gw6", "ipv4", "ipv6"}, {"remote"});
			bool fam[2] = {r.flag("ipv4"), r.flag("ipv6")};
			if (!fam[0] && !fam[1])
				throw Fail{"EINVAL", "neither ipv4 nor ipv6"};
			SOCKADDR_INET gw[2] = {};
			for (int v6 = 0; v6 < 2; v6++) {
				if (!fam[v6])
					continue;
				const char *k = v6 ? "gw6" : "gw4";
				gw[v6] = r.addr(k);
				bool inside = false;
				for (auto &x : net_.addrs())
					inside |= same_net(x.a, gw[v6], x.prefix);
				if (gw[v6].si_family != (v6 ? AF_INET6 : AF_INET) || !inside)
					throw Fail{"EINVAL", std::string(k) + " is not on the tunnel"};
			}
			std::vector<std::string> rs = r.all("remote");
			if (rs.empty() || rs.size() > MAX_REMOTES)
				throw Fail{"EINVAL", "one to " + std::to_string(MAX_REMOTES) +
							     " remotes"};
			std::vector<SOCKADDR_INET> remotes;
			for (auto &s : rs) {
				SOCKADDR_INET a = Req::addr_of("remote", s);
				if (special(a))
					throw Fail{"EINVAL", "remote " + s + " not allowed"};
				remotes.push_back(a);
			}
			check(net_.redirect_on(remotes, gw, fam), "redirect");
		} else if (op == "redirect-off") {
			Req r(req, {});
			if (!net_.redirecting())
				throw Fail{"ENOENT", "not redirecting"};
			net_.redirect_off();
		} else if (op == "dns-set") {
			Req r(req, {"name"}, {"server", "domain"});
			std::string name = r.str("name");
			if (!valid_label(name))
				throw Fail{"EINVAL", "bad name"};
			std::vector<std::string> servers = r.all("server"), domains = r.all("domain");
			if (servers.empty() || servers.size() > MAX_DNS_SERVERS)
				throw Fail{"EINVAL", "one to " + std::to_string(MAX_DNS_SERVERS) +
							     " servers"};
			if (domains.size() > MAX_DNS_DOMAINS)
				throw Fail{"EINVAL", "too many domains"};
			for (auto &s : servers) {
				SOCKADDR_INET a = Req::addr_of("server", s);
				if (special(a))
					throw Fail{"EINVAL", "server " + s + " not allowed"};
			}
			for (auto &d : domains)
				if (!valid_domain(d))
					throw Fail{"EINVAL", "bad domain '" + d + "'"};
			if (!net_.has_dns(name) && net_.dns_count() >= MAX_DNS_NAMES)
				throw Fail{"ENOSPC", "too many DNS names"};
			check(net_.dns_set(name, servers, domains), "DNS for " + name);
		} else if (op == "dns-clear") {
			Req r(req, {"name"});
			if (!net_.dns_clear(r.str("name")))
				throw Fail{"ENOENT", "no DNS for that name"};
		} else if (op == "dns-block") {
			Req r(req, {"name"});
			std::string name = r.str("name");
			if (!valid_label(name))
				throw Fail{"EINVAL", "bad name"};
			if (!net_.has_block(name) && net_.block_count() >= MAX_DNS_NAMES)
				throw Fail{"ENOSPC", "too many DNS block names"};
			check(net_.dns_block(name), "DNS block for " + name);
		} else if (op == "dns-unblock") {
			Req r(req, {"name"});
			if (!net_.dns_unblock(r.str("name")))
				throw Fail{"ENOENT", "no DNS block for that name"};
		} else if (op == "notice-connected") {
			Req r(req, keys({"name", "remote", "addr4", "addr6", "gw4", "gw6"}));
			if (!valid_label(r.str("name")))
				throw Fail{"EINVAL", "bad name"};
			check_peer(r);
			notice_(req);
		} else if (op == "notice-disconnected") {
			Req r(req, keys({"name"}));
			if (!valid_label(r.str("name")))
				throw Fail{"EINVAL", "bad name"};
			check_peer(r);
			notice_(req);
		} else if (op == "notice-auth-pending") {
			Req r(req, keys({"name", "url", "challenge", "echo", "timeout"}));
			if (!valid_label(r.str("name")))
				throw Fail{"EINVAL", "bad name"};
			check_peer(r);
			notice_(req);
		} else if (op == "notice-stats") {
			Req r(req, keys({"rx-bytes", "tx-bytes", "rx-packets", "tx-packets"}));
			for (const char *k : {"rx-bytes", "tx-bytes", "rx-packets", "tx-packets"})
				if (r.has(k) && !parse_u64(r.str(k)))
					throw Fail{"EINVAL", std::string("bad ") + k};
			if (r.has("peer"))
				check_peer(r);
			notice_(req);
		} else if (op == "notice-peer") {
			Req r(req, {"peer", "kind", "state", "remote", "proto", "addr", "vpn4", "vpn6",
				    "retry"});
			if (!valid_label(r.str("peer")))
				throw Fail{"EINVAL", "bad peer"};
			static const std::set<std::string> kinds{"server", "mesh"},
				states{"connecting", "up", "down", "waiting", "removed"};
			if (!kinds.count(r.str("kind")))
				throw Fail{"EINVAL", "bad kind"};
			if (!states.count(r.str("state")))
				throw Fail{"EINVAL", "bad state"};
			if (r.has("remote") && !valid_label(r.str("remote"), 300))
				throw Fail{"EINVAL", "bad remote"};
			if (r.has("proto") && r.str("proto") != "udp" && r.str("proto") != "tcp")
				throw Fail{"EINVAL", "bad proto"};
			SOCKADDR_INET peer_addr = {};
			if (r.has("addr"))
				peer_addr = r.addr("addr");
			if (r.has("vpn4") && r.addr("vpn4").si_family != AF_INET)
				throw Fail{"EINVAL", "bad vpn4"};
			if (r.has("vpn6") && r.addr("vpn6").si_family != AF_INET6)
				throw Fail{"EINVAL", "bad vpn6"};
			if (r.has("retry"))
				r.num("retry", 0, 86400);
			// keep the tunnel from carrying itself (a route to the
			// server's own network)
			if (r.has("addr") && !special(peer_addr))
				net_.server_seen(peer_addr);
			notice_(req);
		} else {
			throw Fail{"EINVAL", "unknown op '" + op + "'"};
		}
		reply.set("status", "ok");
	} catch (const Fail &f) {
		reply = Msg();
		reply.set("id", id).set("status", "error").set("errno", f.err).set("message", f.msg);
	}
	return reply;
}
