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
#include "netset.h"
#include "util.h"

using proto::Msg;

namespace {

constexpr int VERSION = 3;
// a peer's settings in notice-peer, for the status: its DNS servers and
// domains across its DNS records (8 of 8 each), its routes
constexpr size_t MAX_LIST = 64, MAX_ROUTES = 256;

// An error reply: an errno name from the spec's set and a message for the log
struct Fail {
	const char *err;
	std::string msg;
};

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


// "a,b,c": at most @max items, none empty
std::vector<std::string> list(const std::string &s, size_t max)
{
	std::vector<std::string> v;
	size_t i = 0;
	for (;;) {
		size_t j = s.find(',', i);
		v.push_back(s.substr(i, j == std::string::npos ? j : j - i));
		if (v.back().empty() || v.size() > max)
			throw Fail{"EINVAL", "bad list '" + s.substr(0, 64) + "'"};
		if (j == std::string::npos)
			return v;
		i = j + 1;
	}
}

// "address/prefix"
void check_prefix(const std::string &s)
{
	size_t slash = s.find('/');
	long prefix;
	SOCKADDR_INET a;
	if (slash == std::string::npos || !parse_addr(s.substr(0, slash), &a) ||
	    !parse_int(s.substr(slash + 1), 0, max_prefix(a), &prefix))
		throw Fail{"EINVAL", "bad route '" + s.substr(0, 64) + "'"};
}

SOCKADDR_INET sockaddr(const netset_ip &ip)
{
	SOCKADDR_INET a = {};
	a.si_family = (ADDRESS_FAMILY)ip.fam;
	if (ip.fam == AF_INET)
		memcpy(&a.Ipv4.sin_addr, ip.b, 4);
	else
		memcpy(&a.Ipv6.sin6_addr, ip.b, 16);
	return a;
}

std::string ip_str(const netset_ip &ip)
{
	char s[INET6_ADDRSTRLEN] = "";
	InetNtopA(ip.fam, ip.b, s, sizeof(s));
	return s;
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

// netset_apply()'s operations, on the helper's NetOps; the first error
// is kept for the reply.  An add and a replace are one here: what NetOps
// adds is on uvpn's own adapter, or a host route outside it only where
// the system has none (NetConfig::bypass_add), so nothing of the system's
// is taken over and none is reported as there already (netset's 1)
struct Apply {
	NetOps &net;
	DWORD err = NO_ERROR;
	std::string what;

	std::vector<std::string> *steps; // what changed, for the log
	ULONGLONG t = GetTickCount64();

	static Apply &of(void *ctx) { return *static_cast<Apply *>(ctx); }
	// @t restarted: the next step's time
	Apply &at()
	{
		t = GetTickCount64();
		return *this;
	}
	int done(DWORD e, const std::string &w, netset_op op)
	{
		ULONGLONG ms = GetTickCount64() - t;
		steps->push_back((op == NETSET_REMOVE ? "-" : "+") + w +
				 (ms >= 100 ? " (" + std::to_string(ms) + " ms)" : "") +
				 (e == NO_ERROR ? "" : " failed"));
		if (e == NO_ERROR)
			return 0;
		if (err == NO_ERROR) {
			err = e;
			what = w;
		}
		return -1;
	}
};

const netset_ops APPLY_OPS = {
	[](void *ctx, netset_op op, const netset_addr *a) {
		Apply &x = Apply::of(ctx).at();
		return x.done(x.net.addr(op != NETSET_REMOVE, sockaddr(a->ip), a->prefix),
			      "address " + ip_str(a->ip), op);
	},
	[](void *ctx, netset_op op, const netset_ip *a) {
		Apply &x = Apply::of(ctx).at();
		return x.done(x.net.bypass(op != NETSET_REMOVE, sockaddr(*a)), "bypass " + ip_str(*a), op);
	},
	[](void *ctx, netset_op op, const netset_route *r) {
		Apply &x = Apply::of(ctx).at();
		SOCKADDR_INET gw = sockaddr(r->gw);
		return x.done(x.net.route(op != NETSET_REMOVE, sockaddr(r->dst), r->prefix,
					  r->gw.fam ? &gw : nullptr),
			      "route " + ip_str(r->dst) + "/" + std::to_string(r->prefix), op);
	},
	[](void *ctx, netset_op op, const netset_redirect *r) {
		Apply &x = Apply::of(ctx).at();
		SOCKADDR_INET gw = sockaddr(r->gw);
		return x.done(x.net.redirect(op != NETSET_REMOVE, r->fam == AF_INET6, r->gw.fam ? &gw : nullptr),
			      "redirect", op);
	},
	[](void *ctx, netset_op op, const netset_dns *d) {
		Apply &x = Apply::of(ctx).at();
		std::vector<std::string> servers, domains;
		for (int i = 0; i < d->nservers; i++)
			servers.push_back(ip_str(d->servers[i]));
		for (int i = 0; i < d->ndomains; i++)
			domains.push_back(d->domains[i]);
		return x.done(x.net.dns(op != NETSET_REMOVE, servers, domains), "DNS", op);
	},
	[](void *ctx, netset_op op) {
		Apply &x = Apply::of(ctx).at();
		return x.done(x.net.dns_block(op != NETSET_REMOVE), "DNS block", op);
	},
};

} // namespace

Helper::Helper(NetOps &net, Notice notice)
	: net_(net), notice_(std::move(notice)), in_force_(new uvpn_netset)
{
	netset_init(in_force_.get());
}

Helper::~Helper() = default;

// The complete settings uvpn wants in force, one record a line: checked
// as a whole, then the difference to what is in force applied, adds
// before removes.  A failed add stops it: what went in stays, nothing is
// removed, so the tunnel has too much rather than too little, and uvpn
// ends the session whose settings failed and sends the set again
int Helper::net_set(const Msg &req)
{
	if (!req.body.empty())
		throw Fail{"EINVAL", "unexpected body"};
	std::unique_ptr<uvpn_netset> want(new uvpn_netset);
	netset_init(want.get());
	for (auto &f : req.fields) {
		if (f.first == "op" || f.first == "id")
			continue;
		if (netset_parse(want.get(), f.first.c_str(), f.second.c_str()) < 0)
			throw Fail{"EINVAL", "bad " + f.first.substr(0, 32) + " '" +
						     f.second.substr(0, 64) + "'"};
	}
	char err[256] = "";
	if (netset_check(want.get(), err, sizeof(err)) < 0)
		throw Fail{"EINVAL", err};
	return apply(*want);
}

int Helper::apply(const uvpn_netset &want)
{
	steps_.clear();
	Apply x{net_};
	x.steps = &steps_;
	int n = netset_apply(in_force_.get(), &want, &APPLY_OPS, &x);
	ULONGLONG t = GetTickCount64();
	net_.settle();
	if (GetTickCount64() - t >= 100)
		steps_.push_back("settled (" + std::to_string(GetTickCount64() - t) + " ms)");
	if (n < 0)
		throw Fail{"EIO", (x.err ? x.what + ": " + util::win_error(x.err)
					 : std::string("no room")) +
					  " (applied in part, nothing removed)"};
	return n;
}

void Helper::clear()
{
	uvpn_netset none;
	netset_init(&none);
	try {
		apply(none);
	} catch (const Fail &) {
		// what a failed remove left, NetConfig's end() removes
	}
}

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

		if (op == "net-set") {
			int n = net_set(req);
			reply.set("status", "ok").set("changed", std::to_string(n));
			return reply;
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
			// a peer's counters: there is no total
			if (!valid_label(r.str("peer")))
				throw Fail{"EINVAL", "bad peer"};
			notice_(req);
		} else if (op == "notice-peer") {
			Req r(req, {"peer", "kind", "state", "remote", "proto", "addr", "vpn4", "vpn6",
				    "retry", "redirect4", "redirect6", "dns", "domains", "routes"});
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
			if (r.has("addr"))
				r.addr("addr");
			if (r.has("vpn4") && r.addr("vpn4").si_family != AF_INET)
				throw Fail{"EINVAL", "bad vpn4"};
			if (r.has("vpn6") && r.addr("vpn6").si_family != AF_INET6)
				throw Fail{"EINVAL", "bad vpn6"};
			if (r.has("retry"))
				r.num("retry", 0, 86400);
			// what uvpn applies for this peer, shown in the status;
			// the helper acts only on net-set
			for (const char *k : {"redirect4", "redirect6"})
				if (r.has(k))
					r.num(k, 0, 1);
			if (r.has("dns"))
				for (auto &x : list(r.str("dns"), MAX_LIST))
					Req::addr_of("dns", x);
			if (r.has("domains"))
				for (auto &x : list(r.str("domains"), MAX_LIST))
					if (!valid_domain(x))
						throw Fail{"EINVAL", "bad domain '" + x + "'"};
			if (r.has("routes"))
				for (auto &x : list(r.str("routes"), MAX_ROUTES))
					check_prefix(x);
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
