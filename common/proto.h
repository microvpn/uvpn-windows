// SPDX-License-Identifier: MPL-2.0
// uvpn-windows: the pipe protocol between uvpn-service and its clients
// (uvpn-gui, uvpn-ctl).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
//
// One message-mode named pipe, \\.\pipe\uvpn.  A client sends one request
// message and reads one reply message (CallNamedPipe), so the pipe does the
// framing.  A message is UTF-8: "key=value" lines, then optionally an empty
// line and a raw body.
//
//   request                         reply
//   cmd=hello                       ok=1 version=1
//   cmd=status                      ok=1 state=… active=… profile=… (one each)
//                                   [uptime=SECONDS] [dns-block=1]
//                                   [peer=… (one each)]
//                                   [auth=SEQ auth-name=… [auth-peer=…]
//                                    auth-url=… | auth-challenge=…
//                                    auth-echo=0|1]
//   cmd=add name=N + body (config)  ok=1
//   cmd=remove name=N               ok=1
//   cmd=connect name=N              ok=1
//   cmd=disconnect                  ok=1
//   cmd=cr-response text=T          ok=1
//   cmd=log since=SEQ [wait=MS]     ok=1 next=SEQ epoch=N + body (log lines)
//
// log returns the lines from SEQ on; with wait, the service holds the reply
// until there is one (at most 10 s).  epoch changes with each connection,
// whose log starts over: the client then asks again from since=0.
//
// peer is one peer of the connected profile, in the profile's order, once
// uvpn reports them (docs/PRIVSEP.md in uvpn, "Peers"): its name ("profile"
// for the one at the top of the profile), then space-separated key=value:
// kind=server|mesh state=connecting|up|down|waiting [remote=HOST:PORT
// proto=udp|tcp addr=A] [vpn4=A vpn6=A rx=BYTES tx=BYTES: in up]
// [retry=SECONDS: in down].  Also in up: [stats-age=MS: how long ago uvpn
// read rx and tx, which it does every 2 s or so] [uptime=SECONDS] [redirect=1: its
// server carries all traffic] [dns=A,A [domains=D,D]: its server's DNS
// servers, for those domains, or with no domains for all names]
// [routes=D/P,D/P: the networks routed through the tunnel to it].  No value
// has a space.
//
// uptime (top level) is how long the tunnel has been connected, while
// it is; dns-block=1 means DNS outside the tunnel is blocked.
//
// auth is a server asking the user to authenticate, until the server is up
// or gone or it times out: auth-url is a page to sign in on (it comes from
// the server: open only https), auth-challenge a question in plain text,
// answered with cr-response (one line, at most 511 bytes; auth-echo=1: the
// answer may be shown as it is typed).  SEQ changes with each new one.
// auth-peer is the peer the server is, if uvpn says.
//
// Who may: add and remove need an administrator or a member of Network
// Configuration Operators (a manager).  Anyone may connect; the connection
// then belongs to that user.  disconnect, cr-response, the log's lines and
// status's auth-* are for its owner and managers only: for anyone else the
// log has no lines (next skips them) and status has no auth.
//
// A failed request replies ok=0 error=<text>.

#pragma once

#include <string>
#include <utility>
#include <vector>

#include "pipename.h"

namespace proto {

constexpr wchar_t PIPE_NAME[] = UVPN_PIPE_NAME;
constexpr int VERSION = UVPN_PIPE_VERSION;
constexpr size_t MAX_MSG = UVPN_PIPE_MSG;

struct Msg {
	std::vector<std::pair<std::string, std::string>> fields;
	std::string body;

	Msg &set(const std::string &k, const std::string &v)
	{
		fields.emplace_back(k, v);
		return *this;
	}

	// first value of @k, or "" if absent
	std::string get(const std::string &k) const
	{
		for (auto &f : fields)
			if (f.first == k)
				return f.second;
		return {};
	}

	std::vector<std::string> all(const std::string &k) const
	{
		std::vector<std::string> v;
		for (auto &f : fields)
			if (f.first == k)
				v.push_back(f.second);
		return v;
	}

	bool ok() const { return get("ok") == "1"; }

	std::string encode() const
	{
		std::string s;
		for (auto &f : fields) {
			s += f.first;
			s += '=';
			// values are single-line: drop CR/LF
			for (char c : f.second)
				if (c != '\r' && c != '\n')
					s += c;
			s += '\n';
		}
		if (!body.empty()) {
			s += '\n';
			s += body;
		}
		return s;
	}

	static Msg decode(const std::string &s)
	{
		Msg m;
		size_t pos = 0;
		while (pos < s.size()) {
			size_t nl = s.find('\n', pos);
			std::string line = s.substr(
				pos, nl == std::string::npos ? std::string::npos : nl - pos);
			pos = nl == std::string::npos ? s.size() : nl + 1;
			if (!line.empty() && line.back() == '\r')
				line.pop_back();
			if (line.empty()) {
				m.body = s.substr(pos);
				break;
			}
			size_t eq = line.find('=');
			if (eq == std::string::npos)
				m.set(line, "");
			else
				m.set(line.substr(0, eq), line.substr(eq + 1));
		}
		return m;
	}
};

inline Msg error(const std::string &text)
{
	return Msg().set("ok", "0").set("error", text);
}

inline Msg ok()
{
	return Msg().set("ok", "1");
}

} // namespace proto
