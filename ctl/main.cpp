// SPDX-License-Identifier: MPL-2.0
// uvpn-ctl: uvpn's command line, for scripts: what the GUI asks of the
// service, over the same pipe (common/proto.h) and with the same rights.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include <windows.h>

#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>

#include "proto.h"
#include "util.h"

using proto::Msg;
using util::narrow;

namespace {

int usage()
{
	fprintf(stderr, "usage: uvpn-ctl status|connect [NAME]|disconnect|log|add FILE [NAME]|\n"
			"  remove NAME|cr-response TEXT|\n"
			"  sign-in|cancel|sign-out|remove-device (managed mode; connect with\n"
			"  no NAME is managed mode's)\n");
	return 2;
}

} // namespace

int wmain(int argc, wchar_t **argv)
{
	if (argc < 2)
		return usage();
	std::string cmd = narrow(argv[1]);
	Msg req;
	req.set("cmd", cmd);
	if ((cmd == "connect" || cmd == "remove") && argc >= 3) {
		req.set("name", narrow(argv[2]));
	} else if (cmd == "cr-response" && argc >= 3) {
		req.set("text", narrow(argv[2]));
	} else if (cmd == "log") {
		req.set("since", "0");
	} else if (cmd == "add" && argc >= 3) {
		std::ifstream f(argv[2], std::ios::binary);
		if (!f) {
			fprintf(stderr, "uvpn-ctl: cannot read %ls\n", argv[2]);
			return 1;
		}
		req.body.assign(std::istreambuf_iterator<char>(f), {});
		std::wstring name = argc >= 4 ? argv[3] : argv[2];
		if (argc < 4) {
			name = name.substr(name.find_last_of(L"\\/") + 1);
			name = name.substr(0, name.find_last_of(L'.'));
		}
		req.set("name", narrow(name));
	} else if (cmd != "status" && cmd != "disconnect" && cmd != "hello" && cmd != "connect" &&
		   cmd != "sign-in" && cmd != "cancel" && cmd != "sign-out" && cmd != "remove-device") {
		return usage();
	}

	Msg r = util::call(req, 5000);
	if (!r.ok()) {
		fprintf(stderr, "uvpn-ctl: %s\n", r.get("error").c_str());
		return 1;
	}
	if (cmd == "status") {
		printf("state: %s", r.get("state").c_str());
		if (!r.get("active").empty())
			printf(" (%s)", r.get("active").c_str());
		printf("\n");
		if (!r.get("uptime").empty())
			printf("uptime: %s\n", r.get("uptime").c_str());
		if (!r.get("dns-block").empty())
			printf("dns-block: %s\n", r.get("dns-block").c_str());
		for (auto &p : r.all("profile"))
			printf("profile: %s\n", p.c_str());
		for (auto &p : r.all("peer"))
			printf("peer: %s\n", p.c_str());
		if (!r.get("auth").empty())
			printf("auth: %s%s asks: %s\n", r.get("auth-name").c_str(),
			       r.get("auth-peer").empty() ? ""
							  : (" (peer " + r.get("auth-peer") + ")").c_str(),
			       (r.get("auth-url") + r.get("auth-challenge")).c_str());
		// managed mode's (GUI-CONTRACT.md), as they come
		for (auto &f : r.fields)
			if (f.first == "managed" || f.first.rfind("account", 0) == 0 ||
			    f.first.rfind("tunnel-", 0) == 0)
				printf("%s: %s\n", f.first.c_str(), f.second.c_str());
	} else if (cmd == "log") {
		fwrite(r.body.data(), 1, r.body.size(), stdout);
	} else if (cmd == "hello") {
		printf("protocol version %s\n", r.get("version").c_str());
	}
	if (!r.get("warning").empty())
		fprintf(stderr, "warning: %s\n", r.get("warning").c_str());
	return 0;
}
