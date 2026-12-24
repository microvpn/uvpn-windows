// SPDX-License-Identifier: MPL-2.0
// uvpn-service: what a request on the GUI's pipe is answered (answer.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include <windows.h>

#include <string>

#include "answer.h"
#include "caller.h"
#include "profiles.h"
#include "proto.h"
#include "util.h"

using proto::Msg;

namespace {

Msg add_profile(const Msg &req)
{
	std::string name = req.get("name");
	wchar_t path[MAX_PATH];
	if (!profile_path(name.c_str(), path, MAX_PATH))
		return proto::error("invalid profile name '" + name +
				    "': use letters, digits, space, '-', '_' and '.'");
	char why[CONTROL_ERR];
	if (!profile_check(req.body.data(), req.body.size(), why, sizeof(why)))
		return proto::error(why);

	std::wstring tmp = std::wstring(path) + L".tmp";
	HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
			       FILE_ATTRIBUTE_NORMAL, nullptr);
	if (h == INVALID_HANDLE_VALUE)
		return proto::error("cannot write the profile: " + util::win_error(GetLastError()));
	DWORD n;
	BOOL ok = WriteFile(h, req.body.data(), (DWORD)req.body.size(), &n, nullptr);
	CloseHandle(h);
	if (!ok || !MoveFileExW(tmp.c_str(), path, 0)) {
		DWORD e = GetLastError();
		DeleteFileW(tmp.c_str());
		if (e == ERROR_ALREADY_EXISTS)
			return proto::error("a profile named '" + name + "' already exists");
		return proto::error("cannot write the profile: " + util::win_error(e));
	}
	return proto::ok();
}

Msg remove_profile(const std::string &name, struct control *control)
{
	wchar_t path[MAX_PATH];
	if (!profile_path(name.c_str(), path, MAX_PATH))
		return proto::error("no profile '" + name + "'");
	if (control_is_active(control, name.c_str()))
		return proto::error("'" + name + "' is connected: disconnect first");
	if (!DeleteFileW(path))
		return proto::error("cannot remove '" + name +
				    "': " + util::win_error(GetLastError()));
	return proto::ok();
}

Msg status(struct who who, struct control *control, struct provider *provider)
{
	char *text = control_status(control, who);
	if (!text)
		return proto::error("out of memory");
	Msg m = proto::ok();
	for (auto &f : Msg::decode(text).fields)
		m.fields.push_back(f);
	free(text);
	char(*names)[PROFILE_NAME];
	int n = profile_list(&names);
	for (int i = 0; i < n; i++)
		m.set("profile", names[i]);
	free(names);
	char managed[PROVIDER_STATUS]; // managed mode's, for a provider's user
	provider_status(provider, who, managed, sizeof(managed));
	for (auto &f : Msg::decode(managed).fields)
		m.fields.push_back(f);
	return m;
}

// Lines from @since on; with @wait_ms, wait that long for one to come.
// Someone else's lines are left out: the reply then has no body, and next
// skips them.
Msg log(uint64_t since, DWORD wait_ms, struct who who, struct control *control)
{
	uint64_t next, epoch;
	char *text = control_log(control, since, wait_ms, who, &next, &epoch);
	if (!text)
		return proto::error("out of memory");
	Msg m = proto::ok();
	m.body = text;
	free(text);
	return m.set("next", std::to_string(next)).set("epoch", std::to_string(epoch));
}

Msg connect(const std::string &name, struct who who, struct control *control)
{
	char err[CONTROL_ERR];
	return control_connect(control, name.c_str(), who, err, sizeof(err)) ? proto::ok()
										 : proto::error(err);
}

Msg cr_response(const std::string &text, struct who who, struct control *control)
{
	char err[CONTROL_ERR];
	return control_cr_response(control, text.data(), text.size(), who, err, sizeof(err))
		       ? proto::ok()
		       : proto::error(err);
}

Msg press(struct provider *provider, const std::string &action, struct who who)
{
	char err[CONTROL_ERR];
	return provider_press(provider, action.c_str(), who, err, sizeof(err)) ? proto::ok()
										   : proto::error(err);
}

Msg handle(const Msg &req, struct who who, struct control *control, struct provider *provider)
{
	for (auto &f : req.fields)
		if (f.second.find('\0') != std::string::npos) // C would read less of it
			return proto::error("a NUL in '" + f.first + "'");
	std::string cmd = req.get("cmd");
	if (cmd == "hello")
		return proto::ok().set("version", std::to_string(proto::VERSION));
	if (cmd == "status")
		return status(who, control, provider);
	if (cmd == "log")
		return log(strtoull(req.get("since").c_str(), nullptr, 10),
			   strtoul(req.get("wait").c_str(), nullptr, 10), who, control);
	// managed mode (uvpn's docs/GUI-CONTRACT.md): connect with no name is
	// the provider's tunnel
	if (cmd == "connect" && req.get("name").empty() && provider_has(provider, who))
		return press(provider, "connect", who);
	if (cmd == "connect")
		return connect(req.get("name"), who, control);
	if (cmd == "disconnect")
		return press(provider, "disconnect", who); // the tunnel, and managed mode's
	if (cmd == "sign-in" || cmd == "cancel" || cmd == "sign-out" || cmd == "remove-device")
		return press(provider, cmd, who);
	if (cmd == "cr-response")
		return cr_response(req.get("text"), who, control);
	if ((cmd == "add" || cmd == "remove") && !who.manager)
		return proto::error(NOT_MANAGER);
	if (cmd == "add")
		return add_profile(req);
	if (cmd == "remove")
		return remove_profile(req.get("name"), control);
	return proto::error("unknown command '" + cmd + "'");
}

} // namespace

std::string answer(const std::string &req, struct who who, struct control *control,
		   struct provider *provider)
{
	std::string reply = handle(Msg::decode(req), who, control, provider).encode();
	if (reply.size() > proto::MAX_MSG)
		reply = proto::error("reply too large").encode();
	return reply;
}
