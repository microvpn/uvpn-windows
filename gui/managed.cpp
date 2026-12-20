// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "managed.h"

#include <cctype>

#include "flavour.h"

namespace managed {

namespace {

// "error(code)" and "reason(code)": the key for @code's line, or none
std::string resolve(const char *kind, const std::string &code)
{
	if (code.empty())
		return {};
	std::string key = std::string(kind) + "." + code;
	if (!has_text(key))
		return "error.generic";
	return text(key).empty() ? std::string() : key;
}

// "KEY LEVEL TEXT", split at the first two spaces

} // namespace

const char *name(Screen s)
{
	switch (s) {
	case Screen::unreachable: return "unreachable";
	case Screen::not_set_up: return "not-set-up";
	case Screen::unavailable: return "unavailable";
	case Screen::other_user: return "other-user";
	case Screen::disconnecting: return "disconnecting";
	case Screen::connected: return "connected";
	case Screen::connecting: return "connecting";
	case Screen::starting: return "starting";
	case Screen::removing: return "removing";
	case Screen::signing_in: return "signing-in";
	case Screen::ready: return "ready";
	case Screen::signed_out: return "signed-out";
	}
	return "";
}

bool has_text(const std::string &key)
{
	for (auto &t : flavour::TEXTS)
		if (key == t.key)
			return true;
	return false;
}

std::string text(const std::string &key)
{
	for (auto &t : flavour::TEXTS)
		if (key == t.key)
			return t.text;
	return {};
}

View view(const model::Model &m)
{
	View v;
	// the table, row by row: the first that holds
	if (!m.service_up) {
		v.screen = Screen::unreachable;
		return v;
	}
	if (m.managed_unavailable) {
		v.screen = Screen::unavailable;
		v.line = "unavailable";
		return v;
	}
	if (!m.managed && !m.managed_other) {
		v.screen = Screen::not_set_up;
		v.line = "not_set_up";
		return v;
	}
	if (m.managed_other || m.tunnel_owner == "other") {
		v.screen = Screen::other_user;
		v.line = "in_use";
	} else if (m.state == "disconnecting") {
		v.screen = Screen::disconnecting;
		v.line = "disconnecting";
	} else if (m.state == "connected") {
		v.screen = Screen::connected;
		v.buttons = {"disconnect"};
	} else if (m.state == "connecting") {
		v.screen = Screen::connecting;
		v.line = "connecting";
		v.buttons = {"disconnect"};
	} else if (m.account == "starting") {
		v.screen = Screen::starting;
		v.line = "starting";
	} else if (m.account == "removing") {
		v.screen = Screen::removing;
		v.line = "removing";
	} else if (m.account == "signing-in") {
		v.screen = Screen::signing_in;
		v.line = "signing_in";
		v.under = m.account_text; // what to do: the provider's
		v.buttons = {"cancel"};
	} else if (m.account == "signed-in") {
		v.screen = Screen::ready;
		v.line = resolve("reason", m.tunnel_reason);
		if (!v.line.empty())
			v.under = m.tunnel_text;
		v.buttons = {"connect", "sign_out", "remove_device"};
	} else {
		v.screen = Screen::signed_out;
		v.line = resolve("error", m.account_error);
		if (!v.line.empty())
			v.under = m.account_text;
		else
			v.line = m.enrolled ? "signed_out" : "set_up";
		v.buttons = {"sign_in"};
		if (m.enrolled)
			v.buttons.push_back("remove_device");
	}
	return v;
}

} // namespace managed
