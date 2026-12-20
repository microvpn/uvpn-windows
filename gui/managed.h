// SPDX-License-Identifier: MPL-2.0
// Managed mode's screens: what the window shows for a status, as uvpn's
// docs/GUI-CONTRACT.md (section 3) says, row for row.  The reference for
// the other platforms' GUIs, which implement the same table and run the
// same vectors (uvpn's test/vectors/managed.json): standard C++ only, no
// windows.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <string>
#include <vector>

#include "model.h"

namespace managed {

enum class Screen {
	unreachable,
	not_set_up,
	unavailable,
	other_user,
	disconnecting,
	connected,
	connecting,
	starting,
	removing,
	signing_in,
	ready,
	signed_out,
};

// as the contract names it: "not-set-up"
const char *name(Screen s);

struct View {
	Screen screen = Screen::unreachable;
	std::string line;  // a text key of the flavour; empty: no line
	std::string under; // the provider's text under the line, or empty
	std::vector<std::string> buttons; // in order: "sign_in", "connect", ...
};

View view(const model::Model &m);

// The flavour's text for @key; empty for none, or a key it has empty
std::string text(const std::string &key);
// whether the flavour has @key at all
bool has_text(const std::string &key);


} // namespace managed
