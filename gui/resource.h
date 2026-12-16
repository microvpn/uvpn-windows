// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
#pragma once

// the flavour's icon, when it has one (flavour.rc): the program's own, so
// the lowest id, and the tray's in every state
#define IDI_FLAVOUR 99
// the flavour's logo (flavour.rc), an SVG or PNG as it is
#define IDR_LOGO 300

// the program's own icon, the logo, for its shortcut and so its taskbar
// button: the lowest id comes first
#define IDI_APP 100

// in this order: the GUI indexes them from IDI_DISCONNECTED
#define IDI_DISCONNECTED 101
#define IDI_CONNECTING 102
#define IDI_CONNECTED 103

// the challenge dialog
#define IDD_CHALLENGE 200
#define IDC_PROMPT 201
#define IDC_ANSWER 202
