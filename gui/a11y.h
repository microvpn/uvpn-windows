// SPDX-License-Identifier: MPL-2.0
// What screen readers see of a window that draws itself (canvas.h): a UI
// Automation provider over a list of items the window keeps as it draws,
// each a button, a text or a list item with its name and where it is.
// Items are known by a key that stays the same from one draw to the next
// ("primary", "select:work"), so the provider holds keys, not items.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <windows.h>
#include <d2d1.h>

#include <string>
#include <vector>

namespace a11y {

struct Item {
	enum Role { BUTTON, TEXT, LIST_ITEM } role;
	std::string key;  // stays across draws
	std::string name; // what it says, in words (UTF-8)
	D2D1_RECT_F r;    // in DIPs, in the client area; empty: out of sight
	bool focusable = true;
	bool live = false; // its changes are announced (the state)
	bool enabled = true;
};

// The window's side
class Host {
public:
	virtual ~Host() = default;
	virtual HWND hwnd() const = 0;
	virtual const std::vector<Item> &items() const = 0;
	virtual std::string focused() const = 0; // a key, or none
	virtual void focus(const std::string &key) = 0;
	// Do what a click does; posted, not done under the screen reader's call
	virtual void invoke(const std::string &key) = 0;
};

class Provider;

// The window's WM_GETOBJECT
LRESULT get_object(Host *h, Provider **root, WPARAM wp, LPARAM lp);
// Tell screen readers: the focus moved to @key; @key's text changed
void focus_changed(Provider *root, const std::string &key);
void text_changed(Provider *root, const std::string &key);
// At WM_DESTROY
void disconnect(Provider **root);

} // namespace a11y
