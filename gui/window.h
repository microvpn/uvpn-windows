// SPDX-License-Identifier: MPL-2.0
// uvpn's window: the connection as the logo's orb, the one thing to do about
// it, the traffic, the peers; while disconnected, the profiles to pick from,
// add and remove; the log behind "Show log".  Drawn on Mica (canvas.h); a fixed width, the
// height of what it shows unless the user sets one.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <windows.h>

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "a11y.h"
#include "canvas.h"
#include "model.h"
#include "views.h"

namespace window {

struct Actions {
	std::function<void(const std::string &profile)> connect;
	std::function<void()> disconnect;
	std::function<void()> add_profile;
	std::function<void(const std::string &profile)> remove_profile;
	std::function<void()> show_log;
	std::function<void()> show_map;
	// managed mode: a button's text key ("sign_in", "connect", ...)
	std::function<void(const std::string &key)> managed;
};

// Also what a screen reader sees of it (a11y.h); Tab moves between what
// can be clicked, with a ring around it
class Window : public a11y::Host {
public:
	// @icons: disconnected, connecting, connected; small, then big
	bool create(HINSTANCE inst, const model::Model *m, Actions actions, HICON icons[6]);
	void show();
	// The model changed
	void changed();
	// The profile Connect connects: the one chosen, the one last connected,
	// or the first
	std::string profile() const;

	// a11y::Host
	HWND hwnd() const override { return w_; }
	const std::vector<a11y::Item> &items() const override { return items_; }
	std::string focused() const override { return focus_; }
	void focus(const std::string &key) override;
	void invoke(const std::string &key) override;

private:
	enum { PRIMARY, LOG, SELECT, REMOVE, ADD, MAP, LINK };
	struct Button {
		D2D1_RECT_F r;
		int id;
		bool enabled;
		std::string profile; // SELECT, REMOVE: whose; LINK: its text key
	};

	static LRESULT CALLBACK proc(HWND w, UINT msg, WPARAM wp, LPARAM lp);
	LRESULT handle(UINT msg, WPARAM wp, LPARAM lp);
	void draw(ID2D1DeviceContext *dc, D2D1_SIZE_F size);
	// The height to what it shows, once that has held still for a moment,
	// in a short animated resize; @at_once: now, as it is
	void fit(bool at_once = false);
	// the animation timer, at the rate the orb and what moves need, or none
	// (idle, hidden)
	void tick();
	// something is on its way: a number, a row, a fade, the height
	bool busy(uint64_t now) const;
	void press(Button b);
	// step through the profiles (+1, -1)
	void select(int step);
	void tooltip(LPARAM lp);
	const Button *button_at(D2D1_POINT_2F pt) const;
	bool hot(int id, const std::string &profile = {}) const;
	float profiles(views::Painter &p, float y, float W);
	void item(a11y::Item::Role role, const std::string &key, const std::string &name,
		  D2D1_RECT_F r, bool focusable = true, bool live = false);
	static std::string key(const Button &b);
	void activate(const std::string &key);
	void tab(int step);
	D2D1_POINT_2F dips(LPARAM lp) const;

	HWND w_ = nullptr, tip_ = nullptr;
	const model::Model *m_ = nullptr;
	Actions actions_;
	HICON *icons_ = nullptr;
	int icon_ = -1;
	UINT frame_ms_ = 0; // the animation timer's, 0: none
	canvas::Canvas canvas_;
	views::Fonts fonts_;
	views::PeerList list_;
	std::vector<Button> buttons_;
	std::string primary_key_; // managed mode: the primary button's text key
	int hover_ = -1;          // the button under the mouse: its id
	std::string hover_profile_; // and whose, for a profile's
	std::vector<a11y::Item> items_; // as of the last draw, in reading order
	std::string focus_;             // an item's key
	bool focus_ring_ = false;       // shown: since a key moved the focus
	std::string spoken_;            // the state, as screen readers last heard it
	a11y::Provider *uia_ = nullptr;
	std::string chosen_;
	std::wstring tip_text_;
	float want_ = 0;            // the height that shows it all, DIPs
	size_t fitted_ = (size_t)-1; // the peer count it was fitted to
	bool user_sized_ = false, sizing_ = false, moving_ = false;
	// the height, debounced, and the resize under way to it (ours: not the
	// user's, so it never turns fitting off)
	motion::Settle settle_;
	struct {
		int from = 0, to = 0;
		uint64_t at = 0;
		bool on = false;
	} resize_;
	static constexpr uint64_t RESIZE_MS = 200, FADE_MS = 300;
	// the traffic tiles: rates rolling to the measured ones, which fade in;
	// the tiles and the graph fade in when the session connects
	motion::Tween rx_, tx_;
	uint64_t rated_at_ = 0, connected_at_ = 0;
	bool was_up_ = false;
	// the Easter egg: five clicks on the orb, each soon after the last
	static constexpr uint64_t EGG_MS = 3200, CLICK_GAP_MS = 600;
	D2D1_POINT_2F orb_at_ = {0, 0};
	float orb_r_ = 0;
	int clicks_ = 0;
	uint64_t clicked_at_ = 0, egg_at_ = 0;
	// a click at @pt: on the orb, counted
	void orb_click(D2D1_POINT_2F pt);
	double egg(uint64_t now) const
	{
		return egg_at_ && now < egg_at_ + EGG_MS ? (double)(now - egg_at_) / EGG_MS : -1;
	}
	std::string pressed_; // the button the mouse went down on: its key
};

} // namespace window
