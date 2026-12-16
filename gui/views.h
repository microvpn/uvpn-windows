// SPDX-License-Identifier: MPL-2.0
// The pieces the tray flyout and the main window are drawn from, on a
// canvas::Canvas, in DIPs: text and cards, the connection orb, the traffic
// graph, the list of peers.  What they say comes from format.h.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <wrl/client.h>

#include <map>
#include <set>
#include <string>
#include <vector>

#include "canvas.h"
#include "model.h"
#include "motion.h"

namespace views {

using Microsoft::WRL::ComPtr;

struct Fonts {
	ComPtr<IDWriteTextFormat> title, heading, body, label, mono;
	bool create(canvas::Canvas &c);
};

// One draw: a brush for any colour, text, cards, shapes
class Painter {
public:
	Painter(canvas::Canvas &c, ID2D1DeviceContext *dc);

	ID2D1DeviceContext *dc() const { return dc_; }
	ID2D1SolidColorBrush *brush(UINT32 colour, float alpha = 1.0f);

	void text(const std::string &s, IDWriteTextFormat *f, D2D1_RECT_F r, UINT32 colour,
		  float alpha = 1.0f, DWRITE_TEXT_ALIGNMENT align = DWRITE_TEXT_ALIGNMENT_LEADING);
	// @s on one line in @r, ending in "…" where it does not fit
	void line(const std::string &s, IDWriteTextFormat *f, D2D1_RECT_F r, UINT32 colour,
		  float alpha = 1.0f);
	// The size @s takes, wrapped at @width: its height and lines
	float text_height(const std::string &s, IDWriteTextFormat *f, float width, int *lines = nullptr);

	// A raised surface over the backdrop
	void card(D2D1_RECT_F r, float fill = 0.055f);
	ComPtr<ID2D1PathGeometry> diamond(D2D1_POINT_2F centre, float radius);

private:
	canvas::Canvas &c_;
	ID2D1DeviceContext *dc_;
	ComPtr<ID2D1SolidColorBrush> brush_;
};

// The connection, as the logo: an outline in the state's colour around a
// diamond.  @t: seconds, for the glow's pulse
enum class OrbState { idle, connecting, connected };
OrbState orb_state(const model::Model &m);

// Whether Windows may animate (Settings, Accessibility, Animation effects)
bool animations();
// @egg: how far the Easter egg has come (0..1), or < 0 for none.  The orb
// spins twice, swells, and runs through the colours; without animations
// only the colours change
void orb(Painter &p, D2D1_POINT_2F centre, float radius, OrbState s, double t, double egg = -1);
// The egg's sparks, drawn over everything: a shockwave and small diamonds
// spiralling out from the orb, fading
void sparks(Painter &p, D2D1_POINT_2F centre, float radius, double egg);

// The last minute of traffic, download over upload, scaled to its peak.
// @phase: seconds since the last sample (up to 2, when the next is late);
// the plot scrolls left by as much, so it moves on all the time, not in
// steps
void graph(Painter &p, D2D1_RECT_F r, const model::Model &m, const Fonts &f, double phase = 0);

// The peers, a row each.  Up to @few all show their details; more, one at
// a time, opened with a click.  It scrolls when it does not fit.
class PeerList {
public:
	static constexpr float ROW = 34.0f;
	// up to this many peers all show their details at first
	size_t few = 3;

	// @now: a clock in ms, for what moves (GetTickCount64)
	void draw(Painter &p, D2D1_RECT_F area, const model::Model &m, const Fonts &f,
		  uint64_t now);
	// Something in it is still moving at @now: draw again soon
	bool moving(uint64_t now) const;
	// The height that shows every row, as of the last draw
	float content_height() const { return content_; }

	// A click at @pt (DIPs): true if a row opened or closed
	bool click(D2D1_POINT_2F pt);
	void scroll(float dips) { scroll_ += dips; }
	// The full DNS of the row whose DNS line is at @pt, if it was cut short
	std::string tooltip(D2D1_POINT_2F pt) const;

	// Every row, as of the last draw: for keyboard focus and screen readers.
	// A row out of sight has an empty rect.
	struct Hit {
		D2D1_RECT_F row, dns;
		std::string name, dns_full;
		std::string summary; // what it says, in words
		bool open;
	};
	const std::vector<Hit> &rows() const { return hits_; }
	// Open or close the row of peer @name
	void toggle(const std::string &name);
	// Scroll the row of peer @name into sight, at the next draw
	void reveal(const std::string &name) { reveal_ = name; }

private:
	bool expanded(const model::Peer &p) const;
	// a row's details: where, its addresses, its DNS (cut to fit)
	std::string details(Painter &p, const model::Peer &peer, const Fonts &f, float width,
			    float *height, bool *cut) const;
	// a row in words
	std::string said(Painter &p, const model::Peer &peer, const std::string &active,
			 const Fonts &f, float width, bool open) const;

	// a peer's rates as shown: rolling to the measured ones, which fade in
	// once there are two readings
	struct Live {
		motion::Tween rx, tx;
		uint64_t rated_at = 0; // 0: not rated
	};
	static constexpr uint64_t SLIDE_MS = 350, FADE_MS = 250;

	std::vector<Hit> hits_;
	size_t count_ = 0;
	motion::Order order_;
	std::map<std::string, Live> live_;
	std::map<std::string, float> tops_;  // each row's place at the last draw
	std::map<std::string, float> slide_; // where a moved row slides from: off its place
	uint64_t slide_at_ = 0;
	std::string open_;              // the one open, among many
	std::set<std::string> closed_; // the ones closed, among few
	float scroll_ = 0, content_ = 0;
	std::string reveal_;
};

} // namespace views
