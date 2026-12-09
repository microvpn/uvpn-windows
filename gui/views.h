// SPDX-License-Identifier: MPL-2.0
// The pieces the tray flyout and the main window are drawn from, on a
// canvas::Canvas, in DIPs: text and cards, the connection orb, the traffic
// graph, the list of peers.  What they say comes from format.h.

#pragma once

#include <wrl/client.h>

#include <set>
#include <string>
#include <vector>

#include "canvas.h"
#include "model.h"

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
void orb(Painter &p, D2D1_POINT_2F centre, float radius, OrbState s, double t);

// The last minute of traffic, download over upload, scaled to its peak
void graph(Painter &p, D2D1_RECT_F r, const model::Model &m, const Fonts &f);

// The peers, a row each.  Up to FEW all show their details; more, one at
// a time, opened with a click.  It scrolls when it does not fit.
class PeerList {
public:
	static constexpr size_t FEW = 3;
	static constexpr float ROW = 34.0f;

	void draw(Painter &p, D2D1_RECT_F area, const model::Model &m, const Fonts &f);
	// The height that shows every row, as of the last draw
	float content_height() const { return content_; }

	// A click at @pt (DIPs): true if a row opened or closed
	bool click(D2D1_POINT_2F pt);
	void scroll(float dips) { scroll_ += dips; }
	// The full DNS of the row whose DNS line is at @pt, if it was cut short
	std::string tooltip(D2D1_POINT_2F pt) const;

private:
	bool expanded(const model::Peer &p) const;
	// a row's details: where, its addresses, its DNS (cut to fit)
	std::string details(Painter &p, const model::Peer &peer, const Fonts &f, float width,
			    float *height, bool *cut) const;

	struct Hit {
		D2D1_RECT_F row, dns;
		std::string name, dns_full;
	};
	std::vector<Hit> hits_;
	size_t count_ = 0;
	std::string open_;              // the one open, among many
	std::set<std::string> closed_; // the ones closed, among few
	float scroll_ = 0, content_ = 0;
};

} // namespace views
