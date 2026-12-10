// SPDX-License-Identifier: MPL-2.0
// The map: the connection as a small solar system (map_sim.h), in a window
// of its own that can be resized.  Drag a planet or the star and it springs
// back; drag the sky to pan, the wheel zooms, a double-click (or Home) puts
// it back.  It animates only while it is shown and not minimized.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <windows.h>

#include <map>
#include <vector>

#include "canvas.h"
#include "map_sim.h"
#include "model.h"
#include "views.h"

namespace map {

class Window {
public:
	bool create(HINSTANCE inst, const model::Model *m, HICON icon_big, HICON icon_small);
	void show();
	// The model changed
	void changed();

private:
	static LRESULT CALLBACK proc(HWND w, UINT msg, WPARAM wp, LPARAM lp);
	LRESULT handle(UINT msg, WPARAM wp, LPARAM lp);
	void draw(ID2D1DeviceContext *dc, D2D1_SIZE_F size);
	void tooltip(views::Painter &p, D2D1_SIZE_F size);
	void animate(bool on);
	void fit(float dt);
	Vec world(D2D1_POINT_2F s) const;
	D2D1_POINT_2F dips(LPARAM lp) const;
	ID2D1RadialGradientBrush *grad(int kind, uint32_t colour);
	ID2D1StrokeStyle *dashes(float on, float off, float offset);

	HWND w_ = nullptr;
	const model::Model *m_ = nullptr;
	canvas::Canvas canvas_;
	views::Fonts fonts_;
	Microsoft::WRL::ComPtr<IDWriteTextFormat> name_, small_, mono_;
	Sim sim_;
	struct Star {
		float u, v, f, size, a, tw, ph;
		int layer;
	};
	std::vector<Star> stars_;
	// per device
	ID2D1DeviceContext *dc_ = nullptr;
	// radial gradients by kind and colour (map.cpp's grad())
	std::map<uint64_t, Microsoft::WRL::ComPtr<ID2D1RadialGradientBrush>> grads_;

	float cam_x_ = 0, cam_y_ = 0, zoom_ = 1;
	bool user_zoom_ = false; // the wheel moved it: no more fitting
	D2D1_SIZE_F size_ = {};
	LARGE_INTEGER last_ = {}, freq_ = {};
	bool animating_ = false;
	bool locked_ = false;  // the session: no frames until it is unlocked
	bool cloaked_ = false; // on another virtual desktop: a look twice a second
	// the mouse
	Sim::Hit hover_, held_;
	bool panning_ = false;
	D2D1_POINT_2F mouse_ = {-1000, -1000}, pan_from_ = {};
	float pan_cam_x_ = 0, pan_cam_y_ = 0;
	Vec last_w_, held_v_;
	ULONGLONG last_move_ = 0;
};

} // namespace map
