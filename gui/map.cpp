// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "map.h"

#include <dwmapi.h>
#include <wtsapi32.h>
#include <windowsx.h>

#include <algorithm>
#include <cmath>

#include "format.h"
#include "util.h"

using Microsoft::WRL::ComPtr;

namespace map {

namespace col = canvas::colour;

namespace {

constexpr wchar_t CLASS[] = L"uvpn-map";
constexpr UINT_PTR TIMER_FRAME = 1;
constexpr UINT FRAME_MS = 16, FRAME_MS_BACK = 33; // in front, behind other windows
constexpr uint32_t SKY = 0x07090e, SHEET = 0x10131a, MOON = 0xd9e2f2, ROUTE = 0xc4ccd9;
enum { HALO, SPARK, PLANET }; // grad()'s kinds

constexpr double TAU = 6.283185307179586;

float fmod_pos(float a, float m)
{
	float r = fmodf(a, m);
	return r < 0 ? r + m : r;
}

// @x (from the clock, in double) within one @period, as a float: a float
// clock would lose the frames of a map left open for days
float cyc(double x, double period)
{
	return (float)fmod(x, period);
}

// The frame rate: full in front, half behind, or with Windows told not to
// animate (the map then holds still but for traffic)
UINT frame_ms(bool front)
{
	return front && views::animations() ? FRAME_MS : FRAME_MS_BACK;
}

uint32_t mix(uint32_t c, float k, uint32_t to)
{
	auto ch = [&](int s) {
		float a = (float)((c >> s) & 0xff), b = (float)((to >> s) & 0xff);
		return (uint32_t)(a + (b - a) * k) << s;
	};
	return ch(16) | ch(8) | ch(0);
}

} // namespace

bool Window::create(HINSTANCE inst, const model::Model *m, HICON icon_big, HICON icon_small)
{
	m_ = m;
	QueryPerformanceFrequency(&freq_);
	// the sky: three layers, the nearer ones bigger and moving more
	uint32_t seed = 777;
	auto rnd = [&] {
		seed = seed * 1664525u + 1013904223u;
		return (seed >> 8) / 16777216.0f;
	};
	const struct {
		int n;
		float f, size;
	} layers[] = {{260, 0.12f, 0.7f}, {130, 0.3f, 1.1f}, {45, 0.6f, 1.7f}};
	for (int l = 0; l < 3; l++)
		for (int i = 0; i < layers[l].n; i++)
			stars_.push_back({rnd(), rnd(), layers[l].f, layers[l].size * (0.5f + rnd() * 0.7f),
					  0.35f + rnd() * 0.6f, 0.5f + rnd() * 2.5f, rnd() * 6.28f, l});

	WNDCLASSEXW wc = {sizeof(wc)};
	wc.lpfnWndProc = proc;
	wc.hInstance = inst;
	wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
	wc.hIcon = icon_big;
	wc.hIconSm = icon_small;
	wc.lpszClassName = CLASS;
	wc.style = CS_DBLCLKS;
	RegisterClassExW(&wc);
	UINT dpi = GetDpiForSystem();
	w_ = CreateWindowExW(WS_EX_NOREDIRECTIONBITMAP, CLASS, (std::wstring(flavour::PRODUCT_W) + L" map").c_str(), WS_OVERLAPPEDWINDOW,
			     CW_USEDEFAULT, CW_USEDEFAULT, MulDiv(980, dpi, 96), MulDiv(700, dpi, 96),
			     nullptr, nullptr, inst, this);
	return w_ != nullptr;
}

LRESULT CALLBACK Window::proc(HWND w, UINT msg, WPARAM wp, LPARAM lp)
{
	if (msg == WM_NCCREATE) {
		auto *self = (Window *)((CREATESTRUCTW *)lp)->lpCreateParams;
		self->w_ = w;
		SetWindowLongPtrW(w, GWLP_USERDATA, (LONG_PTR)self);
	}
	auto *self = (Window *)GetWindowLongPtrW(w, GWLP_USERDATA);
	return self ? self->handle(msg, wp, lp) : DefWindowProcW(w, msg, wp, lp);
}

void Window::show()
{
	sim_.update(*m_);
	ShowWindow(w_, IsIconic(w_) ? SW_RESTORE : SW_SHOW);
	SetForegroundWindow(w_);
	animate(true);
}

// Hidden, the map waits: show() takes the model as it is then (and gone
// peers do not pile up meanwhile)
void Window::changed()
{
	if (animating_)
		sim_.update(*m_);
}

// A frame each FRAME_MS while it can be seen; none otherwise
void Window::animate(bool on)
{
	on = on && IsWindowVisible(w_) && !IsIconic(w_) && !locked_;
	if (on && !animating_)
		QueryPerformanceCounter(&last_);
	if (on)
		SetTimer(w_, TIMER_FRAME, frame_ms(GetForegroundWindow() == w_), nullptr);
	else
		KillTimer(w_, TIMER_FRAME);
	animating_ = on;
}

D2D1_POINT_2F Window::dips(LPARAM lp) const
{
	float k = 96.0f / GetDpiForWindow(w_);
	return {GET_X_LPARAM(lp) * k, GET_Y_LPARAM(lp) * k};
}

Vec Window::world(D2D1_POINT_2F s) const
{
	return {(s.x - size_.width / 2) / zoom_ + cam_x_ - sim_.drift.x,
		(s.y - size_.height / 2) / zoom_ + cam_y_ - sim_.drift.y};
}

// A radial gradient, made once per device and kind and colour; the caller
// sets its centre and radius
ID2D1RadialGradientBrush *Window::grad(int kind, uint32_t c)
{
	uint64_t key = (uint64_t)kind << 32 | c;
	auto it = grads_.find(key);
	if (it != grads_.end())
		return it->second.Get();
	std::vector<D2D1_GRADIENT_STOP> stops;
	if (kind == HALO)
		stops = {{0, canvas::rgb(c, 1)}, {1, canvas::rgb(c, 0)}};
	else if (kind == SPARK)
		stops = {{0, canvas::rgb(0xffffff, 1)}, {0.22f, canvas::rgb(c, 0.9f)}, {1, canvas::rgb(c, 0)}};
	else
		stops = {{0, canvas::rgb(mix(c, 0.55f, 0xffffff))},
			 {0.55f, canvas::rgb(c)},
			 {1, canvas::rgb(mix(c, 0.75f, 0x000000))}};
	ComPtr<ID2D1GradientStopCollection> sc;
	ComPtr<ID2D1RadialGradientBrush> b;
	if (FAILED(dc_->CreateGradientStopCollection(stops.data(), (UINT32)stops.size(), &sc)) ||
	    FAILED(dc_->CreateRadialGradientBrush(
		    D2D1::RadialGradientBrushProperties({0, 0}, {0, 0}, 1, 1), sc.Get(), &b)))
		return nullptr;
	grads_[key] = b;
	return b.Get();
}

ID2D1StrokeStyle *Window::dashes(float on, float off, float offset)
{
	// made each time: the offset moves.  A few a frame.
	static ComPtr<ID2D1StrokeStyle> s;
	s.Reset();
	float d[] = {on, off};
	canvas_.d2d()->CreateStrokeStyle(
		D2D1::StrokeStyleProperties(D2D1_CAP_STYLE_ROUND, D2D1_CAP_STYLE_ROUND,
					    D2D1_CAP_STYLE_ROUND, D2D1_LINE_JOIN_ROUND, 10,
					    D2D1_DASH_STYLE_CUSTOM, offset),
		d, 2, &s);
	return s.Get();
}

// ---------------------------------------------------------------------
// Drawing

void Window::draw(ID2D1DeviceContext *dc, D2D1_SIZE_F sz)
{
	if (dc != dc_) { // a new device: its brushes are gone
		dc_ = dc;
		grads_.clear();
	}
	size_ = sz;
	views::Painter p(canvas_, dc);
	const float W = sz.width, H = sz.height, z = zoom_;
	const double t = sim_.t; // seconds: double, and each use cut to its period (cyc)
	const float ox = cam_x_ - sim_.drift.x, oy = cam_y_ - sim_.drift.y;
	auto fill_glow = [&](int kind, uint32_t c, D2D1_POINT_2F at, float r, float alpha) {
		ID2D1RadialGradientBrush *b = grad(kind, c);
		if (!b)
			return;
		b->SetCenter(at);
		b->SetRadiusX(r);
		b->SetRadiusY(r);
		b->SetGradientOriginOffset({0, 0});
		b->SetOpacity(alpha);
		dc->FillEllipse(D2D1::Ellipse(at, r, r), b);
	};

	// the sky, nebulae, stars
	dc->SetTransform(D2D1::Matrix3x2F::Identity());
	dc->FillRectangle(D2D1::RectF(0, 0, W, H), p.brush(SKY));
	fill_glow(HALO, 0x503caa, {W * 0.78f - ox * 0.05f, H * 0.25f - oy * 0.05f}, 380, 0.13f);
	fill_glow(HALO, 0x14788c, {W * 0.18f - ox * 0.05f, H * 0.8f - oy * 0.05f}, 320, 0.1f);
	float TW = W + 80, TH = H + 80;
	for (auto &s : stars_) {
		float sx = fmod_pos(s.u * TW - ox * s.f - (float)fmod(sim_.wander * 3 * s.f, TW), TW) - 40;
		float sy = fmod_pos(s.v * TH - oy * s.f, TH) - 40;
		float a = s.a * (0.65f + 0.35f * sinf(cyc(t * s.tw + s.ph, TAU)));
		dc->FillRectangle(D2D1::RectF(sx, sy, sx + s.size, sy + s.size),
				  p.brush(s.layer == 2 ? 0xdfe8ff : 0xffffff, a));
	}

	// the world: centred, panned, zoomed, wandering
	D2D1::Matrix3x2F world = D2D1::Matrix3x2F::Scale(z, z) *
				 D2D1::Matrix3x2F::Translation(W / 2 - ox * z, H / 2 - oy * z);
	dc->SetTransform(world);
	const Vec c = sim_.client;
	const D2D1_POINT_2F cp = {c.x, c.y};
	auto hot = [&](const Body &b) { return hover_.id == b.id && hover_.what != Sim::What::none; };

	// links: two lanes each, in and out; the one carrying all traffic, a beam
	for (auto &b : sim_.bodies) {
		if (b.alpha < 0.02f)
			continue;
		bool up = b.peer.state == "up";
		if (b.redirect && up) {
			ComPtr<ID2D1StrokeStyle> round;
			canvas_.d2d()->CreateStrokeStyle(
				D2D1::StrokeStyleProperties(D2D1_CAP_STYLE_ROUND, D2D1_CAP_STYLE_ROUND), nullptr,
				0, &round);
			dc->DrawLine(cp, {b.p.x, b.p.y},
				     p.brush(col::ACCENT, (0.07f + 0.03f * sinf(cyc(t * 2, TAU))) * b.alpha), 26,
				     round.Get());
		}
		for (int side : {1, -1}) {
			Vec mid;
			sim_.lane(b, side, 0.5f, 0, &mid);
			ComPtr<ID2D1PathGeometry> g;
			ComPtr<ID2D1GeometrySink> s;
			if (FAILED(canvas_.d2d()->CreatePathGeometry(&g)) || FAILED(g->Open(&s)))
				continue;
			s->BeginFigure(cp, D2D1_FIGURE_BEGIN_HOLLOW);
			s->AddQuadraticBezier(D2D1::QuadraticBezierSegment({mid.x, mid.y}, {b.p.x, b.p.y}));
			s->EndFigure(D2D1_FIGURE_END_OPEN);
			s->Close();
			float a = (up ? (hot(b) ? 0.35f : 0.16f) : 0.08f) * b.alpha;
			dc->DrawGeometry(g.Get(), p.brush(side > 0 ? col::DOWNLOAD : col::UPLOAD, a), 1.2f,
					 up ? nullptr : dashes(3, 5, 0));
		}
	}

	// traffic: sparks, added on, so where they cross they glow
	dc->SetPrimitiveBlend(D2D1_PRIMITIVE_BLEND_ADD);
	for (auto &q : sim_.particles) {
		const Body *b = sim_.body(q.body);
		if (!b)
			continue;
		Vec at = sim_.lane(*b, q.side, q.side > 0 ? 1 - q.t : q.t, q.jitter);
		fill_glow(SPARK, q.side > 0 ? col::DOWNLOAD : col::UPLOAD, {at.x, at.y}, 6 * q.size,
			  sinf(q.t * 3.14159f) * b->alpha);
	}
	dc->SetPrimitiveBlend(D2D1_PRIMITIVE_BLEND_SOURCE_OVER);

	// this PC: a star; a dotted shield while DNS outside the tunnel is blocked
	bool on = sim_.connected;
	uint32_t star = on ? col::ACCENT : col::IDLE;
	if (on && sim_.dns_block)
		dc->DrawEllipse(D2D1::Ellipse(cp, 50, 50), p.brush(col::ACCENT, 0.35f), 1.5f,
				dashes(1.5f, 3.5f, cyc(t * 4, 5)));
	float pulse = on ? 1 + 0.05f * sinf(cyc(t * 1.6, TAU)) : 1;
	fill_glow(HALO, star, cp, 80 * pulse, on ? 0.26f : 0.1f);
	fill_glow(HALO, star, cp, 30, on ? 0.45f : 0.2f);
	fill_glow(SPARK, on ? 0xc9ffe9 : 0x9aa0a8, cp, 19, 1);
	p.text("This PC", name_.Get(), D2D1::RectF(c.x - 120, c.y + 30, c.x + 120, c.y + 50), col::TEXT, 1,
	       DWRITE_TEXT_ALIGNMENT_CENTER);
	if (!on)
		p.text(m_->service_up ? "Not connected" : "The uvpn service is not running", small_.Get(),
		       D2D1::RectF(c.x - 150, c.y + 50, c.x + 150, c.y + 66), col::TEXT_DIM, 1,
		       DWRITE_TEXT_ALIGNMENT_CENTER);

	// the peers, with their moons (DNS domains) and satellites or belt (routes)
	for (auto &b : sim_.bodies) {
		if (b.alpha < 0.02f)
			continue;
		const float A = b.alpha, x = b.p.x, y = b.p.y, r = b.r;
		const D2D1_POINT_2F bp = {x, y};
		bool up = b.peer.state == "up", h = hot(b);
		Orbits o = sim_.orbits(b);

		if (b.redirect && up)
			for (int i = 0; i < 3; i++) {
				float k = (float)fmod(t * 0.5 + i / 3.0, 1.0);
				float rr = r + 10 + k * 40;
				dc->DrawEllipse(D2D1::Ellipse(bp, rr, rr), p.brush(col::ACCENT, 0.35f * (1 - k) * A),
						1.5f);
			}
		if (up && b.all_names) {
			dc->DrawEllipse(D2D1::Ellipse(bp, o.moons, o.moons), p.brush(0xdce6ff, 0.4f * A), 5,
					dashes(0.2f, 1.4f, -cyc(t * 1.6, 1.6)));
			p.text("DNS: all names", small_.Get(),
			       D2D1::RectF(x + o.moons + 6, y - o.moons * 0.55f - 8, x + o.moons + 200, y),
			       0xdce6ff, 0.75f * A);
		} else if (up) {
			for (size_t i = 0; i < b.peer.domains.size(); i++) {
				float rr = o.moons + i * 13, a = cyc(t * (0.45 / (i + 1)), TAU) + b.phase + i * 2.1f;
				dc->DrawEllipse(D2D1::Ellipse(bp, rr, rr), p.brush(0xffffff, 0.06f * A), 1);
				float mx = x + cosf(a) * rr, my = y + sinf(a) * rr * 0.92f;
				// its name only on the upper side: below, the planet's own is,
				// which it passes behind
				float la = std::max(0.0f, std::min(1.0f, (0.35f - sinf(a)) / 0.35f));
				dc->FillEllipse(D2D1::Ellipse({mx, my}, 3.2f, 3.2f), p.brush(MOON, A * (0.3f + 0.7f * la)));
				bool right = mx >= x;
				p.text(b.peer.domains[i], small_.Get(),
				       right ? D2D1::RectF(mx + 7, my - 8, mx + 260, my + 8)
					     : D2D1::RectF(mx - 260, my - 8, mx - 7, my + 8),
				       MOON, (h ? 0.95f : 0.7f) * A * la,
				       right ? DWRITE_TEXT_ALIGNMENT_LEADING : DWRITE_TEXT_ALIGNMENT_TRAILING);
			}
		}
		const auto &routes = b.peer.routes;
		if (up && !routes.empty() && routes.size() <= Sim::FEW_ROUTES) {
			for (size_t i = 0; i < routes.size(); i++) {
				float a = -cyc(t * 0.18, TAU) + b.phase + i * 6.2832f / routes.size();
				float sx = x + cosf(a) * o.routes, sy = y + sinf(a) * o.routes;
				dc->SetTransform(D2D1::Matrix3x2F::Rotation(a * 2 * 57.2958f) *
						 D2D1::Matrix3x2F::Translation(sx, sy) * world);
				dc->FillRectangle(D2D1::RectF(-3, -3, 3, 3), p.brush(ROUTE, A));
				dc->FillRectangle(D2D1::RectF(-8, -1.2f, -4, 1.2f), p.brush(col::DOWNLOAD, 0.6f * A));
				dc->FillRectangle(D2D1::RectF(4, -1.2f, 8, 1.2f), p.brush(col::DOWNLOAD, 0.6f * A));
				dc->SetTransform(world);
				float la = std::max(0.0f, std::min(1.0f, (0.35f - sinf(a)) / 0.35f));
				bool right = sx >= x;
				p.text(routes[i], mono_.Get(),
				       right ? D2D1::RectF(sx + 10, sy - 8, sx + 260, sy + 8)
					     : D2D1::RectF(sx - 260, sy - 8, sx - 10, sy + 8),
				       ROUTE, (h ? 0.95f : 0.6f) * A * la,
				       right ? DWRITE_TEXT_ALIGNMENT_LEADING : DWRITE_TEXT_ALIGNMENT_TRAILING);
			}
		} else if (up && routes.size() > Sim::FEW_ROUTES) {
			bool bh = hover_.what == Sim::What::belt && hover_.id == b.id;
			dc->SetTransform(D2D1::Matrix3x2F::Rotation(0.45f * 57.2958f) *
					 D2D1::Matrix3x2F::Translation(x, y) * world);
			const int n = 70;
			for (int i = 0; i < n; i++) {
				float a = i * 6.2832f / n + cyc(t * 0.12, TAU), j = ((i * 37) % 11) / 11.0f;
				float bx = cosf(a) * (o.routes + j * 8), by = sinf(a) * (o.routes + j * 8) * 0.38f;
				float s = 2 + j;
				dc->FillRectangle(D2D1::RectF(bx - 1, by - 1, bx - 1 + s, by - 1 + s),
						  p.brush(ROUTE, (bh || h ? 0.9f : 0.5f) * (by < 0 ? 0.55f : 1) * A));
			}
			dc->SetTransform(world);
			p.text(std::to_string(routes.size()) + " routes", small_.Get(),
			       D2D1::RectF(x + o.routes + 14, y + o.routes * 0.42f - 8, x + o.routes + 200,
					   y + o.routes * 0.42f + 10),
			       ROUTE, (bh || h ? 1 : 0.75f) * A);
		}

		// the planet: a halo, a ringed one for a mesh peer, its state's ring
		fill_glow(HALO, b.colour, bp, r * 2.6f, 0.28f * A);
		bool mesh = b.peer.kind == "mesh";
		auto ring = [&](bool front) {
			ComPtr<ID2D1PathGeometry> g;
			ComPtr<ID2D1GeometrySink> s;
			if (FAILED(canvas_.d2d()->CreatePathGeometry(&g)) || FAILED(g->Open(&s)))
				return;
			float rx = r * 1.9f, ry = r * 0.55f;
			s->BeginFigure({front ? rx : -rx, 0}, D2D1_FIGURE_BEGIN_HOLLOW);
			s->AddArc(D2D1::ArcSegment({front ? -rx : rx, 0}, {rx, ry}, 0,
						  D2D1_SWEEP_DIRECTION_CLOCKWISE, D2D1_ARC_SIZE_SMALL));
			s->EndFigure(D2D1_FIGURE_END_OPEN);
			s->Close();
			dc->SetTransform(D2D1::Matrix3x2F::Rotation(-20) * D2D1::Matrix3x2F::Translation(x, y) *
					 world);
			dc->DrawGeometry(g.Get(), p.brush(b.colour, (front ? 0.75f : 0.55f) * A), 2.5f);
			dc->SetTransform(world);
		};
		if (mesh)
			ring(false);
		if (ID2D1RadialGradientBrush *g = grad(PLANET, b.colour)) {
			g->SetCenter(bp);
			g->SetRadiusX(r);
			g->SetRadiusY(r);
			g->SetGradientOriginOffset({-r * 0.4f, -r * 0.45f});
			g->SetOpacity(A);
			dc->FillEllipse(D2D1::Ellipse(bp, r, r), g);
		}
		for (int i = -1; i <= 1; i++) { // bands
			float k = sqrtf(1 - (i * 0.38f) * (i * 0.38f));
			dc->DrawEllipse(D2D1::Ellipse({x, y + i * r * 0.38f}, r * k, r * 0.08f),
					p.brush(0xffffff, 0.05f * A), 1);
		}
		if (mesh)
			ring(true);
		const std::string &st = b.peer.state;
		uint32_t sc = st == "up" ? col::ACCENT : st == "connecting" ? col::WARN : col::IDLE;
		dc->DrawEllipse(D2D1::Ellipse(bp, r + 6, r + 6), p.brush(sc, (h ? 1 : 0.8f) * A), 2,
				st == "connecting" ? dashes(2.5f, 2.5f, -cyc(t * 10, 5)) : nullptr);

		// its name, and its traffic or state
		float ly = y + r + 12 + (mesh ? 4 : 0);
		p.text(b.label, name_.Get(), D2D1::RectF(x - 150, ly, x + 150, ly + 18), col::TEXT, A,
		       DWRITE_TEXT_ALIGNMENT_CENTER);
		if (up) {
			p.text("in " + format::rate(b.rx), small_.Get(), D2D1::RectF(x - 150, ly + 18, x - 5, ly + 34),
			       col::DOWNLOAD, A, DWRITE_TEXT_ALIGNMENT_TRAILING);
			p.text("out " + format::rate(b.tx), small_.Get(), D2D1::RectF(x + 5, ly + 18, x + 150, ly + 34),
			       col::UPLOAD, A);
		} else {
			p.text(b.gone ? "gone" : format::state(b.peer), small_.Get(),
			       D2D1::RectF(x - 150, ly + 18, x + 150, ly + 34), sc, A, DWRITE_TEXT_ALIGNMENT_CENTER);
		}
		if (b.redirect && up)
			p.text("carries all traffic", small_.Get(), D2D1::RectF(x - 150, ly + 33, x + 150, ly + 49),
			       col::ACCENT, A, DWRITE_TEXT_ALIGNMENT_CENTER);
	}

	// what it is, and how to move it
	dc->SetTransform(D2D1::Matrix3x2F::Identity());
	int up = 0;
	for (auto &b : sim_.bodies)
		up += !b.gone && b.peer.state == "up";
	std::string head = sim_.profile.empty() ? flavour::PRODUCT : sim_.profile;
	p.text(head, fonts_.heading.Get(), D2D1::RectF(20, 16, W - 20, 40), col::TEXT);
	if (on && !sim_.bodies.empty())
		p.text(std::to_string(up) + " of " + std::to_string(m_->peers.size()) + " peers up", small_.Get(),
		       D2D1::RectF(20, 40, W - 20, 58), col::TEXT_DIM);
	p.text("Drag the planets or the sky  \xc2\xb7  the wheel zooms  \xc2\xb7  double-click to recentre",
	       small_.Get(), D2D1::RectF(20, H - 28, W - 20, H - 10), col::TEXT_DIM, 0.6f);
	tooltip(p, sz);
}

// The details of what the mouse is on, by it
void Window::tooltip(views::Painter &p, D2D1_SIZE_F sz)
{
	if (hover_.what == Sim::What::none || held_.what != Sim::What::none || panning_)
		return;
	struct Line {
		std::string s;
		uint32_t c;
		IDWriteTextFormat *f;
	};
	std::vector<Line> L;
	IDWriteTextFormat *bold = name_.Get(), *body = small_.Get(), *mono = mono_.Get();
	// a few, and how many more: one line of the tooltip
	auto join = [](const std::vector<std::string> &xs) {
		constexpr size_t SHOWN = 4;
		std::string s;
		for (size_t i = 0; i < xs.size() && i < SHOWN; i++)
			s += (s.empty() ? "" : ", ") + xs[i];
		if (xs.size() > SHOWN)
			s += "  +" + std::to_string(xs.size() - SHOWN) + " more";
		return s;
	};
	const Body *b = sim_.body(hover_.id);
	if (hover_.what == Sim::What::client) {
		L.push_back({"This PC", col::TEXT, bold});
		if (!sim_.connected) {
			L.push_back({"Not connected", col::TEXT_DIM, body});
		} else {
			L.push_back({"Profile " + sim_.profile + ", " + m_->state, col::TEXT_DIM, body});
			L.push_back({sim_.dns_block ? "DNS outside the tunnel: blocked"
						    : "DNS outside the tunnel: not blocked",
				     sim_.dns_block ? col::ACCENT : col::TEXT_DIM, body});
			std::string via;
			for (auto &x : sim_.bodies)
				if (x.redirect && x.peer.state == "up")
					via = x.label;
			L.push_back({via.empty() ? "Only the routes go through the tunnel" : "All traffic via " + via,
				     col::TEXT_DIM, body});
		}
	} else if (b && hover_.what == Sim::What::belt) {
		const auto &rs = b->peer.routes;
		L.push_back({b->label + ": " + std::to_string(rs.size()) + " routes", col::TEXT, bold});
		size_t shown = std::min<size_t>(rs.size(), 16);
		for (size_t i = 0; i < shown; i++)
			L.push_back({rs[i], 0xc4ccd9, mono});
		if (rs.size() > shown)
			L.push_back({"and " + std::to_string(rs.size() - shown) + " more", col::TEXT_DIM, body});
	} else if (b) {
		const model::Peer &pe = b->peer;
		bool up = pe.state == "up" && !b->gone;
		L.push_back({b->label + "  (" + (pe.kind == "mesh" ? "mesh peer" : "server") + ", " +
				     (b->gone ? "gone" : pe.state) + ")",
			     col::TEXT, bold});
		std::string vpn = pe.vpn4.empty() ? pe.vpn6 : pe.vpn6.empty() ? pe.vpn4 : pe.vpn4 + ", " + pe.vpn6;
		if (!vpn.empty())
			L.push_back({"VPN address " + vpn, col::TEXT_DIM, body});
		if (!pe.remote.empty())
			L.push_back({"Remote " + pe.remote + (pe.proto.empty() ? "" : " (" + pe.proto + ")"),
				     col::TEXT_DIM, body});
		if (up) {
			L.push_back({"In " + format::rate(b->rx) + "   Out " + format::rate(b->tx), col::TEXT, body});
			if (pe.uptime >= 0)
				L.push_back({"Up " + format::duration(pe.uptime), col::TEXT_DIM, body});
			if (!pe.dns.empty()) {
				L.push_back({"DNS " + join(pe.dns), col::TEXT_DIM, body});
				L.push_back({"Domains: " + (b->all_names ? std::string("all names") : join(pe.domains)),
					     col::TEXT_DIM, body});
			}
			if (b->redirect)
				L.push_back({"Carries all traffic", col::ACCENT, body});
			L.push_back({"Routes: " + std::to_string(pe.routes.size()), col::TEXT_DIM, body});
		} else if (!b->gone) {
			L.push_back({format::state(pe), col::TEXT_DIM, body});
		}
	}
	if (L.empty())
		return;

	float w = 0;
	for (auto &l : L) {
		std::wstring s = util::widen(l.s);
		ComPtr<IDWriteTextLayout> tl;
		if (SUCCEEDED(canvas_.dwrite()->CreateTextLayout(s.c_str(), (UINT32)s.size(), l.f, 2000, 100, &tl))) {
			DWRITE_TEXT_METRICS tm;
			tl->GetMetrics(&tm);
			w = std::max(w, tm.widthIncludingTrailingWhitespace);
		}
	}
	// never wider than the window, nor off its left edge (a long line is cut)
	float bw = std::min(w + 26, std::max(60.0f, sz.width - 16)), bh = L.size() * 18.0f + 14;
	float bx = mouse_.x + 16, by = mouse_.y + 16;
	if (bx + bw > sz.width - 8)
		bx = std::max(8.0f, mouse_.x - bw - 12);
	if (by + bh > sz.height - 8)
		by = std::max(8.0f, sz.height - 8 - bh);
	D2D1_ROUNDED_RECT rr = D2D1::RoundedRect(D2D1::RectF(bx, by, bx + bw, by + bh), 8, 8);
	p.dc()->FillRoundedRectangle(rr, p.brush(SHEET, 0.95f));
	p.dc()->DrawRoundedRectangle(rr, p.brush(0xffffff, 0.1f), 1);
	for (size_t i = 0; i < L.size(); i++)
		p.text(L[i].s, L[i].f, D2D1::RectF(bx + 13, by + 7 + i * 18.0f, bx + bw, by + 25 + i * 18.0f),
		       L[i].c);
}

// Until the wheel says otherwise, zoomed so that it all fits: eased, as the
// planets move
void Window::fit(float dt)
{
	if (user_zoom_ || size_.width <= 0)
		return;
	float reach = 120; // this PC's label
	for (auto &b : sim_.bodies) {
		if (b.alpha < 0.3f)
			continue;
		float d = hypotf(b.p.x - sim_.client.x, b.p.y - sim_.client.y);
		reach = std::max(reach, d + sim_.orbits(b).routes + 30); // and its labels
	}
	float half = std::min(size_.width / 2 - 20, size_.height / 2 - 24);
	float want = std::max(0.7f, std::min(1.0f, half / reach));
	zoom_ += (want - zoom_) * std::min(1.0f, dt * 1.5f);
}

// ---------------------------------------------------------------------
// Input and the frames

LRESULT Window::handle(UINT msg, WPARAM wp, LPARAM lp)
{
	switch (msg) {
	case WM_CREATE: {
		BOOL dark = TRUE;
		DwmSetWindowAttribute(w_, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &dark, sizeof(dark));
		WTSRegisterSessionNotification(w_, NOTIFY_FOR_THIS_SESSION); // pause while locked
		canvas_.attach(w_, [this](ID2D1DeviceContext *dc, D2D1_SIZE_F sz) { draw(dc, sz); });
		fonts_.create(canvas_);
		name_.Attach(canvas_.text_format(13, DWRITE_FONT_WEIGHT_SEMI_BOLD));
		small_.Attach(canvas_.text_format(11));
		mono_ = fonts_.mono;
		return 0;
	}
	case WM_TIMER: {
		// on another virtual desktop: nothing to draw, a look now and then
		BOOL cloaked = FALSE;
		DwmGetWindowAttribute(w_, DWMWA_CLOAKED, &cloaked, sizeof(cloaked));
		if ((cloaked != FALSE) != cloaked_) {
			cloaked_ = cloaked != FALSE;
			SetTimer(w_, TIMER_FRAME, cloaked_ ? 500 : frame_ms(GetForegroundWindow() == w_),
				 nullptr);
			QueryPerformanceCounter(&last_);
		}
		if (cloaked_)
			return 0;
		LARGE_INTEGER now;
		QueryPerformanceCounter(&now);
		float dt = std::min(0.05f, (float)(now.QuadPart - last_.QuadPart) / freq_.QuadPart);
		last_ = now;
		sim_.step(dt, views::animations());
		fit(dt);
		// the bodies move under a still mouse: what it points at, again
		if (held_.what == Sim::What::none && !panning_ && mouse_.x > -1000)
			hover_ = sim_.pick(world(mouse_));
		canvas_.redraw();
		return 0;
	}
	case WM_WTSSESSION_CHANGE:
		if (wp == WTS_SESSION_LOCK || wp == WTS_SESSION_UNLOCK) {
			bool was = animating_ || locked_;
			locked_ = wp == WTS_SESSION_LOCK;
			if (was)
				animate(!locked_);
		}
		return 0;
	case WM_DESTROY:
		WTSUnRegisterSessionNotification(w_);
		break;
	case WM_ACTIVATE:
		// the frame rate for in front, or behind (the foreground window may
		// not be this one yet); then DefWindowProc gives it the keyboard
		if (animating_)
			SetTimer(w_, TIMER_FRAME, frame_ms(LOWORD(wp) != WA_INACTIVE), nullptr);
		break;
	case WM_SIZE:
		animate(wp != SIZE_MINIMIZED);
		if (wp != SIZE_MINIMIZED)
			canvas_.resize();
		return 0;
	case WM_DPICHANGED: {
		RECT *r = (RECT *)lp;
		SetWindowPos(w_, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top,
			     SWP_NOZORDER | SWP_NOACTIVATE);
		canvas_.resize();
		return 0;
	}
	case WM_PAINT:
		ValidateRect(w_, nullptr);
		canvas_.redraw();
		return 0;
	case WM_LBUTTONDOWN: {
		D2D1_POINT_2F s = dips(lp);
		Vec w = world(s);
		Sim::Hit h = sim_.pick(w);
		SetCapture(w_);
		if (h.what == Sim::What::client || h.what == Sim::What::body) {
			held_ = h;
			sim_.hold(h.id, w);
			last_w_ = w;
			held_v_ = {};
			last_move_ = GetTickCount64();
		} else {
			panning_ = true;
			pan_from_ = s;
			pan_cam_x_ = cam_x_;
			pan_cam_y_ = cam_y_;
		}
		return 0;
	}
	case WM_MOUSEMOVE: {
		mouse_ = dips(lp);
		Vec w = world(mouse_);
		if (held_.what != Sim::What::none) {
			ULONGLONG now = GetTickCount64();
			float dt = std::max(1ULL, now - last_move_) / 1000.0f;
			held_v_ = {(w.x - last_w_.x) / dt, (w.y - last_w_.y) / dt};
			last_w_ = w;
			last_move_ = now;
			sim_.hold(held_.id, w);
		} else if (panning_) {
			cam_x_ = pan_cam_x_ - (mouse_.x - pan_from_.x) / zoom_;
			cam_y_ = pan_cam_y_ - (mouse_.y - pan_from_.y) / zoom_;
		} else {
			hover_ = sim_.pick(w);
		}
		TRACKMOUSEEVENT tme = {sizeof(tme), TME_LEAVE, w_};
		TrackMouseEvent(&tme);
		return 0;
	}
	case WM_MOUSELEAVE:
		hover_ = {};
		mouse_ = {-1000, -1000};
		return 0;
	case WM_LBUTTONUP:
	case WM_CAPTURECHANGED:
		if (held_.what != Sim::What::none)
			sim_.release(held_.id, GetTickCount64() - last_move_ > 80 ? Vec{} : held_v_);
		held_ = {};
		panning_ = false;
		if (msg == WM_LBUTTONUP)
			ReleaseCapture();
		return 0;
	case WM_LBUTTONDBLCLK:
		cam_x_ = cam_y_ = 0;
		user_zoom_ = false;
		return 0;
	case WM_MOUSEWHEEL: {
		// about the point under the mouse
		POINT pt = {GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
		ScreenToClient(w_, &pt);
		D2D1_POINT_2F s = dips(MAKELPARAM(pt.x, pt.y));
		Vec w = world(s);
		user_zoom_ = true;
		zoom_ = std::max(0.5f, std::min(2.0f, zoom_ * expf(GET_WHEEL_DELTA_WPARAM(wp) / 120.0f * 0.12f)));
		cam_x_ = w.x + sim_.drift.x - (s.x - size_.width / 2) / zoom_;
		cam_y_ = w.y + sim_.drift.y - (s.y - size_.height / 2) / zoom_;
		return 0;
	}
	case WM_SETCURSOR:
		if (LOWORD(lp) == HTCLIENT) {
			bool grab = hover_.what == Sim::What::client || hover_.what == Sim::What::body;
			SetCursor(LoadCursorW(nullptr, panning_ ? IDC_SIZEALL : grab ? IDC_HAND : IDC_ARROW));
			return TRUE;
		}
		break;
	case WM_KEYDOWN:
		if (wp == VK_ESCAPE)
			PostMessageW(w_, WM_CLOSE, 0, 0);
		else if (wp == VK_HOME)
			SendMessageW(w_, WM_LBUTTONDBLCLK, 0, 0);
		return 0;
	case WM_CLOSE:
		ShowWindow(w_, SW_HIDE);
		animate(false);
		return 0;
	}
	return DefWindowProcW(w_, msg, wp, lp);
}

} // namespace map
