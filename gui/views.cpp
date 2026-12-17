// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "views.h"

#include <d2d1_3.h>
#include <shlwapi.h>
#include <wincodec.h>

#include <algorithm>
#include <cmath>

#include "format.h"
#include "resource.h"
#include "util.h"

using util::widen;

namespace views {

namespace col = canvas::colour;

// ---------------------------------------------------------------------
// Fonts and the painter

bool Fonts::create(canvas::Canvas &c)
{
	title.Attach(c.text_format(26, DWRITE_FONT_WEIGHT_SEMI_BOLD));
	heading.Attach(c.text_format(17, DWRITE_FONT_WEIGHT_SEMI_BOLD));
	body.Attach(c.text_format(12.5f));
	label.Attach(c.text_format(10.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD));
	// addresses line up in a fixed-pitch font: Windows 11's, else 10's
	for (const wchar_t *family : {L"Cascadia Mono", L"Consolas"}) {
		IDWriteFontCollection *fonts = nullptr;
		UINT32 i;
		BOOL found = FALSE;
		if (SUCCEEDED(c.dwrite()->GetSystemFontCollection(&fonts))) {
			fonts->FindFamilyName(family, &i, &found);
			fonts->Release();
		}
		if (found) {
			c.dwrite()->CreateTextFormat(family, nullptr, DWRITE_FONT_WEIGHT_NORMAL,
						     DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
						     11.5f, L"", &mono);
			break;
		}
	}
	return title && heading && body && label && mono;
}

Painter::Painter(canvas::Canvas &c, ID2D1DeviceContext *dc) : c_(c), dc_(dc)
{
	dc_->CreateSolidColorBrush(canvas::rgb(col::TEXT), &brush_);
}

ID2D1SolidColorBrush *Painter::brush(UINT32 colour, float alpha)
{
	brush_->SetColor(canvas::rgb(colour));
	brush_->SetOpacity(alpha);
	return brush_.Get();
}

void Painter::text(const std::string &s, IDWriteTextFormat *f, D2D1_RECT_F r, UINT32 colour,
		   float alpha, DWRITE_TEXT_ALIGNMENT align)
{
	if (alpha < 0.01f)
		return; // not to be seen: no layout for it
	std::wstring w = widen(s);
	f->SetTextAlignment(align);
	dc_->DrawText(w.c_str(), (UINT32)w.size(), f, r, brush(colour, alpha),
		      D2D1_DRAW_TEXT_OPTIONS_CLIP);
	f->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_LEADING);
}

void Painter::line(const std::string &s, IDWriteTextFormat *f, D2D1_RECT_F r, UINT32 colour,
		   float alpha)
{
	if (alpha < 0.01f)
		return;
	std::wstring w = widen(s);
	ComPtr<IDWriteTextLayout> tl;
	if (FAILED(c_.dwrite()->CreateTextLayout(w.c_str(), (UINT32)w.size(), f, r.right - r.left,
						 r.bottom - r.top, &tl)))
		return;
	tl->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
	ComPtr<IDWriteInlineObject> dots;
	DWRITE_TRIMMING trim = {DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0};
	if (SUCCEEDED(c_.dwrite()->CreateEllipsisTrimmingSign(tl.Get(), &dots)))
		tl->SetTrimming(&trim, dots.Get());
	dc_->DrawTextLayout({r.left, r.top}, tl.Get(), brush(colour, alpha), D2D1_DRAW_TEXT_OPTIONS_CLIP);
}

float Painter::text_height(const std::string &s, IDWriteTextFormat *f, float width, int *lines)
{
	std::wstring w = widen(s);
	ComPtr<IDWriteTextLayout> tl;
	DWRITE_TEXT_METRICS tm = {};
	if (SUCCEEDED(c_.dwrite()->CreateTextLayout(w.c_str(), (UINT32)w.size(), f, width, 1e4f, &tl)))
		tl->GetMetrics(&tm);
	if (lines)
		*lines = (int)tm.lineCount;
	return tm.height;
}

void Painter::card(D2D1_RECT_F r, float fill)
{
	D2D1_ROUNDED_RECT rr = D2D1::RoundedRect(r, 8, 8);
	dc_->FillRoundedRectangle(rr, brush(0xffffff, fill));
	dc_->DrawRoundedRectangle(rr, brush(0xffffff, 0.07f), 1);
}

ComPtr<ID2D1PathGeometry> Painter::diamond(D2D1_POINT_2F c, float r)
{
	ComPtr<ID2D1PathGeometry> g;
	ComPtr<ID2D1GeometrySink> s;
	if (FAILED(c_.d2d()->CreatePathGeometry(&g)) || FAILED(g->Open(&s)))
		return nullptr;
	s->BeginFigure({c.x, c.y - r}, D2D1_FIGURE_BEGIN_FILLED);
	D2D1_POINT_2F pts[] = {{c.x + r, c.y}, {c.x, c.y + r}, {c.x - r, c.y}};
	s->AddLines(pts, 3);
	s->EndFigure(D2D1_FIGURE_END_CLOSED);
	s->Close();
	return g;
}

// ---------------------------------------------------------------------
// The orb

bool animations()
{
	BOOL on = TRUE;
	SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &on, 0);
	return on != FALSE;
}

OrbState orb_state(const model::Model &m)
{
	if (m.state == "connected")
		return OrbState::connected;
	if (m.state == "connecting" || m.state == "disconnecting")
		return OrbState::connecting;
	// managed mode: the provider at work
	if (m.account == "signing-in" || m.account == "removing")
		return OrbState::connecting;
	return OrbState::idle;
}

namespace {

constexpr double PI = 3.14159265358979323846;

// A colour of full saturation at @hue (0..1 round the wheel), lightened by
// @light (0: pure, 1: white)
UINT32 hue_colour(double hue, double light = 0.25)
{
	hue -= floor(hue);
	auto ch = [&](double n) {
		double k = fmod(n + hue * 6, 6);
		double v = 1 - std::max(0.0, std::min({k, 4 - k, 1.0}));
		v = v + (1 - v) * light;
		return (UINT32)std::lround(v * 255);
	};
	return ch(5) << 16 | ch(3) << 8 | ch(1);
}

// in, then out: slow, fast, slow
double ease_in_out(double t)
{
	t = std::min(1.0, std::max(0.0, t));
	return t < 0.5 ? 4 * t * t * t : 1 - pow(-2 * t + 2, 3) / 2;
}

} // namespace

namespace {

// The flavour's logo (flavour.rc), made once for the device context that
// draws it: an SVG document, or a PNG as a bitmap.  None in uvpn's flavour
struct Logo {
	ID2D1DeviceContext *dc = nullptr;
	ComPtr<ID2D1SvgDocument> svg;
	ComPtr<ID2D1Bitmap> png;
};

void fit_svg(ID2D1SvgDocument *svg);

Logo &logo(ID2D1DeviceContext *dc)
{
	static Logo l;
	if (!flavour::HAS_LOGO || l.dc == dc)
		return l;
	l = Logo{dc};
	HRSRC res = FindResourceW(nullptr, MAKEINTRESOURCEW(IDR_LOGO), RT_RCDATA);
	HGLOBAL h = res ? LoadResource(nullptr, res) : nullptr;
	const BYTE *data = h ? (const BYTE *)LockResource(h) : nullptr;
	UINT size = res ? SizeofResource(nullptr, res) : 0;
	if (!data || !size)
		return l;
	ComPtr<IStream> st;
	st.Attach(SHCreateMemStream(data, size));
	if (!st)
		return l;
	if (flavour::LOGO_SVG) {
		ComPtr<ID2D1DeviceContext5> dc5;
		if (SUCCEEDED(dc->QueryInterface(IID_PPV_ARGS(&dc5))))
			dc5->CreateSvgDocument(st.Get(), D2D1::SizeF(100, 100), &l.svg);
		fit_svg(l.svg.Get());
		return l;
	}
	ComPtr<IWICImagingFactory> wic;
	ComPtr<IWICBitmapDecoder> dec;
	ComPtr<IWICBitmapFrameDecode> frame;
	ComPtr<IWICFormatConverter> conv;
	if (SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
				       IID_PPV_ARGS(&wic))) &&
	    SUCCEEDED(wic->CreateDecoderFromStream(st.Get(), nullptr, WICDecodeMetadataCacheOnLoad, &dec)) &&
	    SUCCEEDED(dec->GetFrame(0, &frame)) && SUCCEEDED(wic->CreateFormatConverter(&conv)) &&
	    SUCCEEDED(conv->Initialize(frame.Get(), GUID_WICPixelFormat32bppPBGRA, WICBitmapDitherTypeNone,
				       nullptr, 0, WICBitmapPaletteTypeMedianCut)))
		dc->CreateBitmapFromWicBitmap(conv.Get(), &l.png);
	return l;
}

// A logo drawn into the viewport draw_logo() gives it: a size of its own
// on the root (<svg width="66" height="65">) would draw it at that size
// from the corner.  The size goes, kept as the viewBox if there is none,
// which then scales into the viewport, centred
void fit_svg(ID2D1SvgDocument *svg)
{
	ComPtr<ID2D1SvgElement> root;
	if (!svg || (svg->GetRoot(&root), !root))
		return;
	if (!root->IsAttributeSpecified(L"viewBox")) {
		D2D1_SVG_LENGTH w = {}, h = {};
		if (SUCCEEDED(root->GetAttributeValue(L"width", D2D1_SVG_ATTRIBUTE_POD_TYPE_LENGTH, &w,
						      sizeof(w))) &&
		    SUCCEEDED(root->GetAttributeValue(L"height", D2D1_SVG_ATTRIBUTE_POD_TYPE_LENGTH, &h,
						      sizeof(h))) &&
		    w.units == D2D1_SVG_LENGTH_UNITS_NUMBER && h.units == D2D1_SVG_LENGTH_UNITS_NUMBER &&
		    w.value > 0 && h.value > 0) {
			D2D1_SVG_VIEWBOX vb = {0, 0, w.value, h.value};
			root->SetAttributeValue(L"viewBox", D2D1_SVG_ATTRIBUTE_POD_TYPE_VIEWBOX, &vb,
						sizeof(vb));
		}
	}
	root->RemoveAttribute(L"width");
	root->RemoveAttribute(L"height");
}

// The logo, @side DIPs square, centred on @c
bool draw_logo(Painter &p, D2D1_POINT_2F c, float side, float alpha)
{
	Logo &l = logo(p.dc());
	D2D1_RECT_F box = D2D1::RectF(c.x - side / 2, c.y - side / 2, c.x + side / 2, c.y + side / 2);
	if (l.png) {
		p.dc()->DrawBitmap(l.png.Get(), box, alpha);
		return true;
	}
	ComPtr<ID2D1DeviceContext5> dc5;
	if (!l.svg || FAILED(p.dc()->QueryInterface(IID_PPV_ARGS(&dc5))))
		return false;
	l.svg->SetViewportSize(D2D1::SizeF(side, side));
	D2D1_MATRIX_3X2_F was;
	p.dc()->GetTransform(&was);
	p.dc()->SetTransform(D2D1::Matrix3x2F::Translation(box.left, box.top) * was);
	if (alpha < 1)
		p.dc()->PushLayer(D2D1::LayerParameters(D2D1::InfiniteRect(), nullptr,
							D2D1_ANTIALIAS_MODE_PER_PRIMITIVE,
							D2D1::IdentityMatrix(), alpha),
				  nullptr);
	dc5->DrawSvgDocument(l.svg.Get());
	if (alpha < 1)
		p.dc()->PopLayer();
	p.dc()->SetTransform(was);
	return true;
}

} // namespace

void orb(Painter &p, D2D1_POINT_2F c, float r, OrbState s, double t, double egg)
{
	UINT32 edge = s == OrbState::connected ? col::ORB_ON : s == OrbState::connecting ? col::WARN
											: col::IDLE;
	UINT32 core = s == OrbState::connected ? col::DOWNLOAD : s == OrbState::connecting ? col::UPLOAD
											 : col::IDLE;
	bool party = egg >= 0 && egg < 1;
	// the egg: the colours run round the wheel, the edge and the core apart,
	// coming back to the state's at the end
	float flare = 0;
	if (party) {
		double hue = egg * 2.5 + 0.38; // from the logo's green
		edge = hue_colour(hue);
		core = hue_colour(hue + 0.5, 0.35);
		flare = (float)sin(PI * egg);
	}
	D2D1_MATRIX_3X2_F was;
	p.dc()->GetTransform(&was);
	if (party && animations()) {
		// two turns, slow, fast, slow; swelling and a little wobble
		float turn = (float)(720 * ease_in_out(egg));
		float swell = 1 + 0.22f * flare + 0.04f * (float)sin(egg * PI * 10) * flare;
		p.dc()->SetTransform(D2D1::Matrix3x2F::Rotation(turn, c) *
				     D2D1::Matrix3x2F::Scale(swell, swell, c) * was);
	}
	// the egg's halo: a soft light behind the orb, in its colour
	if (party && flare > 0.01f) {
		ComPtr<ID2D1GradientStopCollection> stops;
		ComPtr<ID2D1RadialGradientBrush> halo;
		D2D1_GRADIENT_STOP st[] = {{0, canvas::rgb(edge, 0.42f * flare)},
					   {0.45f, canvas::rgb(edge, 0.16f * flare)},
					   {1, canvas::rgb(edge, 0)}};
		float hr = r * (1.6f + 0.8f * flare);
		p.dc()->CreateGradientStopCollection(st, 3, &stops);
		if (stops && SUCCEEDED(p.dc()->CreateRadialGradientBrush(
				     D2D1::RadialGradientBrushProperties(c, {0, 0}, hr, hr), stops.Get(), &halo)))
			p.dc()->FillEllipse(D2D1::Ellipse(c, hr, hr), halo.Get());
	}
	// a flavour with a logo: the logo in a ring, which carries the state as
	// the diamond's outline does; never uvpn's diamond in a branded build
	if (flavour::HAS_LOGO) {
		float rr = r * 0.86f;
		bool lit = s != OrbState::idle || party;
		if (lit) {
			double speed = s == OrbState::connected ? 1.6 : 4.0;
			float pulse = 0.5f + 0.5f * (float)sin(t * speed);
			for (int i = 6; i >= 1; i--)
				p.dc()->DrawEllipse(D2D1::Ellipse(c, rr, rr),
						    p.brush(edge, 0.035f * (7 - i) * (0.6f + 0.4f * pulse)),
						    r * (0.065f + i * 0.087f));
		}
		p.dc()->DrawEllipse(D2D1::Ellipse(c, rr, rr), p.brush(edge, lit ? 1 : 0.7f), r * 0.07f);
		draw_logo(p, c, r * 1.12f, lit ? 1 : 0.6f);
		p.dc()->SetTransform(was);
		return;
	}
	ComPtr<ID2D1PathGeometry> outer = p.diamond(c, r), inner = p.diamond(c, r * 0.43f);
	if (outer && inner) {
		// a glow, breathing; faster while connecting; none while idle (but
		// for the egg)
		if (s != OrbState::idle || party) {
			double speed = s == OrbState::connected ? 1.6 : 4.0;
			float pulse = 0.5f + 0.5f * (float)sin(t * speed);
			for (int i = 6; i >= 1; i--)
				p.dc()->DrawGeometry(outer.Get(),
						     p.brush(edge, 0.035f * (7 - i) * (0.6f + 0.4f * pulse)),
						     r * (0.065f + i * 0.087f));
		}
		p.dc()->DrawGeometry(outer.Get(),
				     p.brush(edge, s == OrbState::idle && !party ? 0.7f : 1), r * 0.076f);
		p.dc()->FillGeometry(inner.Get(), p.brush(core, s == OrbState::idle && !party ? 0.5f : 1));
		// the core turns the other way, inside
		if (party && animations()) {
			D2D1_MATRIX_3X2_F now;
			p.dc()->GetTransform(&now);
			p.dc()->SetTransform(D2D1::Matrix3x2F::Rotation((float)(-1080 * ease_in_out(egg)), c) *
					     now);
			ComPtr<ID2D1PathGeometry> spark = p.diamond(c, r * 0.22f);
			if (spark)
				p.dc()->FillGeometry(spark.Get(), p.brush(0xffffff, 0.85f * flare));
		}
	}
	p.dc()->SetTransform(was);
}

void sparks(Painter &p, D2D1_POINT_2F c, float r, double egg)
{
	if (egg < 0 || egg >= 1 || !animations())
		return;
	// a shockwave, early
	if (egg < 0.35) {
		double k = egg / 0.35;
		float rr = r * (float)(1 + 2.2 * motion::ease(k));
		p.dc()->DrawEllipse(D2D1::Ellipse(c, rr, rr), p.brush(hue_colour(0.38 + k, 0.5), 0.5f * (float)(1 - k)),
				    2.5f * (float)(1 - k) + 0.5f);
	}
	// sparks: three arms of small diamonds, spiralling out, each with a
	// short trail, fading as they go
	constexpr int ARMS = 3, PER = 9;
	for (int a = 0; a < ARMS; a++) {
		for (int i = 0; i < PER; i++) {
			double born = 0.04 + i * 0.055; // one after another
			if (egg < born)
				continue;
			double life = std::min(1.0, (egg - born) / 0.55);
			if (life >= 1)
				continue;
			for (int trail = 3; trail >= 0; trail--) {
				double l = std::max(0.0, life - trail * 0.035);
				double ang = a * 2 * PI / ARMS + i * 0.5 + l * 2.4 * PI;
				float dist = r * (float)(0.6 + 2.4 * motion::ease(l));
				D2D1_POINT_2F at = {c.x + dist * (float)cos(ang), c.y + dist * (float)sin(ang)};
				float size = r * 0.14f * (float)(1 - 0.55 * l) * (trail ? 0.65f : 1);
				float alpha = (float)((1 - l * l) * (trail ? 0.45 / trail : 1));
				ComPtr<ID2D1PathGeometry> d = p.diamond(at, size);
				if (d)
					p.dc()->FillGeometry(d.Get(),
							     p.brush(hue_colour(0.38 + a / 3.0 + l, 0.45), alpha));
			}
		}
	}
}

// ---------------------------------------------------------------------
// The graph

void graph(Painter &p, D2D1_RECT_F r, const model::Model &m, const Fonts &f, double phase)
{
	p.card(r);
	float l = r.left + 14, rt = r.right - 14, top = r.top + 34, bot = r.bottom - 12;
	p.text("LAST 60 SECONDS", f.label.Get(), D2D1::RectF(l, r.top + 11, rt, top), col::TEXT_DIM,
	       0.8f);
	p.text("peak " + format::rate(std::max(m.peak.rx, m.peak.tx)), f.label.Get(),
	       D2D1::RectF(l, r.top + 11, rt, top), col::TEXT_DIM, 0.8f,
	       DWRITE_TEXT_ALIGNMENT_TRAILING);
	for (int i = 1; i < 4; i++) {
		float y = top + (bot - top) * i / 4;
		p.dc()->DrawLine({l, y}, {rt, y}, p.brush(0xffffff, 0.06f), 1);
	}
	auto &h = m.history;
	if (h.size() < 2)
		return;
	// at least 1 KB/s full height: an idle tunnel stays flat
	double peak = std::max({m.peak.rx, m.peak.tx, 1024.0});
	size_t n = model::Model::HISTORY, off = n - h.size();
	// past 1: the next sample is late; the plot goes on, the newest value
	// held, and the sample, when it comes, takes over where it is
	phase = std::min(2.0, std::max(0.0, phase));
	ID2D1Factory *factory;
	p.dc()->GetFactory(&factory);
	// what scrolls out on the left is cut there
	p.dc()->PushAxisAlignedClip(D2D1::RectF(l, top - 4, rt, bot + 2), D2D1_ANTIALIAS_MODE_ALIASED);
	for (int k = 0; k < 2; k++) {
		UINT32 c = k == 0 ? col::DOWNLOAD : col::UPLOAD;
		auto pt = [&](size_t i) {
			double v = k == 0 ? h[i].rx : h[i].tx;
			return D2D1_POINT_2F{l + (rt - l) * (float)((off + i - phase) / (n - 1)),
					     bot - (float)(v / peak) * (bot - top) * 0.92f};
		};
		ComPtr<ID2D1PathGeometry> line, area;
		ComPtr<ID2D1GeometrySink> s, sa;
		factory->CreatePathGeometry(&line);
		factory->CreatePathGeometry(&area);
		if (!line || !area || FAILED(line->Open(&s)) || FAILED(area->Open(&sa)))
			continue;
		s->BeginFigure(pt(0), D2D1_FIGURE_BEGIN_HOLLOW);
		sa->BeginFigure({pt(0).x, bot}, D2D1_FIGURE_BEGIN_FILLED);
		sa->AddLine(pt(0));
		for (size_t i = 1; i < h.size(); i++) {
			// smooth: the control points halfway across
			D2D1_POINT_2F a = pt(i - 1), b = pt(i);
			D2D1_BEZIER_SEGMENT seg = {{(a.x + b.x) / 2, a.y}, {(a.x + b.x) / 2, b.y}, b};
			s->AddBezier(seg);
			sa->AddBezier(seg);
		}
		// the newest value holds flat to the right edge until the next
		D2D1_POINT_2F last = pt(h.size() - 1);
		s->AddLine({rt, last.y});
		sa->AddLine({rt, last.y});
		sa->AddLine({rt, bot});
		s->EndFigure(D2D1_FIGURE_END_OPEN);
		sa->EndFigure(D2D1_FIGURE_END_CLOSED);
		s->Close();
		sa->Close();
		ComPtr<ID2D1GradientStopCollection> stops;
		ComPtr<ID2D1LinearGradientBrush> fill;
		D2D1_GRADIENT_STOP st[] = {{0, canvas::rgb(c, 0.32f)}, {1, canvas::rgb(c, 0)}};
		p.dc()->CreateGradientStopCollection(st, 2, &stops);
		if (stops && SUCCEEDED(p.dc()->CreateLinearGradientBrush({{0, top}, {0, bot}},
									 stops.Get(), &fill)))
			p.dc()->FillGeometry(area.Get(), fill.Get());
		p.dc()->DrawGeometry(line.Get(), p.brush(c), 1.8f);
	}
	p.dc()->PopAxisAlignedClip();
	factory->Release();
}

// ---------------------------------------------------------------------
// The peers

bool PeerList::expanded(const model::Peer &p) const
{
	return count_ <= few ? !closed_.count(p.name) : p.name == open_;
}

std::string PeerList::details(Painter &p, const model::Peer &peer, const Fonts &f, float width,
			      float *height, bool *cut) const
{
	std::string t = peer.remote.empty() ? "no address yet" : peer.remote + " / " + peer.proto;
	if (peer.uptime >= 0)
		t += "   up " + format::duration(peer.uptime);
	if (!peer.vpn4.empty() || !peer.vpn6.empty())
		t += "\n" + peer.vpn4 + (peer.vpn4.empty() || peer.vpn6.empty() ? "" : "   ") +
		     peer.vpn6;
	std::string dns = format::dns(peer, [&](const std::string &line) {
		int lines;
		p.text_height(line, f.mono.Get(), width, &lines);
		return lines <= 2;
	});
	*cut = dns.find(" more") != std::string::npos || dns.find(" +") != std::string::npos;
	if (!dns.empty())
		t += "\n" + dns;
	*height = p.text_height(t, f.mono.Get(), width) + 8;
	return t;
}

bool PeerList::moving(uint64_t now) const
{
	if (order_.waiting() || (!slide_.empty() && now < slide_at_ + SLIDE_MS))
		return true;
	for (auto &l : live_)
		if (l.second.rx.moving(now) || l.second.tx.moving(now) ||
		    (l.second.rated_at && now < l.second.rated_at + FADE_MS))
			return true;
	return false;
}

void PeerList::draw(Painter &p, D2D1_RECT_F area, const model::Model &m, const Fonts &f,
		    uint64_t now)
{
	count_ = m.peers.size();
	bool animate = animations();

	// the order: as format::sorted says, but changed at most every 1.5 s
	std::vector<std::string> wanted;
	for (auto *q : format::sorted(m.peers))
		wanted.push_back(q->name);
	bool moved = order_.apply(wanted, now);
	std::vector<const model::Peer *> peers;
	for (auto &name : order_.shown())
		for (auto &q : m.peers)
			if (q.name == name) {
				peers.push_back(&q);
				break;
			}

	// each peer's rates as shown
	for (auto it = live_.begin(); it != live_.end();) {
		bool here = false;
		for (auto &q : m.peers)
			here |= q.name == it->first && q.state == "up";
		it = here ? std::next(it) : live_.erase(it);
	}
	for (auto *q : peers) {
		if (q->state != "up")
			continue;
		Live &l = live_[q->name];
		l.rx.set(q->rate.rx, now, animate);
		l.tx.set(q->rate.tx, now, animate);
		if (!q->rated)
			l.rated_at = 0;
		else if (!l.rated_at)
			l.rated_at = animate ? now : 1; // 1: long ago, no fade
	}
	float width = area.right - area.left, text_w = width - 40;

	// every row's height first, for the scrolling
	std::vector<float> heights;
	content_ = 0;
	for (auto *peer : peers) {
		float h = ROW, dh = 0;
		bool cut;
		if (expanded(*peer)) {
			details(p, *peer, f, text_w, &dh, &cut);
			h += dh;
		}
		heights.push_back(h);
		content_ += h;
	}
	// rows that moved slide from where they were
	{
		std::map<std::string, float> tops;
		float t = 0;
		for (size_t i = 0; i < peers.size(); i++) {
			tops[peers[i]->name] = t;
			t += heights[i];
		}
		if (moved && animate) {
			slide_.clear();
			for (auto &kv : tops) {
				auto was = tops_.find(kv.first);
				if (was != tops_.end() && was->second != kv.second)
					slide_[kv.first] = was->second - kv.second;
			}
			slide_at_ = now;
		}
		if (now >= slide_at_ + SLIDE_MS)
			slide_.clear();
		tops_ = std::move(tops);
	}
	double slid = 1 - motion::progress(slide_at_, SLIDE_MS, now);
	float visible = area.bottom - area.top;
	if (!reveal_.empty()) {
		float top = 0;
		for (size_t i = 0; i < peers.size(); i++) {
			if (peers[i]->name == reveal_) {
				if (top < scroll_)
					scroll_ = top;
				else if (top + heights[i] > scroll_ + visible)
					scroll_ = top + heights[i] - visible;
				break;
			}
			top += heights[i];
		}
		reveal_.clear();
	}
	scroll_ = std::max(0.0f, std::min(scroll_, content_ - visible));
	// no room: nothing shown, nothing to click
	if (peers.empty() || visible < 1) {
		hits_.clear();
		return;
	}
	p.card(D2D1::RectF(area.left, area.top, area.right, area.top + std::min(content_, visible)));

	hits_.clear();
	p.dc()->PushAxisAlignedClip(area, D2D1_ANTIALIAS_MODE_ALIASED);
	float x = area.left, y = area.top - scroll_;
	float line_h = p.text_height("X", f.mono.Get(), text_w);
	for (size_t i = 0; i < peers.size(); i++) {
		const model::Peer &peer = *peers[i];
		float h = heights[i];
		bool open = expanded(peer), up = peer.state == "up";
		auto from = slide_.find(peer.name);
		float at = y; // its place, as the rows after it go by
		if (from != slide_.end())
			y += from->second * (float)slid;
		bool shown = y + ROW > area.top && y < area.bottom;
		Hit hit{shown ? D2D1::RectF(x, std::max(y, area.top), area.right,
					     std::min(y + ROW, area.bottom))
			      : D2D1::RectF(0, 0, 0, 0),
			{}, peer.name, {}, said(p, peer, m.active, f, text_w, open), open};
		if (y + h < area.top || y > area.bottom) {
			hits_.push_back(hit);
			y = at + h;
			continue;
		}
		if (open)
			p.dc()->FillRectangle(D2D1::RectF(x, y, area.right, y + h), p.brush(0xffffff, 0.035f));
		if (i)
			p.dc()->DrawLine({x + 12, y}, {area.right - 12, y}, p.brush(0xffffff, 0.06f), 1);
		UINT32 dot = up ? col::ACCENT : peer.state == "connecting" ? col::WARN : col::IDLE;
		p.dc()->FillEllipse(D2D1::Ellipse({x + 16, y + ROW / 2}, 3.5f, 3.5f), p.brush(dot));
		if (peer.redirect)
			p.dc()->FillRectangle(D2D1::RectF(x, y + 8, x + 2.5f, y + ROW - 8), p.brush(dot));

		float ty = y + 8.5f;
		p.line(format::name(peer, m.active), f.body.Get(), D2D1::RectF(x + 28, ty, x + 146, y + ROW),
		       up ? col::TEXT : col::TEXT_DIM);
		p.text(format::tag(peer), f.label.Get(), D2D1::RectF(x + 150, y + 11, x + 260, y + ROW),
		       peer.redirect ? col::ACCENT : col::TEXT_DIM, peer.redirect ? 1 : 0.6f);
		if (up) {
			// "measuring..." until there are two readings, then the rates
			// fade in, rolling to each new value
			const Live &l = live_[peer.name];
			float a = l.rated_at ? (float)motion::progress(l.rated_at, FADE_MS, now) : 0;
			if (a < 1)
				p.text("measuring\xe2\x80\xa6", f.body.Get(),
				       D2D1::RectF(area.right - 186, ty, area.right - 16, y + ROW),
				       col::TEXT_DIM, 0.7f * (1 - a), DWRITE_TEXT_ALIGNMENT_TRAILING);
			if (a > 0) {
				p.text("\xe2\x86\x93 " + format::rate(l.rx.value(now)), f.body.Get(),
				       D2D1::RectF(area.right - 186, ty, area.right - 106, y + ROW),
				       col::DOWNLOAD, a, DWRITE_TEXT_ALIGNMENT_TRAILING);
				p.text("\xe2\x86\x91 " + format::rate(l.tx.value(now)), f.body.Get(),
				       D2D1::RectF(area.right - 96, ty, area.right - 16, y + ROW),
				       col::UPLOAD, a, DWRITE_TEXT_ALIGNMENT_TRAILING);
			}
		} else {
			p.text(format::state(peer), f.body.Get(),
			       D2D1::RectF(area.right - 186, ty, area.right - 16, y + ROW),
			       peer.state == "connecting" ? col::WARN : col::TEXT_DIM, 0.9f,
			       DWRITE_TEXT_ALIGNMENT_TRAILING);
		}
		if (open) {
			float dh;
			bool cut;
			std::string t = details(p, peer, f, text_w, &dh, &cut);
			p.text(t, f.mono.Get(), D2D1::RectF(x + 28, y + ROW - 4, x + 28 + text_w, y + h),
			       col::TEXT_DIM);
			if (cut) {
				// the DNS is the last one or two lines
				hit.dns = D2D1::RectF(x + 28, y + ROW - 4 + dh - 8 - 2 * line_h,
						      x + 28 + text_w, y + h);
				hit.dns_full = format::dns_full(peer);
			}
		}
		hits_.push_back(hit);
		y = at + h;
	}
	p.dc()->PopAxisAlignedClip();

	// where the view is, when it scrolls
	if (content_ > visible) {
		float frac = visible / content_;
		float top = area.top + (visible - visible * frac) * (scroll_ / (content_ - visible));
		p.dc()->FillRoundedRectangle(
			D2D1::RoundedRect(D2D1::RectF(area.right - 4, top + 4, area.right - 2,
						      top + visible * frac - 4),
					  1, 1),
			p.brush(0xffffff, 0.25f));
	}
}

namespace {
bool inside(const D2D1_RECT_F &r, D2D1_POINT_2F pt)
{
	return pt.x >= r.left && pt.x < r.right && pt.y >= r.top && pt.y < r.bottom;
}
} // namespace

bool PeerList::click(D2D1_POINT_2F pt)
{
	for (auto &h : hits_) {
		if (inside(h.row, pt)) {
			toggle(h.name);
			return true;
		}
	}
	return false;
}

std::string PeerList::said(Painter &p, const model::Peer &peer, const std::string &active,
			   const Fonts &f, float width, bool open) const
{
	std::string s = format::name(peer, active);
	if (!format::tag(peer).empty())
		s += ", " + format::tag(peer);
	if (peer.state != "up")
		s += ", " + format::state(peer);
	else if (!peer.rated)
		s += ", measuring";
	else
		s += ", down " + format::rate(peer.rate.rx) + ", up " + format::rate(peer.rate.tx);
	if (!open)
		return s + ", collapsed";
	float dh;
	bool cut;
	std::string t = details(p, peer, f, width, &dh, &cut);
	// lines and the gaps between fields become commas
	s += ", ";
	for (size_t i = 0; i < t.size(); i++) {
		if (t[i] == '\n' || (t[i] == ' ' && i + 1 < t.size() && t[i + 1] == ' ')) {
			while (i + 1 < t.size() && (t[i + 1] == ' ' || t[i + 1] == '\n'))
				i++;
			s += ", ";
		} else {
			s += t[i];
		}
	}
	if (cut) {
		// the DNS, all of it
		std::string full;
		for (char c : format::dns_full(peer))
			if (c == '\n')
				full += ", ";
			else if (c != ' ' || (!full.empty() && full.back() != ' '))
				full += c;
		s = s.substr(0, s.rfind(", DNS ")) + ", DNS " + full;
	}
	return s;
}

void PeerList::toggle(const std::string &name)
{
	if (count_ <= few) {
		if (!closed_.erase(name))
			closed_.insert(name);
	} else {
		open_ = open_ == name ? "" : name;
	}
}

std::string PeerList::tooltip(D2D1_POINT_2F pt) const
{
	for (auto &h : hits_)
		if (!h.dns_full.empty() && inside(h.dns, pt))
			return h.dns_full;
	return {};
}

} // namespace views
