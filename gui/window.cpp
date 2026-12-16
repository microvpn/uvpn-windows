// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "window.h"

#include <commctrl.h>
#include <windowsx.h>

#include <algorithm>
#include <memory>
#include <cmath>

#include "format.h"
#include "managed.h"
#include "util.h"
#include "version.h"

using util::widen;

namespace window {

namespace col = canvas::colour;

namespace {

constexpr wchar_t CLASS[] = L"uvpn-window";
constexpr float WIDTH = 480, MIN_HEIGHT = 380, M = 24; // DIPs
constexpr UINT_PTR TIMER_ANIMATE = 1;
constexpr float PROFILE_ROW = 40;
// from a screen reader: lParam is a new std::string, the key to invoke
constexpr UINT WM_INVOKE = WM_APP + 20;

// a profile row's remove (x)
D2D1_RECT_F x_rect(float W, float top)
{
	return D2D1::RectF(W - M - 38, top + 6, W - M - 10, top + PROFILE_ROW - 6);
}

bool inside(const D2D1_RECT_F &r, D2D1_POINT_2F p)
{
	return p.x >= r.left && p.x < r.right && p.y >= r.top && p.y < r.bottom;
}

// The window's outer size for a client area of @w x @h DIPs
SIZE outer(HWND w, float cw, float ch)
{
	UINT dpi = GetDpiForWindow(w);
	RECT r = {0, 0, MulDiv((int)ceilf(cw), dpi, 96), MulDiv((int)ceilf(ch), dpi, 96)};
	AdjustWindowRectExForDpi(&r, (DWORD)GetWindowLongPtrW(w, GWL_STYLE), FALSE,
				 (DWORD)GetWindowLongPtrW(w, GWL_EXSTYLE), dpi);
	return {r.right - r.left, r.bottom - r.top};
}

} // namespace

bool Window::create(HINSTANCE inst, const model::Model *m, Actions actions, HICON icons[6])
{
	m_ = m;
	actions_ = std::move(actions);
	icons_ = icons;

	WNDCLASSEXW wc = {sizeof(wc)};
	wc.lpfnWndProc = proc;
	wc.hInstance = inst;
	wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
	wc.hIcon = icons[5];
	wc.hIconSm = icons[2];
	wc.lpszClassName = CLASS;
	wc.style = CS_DBLCLKS; // a profile double-clicked connects
	RegisterClassExW(&wc);
	UINT dpi = GetDpiForSystem();
	w_ = CreateWindowExW(WS_EX_NOREDIRECTIONBITMAP, CLASS, flavour::PRODUCT_W,
			     WS_OVERLAPPEDWINDOW & ~WS_MAXIMIZEBOX, CW_USEDEFAULT, CW_USEDEFAULT,
			     MulDiv((int)WIDTH + 16, dpi, 96), MulDiv(700, dpi, 96), nullptr, nullptr,
			     inst, this);
	if (!w_)
		return false;

	// the full DNS of a peer, where its line is cut short
	tip_ = CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_NOPREFIX, 0, 0,
			       0, 0, w_, nullptr, inst, nullptr);
	TTTOOLINFOW ti = {sizeof(ti)};
	ti.uFlags = TTF_IDISHWND | TTF_TRACK | TTF_ABSOLUTE;
	ti.hwnd = w_;
	ti.uId = (UINT_PTR)w_;
	ti.lpszText = (wchar_t *)L"";
	SendMessageW(tip_, TTM_ADDTOOLW, 0, (LPARAM)&ti);
	SendMessageW(tip_, TTM_SETMAXTIPWIDTH, 0, 600);
	return true;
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
	if (!IsWindowVisible(w_)) {
		canvas_.redraw(); // measured before it shows
		fit(true);
	}
	ShowWindow(w_, IsIconic(w_) ? SW_RESTORE : SW_SHOW);
	SetForegroundWindow(w_);
	tick();
}

// Only the orb moves (and the dots of "Connecting..."): a quick pulse
// while connecting, a slow one when connected, none when idle, nor when
// Windows is told not to animate.  Nothing moves: no frames but those a
// change asks for.
void Window::tick()
{
	views::OrbState s = views::orb_state(*m_);
	UINT ms = 0;
	if (IsWindowVisible(w_) && !IsIconic(w_)) {
		if (egg(GetTickCount64()) >= 0)
			ms = 16; // the egg, at 60
		else if (busy(GetTickCount64()))
			ms = 33; // whatever is on its way, at 30 frames a second
		else if (s != views::OrbState::idle && views::animations())
			ms = s == views::OrbState::connecting ? 33 : 66;
	}
	if (ms == frame_ms_)
		return;
	if (ms)
		SetTimer(w_, TIMER_ANIMATE, ms, nullptr);
	else
		KillTimer(w_, TIMER_ANIMATE);
	frame_ms_ = ms;
}

void Window::orb_click(D2D1_POINT_2F pt)
{
	float dx = pt.x - orb_at_.x, dy = pt.y - orb_at_.y;
	// the diamond's square, near enough
	if (!orb_r_ || fabsf(dx) + fabsf(dy) > orb_r_ * 1.15f) {
		clicks_ = 0;
		return;
	}
	uint64_t now = GetTickCount64();
	clicks_ = now - clicked_at_ <= CLICK_GAP_MS ? clicks_ + 1 : 1;
	clicked_at_ = now;
	if (clicks_ >= 5 && egg(now) < 0) {
		clicks_ = 0;
		egg_at_ = now;
		tick();
		canvas_.redraw();
	}
}

bool Window::busy(uint64_t now) const
{
	if (settle_.waiting(now) || resize_.on)
		return true;
	if (!views::animations())
		return false;
	return list_.moving(now) || rx_.moving(now) || tx_.moving(now) ||
	       (rated_at_ && now < rated_at_ + FADE_MS) ||
	       (connected_at_ && now < connected_at_ + FADE_MS);
}

void Window::changed()
{
	// the title bar's icon, as the tray's
	int icon = m_->state == "connected" ? 2 : m_->state == "disconnected" ? 0 : 1;
	if (icon != icon_) {
		icon_ = icon;
		SendMessageW(w_, WM_SETICON, ICON_BIG, (LPARAM)icons_[3 + icon]);
		SendMessageW(w_, WM_SETICON, ICON_SMALL, (LPARAM)icons_[icon]);
	}
	tick();
	if (!IsWindowVisible(w_) || IsIconic(w_))
		return;
	canvas_.redraw();
	fit();
	tick(); // again: the change may have set something on its way
	// a screen reader says the new state
	for (auto &i : items_)
		if (i.key == "state" && i.name != spoken_) {
			if (!spoken_.empty())
				a11y::text_changed(uia_, i.key);
			spoken_ = i.name;
		}
}

void Window::focus(const std::string &key)
{
	focus_ = key; // a copy: @key may be in items_, which the redraw remakes
	focus_ring_ = true;
	if (focus_.rfind("peer:", 0) == 0)
		list_.reveal(focus_.substr(5));
	canvas_.redraw();
	a11y::focus_changed(uia_, focus_);
}

void Window::invoke(const std::string &key)
{
	PostMessageW(w_, WM_INVOKE, 0, (LPARAM) new std::string(key));
}

std::string Window::key(const Button &b)
{
	switch (b.id) {
	case PRIMARY:
		return "primary";
	case LOG:
		return "log";
	case MAP:
		return "map";
	case ADD:
		return "add";
	case SELECT:
		return "select:" + b.profile;
	case REMOVE:
		return "remove:" + b.profile;
	case LINK:
		return b.profile;
	}
	return {};
}

// What a click on @key does
void Window::activate(const std::string &key)
{
	bool idle = m_->state == "disconnected";
	if (key.rfind("peer:", 0) == 0) {
		list_.toggle(key.substr(5));
		changed();
		return;
	}
	if (key.rfind("remove:", 0) == 0) {
		if (idle)
			actions_.remove_profile(key.substr(7));
		return;
	}
	for (auto &b : buttons_)
		if (b.enabled && Window::key(b) == key) {
			press(b);
			return;
		}
}

// Tab: the next (+1) or previous (-1) of what can be clicked
void Window::tab(int step)
{
	std::vector<const a11y::Item *> f;
	for (auto &i : items_)
		if (i.focusable)
			f.push_back(&i);
	if (f.empty())
		return;
	int n = (int)f.size(), at = -1;
	for (int i = 0; i < n; i++)
		if (f[i]->key == focus_)
			at = i;
	if (!focus_ring_ && at >= 0)
		step = 0; // shown where it is first
	int next = at < 0 ? (step > 0 ? 0 : n - 1) : (at + step + n) % n;
	focus(f[next]->key);
}

std::string Window::profile() const
{
	auto has = [&](const std::string &p) {
		return std::find(m_->profiles.begin(), m_->profiles.end(), p) != m_->profiles.end();
	};
	if (!m_->active.empty() && m_->state != "disconnected")
		return m_->active;
	if (!chosen_.empty() && has(chosen_))
		return chosen_;
	if (!m_->active.empty() && has(m_->active))
		return m_->active;
	return m_->profiles.empty() ? std::string() : m_->profiles[0];
}

// The height to what it shows: when that changes, unless the user chose a
// height (until the peers change); within the monitor's work area
void Window::fit(bool at_once)
{
	if (m_->peers.size() != fitted_) {
		fitted_ = m_->peers.size();
		user_sized_ = false;
	}
	if (user_sized_ || moving_ || want_ <= 0) {
		resize_.on = false;
		return;
	}
	uint64_t now = GetTickCount64();
	RECT wr;
	GetWindowRect(w_, &wr);
	SIZE s = outer(w_, WIDTH, std::max(want_, MIN_HEIGHT));
	MONITORINFO mi = {sizeof(mi)};
	GetMonitorInfoW(MonitorFromWindow(w_, MONITOR_DEFAULTTONEAREST), &mi);
	// at most the screen's height: then it scrolls
	int want = std::min((int)s.cy, (int)(mi.rcWork.bottom - mi.rcWork.top));
	auto place = [&](int h) {
		if (abs((wr.bottom - wr.top) - h) <= 1)
			return;
		int top = std::max((int)mi.rcWork.top,
				   std::min((int)wr.top, (int)mi.rcWork.bottom - h));
		SetWindowPos(w_, nullptr, wr.left, top, s.cx, h, SWP_NOZORDER | SWP_NOACTIVATE);
	};
	// hidden, or asked: as it is now
	if (at_once || !IsWindowVisible(w_)) {
		settle_.set(want, now);
		resize_.on = false;
		place(want);
		return;
	}
	// what it shows still changing (rows coming in, opening): wait until
	// it holds still, then go there in one move
	settle_.set(want, now);
	double settled;
	if (settle_.settled(now, &settled) && (int)settled != (resize_.on ? resize_.to : wr.bottom - wr.top)) {
		if (!views::animations()) {
			resize_.on = false;
			place((int)settled);
			return;
		}
		resize_ = {wr.bottom - wr.top, (int)settled, now, true};
	}
	if (resize_.on) {
		double k = motion::progress(resize_.at, RESIZE_MS, now);
		place(resize_.from + (int)std::lround((resize_.to - resize_.from) * k));
		if (k >= 1)
			resize_.on = false;
	}
}

// ---------------------------------------------------------------------
// Drawing

void Window::draw(ID2D1DeviceContext *dc, D2D1_SIZE_F sz)
{
	views::Painter p(canvas_, dc);
	if (flavour::HAS_BACKGROUND) // the flavour's own, over Mica
		dc->Clear(canvas::rgb(flavour::BACKGROUND));
	const model::Model &m = *m_;
	auto &f = fonts_;
	float W = sz.width, cw = W - 2 * M;
	bool idle = m.state == "disconnected", up = m.state == "connected";
	// managed mode: what the GUI contract's table says for this status;
	// the traffic and peers only on its connected screen
	managed::View mv;
	if constexpr (flavour::MANAGED) {
		mv = managed::view(m);
		up = mv.screen == managed::Screen::connected;
	}
	bool peers = !m.peers.empty() &&
		     (!flavour::MANAGED || up || mv.screen == managed::Screen::connecting);
	// centred; what is under way ("Connecting\xe2\x80\xa6") with dots that come
	// and go, its place kept as they do
	auto say = [&](const std::string &t, IDWriteTextFormat *fmt, D2D1_RECT_F r, UINT32 c,
		       float a) {
		const std::string ell = "\xe2\x80\xa6";
		bool busy = (m.state == "connecting" || m.state == "disconnecting") &&
			    t.size() > ell.size() && t.compare(t.size() - ell.size(), ell.size(), ell) == 0;
		if (!busy) {
			p.text(t, fmt, r, c, a, DWRITE_TEXT_ALIGNMENT_CENTER);
			return;
		}
		std::string base = t.substr(0, t.size() - ell.size());
		std::wstring widest = widen(base + "...");
		float w = 0;
		Microsoft::WRL::ComPtr<IDWriteTextLayout> tl;
		if (SUCCEEDED(canvas_.dwrite()->CreateTextLayout(widest.c_str(), (UINT32)widest.size(),
								 fmt, r.right - r.left, 100, &tl))) {
			DWRITE_TEXT_METRICS tm;
			tl->GetMetrics(&tm);
			w = tm.widthIncludingTrailingWhitespace;
		}
		int n = (int)(GetTickCount64() / 400 % 3) + 1;
		float l = (r.left + r.right - w) / 2;
		p.text(base + std::string(n, '.'), fmt, D2D1::RectF(l, r.top, r.right, r.bottom), c, a);
	};
	buttons_.clear();
	items_.clear();

	// A window shorter than all this (a small screen) takes from the graph
	// first, then from the orb; the peers get what is left, and scroll
	float log_h = 46;
	float graph_h = 150, graph_cut = 0, orb_cut = 0;
	if (up) {
		float need = M + 276 + 76 + graph_h + 22 + (peers ? 22 + views::PeerList::ROW : 0) + log_h;
		float shortfall = std::max(0.0f, need - sz.height);
		graph_cut = std::min(shortfall, 80.0f);
		orb_cut = std::min(shortfall - graph_cut, 44.0f);
	}

	// the orb
	float cy = M + 62 - orb_cut / 2;
	orb_at_ = {W / 2, cy};
	orb_r_ = 46 - orb_cut * 18 / 44;
	views::OrbState orb = views::orb_state(m);
	if constexpr (flavour::MANAGED) {
		using S = managed::Screen;
		S sc = mv.screen;
		orb = sc == S::connected ? views::OrbState::connected
		      : sc == S::connecting || sc == S::disconnecting || sc == S::signing_in ||
				      sc == S::removing || sc == S::starting
			      ? views::OrbState::connecting
			      : views::OrbState::idle;
	}
	views::orb(p, orb_at_, orb_r_, orb,
		   views::animations() ? GetTickCount64() / 1000.0 : 0.0, egg(GetTickCount64()));
	float y = cy + 66 - orb_cut / 2;

	// the profile
	std::string title;
	if (!m.service_up || flavour::MANAGED)
		title = flavour::PRODUCT;
	else if (m.profiles.empty())
		title = "No profiles";
	else
		title = profile();
	p.text(title, f.title.Get(), D2D1::RectF(M, y, W - M, y + 38), col::TEXT, 1,
	       DWRITE_TEXT_ALIGNMENT_CENTER);
	item(a11y::Item::TEXT, "title", title, D2D1::RectF(M, y, W - M, y + 38), false);
	y += 40;

	// its state
	std::string sub;
	if (!m.service_up)
		sub = m.error.empty() ? "The uvpn service is not running" : m.error;
	else if (idle)
		sub = m.profiles.empty() ? "Add a profile to connect" : "Not connected";
	else if (up)
		sub = m.uptime < 0 ? "Connected" // a service from before uptime
				   : "Connected  \xc2\xb7  " + format::duration(m.uptime);
	else if (!m.auth_seq.empty())
		sub = "Sign-in needed";
	else
		sub = m.state == "disconnecting" ? "Disconnecting\xe2\x80\xa6" : "Connecting\xe2\x80\xa6";
	bool warn = !m.auth_seq.empty();
	if constexpr (flavour::MANAGED) {
		if (m.service_up && !up && m.auth_seq.empty()) {
			sub = managed::text(mv.line);
			// no line while idle and signed in: who is
			if (mv.line.empty() && mv.screen == managed::Screen::ready)
				sub = m.account_user + (m.account_user.empty() || m.account_org.empty()
								? ""
								: "  \xc2\xb7  ") +
				      m.account_org;
			warn = mv.line.rfind("error.", 0) == 0 || mv.line.rfind("reason.", 0) == 0;
		}
	}
	// a managed line may take two
	float sub_h = flavour::MANAGED ? 40.0f : 20.0f;
	say(sub, f.body.Get(), D2D1::RectF(M, y, W - M, y + sub_h), warn ? col::WARN : col::TEXT_DIM,
	    1);
	item(a11y::Item::TEXT, "state", sub, D2D1::RectF(M, y, W - M, y + sub_h), false, true);
	y += 36 + (sub_h - 20) / 2;
	// the provider's own words for it, under the line
	if (!mv.under.empty()) {
		p.text(mv.under, f.label.Get(), D2D1::RectF(M, y - 12, W - M, y + 32), col::TEXT_DIM, 0.8f,
		       DWRITE_TEXT_ALIGNMENT_CENTER);
		item(a11y::Item::TEXT, "under", mv.under, D2D1::RectF(M, y - 12, W - M, y + 32), false);
		y += 38;
	}

	// the one thing to do
	std::string label;
	bool enabled = m.service_up, accent = false;
	if (!m.service_up)
		label = "Connect";
	else if (idle && m.profiles.empty())
		label = "Add a profile\xe2\x80\xa6", accent = true;
	else if (idle)
		label = "Connect", accent = true;
	else if (m.state == "disconnecting")
		label = "Disconnecting\xe2\x80\xa6", enabled = false;
	else if (up)
		label = "Disconnect";
	else
		label = "Cancel";
	primary_key_.clear();
	bool has_primary = true;
	if constexpr (flavour::MANAGED) {
		has_primary = false;
		for (auto &k : mv.buttons)
			if (k == "sign_in" || k == "cancel" || k == "connect" || k == "disconnect") {
				primary_key_ = k;
				break;
			}
		if (!primary_key_.empty() && m.service_up) {
			has_primary = true;
			label = managed::text(primary_key_);
			enabled = true;
			accent = primary_key_ == "sign_in" || primary_key_ == "connect";
		}
	}
	float bw = 240;
	if (has_primary) {
	D2D1_RECT_F br = D2D1::RectF((W - bw) / 2, y, (W + bw) / 2, y + 46);
	buttons_.push_back({br, PRIMARY, enabled, {}});
	item(a11y::Item::BUTTON, "primary", label, br, enabled);
	items_.back().enabled = enabled;
	D2D1_ROUNDED_RECT rr = D2D1::RoundedRect(br, 23, 23);
	bool on = hot(PRIMARY) && enabled;
	if (accent) {
		dc->FillRoundedRectangle(rr, p.brush(col::ACCENT, on ? 1 : 0.88f));
		p.text(label, f.heading.Get(), D2D1::RectF(br.left, br.top + 11, br.right, br.bottom),
		       canvas::text_on(col::ACCENT), 1, DWRITE_TEXT_ALIGNMENT_CENTER);
	} else {
		dc->FillRoundedRectangle(rr, p.brush(0xffffff, on ? 0.11f : 0.06f));
		dc->DrawRoundedRectangle(rr, p.brush(0xffffff, 0.16f), 1);
		say(label, f.heading.Get(), D2D1::RectF(br.left, br.top + 11, br.right, br.bottom),
		    col::TEXT, enabled ? 1 : 0.45f);
	}
	y += 46 + 26;
	}

	if constexpr (flavour::MANAGED) {
		// the quiet ones: Sign out, Remove this device
		std::vector<std::string> links;
		for (auto &k : mv.buttons)
			if (k == "sign_out" || k == "remove_device")
				links.push_back(k);
		if (!links.empty()) {
			float lw = 170, x = W / 2 - lw * links.size() / 2;
			y -= 14;
			for (auto &k : links) {
				D2D1_RECT_F r = D2D1::RectF(x + 4, y, x + lw - 4, y + 28);
				buttons_.push_back({r, LINK, true, k});
				bool on = hot(LINK, k);
				if (on)
					dc->FillRoundedRectangle(D2D1::RoundedRect(r, 6, 6), p.brush(0xffffff, 0.06f));
				std::string t = managed::text(k);
				p.text(t, f.body.Get(), D2D1::RectF(r.left, r.top + 5, r.right, r.bottom),
				       col::TEXT_DIM, on ? 1 : 0.75f, DWRITE_TEXT_ALIGNMENT_CENTER);
				item(a11y::Item::BUTTON, k, t, r);
				x += lw;
			}
			y += 28 + 18;
		}
	} else if (idle && m.service_up && !m.profiles.empty()) {
		// the profiles, while disconnected
		y = profiles(p, y, W);
	}

	// the traffic, while connected: it fades in, its rates roll to each new
	// value, and say "-" until there are two readings to measure them by
	uint64_t now = GetTickCount64();
	bool animate = views::animations();
	if (up && !was_up_)
		connected_at_ = animate ? now : 0;
	was_up_ = up;
	if (!m.rated)
		rated_at_ = 0;
	else if (!rated_at_)
		rated_at_ = animate ? now : 1; // 1: long ago, no fade
	rx_.set(m.rate.rx, now, animate && m.rated);
	tx_.set(m.rate.tx, now, animate && m.rated);
	if (up) {
		// never under the log: while the window grows to them, or on a
		// screen too short, they are cut, not drawn over
		dc->PushAxisAlignedClip(D2D1::RectF(0, 0, W, sz.height - log_h),
					D2D1_ANTIALIAS_MODE_ALIASED);
		float shown = connected_at_ ? (float)motion::progress(connected_at_, FADE_MS, now) : 1;
		if (shown < 1)
			dc->PushLayer(D2D1::LayerParameters1(D2D1::InfiniteRect(), nullptr,
							     D2D1_ANTIALIAS_MODE_PER_PRIMITIVE,
							     D2D1::IdentityMatrix(), shown),
				      nullptr);
		float rated = rated_at_ ? (float)motion::progress(rated_at_, FADE_MS, now) : 0;
		float half = (cw - 12) / 2;
		struct {
			const char *label;
			UINT32 c;
			double rate;
			uint64_t total;
			float x;
		} tiles[] = {{"DOWNLOAD", col::DOWNLOAD, rx_.value(now), m.rx, M},
			     {"UPLOAD", col::UPLOAD, tx_.value(now), m.tx, M + half + 12}};
		for (auto &t : tiles) {
			p.card(D2D1::RectF(t.x, y, t.x + half, y + 64));
			std::string what = t.c == col::DOWNLOAD ? "Download " : "Upload ";
			item(a11y::Item::TEXT, t.c == col::DOWNLOAD ? "download" : "upload",
			     what + (m.rated ? format::rate(t.c == col::DOWNLOAD ? m.rate.rx : m.rate.tx)
					     : std::string("measuring")) +
				     ", " + format::bytes(t.total) + " this session",
			     D2D1::RectF(t.x, y, t.x + half, y + 64), false);
			p.text(t.label, f.label.Get(), D2D1::RectF(t.x + 14, y + 10, t.x + half, y + 30), t.c,
			       0.9f);
			D2D1_RECT_F vr = D2D1::RectF(t.x + 14, y + 26, t.x + half, y + 60);
			if (rated < 1)
				p.text("\xe2\x80\x93", f.heading.Get(), vr, col::TEXT_DIM, 1 - rated);
			if (rated > 0)
				p.text(format::rate(t.rate), f.heading.Get(), vr, col::TEXT, rated);
			p.text(format::bytes(t.total), f.body.Get(),
			       D2D1::RectF(t.x + 14, y + 30, t.x + half - 14, y + 60), col::TEXT_DIM, 1,
			       DWRITE_TEXT_ALIGNMENT_TRAILING);
		}
		y += 76;
		float gh = graph_h - graph_cut;
		// it scrolls on between samples
		double phase = animate && m.sampled_at() && now > m.sampled_at()
				       ? (now - m.sampled_at()) / 1000.0
				       : 0;
		views::graph(p, D2D1::RectF(M, y, W - M, y + gh), m, f, phase);
		item(a11y::Item::TEXT, "graph",
		     "Traffic in the last 60 seconds: peak download " + format::rate(m.peak.rx) +
			     ", peak upload " + format::rate(m.peak.tx),
		     D2D1::RectF(M, y, W - M, y + gh), false);
		y += gh + 22;
		if (shown < 1)
			dc->PopLayer();
		dc->PopAxisAlignedClip();
	}

	// the peers
	if (peers) {
		p.text("PEERS  " + std::to_string(m.peers_up()) + " / " + std::to_string(m.peers.size()) +
			       " UP",
		       f.label.Get(), D2D1::RectF(M + 2, y, M + 200, y + 20), col::TEXT_DIM, 0.8f);
		if (m.dns_block && up) {
			auto d = p.diamond({W - M - 150, y + 7}, 4);
			if (d)
				dc->FillGeometry(d.Get(), p.brush(col::ACCENT));
			p.text("DNS outside tunnel blocked", f.label.Get(),
			       D2D1::RectF(W - M - 220, y, W - M, y + 20), col::ACCENT, 0.9f,
			       DWRITE_TEXT_ALIGNMENT_TRAILING);
		}
		item(a11y::Item::TEXT, "peers",
		     "Peers: " + std::to_string(m.peers_up()) + " of " + std::to_string(m.peers.size()) +
			     " up" + (m.dns_block && up ? ", DNS outside the tunnel blocked" : ""),
		     D2D1::RectF(M, y, W - M, y + 20), false);
		y += 22;
		// never under the log; with no room for a row, the heading alone
		float bottom = sz.height - log_h;
		if (bottom - y < views::PeerList::ROW)
			bottom = y;
		list_.draw(p, D2D1::RectF(M, y, W - M, bottom), m, f, now);
		for (auto &r : list_.rows())
			item(a11y::Item::LIST_ITEM, "peer:" + r.name, r.summary, r.row);
		want_ = y + list_.content_height() + log_h;
	} else {
		want_ = y + log_h - 12;
	}
	// what it would take uncut: on a taller screen it grows back
	want_ += graph_cut + orb_cut;

	// the log
	D2D1_RECT_F lr = D2D1::RectF(W / 2 - 60, sz.height - 38, W / 2 + 60, sz.height - 10);
	buttons_.push_back({lr, LOG, true, {}});
	if (hot(LOG))
		dc->FillRoundedRectangle(D2D1::RoundedRect(lr, 6, 6), p.brush(0xffffff, 0.06f));
	// which uvpn this is, out of the way
	D2D1_RECT_F vr = D2D1::RectF(W - M - 100, lr.top + 7, W - M, lr.bottom);
	p.text(UVPN_VER_STR, f.label.Get(), vr, col::TEXT_DIM, 0.45f, DWRITE_TEXT_ALIGNMENT_TRAILING);
	item(a11y::Item::TEXT, "version", std::string("Version ") + UVPN_VER_STR, vr, false);
	p.text("Show log", f.body.Get(), D2D1::RectF(lr.left, lr.top + 5, lr.right, lr.bottom),
	       col::TEXT_DIM, hot(LOG) ? 1 : 0.75f, DWRITE_TEXT_ALIGNMENT_CENTER);
	item(a11y::Item::BUTTON, "log", "Show log", lr);
	// the map, at the left, as the version is at the right
	D2D1_RECT_F mr = D2D1::RectF(M - 8, lr.top, M + 82, lr.bottom);
	buttons_.push_back({mr, MAP, true, {}});
	if (hot(MAP))
		dc->FillRoundedRectangle(D2D1::RoundedRect(mr, 6, 6), p.brush(0xffffff, 0.06f));
	p.text("Show map", f.body.Get(), D2D1::RectF(mr.left, mr.top + 5, mr.right, mr.bottom),
	       col::TEXT_DIM, hot(MAP) ? 1 : 0.75f, DWRITE_TEXT_ALIGNMENT_CENTER);
	item(a11y::Item::BUTTON, "map", "Show map", mr);

	// where the keyboard is
	if (focus_ring_ && GetFocus() == w_)
		for (auto &i : items_)
			if (i.key == focus_) {
				D2D1_RECT_F r = {i.r.left - 2, i.r.top - 2, i.r.right + 2, i.r.bottom + 2};
				float radius = i.key == "primary" ? 25.0f : 8.0f;
				dc->DrawRoundedRectangle(D2D1::RoundedRect(r, radius, radius),
							 p.brush(col::TEXT), 2);
			}

	// the egg's sparks, over it all
	views::sparks(p, orb_at_, orb_r_, egg(GetTickCount64()));
}

void Window::item(a11y::Item::Role role, const std::string &key, const std::string &name,
		  D2D1_RECT_F r, bool focusable, bool live)
{
	items_.push_back({role, key, name, r, focusable, live});
}

// A row each: the logo, lit for the one Connect connects, its name, a remove (x)
// while the mouse is on it; then a row to add one.  Returns the y below.
float Window::profiles(views::Painter &p, float y, float W)
{
	const model::Model &m = *m_;
	auto &f = fonts_;
	ID2D1DeviceContext *dc = p.dc();
	std::string cur = profile();
	p.text("PROFILES", f.label.Get(), D2D1::RectF(M + 2, y, W - M, y + 20), col::TEXT_DIM, 0.8f);
	y += 22;
	size_t n = m.profiles.size() + 1;
	p.card(D2D1::RectF(M, y, W - M, y + n * PROFILE_ROW));
	for (size_t i = 0; i < n; i++) {
		float top = y + i * PROFILE_ROW, mid = top + PROFILE_ROW / 2;
		D2D1_RECT_F row = D2D1::RectF(M, top, W - M, top + PROFILE_ROW);
		if (i)
			dc->DrawLine({M + 12, top}, {W - M - 12, top}, p.brush(0xffffff, 0.06f), 1);
		if (i == m.profiles.size()) {
			// add one
			buttons_.push_back({row, ADD, true, {}});
			item(a11y::Item::BUTTON, "add", "Add a profile", row);
			if (hot(ADD))
				dc->FillRectangle(row, p.brush(0xffffff, 0.04f));
			dc->DrawLine({M + 14, mid}, {M + 24, mid}, p.brush(col::ACCENT), 1.6f);
			dc->DrawLine({M + 19, mid - 5}, {M + 19, mid + 5}, p.brush(col::ACCENT), 1.6f);
			p.text("Add a profile\xe2\x80\xa6", f.body.Get(),
			       D2D1::RectF(M + 36, top + 11, W - M, top + PROFILE_ROW), col::ACCENT);
			continue;
		}
		const std::string &name = m.profiles[i];
		bool sel = name == cur;
		bool keyed = focus_ring_ && (focus_ == "select:" + name || focus_ == "remove:" + name);
		bool over = hot(SELECT, name) || hot(REMOVE, name) || keyed;
		item(a11y::Item::LIST_ITEM, "select:" + name, name + (sel ? ", selected" : ""), row);
		// a screen reader finds it while it is not shown, too
		item(a11y::Item::BUTTON, "remove:" + name, "Remove " + name,
		     over ? x_rect(W, top) : D2D1::RectF(0, 0, 0, 0));
		// the remove first: it wins over the row it is on
		D2D1_RECT_F x = x_rect(W, top);
		if (over) {
			buttons_.push_back({x, REMOVE, true, name});
			dc->FillRectangle(row, p.brush(0xffffff, 0.04f));
			if (hot(REMOVE, name))
				dc->FillRoundedRectangle(D2D1::RoundedRect(x, 6, 6), p.brush(0xffffff, 0.08f));
			float cx = (x.left + x.right) / 2;
			dc->DrawLine({cx - 4.5f, mid - 4.5f}, {cx + 4.5f, mid + 4.5f},
				     p.brush(col::TEXT_DIM), 1.4f);
			dc->DrawLine({cx - 4.5f, mid + 4.5f}, {cx + 4.5f, mid - 4.5f},
				     p.brush(col::TEXT_DIM), 1.4f);
		}
		buttons_.push_back({row, SELECT, true, name});
		// the logo, small: lit for the one Connect connects
		if (sel && !over)
			dc->FillRectangle(row, p.brush(0xffffff, 0.04f));
		auto outer = p.diamond({M + 19, mid}, 7.5f), inner = p.diamond({M + 19, mid}, 3.2f);
		if (outer && inner) {
			dc->DrawGeometry(outer.Get(), p.brush(sel ? col::ACCENT : col::TEXT_DIM, sel ? 1 : 0.5f),
					 1.5f);
			if (sel)
				dc->FillGeometry(inner.Get(), p.brush(col::DOWNLOAD));
		}
		p.text(name, f.body.Get(), D2D1::RectF(M + 36, top + 11, W - M - 44, top + PROFILE_ROW),
		       sel ? col::TEXT : col::TEXT_DIM);
	}
	return y + n * PROFILE_ROW + 22;
}

// ---------------------------------------------------------------------
// Input

D2D1_POINT_2F Window::dips(LPARAM lp) const
{
	float k = 96.0f / GetDpiForWindow(w_);
	return {GET_X_LPARAM(lp) * k, GET_Y_LPARAM(lp) * k};
}

const Window::Button *Window::button_at(D2D1_POINT_2F pt) const
{
	for (auto &b : buttons_)
		if (b.enabled && inside(b.r, pt))
			return &b;
	return nullptr;
}

bool Window::hot(int id, const std::string &profile) const
{
	return hover_ == id && hover_profile_ == profile;
}

void Window::select(int step)
{
	const auto &ps = m_->profiles;
	if (m_->state != "disconnected" || ps.empty())
		return;
	auto it = std::find(ps.begin(), ps.end(), profile());
	int i = it == ps.end() ? 0 : (int)(it - ps.begin());
	i = (i + step + (int)ps.size()) % (int)ps.size();
	chosen_ = ps[i];
	changed();
}

// A copy: what it does redraws, which makes the buttons again
void Window::press(Button b)
{
	const model::Model &m = *m_;
	switch (b.id) {
	case LOG:
		actions_.show_log();
		break;
	case MAP:
		actions_.show_map();
		break;
	case LINK:
		actions_.managed(b.profile);
		break;
	case PRIMARY:
		if constexpr (flavour::MANAGED) {
			if (!primary_key_.empty())
				actions_.managed(primary_key_);
			break;
		}
		if (m.state == "disconnected" && m.profiles.empty())
			actions_.add_profile();
		else if (m.state == "disconnected")
			actions_.connect(profile());
		else if (m.state != "disconnecting")
			actions_.disconnect();
		break;
	case SELECT:
		chosen_ = b.profile;
		break;
	case REMOVE:
		actions_.remove_profile(b.profile);
		break;
	case ADD:
		actions_.add_profile();
		break;
	}
	changed();
}

void Window::tooltip(LPARAM lp)
{
	std::wstring w = widen(list_.tooltip(dips(lp)));
	if (w == tip_text_)
		return;
	tip_text_ = w;
	TTTOOLINFOW ti = {sizeof(ti)};
	ti.hwnd = w_;
	ti.uId = (UINT_PTR)w_;
	ti.lpszText = (wchar_t *)tip_text_.c_str();
	SendMessageW(tip_, TTM_UPDATETIPTEXTW, 0, (LPARAM)&ti);
	if (!w.empty()) {
		POINT pt = {GET_X_LPARAM(lp) + 16, GET_Y_LPARAM(lp) + 16};
		ClientToScreen(w_, &pt);
		SendMessageW(tip_, TTM_TRACKPOSITION, 0, MAKELPARAM(pt.x, pt.y));
	}
	SendMessageW(tip_, TTM_TRACKACTIVATE, !w.empty(), (LPARAM)&ti);
}

LRESULT Window::handle(UINT msg, WPARAM wp, LPARAM lp)
{
	switch (msg) {
	case WM_GETOBJECT:
		return a11y::get_object(this, &uia_, wp, lp);
	case WM_INVOKE: {
		std::unique_ptr<std::string> k((std::string *)lp);
		activate(*k);
		return 0;
	}
	case WM_SETFOCUS:
	case WM_KILLFOCUS:
		canvas_.redraw(); // the ring
		return 0;
	case WM_DESTROY:
		a11y::disconnect(&uia_);
		return 0;
	case WM_CREATE:
		canvas::use_mica(w_);
		canvas_.attach(w_, [this](ID2D1DeviceContext *dc, D2D1_SIZE_F sz) { draw(dc, sz); });
		fonts_.create(canvas_);
		return 0;
	case WM_TIMER:
		canvas_.redraw(); // the orb's glow, and what is on its way
		fit();
		tick();             // slower again once nothing moves
		return 0;
	case WM_SIZE:
		tick();
		if (wp == SIZE_MINIMIZED)
			return 0;
		canvas_.resize();
		return 0;
	case WM_DPICHANGED: {
		RECT *r = (RECT *)lp;
		SetWindowPos(w_, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top,
			     SWP_NOZORDER | SWP_NOACTIVATE);
		canvas_.resize();
		return 0;
	}
	case WM_GETMINMAXINFO: {
		// a fixed width; the height from a minimum to the screen's
		SIZE mn = outer(w_, WIDTH, MIN_HEIGHT);
		auto *mm = (MINMAXINFO *)lp;
		mm->ptMinTrackSize = {mn.cx, mn.cy};
		mm->ptMaxTrackSize.x = mn.cx;
		return 0;
	}
	case WM_SIZING:
		sizing_ = true;
		return TRUE;
	case WM_ENTERSIZEMOVE:
		moving_ = true;
		return 0;
	case WM_EXITSIZEMOVE:
		user_sized_ |= sizing_;
		sizing_ = moving_ = false;
		fit();
		return 0;
	case WM_PAINT:
		ValidateRect(w_, nullptr);
		canvas_.redraw();
		return 0;
	case WM_MOUSEMOVE: {
		const Button *b = button_at(dips(lp));
		int id = b ? b->id : -1;
		std::string whose = b ? b->profile : std::string();
		if (id != hover_ || whose != hover_profile_) {
			hover_ = id;
			hover_profile_ = whose;
			canvas_.redraw();
		}
		tooltip(lp);
		TRACKMOUSEEVENT tme = {sizeof(tme), TME_LEAVE, w_};
		TrackMouseEvent(&tme);
		return 0;
	}
	case WM_MOUSELEAVE:
		hover_ = -1;
		hover_profile_.clear();
		tooltip(MAKELPARAM(-1000, -1000));
		canvas_.redraw();
		return 0;
	case WM_SETCURSOR:
		if (LOWORD(lp) == HTCLIENT && hover_ != -1) {
			SetCursor(LoadCursorW(nullptr, IDC_HAND));
			return TRUE;
		}
		break;
	case WM_LBUTTONDOWN: {
		orb_click(dips(lp));
		const Button *b = button_at(dips(lp));
		pressed_ = b ? key(*b) : "list";
		SetCapture(w_);
		return 0;
	}
	case WM_LBUTTONUP: {
		// on what it went down on; not the second of a double-click
		D2D1_POINT_2F pt = dips(lp);
		std::string was = std::move(pressed_);
		pressed_.clear();
		ReleaseCapture();
		focus_ring_ = false; // the mouse's: no ring
		const Button *b = button_at(pt);
		if (b && key(*b) == was) {
			focus_ = was;
			press(*b);
		} else if (!b && was == "list" && list_.click(pt)) {
			changed();
		}
		return 0;
	}
	case WM_LBUTTONDBLCLK: {
		orb_click(dips(lp)); // a fast second click comes as this
		pressed_.clear(); // its button-up does nothing
		SetCapture(w_);
		// a profile: connect it
		const Button *b = button_at(dips(lp));
		if (b && b->id == SELECT && m_->state == "disconnected") {
			chosen_ = b->profile;
			actions_.connect(chosen_);
			changed();
		}
		return 0;
	}
	case WM_MOUSEWHEEL:
		list_.scroll(-GET_WHEEL_DELTA_WPARAM(wp) / 120.0f * 40);
		canvas_.redraw();
		return 0;
	case WM_KEYDOWN: {
		bool known = false; // the focus is on what is there now
		for (auto &i : items_)
			known |= focus_ring_ && i.key == focus_;
		bool on_profile = known && focus_.rfind("select:", 0) == 0;
		bool repeat = lp & (1 << 30);
		if (repeat && wp != VK_TAB && wp != VK_UP && wp != VK_DOWN)
			return 0; // held: once
		if (wp == VK_TAB) {
			tab(GetKeyState(VK_SHIFT) < 0 ? -1 : 1);
		} else if (wp == VK_UP || wp == VK_DOWN) {
			select(wp == VK_DOWN ? 1 : -1);
			if (on_profile)
				focus("select:" + profile());
		} else if (wp == VK_ESCAPE) {
			PostMessageW(w_, WM_CLOSE, 0, 0); // to the tray
		} else if (wp == VK_DELETE && on_profile) {
			actions_.remove_profile(focus_.substr(7));
		} else if (wp == VK_RETURN && on_profile && m_->state == "disconnected") {
			chosen_ = focus_.substr(7); // Enter on a profile connects it
			actions_.connect(chosen_);
			changed();
		} else if (wp == VK_RETURN || (wp == VK_SPACE && known)) {
			// Enter with no focus is the big button's
			activate(known ? focus_ : "primary");
		}
		return 0;
	}
	case WM_CLOSE:
		ShowWindow(w_, SW_HIDE); // the tray icon stays
		tick();
		return 0;
	}
	return DefWindowProcW(w_, msg, wp, lp);
}

} // namespace window
