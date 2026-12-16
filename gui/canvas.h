// SPDX-License-Identifier: MPL-2.0
// Drawing a window with Direct2D, over the window's Mica backdrop: a
// premultiplied-alpha swap chain shown through DirectComposition, so what
// is left transparent shows the backdrop.  The windows' contents (tray
// flyout, main window) draw on one of these; it knows nothing of uvpn.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <windows.h>
#include <d2d1_1.h>
#include <d3d11.h>
#include <dcomp.h>
#include <dwrite.h>
#include <dxgi1_2.h>

#include <functional>

#include "flavour.h"

namespace canvas {

// The look: colours as 0xRRGGBB, the flavour's where it sets them
namespace colour {
constexpr UINT32 ACCENT = flavour::ACCENT; // the logo's green: connected
constexpr UINT32 ORB_ON = flavour::ORB_ON; // the orb's edge, connected
constexpr UINT32 DOWNLOAD = 0x28d8ff; // the logo's cyan
constexpr UINT32 UPLOAD = 0xf0a35e;
constexpr UINT32 WARN = 0xf0c060; // connecting, sign-in needed
constexpr UINT32 IDLE = flavour::ORB_OFF; // disconnected
constexpr UINT32 TEXT = flavour::TEXT;
constexpr UINT32 TEXT_DIM = 0xa8adb5;
} // namespace colour

D2D1_COLOR_F rgb(UINT32 c, float alpha = 1.0f);

// Text on a fill of @bg: near-black or white, whichever reads better
// (the larger WCAG contrast), so a flavour's accent of any brightness
// keeps its button's label readable
UINT32 text_on(UINT32 bg);

// Dark title bar and Mica, with the frame over the whole client area.
// Windows 11 22H2 and later; nothing on earlier (the window stays opaque
// where the canvas fills it).
void use_mica(HWND w, bool main_window = true);

class Canvas {
public:
	// @draw paints the client area, in DIPs (96 a logical inch), on a
	// cleared, transparent target
	using DrawFn = std::function<void(ID2D1DeviceContext *dc, D2D1_SIZE_F size)>;

	bool attach(HWND w, DrawFn draw);
	~Canvas();

	// Call from WM_SIZE, WM_DPICHANGED (after moving the window), and
	// whenever the contents change; WM_PAINT then needs only validating
	void resize();
	void redraw();

	float dpi() const { return dpi_; }
	IDWriteFactory *dwrite() const { return dwrite_; }
	ID2D1Factory1 *d2d() const { return d2d_; }

	// A text format, in DIPs, from the system's UI font (Segoe UI Variable
	// where there is one)
	IDWriteTextFormat *text_format(float size, DWRITE_FONT_WEIGHT weight = DWRITE_FONT_WEIGHT_NORMAL);

private:
	bool create_device();
	void release_device();
	bool create_target();

	HWND w_ = nullptr;
	DrawFn draw_;
	float dpi_ = 96.0f;
	UINT width_ = 0, height_ = 0; // pixels

	ID2D1Factory1 *d2d_ = nullptr;
	IDWriteFactory *dwrite_ = nullptr;
	// per device: recreated when it is lost (a driver update, a GPU reset)
	ID3D11Device *d3d_ = nullptr;
	IDXGISwapChain1 *swap_ = nullptr;
	ID2D1Device *d2d_device_ = nullptr;
	ID2D1DeviceContext *dc_ = nullptr;
	ID2D1Bitmap1 *target_ = nullptr;
	IDCompositionDevice *dcomp_ = nullptr;
	IDCompositionTarget *dcomp_target_ = nullptr;
	IDCompositionVisual *visual_ = nullptr;
};

} // namespace canvas
