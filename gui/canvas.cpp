// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "canvas.h"

#include <dwmapi.h>

#include <algorithm>
#include <cmath>

namespace canvas {

namespace {

template <class T> void release(T *&p)
{
	if (p) {
		p->Release();
		p = nullptr;
	}
}

// in dwmapi.h from SDK 10.0.22000 on; the values are what Windows takes
constexpr DWORD ATTR_DARK_MODE = 20;  // DWMWA_USE_IMMERSIVE_DARK_MODE
constexpr DWORD ATTR_BACKDROP = 38;   // DWMWA_SYSTEMBACKDROP_TYPE
constexpr int BACKDROP_MICA = 2;      // DWMSBT_MAINWINDOW
constexpr int BACKDROP_ACRYLIC = 3;   // DWMSBT_TRANSIENTWINDOW

} // namespace

D2D1_COLOR_F rgb(UINT32 c, float alpha)
{
	return D2D1::ColorF(c, alpha);
}

namespace {

// WCAG 2's relative luminance of 0xRRGGBB
double luminance(UINT32 c)
{
	double l = 0;
	const double w[3] = {0.2126, 0.7152, 0.0722};
	for (int i = 0; i < 3; i++) {
		double v = ((c >> (16 - 8 * i)) & 0xff) / 255.0;
		l += w[i] * (v <= 0.04045 ? v / 12.92 : std::pow((v + 0.055) / 1.055, 2.4));
	}
	return l;
}

double contrast(UINT32 a, UINT32 b)
{
	double la = luminance(a), lb = luminance(b);
	return (std::max(la, lb) + 0.05) / (std::min(la, lb) + 0.05);
}

} // namespace

UINT32 text_on(UINT32 bg)
{
	constexpr UINT32 DARK = 0x0b1a13, LIGHT = 0xffffff;
	return contrast(bg, DARK) >= contrast(bg, LIGHT) ? DARK : LIGHT;
}

void use_mica(HWND w, bool main_window)
{
	BOOL dark = TRUE;
	DwmSetWindowAttribute(w, ATTR_DARK_MODE, &dark, sizeof(dark));
	// a flyout gets acrylic, as the shell's own do
	int backdrop = main_window ? BACKDROP_MICA : BACKDROP_ACRYLIC;
	DwmSetWindowAttribute(w, ATTR_BACKDROP, &backdrop, sizeof(backdrop));
	MARGINS m = {-1, -1, -1, -1};
	DwmExtendFrameIntoClientArea(w, &m);
}

bool Canvas::attach(HWND w, DrawFn draw)
{
	w_ = w;
	draw_ = std::move(draw);
	D2D1_FACTORY_OPTIONS opt = {};
	if (FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, __uuidof(ID2D1Factory1), &opt,
				     (void **)&d2d_)))
		return false;
	if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory),
				       (IUnknown **)&dwrite_)))
		return false;
	dpi_ = (float)GetDpiForWindow(w);
	return create_device();
}

Canvas::~Canvas()
{
	release_device();
	release(dwrite_);
	release(d2d_);
}

bool Canvas::create_device()
{
	RECT r;
	GetClientRect(w_, &r);
	width_ = (UINT)std::max(r.right - r.left, 1L);
	height_ = (UINT)std::max(r.bottom - r.top, 1L);

	// the GPU, or WARP where there is none usable (a VM, a remote session)
	HRESULT hr = E_FAIL;
	for (D3D_DRIVER_TYPE t : {D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP}) {
		hr = D3D11CreateDevice(nullptr, t, nullptr, D3D11_CREATE_DEVICE_BGRA_SUPPORT, nullptr, 0,
				       D3D11_SDK_VERSION, &d3d_, nullptr, nullptr);
		if (SUCCEEDED(hr))
			break;
	}
	if (FAILED(hr))
		return false;

	IDXGIDevice *dxgi = nullptr;
	IDXGIFactory2 *factory = nullptr;
	bool ok = false;
	do {
		if (FAILED(d3d_->QueryInterface(&dxgi)))
			break;
		if (FAILED(CreateDXGIFactory2(0, __uuidof(IDXGIFactory2), (void **)&factory)))
			break;
		DXGI_SWAP_CHAIN_DESC1 sd = {};
		sd.Width = width_;
		sd.Height = height_;
		sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
		sd.SampleDesc.Count = 1;
		sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
		sd.BufferCount = 2;
		sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL;
		sd.AlphaMode = DXGI_ALPHA_MODE_PREMULTIPLIED;
		if (FAILED(factory->CreateSwapChainForComposition(d3d_, &sd, nullptr, &swap_)))
			break;
		if (FAILED(d2d_->CreateDevice(dxgi, &d2d_device_)) ||
		    FAILED(d2d_device_->CreateDeviceContext(D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc_)))
			break;
		if (FAILED(DCompositionCreateDevice(dxgi, __uuidof(IDCompositionDevice),
						    (void **)&dcomp_)) ||
		    FAILED(dcomp_->CreateTargetForHwnd(w_, TRUE, &dcomp_target_)) ||
		    FAILED(dcomp_->CreateVisual(&visual_)) || FAILED(visual_->SetContent(swap_)) ||
		    FAILED(dcomp_target_->SetRoot(visual_)) || FAILED(dcomp_->Commit()))
			break;
		ok = create_target();
	} while (false);
	release(factory);
	release(dxgi);
	if (!ok)
		release_device();
	return ok;
}

bool Canvas::create_target()
{
	IDXGISurface *surface = nullptr;
	if (FAILED(swap_->GetBuffer(0, __uuidof(IDXGISurface), (void **)&surface)))
		return false;
	D2D1_BITMAP_PROPERTIES1 bp = D2D1::BitmapProperties1(
		D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW,
		D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED), dpi_,
		dpi_);
	HRESULT hr = dc_->CreateBitmapFromDxgiSurface(surface, &bp, &target_);
	surface->Release();
	if (FAILED(hr))
		return false;
	dc_->SetTarget(target_);
	dc_->SetDpi(dpi_, dpi_);
	dc_->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE); // over a backdrop
	return true;
}

void Canvas::release_device()
{
	if (dc_)
		dc_->SetTarget(nullptr);
	release(target_);
	release(visual_);
	release(dcomp_target_);
	release(dcomp_);
	release(dc_);
	release(d2d_device_);
	release(swap_);
	release(d3d_);
}

void Canvas::resize()
{
	RECT r;
	GetClientRect(w_, &r);
	UINT width = (UINT)(r.right - r.left), height = (UINT)(r.bottom - r.top);
	float dpi = (float)GetDpiForWindow(w_);
	if (width == 0 || height == 0) // minimized
		return;
	if (swap_ && (width != width_ || height != height_ || dpi != dpi_)) {
		width_ = width;
		height_ = height;
		dpi_ = dpi;
		dc_->SetTarget(nullptr);
		release(target_);
		if (FAILED(swap_->ResizeBuffers(0, width, height, DXGI_FORMAT_UNKNOWN, 0)) ||
		    !create_target())
			release_device();
	}
	dpi_ = dpi;
	redraw();
}

void Canvas::redraw()
{
	// a lost device is made again here, once a draw
	if (!dc_ && !create_device())
		return;
	dc_->BeginDraw();
	dc_->Clear(D2D1::ColorF(0, 0.0f));
	if (draw_)
		draw_(dc_, dc_->GetSize());
	HRESULT hr = dc_->EndDraw();
	if (SUCCEEDED(hr))
		hr = swap_->Present(1, 0);
	if (hr == D2DERR_RECREATE_TARGET || hr == DXGI_ERROR_DEVICE_REMOVED ||
	    hr == DXGI_ERROR_DEVICE_RESET) {
		release_device();
		InvalidateRect(w_, nullptr, FALSE);
	}
}

IDWriteTextFormat *Canvas::text_format(float size, DWRITE_FONT_WEIGHT weight)
{
	// Windows 11's UI font, else Windows 10's
	const wchar_t *family = L"Segoe UI";
	IDWriteFontCollection *fonts = nullptr;
	if (SUCCEEDED(dwrite_->GetSystemFontCollection(&fonts))) {
		UINT32 i;
		BOOL found = FALSE;
		if (SUCCEEDED(fonts->FindFamilyName(L"Segoe UI Variable Text", &i, &found)) && found)
			family = L"Segoe UI Variable Text";
		fonts->Release();
	}
	IDWriteTextFormat *f = nullptr;
	dwrite_->CreateTextFormat(family, nullptr, weight, DWRITE_FONT_STYLE_NORMAL,
				  DWRITE_FONT_STRETCH_NORMAL, size, L"", &f);
	return f; // the caller's to release
}

} // namespace canvas
