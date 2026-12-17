// SPDX-License-Identifier: MPL-2.0
// uvpn-gui: a tray icon and uvpn's window (window.h), where the user
// connects and disconnects, follows the traffic and the peers, adds and
// removes profiles and reads the log.  Everything goes through uvpn-service
// (see common/proto.h); the GUI needs no privileges.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
//
//   uvpn-gui          open the window
//   uvpn-gui --tray   start in the tray (autostart)
//
// This file runs it all from a hidden window: the tray icon, polling the
// service, the log, and what the service asks of the user (signing in).

#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <uxtheme.h>

#include <fstream>
#include <string>
#include <memory>
#include <thread>

#include "managed.h"
#include "map.h"
#include "model.h"
#include "proto.h"
#include "resource.h"
#include "util.h"
#include "window.h"

using proto::Msg;
using util::narrow;
using util::widen;

namespace {

constexpr wchar_t CLASS[] = L"uvpn-gui";      // the hidden one: a second start finds it
constexpr wchar_t LOG_CLASS[] = L"uvpn-log";
constexpr UINT WM_TRAY = WM_APP + 1;
// from the log thread: lParam is a new std::string of log text, or nullptr
// to clear the log (a new connection)
constexpr UINT WM_LOG = WM_APP + 2;
// a connect's or disconnect's answer: lParam is a new Msg
constexpr UINT WM_ANSWER = WM_APP + 3;
// lParam: the service's status (a Msg *), from poll()'s thread
constexpr UINT WM_STATUS = WM_APP + 4;
constexpr UINT_PTR TIMER_POLL = 1;
constexpr size_t LOG_MAX_CHARS = 1 << 20;
constexpr UINT32 LOG_BG = 0x1c1c1c, LOG_TEXT = 0xd6d9df; // 0xRRGGBB

enum {
	ID_TRAY_OPEN = 100,
	ID_TRAY_DISCONNECT,
	ID_TRAY_EXIT,
};

HINSTANCE g_inst;
HWND g_app;                 // hidden: the tray's, the log thread's
HWND g_log_wnd, g_log;      // the log's window, and its text
HFONT g_mono;
HBRUSH g_log_brush;
HICON g_icons[6];           // disconnected, connecting, connected; small, then big
UINT g_taskbar_created;
// Connects and disconnects not yet answered, and since when.  Only the UI
// thread touches these; the asking threads only post their answer.
int g_asking;
ULONGLONG g_asking_since;
constexpr ULONGLONG ASK_PAUSE_MS = 10000; // polls wait for an answer at most this
// A service that took the status request but is busy (applying uvpn's
// network settings, which can wait on the firewall): the last status
// stands this long before the GUI says it does not answer
constexpr ULONGLONG LATE_MS = 60000;
NOTIFYICONDATAW g_nid;

model::Model g_model;
window::Window g_window;
map::Window g_map;
std::string g_tray_state = "?"; // what the tray icon shows
std::string g_auth_seen;        // the last authentication request shown
HWND g_auth_dlg;                // the challenge dialog, while it is open

HWND owner()
{
	return g_window.hwnd();
}

void error_box(const std::string &text)
{
	MessageBoxW(owner(), widen(text).c_str(), flavour::PRODUCT_W, MB_OK | MB_ICONERROR);
}

// Menus (the tray's) dark, as Windows 11 draws its own: rounded, over the
// dark theme.  uxtheme's SetPreferredAppMode and FlushMenuThemes have no
// names, only ordinals (135, 136), stable since Windows 10 1903; where they
// are missing, menus stay light.
void dark_menus()
{
	HMODULE ux = LoadLibraryExW(L"uxtheme.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
	if (!ux)
		return;
	using SetMode = int(WINAPI *)(int);
	using Flush = void(WINAPI *)();
	auto set_mode = (SetMode)(void *)GetProcAddress(ux, MAKEINTRESOURCEA(135));
	auto flush = (Flush)(void *)GetProcAddress(ux, MAKEINTRESOURCEA(136));
	if (set_mode && flush) {
		set_mode(2); // ForceDark
		flush();
	}
}

// ---------------------------------------------------------------------
// Tray

int state_index()
{
	if (g_model.state == "connected")
		return 2;
	if (g_model.state == "connecting" || g_model.state == "disconnecting")
		return 1;
	return 0;
}

void tray_update(bool add)
{
	g_nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
	g_nid.hIcon = g_icons[state_index()];
	std::wstring tip = std::wstring(flavour::PRODUCT_W) + L": " + (!g_model.service_up ? std::wstring(L"service not running")
							    : widen(g_model.state));
	if (!g_model.active.empty() && g_model.state != "disconnected")
		tip += L" (" + widen(g_model.active) + L")";
	if (g_model.peers.size() > 1)
		tip += L", " + std::to_wstring(g_model.peers_up()) + L" of " +
		       std::to_wstring(g_model.peers.size()) + L" peers up";
	wcsncpy_s(g_nid.szTip, tip.c_str(), _TRUNCATE);
	Shell_NotifyIconW(add ? NIM_ADD : NIM_MODIFY, &g_nid);
}

void tray_menu()
{
	bool idle = !g_model.service_up || g_model.state == "disconnected";
	HMENU m = CreatePopupMenu();
	AppendMenuW(m, MF_STRING, ID_TRAY_OPEN, (L"&Open " + std::wstring(flavour::PRODUCT_W)).c_str());
	AppendMenuW(m, MF_STRING | (idle ? MF_GRAYED : 0), ID_TRAY_DISCONNECT, L"&Disconnect");
	AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
	AppendMenuW(m, MF_STRING, ID_TRAY_EXIT, L"E&xit");
	SetMenuDefaultItem(m, ID_TRAY_OPEN, FALSE);
	POINT pt;
	GetCursorPos(&pt);
	SetForegroundWindow(g_app);
	TrackPopupMenu(m, TPM_RIGHTBUTTON, pt.x, pt.y, 0, g_app, nullptr);
	PostMessageW(g_app, WM_NULL, 0, 0);
	DestroyMenu(m);
}

// ---------------------------------------------------------------------
// A server asking the user to authenticate

struct Challenge {
	std::wstring prompt;
	bool echo;
	std::wstring answer;
};

INT_PTR CALLBACK challenge_proc(HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
	auto *c = (Challenge *)GetWindowLongPtrW(d, DWLP_USER);
	switch (msg) {
	case WM_INITDIALOG:
		c = (Challenge *)lp;
		SetWindowLongPtrW(d, DWLP_USER, (LONG_PTR)c);
		g_auth_dlg = d;
		SetDlgItemTextW(d, IDC_PROMPT, c->prompt.c_str());
		if (!c->echo)
			SendDlgItemMessageW(d, IDC_ANSWER, EM_SETPASSWORDCHAR, 0x25cf, 0);
		// the service takes 511 bytes: as many characters, the most it can be
		SendDlgItemMessageW(d, IDC_ANSWER, EM_LIMITTEXT, 511, 0);
		return TRUE;
	case WM_COMMAND:
		if (LOWORD(wp) == IDOK) {
			wchar_t buf[1024];
			GetDlgItemTextW(d, IDC_ANSWER, buf, ARRAYSIZE(buf));
			c->answer = buf;
			SecureZeroMemory(buf, sizeof(buf));
			EndDialog(d, IDOK);
			return TRUE;
		}
		if (LOWORD(wp) == IDCANCEL) {
			EndDialog(d, IDCANCEL);
			return TRUE;
		}
		break;
	}
	return FALSE;
}

// A page to sign in on: it comes from the server, so only https, and only
// after the user has seen where it goes.
void auth_url(const std::string &name, const std::string &url)
{
	std::string seq = g_model.auth_seq;
	if (_strnicmp(url.c_str(), "https://", 8) != 0) {
		error_box(name + " asked to open a page that is not https, which uvpn does not "
				 "open:\n\n" + url);
		return;
	}
	std::wstring q = widen(name) + L" asks you to sign in, in your browser, at\n\n" +
			 widen(url) + L"\n\nOpen this page?";
	if (MessageBoxW(owner(), q.c_str(), (std::wstring(flavour::PRODUCT_W) + L": sign in").c_str(), MB_YESNO | MB_ICONQUESTION) != IDYES)
		return;
	// the polls went on under the question: the server may no longer ask
	if (g_model.auth_seq != seq) {
		error_box(name + " no longer asks to sign in there: the page is not opened.");
		return;
	}
	ShellExecuteW(owner(), L"open", widen(url).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

// A question, shown as plain text (it comes from the server); the answer
// is masked unless the server says it may be shown.
void auth_challenge(const std::string &name, const std::string &challenge, bool echo)
{
	Challenge c{widen(name) + L":\n" + widen(challenge), echo, {}};
	INT_PTR r0 = DialogBoxParamW(g_inst, MAKEINTRESOURCEW(IDD_CHALLENGE), owner(),
				     challenge_proc, (LPARAM)&c);
	g_auth_dlg = nullptr;
	if (r0 != IDOK)
		return;
	std::string text = narrow(c.answer);
	SecureZeroMemory(c.answer.data(), c.answer.size() * sizeof(wchar_t));
	if (text.size() > 511) {
		SecureZeroMemory(text.data(), text.size());
		error_box("The answer is too long: at most 511 bytes.");
		return;
	}
	Msg r = util::call(Msg().set("cmd", "cr-response").set("text", text), 5000);
	SecureZeroMemory(text.data(), text.size());
	if (!r.ok())
		error_box(r.get("error"));
}

// Show a new request once.  Not again while one is open: the poll timer
// keeps running under the message box.
void auth_check()
{
	static bool open;
	const model::Model &m = g_model;
	// the service no longer waits for it: the server is up or gone, or it
	// timed out
	if (g_auth_dlg && m.auth_seq != g_auth_seen)
		EndDialog(g_auth_dlg, IDCANCEL);
	if (m.auth_seq.empty() || m.auth_seq == g_auth_seen || open)
		return;
	g_auth_seen = m.auth_seq;
	open = true;
	g_window.show();
	// which peer asks, when that is not the server's own name already
	std::string who = m.auth_name, peer = m.auth_peer;
	if (!peer.empty() && peer != "profile" && peer != who)
		who = "peer " + peer + " (" + who + ")";
	std::string url = m.auth_url, challenge = m.auth_challenge;
	bool echo = m.auth_echo;
	if (!url.empty())
		auth_url(who, url);
	else
		auth_challenge(who, challenge, echo);
	open = false;
}

// ---------------------------------------------------------------------
// Polling the service

// The status is asked for on a thread, one request at a time: the
// window's thread never waits for the service
bool g_polling;

void poll()
{
	if (g_asking && GetTickCount64() - g_asking_since < ASK_PAUSE_MS)
		return; // the service is busy with it: what it says comes after
	if (g_polling)
		return;
	g_polling = true;
	HWND to = g_app;
	std::thread([to] {
		auto *r = new Msg(util::call(Msg().set("cmd", "status"), 1000, 5000));
		if (!PostMessageW(to, WM_STATUS, 0, (LPARAM)r))
			delete r;
	}).detach();
}

// The status poll() asked for
ULONGLONG g_late_since; // the service has been busy since, 0 if not

void polled(const Msg &status)
{
	g_polling = false;
	if (g_asking && GetTickCount64() - g_asking_since < ASK_PAUSE_MS)
		return; // asked before a request the service is now busy with
	// busy, not gone: what it said last stands for a while
	ULONGLONG now = GetTickCount64();
	if (status.get("late") == "1" && g_model.service_up) {
		if (!g_late_since)
			g_late_since = now;
		if (now - g_late_since < LATE_MS)
			return;
	} else {
		g_late_since = 0;
	}
	g_model.update(status, GetTickCount64());
	std::string tray = g_model.service_up ? g_model.state + " " + g_model.active +
							" " + std::to_string(g_model.peers_up()) + "/" +
							std::to_string(g_model.peers.size())
					      : "?";
	if (tray != g_tray_state) {
		g_tray_state = tray;
		tray_update(false);
	}
	g_window.changed();
	g_map.changed();
	if (g_model.service_up)
		auth_check();
}

// The log thread: asks the service for new lines, which it holds until
// there are some, and hands them to the app window.
void log_thread()
{
	uint64_t next = 0;
	std::string epoch;
	for (;;) {
		Msg r = util::call(Msg().set("cmd", "log").set("since", std::to_string(next))
					   .set("wait", "10000"),
				   2000);
		if (!r.ok()) {
			Sleep(1000); // the service is down
			continue;
		}
		if (r.get("epoch") != epoch) {
			// a new connection (or service): start the log over
			bool first = epoch.empty() && next == 0;
			epoch = r.get("epoch");
			if (!first) {
				next = 0;
				PostMessageW(g_app, WM_LOG, 0, 0);
				continue;
			}
		}
		next = strtoull(r.get("next").c_str(), nullptr, 10);
		if (!r.body.empty()) {
			auto *text = new std::string(std::move(r.body));
			if (!PostMessageW(g_app, WM_LOG, 0, (LPARAM)text))
				delete text;
		}
	}
}

// ---------------------------------------------------------------------
// The log's window: the text, read-only, dark as uvpn's window

// New lines at the end.  One reading further up keeps their place and
// selection; at the end (the caret there), the window follows.
void append_log(const std::string &text)
{
	std::wstring w;
	for (wchar_t c : widen(text)) {
		if (c == L'\n')
			w += L'\r';
		w += c ? c : L' '; // a NUL would end the text there
	}
	DWORD s0 = 0, s1 = 0;
	SendMessageW(g_log, EM_GETSEL, (WPARAM)&s0, (LPARAM)&s1);
	int len = GetWindowTextLengthW(g_log);
	bool follow = s1 >= (DWORD)len;
	int top = (int)SendMessageW(g_log, EM_GETFIRSTVISIBLELINE, 0, 0);
	SendMessageW(g_log, WM_SETREDRAW, FALSE, 0);
	if ((size_t)len + w.size() > LOG_MAX_CHARS) {
		// drop the older half, at the start of a line
		int line = (int)SendMessageW(g_log, EM_LINEFROMCHAR, len / 2, 0) + 1;
		int cut = (int)SendMessageW(g_log, EM_LINEINDEX, line, 0);
		if (cut <= 0) {
			cut = len / 2;
			line = 0;
		}
		SendMessageW(g_log, EM_SETSEL, 0, cut);
		SendMessageW(g_log, EM_REPLACESEL, FALSE, (LPARAM)L"");
		len -= cut;
		s0 = s0 > (DWORD)cut ? s0 - cut : 0;
		s1 = s1 > (DWORD)cut ? s1 - cut : 0;
		top = top > line ? top - line : 0;
	}
	SendMessageW(g_log, EM_SETSEL, len, len);
	SendMessageW(g_log, EM_REPLACESEL, FALSE, (LPARAM)w.c_str());
	if (follow) {
		int end = GetWindowTextLengthW(g_log);
		SendMessageW(g_log, EM_SETSEL, end, end);
		SendMessageW(g_log, EM_SCROLLCARET, 0, 0);
	} else {
		SendMessageW(g_log, EM_SETSEL, s0, s1);
		int now = (int)SendMessageW(g_log, EM_GETFIRSTVISIBLELINE, 0, 0);
		SendMessageW(g_log, EM_LINESCROLL, 0, top - now);
	}
	SendMessageW(g_log, WM_SETREDRAW, TRUE, 0);
	InvalidateRect(g_log, nullptr, TRUE);
}

COLORREF colorref(UINT32 rgb)
{
	return RGB(rgb >> 16, (rgb >> 8) & 0xff, rgb & 0xff);
}

void log_font()
{
	if (g_mono)
		DeleteObject(g_mono);
	g_mono = CreateFontW(-MulDiv(10, GetDpiForWindow(g_log_wnd), 72), 0, 0, 0, FW_NORMAL, FALSE,
			     FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
			     CLEARTYPE_QUALITY, FIXED_PITCH, L"Cascadia Mono");
	SendMessageW(g_log, WM_SETFONT, (WPARAM)g_mono, TRUE);
}

LRESULT CALLBACK log_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
	switch (msg) {
	case WM_CREATE: {
		BOOL dark = TRUE;
		DwmSetWindowAttribute(h, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &dark, sizeof(dark));
		g_log = CreateWindowExW(0, L"EDIT", L"",
					WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE |
						ES_READONLY | ES_AUTOVSCROLL | ES_AUTOHSCROLL,
					0, 0, 0, 0, h, nullptr, g_inst, nullptr);
		SetWindowTheme(g_log, L"DarkMode_Explorer", nullptr); // dark scroll bars
		SendMessageW(g_log, EM_SETLIMITTEXT, LOG_MAX_CHARS * 2, 0);
		g_log_wnd = h;
		log_font();
		return 0;
	}
	case WM_SIZE: {
		int m = MulDiv(8, GetDpiForWindow(h), 96);
		MoveWindow(g_log, m, m, LOWORD(lp) - 2 * m, HIWORD(lp) - 2 * m, TRUE);
		return 0;
	}
	case WM_DPICHANGED: {
		RECT *r = (RECT *)lp;
		SetWindowPos(h, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top,
			     SWP_NOZORDER | SWP_NOACTIVATE);
		log_font();
		return 0;
	}
	case WM_CTLCOLORSTATIC: // a read-only edit's
	case WM_CTLCOLOREDIT:
		SetTextColor((HDC)wp, colorref(LOG_TEXT));
		SetBkColor((HDC)wp, colorref(LOG_BG));
		return (LRESULT)g_log_brush;
	case WM_CLOSE:
		ShowWindow(h, SW_HIDE);
		return 0;
	}
	return DefWindowProcW(h, msg, wp, lp);
}

void show_log()
{
	ShowWindow(g_log_wnd, IsIconic(g_log_wnd) ? SW_RESTORE : SW_SHOW);
	SetForegroundWindow(g_log_wnd);
	// at the end
	int len = GetWindowTextLengthW(g_log);
	SendMessageW(g_log, EM_SETSEL, len, len);
	SendMessageW(g_log, EM_SCROLLCARET, 0, 0);
}

// ---------------------------------------------------------------------
// Actions

void answered(const Msg &r)
{
	if (!r.ok())
		error_box(r.get("error"));
	else if (!r.get("warning").empty())
		MessageBoxW(owner(), widen(r.get("warning")).c_str(), flavour::PRODUCT_W,
			    MB_OK | MB_ICONINFORMATION);
	poll();
}

void do_request(const Msg &req)
{
	answered(util::call(req, 5000));
}

// A connect or a disconnect: the service takes a moment (it readies the
// adapter, starts uvpn), so the window says so at once and the service is
// asked from a thread
void do_async(const Msg &req, const char *state)
{
	if (!g_model.service_up)
		return;
	if (!g_asking++)
		g_asking_since = GetTickCount64();
	if (state)
		g_model.state = state;
	if (!req.get("name").empty())
		g_model.active = req.get("name");
	g_window.changed();
	// it touches nothing but the request, a copy, and the app window's
	// handle: the answer goes to the UI thread, or away if the app has ended
	HWND to = g_app;
	std::thread([req, to] {
		auto *r = new Msg(util::call(req, 5000));
		if (!PostMessageW(to, WM_ANSWER, 0, (LPARAM)r))
			delete r;
	}).detach();
}

// Remove this device: asks first, in the flavour's words
bool confirm_remove()
{
	std::wstring q = widen(managed::text("remove_confirm")),
		     ok = widen(managed::text("remove_confirm_ok")),
		     no = widen(managed::text("cancel"));
	TASKDIALOG_BUTTON buttons[] = {{IDOK, ok.c_str()}, {IDCANCEL, no.c_str()}};
	TASKDIALOGCONFIG c = {sizeof(c)};
	c.hwndParent = owner();
	c.pszWindowTitle = flavour::PRODUCT_W;
	c.pszMainInstruction = q.c_str();
	c.pButtons = buttons;
	c.cButtons = 2;
	c.nDefaultButton = IDCANCEL;
	int pressed = 0;
	return SUCCEEDED(TaskDialogIndirect(&c, &pressed, nullptr, nullptr)) && pressed == IDOK;
}

// managed mode: a button, by its text key, as the GUI contract's command
void do_managed(const std::string &key)
{
	// the provider opens its sign-in page in a browser: let that come to
	// the front, as the user's click would have
	if (key == "sign_in" || key == "connect")
		AllowSetForegroundWindow(ASFW_ANY);
	if (key == "connect") {
		do_async(Msg().set("cmd", "connect"), "connecting");
	} else if (key == "disconnect") {
		do_async(Msg().set("cmd", "disconnect"), "disconnecting");
	} else if (key == "sign_in") {
		g_model.account = "signing-in";
		do_async(Msg().set("cmd", "sign-in"), nullptr);
	} else if (key == "cancel") {
		do_async(Msg().set("cmd", "cancel"), nullptr);
	} else if (key == "sign_out") {
		do_async(Msg().set("cmd", "sign-out"), nullptr);
	} else if (key == "remove_device" && confirm_remove()) {
		g_model.account = "removing";
		do_async(Msg().set("cmd", "remove-device"), nullptr);
	}
}

void do_add()
{
	wchar_t file[MAX_PATH] = L"";
	OPENFILENAMEW ofn = {sizeof(ofn)};
	ofn.hwndOwner = owner();
	ofn.lpstrFilter = L"OpenVPN / uvpn configs (*.ovpn, *.conf)\0*.ovpn;*.conf\0"
			  L"All files\0*.*\0";
	ofn.lpstrFile = file;
	ofn.nMaxFile = MAX_PATH;
	ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;
	if (!GetOpenFileNameW(&ofn))
		return;
	std::ifstream f(file, std::ios::binary);
	if (!f) {
		error_box("cannot read " + narrow(file));
		return;
	}
	Msg req;
	req.body.assign(std::istreambuf_iterator<char>(f), {});
	std::wstring name = file;
	name = name.substr(name.find_last_of(L"\\/") + 1);
	name = name.substr(0, name.find_last_of(L'.'));
	req.set("cmd", "add").set("name", narrow(name));
	do_request(req);
}

void do_remove(const std::string &name)
{
	std::wstring q = L"Remove the profile \x201c" + widen(name) + L"\x201d?";
	if (MessageBoxW(owner(), q.c_str(), flavour::PRODUCT_W, MB_YESNO | MB_ICONQUESTION) == IDYES)
		do_request(Msg().set("cmd", "remove").set("name", name));
}

// ---------------------------------------------------------------------
// The hidden app window

LRESULT CALLBACK app_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
	if (msg == g_taskbar_created && g_taskbar_created) {
		tray_update(true); // Explorer restarted
		return 0;
	}
	switch (msg) {
	case WM_CREATE:
		g_app = h;
		g_nid.cbSize = sizeof(g_nid);
		g_nid.hWnd = h;
		g_nid.uID = 1;
		g_nid.uCallbackMessage = WM_TRAY;
		tray_update(true);
		g_window.create(g_inst, &g_model,
				{[](const std::string &name) {
					 do_async(Msg().set("cmd", "connect").set("name", name), "connecting");
				 },
				 [] { do_async(Msg().set("cmd", "disconnect"), "disconnecting"); }, do_add,
				 do_remove, show_log, [] { g_map.show(); }, do_managed},
				g_icons);
		g_map.create(g_inst, &g_model, g_icons[5], g_icons[2]);
		CreateWindowExW(0, LOG_CLASS, (std::wstring(flavour::PRODUCT_W) + L" log").c_str(), WS_OVERLAPPEDWINDOW, CW_USEDEFAULT,
				CW_USEDEFAULT, MulDiv(760, GetDpiForSystem(), 96),
				MulDiv(480, GetDpiForSystem(), 96), nullptr, nullptr, g_inst, nullptr);
		poll();
		SetTimer(h, TIMER_POLL, 1000, nullptr);
		std::thread(log_thread).detach();
		return 0;
	case WM_LOG:
		if (lp) {
			auto *text = (std::string *)lp;
			append_log(*text);
			delete text;
		} else {
			SetWindowTextW(g_log, L"");
		}
		poll(); // the state changes with what uvpn logs
		return 0;
	case WM_STATUS: {
		std::unique_ptr<Msg> r((Msg *)lp);
		polled(*r);
		return 0;
	}
	case WM_ANSWER: {
		std::unique_ptr<Msg> r((Msg *)lp);
		g_asking--;
		answered(*r);
		return 0;
	}
	case WM_TIMER:
		poll();
		return 0;
	case WM_COMMAND:
		switch (LOWORD(wp)) {
		case ID_TRAY_OPEN:
			g_window.show();
			break;
		case ID_TRAY_DISCONNECT:
			do_async(Msg().set("cmd", "disconnect"), "disconnecting");
			break;
		case ID_TRAY_EXIT:
			DestroyWindow(h);
			break;
		}
		return 0;
	case WM_TRAY:
		if (LOWORD(lp) == WM_LBUTTONUP)
			g_window.show();
		else if (LOWORD(lp) == WM_RBUTTONUP || LOWORD(lp) == WM_CONTEXTMENU)
			tray_menu();
		return 0;
	case WM_DESTROY:
		Shell_NotifyIconW(NIM_DELETE, &g_nid);
		PostQuitMessage(0);
		return 0;
	}
	return DefWindowProcW(h, msg, wp, lp);
}

} // namespace

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, LPWSTR cmdline, int)
{
	g_inst = inst;
	bool tray = wcsstr(cmdline, L"--tray") != nullptr;

	// one instance: a second start shows the first one's window
	CreateMutexW(nullptr, FALSE, L"Local\\uvpn-gui");
	if (GetLastError() == ERROR_ALREADY_EXISTS) {
		HWND other = FindWindowW(CLASS, nullptr);
		if (other && !tray)
			PostMessageW(other, WM_COMMAND, ID_TRAY_OPEN, 0);
		return 0;
	}

	// a single-threaded apartment: UI Automation then calls our providers
	// (gui/a11y.cpp) on this thread, never while a frame is being drawn
	CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

	INITCOMMONCONTROLSEX icc = {sizeof(icc), ICC_STANDARD_CLASSES | ICC_BAR_CLASSES};
	InitCommonControlsEx(&icc);
	for (int big = 0; big < 2; big++) {
		int sz = GetSystemMetrics(big ? SM_CXICON : SM_CXSMICON);
		for (int i = 0; i < 3; i++)
			g_icons[big * 3 + i] = (HICON)LoadImageW(
				inst, MAKEINTRESOURCEW(flavour::HAS_ICON ? IDI_FLAVOUR : IDI_DISCONNECTED + i),
				IMAGE_ICON, sz, sz, 0);
	}
	g_taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");
	dark_menus();
	g_log_brush = CreateSolidBrush(colorref(LOG_BG));

	WNDCLASSEXW wc = {sizeof(wc)};
	wc.hInstance = inst;
	wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
	wc.hIcon = g_icons[5];
	wc.hIconSm = g_icons[2];
	wc.lpfnWndProc = log_proc;
	wc.lpszClassName = LOG_CLASS;
	wc.hbrBackground = g_log_brush;
	RegisterClassExW(&wc);
	wc.lpfnWndProc = app_proc;
	wc.lpszClassName = CLASS;
	wc.hbrBackground = nullptr;
	RegisterClassExW(&wc);

	// never shown: it holds the tray icon
	if (!CreateWindowExW(WS_EX_TOOLWINDOW, CLASS, flavour::PRODUCT_W, WS_POPUP, 0, 0, 0, 0, nullptr, nullptr,
			     inst, nullptr))
		return 1;
	if (!tray)
		g_window.show();

	MSG m;
	while (GetMessageW(&m, nullptr, 0, 0)) {
		TranslateMessage(&m);
		DispatchMessageW(&m);
	}
	return 0;
}
