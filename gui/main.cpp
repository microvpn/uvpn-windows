// SPDX-License-Identifier: MPL-2.0
// uvpn-gui: a tray icon and one window to add and remove profiles, connect,
// disconnect and read the log.  Everything goes through uvpn-service (see
// common/proto.h); the GUI needs no privileges.
//
//   uvpn-gui          open the window
//   uvpn-gui --tray   start in the tray (autostart)

#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>

#include <algorithm>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include "proto.h"
#include "resource.h"
#include "util.h"

using proto::Msg;
using util::narrow;
using util::widen;

namespace {

constexpr wchar_t CLASS[] = L"uvpn-gui";
constexpr UINT WM_TRAY = WM_APP + 1;
// from the log thread: lParam is a new std::string of log text, or nullptr
// to clear the pane (a new connection)
constexpr UINT WM_LOG = WM_APP + 2;
constexpr UINT_PTR TIMER_POLL = 1;
constexpr size_t LOG_MAX_CHARS = 1 << 20;

enum {
	ID_LIST = 100,
	ID_ADD,
	ID_REMOVE,
	ID_CONNECT,
	ID_DISCONNECT,
	ID_STATE,
	ID_LOG,
	ID_PEERS,
	ID_TRAY_OPEN,
	ID_TRAY_DISCONNECT,
	ID_TRAY_EXIT,
};

HINSTANCE g_inst;
HWND g_wnd, g_list, g_add, g_remove, g_connect, g_disconnect, g_state, g_log, g_peers;
HFONT g_font, g_mono;
HICON g_icons[3];
UINT g_taskbar_created;
NOTIFYICONDATAW g_nid;
int g_dpi = 96;

std::string g_state_s = "?", g_active;
std::string g_auth_seen; // the last authentication request shown
HWND g_auth_dlg;         // the challenge dialog, while it is open
std::vector<std::string> g_profiles;
std::vector<std::string> g_peer_lines; // the status' peer fields, as shown
int g_peers_up;

int px(int v) { return MulDiv(v, g_dpi, 96); }

void error_box(const std::string &text)
{
	MessageBoxW(g_wnd, widen(text).c_str(), L"uvpn", MB_OK | MB_ICONERROR);
}

std::string selected()
{
	int i = (int)SendMessageW(g_list, LB_GETCURSEL, 0, 0);
	if (i < 0 || i >= (int)g_profiles.size())
		return {};
	return g_profiles[i];
}

// ---------------------------------------------------------------------
// Tray

int icon_index()
{
	if (g_state_s == "connected")
		return 2;
	if (g_state_s == "connecting" || g_state_s == "disconnecting")
		return 1;
	return 0;
}

void tray_update(bool add)
{
	g_nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
	g_nid.hIcon = g_icons[icon_index()];
	std::wstring tip = L"uvpn: " + (g_state_s == "?" ? std::wstring(L"service not running")
						    : widen(g_state_s));
	if (!g_active.empty())
		tip += L" (" + widen(g_active) + L")";
	if (g_peer_lines.size() > 1)
		tip += L", " + std::to_wstring(g_peers_up) + L" of " +
		       std::to_wstring(g_peer_lines.size()) + L" peers up";
	wcsncpy_s(g_nid.szTip, tip.c_str(), _TRUNCATE);
	Shell_NotifyIconW(add ? NIM_ADD : NIM_MODIFY, &g_nid);
}

void tray_menu()
{
	HMENU m = CreatePopupMenu();
	AppendMenuW(m, MF_STRING, ID_TRAY_OPEN, L"&Open");
	AppendMenuW(m, MF_STRING | (g_state_s == "disconnected" || g_state_s == "?" ? MF_GRAYED : 0),
		    ID_TRAY_DISCONNECT, L"&Disconnect");
	AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
	AppendMenuW(m, MF_STRING, ID_TRAY_EXIT, L"E&xit");
	SetMenuDefaultItem(m, ID_TRAY_OPEN, FALSE);
	POINT pt;
	GetCursorPos(&pt);
	SetForegroundWindow(g_wnd);
	TrackPopupMenu(m, TPM_RIGHTBUTTON, pt.x, pt.y, 0, g_wnd, nullptr);
	PostMessageW(g_wnd, WM_NULL, 0, 0);
	DestroyMenu(m);
}

void show_window()
{
	ShowWindow(g_wnd, IsIconic(g_wnd) ? SW_RESTORE : SW_SHOW);
	SetForegroundWindow(g_wnd);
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
	if (_strnicmp(url.c_str(), "https://", 8) != 0) {
		error_box(name + " asked to open a page that is not https, which uvpn does not "
				 "open:\n\n" + url);
		return;
	}
	std::wstring q = widen(name) + L" asks you to sign in, in your browser, at\n\n" +
			 widen(url) + L"\n\nOpen this page?";
	if (MessageBoxW(g_wnd, q.c_str(), L"uvpn: sign in", MB_YESNO | MB_ICONQUESTION) == IDYES)
		ShellExecuteW(g_wnd, L"open", widen(url).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

// A question, shown as plain text (it comes from the server); the answer
// is masked unless the server says it may be shown.
void auth_challenge(const std::string &name, const std::string &challenge, bool echo)
{
	Challenge c{widen(name) + L":\n" + widen(challenge), echo, {}};
	INT_PTR r0 = DialogBoxParamW(g_inst, MAKEINTRESOURCEW(IDD_CHALLENGE), g_wnd,
				     challenge_proc, (LPARAM)&c);
	g_auth_dlg = nullptr;
	if (r0 != IDOK)
		return;
	Msg r = util::call(Msg().set("cmd", "cr-response").set("text", narrow(c.answer)), 5000);
	SecureZeroMemory(c.answer.data(), c.answer.size() * sizeof(wchar_t));
	if (!r.ok())
		error_box(r.get("error"));
}

// Show a new request once.  Not again while one is open: the poll timer
// keeps running under the message box.
void auth_check(const Msg &st)
{
	static bool open;
	std::string seq = st.get("auth");
	// the service no longer waits for it: the server is up or gone, or it
	// timed out
	if (g_auth_dlg && seq != g_auth_seen)
		EndDialog(g_auth_dlg, IDCANCEL);
	if (seq.empty() || seq == g_auth_seen || open)
		return;
	g_auth_seen = seq;
	open = true;
	show_window();
	// which peer asks, when the profile has more than the one at its top
	std::string who = st.get("auth-name"), peer = st.get("auth-peer");
	if (!peer.empty() && peer != "profile")
		who = "peer " + peer + " (" + who + ")";
	if (!st.get("auth-url").empty())
		auth_url(who, st.get("auth-url"));
	else
		auth_challenge(who, st.get("auth-challenge"), st.get("auth-echo") == "1");
	open = false;
}

// ---------------------------------------------------------------------
// The peers of the connected profile

// "name kind=server state=up remote=…": the name, and the keys
std::string peer_field(const std::string &line, const std::string &key)
{
	size_t pos = line.find(' ');
	while (pos != std::string::npos) {
		size_t end = line.find(' ', pos + 1);
		std::string kv = line.substr(pos + 1, end == std::string::npos ? end : end - pos - 1);
		if (kv.compare(0, key.size() + 1, key + "=") == 0)
			return kv.substr(key.size() + 1);
		pos = end;
	}
	return {};
}

std::wstring bytes(const std::string &s)
{
	double v = strtod(s.c_str(), nullptr);
	const wchar_t *unit[] = {L"B", L"KB", L"MB", L"GB", L"TB"};
	int i = 0;
	for (; v >= 1024 && i < 4; i++)
		v /= 1024;
	wchar_t buf[32];
	swprintf_s(buf, i ? L"%.1f %s" : L"%.0f %s", v, unit[i]);
	return buf;
}

void peers_show(const std::vector<std::string> &lines, const std::string &auth_peer)
{
	g_peers_up = 0;
	for (auto &l : lines)
		g_peers_up += peer_field(l, "state") == "up";
	bool relayout = lines.empty() != g_peer_lines.empty();
	g_peer_lines = lines;
	SendMessageW(g_peers, WM_SETREDRAW, FALSE, 0);
	if (ListView_GetItemCount(g_peers) != (int)lines.size()) {
		ListView_DeleteAllItems(g_peers);
		for (size_t i = 0; i < lines.size(); i++) {
			LVITEMW it = {LVIF_TEXT | LVIF_IMAGE};
			it.iItem = (int)i;
			it.pszText = (wchar_t *)L"";
			ListView_InsertItem(g_peers, &it);
		}
	}
	for (size_t i = 0; i < lines.size(); i++) {
		const std::string &l = lines[i];
		std::string name = l.substr(0, l.find(' ')), state = peer_field(l, "state");
		std::wstring col[5];
		// the peer at the top of the profile is the profile's server
		col[0] = name == "profile" ? widen(g_active) : widen(name);
		if (peer_field(l, "kind") == "mesh")
			col[0] += L" (mesh)";
		col[1] = state == "up" ? L"connected" : widen(state);
		if (state == "down" && !peer_field(l, "retry").empty())
			col[1] += L", retry in " + widen(peer_field(l, "retry")) + L" s";
		if (name == auth_peer)
			col[1] += L", sign-in needed";
		if (!peer_field(l, "remote").empty()) {
			col[2] = widen(peer_field(l, "remote"));
			if (!peer_field(l, "proto").empty())
				col[2] += L"/" + widen(peer_field(l, "proto"));
			std::string addr = peer_field(l, "addr");
			if (!addr.empty() && peer_field(l, "remote").rfind(addr + ":", 0) != 0)
				col[2] += L" (" + widen(addr) + L")";
		}
		col[3] = widen(peer_field(l, "vpn4"));
		if (!peer_field(l, "vpn6").empty())
			col[3] += (col[3].empty() ? L"" : L", ") + widen(peer_field(l, "vpn6"));
		if (state == "up")
			col[4] = L"↓ " + bytes(peer_field(l, "rx")) + L"  ↑ " +
				 bytes(peer_field(l, "tx"));
		LVITEMW it = {LVIF_IMAGE};
		it.iItem = (int)i;
		it.iImage = state == "up" ? 2 : state == "connecting" ? 1 : 0;
		ListView_SetItem(g_peers, &it);
		for (int c = 0; c < 5; c++)
			ListView_SetItemText(g_peers, (int)i, c, (wchar_t *)col[c].c_str());
	}
	SendMessageW(g_peers, WM_SETREDRAW, TRUE, 0);
	InvalidateRect(g_peers, nullptr, TRUE);
	if (relayout) {
		RECT r;
		GetClientRect(g_wnd, &r);
		SendMessageW(g_wnd, WM_SIZE, 0, MAKELPARAM(r.right, r.bottom));
	}
}

// ---------------------------------------------------------------------
// Polling the service

void append_log(const std::string &text)
{
	std::wstring w;
	for (wchar_t c : widen(text)) {
		if (c == L'\n')
			w += L'\r';
		w += c;
	}
	int len = GetWindowTextLengthW(g_log);
	if ((size_t)len + w.size() > LOG_MAX_CHARS) {
		// drop the older half
		SendMessageW(g_log, EM_SETSEL, 0, len / 2);
		SendMessageW(g_log, EM_REPLACESEL, FALSE, (LPARAM)L"");
		len = GetWindowTextLengthW(g_log);
	}
	SendMessageW(g_log, EM_SETSEL, len, len);
	SendMessageW(g_log, EM_REPLACESEL, FALSE, (LPARAM)w.c_str());
}

void update_controls()
{
	bool up = g_state_s != "?";
	bool idle = g_state_s == "disconnected";
	bool sel = !selected().empty();
	EnableWindow(g_add, up);
	EnableWindow(g_remove, up && sel && !(g_active == selected() && !idle));
	EnableWindow(g_connect, up && idle && sel);
	EnableWindow(g_disconnect, up && !idle && g_state_s != "disconnecting");
}

void poll()
{
	Msg st = util::call(Msg().set("cmd", "status"), 1000);
	std::string old_state = g_state_s, old_active = g_active;
	size_t old_n = g_peer_lines.size();
	int old_up = g_peers_up;
	std::wstring label;
	if (!st.ok()) {
		g_state_s = "?";
		g_active.clear();
		label = widen(st.get("error"));
	} else {
		g_state_s = st.get("state");
		g_active = st.get("active");
		label = L"State: " + widen(g_state_s);
		if (!g_active.empty())
			label += L" — " + widen(g_active);

		std::vector<std::string> profiles = st.all("profile");
		if (profiles != g_profiles) {
			std::string keep = selected();
			g_profiles = profiles;
			SendMessageW(g_list, LB_RESETCONTENT, 0, 0);
			for (size_t i = 0; i < g_profiles.size(); i++) {
				SendMessageW(g_list, LB_ADDSTRING, 0,
					     (LPARAM)widen(g_profiles[i]).c_str());
				if (g_profiles[i] == keep)
					SendMessageW(g_list, LB_SETCURSEL, i, 0);
			}
			if (SendMessageW(g_list, LB_GETCURSEL, 0, 0) < 0 && !g_profiles.empty())
				SendMessageW(g_list, LB_SETCURSEL, 0, 0);
		}

	}
	SetWindowTextW(g_state, label.c_str());
	peers_show(st.ok() ? st.all("peer") : std::vector<std::string>{},
		   st.ok() && !st.get("auth").empty() ? st.get("auth-peer") : "");
	update_controls();
	if (g_state_s != old_state || g_active != old_active || g_peer_lines.size() != old_n ||
	    g_peers_up != old_up)
		tray_update(false);
	if (st.ok())
		auth_check(st);
}

// The log thread: asks the service for new lines, which it holds until
// there are some, and hands them to the window.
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
			// a new connection (or service): start the pane over
			bool first = epoch.empty() && next == 0;
			epoch = r.get("epoch");
			if (!first) {
				next = 0;
				PostMessageW(g_wnd, WM_LOG, 0, 0);
				continue;
			}
		}
		next = strtoull(r.get("next").c_str(), nullptr, 10);
		if (!r.body.empty())
			PostMessageW(g_wnd, WM_LOG, 0, (LPARAM) new std::string(std::move(r.body)));
	}
}

// ---------------------------------------------------------------------
// Actions

void do_request(const Msg &req)
{
	Msg r = util::call(req, 5000);
	if (!r.ok())
		error_box(r.get("error"));
	else if (!r.get("warning").empty())
		MessageBoxW(g_wnd, widen(r.get("warning")).c_str(), L"uvpn",
			    MB_OK | MB_ICONINFORMATION);
	poll();
}

void do_add()
{
	wchar_t file[MAX_PATH] = L"";
	OPENFILENAMEW ofn = {sizeof(ofn)};
	ofn.hwndOwner = g_wnd;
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

void do_remove()
{
	std::string name = selected();
	if (name.empty())
		return;
	std::wstring q = L"Remove the profile “" + widen(name) + L"”?";
	if (MessageBoxW(g_wnd, q.c_str(), L"uvpn", MB_YESNO | MB_ICONQUESTION) == IDYES)
		do_request(Msg().set("cmd", "remove").set("name", name));
}

void do_connect()
{
	std::string name = selected();
	if (!name.empty())
		do_request(Msg().set("cmd", "connect").set("name", name));
}

// ---------------------------------------------------------------------
// Window

void layout(int w, int h)
{
	int m = px(8), bw = px(96), bh = px(26), lw = px(190);
	MoveWindow(g_list, m, m, lw, h - 3 * m - bh, TRUE);
	MoveWindow(g_add, m, h - m - bh, (lw - m) / 2, bh, TRUE);
	MoveWindow(g_remove, m + (lw + m) / 2, h - m - bh, (lw - m) / 2, bh, TRUE);
	int x = 2 * m + lw;
	MoveWindow(g_disconnect, w - m - bw, m, bw, bh, TRUE);
	MoveWindow(g_connect, w - 2 * m - 2 * bw, m, bw, bh, TRUE);
	MoveWindow(g_state, x, m + px(5), w - x - 3 * m - 2 * bw, bh - px(5), TRUE);
	int y = 2 * m + bh;
	// the peers, when uvpn reports them: up to 6 rows, then it scrolls
	ShowWindow(g_peers, g_peer_lines.empty() ? SW_HIDE : SW_SHOW);
	if (!g_peer_lines.empty()) {
		int rows = (int)std::min(g_peer_lines.size(), (size_t)6);
		int ph = px(24) + rows * px(20) + px(4);
		MoveWindow(g_peers, x, y, w - x - m, ph, TRUE);
		y += ph + m;
	}
	MoveWindow(g_log, x, y, w - x - m, h - y - m, TRUE);
}

HWND child(const wchar_t *cls, const wchar_t *text, DWORD style, int id, DWORD ex = 0)
{
	HWND h = CreateWindowExW(ex, cls, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, g_wnd,
				 (HMENU)(INT_PTR)id, g_inst, nullptr);
	SendMessageW(h, WM_SETFONT, (WPARAM)g_font, TRUE);
	return h;
}

void create_controls()
{
	NONCLIENTMETRICSW ncm = {sizeof(ncm)};
	SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0);
	g_font = CreateFontIndirectW(&ncm.lfMessageFont);
	g_mono = CreateFontW(-MulDiv(9, g_dpi, 72), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
			     DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
			     CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");

	g_list = child(L"LISTBOX", L"",
		       WS_TABSTOP | WS_VSCROLL | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT, ID_LIST,
		       WS_EX_CLIENTEDGE);
	g_add = child(L"BUTTON", L"&Add…", WS_TABSTOP | BS_PUSHBUTTON, ID_ADD);
	g_remove = child(L"BUTTON", L"&Remove", WS_TABSTOP | BS_PUSHBUTTON, ID_REMOVE);
	g_state = child(L"STATIC", L"", SS_LEFTNOWORDWRAP | SS_ENDELLIPSIS, ID_STATE);
	g_connect = child(L"BUTTON", L"&Connect", WS_TABSTOP | BS_DEFPUSHBUTTON, ID_CONNECT);
	g_disconnect = child(L"BUTTON", L"&Disconnect", WS_TABSTOP | BS_PUSHBUTTON, ID_DISCONNECT);
	g_log = child(L"EDIT", L"",
		      WS_TABSTOP | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_READONLY |
			      ES_AUTOVSCROLL | ES_AUTOHSCROLL,
		      ID_LOG, WS_EX_CLIENTEDGE);
	SendMessageW(g_log, WM_SETFONT, (WPARAM)g_mono, TRUE);

	g_peers = child(WC_LISTVIEWW, L"",
			WS_TABSTOP | LVS_REPORT | LVS_NOSORTHEADER | LVS_SINGLESEL, ID_PEERS,
			WS_EX_CLIENTEDGE);
	ListView_SetExtendedListViewStyle(g_peers, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
	int sz = GetSystemMetrics(SM_CXSMICON);
	HIMAGELIST il = ImageList_Create(sz, sz, ILC_COLOR32 | ILC_MASK, 3, 0);
	for (HICON i : g_icons)
		ImageList_AddIcon(il, i);
	ListView_SetImageList(g_peers, il, LVSIL_SMALL);
	const struct {
		const wchar_t *name;
		int width;
	} cols[] = {{L"Peer", 130}, {L"State", 150}, {L"Remote", 200}, {L"VPN address", 170},
		    {L"Traffic", 150}};
	for (int c = 0; c < 5; c++) {
		LVCOLUMNW col = {LVCF_TEXT | LVCF_WIDTH};
		col.pszText = (wchar_t *)cols[c].name;
		col.cx = px(cols[c].width);
		ListView_InsertColumn(g_peers, c, &col);
	}
	ShowWindow(g_peers, SW_HIDE);
	SendMessageW(g_log, EM_SETLIMITTEXT, LOG_MAX_CHARS * 2, 0);
}

LRESULT CALLBACK wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
	if (msg == g_taskbar_created && g_taskbar_created) {
		tray_update(true); // Explorer restarted
		return 0;
	}
	switch (msg) {
	case WM_CREATE:
		g_wnd = h;
		create_controls();
		g_nid.cbSize = sizeof(g_nid);
		g_nid.hWnd = h;
		g_nid.uID = 1;
		g_nid.uCallbackMessage = WM_TRAY;
		g_state_s = "disconnected";
		tray_update(true);
		poll();
		SetTimer(h, TIMER_POLL, 1000, nullptr);
		std::thread(log_thread).detach();
		return 0;
	case WM_SIZE:
		layout(LOWORD(lp), HIWORD(lp));
		return 0;
	case WM_GETMINMAXINFO:
		((MINMAXINFO *)lp)->ptMinTrackSize = {px(520), px(260)};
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
	case WM_TIMER:
		poll();
		return 0;
	case WM_COMMAND:
		switch (LOWORD(wp)) {
		case ID_LIST:
			if (HIWORD(wp) == LBN_SELCHANGE)
				update_controls();
			else if (HIWORD(wp) == LBN_DBLCLK && g_state_s == "disconnected")
				do_connect();
			break;
		case ID_ADD:
			do_add();
			break;
		case ID_REMOVE:
			do_remove();
			break;
		case ID_CONNECT:
			do_connect();
			break;
		case ID_DISCONNECT:
		case ID_TRAY_DISCONNECT:
			do_request(Msg().set("cmd", "disconnect"));
			break;
		case ID_TRAY_OPEN:
			show_window();
			break;
		case ID_TRAY_EXIT:
			DestroyWindow(h);
			break;
		}
		return 0;
	case WM_TRAY:
		if (LOWORD(lp) == WM_LBUTTONUP || LOWORD(lp) == WM_LBUTTONDBLCLK)
			show_window();
		else if (LOWORD(lp) == WM_RBUTTONUP || LOWORD(lp) == WM_CONTEXTMENU)
			tray_menu();
		return 0;
	case WM_CLOSE:
		ShowWindow(h, SW_HIDE); // closing keeps the tray icon
		return 0;
	case WM_DESTROY:
		Shell_NotifyIconW(NIM_DELETE, &g_nid);
		PostQuitMessage(0);
		return 0;
	}
	return DefWindowProcW(h, msg, wp, lp);
}

} // namespace

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, LPWSTR cmdline, int show)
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

	INITCOMMONCONTROLSEX icc = {sizeof(icc), ICC_STANDARD_CLASSES | ICC_LISTVIEW_CLASSES};
	InitCommonControlsEx(&icc);
	HDC dc = GetDC(nullptr);
	g_dpi = GetDeviceCaps(dc, LOGPIXELSY);
	ReleaseDC(nullptr, dc);

	int sz = GetSystemMetrics(SM_CXSMICON);
	for (int i = 0; i < 3; i++)
		g_icons[i] = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(IDI_DISCONNECTED + i),
					       IMAGE_ICON, sz, sz, 0);
	g_taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");

	WNDCLASSEXW wc = {sizeof(wc)};
	wc.lpfnWndProc = wndproc;
	wc.hInstance = inst;
	wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(IDI_CONNECTED));
	wc.hIconSm = g_icons[2];
	wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
	wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
	wc.lpszClassName = CLASS;
	RegisterClassExW(&wc);

	HWND w = CreateWindowExW(0, CLASS, L"uvpn", WS_OVERLAPPEDWINDOW, CW_USEDEFAULT,
				 CW_USEDEFAULT, px(760), px(460), nullptr, nullptr, inst, nullptr);
	if (!w)
		return 1;
	if (!tray)
		ShowWindow(w, show);

	MSG m;
	while (GetMessageW(&m, nullptr, 0, 0)) {
		if (IsDialogMessageW(w, &m))
			continue;
		TranslateMessage(&m);
		DispatchMessageW(&m);
	}
	return 0;
}
