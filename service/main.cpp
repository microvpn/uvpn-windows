// uvpn-service: the Windows service that runs uvpn.
//
//   uvpn-service                  run as the service (started by the SCM)
//   uvpn-service --console        run in the foreground (debugging)
//   uvpn-service --install        driver, adapter, service (admin)
//   uvpn-service --uninstall      undo --install (admin)
//   uvpn-service --ctl CMD ...    talk to the running service:
//       status | connect NAME | disconnect | log | add FILE [NAME] | remove NAME
//
// It keeps profiles (uvpn configs) in %ProgramData%\uvpn\config, serves the
// pipe protocol in common/proto.h, and runs one uvpn.exe at a time on the
// adapter --install created.  uvpn runs without privileges and asks the
// service, over a channel of its own, for what needs them (helper.cpp, and
// docs/PRIVSEP.md in uvpn).

#include <winsock2.h>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <deque>
#include <fstream>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "proto.h"
#include "helper.h"
#include "netcfg.h"
#include "setup.h"
#include "util.h"

using proto::Msg;
using util::narrow;
using util::widen;

namespace {

constexpr size_t MAX_PROFILE = 256 * 1024;
constexpr size_t LOG_LINES = 5000;
constexpr size_t LOG_REPLY = 256 * 1024;
constexpr DWORD STOP_WAIT_MS = 15000;
constexpr DWORD LOG_WAIT_MAX_MS = 10000;
constexpr DWORD CHAN_MAX = 64 * 1024; // a message on uvpn's channel
constexpr size_t MAX_PEERS = 64; // shown in the status
constexpr DWORD CHAN_SEND_MS = 2000;

// Owner-only objects: SYSTEM and administrators.
constexpr wchar_t SDDL_ADMIN[] = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
// The pipe: also interactive users, who may read and write but not create
// instances.
constexpr wchar_t SDDL_PIPE[] = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;IU)";

HANDLE g_quit; // manual-reset: the service is stopping
std::atomic<bool> g_stopping{false}; // same, for waiting log requests

struct Sd {
	PSECURITY_DESCRIPTOR sd = nullptr;
	SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, FALSE};
	explicit Sd(const wchar_t *sddl)
	{
		if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd,
									 nullptr))
			sa.lpSecurityDescriptor = sd;
	}
	~Sd() { LocalFree(sd); }
};

// ---------------------------------------------------------------------
// Paths and profiles

std::wstring data_dir()
{
	PWSTR p = nullptr;
	std::wstring d = L"C:\\ProgramData";
	if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &p)))
		d = p;
	CoTaskMemFree(p);
	return d + L"\\uvpn";
}

std::wstring config_dir() { return data_dir() + L"\\config"; }
std::wstring log_path() { return data_dir() + L"\\uvpn.log"; }

// A line for the Application event log (the session log lives in the
// directories this is about)
void event_log(WORD type, const std::wstring &msg)
{
	HANDLE src = RegisterEventSourceW(nullptr, L"uvpn");
	if (!src)
		return;
	const wchar_t *s = msg.c_str();
	ReportEventW(src, type, 0, 0, nullptr, 1, 0, &s, nullptr);
	DeregisterEventSource(src);
}

// Is @d a directory of ours: a real one (no junction or link) owned by
// SYSTEM or the administrators?
bool trusted_dir(const std::wstring &d)
{
	DWORD a = GetFileAttributesW(d.c_str());
	if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY) ||
	    (a & FILE_ATTRIBUTE_REPARSE_POINT))
		return false;
	PSID owner = nullptr;
	PSECURITY_DESCRIPTOR sd = nullptr;
	if (GetNamedSecurityInfoW(d.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner,
				  nullptr, nullptr, nullptr, &sd) != ERROR_SUCCESS)
		return false;
	bool ok = IsWellKnownSid(owner, WinLocalSystemSid) ||
		  IsWellKnownSid(owner, WinBuiltinAdministratorsSid);
	LocalFree(sd);
	return ok;
}

// Our directories, SYSTEM's and readable by SYSTEM and administrators only.
// One that is there but not ours (a user may create it in ProgramData
// before uvpn is installed, keeping it as its owner, or make it a link)
// is moved aside, not taken over: what they put in it, such as links
// where we write profiles or the log, would stay.  False if they cannot
// be made ours.
bool make_dirs()
{
	Sd sd(L"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
	for (const std::wstring &d : {data_dir(), config_dir()}) {
		if (GetFileAttributesW(d.c_str()) != INVALID_FILE_ATTRIBUTES && !trusted_dir(d)) {
			GUID g;
			wchar_t gs[64];
			CoCreateGuid(&g);
			StringFromGUID2(g, gs, ARRAYSIZE(gs));
			std::wstring aside = d + L".untrusted-" + gs;
			// a junction or link moves as itself, not its target
			if (!MoveFileExW(d.c_str(), aside.c_str(), 0)) {
				event_log(EVENTLOG_ERROR_TYPE,
					  L"uvpn-service: " + d +
						  L" is not the service's and cannot be moved aside: " +
						  util::widen(util::win_error(GetLastError())));
				return false;
			}
			event_log(EVENTLOG_WARNING_TYPE, L"uvpn-service: " + d +
								 L" was not the service's: moved to " +
								 aside);
		}
		CreateDirectoryW(d.c_str(), &sd.sa);
		SetFileSecurityW(d.c_str(),
				 OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION |
					 PROTECTED_DACL_SECURITY_INFORMATION,
				 sd.sd);
		if (!trusted_dir(d)) {
			event_log(EVENTLOG_ERROR_TYPE, L"uvpn-service: cannot make " + d +
							       L" the service's");
			return false;
		}
	}
	return true;
}

// ---------------------------------------------------------------------
// Who is asking
//
// Any interactive user may connect a profile.  Adding and removing
// profiles is for managers: administrators and Network Configuration
// Operators (S-1-5-32-556, the same SID on every Windows), counted with
// the user's full token, so that the GUI need not run elevated.  A
// session belongs to the user who connected it: only they and managers
// see its log and sign-in, answer its challenge or disconnect it.

struct Caller {
	std::string sid; // empty: unknown, owns nothing
	bool manager = false;

	static Caller service() { return {"S-1-5-18", true}; }
};

// Is @tok (an impersonation token) in any of the groups that manage
// profiles?
bool is_manager(HANDLE tok)
{
	for (WELL_KNOWN_SID_TYPE t :
	     {WinLocalSystemSid, WinBuiltinAdministratorsSid, WinBuiltinNetworkConfigurationOperatorsSid}) {
		BYTE sid[SECURITY_MAX_SID_SIZE];
		DWORD n = sizeof(sid);
		BOOL member = FALSE;
		if (CreateWellKnownSid(t, nullptr, sid, &n) && CheckTokenMembership(tok, sid, &member) &&
		    member)
			return true;
	}
	return false;
}

// The client of @pipe, from its token.  Under UAC an administrator's
// (or an operator's) GUI runs with those groups for deny only; they are
// then looked for in the linked, full token.
Caller identify(HANDLE pipe)
{
	Caller c;
	if (!ImpersonateNamedPipeClient(pipe))
		return c;
	HANDLE tok = nullptr;
	BOOL ok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tok);
	if (!RevertToSelf())
		TerminateProcess(GetCurrentProcess(), 1); // never go on as the client
	if (!ok)
		return c;

	BYTE buf[SECURITY_MAX_SID_SIZE + sizeof(TOKEN_USER)];
	DWORD n;
	char *s = nullptr;
	if (GetTokenInformation(tok, TokenUser, buf, sizeof(buf), &n) &&
	    ConvertSidToStringSidA(((TOKEN_USER *)buf)->User.Sid, &s)) {
		c.sid = s;
		LocalFree(s);
	}
	c.manager = is_manager(tok);
	TOKEN_LINKED_TOKEN linked = {};
	if (!c.manager &&
	    GetTokenInformation(tok, TokenLinkedToken, &linked, sizeof(linked), &n)) {
		HANDLE dup = nullptr;
		if (DuplicateToken(linked.LinkedToken, SecurityIdentification, &dup)) {
			c.manager = is_manager(dup);
			CloseHandle(dup);
		}
		CloseHandle(linked.LinkedToken);
	}
	CloseHandle(tok);
	if (c.sid.empty())
		c.manager = false;
	return c;
}

const char NOT_OWNER[] = "this connection belongs to another user";
const char NOT_MANAGER[] =
	"this needs an administrator or a member of Network Configuration Operators";

bool valid_name(const std::string &n)
{
	if (n.empty() || n.size() > 64 || n.front() == '.' || n.front() == ' ' ||
	    n.back() == '.' || n.back() == ' ')
		return false;
	for (char c : n)
		if (!isalnum((unsigned char)c) && c != '-' && c != '_' && c != '.' && c != ' ')
			return false;
	return true;
}

std::wstring profile_path(const std::string &name)
{
	return config_dir() + L"\\" + widen(name) + L".conf";
}

std::vector<std::string> list_profiles()
{
	std::vector<std::string> v;
	WIN32_FIND_DATAW fd;
	HANDLE h = FindFirstFileW((config_dir() + L"\\*.conf").c_str(), &fd);
	if (h == INVALID_HANDLE_VALUE)
		return v;
	do {
		std::wstring f = fd.cFileName;
		std::string n = narrow(f.substr(0, f.size() - 5));
		if (valid_name(n))
			v.push_back(n);
	} while (FindNextFileW(h, &fd));
	FindClose(h);
	std::sort(v.begin(), v.end());
	return v;
}

std::string lower(std::string s)
{
	for (auto &c : s)
		c = (char)tolower((unsigned char)c);
	return s;
}

// A profile, which any interactive user may add, must not make uvpn read
// files (it gets only the profile, as an open handle): key material comes
// inline, and the options the service sets itself are refused.  Returns an error, or "".
std::string check_profile(const std::string &text)
{
	if (text.size() > MAX_PROFILE)
		return "the profile is too large";
	if (text.find('\0') != std::string::npos)
		return "the profile is not a text file";
	// uvpn drops every '\r' before it parses (config_read_fp()); read
	// what it reads
	std::string plain = text;
	plain.erase(std::remove(plain.begin(), plain.end(), '\r'), plain.end());
	std::istringstream in(plain);
	std::string line, inline_tag;
	int n = 0;
	while (std::getline(in, line)) {
		n++;
		std::string where = " (line " + std::to_string(n) + ")";

		// An inline block ends only at a line that is "</tag>" and
		// blanks, as uvpn reads it; more on that line is an error there
		// too.  Ending a block where uvpn would not is safe (its options
		// are then only data to uvpn), the other way round is not.
		if (!inline_tag.empty()) {
			std::string closing = "</" + inline_tag + ">";
			if (line.compare(0, closing.size(), closing) == 0) {
				if (line.find_first_not_of(" \t\r", closing.size()) != std::string::npos)
					return "text after " + closing + where;
				inline_tag.clear();
			}
			continue;
		}

		size_t b = line.find_first_not_of(" \t\r");
		if (b == std::string::npos)
			continue;
		size_t e = line.find_last_not_of(" \t\r");
		line = line.substr(b, e - b + 1);
		if (line[0] == '#' || line[0] == ';')
			continue;
		if (line[0] == '<') {
			std::string tag = lower(line);
			// <connection> and <peer> hold options, checked like the
			// rest; any other block is inline data
			if (tag == "<connection>" || tag == "</connection>" || tag == "<peer>" ||
			    tag == "</peer>")
				continue;
			if (tag.size() > 2 && tag.back() == '>' && tag[1] != '/')
				inline_tag = line.substr(1, line.size() - 2); // as written
			continue;
		}

		std::istringstream ws(line);
		std::string opt, arg;
		ws >> opt >> arg;
		if (opt.rfind("--", 0) == 0)
			opt = opt.substr(2);
		opt = lower(opt);
		if (opt == "config" || opt == "service" || opt == "tun-fd" || opt == "helper" ||
		    opt == "config-handle" || opt == "dco-handle")
			return "option '" + opt + "' is not allowed in a profile" + where;
		// uvpn runs on the service's adapter whatever the profile says,
		// which suits the usual "dev tun"; a tap device it cannot be
		if ((opt == "dev" || opt == "dev-type") && lower(arg).rfind("tun", 0) != 0)
			return "'" + opt + " " + arg + "' is not supported: uvpn is tun only" + where;
		if (opt == "ca" || opt == "cert" || opt == "key" || opt == "tls-crypt" ||
		    opt == "tls-crypt-v2")
			return "'" + opt + "' must be inline, as <" + opt + ">...</" + opt +
			       ">" + where;
		if (opt == "auth-user-pass" && !arg.empty())
			return "'auth-user-pass FILE' is not supported: put the username "
			       "and password inline in an <auth-user-pass> block" +
			       where;
	}
	return {};
}

// ---------------------------------------------------------------------
// Starting uvpn

// uvpn runs without privileges, over the helper channel (docs/PRIVSEP.md in
// uvpn).  For testing the service alone, HKLM\SOFTWARE\uvpn HelperTest=1
// starts "uvpn-service --fake-uvpn" in uvpn's place.
DWORD reg_dword(const wchar_t *name)
{
	DWORD v = 0, len = sizeof(v);
	RegGetValueW(HKEY_LOCAL_MACHINE, setup::REG_KEY, name, RRF_RT_REG_DWORD, nullptr, &v,
		     &len);
	return v;
}

// The desktop uvpn runs on.  Every process connects to a
// window station and desktop when user32 starts, and the service's own
// allow SYSTEM only, which uvpn's token no longer counts as: it would fail
// to start (STATUS_DLL_INIT_FAILED).  So uvpn gets a window station and
// desktop of its own, made once, which its token may use (at low
// integrity).  Empty if they cannot be made.
std::wstring uvpn_desktop()
{
	static std::mutex mu;
	static std::wstring desktop;
	std::lock_guard<std::mutex> l(mu);
	if (!desktop.empty())
		return desktop;
	Sd sd(L"D:P(A;;GA;;;SY)(A;;GA;;;WD)S:(ML;;NW;;;LW)");
	HWINSTA ws = CreateWindowStationW(L"uvpn", 0, WINSTA_ALL_ACCESS, &sd.sa);
	if (!ws)
		return {};
	HWINSTA prev = GetProcessWindowStation();
	// a desktop is made in the process's window station
	if (!SetProcessWindowStation(ws)) {
		CloseWindowStation(ws);
		return {};
	}
	HDESK d = CreateDesktopW(L"uvpn", nullptr, nullptr, 0, GENERIC_ALL, &sd.sa);
	SetProcessWindowStation(prev);
	if (!d) {
		CloseWindowStation(ws);
		return {};
	}
	// both stay open for the life of the service
	desktop = L"uvpn\\uvpn";
	return desktop;
}

// The token uvpn runs with: the service's, with every privilege removed,
// SYSTEM and Administrators only for deny, at low integrity.  uvpn can then
// use the handles it inherits and open sockets, and little else.
HANDLE restricted_token(std::string *err)
{
	HANDLE self = nullptr, tok = nullptr;
	if (!OpenProcessToken(GetCurrentProcess(),
			      TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY |
				      TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
			      &self)) {
		*err = "OpenProcessToken: " + util::win_error(GetLastError());
		return nullptr;
	}
	BYTE sys[SECURITY_MAX_SID_SIZE], adm[SECURITY_MAX_SID_SIZE], low[SECURITY_MAX_SID_SIZE];
	DWORD n1 = sizeof(sys), n2 = sizeof(adm), n3 = sizeof(low);
	CreateWellKnownSid(WinLocalSystemSid, nullptr, sys, &n1);
	CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adm, &n2);
	CreateWellKnownSid(WinLowLabelSid, nullptr, low, &n3);
	SID_AND_ATTRIBUTES deny[2] = {{sys, 0}, {adm, 0}};
	BOOL ok = CreateRestrictedToken(self, DISABLE_MAX_PRIVILEGE, 2, deny, 0, nullptr, 0,
					nullptr, &tok);
	DWORD e = GetLastError();
	CloseHandle(self);
	if (!ok) {
		*err = "CreateRestrictedToken: " + util::win_error(e);
		return nullptr;
	}
	TOKEN_MANDATORY_LABEL tml = {{low, SE_GROUP_INTEGRITY}};
	if (!SetTokenInformation(tok, TokenIntegrityLevel, &tml,
				 sizeof(tml) + GetLengthSid(low))) {
		*err = "setting the integrity level: " + util::win_error(GetLastError());
		CloseHandle(tok);
		return nullptr;
	}
	return tok;
}

// The channel: a message-mode pipe under a fresh name, one instance, open
// to SYSTEM only.  We connect its client end ourselves, for uvpn to
// inherit, so nobody else can.
bool make_channel(HANDLE *server, HANDLE *client, std::string *err)
{
	GUID g;
	wchar_t gs[64];
	CoCreateGuid(&g);
	StringFromGUID2(g, gs, ARRAYSIZE(gs));
	std::wstring name = L"\\\\.\\pipe\\uvpn-helper-" + std::wstring(gs);
	Sd sd(L"D:P(A;;GA;;;SY)");
	*server = CreateNamedPipeW(name.c_str(),
				   PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
					   FILE_FLAG_FIRST_PIPE_INSTANCE,
				   PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT |
					   PIPE_REJECT_REMOTE_CLIENTS,
				   1, CHAN_MAX, CHAN_MAX, 0, &sd.sa);
	if (*server == INVALID_HANDLE_VALUE) {
		*err = "creating the channel: " + util::win_error(GetLastError());
		return false;
	}
	SECURITY_ATTRIBUTES inh{sizeof(inh), nullptr, TRUE};
	// overlapped, as uvpn uses it
	*client = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, &inh, OPEN_EXISTING,
			      FILE_FLAG_OVERLAPPED, nullptr);
	DWORD mode = PIPE_READMODE_MESSAGE;
	if (*client == INVALID_HANDLE_VALUE ||
	    !SetNamedPipeHandleState(*client, &mode, nullptr, nullptr)) {
		*err = "opening the channel: " + util::win_error(GetLastError());
		if (*client != INVALID_HANDLE_VALUE)
			CloseHandle(*client);
		CloseHandle(*server);
		return false;
	}
	return true;
}

// An overlapped operation on the channel, waiting at most @ms for it.
BOOL chan_io(HANDLE pipe, bool write, void *buf, DWORD len, DWORD *n, DWORD ms = INFINITE)
{
	OVERLAPPED ov = {};
	ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	BOOL ok = write ? WriteFile(pipe, buf, len, nullptr, &ov)
			: ReadFile(pipe, buf, len, nullptr, &ov);
	if (ok || GetLastError() == ERROR_IO_PENDING) {
		bool late = WaitForSingleObject(ov.hEvent, ms) == WAIT_TIMEOUT;
		if (late)
			CancelIoEx(pipe, &ov);
		ok = GetOverlappedResult(pipe, &ov, n, TRUE);
		if (late && !ok)
			SetLastError(ERROR_TIMEOUT);
	}
	DWORD e = GetLastError();
	CloseHandle(ov.hEvent);
	SetLastError(e);
	return ok;
}

std::wstring handle_arg(HANDLE h)
{
	return std::to_wstring((unsigned long long)(uintptr_t)h);
}

// ---------------------------------------------------------------------
// The connection: at most one uvpn.exe

class Conn {
public:
	Msg status(const Caller &c)
	{
		std::lock_guard<std::mutex> l(mu_);
		Msg m = proto::ok();
		m.set("state", state_).set("active", active_);
		if (may_locked(c) && auth_pending_locked()) {
			m.set("auth", std::to_string(auth_seq_)).set("auth-name", auth_name_);
			if (!auth_peer_.empty())
				m.set("auth-peer", auth_peer_);
			if (!auth_url_.empty())
				m.set("auth-url", auth_url_);
			else
				m.set("auth-challenge", auth_challenge_)
					.set("auth-echo", auth_echo_ ? "1" : "0");
		}
		for (auto &p : list_profiles())
			m.set("profile", p);
		uint64_t now = GetTickCount64();
		for (auto &p : peers_) {
			std::string v = p.name + " kind=" + p.kind + " state=" + p.state;
			for (auto &kv : {std::make_pair("remote", &p.remote),
					 std::make_pair("proto", &p.proto), std::make_pair("addr", &p.addr),
					 std::make_pair("vpn4", &p.vpn4), std::make_pair("vpn6", &p.vpn6)})
				if (!kv.second->empty())
					v += std::string(" ") + kv.first + "=" + *kv.second;
			if (p.state == "down" && p.retry_at)
				v += " retry=" +
				     std::to_string(p.retry_at > now ? (p.retry_at - now + 999) / 1000 : 0);
			if (p.state == "up")
				v += " rx=" + p.rx + " tx=" + p.tx;
			m.set("peer", v);
		}
		return m;
	}

	// Lines from @since on; with @wait_ms, wait that long for one to come.
	// Someone else's session's lines are left out: the reply then has no
	// body, and next skips them.
	Msg log(uint64_t since, DWORD wait_ms, const Caller &c)
	{
		std::unique_lock<std::mutex> l(mu_);
		uint64_t epoch = epoch_;
		cv_.wait_for(l, std::chrono::milliseconds(std::min<DWORD>(wait_ms, LOG_WAIT_MAX_MS)),
			     [&] {
				     return epoch_ != epoch || g_stopping ||
					    (!log_.empty() && log_.back().first >= since);
			     });
		Msg m = proto::ok();
		uint64_t next = since;
		if (!may_locked(c))
			since = next = next_seq_;
		for (auto &e : log_) {
			if (e.first < since)
				continue;
			if (m.body.size() + e.second.size() > LOG_REPLY)
				break;
			m.body += e.second;
			m.body += '\n';
			next = e.first + 1;
		}
		if (next < first_seq())
			next = first_seq();
		m.set("next", std::to_string(next)).set("epoch", std::to_string(epoch_));
		return m;
	}

	Msg connect(const std::string &name, const Caller &c)
	{
		if (c.sid.empty())
			return proto::error("cannot tell who is asking");
		std::lock_guard<std::mutex> l(mu_);
		if (state_ != "disconnected")
			return proto::error("already connected to '" + active_ +
					    "': disconnect first");
		if (!valid_name(name) ||
		    GetFileAttributesW(profile_path(name).c_str()) == INVALID_FILE_ATTRIBUTES)
			return proto::error("no profile '" + name + "'");
		std::wstring guid = setup::adapter_guid();
		if (guid.empty())
			return proto::error("the uvpn adapter is missing: reinstall uvpn");

		Start st;
		std::string err = prepare(name, &st);
		if (!err.empty())
			return proto::error(err);

		// clear the adapter (another VPN client may have used it) before
		// uvpn configures it
		net_.begin(guid);

		// uvpn's stdout and stderr go to one pipe we read
		SECURITY_ATTRIBUTES inh{sizeof(inh), nullptr, TRUE};
		HANDLE rd, wr;
		if (!CreatePipe(&rd, &wr, &inh, 0)) {
			DWORD e = GetLastError();
			st.close();
			net_.end();
			return proto::error("CreatePipe: " + util::win_error(e));
		}
		SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
		HANDLE nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
					 &inh, OPEN_EXISTING, 0, nullptr);

		STARTUPINFOEXW si = {};
		si.StartupInfo.cb = sizeof(si);
		si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
		si.StartupInfo.hStdInput = nul;
		si.StartupInfo.hStdOutput = wr;
		si.StartupInfo.hStdError = wr;
		si.StartupInfo.lpDesktop = st.desktop.data();
		// inherit only these
		std::vector<HANDLE> inherit = {nul, wr};
		inherit.insert(inherit.end(), st.inherit.begin(), st.inherit.end());
		// without the list, uvpn would inherit every inheritable handle
		// we have: no list, no uvpn
		SIZE_T attr_size = 0;
		InitializeProcThreadAttributeList(nullptr, 1, 0, &attr_size);
		std::vector<BYTE> attr(attr_size);
		si.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)attr.data();
		BOOL ok = InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attr_size);
		bool have_list = ok;
		ok = ok && UpdateProcThreadAttribute(si.lpAttributeList, 0,
						     PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit.data(),
						     inherit.size() * sizeof(HANDLE), nullptr, nullptr);

		PROCESS_INFORMATION pi;
		std::wstring cmdline = st.cmd; // CreateProcessW may write to it
		DWORD flags = CREATE_NO_WINDOW | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT;
		ok = ok && CreateProcessAsUserW(st.token, nullptr, cmdline.data(), nullptr, nullptr,
						TRUE, flags, nullptr, util::exe_dir().c_str(),
						&si.StartupInfo, &pi);
		DWORD e = GetLastError();
		if (have_list)
			DeleteProcThreadAttributeList(si.lpAttributeList);
		CloseHandle(wr);
		CloseHandle(nul);
		st.close_inherited(); // uvpn has its own copies now
		if (!ok) {
			CloseHandle(rd);
			st.close();
			net_.end();
			return proto::error("cannot start uvpn.exe: " + util::win_error(e));
		}

		// A job of its own for this uvpn: one process (it may start no
		// other, which would outlive the session holding the adapter),
		// killed when the session ends, or with the service if that
		// crashes (closing the last handle kills the job).
		HANDLE job = CreateJobObjectW(nullptr, nullptr);
		JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = {};
		li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
						      JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
						      JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
		li.BasicLimitInformation.ActiveProcessLimit = 1;
		if (!job ||
		    !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li,
					     sizeof(li)) ||
		    !AssignProcessToJobObject(job, pi.hProcess)) {
			e = GetLastError();
			TerminateProcess(pi.hProcess, 1);
			CloseHandle(pi.hThread);
			CloseHandle(pi.hProcess);
			if (job)
				CloseHandle(job);
			CloseHandle(rd);
			st.close();
			net_.end();
			return proto::error("cannot confine uvpn.exe: " + util::win_error(e));
		}
		ResumeThread(pi.hThread);
		CloseHandle(pi.hThread);

		log_.clear();
		epoch_++;
		cv_.notify_all();
		state_ = "connecting";
		active_ = name;
		owner_ = c.sid;
		proc_ = pi.hProcess;
		job_ = job;
		chan_ = st.chan;
		connected_.clear();
		peers_.clear();
		peers_full_ = false;
		file_.close();
		file_.open(log_path(), std::ios::out | std::ios::trunc | std::ios::binary);
		append_locked("uvpn-service: connecting " + name);

		std::thread(&Conn::reader, this, rd, epoch_).detach();
		std::thread(&Conn::channel, this, chan_, epoch_).detach();
		std::thread(&Conn::watcher, this, proc_, epoch_).detach();
		return proto::ok();
	}

	// Ask uvpn to stop; the reader thread notices it exit.  It is killed
	// if it does not stop in time.
	Msg disconnect(const Caller &c)
	{
		HANDLE proc = nullptr;
		{
			std::lock_guard<std::mutex> l(mu_);
			if (state_ == "disconnected" || !proc_)
				return proto::ok();
			if (!may_locked(c))
				return proto::error(NOT_OWNER);
			if (state_ != "disconnecting") {
				state_ = "disconnecting";
				append_locked("uvpn-service: disconnecting");
				send_locked("ev=shutdown\nreason=user\n");
				DuplicateHandle(GetCurrentProcess(), proc_, GetCurrentProcess(), &proc,
						0, FALSE, DUPLICATE_SAME_ACCESS);
			}
		}
		if (proc)
			std::thread([proc] {
				if (WaitForSingleObject(proc, STOP_WAIT_MS) == WAIT_TIMEOUT)
					TerminateProcess(proc, 1);
				CloseHandle(proc);
			}).detach();
		return proto::ok();
	}

	// The user's answer to the challenge uvpn passed on
	Msg cr_response(const std::string &text, const Caller &c)
	{
		std::lock_guard<std::mutex> l(mu_);
		if (!may_locked(c))
			return proto::error(NOT_OWNER);
		if (!chan_ || auth_challenge_.empty() || !auth_pending_locked())
			return proto::error("no challenge to answer");
		if (text.size() > 511 || text.find_first_of("\r\n", 0) != std::string::npos ||
		    text.find('\0') != std::string::npos)
			return proto::error("the answer must be one line of at most 511 bytes");
		send_locked("ev=cr-response\ntext=" + text + "\n");
		auth_challenge_.clear();
		append_locked("uvpn-service: answered the challenge for " + auth_name_);
		return proto::ok();
	}

	// Service stop: disconnect and wait for uvpn to be gone.
	void shutdown()
	{
		disconnect(Caller::service());
		for (int i = 0; i < (int)(STOP_WAIT_MS / 100) + 20; i++) {
			{
				std::lock_guard<std::mutex> l(mu_);
				if (state_ == "disconnected")
					return;
			}
			Sleep(100);
		}
	}

	void wake()
	{
		std::lock_guard<std::mutex> l(mu_);
		cv_.notify_all();
	}

	// Service start: undo what a crashed run left.
	void init()
	{
		std::lock_guard<std::mutex> l(mu_);
		net_.wipe_stale(setup::adapter_guid());
	}

	// May @c see and steer the session (the current one, or the last)?
	bool may_locked(const Caller &c) const
	{
		return c.manager || (!c.sid.empty() && c.sid == owner_);
	}

	bool is_active(const std::string &name)
	{
		std::lock_guard<std::mutex> l(mu_);
		return state_ != "disconnected" && !_stricmp(active_.c_str(), name.c_str());
	}

private:
	// What starting uvpn takes, besides its output pipe
	struct Start {
		std::wstring cmd;
		std::wstring desktop; // uvpn's own
		HANDLE token = nullptr;
		std::vector<HANDLE> inherit; // closed once uvpn has them
		HANDLE chan = nullptr; // our end of the channel

		void close_inherited()
		{
			for (HANDLE h : inherit)
				CloseHandle(h);
			inherit.clear();
			if (token)
				CloseHandle(token);
			token = nullptr;
		}
		void close()
		{
			close_inherited();
			if (chan)
				CloseHandle(chan);
			chan = nullptr;
		}
	};

	// uvpn without privileges: it inherits the channel, the profile and the
	// adapter's device, open, and runs with a restricted token on a desktop
	// of its own
	std::string prepare(const std::string &name, Start *st)
	{
		std::string err;
		HANDLE client;
		if (!make_channel(&st->chan, &client, &err))
			return err;
		st->inherit.push_back(client);

		SECURITY_ATTRIBUTES inh{sizeof(inh), nullptr, TRUE};
		HANDLE cfg = CreateFileW(profile_path(name).c_str(), GENERIC_READ, FILE_SHARE_READ,
					 &inh, OPEN_EXISTING, 0, nullptr);
		if (cfg == INVALID_HANDLE_VALUE) {
			DWORD e = GetLastError();
			st->close();
			return "cannot open the profile: " + util::win_error(e);
		}
		st->inherit.push_back(cfg);

		std::wstring dev = setup::adapter_device_path();
		HANDLE dco = dev.empty() ? INVALID_HANDLE_VALUE
					 : CreateFileW(dev.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
						       &inh, OPEN_EXISTING,
						       FILE_ATTRIBUTE_SYSTEM | FILE_FLAG_OVERLAPPED,
						       nullptr);
		if (dco == INVALID_HANDLE_VALUE) {
			DWORD e = dev.empty() ? ERROR_FILE_NOT_FOUND : GetLastError();
			st->close();
			if (e == ERROR_ACCESS_DENIED || e == ERROR_SHARING_VIOLATION)
				return "the uvpn adapter is in use (by another VPN client?)";
			return "cannot open the uvpn adapter: " + util::win_error(e);
		}
		st->inherit.push_back(dco);

		st->token = restricted_token(&err);
		if (!st->token) {
			st->close();
			return err;
		}
		st->desktop = uvpn_desktop();
		if (st->desktop.empty()) {
			DWORD e = GetLastError();
			st->close();
			return "cannot make a desktop for uvpn: " + util::win_error(e);
		}

		std::wstring exe = reg_dword(L"HelperTest")
					   ? L"\"" + util::exe_dir() + L"uvpn-service.exe\" --fake-uvpn"
					   : L"\"" + util::exe_dir() + L"uvpn.exe\"";
		st->cmd = exe + L" --helper " + handle_arg(client) + L" --config-handle " +
			  handle_arg(cfg) + L" --dco-handle " + handle_arg(dco);
		return {};
	}

	uint64_t first_seq() const { return log_.empty() ? next_seq_ : log_.front().first; }

	void append_locked(const std::string &line)
	{
		// uvpn stamps its own lines; stamp ours the same way
		std::string stamped = line;
		if (line.rfind("uvpn-service:", 0) == 0) {
			SYSTEMTIME t;
			GetLocalTime(&t);
			char ts[32];
			snprintf(ts, sizeof(ts), "%04u-%02u-%02u %02u:%02u:%02u.%03u ", t.wYear,
				 t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
			stamped = ts + line;
		}
		log_.emplace_back(next_seq_++, stamped);
		while (log_.size() > LOG_LINES)
			log_.pop_front();
		if (file_.is_open()) {
			file_ << stamped << "\n";
			file_.flush();
		}
		cv_.notify_all();
	}

	// Is a sign-in uvpn passed on still waiting (not answered, not timed
	// out, its server neither up nor gone)?
	bool auth_pending_locked()
	{
		if (auth_url_.empty() && auth_challenge_.empty())
			return false;
		if (GetTickCount64() < auth_until_)
			return true;
		auth_clear_locked();
		return false;
	}

	void auth_clear_locked()
	{
		auth_url_.clear();
		auth_challenge_.clear();
	}

	// uvpn's notices
	void notice_locked(const Msg &m)
	{
		std::string op = m.get("op"), name = m.get("name");
		if (op == "notice-connected") {
			if (name == auth_name_)
				auth_clear_locked();
			connected_.insert(name);
			update_state_locked();
			append_locked("uvpn-service: connected to " + name);
		} else if (op == "notice-disconnected") {
			if (name == auth_name_)
				auth_clear_locked();
			connected_.erase(name);
			update_state_locked();
			append_locked("uvpn-service: disconnected from " + name);
		} else if (op == "notice-peer") {
			peer_locked(m);
		} else if (op == "notice-stats") {
			Peer *p = find_peer_locked(m.get("peer"));
			if (p && !m.get("peer").empty()) {
				p->rx = m.get("rx-bytes").empty() ? "0" : m.get("rx-bytes");
				p->tx = m.get("tx-bytes").empty() ? "0" : m.get("tx-bytes");
			}
		} else if (op == "notice-auth-pending") {
			// for the GUI, which shows each new one (auth_seq_) once
			auth_name_ = name;
			auth_peer_ = m.get("peer");
			auth_url_ = m.get("url");
			auth_challenge_ = auth_url_.empty() ? m.get("challenge") : "";
			auth_echo_ = m.get("echo") == "1";
			unsigned long secs = strtoul(m.get("timeout").c_str(), nullptr, 10);
			auth_until_ = GetTickCount64() + (secs ? secs : 300) * 1000ULL;
			auth_seq_++;
			append_locked("uvpn-service: " + name + " needs authentication" +
				      (auth_url_.empty() ? std::string(": a challenge")
							 : ": " + auth_url_));
		}
	}

	// The state of one peer of the profile, in the profile's order
	struct Peer {
		std::string name, kind, state, remote, proto, addr, vpn4, vpn6;
		std::string rx = "0", tx = "0";
		uint64_t retry_at = 0;
	};

	Peer *find_peer_locked(const std::string &name)
	{
		for (auto &p : peers_)
			if (p.name == name)
				return &p;
		return nullptr;
	}

	void peer_locked(const Msg &m)
	{
		std::string name = m.get("peer"), state = m.get("state");
		Peer *p = find_peer_locked(name);
		if (state == "removed") {
			if (p) {
				peers_.erase(peers_.begin() + (p - peers_.data()));
				append_locked("uvpn-service: peer " + name + " removed");
			}
			update_state_locked();
			return;
		}
		if (!p) {
			// uvpn says how many there are; it does not get to grow the
			// status without bound
			if (peers_.size() >= MAX_PEERS) {
				if (!peers_full_)
					append_locked("uvpn-service: more than " +
						      std::to_string(MAX_PEERS) +
						      " peers, not showing the rest");
				peers_full_ = true;
				return;
			}
			peers_.push_back(Peer{name});
			p = &peers_.back();
		}
		bool changed = p->state != state || p->remote != m.get("remote");
		p->kind = m.get("kind");
		p->state = state;
		p->remote = m.get("remote");
		p->proto = m.get("proto");
		p->addr = m.get("addr");
		p->vpn4 = m.get("vpn4");
		p->vpn6 = m.get("vpn6");
		unsigned long retry = strtoul(m.get("retry").c_str(), nullptr, 10);
		p->retry_at = state == "down" && !m.get("retry").empty()
				      ? GetTickCount64() + retry * 1000ULL
				      : 0;
		if (state != "up")
			p->rx = p->tx = "0";
		if (changed) {
			std::string line = "uvpn-service: peer " + name + ": " + state;
			if (!p->remote.empty())
				line += " (" + p->remote + (p->proto.empty() ? "" : "/" + p->proto) + ")";
			if (state == "down" && !m.get("retry").empty())
				line += ", retrying in " + m.get("retry") + " s";
			append_locked(line);
		}
		update_state_locked();
	}

	// connecting <-> connected.  Once uvpn reports its peers, the profile
	// is connected while its top-level peer is up, or for a mesh-only
	// profile while any peer is; until then, while any server is.
	void update_state_locked()
	{
		if (state_ != "connecting" && state_ != "connected")
			return;
		bool up;
		if (peers_.empty()) {
			up = !connected_.empty();
		} else if (Peer *top = find_peer_locked("profile")) {
			up = top->state == "up";
		} else {
			up = false;
			for (auto &p : peers_)
				up |= p.state == "up";
		}
		state_ = up ? "connected" : "connecting";
	}

	// Send a message to uvpn over the channel.  Called with mu_ held, so
	// replies and the shutdown event never interleave.  A uvpn that does
	// not take it in time (and so would hold up the service) is killed.
	void send_locked(const std::string &msg)
	{
		DWORD n;
		if (chan_ && !chan_io(chan_, true, (void *)msg.data(), (DWORD)msg.size(), &n,
				      CHAN_SEND_MS)) {
			DWORD e = GetLastError();
			if (e != ERROR_NO_DATA && e != ERROR_BROKEN_PIPE) {
				append_locked("uvpn-service: uvpn does not read its channel (" +
					      util::win_error(e) + "): stopping it");
				TerminateProcess(proc_, 1);
			}
		}
	}

	// Serve uvpn's requests until the channel closes, then undo
	// everything done for it.
	void channel(HANDLE chan, uint64_t epoch)
	{
		Helper helper(net_, [this](const Msg &m) { notice_locked(m); });
		std::vector<char> buf(CHAN_MAX);
		for (;;) {
			DWORD n = 0;
			if (!chan_io(chan, false, buf.data(), (DWORD)buf.size(), &n)) {
				DWORD e = GetLastError();
				std::lock_guard<std::mutex> l(mu_);
				if (epoch_ == epoch && e == ERROR_MORE_DATA)
					append_locked("uvpn-service: message from uvpn too large");
				break;
			}
			std::lock_guard<std::mutex> l(mu_);
			if (epoch_ != epoch)
				break;
			Msg req = Msg::decode(std::string(buf.data(), n));
			Msg reply = helper.handle(req);
			if (reply.get("status") != "ok")
				append_locked("uvpn-service: refused " + req.get("op") + ": " +
					      reply.get("message"));
			send_locked(reply.encode());
		}

		// the session is over, whether uvpn exited or only closed the
		// channel; make sure it is gone too
		HANDLE proc = nullptr;
		{
			std::lock_guard<std::mutex> l(mu_);
			if (chan_ == chan)
				chan_ = nullptr; // no more sends; the handle is ours to close
			if (epoch_ == epoch) {
				net_.end();
				DuplicateHandle(GetCurrentProcess(), proc_, GetCurrentProcess(), &proc,
						0, FALSE, DUPLICATE_SAME_ACCESS);
			}
		}
		CloseHandle(chan);
		if (proc) {
			if (WaitForSingleObject(proc, 3000) == WAIT_TIMEOUT)
				TerminateProcess(proc, 1);
			CloseHandle(proc);
		}
	}

	void reader(HANDLE rd, uint64_t epoch)
	{
		std::string pending;
		char buf[4096];
		DWORD n;
		while (ReadFile(rd, buf, sizeof(buf), &n, nullptr) && n) {
			pending.append(buf, n);
			size_t nl;
			std::lock_guard<std::mutex> l(mu_);
			while ((nl = pending.find('\n')) != std::string::npos) {
				std::string line = pending.substr(0, nl);
				pending.erase(0, nl + 1);
				if (!line.empty() && line.back() == '\r')
					line.pop_back();
				if (epoch_ != epoch)
					continue;
				append_locked(line); // for people only: no events in it
			}
		}
		CloseHandle(rd);

		std::lock_guard<std::mutex> l(mu_);
		if (epoch_ != epoch)
			return;
		if (!pending.empty())
			append_locked(pending);
		out_done_ = epoch;
		cv_.notify_all();
	}

	// The session lasts as long as uvpn's process, not its output (which
	// uvpn may close and run on).  When the process is gone, undo what
	// was done for it.  proc_ stays ours until then: nothing replaces it
	// before state_ is "disconnected", which only we set.
	void watcher(HANDLE proc, uint64_t epoch)
	{
		WaitForSingleObject(proc, INFINITE);

		std::unique_lock<std::mutex> l(mu_);
		// let the reader take uvpn's last lines first
		cv_.wait_for(l, std::chrono::seconds(2), [&] { return out_done_ == epoch; });
		if (epoch_ != epoch)
			return;
		DWORD code = 0;
		GetExitCodeProcess(proc_, &code);
		append_locked("uvpn-service: uvpn exited with code " + std::to_string(code));
		TerminateJobObject(job_, 1); // nothing of it is left
		CloseHandle(job_);
		job_ = nullptr;
		net_.end();
		CloseHandle(proc_);
		if (chan_)
			CancelIoEx(chan_, nullptr); // the channel thread closes it
		proc_ = chan_ = nullptr;
		connected_.clear();
		peers_.clear();
		auth_clear_locked();
		state_ = "disconnected";
		active_.clear();
	}

	std::mutex mu_;
	std::condition_variable cv_; // a line was added, or a new connection began
	std::string state_ = "disconnected"; // connecting, connected, disconnecting
	std::string active_;
	std::string owner_; // the SID of the user who connected the last session
	HANDLE proc_ = nullptr; // uvpn, while a session lasts
	HANDLE job_ = nullptr;  // the session's job, uvpn in it
	uint64_t out_done_ = 0; // the epoch whose output the reader has taken in full
	HANDLE chan_ = nullptr; // our end of uvpn's channel
	std::set<std::string> connected_; // servers uvpn reports up
	std::vector<Peer> peers_;         // every peer of the profile
	bool peers_full_ = false;
	// the last authentication uvpn asked for: a URL to open or a challenge
	std::string auth_name_, auth_peer_, auth_url_, auth_challenge_;
	bool auth_echo_ = false;
	uint64_t auth_seq_ = 0, auth_until_ = 0;
	std::deque<std::pair<uint64_t, std::string>> log_;
	uint64_t next_seq_ = 1, epoch_ = 0;
	std::ofstream file_;
	// called with mu_ held, as are all of net_'s methods
	NetConfig net_{[this](const std::string &l) { append_locked(l); }};
};

Conn *g_conn;

// ---------------------------------------------------------------------
// Requests

Msg add_profile(const Msg &req)
{
	std::string name = req.get("name");
	if (!valid_name(name))
		return proto::error("invalid profile name '" + name +
				    "': use letters, digits, space, '-', '_' and '.'");
	std::string err = check_profile(req.body);
	if (!err.empty())
		return proto::error(err);

	std::wstring path = profile_path(name), tmp = path + L".tmp";
	HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
			       FILE_ATTRIBUTE_NORMAL, nullptr);
	if (h == INVALID_HANDLE_VALUE)
		return proto::error("cannot write the profile: " + util::win_error(GetLastError()));
	DWORD n;
	BOOL ok = WriteFile(h, req.body.data(), (DWORD)req.body.size(), &n, nullptr);
	CloseHandle(h);
	if (!ok || !MoveFileExW(tmp.c_str(), path.c_str(), 0)) {
		DWORD e = GetLastError();
		DeleteFileW(tmp.c_str());
		if (e == ERROR_ALREADY_EXISTS)
			return proto::error("a profile named '" + name + "' already exists");
		return proto::error("cannot write the profile: " + util::win_error(e));
	}
	return proto::ok();
}

Msg remove_profile(const std::string &name)
{
	if (!valid_name(name))
		return proto::error("no profile '" + name + "'");
	if (g_conn->is_active(name))
		return proto::error("'" + name + "' is connected: disconnect first");
	if (!DeleteFileW(profile_path(name).c_str()))
		return proto::error("cannot remove '" + name +
				    "': " + util::win_error(GetLastError()));
	return proto::ok();
}

Msg handle(const Msg &req, const Caller &c)
{
	std::string cmd = req.get("cmd");
	if (cmd == "hello")
		return proto::ok().set("version", std::to_string(proto::VERSION));
	if (cmd == "status")
		return g_conn->status(c);
	if (cmd == "log")
		return g_conn->log(strtoull(req.get("since").c_str(), nullptr, 10),
				   strtoul(req.get("wait").c_str(), nullptr, 10), c);
	if (cmd == "connect")
		return g_conn->connect(req.get("name"), c);
	if (cmd == "disconnect")
		return g_conn->disconnect(c);
	if (cmd == "cr-response")
		return g_conn->cr_response(req.get("text"), c);
	if ((cmd == "add" || cmd == "remove") && !c.manager)
		return proto::error(NOT_MANAGER);
	if (cmd == "add")
		return add_profile(req);
	if (cmd == "remove")
		return remove_profile(req.get("name"));
	return proto::error("unknown command '" + cmd + "'");
}

// Blocking ReadFile/WriteFile on an overlapped pipe handle.
BOOL pipe_io(HANDLE pipe, bool write, void *buf, DWORD len, DWORD *n)
{
	OVERLAPPED ov = {};
	ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	BOOL ok = write ? WriteFile(pipe, buf, len, nullptr, &ov)
			: ReadFile(pipe, buf, len, nullptr, &ov);
	if (ok || GetLastError() == ERROR_IO_PENDING || GetLastError() == ERROR_MORE_DATA) {
		if (WaitForSingleObject(ov.hEvent, 5000) != WAIT_OBJECT_0) {
			CancelIo(pipe);
			WaitForSingleObject(ov.hEvent, INFINITE);
		}
		ok = GetOverlappedResult(pipe, &ov, n, FALSE);
	}
	DWORD e = GetLastError();
	CloseHandle(ov.hEvent);
	SetLastError(e);
	return ok;
}

void serve_client(HANDLE pipe)
{
	std::string req;
	char buf[16384];
	for (;;) {
		DWORD n = 0;
		BOOL ok = pipe_io(pipe, false, buf, sizeof(buf), &n);
		DWORD e = GetLastError();
		req.append(buf, n);
		if (req.size() > proto::MAX_MSG)
			break;
		if (ok) {
			// a client can be impersonated once we have read from it
			Caller c = identify(pipe);
			std::string reply = handle(Msg::decode(req), c).encode();
			if (reply.size() > proto::MAX_MSG)
				reply = proto::error("reply too large").encode();
			DWORD w;
			pipe_io(pipe, true, reply.data(), (DWORD)reply.size(), &w);
			FlushFileBuffers(pipe);
			break;
		}
		if (e != ERROR_MORE_DATA)
			break;
	}
	DisconnectNamedPipe(pipe);
	CloseHandle(pipe);
}

// Accept clients until g_quit; one thread per client.
void serve()
{
	Sd sd(SDDL_PIPE);
	bool first = true;
	OVERLAPPED ov = {};
	ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	for (;;) {
		HANDLE pipe = CreateNamedPipeW(
			proto::PIPE_NAME,
			PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
				(first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
			PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT |
				PIPE_REJECT_REMOTE_CLIENTS,
			PIPE_UNLIMITED_INSTANCES, (DWORD)proto::MAX_MSG, (DWORD)proto::MAX_MSG, 0,
			&sd.sa);
		if (pipe == INVALID_HANDLE_VALUE) {
			fprintf(stderr, "uvpn-service: cannot create %ls: %s\n", proto::PIPE_NAME,
				util::win_error(GetLastError()).c_str());
			if (first)
				return;
			if (WaitForSingleObject(g_quit, 1000) == WAIT_OBJECT_0)
				return;
			continue;
		}
		first = false;

		ResetEvent(ov.hEvent);
		bool connected = ConnectNamedPipe(pipe, &ov) != 0;
		if (!connected) {
			DWORD e = GetLastError();
			if (e == ERROR_PIPE_CONNECTED) {
				connected = true;
			} else if (e == ERROR_IO_PENDING) {
				HANDLE w[2] = {ov.hEvent, g_quit};
				if (WaitForMultipleObjects(2, w, FALSE, INFINITE) != WAIT_OBJECT_0) {
					CancelIo(pipe);
					CloseHandle(pipe);
					break;
				}
				DWORD n;
				connected = GetOverlappedResult(pipe, &ov, &n, FALSE) != 0;
			}
		}
		if (!connected) {
			CloseHandle(pipe);
			continue;
		}
		std::thread(serve_client, pipe).detach();
	}
	CloseHandle(ov.hEvent);
}

// ---------------------------------------------------------------------
// Service plumbing

SERVICE_STATUS_HANDLE g_status_h;
SERVICE_STATUS g_status = {SERVICE_WIN32_OWN_PROCESS};

void report(DWORD state, DWORD wait_hint = 0)
{
	g_status.dwCurrentState = state;
	g_status.dwControlsAccepted =
		state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
	g_status.dwWaitHint = wait_hint;
	g_status.dwCheckPoint++;
	SetServiceStatus(g_status_h, &g_status);
}

DWORD WINAPI control(DWORD code, DWORD, LPVOID, LPVOID)
{
	if (code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN) {
		report(SERVICE_STOP_PENDING, STOP_WAIT_MS + 5000);
		SetEvent(g_quit);
		return NO_ERROR;
	}
	return code == SERVICE_CONTROL_INTERROGATE ? NO_ERROR : ERROR_CALL_NOT_IMPLEMENTED;
}

// False if the service cannot run (its directories cannot be its own)
bool run()
{
	CoInitializeEx(nullptr, COINIT_MULTITHREADED);
	if (!make_dirs()) {
		fprintf(stderr, "uvpn-service: cannot set up %ls: see the Application event log\n",
			data_dir().c_str());
		return false;
	}
	g_conn = new Conn();
	g_conn->init();
	std::thread server(serve);
	WaitForSingleObject(g_quit, INFINITE);
	g_stopping = true;
	g_conn->wake();
	server.join();
	g_conn->shutdown();
	return true;
}

void WINAPI service_main(DWORD, LPWSTR *)
{
	g_status_h = RegisterServiceCtrlHandlerExW(setup::SERVICE_NAME, control, nullptr);
	if (!g_status_h)
		return;
	report(SERVICE_START_PENDING, 5000);
	report(SERVICE_RUNNING);
	if (!run())
		g_status.dwWin32ExitCode = ERROR_ACCESS_DENIED;
	report(SERVICE_STOPPED);
}

BOOL WINAPI console_ctrl(DWORD)
{
	SetEvent(g_quit);
	return TRUE;
}

// ---------------------------------------------------------------------
// --ctl

int ctl(int argc, wchar_t **argv)
{
	if (argc < 1) {
		fprintf(stderr, "usage: uvpn-service --ctl status|connect NAME|disconnect|log|"
				"add FILE [NAME]|remove NAME|cr-response TEXT\n");
		return 2;
	}
	std::string cmd = narrow(argv[0]);
	Msg req;
	req.set("cmd", cmd);
	if ((cmd == "connect" || cmd == "remove") && argc >= 2) {
		req.set("name", narrow(argv[1]));
	} else if (cmd == "cr-response" && argc >= 2) {
		req.set("text", narrow(argv[1]));
	} else if (cmd == "log") {
		req.set("since", "0");
	} else if (cmd == "add" && argc >= 2) {
		std::ifstream f(argv[1], std::ios::binary);
		if (!f) {
			fprintf(stderr, "uvpn-service: cannot read %ls\n", argv[1]);
			return 1;
		}
		req.body.assign(std::istreambuf_iterator<char>(f), {});
		std::wstring name = argc >= 3 ? argv[2] : argv[1];
		if (argc < 3) {
			name = name.substr(name.find_last_of(L"\\/") + 1);
			name = name.substr(0, name.find_last_of(L'.'));
		}
		req.set("name", narrow(name));
	} else if (cmd != "status" && cmd != "disconnect" && cmd != "hello") {
		return ctl(0, nullptr);
	}

	Msg r = util::call(req, 5000);
	if (!r.ok()) {
		fprintf(stderr, "uvpn-service: %s\n", r.get("error").c_str());
		return 1;
	}
	if (cmd == "status") {
		printf("state: %s", r.get("state").c_str());
		if (!r.get("active").empty())
			printf(" (%s)", r.get("active").c_str());
		printf("\n");
		for (auto &p : r.all("profile"))
			printf("profile: %s\n", p.c_str());
		for (auto &p : r.all("peer"))
			printf("peer: %s\n", p.c_str());
		if (!r.get("auth").empty())
			printf("auth: %s%s asks: %s\n", r.get("auth-name").c_str(),
			       r.get("auth-peer").empty() ? ""
							  : (" (peer " + r.get("auth-peer") + ")").c_str(),
			       (r.get("auth-url") + r.get("auth-challenge")).c_str());
	} else if (cmd == "log") {
		fwrite(r.body.data(), 1, r.body.size(), stdout);
	} else if (cmd == "hello") {
		printf("protocol version %s\n", r.get("version").c_str());
	}
	if (!r.get("warning").empty())
		fprintf(stderr, "warning: %s\n", r.get("warning").c_str());
	return 0;
}

// --fake-uvpn --helper H --config-handle H --dco-handle H: stand in for uvpn
// for testing the service without it (HelperTest=1).  It
// reports what its token allows, then sends the requests in the "profile"
// (separated by lines "---"; a block "sleep MS" waits, "spawn" tries to
// start a process, "close-output" closes its output and runs on), prints the
// replies, and waits for ev=shutdown.
int fake_uvpn(int argc, wchar_t **argv)
{
	HANDLE chan = nullptr, cfg = nullptr, dco = nullptr;
	for (int i = 0; i + 1 < argc; i++) {
		HANDLE h = (HANDLE)(uintptr_t)_wcstoui64(argv[i + 1], nullptr, 10);
		if (!wcscmp(argv[i], L"--helper"))
			chan = h;
		else if (!wcscmp(argv[i], L"--config-handle"))
			cfg = h;
		else if (!wcscmp(argv[i], L"--dco-handle"))
			dco = h;
	}
	static bool quiet = false; // after close-output: nowhere to write
	auto say = [](const std::string &s) {
		if (quiet)
			return;
		printf("fake-uvpn: %s\n", s.c_str());
		fflush(stdout);
	};

	// what the token allows
	HANDLE tok;
	OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok);
	BYTE buf[4096];
	DWORD n;
	if (GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof(buf), &n)) {
		auto *tml = (TOKEN_MANDATORY_LABEL *)buf;
		DWORD rid = *GetSidSubAuthority(tml->Label.Sid,
						*GetSidSubAuthorityCount(tml->Label.Sid) - 1);
		say("integrity level 0x" + [&] {
			char b[16];
			snprintf(b, sizeof(b), "%lx", rid);
			return std::string(b);
		}());
	}
	if (GetTokenInformation(tok, TokenPrivileges, buf, sizeof(buf), &n))
		say("privileges: " + std::to_string(((TOKEN_PRIVILEGES *)buf)->PrivilegeCount));
	CloseHandle(tok);
	HANDLE f = CreateFileW((config_dir() + L"\\").c_str(), GENERIC_READ, FILE_SHARE_READ,
			       nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
	say(std::string("open the profile folder: ") +
	    (f == INVALID_HANDLE_VALUE ? util::win_error(GetLastError()) : "ALLOWED"));
	if (f != INVALID_HANDLE_VALUE)
		CloseHandle(f);
	SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
	say(std::string("open the service manager: ") +
	    (scm ? "allowed" : util::win_error(GetLastError())));
	if (scm)
		CloseServiceHandle(scm);
	SOCKET s = INVALID_SOCKET;
	WSADATA wd;
	if (!WSAStartup(MAKEWORD(2, 2), &wd))
		s = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
	say(std::string("UDP socket: ") + (s != INVALID_SOCKET ? "ok" : "FAILED"));
	if (s != INVALID_SOCKET)
		closesocket(s);
	say(std::string("device handle: ") +
	    (dco && GetFileType(dco) != FILE_TYPE_UNKNOWN ? "ok" : "BAD"));

	// the script
	std::string script;
	char rb[4096];
	while (cfg && ReadFile(cfg, rb, sizeof(rb), &n, nullptr) && n)
		script.append(rb, n);
	say("profile: " + std::to_string(script.size()) + " bytes");
	std::vector<std::string> reqs(1);
	std::istringstream in(script);
	std::string line;
	while (std::getline(in, line)) {
		if (!line.empty() && line.back() == '\r')
			line.pop_back();
		if (line == "---")
			reqs.emplace_back();
		else if (!line.empty() && line[0] != '#')
			reqs.back() += line + "\n";
	}
	std::vector<char> reply(64 * 1024);
	for (auto &r : reqs) {
		if (r.empty())
			continue;
		if (r.rfind("sleep ", 0) == 0) {
			Sleep(atoi(r.c_str() + 6));
			continue;
		}
		if (r == "spawn\n") {
			STARTUPINFOW si = {sizeof(si)};
			PROCESS_INFORMATION pi;
			wchar_t cmd[] = L"cmd.exe /c ping -n 600 127.0.0.1";
			if (CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
					   nullptr, nullptr, &si, &pi)) {
				say("spawn: started pid " + std::to_string(pi.dwProcessId));
				CloseHandle(pi.hThread);
				CloseHandle(pi.hProcess);
			} else {
				say("spawn: " + util::win_error(GetLastError()));
			}
			continue;
		}
		if (r == "close-output\n") {
			say("closing output");
			quiet = true;
			fclose(stdout);
			fclose(stderr);
			CloseHandle(GetStdHandle(STD_OUTPUT_HANDLE));
			CloseHandle(GetStdHandle(STD_ERROR_HANDLE));
			continue;
		}
		std::string one = r;
		std::replace(one.begin(), one.end(), '\n', ' ');
		say("> " + one);
		if (!chan_io(chan, true, r.data(), (DWORD)r.size(), &n) ||
		    !chan_io(chan, false, reply.data(), (DWORD)reply.size(), &n)) {
			say("channel: " + util::win_error(GetLastError()));
			return 1;
		}
		std::string rep(reply.data(), n);
		std::replace(rep.begin(), rep.end(), '\n', ' ');
		say("< " + rep);
	}
	// until the service says stop
	while (chan_io(chan, false, reply.data(), (DWORD)reply.size(), &n)) {
		std::string ev(reply.data(), n);
		std::replace(ev.begin(), ev.end(), '\n', ' ');
		say("event: " + ev);
		if (ev.rfind("ev=shutdown", 0) == 0)
			return 0;
	}
	say("channel closed: " + util::win_error(GetLastError()));
	return 0;
}

} // namespace

int wmain(int argc, wchar_t **argv)
{
	std::wstring a = argc > 1 ? argv[1] : L"";
	if (a == L"--install")
		return setup::install();
	if (a == L"--uninstall")
		return setup::uninstall();
	if (a == L"--ctl")
		return ctl(argc - 2, argv + 2);
	if (a == L"--fake-uvpn")
		return fake_uvpn(argc - 2, argv + 2);

	g_quit = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	if (a == L"--console") {
		SetConsoleCtrlHandler(console_ctrl, TRUE);
		run();
		return 0;
	}
	if (!a.empty()) {
		fprintf(stderr, "usage: uvpn-service [--console | --install | --uninstall | "
				"--ctl CMD ...]\n");
		return 2;
	}
	SERVICE_TABLE_ENTRYW table[] = {{(LPWSTR)setup::SERVICE_NAME, service_main},
					{nullptr, nullptr}};
	if (!StartServiceCtrlDispatcherW(table)) {
		fprintf(stderr, "uvpn-service: not started by the service manager; "
				"use --console to run in the foreground\n");
		return 1;
	}
	return 0;
}
