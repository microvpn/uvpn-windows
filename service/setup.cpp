// SPDX-License-Identifier: MPL-2.0
// uvpn-service: install and uninstall.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
//
// --install puts the ovpn-dco driver package in the driver store, creates
// one root-enumerated ovpn-dco adapter of our own (as devcon install or
// OpenVPN's tapctl would) and registers and starts the service.  The
// adapter's device instance id goes to HKLM\SOFTWARE\uvpn, so --uninstall
// removes only that adapter, never one another product created, and drops
// the driver package only when no ovpn-dco adapter is left.

#include <windows.h>
#include <cfgmgr32.h>
#include <devguid.h>
#include <ndisguid.h>
#include <newdev.h>
#include <setupapi.h>

#include <cstdio>
#include <string>
#include <vector>

#include "setup.h"
#include "util.h"

namespace setup {

namespace {

constexpr wchar_t HWID[] = L"ovpn-dco";
constexpr wchar_t HWID_MULTI[] = L"ovpn-dco\0"; // REG_MULTI_SZ, with the final NUL
constexpr wchar_t REG_ADAPTER[] = L"AdapterInstanceId";

void fail(const char *what, DWORD e = GetLastError())
{
	fprintf(stderr, "uvpn-service: %s: %s\n", what, util::win_error(e).c_str());
}

std::wstring reg_get(const wchar_t *name)
{
	wchar_t buf[512];
	DWORD len = sizeof(buf);
	if (RegGetValueW(HKEY_LOCAL_MACHINE, REG_KEY, name, RRF_RT_REG_SZ, nullptr, buf,
			 &len) != ERROR_SUCCESS)
		return {};
	return buf;
}

bool reg_set(const wchar_t *name, const std::wstring &v)
{
	HKEY k;
	if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, REG_KEY, 0, nullptr, 0, KEY_SET_VALUE,
			    nullptr, &k, nullptr) != ERROR_SUCCESS)
		return false;
	LSTATUS st = RegSetValueExW(k, name, 0, REG_SZ, (const BYTE *)v.c_str(),
				    (DWORD)((v.size() + 1) * sizeof(wchar_t)));
	RegCloseKey(k);
	return st == ERROR_SUCCESS;
}

// Is @dev in @set one of the ovpn-dco adapters (by hardware id)?
bool is_dco(HDEVINFO set, SP_DEVINFO_DATA *dev)
{
	wchar_t ids[512] = {};
	if (!SetupDiGetDeviceRegistryPropertyW(set, dev, SPDRP_HARDWAREID, nullptr,
					       (BYTE *)ids, sizeof(ids) - 2 * sizeof(wchar_t),
					       nullptr))
		return false;
	for (const wchar_t *p = ids; *p; p += wcslen(p) + 1)
		if (!_wcsicmp(p, HWID))
			return true;
	return false;
}

// Open our adapter in a new device info set; false if it does not exist.
bool open_ours(HDEVINFO *set, SP_DEVINFO_DATA *dev)
{
	std::wstring id = reg_get(REG_ADAPTER);
	if (id.empty())
		return false;
	*set = SetupDiCreateDeviceInfoList(&GUID_DEVCLASS_NET, nullptr);
	if (*set == INVALID_HANDLE_VALUE)
		return false;
	dev->cbSize = sizeof(*dev);
	if (!SetupDiOpenDeviceInfoW(*set, id.c_str(), nullptr, 0, dev) || !is_dco(*set, dev)) {
		SetupDiDestroyDeviceInfoList(*set);
		return false;
	}
	return true;
}

// Create a root-enumerated ovpn-dco device and remember its instance id.
bool create_adapter()
{
	HDEVINFO set = SetupDiCreateDeviceInfoList(&GUID_DEVCLASS_NET, nullptr);
	if (set == INVALID_HANDLE_VALUE) {
		fail("SetupDiCreateDeviceInfoList");
		return false;
	}
	SP_DEVINFO_DATA dev = {sizeof(dev)};
	bool ok = false;
	wchar_t id[MAX_DEVICE_ID_LEN];

	if (!SetupDiCreateDeviceInfoW(set, L"Net", &GUID_DEVCLASS_NET, L"uvpn", nullptr,
				      DICD_GENERATE_ID, &dev))
		fail("SetupDiCreateDeviceInfo");
	else if (!SetupDiSetDeviceRegistryPropertyW(set, &dev, SPDRP_HARDWAREID,
						    (const BYTE *)HWID_MULTI,
						    sizeof(HWID_MULTI)))
		fail("setting the adapter's hardware id");
	else if (!SetupDiCallClassInstaller(DIF_REGISTERDEVICE, set, &dev))
		fail("registering the adapter");
	else if (!SetupDiGetDeviceInstanceIdW(set, &dev, id, ARRAYSIZE(id), nullptr))
		fail("SetupDiGetDeviceInstanceId");
	else if (!reg_set(REG_ADAPTER, id))
		fail("saving the adapter's instance id");
	else
		ok = true;

	if (!ok)
		SetupDiCallClassInstaller(DIF_REMOVE, set, &dev);
	SetupDiDestroyDeviceInfoList(set);
	return ok;
}

// Stage the driver package and install it on every ovpn-dco device that
// has none or an older one (our adapter included).
bool install_driver(const std::wstring &inf)
{
	if (!SetupCopyOEMInfW(inf.c_str(), nullptr, SPOST_PATH, 0, nullptr, 0, nullptr,
			      nullptr)) {
		fail("adding the driver to the driver store");
		return false;
	}
	BOOL reboot = FALSE;
	if (!UpdateDriverForPlugAndPlayDevicesW(nullptr, HWID, inf.c_str(),
						INSTALLFLAG_NONINTERACTIVE, &reboot)) {
		DWORD e = GetLastError();
		// ERROR_NO_MORE_ITEMS: every device already has this or a newer driver
		if (e != ERROR_NO_MORE_ITEMS) {
			fail("installing the driver", e);
			return false;
		}
	}
	if (reboot)
		fprintf(stderr, "uvpn-service: the driver needs a reboot to finish installing\n");
	return true;
}

// Problem code of our adapter's devnode, or -1 if it has none (or there
// is no adapter).
long adapter_problem()
{
	HDEVINFO set;
	SP_DEVINFO_DATA dev;
	if (!open_ours(&set, &dev))
		return -1;
	ULONG status = 0, problem = 0;
	CONFIGRET cr = CM_Get_DevNode_Status(&status, &problem, dev.DevInst, 0);
	SetupDiDestroyDeviceInfoList(set);
	if (cr != CR_SUCCESS)
		return -1;
	return (status & DN_HAS_PROBLEM) ? (long)problem : 0;
}

void remove_adapter()
{
	HDEVINFO set;
	SP_DEVINFO_DATA dev;
	if (open_ours(&set, &dev)) {
		if (!SetupDiCallClassInstaller(DIF_REMOVE, set, &dev))
			fail("removing the adapter");
		SetupDiDestroyDeviceInfoList(set);
	}
	RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, REG_KEY, REG_ADAPTER);
	RegDeleteKeyW(HKEY_LOCAL_MACHINE, REG_KEY); // only if now empty
}

// Any ovpn-dco device left, present or not?
bool any_dco_device()
{
	HDEVINFO set = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, nullptr, nullptr, 0);
	if (set == INVALID_HANDLE_VALUE)
		return true; // unknown: keep the driver
	SP_DEVINFO_DATA dev = {sizeof(dev)};
	bool found = false;
	for (DWORD i = 0; !found && SetupDiEnumDeviceInfo(set, i, &dev); i++)
		found = is_dco(set, &dev);
	SetupDiDestroyDeviceInfoList(set);
	return found;
}

// Remove every oem*.inf in the driver store whose original name is
// ovpn-dco.inf.
void remove_driver_packages()
{
	wchar_t windir[MAX_PATH];
	GetWindowsDirectoryW(windir, MAX_PATH);
	std::wstring dir = std::wstring(windir) + L"\\INF\\";
	WIN32_FIND_DATAW fd;
	HANDLE h = FindFirstFileW((dir + L"oem*.inf").c_str(), &fd);
	if (h == INVALID_HANDLE_VALUE)
		return;
	do {
		std::wstring path = dir + fd.cFileName;
		DWORD need = 0;
		SetupGetInfInformationW(path.c_str(), INFINFO_INF_NAME_IS_ABSOLUTE, nullptr, 0,
					&need);
		std::vector<BYTE> buf(need);
		auto *info = (SP_INF_INFORMATION *)buf.data();
		SP_ORIGINAL_FILE_INFO_W orig = {sizeof(orig)};
		if (!need ||
		    !SetupGetInfInformationW(path.c_str(), INFINFO_INF_NAME_IS_ABSOLUTE, info,
					     need, nullptr) ||
		    !SetupQueryInfOriginalFileInformationW(info, 0, nullptr, &orig))
			continue;
		if (_wcsicmp(orig.OriginalInfName, L"ovpn-dco.inf"))
			continue;
		if (!SetupUninstallOEMInfW(fd.cFileName, 0, nullptr))
			fail("removing the driver package");
		else
			fprintf(stderr, "uvpn-service: removed driver package %ls\n",
				fd.cFileName);
	} while (FindNextFileW(h, &fd));
	FindClose(h);
}

bool wait_state(SC_HANDLE svc, DWORD want, DWORD ms)
{
	SERVICE_STATUS st;
	for (DWORD t = 0; t < ms; t += 250) {
		if (!QueryServiceStatus(svc, &st))
			return false;
		if (st.dwCurrentState == want)
			return true;
		Sleep(250);
	}
	return false;
}

bool install_service()
{
	SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
	if (!scm) {
		fail("OpenSCManager");
		return false;
	}
	wchar_t exe[MAX_PATH];
	GetModuleFileNameW(nullptr, exe, MAX_PATH);
	std::wstring cmd = L"\"" + std::wstring(exe) + L"\"";

	SC_HANDLE svc = CreateServiceW(scm, SERVICE_NAME, L"uvpn", SERVICE_ALL_ACCESS,
				       SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
				       SERVICE_ERROR_NORMAL, cmd.c_str(), nullptr, nullptr,
				       nullptr, nullptr, nullptr);
	if (!svc && GetLastError() == ERROR_SERVICE_EXISTS) {
		svc = OpenServiceW(scm, SERVICE_NAME, SERVICE_ALL_ACCESS);
		if (svc && !ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS,
						 SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
						 cmd.c_str(), nullptr, nullptr, nullptr,
						 nullptr, nullptr, L"uvpn"))
			fail("ChangeServiceConfig");
	}
	if (!svc) {
		fail("creating the service");
		CloseServiceHandle(scm);
		return false;
	}

	SERVICE_DESCRIPTIONW desc = {(LPWSTR)L"Runs uvpn connections for the uvpn GUI"};
	ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
	SC_ACTION restart[2] = {{SC_ACTION_RESTART, 5000}, {SC_ACTION_RESTART, 30000}};
	SERVICE_FAILURE_ACTIONSW fa = {86400, nullptr, nullptr, 2, restart};
	ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);
	// a stop with an error is restarted too: the GUI's pipe taken by another program
	SERVICE_FAILURE_ACTIONS_FLAG non_crash = {TRUE};
	ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &non_crash);
	SERVICE_SID_INFO sid = {SERVICE_SID_TYPE_UNRESTRICTED};
	ChangeServiceConfig2W(svc, SERVICE_CONFIG_SERVICE_SID_INFO, &sid);

	bool ok = true;
	if (!StartServiceW(svc, 0, nullptr) &&
	    GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
		fail("starting the service");
		ok = false;
	} else if (!wait_state(svc, SERVICE_RUNNING, 15000)) {
		fprintf(stderr, "uvpn-service: the service did not start\n");
		ok = false;
	}
	CloseServiceHandle(svc);
	CloseServiceHandle(scm);
	return ok;
}

void stop_service(bool remove)
{
	SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
	if (!scm)
		return;
	SC_HANDLE svc = OpenServiceW(scm, SERVICE_NAME, SERVICE_ALL_ACCESS);
	if (svc) {
		SERVICE_STATUS st;
		if (ControlService(svc, SERVICE_CONTROL_STOP, &st))
			wait_state(svc, SERVICE_STOPPED, 30000);
		if (remove && !DeleteService(svc))
			fail("removing the service");
		CloseServiceHandle(svc);
	}
	CloseServiceHandle(scm);
}

} // namespace

std::wstring adapter_guid()
{
	HDEVINFO set;
	SP_DEVINFO_DATA dev;
	if (!open_ours(&set, &dev))
		return {};
	std::wstring guid;
	HKEY k = SetupDiOpenDevRegKey(set, &dev, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_QUERY_VALUE);
	if (k != INVALID_HANDLE_VALUE) {
		wchar_t buf[64];
		DWORD len = sizeof(buf);
		if (RegGetValueW(k, nullptr, L"NetCfgInstanceId", RRF_RT_REG_SZ, nullptr, buf,
				 &len) == ERROR_SUCCESS)
			guid = buf;
		RegCloseKey(k);
	}
	SetupDiDestroyDeviceInfoList(set);
	return guid;
}

std::wstring adapter_device_path()
{
	std::wstring id = reg_get(REG_ADAPTER);
	ULONG len = 0;
	if (id.empty() ||
	    CM_Get_Device_Interface_List_SizeW(&len, (LPGUID)&GUID_DEVINTERFACE_NET,
					       (DEVINSTID_W)id.c_str(),
					       CM_GET_DEVICE_INTERFACE_LIST_PRESENT) != CR_SUCCESS ||
	    len < 2)
		return {};
	std::vector<wchar_t> list(len);
	if (CM_Get_Device_Interface_ListW((LPGUID)&GUID_DEVINTERFACE_NET, (DEVINSTID_W)id.c_str(),
					  list.data(), len,
					  CM_GET_DEVICE_INTERFACE_LIST_PRESENT) != CR_SUCCESS)
		return {};
	// a list of strings, ended by an empty one; ours ends in \ovpn-dco
	for (const wchar_t *p = list.data(); *p; p += wcslen(p) + 1) {
		const wchar_t *ref = wcsrchr(p, L'\\');
		if (ref && !_wcsicmp(ref + 1, HWID))
			return p;
	}
	return {};
}

int install()
{
	// A running service holds the adapter; stop it while we update.
	stop_service(false);

	std::wstring inf = util::exe_dir() + L"driver\\ovpn-dco.inf";
	if (GetFileAttributesW(inf.c_str()) == INVALID_FILE_ATTRIBUTES) {
		fprintf(stderr, "uvpn-service: %ls not found\n", inf.c_str());
		return 2;
	}

	HDEVINFO set;
	SP_DEVINFO_DATA dev;
	if (open_ours(&set, &dev)) {
		SetupDiDestroyDeviceInfoList(set);
	} else {
		fprintf(stderr, "uvpn-service: creating the uvpn adapter\n");
		if (!create_adapter())
			return 3;
	}
	if (!install_driver(inf))
		return 4;

	// The adapter predates the driver package or lost its driver:
	// UpdateDriverForPlugAndPlayDevices skipped it, so force ours on.
	long problem = adapter_problem();
	if (problem != 0) {
		BOOL reboot = FALSE;
		if (!UpdateDriverForPlugAndPlayDevicesW(nullptr, HWID, inf.c_str(),
							INSTALLFLAG_NONINTERACTIVE |
								INSTALLFLAG_FORCE,
							&reboot)) {
			fail("installing the driver on the uvpn adapter");
			return 4;
		}
	}
	if (adapter_guid().empty()) {
		fprintf(stderr, "uvpn-service: the uvpn adapter has no network interface\n");
		return 5;
	}

	if (!install_service())
		return 6;
	fprintf(stderr, "uvpn-service: installed\n");
	return 0;
}

int uninstall()
{
	stop_service(true);
	remove_adapter();
	if (!any_dco_device())
		remove_driver_packages();
	else
		fprintf(stderr, "uvpn-service: other ovpn-dco adapters remain, keeping the driver\n");
	fprintf(stderr, "uvpn-service: uninstalled\n");
	return 0;
}

} // namespace setup

bool setup_adapter_device_path(wchar_t *path, size_t len)
{
	std::wstring p = setup::adapter_device_path();
	if (p.empty() || p.size() >= len)
		return false;
	wcscpy_s(path, len, p.c_str());
	return true;
}

bool setup_adapter_guid(wchar_t *guid, size_t len)
{
	std::wstring g = setup::adapter_guid();
	return !g.empty() && g.size() < len && !wcscpy_s(guid, len, g.c_str());
}
