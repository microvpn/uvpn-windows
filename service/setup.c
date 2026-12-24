/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: install and uninstall (setup.h)
 *
 * --install puts the ovpn-dco driver package in the driver store, creates one
 * root-enumerated ovpn-dco adapter of our own (as devcon install or OpenVPN's
 * tapctl would) and registers and starts the service.  The adapter's device
 * instance id goes to HKLM\SOFTWARE\uvpn, so --uninstall removes only that
 * adapter, never one another product created, and drops the driver package
 * only when no ovpn-dco adapter is left.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <windows.h>

#include <cfgmgr32.h>
#include <devguid.h>
#include <ndisguid.h>
#include <newdev.h>
#include <setupapi.h>
#include <stdio.h>
#include <stdlib.h>

#include "setup.h"
#include "winerr.h"

#define HWID	    L"ovpn-dco"
#define REG_ADAPTER L"AdapterInstanceId"

/* @what failed with @e, on stderr */
static void fail_with(const char *what, DWORD e)
{
	char why[300];

	fprintf(stderr, "uvpn-service: %s: %s\n", what, win_error(e, why, sizeof(why)));
}

static void fail(const char *what)
{
	fail_with(what, GetLastError());
}

/* ------------------------------------------------------------------ */
/* our adapter */

/* Its device instance id, from the registry */
static bool saved_id(wchar_t *id, DWORD len)
{
	DWORD size = len * sizeof(*id);

	return RegGetValueW(HKEY_LOCAL_MACHINE, SETUP_REG_KEY, REG_ADAPTER, RRF_RT_REG_SZ, NULL,
			    id, &size) == ERROR_SUCCESS &&
	       id[0];
}

static bool save_id(const wchar_t *id)
{
	return RegSetKeyValueW(HKEY_LOCAL_MACHINE, SETUP_REG_KEY, REG_ADAPTER, REG_SZ, id,
			       (DWORD)((wcslen(id) + 1) * sizeof(*id))) == ERROR_SUCCESS;
}

/* Is @dev in @set one of the ovpn-dco adapters (by hardware id)? */
static bool is_dco(HDEVINFO set, SP_DEVINFO_DATA *dev)
{
	wchar_t ids[512] = {0}; /* a list, which ends with an empty one */

	if (!SetupDiGetDeviceRegistryPropertyW(set, dev, SPDRP_HARDWAREID, NULL, (BYTE *)ids,
					       sizeof(ids) - 2 * sizeof(wchar_t), NULL))
		return false;
	for (const wchar_t *p = ids; *p; p += wcslen(p) + 1)
		if (!_wcsicmp(p, HWID))
			return true;
	return false;
}

/* Our adapter in a new device info set, for SetupDiDestroyDeviceInfoList();
 * false if it does not exist */
static bool open_ours(HDEVINFO *set, SP_DEVINFO_DATA *dev)
{
	wchar_t id[MAX_DEVICE_ID_LEN];

	if (!saved_id(id, ARRAYSIZE(id)))
		return false;
	*set = SetupDiCreateDeviceInfoList(&GUID_DEVCLASS_NET, NULL);
	if (*set == INVALID_HANDLE_VALUE)
		return false;
	dev->cbSize = sizeof(*dev);
	if (!SetupDiOpenDeviceInfoW(*set, id, NULL, 0, dev) || !is_dco(*set, dev)) {
		SetupDiDestroyDeviceInfoList(*set);
		return false;
	}
	return true;
}

static bool have_adapter(void)
{
	SP_DEVINFO_DATA dev;
	HDEVINFO set;

	if (!open_ours(&set, &dev))
		return false;
	SetupDiDestroyDeviceInfoList(set);
	return true;
}

/* Create a root-enumerated ovpn-dco device and remember its instance id */
static bool create_adapter(void)
{
	static const wchar_t hwids[] = HWID L"\0"; /* a list, as in is_dco() */
	SP_DEVINFO_DATA dev = {.cbSize = sizeof(dev)};
	wchar_t id[MAX_DEVICE_ID_LEN];
	HDEVINFO set = SetupDiCreateDeviceInfoList(&GUID_DEVCLASS_NET, NULL);
	bool ok = false;

	if (set == INVALID_HANDLE_VALUE) {
		fail("SetupDiCreateDeviceInfoList");
		return false;
	}
	if (!SetupDiCreateDeviceInfoW(set, L"Net", &GUID_DEVCLASS_NET, L"uvpn", NULL,
				      DICD_GENERATE_ID, &dev))
		fail("SetupDiCreateDeviceInfo");
	else if (!SetupDiSetDeviceRegistryPropertyW(set, &dev, SPDRP_HARDWAREID,
						    (const BYTE *)hwids, sizeof(hwids)))
		fail("setting the adapter's hardware id");
	else if (!SetupDiCallClassInstaller(DIF_REGISTERDEVICE, set, &dev))
		fail("registering the adapter");
	else if (!SetupDiGetDeviceInstanceIdW(set, &dev, id, ARRAYSIZE(id), NULL))
		fail("SetupDiGetDeviceInstanceId");
	else if (!save_id(id))
		fail("saving the adapter's instance id");
	else
		ok = true;

	if (!ok)
		SetupDiCallClassInstaller(DIF_REMOVE, set, &dev);
	SetupDiDestroyDeviceInfoList(set);
	return ok;
}

/* Does our adapter run, with no problem and a driver? */
static bool adapter_works(void)
{
	ULONG status = 0, problem = 0;
	SP_DEVINFO_DATA dev;
	HDEVINFO set;
	CONFIGRET cr;

	if (!open_ours(&set, &dev))
		return false;
	cr = CM_Get_DevNode_Status(&status, &problem, dev.DevInst, 0);
	SetupDiDestroyDeviceInfoList(set);
	return cr == CR_SUCCESS && (!(status & DN_HAS_PROBLEM) || !problem);
}

static void remove_adapter(void)
{
	SP_DEVINFO_DATA dev;
	HDEVINFO set;

	if (open_ours(&set, &dev)) {
		if (!SetupDiCallClassInstaller(DIF_REMOVE, set, &dev))
			fail("removing the adapter");
		SetupDiDestroyDeviceInfoList(set);
	}
	RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, SETUP_REG_KEY, REG_ADAPTER);
	RegDeleteKeyW(HKEY_LOCAL_MACHINE, SETUP_REG_KEY); /* only if now empty */
}

bool setup_adapter_guid(wchar_t *guid, size_t len)
{
	DWORD size = (DWORD)(len * sizeof(*guid));
	SP_DEVINFO_DATA dev;
	HDEVINFO set;
	bool ok = false;
	HKEY k;

	if (!open_ours(&set, &dev))
		return false;
	k = SetupDiOpenDevRegKey(set, &dev, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_QUERY_VALUE);
	if (k != INVALID_HANDLE_VALUE) {
		ok = RegGetValueW(k, NULL, L"NetCfgInstanceId", RRF_RT_REG_SZ, NULL, guid,
				  &size) == ERROR_SUCCESS &&
		     guid[0];
		RegCloseKey(k);
	}
	SetupDiDestroyDeviceInfoList(set);
	return ok;
}

/* The device interfaces of the adapter @id, a list as in is_dco(), for free() */
static wchar_t *interfaces_of(wchar_t *id)
{
	GUID net = GUID_DEVINTERFACE_NET;
	wchar_t *list;
	ULONG len = 0;

	if (CM_Get_Device_Interface_List_SizeW(&len, &net, id,
					       CM_GET_DEVICE_INTERFACE_LIST_PRESENT) != CR_SUCCESS)
		return NULL;
	list = calloc((size_t)len + 1, sizeof(*list));
	if (list && CM_Get_Device_Interface_ListW(&net, id, list, len,
						  CM_GET_DEVICE_INTERFACE_LIST_PRESENT) !=
			    CR_SUCCESS) {
		free(list);
		return NULL;
	}
	return list;
}

bool setup_adapter_device_path(wchar_t *path, size_t len)
{
	wchar_t id[MAX_DEVICE_ID_LEN], *list;
	bool found = false;

	if (!saved_id(id, ARRAYSIZE(id)))
		return false;
	list = interfaces_of(id);
	/* ours ends in \ovpn-dco */
	for (const wchar_t *p = list; p && *p && !found; p += wcslen(p) + 1) {
		const wchar_t *ref = wcsrchr(p, L'\\');

		if (ref && !_wcsicmp(ref + 1, HWID) && wcslen(p) < len)
			found = !wcscpy_s(path, len, p);
	}
	free(list);
	return found;
}

/* ------------------------------------------------------------------ */
/* the driver */

/* Stage the driver package and install it on every ovpn-dco device that has
 * none or an older one (our adapter included) */
static bool install_driver(const wchar_t *inf)
{
	BOOL reboot = FALSE;

	if (!SetupCopyOEMInfW(inf, NULL, SPOST_PATH, 0, NULL, 0, NULL, NULL)) {
		fail("adding the driver to the driver store");
		return false;
	}
	/* ERROR_NO_MORE_ITEMS: every device already has this or a newer driver */
	if (!UpdateDriverForPlugAndPlayDevicesW(NULL, HWID, inf, INSTALLFLAG_NONINTERACTIVE,
						&reboot) &&
	    GetLastError() != ERROR_NO_MORE_ITEMS) {
		fail("installing the driver");
		return false;
	}
	if (reboot)
		fprintf(stderr, "uvpn-service: the driver needs a reboot to finish installing\n");
	return true;
}

/* Any ovpn-dco device left, present or not? */
static bool any_dco_device(void)
{
	HDEVINFO set = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, NULL, NULL, 0);
	SP_DEVINFO_DATA dev = {.cbSize = sizeof(dev)};
	bool found = false;

	if (set == INVALID_HANDLE_VALUE)
		return true; /* unknown: keep the driver */
	for (DWORD i = 0; !found && SetupDiEnumDeviceInfo(set, i, &dev); i++)
		found = is_dco(set, &dev);
	SetupDiDestroyDeviceInfoList(set);
	return found;
}

/* Was the driver store's @inf, oemN.inf there, made from ovpn-dco.inf? */
static bool is_our_inf(const wchar_t *inf)
{
	SP_ORIGINAL_FILE_INFO_W orig = {.cbSize = sizeof(orig)};
	SP_INF_INFORMATION *info;
	DWORD size = 0;
	bool ours;

	SetupGetInfInformationW(inf, INFINFO_INF_NAME_IS_ABSOLUTE, NULL, 0, &size);
	info = size ? malloc(size) : NULL;
	ours = info &&
	       SetupGetInfInformationW(inf, INFINFO_INF_NAME_IS_ABSOLUTE, info, size, NULL) &&
	       SetupQueryInfOriginalFileInformationW(info, 0, NULL, &orig) &&
	       !_wcsicmp(orig.OriginalInfName, L"ovpn-dco.inf");
	free(info);
	return ours;
}

/* Remove every version of our driver from the driver store */
static void remove_driver_packages(void)
{
	wchar_t windir[MAX_PATH], path[MAX_PATH * 2];
	WIN32_FIND_DATAW fd;
	HANDLE h;

	GetWindowsDirectoryW(windir, MAX_PATH);
	swprintf(path, ARRAYSIZE(path), L"%ls\\INF\\oem*.inf", windir);
	h = FindFirstFileW(path, &fd);
	if (h == INVALID_HANDLE_VALUE)
		return;
	do {
		swprintf(path, ARRAYSIZE(path), L"%ls\\INF\\%ls", windir, fd.cFileName);
		if (!is_our_inf(path))
			continue;
		if (SetupUninstallOEMInfW(fd.cFileName, 0, NULL))
			fprintf(stderr, "uvpn-service: removed driver package %ls\n", fd.cFileName);
		else
			fail("removing the driver package");
	} while (FindNextFileW(h, &fd));
	FindClose(h);
}

/* ------------------------------------------------------------------ */
/* the service */

static bool wait_state(SC_HANDLE svc, DWORD want, DWORD ms)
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

/* The service registered to run @cmd, or changed to; NULL if it cannot be */
static SC_HANDLE register_service(SC_HANDLE scm, const wchar_t *cmd)
{
	SC_HANDLE svc = CreateServiceW(scm, SERVICE_NAME, L"uvpn", SERVICE_ALL_ACCESS,
				       SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
				       SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL);

	if (!svc && GetLastError() == ERROR_SERVICE_EXISTS) {
		svc = OpenServiceW(scm, SERVICE_NAME, SERVICE_ALL_ACCESS);
		if (svc && !ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
						 SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL,
						 NULL, L"uvpn"))
			fail("ChangeServiceConfig");
	}
	if (!svc)
		fail("creating the service");
	return svc;
}

/* How it is described, and restarted when it fails */
static void configure_service(SC_HANDLE svc)
{
	SERVICE_DESCRIPTIONW desc = {L"Runs uvpn connections for the uvpn GUI"};
	SC_ACTION restart[] = {{SC_ACTION_RESTART, 5000}, {SC_ACTION_RESTART, 30000}};
	SERVICE_FAILURE_ACTIONSW failure = {
		.dwResetPeriod = 86400,
		.cActions = ARRAYSIZE(restart),
		.lpsaActions = restart,
	};
	/* a stop with an error is restarted too: the GUI's pipe taken by another
	 * program */
	SERVICE_FAILURE_ACTIONS_FLAG non_crash = {TRUE};
	SERVICE_SID_INFO sid = {SERVICE_SID_TYPE_UNRESTRICTED};

	ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
	ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &failure);
	ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &non_crash);
	ChangeServiceConfig2W(svc, SERVICE_CONFIG_SERVICE_SID_INFO, &sid);
}

static bool start_service(SC_HANDLE svc)
{
	if (!StartServiceW(svc, 0, NULL) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
		fail("starting the service");
		return false;
	}
	if (!wait_state(svc, SERVICE_RUNNING, 15000)) {
		fprintf(stderr, "uvpn-service: the service did not start\n");
		return false;
	}
	return true;
}

static bool install_service(void)
{
	SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS), svc;
	wchar_t exe[MAX_PATH], cmd[MAX_PATH + 2];
	bool ok = false;

	if (!scm) {
		fail("OpenSCManager");
		return false;
	}
	GetModuleFileNameW(NULL, exe, MAX_PATH);
	swprintf(cmd, ARRAYSIZE(cmd), L"\"%ls\"", exe);
	svc = register_service(scm, cmd);
	if (svc) {
		configure_service(svc);
		ok = start_service(svc);
		CloseServiceHandle(svc);
	}
	CloseServiceHandle(scm);
	return ok;
}

static void stop_service(bool remove)
{
	SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS), svc;
	SERVICE_STATUS st;

	if (!scm)
		return;
	svc = OpenServiceW(scm, SERVICE_NAME, SERVICE_ALL_ACCESS);
	if (svc) {
		if (ControlService(svc, SERVICE_CONTROL_STOP, &st))
			wait_state(svc, SERVICE_STOPPED, 30000);
		if (remove && !DeleteService(svc))
			fail("removing the service");
		CloseServiceHandle(svc);
	}
	CloseServiceHandle(scm);
}

/* ------------------------------------------------------------------ */

/* driver\ovpn-dco.inf beside this program; false if it is not there */
static bool find_inf(wchar_t *inf, size_t len)
{
	wchar_t dir[MAX_PATH];

	GetModuleFileNameW(NULL, dir, MAX_PATH);
	wcsrchr(dir, L'\\')[1] = 0;
	swprintf(inf, len, L"%lsdriver\\ovpn-dco.inf", dir);
	if (GetFileAttributesW(inf) != INVALID_FILE_ATTRIBUTES)
		return true;
	fprintf(stderr, "uvpn-service: %ls not found\n", inf);
	return false;
}

int setup_install(void)
{
	wchar_t inf[MAX_PATH + 32], guid[64];
	BOOL reboot;

	/* a running service holds the adapter: stopped while we update */
	stop_service(false);
	if (!find_inf(inf, ARRAYSIZE(inf)))
		return 2;
	if (!have_adapter()) {
		fprintf(stderr, "uvpn-service: creating the uvpn adapter\n");
		if (!create_adapter())
			return 3;
	}
	if (!install_driver(inf))
		return 4;
	/* the adapter predates the driver package or lost its driver:
	 * install_driver() skipped it, so force ours on */
	if (!adapter_works() &&
	    !UpdateDriverForPlugAndPlayDevicesW(NULL, HWID, inf,
						INSTALLFLAG_NONINTERACTIVE | INSTALLFLAG_FORCE,
						&reboot)) {
		fail("installing the driver on the uvpn adapter");
		return 4;
	}
	if (!setup_adapter_guid(guid, ARRAYSIZE(guid))) {
		fprintf(stderr, "uvpn-service: the uvpn adapter has no network interface\n");
		return 5;
	}
	if (!install_service())
		return 6;
	fprintf(stderr, "uvpn-service: installed\n");
	return 0;
}

int setup_uninstall(void)
{
	stop_service(true);
	remove_adapter();
	if (any_dco_device())
		fprintf(stderr, "uvpn-service: other ovpn-dco adapters remain, keeping the driver\n");
	else
		remove_driver_packages();
	fprintf(stderr, "uvpn-service: uninstalled\n");
	return 0;
}
