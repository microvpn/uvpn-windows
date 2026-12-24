// SPDX-License-Identifier: MPL-2.0
// uvpn-service: disk encryption read with WMI (disk.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "disk_wmi.h"

#include <wbemidl.h>
#include <wrl/client.h>

#include "util.h"

using Microsoft::WRL::ComPtr;

bool volume_of(const VolumeRow &r, struct disk_volume *v)
{
	*v = {};
	if (r.type && *r.type == 2)
		return false; // removable: not the device's own
	snprintf(v->name, sizeof(v->name), "%s", (!r.letter.empty() ? r.letter : r.device).c_str());
	v->system = r.type && *r.type == 0;
	if (r.locked)
		strcpy_s(v->error, "locked");
	else if (!r.protection || !r.conversion)
		strcpy_s(v->error, "unreadable");
	else
		v->protection = *r.protection, v->conversion = *r.conversion;
	return true;
}

namespace {

// A BSTR for a call's argument, freed after it
struct Bstr {
	BSTR b;
	explicit Bstr(const wchar_t *s) : b(SysAllocString(s)) {}
	~Bstr() { SysFreeString(b); }
	Bstr(const Bstr &) = delete;
	Bstr &operator=(const Bstr &) = delete;
	operator BSTR() const { return b; }
};

// BitLocker's namespace answers only with packet privacy
HRESULT blanket(IUnknown *p)
{
	return CoSetProxyBlanket(p, RPC_C_AUTHN_DEFAULT, RPC_C_AUTHZ_DEFAULT, COLE_DEFAULT_PRINCIPAL,
				 RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr,
				 EOAC_NONE);
}

std::optional<unsigned> get_uint(IWbemClassObject *o, const wchar_t *name)
{
	VARIANT v;
	VariantInit(&v);
	std::optional<unsigned> r;
	if (SUCCEEDED(o->Get(name, 0, &v, nullptr, nullptr)) && v.vt != VT_NULL &&
	    SUCCEEDED(VariantChangeType(&v, &v, 0, VT_UI4)))
		r = v.ulVal;
	VariantClear(&v);
	return r;
}

std::string get_str(IWbemClassObject *o, const wchar_t *name)
{
	VARIANT v;
	VariantInit(&v);
	std::string r;
	if (SUCCEEDED(o->Get(name, 0, &v, nullptr, nullptr)) && v.vt == VT_BSTR && v.bstrVal)
		r = util::narrow(v.bstrVal);
	VariantClear(&v);
	return r;
}

// @method of the volume @o, with no arguments: its @out, if it gave one
std::optional<unsigned> call_uint(IWbemServices *svc, IWbemClassObject *o, const wchar_t *method,
				  const wchar_t *out)
{
	VARIANT path;
	VariantInit(&path);
	std::optional<unsigned> r;
	ComPtr<IWbemClassObject> res;
	if (SUCCEEDED(o->Get(L"__PATH", 0, &path, nullptr, nullptr)) && path.vt == VT_BSTR) {
		Bstr m(method);
		if (SUCCEEDED(svc->ExecMethod(path.bstrVal, m, 0, nullptr, nullptr, &res, nullptr)) &&
		    res && get_uint(res.Get(), L"ReturnValue").value_or(1) == 0)
			r = get_uint(res.Get(), out);
	}
	VariantClear(&path);
	return r;
}

VolumeRow row_of(IWbemServices *svc, IWbemClassObject *o)
{
	VolumeRow r;
	r.letter = get_str(o, L"DriveLetter");
	r.device = get_str(o, L"DeviceID");
	r.type = get_uint(o, L"VolumeType");
	r.protection = get_uint(o, L"ProtectionStatus");
	r.conversion = get_uint(o, L"ConversionStatus");
	if (!r.conversion) // older Windows: only the method has it
		r.conversion = call_uint(svc, o, L"GetConversionStatus", L"ConversionStatus");
	// protection unknown: a locked volume says so
	if (r.protection.value_or(2) == 2)
		r.locked = call_uint(svc, o, L"GetLockStatus", L"LockStatus").value_or(0) == 1;
	return r;
}

} // namespace

// What it could read in @a; an error's code, or ""
static const char *read_volumes(struct disk_answer *a, DWORD timeout_ms)
{
	ULONGLONG deadline = GetTickCount64() + timeout_ms;
	ComPtr<IWbemLocator> loc;
	ComPtr<IWbemServices> svc;
	ComPtr<IEnumWbemClassObject> en;
	if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
				    IID_PPV_ARGS(&loc))))
		return "EIO";
	Bstr ns(L"ROOT\\CIMV2\\Security\\MicrosoftVolumeEncryption");
	HRESULT hr = loc->ConnectServer(ns, nullptr, nullptr, nullptr,
					WBEM_FLAG_CONNECT_USE_MAX_WAIT, nullptr, nullptr, &svc);
	if (hr == WBEM_E_INVALID_NAMESPACE)
		return "ENOTSUP"; // no BitLocker: Windows Home
	if (FAILED(hr) || FAILED(blanket(svc.Get())))
		return "EIO";
	Bstr wql(L"WQL"), q(L"SELECT * FROM Win32_EncryptableVolume");
	if (FAILED(svc->ExecQuery(wql, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
				  nullptr, &en)) ||
	    FAILED(blanket(en.Get())))
		return "EIO";
	for (;;) {
		ULONGLONG now = GetTickCount64();
		if (now >= deadline)
			return "ETIMEDOUT";
		ComPtr<IWbemClassObject> o;
		ULONG got = 0;
		hr = en->Next((long)(deadline - now), 1, &o, &got);
		if (hr == WBEM_S_TIMEDOUT)
			return "ETIMEDOUT";
		if (FAILED(hr))
			return "EIO";
		if (!got)
			break; // WBEM_S_FALSE: no more
		if (a->n < DISK_VOLUMES && volume_of(row_of(svc.Get(), o.Get()), &a->v[a->n]))
			a->n++;
	}
	return "";
}

void disk_read_wmi(struct disk_answer *a, DWORD timeout_ms)
{
	*a = {};
	HRESULT init = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
	const char *err = read_volumes(a, timeout_ms);
	if (err[0])
		a->n = 0;
	strcpy_s(a->err, err);
	if (SUCCEEDED(init))
		CoUninitialize();
}
