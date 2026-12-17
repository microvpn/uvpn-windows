// SPDX-License-Identifier: MPL-2.0
// uvpn-service: disk encryption read with WMI; see disk.h.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "disk.h"

#include <wbemidl.h>
#include <wrl/client.h>

#include "util.h"

using Microsoft::WRL::ComPtr;

std::optional<Volume> volume_of(const VolumeRow &r)
{
	if (r.type && *r.type == 2)
		return std::nullopt; // removable: not the device's own
	Volume v;
	v.name = !r.letter.empty() ? r.letter : r.device;
	v.system = r.type && *r.type == 0;
	if (r.locked)
		v.error = "locked";
	else if (!r.protection || !r.conversion)
		v.error = "unreadable";
	else
		v.protection = *r.protection, v.conversion = *r.conversion;
	return v;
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

DiskRead fail(const char *err)
{
	DiskRead d;
	d.err = err;
	return d;
}

} // namespace

DiskRead wmi_read(DWORD timeout_ms)
{
	ULONGLONG deadline = GetTickCount64() + timeout_ms;
	HRESULT init = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
	DiskRead d = [&] {
		ComPtr<IWbemLocator> loc;
		ComPtr<IWbemServices> svc;
		ComPtr<IEnumWbemClassObject> en;
		if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
					    IID_PPV_ARGS(&loc))))
			return fail("EIO");
		Bstr ns(L"ROOT\\CIMV2\\Security\\MicrosoftVolumeEncryption");
		HRESULT hr = loc->ConnectServer(ns, nullptr, nullptr, nullptr,
						WBEM_FLAG_CONNECT_USE_MAX_WAIT, nullptr, nullptr, &svc);
		if (hr == WBEM_E_INVALID_NAMESPACE)
			return fail("ENOTSUP"); // no BitLocker: Windows Home
		if (FAILED(hr) || FAILED(blanket(svc.Get())))
			return fail("EIO");
		Bstr wql(L"WQL"), q(L"SELECT * FROM Win32_EncryptableVolume");
		if (FAILED(svc->ExecQuery(wql, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
					  nullptr, &en)) ||
		    FAILED(blanket(en.Get())))
			return fail("EIO");
		DiskRead r;
		for (;;) {
			ULONGLONG now = GetTickCount64();
			if (now >= deadline)
				return fail("ETIMEDOUT");
			ComPtr<IWbemClassObject> o;
			ULONG got = 0;
			hr = en->Next((long)(deadline - now), 1, &o, &got);
			if (hr == WBEM_S_TIMEDOUT)
				return fail("ETIMEDOUT");
			if (FAILED(hr))
				return fail("EIO");
			if (!got)
				break; // WBEM_S_FALSE: no more
			if (auto v = volume_of(row_of(svc.Get(), o.Get())))
				r.volumes.push_back(std::move(*v));
		}
		return r;
	}();
	if (SUCCEEDED(init))
		CoUninitialize();
	return d;
}

void Disk::ask(Done done)
{
	std::lock_guard<std::mutex> l(mu_);
	if (quit_)
		return;
	waiting_.push_back(std::move(done));
	if (!thread_.joinable())
		thread_ = std::thread(&Disk::run, this);
	cv_.notify_one();
}

void Disk::stop()
{
	{
		std::lock_guard<std::mutex> l(mu_);
		quit_ = true;
		waiting_.clear();
	}
	cv_.notify_one();
	if (thread_.joinable())
		thread_.join();
}

void Disk::run()
{
	std::unique_lock<std::mutex> l(mu_);
	for (;;) {
		cv_.wait(l, [&] { return quit_ || !waiting_.empty(); });
		if (quit_)
			return;
		std::vector<Done> w = std::move(waiting_);
		waiting_.clear();
		if (!have_ || GetTickCount64() - last_at_ >= cache_ms_) {
			l.unlock();
			DiskRead r = read_(timeout_ms_);
			l.lock();
			last_ = std::move(r);
			last_at_ = GetTickCount64();
			have_ = true;
			if (quit_)
				return;
		}
		DiskRead r = last_;
		l.unlock();
		for (auto &d : w)
			d(r);
		l.lock();
	}
}
