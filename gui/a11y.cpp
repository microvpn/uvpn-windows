// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "a11y.h"

#include <ole2.h>
#include <uiautomation.h>

#include <atomic>

#include "util.h"

namespace a11y {

namespace {

VARIANT bstr_variant(const std::string &s)
{
	VARIANT v;
	VariantInit(&v);
	v.vt = VT_BSTR;
	v.bstrVal = SysAllocString(util::widen(s).c_str());
	return v;
}

VARIANT bool_variant(bool b)
{
	VARIANT v;
	VariantInit(&v);
	v.vt = VT_BOOL;
	v.boolVal = b ? VARIANT_TRUE : VARIANT_FALSE;
	return v;
}

VARIANT int_variant(int i)
{
	VARIANT v;
	VariantInit(&v);
	v.vt = VT_I4;
	v.lVal = i;
	return v;
}

// A key as a runtime id: stable for as long as the key is
int key_id(const std::string &key)
{
	unsigned h = 2166136261u; // FNV-1a
	for (unsigned char c : key)
		h = (h ^ c) * 16777619u;
	return (int)(h & 0x7fffffff);
}

} // namespace

class Element;

// The window itself: the root of its items
class Provider : public IRawElementProviderSimple,
		 public IRawElementProviderFragment,
		 public IRawElementProviderFragmentRoot {
public:
	explicit Provider(Host *h) : host_(h) {}

	Host *host() const { return host_; }
	void detach() { host_ = nullptr; }
	// the item of @key, as of the last draw, if it is still there
	const Item *find(const std::string &key) const
	{
		if (!host_)
			return nullptr;
		for (auto &i : host_->items())
			if (i.key == key)
				return &i;
		return nullptr;
	}
	Element *element(const std::string &key);
	RECT screen(const D2D1_RECT_F &r) const
	{
		float k = GetDpiForWindow(host_->hwnd()) / 96.0f;
		POINT a = {(LONG)(r.left * k), (LONG)(r.top * k)};
		POINT b = {(LONG)(r.right * k), (LONG)(r.bottom * k)};
		ClientToScreen(host_->hwnd(), &a);
		ClientToScreen(host_->hwnd(), &b);
		return {a.x, a.y, b.x, b.y};
	}

	// IUnknown
	ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
	ULONG STDMETHODCALLTYPE Release() override
	{
		ULONG r = --refs_;
		if (!r)
			delete this;
		return r;
	}
	HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void **out) override
	{
		if (iid == __uuidof(IUnknown) || iid == __uuidof(IRawElementProviderSimple))
			*out = static_cast<IRawElementProviderSimple *>(this);
		else if (iid == __uuidof(IRawElementProviderFragment))
			*out = static_cast<IRawElementProviderFragment *>(this);
		else if (iid == __uuidof(IRawElementProviderFragmentRoot))
			*out = static_cast<IRawElementProviderFragmentRoot *>(this);
		else {
			*out = nullptr;
			return E_NOINTERFACE;
		}
		AddRef();
		return S_OK;
	}

	// IRawElementProviderSimple
	HRESULT STDMETHODCALLTYPE get_ProviderOptions(ProviderOptions *o) override
	{
		// UIA calls us on the window's thread (COM, STA: wWinMain), not its own
		*o = (ProviderOptions)(ProviderOptions_ServerSideProvider |
				       ProviderOptions_UseComThreading);
		return S_OK;
	}
	HRESULT STDMETHODCALLTYPE GetPatternProvider(PATTERNID, IUnknown **p) override
	{
		*p = nullptr;
		return S_OK;
	}
	HRESULT STDMETHODCALLTYPE GetPropertyValue(PROPERTYID id, VARIANT *v) override
	{
		VariantInit(v);
		if (id == UIA_ControlTypePropertyId)
			*v = int_variant(UIA_WindowControlTypeId);
		return S_OK;
	}
	HRESULT STDMETHODCALLTYPE get_HostRawElementProvider(IRawElementProviderSimple **p) override
	{
		if (!host_)
			return UIA_E_ELEMENTNOTAVAILABLE;
		return UiaHostProviderFromHwnd(host_->hwnd(), p);
	}

	// IRawElementProviderFragment
	HRESULT STDMETHODCALLTYPE Navigate(NavigateDirection d,
					   IRawElementProviderFragment **out) override;
	HRESULT STDMETHODCALLTYPE GetRuntimeId(SAFEARRAY **id) override
	{
		*id = nullptr; // the host's
		return S_OK;
	}
	HRESULT STDMETHODCALLTYPE get_BoundingRectangle(UiaRect *r) override
	{
		*r = {}; // the host's
		return S_OK;
	}
	HRESULT STDMETHODCALLTYPE GetEmbeddedFragmentRoots(SAFEARRAY **r) override
	{
		*r = nullptr;
		return S_OK;
	}
	HRESULT STDMETHODCALLTYPE SetFocus() override { return S_OK; }
	HRESULT STDMETHODCALLTYPE get_FragmentRoot(IRawElementProviderFragmentRoot **r) override
	{
		*r = this;
		AddRef();
		return S_OK;
	}

	// IRawElementProviderFragmentRoot
	HRESULT STDMETHODCALLTYPE ElementProviderFromPoint(double x, double y,
							   IRawElementProviderFragment **out) override;
	HRESULT STDMETHODCALLTYPE GetFocus(IRawElementProviderFragment **out) override;

private:
	std::atomic<ULONG> refs_{1};
	Host *host_;
};

// One item, by its key
class Element : public IRawElementProviderSimple,
		public IRawElementProviderFragment,
		public IInvokeProvider {
public:
	Element(Provider *root, std::string key) : root_(root), key_(std::move(key))
	{
		root_->AddRef();
	}
	~Element() { root_->Release(); }

	// IUnknown
	ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
	ULONG STDMETHODCALLTYPE Release() override
	{
		ULONG r = --refs_;
		if (!r)
			delete this;
		return r;
	}
	HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void **out) override
	{
		if (iid == __uuidof(IUnknown) || iid == __uuidof(IRawElementProviderSimple))
			*out = static_cast<IRawElementProviderSimple *>(this);
		else if (iid == __uuidof(IRawElementProviderFragment))
			*out = static_cast<IRawElementProviderFragment *>(this);
		else if (iid == __uuidof(IInvokeProvider))
			*out = static_cast<IInvokeProvider *>(this);
		else {
			*out = nullptr;
			return E_NOINTERFACE;
		}
		AddRef();
		return S_OK;
	}

	// IRawElementProviderSimple
	HRESULT STDMETHODCALLTYPE get_ProviderOptions(ProviderOptions *o) override
	{
		// UIA calls us on the window's thread (COM, STA: wWinMain), not its own
		*o = (ProviderOptions)(ProviderOptions_ServerSideProvider |
				       ProviderOptions_UseComThreading);
		return S_OK;
	}
	HRESULT STDMETHODCALLTYPE GetPatternProvider(PATTERNID id, IUnknown **p) override
	{
		*p = nullptr;
		const Item *i = root_->find(key_);
		if (i && id == UIA_InvokePatternId && i->role != Item::TEXT) {
			*p = static_cast<IInvokeProvider *>(this);
			AddRef();
		}
		return S_OK;
	}
	HRESULT STDMETHODCALLTYPE GetPropertyValue(PROPERTYID id, VARIANT *v) override
	{
		VariantInit(v);
		const Item *i = root_->find(key_);
		if (!i)
			return UIA_E_ELEMENTNOTAVAILABLE;
		switch (id) {
		case UIA_ControlTypePropertyId:
			*v = int_variant(i->role == Item::BUTTON  ? UIA_ButtonControlTypeId
					 : i->role == Item::TEXT ? UIA_TextControlTypeId
								 : UIA_ListItemControlTypeId);
			break;
		case UIA_NamePropertyId:
			*v = bstr_variant(i->name);
			break;
		case UIA_AutomationIdPropertyId:
			*v = bstr_variant(i->key);
			break;
		case UIA_IsKeyboardFocusablePropertyId:
			*v = bool_variant(i->focusable);
			break;
		case UIA_HasKeyboardFocusPropertyId:
			*v = bool_variant(root_->host()->focused() == key_ &&
					  GetFocus() == root_->host()->hwnd());
			break;
		case UIA_IsEnabledPropertyId:
			*v = bool_variant(i->enabled);
			break;
		case UIA_IsOffscreenPropertyId:
			*v = bool_variant(i->r.right <= i->r.left);
			break;
		case UIA_IsControlElementPropertyId:
		case UIA_IsContentElementPropertyId:
			*v = bool_variant(true);
			break;
		case UIA_LiveSettingPropertyId:
			if (i->live)
				*v = int_variant(Polite);
			break;
		}
		return S_OK;
	}
	HRESULT STDMETHODCALLTYPE get_HostRawElementProvider(IRawElementProviderSimple **p) override
	{
		*p = nullptr;
		return S_OK;
	}

	// IRawElementProviderFragment
	HRESULT STDMETHODCALLTYPE Navigate(NavigateDirection d,
					   IRawElementProviderFragment **out) override
	{
		*out = nullptr;
		Host *h = root_->host();
		if (!h)
			return UIA_E_ELEMENTNOTAVAILABLE;
		if (d == NavigateDirection_Parent) {
			*out = root_;
			root_->AddRef();
			return S_OK;
		}
		if (d != NavigateDirection_NextSibling && d != NavigateDirection_PreviousSibling)
			return S_OK; // no children
		auto &items = h->items();
		for (size_t n = 0; n < items.size(); n++) {
			if (items[n].key != key_)
				continue;
			if (d == NavigateDirection_NextSibling && n + 1 < items.size())
				*out = root_->element(items[n + 1].key);
			else if (d == NavigateDirection_PreviousSibling && n > 0)
				*out = root_->element(items[n - 1].key);
			break;
		}
		return S_OK;
	}
	HRESULT STDMETHODCALLTYPE GetRuntimeId(SAFEARRAY **id) override
	{
		int ids[] = {UiaAppendRuntimeId, key_id(key_)};
		*id = SafeArrayCreateVector(VT_I4, 0, 2);
		if (!*id)
			return E_OUTOFMEMORY;
		for (LONG n = 0; n < 2; n++)
			SafeArrayPutElement(*id, &n, &ids[n]);
		return S_OK;
	}
	HRESULT STDMETHODCALLTYPE get_BoundingRectangle(UiaRect *r) override
	{
		const Item *i = root_->find(key_);
		if (!i)
			return UIA_E_ELEMENTNOTAVAILABLE;
		RECT s = root_->screen(i->r);
		*r = {(double)s.left, (double)s.top, (double)(s.right - s.left), (double)(s.bottom - s.top)};
		return S_OK;
	}
	HRESULT STDMETHODCALLTYPE GetEmbeddedFragmentRoots(SAFEARRAY **r) override
	{
		*r = nullptr;
		return S_OK;
	}
	HRESULT STDMETHODCALLTYPE SetFocus() override
	{
		const Item *i = root_->find(key_);
		if (!i)
			return UIA_E_ELEMENTNOTAVAILABLE;
		if (i->focusable)
			root_->host()->focus(key_);
		return S_OK;
	}
	HRESULT STDMETHODCALLTYPE get_FragmentRoot(IRawElementProviderFragmentRoot **r) override
	{
		*r = root_;
		root_->AddRef();
		return S_OK;
	}

	// IInvokeProvider
	HRESULT STDMETHODCALLTYPE Invoke() override
	{
		const Item *i = root_->find(key_);
		if (!i)
			return UIA_E_ELEMENTNOTAVAILABLE;
		if (!i->enabled)
			return UIA_E_ELEMENTNOTENABLED;
		root_->host()->invoke(key_);
		return S_OK;
	}

private:
	std::atomic<ULONG> refs_{1};
	Provider *root_;
	std::string key_;
};

Element *Provider::element(const std::string &key)
{
	return find(key) ? new Element(this, key) : nullptr;
}

HRESULT Provider::Navigate(NavigateDirection d, IRawElementProviderFragment **out)
{
	*out = nullptr;
	if (!host_)
		return UIA_E_ELEMENTNOTAVAILABLE;
	auto &items = host_->items();
	if (items.empty())
		return S_OK;
	if (d == NavigateDirection_FirstChild)
		*out = element(items.front().key);
	else if (d == NavigateDirection_LastChild)
		*out = element(items.back().key);
	return S_OK;
}

HRESULT Provider::ElementProviderFromPoint(double x, double y, IRawElementProviderFragment **out)
{
	*out = nullptr;
	if (!host_)
		return UIA_E_ELEMENTNOTAVAILABLE;
	// the last first: what is on another (a row's remove) comes after it
	auto &items = host_->items();
	for (auto i = items.rbegin(); i != items.rend(); ++i) {
		RECT s = screen(i->r);
		if (x >= s.left && x < s.right && y >= s.top && y < s.bottom) {
			*out = element(i->key);
			break;
		}
	}
	return S_OK;
}

HRESULT Provider::GetFocus(IRawElementProviderFragment **out)
{
	*out = nullptr;
	if (host_ && !host_->focused().empty())
		*out = element(host_->focused());
	return S_OK;
}

LRESULT get_object(Host *h, Provider **root, WPARAM wp, LPARAM lp)
{
	if ((long)lp != UiaRootObjectId)
		return DefWindowProcW(h->hwnd(), WM_GETOBJECT, wp, lp);
	if (!*root)
		*root = new Provider(h);
	return UiaReturnRawElementProvider(h->hwnd(), wp, lp, *root);
}

void focus_changed(Provider *root, const std::string &key)
{
	if (!root || !UiaClientsAreListening())
		return;
	if (Element *e = root->element(key)) {
		UiaRaiseAutomationEvent(e, UIA_AutomationFocusChangedEventId);
		e->Release();
	}
}

void text_changed(Provider *root, const std::string &key)
{
	if (!root || !UiaClientsAreListening())
		return;
	if (Element *e = root->element(key)) {
		UiaRaiseAutomationEvent(e, UIA_LiveRegionChangedEventId);
		e->Release();
	}
}

void disconnect(Provider **root)
{
	if (!*root)
		return;
	HWND w = (*root)->host() ? (*root)->host()->hwnd() : nullptr;
	if (w)
		UiaReturnRawElementProvider(w, 0, 0, nullptr);
	UiaDisconnectProvider(*root);
	(*root)->detach();
	(*root)->Release();
	*root = nullptr;
}

} // namespace a11y
