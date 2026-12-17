// SPDX-License-Identifier: MPL-2.0
// uvpn-service: the DNS block with WFP; see wfp.h.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include <winsock2.h>
#include <windows.h>
#include <initguid.h> // defines the FWPM_* GUIDs here
#include <fwpmu.h>
#include <objbase.h>

#include "wfp.h"

namespace {

// Within our sublayer the permit outweighs the block; the sublayer itself
// gets the highest weight, so it is evaluated first.  A block from any
// sublayer overrides other sublayers' (soft) permits.
constexpr UINT8 WEIGHT_PERMIT = 15, WEIGHT_BLOCK = 1;

DWORD add_filter(HANDLE engine, const GUID &sublayer, const GUID &layer, bool permit,
		 FWPM_FILTER_CONDITION0 *cond, const wchar_t *name)
{
	FWPM_FILTER0 f = {};
	f.displayData.name = (wchar_t *)name;
	f.layerKey = layer;
	f.subLayerKey = sublayer;
	f.action.type = permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
	f.weight.type = FWP_UINT8;
	f.weight.uint8 = permit ? WEIGHT_PERMIT : WEIGHT_BLOCK;
	f.numFilterConditions = 1;
	f.filterCondition = cond;
	UINT64 id;
	return FwpmFilterAdd0(engine, &f, nullptr, &id);
}

} // namespace

DWORD DnsBlock::on(const NET_LUID &luid)
{
	off();

	// each step timed: BFE serialises changes, and another's can hold ours
	ULONGLONG t = GetTickCount64();
	auto lap = [&](const char *what) {
		ULONGLONG now = GetTickCount64();
		timing_ += (timing_.empty() ? "" : ", ") + std::string(what) + " " +
			   std::to_string(now - t) + " ms";
		t = now;
	};
	timing_.clear();
	FWPM_SESSION0 session = {};
	session.flags = FWPM_SESSION_FLAG_DYNAMIC;
	HANDLE engine;
	DWORD err = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine);
	lap("engine");
	if (err != ERROR_SUCCESS)
		return err;

	// BFE makes up the key for a zero one
	FWPM_SUBLAYER0 sub = {};
	sub.displayData.name = (wchar_t *)L"uvpn DNS block";
	sub.weight = 0xFFFF;
	err = CoCreateGuid(&sub.subLayerKey) == S_OK ? FwpmSubLayerAdd0(engine, &sub, nullptr)
						     : ERROR_OUTOFMEMORY;
	lap("sublayer");

	UINT64 luid64 = luid.Value;
	FWPM_FILTER_CONDITION0 on_adapter = {};
	on_adapter.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
	on_adapter.matchType = FWP_MATCH_EQUAL;
	on_adapter.conditionValue.type = FWP_UINT64;
	on_adapter.conditionValue.uint64 = &luid64;

	FWPM_FILTER_CONDITION0 dns = {};
	dns.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
	dns.matchType = FWP_MATCH_EQUAL;
	dns.conditionValue.type = FWP_UINT16;
	dns.conditionValue.uint16 = 53;

	// a resolver on this machine (127.0.0.1, ::1): its own upstream
	// queries are what the block judges, not ours to it
	FWPM_FILTER_CONDITION0 loopback = {};
	loopback.fieldKey = FWPM_CONDITION_FLAGS;
	loopback.matchType = FWP_MATCH_FLAGS_ALL_SET;
	loopback.conditionValue.type = FWP_UINT32;
	loopback.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;

	const GUID *layers[] = {&FWPM_LAYER_ALE_AUTH_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V6};
	for (const GUID *layer : layers) {
		if (err == ERROR_SUCCESS)
			err = add_filter(engine, sub.subLayerKey, *layer, true, &on_adapter,
					 L"uvpn: permit DNS in the tunnel");
		if (err == ERROR_SUCCESS)
			err = add_filter(engine, sub.subLayerKey, *layer, true, &loopback,
					 L"uvpn: permit DNS on this machine");
		if (err == ERROR_SUCCESS)
			err = add_filter(engine, sub.subLayerKey, *layer, false, &dns,
					 L"uvpn: block DNS outside the tunnel");
		lap(layer == layers[0] ? "IPv4 filters" : "IPv6 filters");
	}

	if (err != ERROR_SUCCESS) {
		FwpmEngineClose0(engine); // removes what was added
		return err;
	}
	engine_ = engine;
	return NO_ERROR;
}

void DnsBlock::off()
{
	if (engine_) {
		FwpmEngineClose0(engine_);
		engine_ = nullptr;
	}
}
