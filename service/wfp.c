/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: the DNS block with WFP (wfp.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include <winsock2.h>
#include <windows.h>
#include <initguid.h> /* defines the FWPM_* GUIDs here */
#include <fwpmu.h>
#include <objbase.h>

#include <stdio.h>
#include <string.h>

#include "wfp.h"

/* Within our sublayer the permit outweighs the block; the sublayer itself
 * gets the highest weight, so it is evaluated first.  A block from any
 * sublayer overrides other sublayers' (soft) permits. */
#define WEIGHT_PERMIT 15
#define WEIGHT_BLOCK  1

static DWORD add_filter(HANDLE engine, const GUID *sublayer, const GUID *layer, BOOL permit,
			FWPM_FILTER_CONDITION0 *cond, const wchar_t *name)
{
	FWPM_FILTER0 f = {0};
	UINT64 id;

	f.displayData.name = (wchar_t *)name;
	f.layerKey = *layer;
	f.subLayerKey = *sublayer;
	f.action.type = permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
	f.weight.type = FWP_UINT8;
	f.weight.uint8 = permit ? WEIGHT_PERMIT : WEIGHT_BLOCK;
	f.numFilterConditions = 1;
	f.filterCondition = cond;
	return FwpmFilterAdd0(engine, &f, NULL, &id);
}

/* "what N ms" after what @timing has, for the time since *@t */
static void lap(char *timing, size_t len, const char *what, ULONGLONG *t)
{
	ULONGLONG now = GetTickCount64();
	size_t used = strlen(timing);

	snprintf(timing + used, len - used, "%s%s %llu ms", used ? ", " : "", what,
		 (unsigned long long)(now - *t));
	*t = now;
}

DWORD dns_block_on(HANDLE *engine, NET_LUID luid, char *timing, size_t timing_len)
{
	FWPM_SESSION0 session = {0};
	FWPM_SUBLAYER0 sub = {0};
	FWPM_FILTER_CONDITION0 on_adapter = {0}, dns = {0}, loopback = {0};
	const GUID *layers[] = {&FWPM_LAYER_ALE_AUTH_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V6};
	UINT64 luid64 = luid.Value;
	ULONGLONG t = GetTickCount64();
	HANDLE e;
	DWORD err;

	dns_block_off(engine);
	timing[0] = '\0';

	session.flags = FWPM_SESSION_FLAG_DYNAMIC;
	err = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &e);
	lap(timing, timing_len, "engine", &t);
	if (err != ERROR_SUCCESS)
		return err;

	/* BFE makes up the key for a zero one */
	sub.displayData.name = (wchar_t *)L"uvpn DNS block";
	sub.weight = 0xFFFF;
	err = CoCreateGuid(&sub.subLayerKey) == S_OK ? FwpmSubLayerAdd0(e, &sub, NULL)
						     : ERROR_OUTOFMEMORY;
	lap(timing, timing_len, "sublayer", &t);

	on_adapter.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
	on_adapter.matchType = FWP_MATCH_EQUAL;
	on_adapter.conditionValue.type = FWP_UINT64;
	on_adapter.conditionValue.uint64 = &luid64;

	dns.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
	dns.matchType = FWP_MATCH_EQUAL;
	dns.conditionValue.type = FWP_UINT16;
	dns.conditionValue.uint16 = 53;

	/* a resolver on this machine (127.0.0.1, ::1): its own upstream
	 * queries are what the block judges, not ours to it */
	loopback.fieldKey = FWPM_CONDITION_FLAGS;
	loopback.matchType = FWP_MATCH_FLAGS_ALL_SET;
	loopback.conditionValue.type = FWP_UINT32;
	loopback.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;

	for (int i = 0; i < 2; i++) {
		if (err == ERROR_SUCCESS)
			err = add_filter(e, &sub.subLayerKey, layers[i], TRUE, &on_adapter,
					 L"uvpn: permit DNS in the tunnel");
		if (err == ERROR_SUCCESS)
			err = add_filter(e, &sub.subLayerKey, layers[i], TRUE, &loopback,
					 L"uvpn: permit DNS on this machine");
		if (err == ERROR_SUCCESS)
			err = add_filter(e, &sub.subLayerKey, layers[i], FALSE, &dns,
					 L"uvpn: block DNS outside the tunnel");
		lap(timing, timing_len, i ? "IPv6 filters" : "IPv4 filters", &t);
	}

	if (err != ERROR_SUCCESS) {
		FwpmEngineClose0(e); /* removes what was added */
		return err;
	}
	*engine = e;
	return NO_ERROR;
}

void dns_block_off(HANDLE *engine)
{
	if (*engine) {
		FwpmEngineClose0(*engine);
		*engine = NULL;
	}
}
