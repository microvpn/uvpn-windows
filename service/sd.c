/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: a security descriptor from its text (sd.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "sd.h"

#include <sddl.h>

bool sd_make(const wchar_t *sddl, SECURITY_ATTRIBUTES *sa)
{
	*sa = (SECURITY_ATTRIBUTES){.nLength = sizeof(*sa)};
	return ConvertStringSecurityDescriptorToSecurityDescriptorW(
		sddl, SDDL_REVISION_1, &sa->lpSecurityDescriptor, NULL);
}
