/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: what a request on the GUI's pipe is answered
 * (common/proto.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_ANSWER_H
#define UVPN_ANSWER_H

#include "control.h"
#include "provider.h"
#include "text.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The reply to @req, of the user @who, into the empty @reply.  @req is NUL-
 * terminated after its @len bytes, and changed as it is read */
void answer(char *req, size_t len, struct who who, struct control *control,
	    struct provider *provider, struct text *reply);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_ANSWER_H */
