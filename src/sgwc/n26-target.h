/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SGWC_N26_TARGET_H
#define SGWC_N26_TARGET_H
#include "context.h"
bool sgwc_n26_preparation_indicated(const ogs_gtp2_create_session_request_t *request);
bool sgwc_n26_preparation_valid(const ogs_gtp2_create_session_request_t *request);
#endif
