/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef AMF_N26_TARGET_H
#define AMF_N26_TARGET_H
#include "n26.h"
typedef struct amf_n26_target_plan_s amf_n26_target_plan_t;
typedef enum {AMF_N26_TARGET_PREPARING,AMF_N26_TARGET_READY,AMF_N26_TARGET_UNKNOWN} amf_n26_target_phase_t;
/* Caller supplies authorized per-PDN slices. This detached component neither
 * fetches subscription data nor allocates a live UE, RAN or remote resource. */
amf_n26_target_plan_t *amf_n26_target_plan_new(const amf_n26_handover_request_t *input,
        const ogs_s_nssai_t *slices);
void amf_n26_target_plan_free(amf_n26_target_plan_t *plan);
OpenAPI_sm_context_create_data_t *amf_n26_target_create_data(const amf_n26_target_plan_t *plan,
        unsigned member,const char *amf_id,const ogs_guami_t *guami,const char *callback);
/* Caller must bind the response to its selected SMF/member/generation. This
 * validates all normal N2 mappings; retained refs remain cleanup ownership
 * evidence on failure. Freeing a plan is not remote cleanup confirmation. */
bool amf_n26_target_created(amf_n26_target_plan_t *plan,unsigned member,ogs_sbi_message_t *response);
amf_n26_target_phase_t amf_n26_target_phase(const amf_n26_target_plan_t *plan);
const char *amf_n26_target_ref(const amf_n26_target_plan_t *plan,unsigned member);
const char *amf_n26_target_conflicting_ref(const amf_n26_target_plan_t *plan,unsigned member);
uint8_t amf_n26_target_psi(const amf_n26_target_plan_t *plan,unsigned member);
ogs_pkbuf_t *amf_n26_target_n2_copy(const amf_n26_target_plan_t *plan,unsigned member);
unsigned amf_n26_target_count(const amf_n26_target_plan_t *plan);
const char *amf_n26_target_dnn(const amf_n26_target_plan_t *plan,unsigned member);
const ogs_s_nssai_t *amf_n26_target_slice(const amf_n26_target_plan_t *plan,unsigned member);
bool amf_n26_target_input_matches(const amf_n26_target_plan_t *plan,
        const amf_n26_handover_request_t *input);
#endif
