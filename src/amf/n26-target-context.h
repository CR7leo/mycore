/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef AMF_N26_TARGET_CONTEXT_H
#define AMF_N26_TARGET_CONTEXT_H
#include "n26-target.h"
typedef struct amf_n26_target_context_s amf_n26_target_context_t;
typedef enum {
    AMF_N26_TARGET_BOUND, AMF_N26_TARGET_NGAP_SENT,
    AMF_N26_TARGET_RAN_ADMITTED, AMF_N26_TARGET_CONTEXT_UNKNOWN,
    AMF_N26_TARGET_RAN_PARTIAL
} amf_n26_target_context_phase_t;
/* Bridge for an already authorized target UE with established mapped security
 * and an associated target RAN. It does NOT obtain subscription/security data
 * or manufacture that authorization. On success the UE owns plan; on failure
 * the caller still owns it and every remote preparation reference. */
amf_n26_target_context_t *amf_n26_target_context_bind(amf_ue_t *ue,ran_ue_t *ran,
        const amf_n26_handover_request_t *input,amf_n26_target_plan_t *plan,
        ogs_sbi_client_t *const *selected_smf,uint64_t generation);
/* Explicit process/context teardown, never evidence of remote cancellation. */
void amf_n26_target_context_free(amf_n26_target_context_t *context);
amf_n26_target_context_phase_t amf_n26_target_context_phase(const amf_n26_target_context_t *context);
int amf_n26_target_context_send(amf_n26_target_context_t *context);
bool amf_n26_target_context_ack(amf_n26_target_context_t *context,amf_gnb_t *gnb,
        const NGAP_HandoverRequestAcknowledge_t *ack,uint64_t generation);
/* Valid full member accounting with both admitted and explicitly failed PDNs.
 * Only publishes the owned RAN ID for release; no source success or SMF ACK. */
bool amf_n26_target_context_partial_ack(amf_n26_target_context_t *context,amf_gnb_t *gnb,
        const NGAP_HandoverRequestAcknowledge_t *ack,uint64_t generation);
/* Builds the actual multipart request; the dispatcher must bind its transaction
 * to this generation/member and retain ownership until all responses confirm.
 * No source success, COMPLETED or resource deletion is implied by this API. */
ogs_sbi_request_t *amf_n26_target_context_ack_request(amf_n26_target_context_t *context,
        unsigned member,uint64_t generation);
ogs_pkbuf_t *amf_n26_target_context_container_copy(const amf_n26_target_context_t *context);
#endif
