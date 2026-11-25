/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef AMF_N26_TARGET_COORDINATOR_H
#define AMF_N26_TARGET_COORDINATOR_H
#include "n26-target-context.h"
#define AMF_N26_TARGET_SMF_STATE 67
typedef struct amf_n26_target_coordinator_s amf_n26_target_coordinator_t;
typedef enum {AMF_N26_COORD_PREPARING,AMF_N26_COORD_WAIT_RAN,
    AMF_N26_COORD_ACK_PENDING,AMF_N26_COORD_PREPARED,
    AMF_N26_COORD_COMMIT_PENDING,AMF_N26_COORD_WAIT_SOURCE,
    AMF_N26_COORD_ACTIVE,AMF_N26_COORD_UNKNOWN,
    AMF_N26_COORD_CANCEL_PENDING,AMF_N26_COORD_CANCELLED,
    AMF_N26_COORD_RAN_RELEASE_PENDING} amf_n26_target_coordinator_phase_t;
void amf_n26_target_coordinator_init(void);
void amf_n26_target_coordinator_final(void);
int amf_n26_target_parse_smf_routes(ogs_yaml_iter_t *parent);
bool amf_n26_target_add_smf_route(uint32_t pgw_addr,const char *api_root);
bool amf_n26_target_add_hr_smf_route(uint32_t pgw_addr,const char *visited_root,const char *home_root);
bool amf_n26_target_hr_routes(const amf_n26_handover_request_t *input);
/* On true ownership of input/plan transfers, including partial-send failure.
 * On false no request was sent and the caller retains both objects. */
bool amf_n26_target_coordinator_start(amf_ue_t *ue,amf_n26_handover_request_t *input,
    amf_n26_target_plan_t *plan,uint64_t generation,ogs_pool_id_t gtp_id);
void amf_n26_target_coordinator_free(amf_n26_target_coordinator_t *coordinator);
bool amf_n26_target_coordinator_removable(amf_ue_t *ue);
amf_n26_target_coordinator_phase_t amf_n26_target_coordinator_phase(const amf_ue_t *ue);
const char *amf_n26_target_coordinator_ref(const amf_ue_t *ue,unsigned member);
void amf_n26_target_coordinator_sbi_result(ogs_sbi_xact_t *xact,ogs_sbi_message_t *message);
bool amf_n26_target_coordinator_ack(amf_ue_t *ue,amf_gnb_t *gnb,const NGAP_HandoverRequestAcknowledge_t *ack);
bool amf_n26_target_coordinator_notify(amf_ue_t *ue,amf_gnb_t *gnb,const NGAP_HandoverNotify_t *notify);
void amf_n26_target_coordinator_ran_failure(amf_ue_t *ue);
void amf_n26_target_coordinator_ran_released(ran_ue_t *ran,bool confirmed);
void amf_n26_target_coordinator_complete_response(ogs_gtp_xact_t *xact,
    const ogs_gtp2_forward_relocation_complete_acknowledge_t *response);
int amf_n26_target_coordinator_status(ogs_sbi_stream_t *stream,ogs_sbi_message_t *message);
#endif
