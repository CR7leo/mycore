/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef AMF_N26_H
#define AMF_N26_H
#include "context.h"
#include "ogs-gtp.h"
/* Library headers select their own log domain. Keep AMF callers in the AMF
 * domain even when context.h was already included before this header. */
#undef OGS_LOG_DOMAIN
#define OGS_LOG_DOMAIN __amf_log_domain
int amf_n26_open(void);
bool amf_n26_registration(amf_ue_t *ue, ogs_nas_5gs_registration_request_t *req);
bool amf_n26_registration_accept(amf_ue_t *ue);
void amf_n26_retrieved(amf_sess_t *sess, ogs_sbi_message_t *message);
void amf_n26_created(amf_sess_t *sess, ogs_sbi_message_t *message);
void amf_n26_cleanup(amf_ue_t *ue, int status);
#define AMF_N26_CLEANUP_STATE 63
#define AMF_N26_VSMF_RELEASE_STATE 64
void amf_n26_vsmf_released(amf_sess_t *sess, int status);
void amf_n26_fail_session(amf_sess_t *sess);
/* Detached, owned input for EPS-to-5GS handover preparation. No live UE or
 * session is changed while the complete received context is validated. */
typedef struct amf_n26_handover_request_s {
    char imsi[OGS_MAX_IMSI_BCD_LEN+1];
    ogs_plmn_id_t home_plmn, target_plmn;
    uint32_t target_gnb_id, target_tac;
    uint8_t target_gnb_bits;
    ogs_gtp2_f_teid_t source_mme, source_sgw;
    ogs_gtp2_n26_mm_context_t security;
    unsigned int pdn_count, bearer_count;
    ogs_pkbuf_t *transparent;
    ogs_pkbuf_t *pdn[OGS_MAX_NUM_OF_SESS];
} amf_n26_handover_request_t;
amf_n26_handover_request_t *amf_n26_parse_forward_relocation_request(
        const ogs_gtp2_forward_relocation_request_t *request, uint8_t *cause);
void amf_n26_handover_request_free(amf_n26_handover_request_t *request);
void amf_n26_handle_forward_relocation_request(ogs_gtp_xact_t *xact,
        const ogs_gtp2_forward_relocation_request_t *request);
#define AMF_N26_NR_RETRIEVE_STATE 65
#define AMF_N26_NR_CANCEL_STATE 68
void amf_n26_nr_init(void);
void amf_n26_nr_final(void);
bool amf_n26_nr_removable(amf_ue_t *ue);
bool amf_n26_nr_session_removable(amf_sess_t *sess);
void amf_n26_nr_sbi_result(ogs_sbi_xact_t *xact,ogs_sbi_message_t *message);
bool amf_n26_pack_eps_target(const NGAP_TargetID_t *target, uint8_t wire[9]);
ogs_pkbuf_t *amf_n26_build_nr_relocation(amf_ue_t *ue,
        const ogs_gtp2_f_teid_t *sender, const uint8_t target[9],
        const ogs_pkbuf_t *container);
int amf_n26_nr_handover_required(ran_ue_t *source, const NGAP_TargetID_t *target,
        const NGAP_Cause_t *cause, const NGAP_SourceToTarget_TransparentContainer_t *container);
void amf_n26_nr_retrieved(amf_sess_t *sess, ogs_sbi_message_t *message);
void amf_n26_nr_response(amf_ue_t *ue, ogs_gtp_xact_t *xact,
        const ogs_gtp2_forward_relocation_response_t *response);
ogs_pkbuf_t *amf_n26_nr_command(ran_ue_t *ran,const ogs_tlv_octet_t *container,uint32_t count);
void amf_n26_nr_source_complete(amf_ue_t *ue,ogs_gtp_xact_t *xact);
void amf_n26_nr_source_ran_complete(ran_ue_t *ran);
void amf_n26_nr_source_ran_timeout(ran_ue_t *ran);
#endif
