/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef MME_N26_TARGET_H
#define MME_N26_TARGET_H
#include "n26.h"

/* Owned reverse-direction input. No live UE/SGW/S1 resources are allocated by
 * parsing. PGW endpoints always remain those of the original home anchor. */
typedef struct mme_n26_target_request_s {
    char imsi[OGS_MAX_IMSI_BCD_LEN+1];
    ogs_plmn_id_t home_plmn,target_plmn;
    uint32_t target_enb_id;
    uint16_t target_tac;
    uint8_t source_cause_group,source_cause_value;
    bool home_routed;
    ogs_gtp2_f_teid_t source_amf;
    ogs_gtp2_n26_mm_context_t security;
    unsigned pdn_count,bearer_count;
    uint64_t ambr_ul,ambr_dl;
    ogs_pkbuf_t *pdn[OGS_MAX_NUM_OF_SESS],*transparent;
} mme_n26_target_request_t;
typedef struct {
    uint8_t ebi;
    ogs_gtp2_f_teid_t uplink; /* confirmed target SGW S1-U, wire byte order */
} mme_n26_target_s1_bearer_t;

mme_n26_target_request_t *mme_n26_target_parse(
    const ogs_gtp2_forward_relocation_request_t *request,uint8_t *cause);
void mme_n26_target_free(mme_n26_target_request_t *request);
/* Caller must first confirm target S11/SGW preparation for EVERY EBI. These
 * pure encoders cannot be used as evidence of that remote preparation. */
ogs_pkbuf_t *mme_n26_target_s1_request(const mme_n26_target_request_t *request,
    uint32_t mme_id,const mme_n26_target_s1_bearer_t *bearers,unsigned count);
void mme_n26_target_receive(ogs_gtp_xact_t *xact,
    const ogs_gtp2_forward_relocation_request_t *request);
void mme_n26_target_init(void);
void mme_n26_target_final(void);
bool mme_n26_target_removable(mme_ue_t *ue);
void mme_n26_target_coordinator_free(mme_ue_t *ue);
bool mme_n26_target_begin(ogs_gtp_xact_t *xact,mme_n26_target_request_t *request,uint8_t *cause);
enb_ue_t *mme_n26_target_find_s1(uint32_t id);
bool mme_n26_target_local_capacity(unsigned pdns,unsigned bearers,bool existing_ue);
void mme_n26_target_subscribed(mme_ue_t *ue,ogs_diam_s6a_message_t *message,uint8_t cause);
void mme_n26_target_purged(mme_ue_t *ue,ogs_diam_s6a_message_t *message);
void mme_n26_target_create_sent(mme_sess_t *sess,ogs_pool_id_t id);
void mme_n26_target_delete_sent(mme_sess_t *sess,ogs_pool_id_t id);
void mme_n26_target_created(mme_sess_t *sess,ogs_pool_id_t id,
    const ogs_gtp2_create_session_response_t *response,bool matched);
void mme_n26_target_deleted(mme_sess_t *sess,ogs_pool_id_t id,bool accepted);
void mme_n26_target_gtp_timeout(mme_sess_t *sess);
void mme_n26_target_ran_failure(mme_ue_t *ue);
bool mme_n26_target_ran_released(mme_ue_t *ue,mme_enb_t *enb,
    uint32_t mme_id,uint32_t enb_id);
void mme_n26_target_unimplemented_ack(mme_ue_t *ue);
void mme_n26_target_ack(mme_ue_t *ue,mme_enb_t *enb,ogs_s1ap_message_t *message);
void mme_n26_target_notify(mme_ue_t *ue,mme_enb_t *enb,ogs_s1ap_message_t *message);
void mme_n26_target_modify_sent(mme_ue_t *ue,ogs_pool_id_t id);
void mme_n26_target_modified(mme_ue_t *ue,ogs_pool_id_t id,const ogs_gtp2_modify_bearer_response_t *response,bool matched);
void mme_n26_target_modify_timeout(mme_ue_t *ue);
void mme_n26_target_complete_response(ogs_gtp_xact_t *xact,const ogs_gtp2_forward_relocation_complete_acknowledge_t *response);
bool mme_n26_target_tau_identity(mme_ue_t *ue);
#endif
