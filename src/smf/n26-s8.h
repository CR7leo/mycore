/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SMF_N26_S8_H
#define SMF_N26_S8_H
#include "context.h"
bool smf_n26_s8_prepare(smf_sess_t *sess,smf_bearer_t *only);
bool smf_n26_s8_is_pdr(smf_sess_t *sess,const ogs_pfcp_pdr_t *pdr);
bool smf_n26_s8_assigned(smf_sess_t *sess);
OpenAPI_list_t *smf_n26_s8_eps_info(smf_sess_t *sess,bool modified_only);
void smf_n26_s8_free_info(OpenAPI_list_t *list);
typedef struct smf_n26_s8_delta_s smf_n26_s8_delta_t;
smf_n26_s8_delta_t *smf_n26_s8_delta_new(smf_sess_t *sess,OpenAPI_list_t *info,const uint8_t qfi[16]);
bool smf_n26_s8_cache_created(smf_sess_t *sess,OpenAPI_pdu_session_created_data_t *data);
void smf_n26_s8_delta_publish(smf_sess_t *sess,smf_n26_s8_delta_t *delta);
ogs_pkbuf_t *smf_n26_s8_visited_context(smf_sess_t *sess);
bool smf_n26_s8_mapped_pdn(const ogs_gtp2_tlv_pdn_connection_t *pdn,
    ogs_nas_mapped_eps_bearer_contexts_t *mapped,uint8_t *buffer,size_t capacity);
OpenAPI_list_t *smf_visited_qos_merge(OpenAPI_list_t *current,
    OpenAPI_list_t *changes,OpenAPI_list_t *releases);
#endif
