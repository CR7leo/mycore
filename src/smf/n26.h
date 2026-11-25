/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SMF_N26_H
#define SMF_N26_H
#include "context.h"
bool smf_n26_sbi(ogs_sbi_stream_t *stream, ogs_sbi_message_t *message);
bool smf_n26_gtp(smf_sess_t *sess, ogs_gtp_xact_t *xact, ogs_gtp2_message_t *message);
bool smf_n26_import_start(smf_sess_t *sess, ogs_sbi_stream_t *stream);
void smf_n26_policy_updated(smf_sess_t *sess, bool success);
void smf_n26_pfcp_done(smf_sess_t *sess, ogs_pfcp_xact_t *xact,
        ogs_pfcp_session_modification_response_t *response);
bool smf_n26_prepare(smf_sess_t *sess);
bool smf_n26_set_visited_uri(smf_sess_t *sess,const char *uri);
bool smf_n26_home_dnn_matches(smf_sess_t *sess,const char *dnn);
bool smf_n26_operation_begin(smf_sess_t *sess, bool to_eps);
bool smf_n26_operation_busy(smf_sess_t *sess);
void smf_n26_operation_unknown(smf_sess_t *sess, const char *reason);
void smf_n26_operation_deadline(smf_sess_t *sess, uint64_t generation);
void smf_n26_operation_free(smf_sess_t *sess);
bool smf_n26_hr_export(smf_sess_t *sess, OpenAPI_pdu_session_created_data_t *data);
bool smf_n26_hr_store(smf_sess_t *sess, OpenAPI_pdu_session_created_data_t *data);
bool smf_n26_hr_cache_mapping(smf_sess_t *sess,const ogs_nas_mapped_eps_bearer_contexts_t *mapped);
void smf_n26_send_created(smf_sess_t *sess, ogs_sbi_stream_t *stream);
bool smf_n26_hr_fill_create(smf_sess_t *sess, OpenAPI_pdu_session_create_data_t *data);
void smf_n26_hr_delete_done(smf_sess_t *sess, ogs_pfcp_xact_t *xact,
        ogs_pfcp_session_deletion_response_t *response);
void smf_n26_hr_import_failed(smf_sess_t *sess, int status, bool source_unchanged);
int smf_n26_pco(smf_sess_t *sess, uint8_t *buffer, const uint8_t *source, int length);
void smf_n26_mapped_eps(smf_sess_t *sess, ogs_nas_mapped_eps_bearer_contexts_t *mapped,
        uint8_t *buffer);
#define SMF_N26_MAPPED_EPS_MAX_LEN 4096
bool smf_n26_encode_mapped_eps(smf_sess_t *sess,smf_bearer_t *const *members,unsigned count,bool remove,
        ogs_nas_mapped_eps_bearer_contexts_t *mapped,uint8_t *buffer,size_t capacity);
uint8_t smf_n26_validate_mapped_delete(smf_sess_t *sess,
        ogs_nas_mapped_eps_bearer_contexts_t *mapped);
bool smf_n26_apply_mapped_command(smf_sess_t *sess,
        ogs_nas_mapped_eps_bearer_contexts_t *mapped);
#endif
