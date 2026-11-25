/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SMF_N26_NATIVE_H
#define SMF_N26_NATIVE_H
#include "context.h"
#define SMF_N26_NATIVE_FLAG ((uint64_t)1<<36)
#define SMF_N26_NATIVE_UECM_REGISTER 0x44U
#define SMF_N26_NATIVE_SDM_CHANGE 0x46U
typedef struct {
    ogs_pool_id_t sess_id;
    uint64_t generation;
} smf_n26_native_uecm_token_t;
smf_n26_native_uecm_token_t *smf_n26_native_uecm_token_new(smf_sess_t *sess);
void smf_n26_native_uecm_token_free(void *token);
void smf_n26_native_uecm_result(smf_sess_t *sess,uint64_t generation,int status);
bool smf_n26_native_sdm_pending(smf_sess_t *sess);
void smf_n26_native_sdm_result(smf_sess_t *sess,uint64_t generation,ogs_sbi_message_t *message);
bool smf_n26_native_sbi(ogs_sbi_stream_t *stream, ogs_sbi_message_t *message);
bool smf_n26_native_gtp(smf_sess_t *sess,ogs_gtp_xact_t *xact,ogs_gtp2_message_t *message);
bool smf_n26_native_policy(smf_sess_t *sess, bool success);
void smf_n26_native_pfcp(smf_sess_t *sess, ogs_pfcp_xact_t *xact,
        const ogs_pfcp_session_modification_response_t *response);
bool smf_n26_native_free(smf_sess_t *sess);
smf_sess_t *smf_n26_native_find_ref(const char *reference);
smf_sess_t *smf_n26_native_find_home_ref(const char *reference);
#endif
