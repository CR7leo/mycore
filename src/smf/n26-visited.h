/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SMF_N26_VISITED_H
#define SMF_N26_VISITED_H
#include "context.h"
#define SMF_N26_VISITED_STATE 0x45
#define SMF_N26_VISITED_FLAG (UINT64_C(1)<<37)
typedef struct {ogs_pool_id_t sess_id;uint64_t generation;} smf_n26_visited_token_t;
bool smf_n26_visited_sbi(ogs_sbi_stream_t *stream,ogs_sbi_message_t *message);
smf_sess_t *smf_n26_visited_find_ref(const char *reference);
void smf_n26_visited_free(smf_sess_t *sess);
void smf_n26_visited_bind_pfcp(smf_sess_t *sess,ogs_pfcp_xact_t *xact);
bool smf_n26_visited_pfcp(smf_sess_t *sess,ogs_pfcp_xact_t *xact,ogs_pfcp_message_t *message);
bool smf_n26_visited_timeout(smf_sess_t *sess,ogs_pfcp_xact_t *xact);
bool smf_n26_visited_deadline(smf_sess_t *sess,uint64_t generation);
smf_n26_visited_token_t *smf_n26_visited_token_new(smf_sess_t *sess);
void smf_n26_visited_token_free(void *token);
void smf_n26_visited_result(smf_sess_t *sess,const smf_n26_visited_token_t *token,ogs_sbi_message_t *message);
#endif
