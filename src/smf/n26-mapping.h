/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SMF_N26_MAPPING_H
#define SMF_N26_MAPPING_H
#include "context.h"
/* A pending plan owns only newly reserved QFI nodes. The session operation
 * must pin the session/pool until the plan is applied or freed. */
typedef struct smf_n26_eps_mapping_plan_s {
    ogs_pool_id_t sess_id;
    uint64_t operation_generation;
    unsigned int count;
    bool applied;
    struct {
        ogs_pool_id_t bearer_id;
        uint8_t ebi, qfi, old_qfi;
        uint8_t *old_node, *reserved_node;
    } member[OGS_MAX_NUM_OF_BEARER];
} smf_n26_eps_mapping_plan_t;
smf_n26_eps_mapping_plan_t *smf_n26_eps_mapping_plan_new(smf_sess_t *sess);
bool smf_n26_eps_mapping_plan_apply(smf_sess_t *sess, smf_n26_eps_mapping_plan_t *plan);
void smf_n26_eps_mapping_plan_free(smf_sess_t *sess, smf_n26_eps_mapping_plan_t *plan);
#endif
