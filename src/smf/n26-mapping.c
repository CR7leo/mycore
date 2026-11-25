/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26-mapping.h"

static bool mapping_owner(smf_sess_t *sess, bool publish)
{
    return sess && sess->epc && sess->n26 && sess->psi &&
        sess->n26_operation && sess->n26_operation->owner_sess_id==sess->id &&
        !sess->n26_operation->to_eps && sess->n26_operation->generation &&
        sess->n26_operation->phase==(publish ? SMF_N26_OP_N4_PENDING : SMF_N26_OP_PREPARING);
}

static smf_bearer_t *mapping_member(smf_sess_t *sess, ogs_pool_id_t id)
{
    smf_bearer_t *bearer;
    ogs_list_for_each(&sess->bearer_list,bearer)
        if (bearer->id==id && bearer->sess_id==sess->id) return bearer;
    return NULL;
}

void smf_n26_eps_mapping_plan_free(smf_sess_t *sess, smf_n26_eps_mapping_plan_t *plan)
{
    unsigned int i;
    if (!plan) return;
    if (!sess || sess->id!=plan->sess_id) {
        ogs_error("N26 QFI reservation retained: session owner does not match");
        return;
    }
    for (i=0;i<plan->count;i++)
        if (plan->member[i].reserved_node)
            ogs_pool_free(&sess->qfi_pool,plan->member[i].reserved_node);
    ogs_free(plan);
}

smf_n26_eps_mapping_plan_t *smf_n26_eps_mapping_plan_new(smf_sess_t *sess)
{
    smf_n26_eps_mapping_plan_t *plan;
    smf_bearer_t *bearer;
    unsigned int used_ebi=0, i, j;
    uint64_t used_qfi=0;
    if (!mapping_owner(sess,false)) return NULL;
    plan=ogs_calloc(1,sizeof(*plan)); plan->sess_id=sess->id;
    plan->operation_generation=sess->n26_operation->generation;
    /* Check every original member before reserving anything. EBI comes from
     * EPS; this direction never allocates a replacement EBI or changes TFT. */
    ogs_list_for_each(&sess->bearer_list,bearer) {
        i=plan->count;
        if (i==OGS_MAX_NUM_OF_BEARER || !bearer->id || bearer->sess_id!=sess->id ||
            bearer->qos_remove_pending || bearer->ebi<5 || bearer->ebi>15 ||
            (used_ebi&(1u<<bearer->ebi))) goto fail;
        for (j=0;j<i;j++)
            if (plan->member[j].bearer_id==bearer->id) goto fail;
        if (bearer->qfi_node) {
            if (!bearer->qfi || bearer->qfi>OGS_MAX_QOS_FLOW_ID ||
                *bearer->qfi_node!=bearer->qfi || (used_qfi&(1ULL<<bearer->qfi))) goto fail;
            used_qfi|=1ULL<<bearer->qfi;
        } else if (bearer->qfi) goto fail;
        used_ebi|=1u<<bearer->ebi;
        plan->member[i].bearer_id=bearer->id;
        plan->member[i].ebi=bearer->ebi;
        plan->member[i].qfi=plan->member[i].old_qfi=bearer->qfi;
        plan->member[i].old_node=bearer->qfi_node;
        plan->count++;
    }
    if (!plan->count) goto fail;
    for (i=0;i<plan->count;i++) {
        uint8_t *node;
        if (plan->member[i].old_node) continue;
        ogs_pool_alloc(&sess->qfi_pool,&node);
        if (!node) goto fail;
        plan->member[i].reserved_node=node;
        if (!*node || *node>OGS_MAX_QOS_FLOW_ID || (used_qfi&(1ULL<<*node))) goto fail;
        plan->member[i].qfi=*node;
        used_qfi|=1ULL<<*node;
    }
    return plan;
fail:
    smf_n26_eps_mapping_plan_free(sess,plan); return NULL;
}

bool smf_n26_eps_mapping_plan_apply(smf_sess_t *sess, smf_n26_eps_mapping_plan_t *plan)
{
    smf_bearer_t *member[OGS_MAX_NUM_OF_BEARER];
    unsigned int i;
    if (!plan || plan->applied || !mapping_owner(sess,true) || sess->id!=plan->sess_id ||
        sess->n26_operation->generation!=plan->operation_generation ||
        ogs_list_count(&sess->bearer_list)!=plan->count) return false;
    for (i=0;i<plan->count;i++) {
        member[i]=mapping_member(sess,plan->member[i].bearer_id);
        if (!member[i] || member[i]->qos_remove_pending || member[i]->ebi!=plan->member[i].ebi ||
            member[i]->qfi!=plan->member[i].old_qfi || member[i]->qfi_node!=plan->member[i].old_node)
            return false;
    }
    /* All members still belong to this operation. Publishing QFI metadata
     * does not itself switch a FAR, rewrite a QER or report handover success. */
    for (i=0;i<plan->count;i++) {
        if (plan->member[i].reserved_node) {
            member[i]->qfi_node=plan->member[i].reserved_node;
            member[i]->qfi=plan->member[i].qfi;
            plan->member[i].reserved_node=NULL;
        }
    }
    plan->applied=true;
    return true;
}
