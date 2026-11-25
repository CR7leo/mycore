/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26-mapping.h"
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c); return 1; } } while (0)
int main(void)
{
    smf_sess_t sess={0}; smf_bearer_t bearer[3];
    smf_n26_operation_t operation={0}; smf_n26_eps_mapping_plan_t *plan;
    ogs_pfcp_qer_t voice_qer={0}; int i, available;
    memset(bearer,0,sizeof(bearer));
    ogs_core_initialize(); ogs_log_install_domain(&__smf_log_domain,"smf",OGS_LOG_WARN);
    sess.id=10; sess.epc=sess.n26=true; sess.psi=5; sess.n26_operation=&operation;
    operation.owner_sess_id=10; operation.phase=SMF_N26_OP_PREPARING;
    operation.generation=1;
    ogs_pool_create(&sess.qfi_pool,4); ogs_pool_sequence_id_generate(&sess.qfi_pool);
    for (i=0;i<3;i++) {
        bearer[i].id=20+i; bearer[i].sess_id=10; bearer[i].ebi=5+i;
        if(i<2) ogs_list_add(&sess.bearer_list,&bearer[i]);
    }
    ogs_pool_alloc(&sess.qfi_pool,&bearer[0].qfi_node); CHECK(bearer[0].qfi_node);
    bearer[0].qfi=*bearer[0].qfi_node;
    bearer[1].qer=&voice_qer; voice_qer.gbr.uplink=voice_qer.gbr.downlink=64000;
    available=sess.qfi_pool.avail;
    plan=smf_n26_eps_mapping_plan_new(&sess); CHECK(plan && plan->count==2);
    CHECK(sess.qfi_pool.avail==available-1 && !bearer[1].qfi && !bearer[1].qfi_node);
    CHECK(plan->member[1].qfi && plan->member[1].qfi!=bearer[0].qfi);
    CHECK(!smf_n26_eps_mapping_plan_apply(&sess,plan) && !bearer[1].qfi);
    operation.phase=SMF_N26_OP_N4_PENDING; operation.generation=2;
    CHECK(!smf_n26_eps_mapping_plan_apply(&sess,plan) && !bearer[1].qfi);
    operation.generation=1;
    /* A later/reused bearer cannot receive the original operation's mapping. */
    bearer[1].id=99;
    CHECK(!smf_n26_eps_mapping_plan_apply(&sess,plan) && !bearer[1].qfi);
    smf_n26_eps_mapping_plan_free(&sess,plan); CHECK(sess.qfi_pool.avail==available);
    bearer[1].id=21;
    operation.phase=SMF_N26_OP_PREPARING;
    plan=smf_n26_eps_mapping_plan_new(&sess); CHECK(plan);
    operation.phase=SMF_N26_OP_N4_PENDING;
    CHECK(smf_n26_eps_mapping_plan_apply(&sess,plan));
    CHECK(bearer[1].qfi_node && bearer[1].qfi==*bearer[1].qfi_node && bearer[1].ebi==6);
    CHECK(!voice_qer.qfi && voice_qer.gbr.uplink==64000 && voice_qer.gbr.downlink==64000);
    CHECK(!smf_n26_eps_mapping_plan_apply(&sess,plan));
    smf_n26_eps_mapping_plan_free(&sess,plan); CHECK(sess.qfi_pool.avail==available-1);
    ogs_pool_free(&sess.qfi_pool,bearer[1].qfi_node); ogs_pool_free(&sess.qfi_pool,bearer[0].qfi_node);
    bearer[0].qfi_node=bearer[1].qfi_node=NULL; bearer[0].qfi=bearer[1].qfi=0;
    ogs_pool_destroy(&sess.qfi_pool);
    operation.phase=SMF_N26_OP_PREPARING;
    /* Exhaustion after the first reservation must release the whole plan. */
    ogs_pool_create(&sess.qfi_pool,2); ogs_pool_sequence_id_generate(&sess.qfi_pool);
    ogs_pool_alloc(&sess.qfi_pool,&bearer[0].qfi_node); bearer[0].qfi=*bearer[0].qfi_node;
    ogs_list_add(&sess.bearer_list,&bearer[2]); available=sess.qfi_pool.avail;
    CHECK(!smf_n26_eps_mapping_plan_new(&sess));
    CHECK(sess.qfi_pool.avail==available && !bearer[1].qfi_node && !bearer[2].qfi_node);
    bearer[1].qos_remove_pending=true; CHECK(!smf_n26_eps_mapping_plan_new(&sess));
    CHECK(sess.qfi_pool.avail==available); bearer[1].qos_remove_pending=false;
    operation.phase=SMF_N26_OP_UNKNOWN; CHECK(!smf_n26_eps_mapping_plan_new(&sess));
    CHECK(sess.qfi_pool.avail==available);
    ogs_pool_free(&sess.qfi_pool,bearer[0].qfi_node); ogs_pool_destroy(&sess.qfi_pool);
    ogs_core_terminate(); puts("PASS EPS-to-NR QFI reservations are atomic; source EBI/GBR and stale member ownership retained");return 0;
}
