/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Production rollback/ownership logic, explicit model lookups/transports.
 * Does not claim real HSS/S11/N4 admission or normal resource drain. */
#include "n26-target.h"
#include "mme-gtp-path.h"
#include "mme-fd-path.h"
static mme_ue_t owner;static enb_ue_t radio;static sgw_ue_t gateway;static mme_sess_t sessions[2];
static ogs_gtp_xact_t source_xact;static unsigned deletes,purges,replies,ue_removed,ran_removed;static bool removed[2];
static unsigned completions;static ogs_gtp_node_t peer;
static unsigned guti_allocations;static mme_m_tmsi_t identity_value=0x12345678;
mme_ue_t *__wrap_mme_ue_find_by_id(ogs_pool_id_t id);
enb_ue_t *__wrap_enb_ue_find_by_id(ogs_pool_id_t id);
sgw_ue_t *__wrap_sgw_ue_find_by_id(ogs_pool_id_t id);
mme_sess_t *__wrap_mme_sess_find_by_id(ogs_pool_id_t id);
void __wrap_mme_ue_remove(mme_ue_t *ue);
void __wrap_enb_ue_remove(enb_ue_t *ran);
void __wrap_mme_sess_remove(mme_sess_t *sess);
void __wrap_mme_s6a_send_pur(enb_ue_t *ran,mme_ue_t *ue);
int __wrap_mme_gtp_send_delete_session_request(enb_ue_t *ran,sgw_ue_t *sgw,mme_sess_t *sess,int action);
ogs_gtp_xact_t *__wrap_ogs_gtp_xact_find_by_id(ogs_pool_id_t id);
int __wrap_ogs_gtp_xact_update_tx(ogs_gtp_xact_t *xact,ogs_gtp2_header_t *header,ogs_pkbuf_t *packet);
int __wrap_ogs_gtp_xact_commit(ogs_gtp_xact_t *xact);
ogs_gtp_xact_t *__wrap_ogs_gtp_xact_local_create(ogs_gtp_node_t *node,ogs_gtp2_header_t *header,ogs_pkbuf_t *packet,
    void (*callback)(ogs_gtp_xact_t *,void *),void *data);
ogs_gtp_node_t *__wrap_ogs_n26_peer(void);
void __wrap_mme_ue_new_guti(mme_ue_t *ue);
#include "n26-target-coordinator.c"
#define CHECK(c) do {if(!(c)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c);return 1;}}while(0)
mme_ue_t *__wrap_mme_ue_find_by_id(ogs_pool_id_t id){return id==10 && !ue_removed ? &owner : NULL;}
enb_ue_t *__wrap_enb_ue_find_by_id(ogs_pool_id_t id){return id==30 && !ran_removed ? &radio : NULL;}
sgw_ue_t *__wrap_sgw_ue_find_by_id(ogs_pool_id_t id){return id==40 ? &gateway : NULL;}
mme_sess_t *__wrap_mme_sess_find_by_id(ogs_pool_id_t id){return id>=20 && id<=21 && !removed[id-20] ? &sessions[id-20] : NULL;}
void __wrap_mme_ue_remove(mme_ue_t *ue){ogs_assert(ue==&owner && mme_n26_target_removable(ue));mme_n26_target_coordinator_free(ue);ue_removed++;}
void __wrap_enb_ue_remove(enb_ue_t *ran){ogs_assert(ran==&radio);ran_removed++;}
void __wrap_mme_sess_remove(mme_sess_t *sess){ogs_assert(sess->id>=20 && sess->id<=21);removed[sess->id-20]=true;}
void __wrap_mme_s6a_send_pur(enb_ue_t *ran,mme_ue_t *ue){ogs_assert(ran==&radio && ue==&owner);purges++;}
int __wrap_mme_gtp_send_delete_session_request(enb_ue_t *ran,sgw_ue_t *sgw,mme_sess_t *sess,int action)
{
    ogs_assert(ran==&radio && sgw==&gateway && action==OGS_GTP_DELETE_N26_TARGET_PREPARATION);
    mme_n26_target_delete_sent(sess,101+sess->id-20);deletes++;return OGS_OK;
}
ogs_gtp_xact_t *__wrap_ogs_gtp_xact_find_by_id(ogs_pool_id_t id){return id==9000 ? &source_xact : NULL;}
int __wrap_ogs_gtp_xact_update_tx(ogs_gtp_xact_t *xact,ogs_gtp2_header_t *header,ogs_pkbuf_t *packet)
{
    ogs_gtp2_forward_relocation_response_t *r=ogs_calloc(1,sizeof(*r));
    ogs_assert(xact==&source_xact && header->type==OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE && header->teid==17);
    ogs_assert(ogs_tlv_parse_msg(r,&ogs_gtp2_tlv_desc_forward_relocation_response,packet,OGS_TLV_MODE_T1_L2_I1)==OGS_OK &&
        r->cause.presence && r->cause.data && ((ogs_gtp2_cause_t *)r->cause.data)->value==73 &&
        !r->sender_s_f_teid_for_control_plane.presence && !r->e_utran_transparent_container.presence);
    replies++;ogs_free(r);ogs_pkbuf_free(packet);return OGS_OK;
}
int __wrap_ogs_gtp_xact_commit(ogs_gtp_xact_t *xact){ogs_assert(xact==&source_xact);return OGS_OK;}
ogs_gtp_node_t *__wrap_ogs_n26_peer(void){return &peer;}
void __wrap_mme_ue_new_guti(mme_ue_t *ue)
{
    ogs_assert(ue==&owner && !ue->next.m_tmsi);guti_allocations++;
    ue->next.m_tmsi=&identity_value;ue->next.guti.mme_gid=2;ue->next.guti.mme_code=1;ue->next.guti.m_tmsi=identity_value;
}
ogs_gtp_xact_t *__wrap_ogs_gtp_xact_local_create(ogs_gtp_node_t *node,ogs_gtp2_header_t *header,ogs_pkbuf_t *packet,
    void (*callback)(ogs_gtp_xact_t *,void *),void *data)
{
    ogs_gtp2_forward_relocation_complete_notification_t r={0};
    ogs_assert(node==&peer && header->type==OGS_GTP2_FORWARD_RELOCATION_COMPLETE_NOTIFICATION_TYPE && header->teid==17 &&
        ogs_tlv_parse_msg(&r,&ogs_gtp2_tlv_desc_forward_relocation_complete_notification,packet,OGS_TLV_MODE_T1_L2_I1)==OGS_OK &&
        r.indication_flags.presence && r.indication_flags.len==sizeof(ogs_gtp2_indication_t));
    completions++;ogs_pkbuf_free(packet);source_xact.id=9000;source_xact.data=data;return &source_xact;
}
static void unused_timer(void *data){}
static int target_identity(void)
{
    struct mme_n26_target_coordinator_s *c=ogs_calloc(1,sizeof(*c));memset(&owner,0,sizeof(owner));owner.n26_target=c;guti_allocations=0;
    c->phase=T_WAIT_SOURCE;CHECK(!mme_n26_target_tau_identity(&owner) && !guti_allocations);
    c->phase=T_COMMITTED;CHECK(mme_n26_target_tau_identity(&owner) && guti_allocations==1 && owner.next.guti.m_tmsi==identity_value);
    owner.next.guti.m_tmsi=7;owner.next.guti.mme_gid=99;
    CHECK(mme_n26_target_tau_identity(&owner) && guti_allocations==1 && owner.next.guti.m_tmsi==identity_value && owner.next.guti.mme_gid==2);
    owner.current.m_tmsi=&identity_value;owner.current.guti=owner.next.guti;owner.next.m_tmsi=NULL;
    CHECK(!mme_n26_target_tau_identity(&owner) && guti_allocations==1);
    mme_n26_target_final();mme_n26_target_coordinator_free(&owner);return 0;
}
static int commit_result(bool partial)
{
    struct mme_n26_target_coordinator_s *c=ogs_calloc(1,sizeof(*c));mme_bearer_t b[2];
    ogs_gtp2_modify_bearer_response_t response={0};ogs_gtp2_cause_t cause={0};unsigned i;
    memset(b,0,sizeof(b));memset(&owner,0,sizeof(owner));memset(sessions,0,sizeof(sessions));memset(removed,0,sizeof(removed));ue_removed=completions=0;
    owner.id=10;owner.n26_target=c;sessions[0].id=20;sessions[0].mme_ue_id=10;
    c->ue_id=10;c->phase=T_SGW_COMMITTING;c->modify_id=88;c->count=1;c->member[0].sess_id=20;
    c->input=ogs_calloc(1,sizeof(*c->input));c->input->source_amf.teid=htobe32(17);
    c->timer=ogs_timer_add(ogs_app()->timer_mgr,unused_timer,NULL);CHECK(c->timer);ogs_list_add(&owner.sess_list,&sessions[0]);
    cause.value=16;response.cause.presence=1;response.cause.data=&cause;response.cause.len=sizeof(cause);
    for(i=0;i<2;i++) {
        ogs_gtp2_tlv_bearer_context_t *bc=&response.bearer_contexts_modified[i];b[i].ebi=5+i;b[i].sess_id=20;
        ogs_list_add(&sessions[0].bearer_list,&b[i]);bc->presence=1;bc->eps_bearer_id.presence=1;bc->eps_bearer_id.u8=5+i;
        bc->cause.presence=1;bc->cause.data=&cause;bc->cause.len=sizeof(cause);
    }
    if(partial)response.bearer_contexts_modified[1].presence=0;
    mme_n26_target_modified(&owner,999,&response,true);CHECK(!completions && c->phase==T_SGW_COMMITTING);
    mme_n26_target_modified(&owner,88,&response,true);
    CHECK(partial ? !completions && c->phase==T_UNKNOWN : completions==1 && c->phase==T_WAIT_SOURCE && c->complete_id==9000);
    mme_n26_target_final();mme_n26_target_coordinator_free(&owner);return 0;
}
static int exercise(unsigned mode)
{
    struct mme_n26_target_coordinator_s *c=ogs_calloc(1,sizeof(*c));ogs_diam_s6a_message_t pua={0};unsigned i;
    memset(&owner,0,sizeof(owner));memset(&radio,0,sizeof(radio));memset(&gateway,0,sizeof(gateway));memset(sessions,0,sizeof(sessions));
    memset(removed,0,sizeof(removed));deletes=purges=replies=ue_removed=ran_removed=0;mme_n26_target_init();
    owner.id=10;owner.enb_ue_id=30;owner.sgw_ue_id=40;owner.n26_target=c;radio.id=30;radio.mme_ue_id=10;
    c->ue_id=10;c->ran_id=30;c->n26_id=9000;c->s1_id=UINT32_C(0x80000001);radio.mme_ue_s1ap_id=c->s1_id;
    c->phase=T_WAIT_RAN;c->hss_registered=true;c->count=c->created=2;
    c->input=ogs_calloc(1,sizeof(*c->input));c->input->source_amf.teid=htobe32(17);
    c->timer=ogs_timer_add(ogs_app()->timer_mgr,unused_timer,NULL);CHECK(c->timer);
    ogs_hash_set(s1_targets,&c->s1_id,sizeof(c->s1_id),c);CHECK(mme_n26_target_find_s1(c->s1_id)==&radio);
    CHECK(!mme_n26_target_find_s1(c->s1_id+1));
    for(i=0;i<2;i++){sessions[i].id=20+i;sessions[i].mme_ue_id=10;c->member[i].sess_id=20+i;c->member[i].created=true;}
    if(mode>=3) {
        mme_enb_t enb={0};enb.id=50;radio.enb_id=50;radio.enb_ue_s1ap_id=70;
        c->phase=T_WAIT_RAN_RELEASE;
        mme_n26_target_ran_failure(&owner);CHECK(!deletes && !purges && c->phase==T_WAIT_RAN_RELEASE);
        CHECK(mme_n26_target_ran_released(&owner,&enb,c->s1_id+1,70) && !deletes);
        CHECK(mme_n26_target_ran_released(&owner,&enb,c->s1_id,71) && !deletes);
        enb.id=51;CHECK(mme_n26_target_ran_released(&owner,&enb,c->s1_id,70) && !deletes);enb.id=50;
        if(mode==4) {
            target_expired(c);CHECK(c->phase==T_UNKNOWN);
            CHECK(mme_n26_target_ran_released(&owner,&enb,c->s1_id,70) && !deletes && !purges && !replies);
            mme_n26_target_final();mme_n26_target_coordinator_free(&owner);return 0;
        }
        if(mode==5) {
            c->phase=T_COMMITTED;CHECK(!mme_n26_target_ran_released(&owner,&enb,c->s1_id,70) && !deletes);
            mme_n26_target_final();mme_n26_target_coordinator_free(&owner);return 0;
        }
        CHECK(mme_n26_target_ran_released(&owner,&enb,c->s1_id,70));
        CHECK(mme_n26_target_ran_released(&owner,&enb,c->s1_id,70) && deletes==2 && purges==1);
        mode=0;
    } else mme_n26_target_ran_failure(&owner);
    CHECK(deletes==2 && purges==1 && !replies && c->phase==T_ROLLBACK);
    mme_n26_target_ran_failure(&owner);CHECK(deletes==2 && purges==1);
    mme_n26_target_deleted(&sessions[0],999,true);CHECK(!removed[0] && c->pending_delete==2);
    mme_n26_target_deleted(&sessions[0],101,true);CHECK(removed[0] && c->pending_delete==1 && !replies);
    pua.result_code=mode==2 ? 5004 : ER_DIAMETER_SUCCESS;mme_n26_target_purged(&owner,&pua);
    CHECK(!replies && !ue_removed);
    mme_n26_target_deleted(&sessions[1],102,mode!=1);
    if(mode) {
        CHECK(c->phase==T_UNKNOWN && !replies && !ue_removed && owner.n26_target==c);
        CHECK(!mme_n26_target_removable(&owner) && mme_n26_target_find_s1(c->s1_id)==&radio);
        /* End only this local model; UNKNOWN is not a normal drain claim. */
        mme_n26_target_final();mme_n26_target_coordinator_free(&owner);
    } else CHECK(replies==1 && ue_removed==1 && ran_removed==1 && !owner.n26_target);
    mme_n26_target_final();return 0;
}
int main(void)
{
    ogs_pkbuf_config_t config;ogs_core_initialize();ogs_pkbuf_default_init(&config);ogs_pkbuf_default_create(&config);
    ogs_log_install_domain(&__mme_log_domain,"mme",OGS_LOG_WARN);ogs_log_install_domain(&__ogs_gtp_domain,"gtp",OGS_LOG_WARN);
    ogs_app()->timer_mgr=ogs_timer_mgr_create(8);ogs_local_conf()->time.message.duration=ogs_time_from_sec(10);
    CHECK(!exercise(0) && !exercise(1) && !exercise(2));CHECK(!commit_result(false) && !commit_result(true));
    CHECK(!exercise(3) && !exercise(4) && !exercise(5));
    CHECK(!target_identity());
    ogs_timer_mgr_destroy(ogs_app()->timer_mgr);ogs_app()->timer_mgr=NULL;
    ogs_pkbuf_default_destroy();ogs_core_terminate();puts("PASS target rollback ownership: all SGW deletions AND HSS purge before rejection; duplicates/wrong IDs/failures retain responsibility. Transports modeled only.");return 0;
}
