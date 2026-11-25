/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Production source-cleanup APIs, actual GTP/S11 builders/response handler;
 * lookups and transport results are local unit models, not live SGW/RAN. */
#include "n26.h"
#include "mme-gtp-path.h"
#include "mme-s11-build.h"
#include "mme-s11-handler.h"
#include "s1ap-path.h"
#define CHECK(c) do { if(!(c)) {fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c);return 1;} } while(0)
static mme_ue_t ue;static enb_ue_t radio;static sgw_ue_t sgw;
static mme_sess_t session[2];static mme_bearer_t bearer[2];static ogs_gtp_node_t peer;
static unsigned acks,deletes,releases,removed_ue,removed_radio;
static bool ue_live,radio_live;
mme_ue_t *__wrap_mme_ue_find_by_id(ogs_pool_id_t id);
enb_ue_t *__wrap_enb_ue_find_by_id(ogs_pool_id_t id);
sgw_ue_t *__wrap_sgw_ue_find_by_id(ogs_pool_id_t id);
mme_sess_t *__wrap_mme_sess_find_by_id(ogs_pool_id_t id);
mme_bearer_t *__wrap_mme_default_bearer_in_sess(mme_sess_t *sess);
int __wrap_ogs_gtp_xact_update_tx(ogs_gtp_xact_t *xact,ogs_gtp2_header_t *header,ogs_pkbuf_t *packet);
int __wrap_ogs_gtp_xact_commit(ogs_gtp_xact_t *xact);
int __wrap_mme_gtp_send_delete_session_request(enb_ue_t *r,sgw_ue_t *s,mme_sess_t *sess,int action);
int __wrap_s1ap_send_ue_context_release_command(enb_ue_t *r,S1AP_Cause_PR group,long cause,uint8_t action,ogs_time_t duration);
void __wrap_mme_ue_remove(mme_ue_t *u);
void __wrap_enb_ue_remove(enb_ue_t *r);
mme_ue_t *__wrap_mme_ue_find_by_id(ogs_pool_id_t id) {return ue_live && id==ue.id ? &ue : NULL;}
enb_ue_t *__wrap_enb_ue_find_by_id(ogs_pool_id_t id) {return radio_live && id==radio.id ? &radio : NULL;}
sgw_ue_t *__wrap_sgw_ue_find_by_id(ogs_pool_id_t id) {return id==sgw.id ? &sgw : NULL;}
mme_sess_t *__wrap_mme_sess_find_by_id(ogs_pool_id_t id)
{unsigned i;for(i=0;i<2;i++)if(id==session[i].id)return &session[i];return NULL;}
mme_bearer_t *__wrap_mme_default_bearer_in_sess(mme_sess_t *sess)
{return sess==&session[0] ? &bearer[0] : sess==&session[1] ? &bearer[1] : NULL;}
int __wrap_ogs_gtp_xact_update_tx(ogs_gtp_xact_t *xact,ogs_gtp2_header_t *header,ogs_pkbuf_t *packet)
{
    ogs_gtp2_forward_relocation_complete_acknowledge_t message={0};ogs_gtp2_cause_t cause={0};
    ogs_assert(header->type==OGS_GTP2_FORWARD_RELOCATION_COMPLETE_ACKNOWLEDGE_TYPE && header->teid==50);
    ogs_assert(ogs_tlv_parse_msg(&message,&ogs_gtp2_tlv_desc_forward_relocation_complete_acknowledge,packet,OGS_TLV_MODE_T1_L2_I1)==OGS_OK);
    ogs_assert(message.cause.presence && message.cause.len==sizeof(cause));memcpy(&cause,message.cause.data,sizeof(cause));
    ogs_assert(cause.value==OGS_GTP2_CAUSE_REQUEST_ACCEPTED);acks++;ogs_pkbuf_free(packet);return OGS_OK;
}
int __wrap_ogs_gtp_xact_commit(ogs_gtp_xact_t *xact) {return OGS_OK;}
int __wrap_mme_gtp_send_delete_session_request(enb_ue_t *r,sgw_ue_t *s,mme_sess_t *sess,int action)
{
    ogs_pkbuf_t *packet;ogs_gtp2_delete_session_request_t request={0};ogs_gtp2_indication_t indication={0};
    ogs_assert(r==&radio && s==&sgw && action==OGS_GTP_DELETE_N26_CONNECTED_SOURCE);
    packet=mme_s11_build_delete_session_request(OGS_GTP2_DELETE_SESSION_REQUEST_TYPE,sess,action);ogs_assert(packet);
    ogs_assert(ogs_tlv_parse_msg(&request,&ogs_gtp2_tlv_desc_delete_session_request,packet,OGS_TLV_MODE_T1_L2_I1)==OGS_OK);
    ogs_assert(request.linked_eps_bearer_id.presence && request.linked_eps_bearer_id.u8==(sess==&session[0] ? 5 : 6));
    ogs_assert(request.indication_flags.presence && request.indication_flags.len<=sizeof(indication));
    memcpy(&indication,request.indication_flags.data,request.indication_flags.len);
    ogs_assert(indication.scope_indication==1 && indication.operation_indication==0);
    ogs_pkbuf_free(packet);sess->n26_source_delete_xact=100+(sess==&session[1]);deletes++;return OGS_OK;
}
int __wrap_s1ap_send_ue_context_release_command(enb_ue_t *r,S1AP_Cause_PR group,long cause,uint8_t action,ogs_time_t duration)
{
    ogs_assert(r==&radio && group==S1AP_Cause_PR_radioNetwork && cause==S1AP_CauseRadioNetwork_successful_handover);
    ogs_assert(action==S1AP_UE_CTX_REL_N26_SOURCE_COMPLETE && !ue.n26_source_pending);
    radio.ue_ctx_rel_action=action;releases++;return OGS_OK;
}
void __wrap_mme_ue_remove(mme_ue_t *u)
{ogs_assert(u==&ue && session[0].n26_source_delete_confirmed && session[1].n26_source_delete_confirmed);removed_ue++;ue_live=false;}
void __wrap_enb_ue_remove(enb_ue_t *r)
{ogs_assert(r==&radio);removed_radio++;radio_live=false;}
static void initialize(void)
{
    unsigned i;memset(&ue,0,sizeof(ue));memset(&radio,0,sizeof(radio));memset(&sgw,0,sizeof(sgw));
    memset(session,0,sizeof(session));memset(bearer,0,sizeof(bearer));memset(&peer,0,sizeof(peer));
    acks=deletes=releases=removed_ue=removed_radio=0;ue_live=radio_live=true;
    ue.id=10;ue.enb_ue_id=20;ue.sgw_ue_id=30;ue.n26_remote_teid=50;ue.n26_handover_phase=MME_N26_HO_COMMAND_SENT;
    radio.id=20;radio.mme_ue_id=10;sgw.id=30;sgw.gnode=&peer;sgw.sgw_s11_teid=60;
    ogs_plmn_id_build(&ue.tai.plmn_id,460,88,2);ue.e_cgi.plmn_id=ue.tai.plmn_id;ue.tai.tac=1;
    for(i=0;i<2;i++) {
        session[i].id=40+i;session[i].mme_ue_id=10;
        bearer[i].ebi=5+i;bearer[i].sess_id=session[i].id;
        ogs_list_add(&ue.sess_list,&session[i]);
    }
}
static void respond(unsigned index,uint8_t status)
{
    ogs_gtp_xact_t xact={0};ogs_gtp2_delete_session_response_t response={0};ogs_gtp2_cause_t cause={0};
    xact.id=session[index].n26_source_delete_xact;xact.delete_action=OGS_GTP_DELETE_N26_CONNECTED_SOURCE;
    xact.data=OGS_UINT_TO_POINTER(session[index].id);xact.enb_ue_id=radio.id;
    cause.value=status;response.cause.presence=1;response.cause.data=&cause;response.cause.len=sizeof(cause);
    mme_s11_handle_delete_session_response(&xact,&ue,&response);
}
static int exercise(int ending)
{
    ogs_gtp_xact_t notify={0};initialize();notify.id=80;
    CHECK(!deletes && !releases && ogs_list_count(&ue.sess_list)==2);
    CHECK(mme_n26_source_complete(&ue,&notify)==OGS_OK);
    CHECK(acks==1 && deletes==2 && !releases && !removed_ue && ue.n26_source_pending==2);
    CHECK(ue.n26_handover_phase==MME_N26_HO_SOURCE_CLEANING && ogs_list_count(&ue.sess_list)==2);
    CHECK(mme_n26_source_complete(&ue,&notify)==OGS_OK);CHECK(acks==2 && deletes==2);
    if(ending==1) {
        respond(0,OGS_GTP2_CAUSE_CONTEXT_NOT_FOUND);
        CHECK(ue.n26_handover_phase==MME_N26_HO_UNKNOWN && ue.n26_source_pending==2);
        CHECK(!releases && !removed_ue && !removed_radio);return 0;
    }
    if(ending==2) {
        respond(0,OGS_GTP2_CAUSE_REQUEST_ACCEPTED);
        mme_n26_source_delete_timeout(&session[1],session[1].n26_source_delete_xact);
        CHECK(ue.n26_handover_phase==MME_N26_HO_UNKNOWN && ue.n26_source_pending==1 &&
            session[0].n26_source_delete_confirmed && !releases && !removed_ue);return 0;
    }
    respond(0,OGS_GTP2_CAUSE_REQUEST_ACCEPTED);CHECK(ue.n26_source_pending==1 && !releases);
    respond(0,OGS_GTP2_CAUSE_REQUEST_ACCEPTED);CHECK(ue.n26_source_pending==1 && !releases);
    respond(1,OGS_GTP2_CAUSE_REQUEST_ACCEPTED);
    CHECK(ue.n26_source_pending==0 && releases==1 && !removed_ue && !removed_radio);
    CHECK(ue.n26_handover_phase==MME_N26_HO_SOURCE_WAIT_S1 && ogs_list_count(&ue.sess_list)==2);
    if(ending==3) {
        mme_n26_source_s1_timeout(&radio);
        CHECK(ue.n26_handover_phase==MME_N26_HO_UNKNOWN && !removed_ue && !removed_radio);
    }
    CHECK(mme_n26_source_s1_complete(&ue,&radio));CHECK(removed_ue==1 && removed_radio==1);
    return 0;
}
int main(void)
{
    ogs_pkbuf_config_t config;ogs_core_initialize();ogs_pkbuf_default_init(&config);ogs_pkbuf_default_create(&config);
    ogs_log_install_domain(&__mme_log_domain,"mme",OGS_LOG_WARN);
    CHECK(!exercise(0));CHECK(!exercise(1));CHECK(!exercise(2));CHECK(!exercise(3));
    ogs_pkbuf_default_destroy();ogs_core_terminate();
    puts("PASS source cleanup component models: completion receipt, scope-only S11, all-PDN confirmation, matched S1 completion input and timeout retention");return 0;
}
