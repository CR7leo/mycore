/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Actual Forward Relocation handler, AMF master response/timeout paths, context
 * pools, SBI transaction ownership and GTP/JSON codecs. Configured HPLMN,
 * discovery transport and GTP transport are normal positive fixtures.
 * This admission-only stage deliberately ends Cause68, not a handover PASS. */
#include "n26-target-ingress.h"
#include "n26-mapped.h"
#include "n26-target-coordinator.h"
#include "ngap-handler.h"
#include "nnrf-handler.h"
#include "event.h"
#include "sbi-path.h"
#include "ngap-build.h"
int detached_component_main(void);
#define main detached_component_main
#include "amf-target-plan-test.c"
#undef main
int __wrap_ogs_n26_home_plmn(const char *imsi,ogs_plmn_id_t *plmn);
int __wrap_ogs_sbi_discover_and_send(ogs_sbi_xact_t *xact);
ogs_gtp_xact_t *__wrap_ogs_gtp_xact_find_by_id(ogs_pool_id_t id);
int __wrap_ogs_gtp_xact_update_tx(ogs_gtp_xact_t *xact,ogs_gtp2_header_t *h,ogs_pkbuf_t *packet);
int __wrap_ogs_gtp_xact_commit(ogs_gtp_xact_t *xact);
bool __wrap_ogs_sbi_send_request_to_client(ogs_sbi_client_t *client,ogs_sbi_client_cb_f cb,ogs_sbi_request_t *request,void *data);
int __wrap_ngap_send_to_ran_ue(ran_ue_t *ran,ogs_pkbuf_t *packet);
int __wrap_ngap_send_handover_preparation_failure(ran_ue_t *ran,NGAP_Cause_t *cause);
int __real_ngap_send_handover_preparation_failure(ran_ue_t *ran,NGAP_Cause_t *cause);
int __wrap_ngap_send_ran_ue_context_release_command(ran_ue_t *ran,NGAP_Cause_PR group,long cause,uint8_t action,ogs_time_t duration);
int __real_ngap_send_ran_ue_context_release_command(ran_ue_t *ran,NGAP_Cause_PR group,long cause,uint8_t action,ogs_time_t duration);
ogs_gtp_node_t *__wrap_ogs_n26_peer(void);
ogs_sockaddr_t *__wrap_ogs_n26_address(void);
ogs_gtp_xact_t *__wrap_ogs_gtp_xact_local_create(ogs_gtp_node_t *node,ogs_gtp2_header_t *h,ogs_pkbuf_t *packet,
    void (*cb)(ogs_gtp_xact_t *,void *),void *data);
static ogs_gtp_xact_t gtp;
static ogs_gtp_xact_t completion;
static ogs_gtp_node_t peer_model;
static ogs_sockaddr_t n26_address;
static bool coordinator_mode;
static bool nr_source_mode;
static bool target_release_dispatch_fail;
static unsigned nr_queries,nr_cancels,nr_relocations;
static ogs_pkbuf_t *sent_ngap;
static unsigned creates,acks,commit_posts,commit_responses,source_notifications,cancel_posts;
static ogs_pool_id_t target_pending[2];
static void (*completion_timeout)(ogs_gtp_xact_t *,void *);
static ogs_pool_id_t pending,owner_id;
static unsigned queries,replies,commits;static uint8_t last_cause;
static bool subscribed_at_reply;
int __wrap_ogs_n26_home_plmn(const char *imsi,ogs_plmn_id_t *plmn)
{ogs_assert(!strncmp(imsi,"46088",5));ogs_plmn_id_build(plmn,460,88,2);return OGS_OK;}
int __wrap_ogs_sbi_discover_and_send(ogs_sbi_xact_t *xact)
{
    if(nr_source_mode) {
        amf_sess_t *sess=amf_sess_find_by_id(xact->sbi_object_id);unsigned member;
        amf_sbi_xact_ctx_t *context=xact->user_data;
        ogs_assert(sess && context && context->n26_generation && context->ran_ue_id==sess->ran_ue_id);
        member=sess->psi==5 ? 0 : 1;ogs_assert(!target_pending[member]);target_pending[member]=xact->id;
        if(xact->state==AMF_N26_NR_RETRIEVE_STATE)nr_queries++;
        else {ogs_assert(xact->state==AMF_N26_NR_CANCEL_STATE);nr_cancels++;}
        return OGS_OK;
    }
    ogs_assert(xact->state==AMF_N26_TARGET_SDM_STATE && xact->user_data && !pending);
    ogs_assert(xact->service_name==OpenAPI_service_name_nudm_sdm && xact->sbi_object->type==OGS_SBI_OBJ_UE_TYPE);
    ogs_assert(!strcmp(xact->request->h.method,OGS_SBI_HTTP_METHOD_GET));
    ogs_assert(!strcmp(xact->request->h.resource.component[1],queries ? OGS_SBI_RESOURCE_NAME_SMF_SELECT_DATA : OGS_SBI_RESOURCE_NAME_AM_DATA));
    pending=xact->id;owner_id=xact->sbi_object_id;queries++;return OGS_OK;
}
ogs_gtp_xact_t *__wrap_ogs_gtp_xact_find_by_id(ogs_pool_id_t id)
{return id==gtp.id ? &gtp : (coordinator_mode || nr_source_mode) && id==completion.id ? &completion : NULL;}
ogs_gtp_node_t *__wrap_ogs_n26_peer(void){return &peer_model;}
ogs_sockaddr_t *__wrap_ogs_n26_address(void){return &n26_address;}
int __wrap_ogs_gtp_xact_update_tx(ogs_gtp_xact_t *xact,ogs_gtp2_header_t *h,ogs_pkbuf_t *packet)
{
    ogs_gtp2_forward_relocation_response_t *r=ogs_calloc(1,sizeof(*r));amf_ue_t *ue=amf_ue_find_by_id(owner_id);
    ogs_assert(xact==&gtp && h->type==OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE && h->teid==77 && !replies);
    ogs_assert(ogs_tlv_parse_msg(r,&ogs_gtp2_tlv_desc_forward_relocation_response,packet,OGS_TLV_MODE_T1_L2_I1)==OGS_OK);
    ogs_assert(r->cause.presence && r->cause.len>=2);
    last_cause=((ogs_gtp2_cause_t *)r->cause.data)->value;
    if(coordinator_mode) {
        if(cancel_posts)ogs_assert(last_cause==OGS_GTP2_CAUSE_NO_RESOURCES_AVAILABLE && cancel_posts==2 &&
            !acks && !commit_posts && !r->sender_s_f_teid_for_control_plane.presence);
        else ogs_assert(last_cause==OGS_GTP2_CAUSE_REQUEST_ACCEPTED && acks==2 && !commit_posts &&
            r->sender_s_f_teid_for_control_plane.presence && r->e_utran_transparent_container.presence &&
            ((uint8_t *)r->e_utran_transparent_container.data)[0]==3);
    } else ogs_assert(last_cause!=OGS_GTP2_CAUSE_REQUEST_ACCEPTED && !r->sender_s_f_teid_for_control_plane.presence);
    if(ue && ue->n26_ingress) {
        subscribed_at_reply=amf_n26_target_ingress_phase(ue->n26_ingress)==AMF_N26_INGRESS_SUBSCRIBED;
        ogs_assert(!ue->n26_target && !ogs_list_count(&ue->sess_list));
        ogs_assert(subscribed_at_reply ? (ue->security_context_available && ue->n26_mapped && ue->dl_count==1 && ue->nhcc==1) :
            (!ue->security_context_available && !ue->n26_mapped));
        if(subscribed_at_reply)ogs_assert(queries==2 && ue->ue_ambr.uplink==1000000 && ue->ue_ambr.downlink==2000000 &&
            ue->num_of_msisdn==1 && !strcmp(ue->msisdn[0],"19200000001") && ue->slice[0].num_of_session==2);
    }
    replies++;ogs_free(r);ogs_pkbuf_free(packet);return OGS_OK;
}
int __wrap_ogs_gtp_xact_commit(ogs_gtp_xact_t *xact)
{ogs_assert(xact==&gtp || ((coordinator_mode || nr_source_mode) && xact==&completion));commits++;return OGS_OK;}
ogs_gtp_xact_t *__wrap_ogs_gtp_xact_local_create(ogs_gtp_node_t *node,ogs_gtp2_header_t *h,ogs_pkbuf_t *packet,
    void (*cb)(ogs_gtp_xact_t *,void *),void *data)
{
    if(nr_source_mode) {
        ogs_gtp2_forward_relocation_request_t *r=ogs_calloc(1,sizeof(*r));ogs_gtp2_n26_mm_context_t security;
        ogs_assert(node==&peer_model && h->type==OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE && !nr_relocations);
        ogs_assert(ogs_tlv_parse_msg(r,&ogs_gtp2_tlv_desc_forward_relocation_request,packet,OGS_TLV_MODE_T1_L2_I1)==OGS_OK &&
            r->target_identification.len==9 && r->mme_sgsn_amf_ue_eps_pdn_connections[1].presence &&
            r->mme_sgsn_amf_ue_eps_pdn_connections[0].bearer_contexts[1].presence &&
            ogs_gtp2_parse_n26_mm_context(&security,&r->mme_sgsn_amf_ue_mm_context)==OGS_OK && security.dl_count==17);
        completion.id=18000;completion.data=data;completion_timeout=cb;nr_relocations++;
        ogs_free(r);ogs_pkbuf_free(packet);return &completion;
    }
    ogs_assert(coordinator_mode && node==&peer_model && h->type==OGS_GTP2_FORWARD_RELOCATION_COMPLETE_NOTIFICATION_TYPE &&
        h->teid==77 && commit_responses==2 && !source_notifications);
    completion.id=18000;completion.data=data;completion_timeout=cb;source_notifications++;
    ogs_pkbuf_free(packet);return &completion;
}
int __wrap_ngap_send_to_ran_ue(ran_ue_t *ran,ogs_pkbuf_t *packet)
{
    ogs_assert((coordinator_mode || nr_source_mode) && ran->amf_ue_id==owner_id && !sent_ngap && (nr_source_mode || creates==2));
    sent_ngap=packet;return OGS_OK;
}
int __wrap_ngap_send_handover_preparation_failure(ran_ue_t *ran,NGAP_Cause_t *cause)
{
    if(!nr_source_mode)return __real_ngap_send_handover_preparation_failure(ran,cause);
    return __wrap_ngap_send_to_ran_ue(ran,ngap_build_handover_preparation_failure(ran,cause));
}
int __wrap_ngap_send_ran_ue_context_release_command(ran_ue_t *ran,NGAP_Cause_PR group,long cause,uint8_t action,ogs_time_t duration)
{
    ogs_pkbuf_t *packet;
    if(!coordinator_mode || action!=NGAP_UE_CTX_REL_N26_TARGET_CANCEL)
        return __real_ngap_send_ran_ue_context_release_command(ran,group,cause,action,duration);
    /* Network transport only is modeled; retain the real NGAP encoder. */
    ogs_assert(!duration);ran->ue_ctx_rel_action=action;
    packet=ngap_build_ue_context_release_command(ran,group,cause);ogs_assert(packet);
    if(target_release_dispatch_fail){ogs_pkbuf_free(packet);return OGS_ERROR;}
    return __wrap_ngap_send_to_ran_ue(ran,packet);
}
bool __wrap_ogs_sbi_send_request_to_client(ogs_sbi_client_t *client,ogs_sbi_client_cb_f cb,ogs_sbi_request_t *request,void *data)
{
    ogs_sbi_message_t m={0};unsigned i;ogs_pool_id_t id=OGS_POINTER_TO_UINT(data);ogs_sbi_xact_t *xact=ogs_sbi_xact_find_by_id(id);
    ogs_assert(coordinator_mode && client && cb==ogs_sbi_client_handler && xact && xact->state==AMF_N26_TARGET_SMF_STATE);
    ogs_assert(ogs_sbi_parse_request(&m,request)==OGS_OK && !strcmp(m.h.method,OGS_SBI_HTTP_METHOD_POST));
    if(m.SmContextCreateData) {
        ogs_assert(!replies && !sent_ngap && m.SmContextCreateData->ho_state==OpenAPI_ho_state_PREPARING &&
            !m.SmContextCreateData->is_pdu_session_id && m.SmContextCreateData->sm_context_status_uri && m.SmContextCreateData->gpsi);
        i=!strcmp(m.SmContextCreateData->dnn,"ims") ? 0 : 1;creates++;
    } else {
        ogs_assert(m.SmContextUpdateData && m.h.resource.component[1]);i=strstr(m.h.resource.component[1],"ho-1-") ? 0 : 1;
        if(m.SmContextUpdateData->ho_state==OpenAPI_ho_state_PREPARED) {
            ogs_assert(!replies && m.SmContextUpdateData->n2_sm_info_type==OpenAPI_n2_sm_info_type_HANDOVER_REQ_ACK);acks++;
        } else if(m.SmContextUpdateData->ho_state==OpenAPI_ho_state_CANCELLED) {
            ogs_assert(!replies && !acks && !commit_posts);cancel_posts++;
        } else {
            ogs_assert(replies==1 && m.SmContextUpdateData->ho_state==OpenAPI_ho_state_COMPLETED &&
                m.SmContextUpdateData->ue_location && m.SmContextUpdateData->ue_location->nr_location);
            commit_posts++;
        }
    }
    ogs_assert(!target_pending[i]);target_pending[i]=id;ogs_sbi_message_free(&m);return true;
}

static ogs_pkbuf_t *request_packet(void)
{
    amf_n26_handover_request_t input={0};amf_n26_target_plan_t *plan=plan_input_fixture(true,&input);
    ogs_gtp2_message_t *m=ogs_calloc(1,sizeof(*m));ogs_gtp2_forward_relocation_request_t *r=&m->forward_relocation_request;
    ogs_gtp2_f_teid_t mme={0},sgw={0};ogs_gtp2_n26_mm_context_t security={0};
    ogs_pkbuf_t *packet;uint8_t imsi[8],target[12]={5},mm[OGS_GTP2_N26_MM_CONTEXT_MAX_LEN],radio[]={3,0x40,3,0,0x11};
    uint8_t tft[]={0x21,0x31,0,5,0x30,17,0x40,0x9c,0x40};ogs_nas_plmn_id_t plmn;int len;unsigned i;
    ogs_assert(plan);amf_n26_target_plan_free(plan);
    ogs_bcd_to_buffer(input.imsi,imsi,&len);r->imsi.presence=1;r->imsi.data=imsi;r->imsi.len=len;
    mme.ipv4=sgw.ipv4=1;mme.teid=htobe32(77);sgw.teid=htobe32(42);
    mme.addr=htobe32(0x7f000015);sgw.addr=htobe32(0x7f000003);
    mme.interface_type=OGS_GTP2_F_TEID_S10_MME_GTP_C;sgw.interface_type=OGS_GTP2_F_TEID_S11_S4_SGW_GTP_C;
    r->sender_s_f_teid_for_control_plane.presence=1;r->sender_s_f_teid_for_control_plane.data=&mme;r->sender_s_f_teid_for_control_plane.len=9;
    r->sgw_s11_s4_ip_address_and_teid_for_control_plane.presence=1;r->sgw_s11_s4_ip_address_and_teid_for_control_plane.data=&sgw;r->sgw_s11_s4_ip_address_and_teid_for_control_plane.len=9;
    security.ksi=1;security.integrity_algorithm=2;security.eps_context_type=1;security.nh_present=true;security.ncc=2;
    security.ue_capability_len=security.nr_capability_len=2;security.ue_capability[0]=security.nr_capability[0]=0xe0;
    security.ue_capability[1]=security.nr_capability[1]=0x60;memset(security.kasme,0x12,32);memset(security.nh,0x21,32);
    ogs_assert(ogs_gtp2_build_n26_mm_context(&r->mme_sgsn_amf_ue_mm_context,&security,mm,sizeof(mm))>0);
    ogs_nas_from_plmn_id(&plmn,&input.target_plmn);memcpy(target+1,&plmn,3);target[4]=22;target[7]=0x40;target[11]=1;
    r->target_identification.presence=1;r->target_identification.data=target;r->target_identification.len=sizeof(target);
    r->e_utran_transparent_container.presence=1;r->e_utran_transparent_container.data=radio;r->e_utran_transparent_container.len=sizeof(radio);
    for(i=0;i<2;i++)ogs_assert(ogs_gtp2_n26_unpack_pdn(&r->mme_sgsn_amf_ue_eps_pdn_connections[i],input.pdn[i])==OGS_OK);
    r->mme_sgsn_amf_ue_eps_pdn_connections[0].bearer_contexts[1].tft.data=tft;
    r->mme_sgsn_amf_ue_eps_pdn_connections[0].bearer_contexts[1].tft.len=sizeof(tft);
    m->h.type=OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE;packet=ogs_gtp2_build_msg(m);
    ogs_free(m);
    for(i=0;i<2;i++)ogs_pkbuf_free(input.pdn[i]);
    return packet;
}

static int deliver(ogs_fsm_t *master,const char *body,int status)
{
    ogs_sbi_xact_t *xact=ogs_sbi_xact_find_by_id(pending);ogs_sbi_response_t *response;amf_event_t e={0};
    ogs_pool_id_t id=pending;char *uri;
    CHECK(xact);uri=ogs_msprintf("http://127.0.0.12:7777/nudm-sdm/v2/%s/%s",
        xact->request->h.resource.component[0],xact->request->h.resource.component[1]);CHECK(uri);
    response=ogs_sbi_response_new();CHECK(response);response->status=status;
    response->h.uri=uri;response->h.method=ogs_strdup(OGS_SBI_HTTP_METHOD_GET);
    response->http.content=ogs_strdup(body);response->http.content_length=strlen(body);
    ogs_sbi_header_set(response->http.headers,OGS_SBI_CONTENT_TYPE,
        status==200 ? OGS_SBI_CONTENT_JSON_TYPE : OGS_SBI_CONTENT_PROBLEM_TYPE);
    e.h.id=OGS_EVENT_SBI_CLIENT;e.h.sbi.response=response;e.h.sbi.data=OGS_UINT_TO_POINTER(id);
    pending=0;ogs_fsm_dispatch(master,&e);CHECK(!ogs_sbi_xact_find_by_id(id));return 0;
}

static int exercise_ingress(ogs_fsm_t *master,unsigned mode)
{
    ogs_pkbuf_t *packet=request_packet();ogs_gtp2_message_t *message=ogs_calloc(1,sizeof(*message));
    amf_ue_t *ue;ogs_pool_id_t ue_id,ran_id;unsigned before=amf_sess_available();
    const char *am="{\"subscribedUeAmbr\":{\"uplink\":\"1 Mbps\",\"downlink\":\"2 Mbps\"},\"nssai\":{\"defaultSingleNssais\":[{\"sst\":1,\"sd\":\"000000\"}]},\"gpsis\":[\"msisdn-19200000001\"]}";
    const char *selection="{\"subscribedSnssaiInfos\":{\"1-000000\":{\"dnnInfos\":[{\"dnn\":\"ims\"},{\"dnn\":\"ctnet\"}]}}}";
    const char *partial="{\"subscribedSnssaiInfos\":{\"1-000000\":{\"dnnInfos\":[{\"dnn\":\"ims\"}]}}}";
    pending=owner_id=0;queries=replies=commits=0;subscribed_at_reply=false;memset(&gtp,0,sizeof(gtp));gtp.id=9000+mode;
    CHECK(packet && ogs_tlv_parse_msg(&message->forward_relocation_request,
        &ogs_gtp2_tlv_desc_forward_relocation_request,packet,OGS_TLV_MODE_T1_L2_I1)==OGS_OK);
    amf_n26_handle_forward_relocation_request(&gtp,&message->forward_relocation_request);
    ogs_free(message);ogs_pkbuf_free(packet);
    CHECK(queries==1 && pending && !replies);ue=amf_ue_find_by_id(owner_id);CHECK(ue && ue->n26_ingress);
    ue_id=ue->id;ran_id=ue->ran_ue_id;
    CHECK(!ue->security_context_available && !ogs_list_count(&ue->sess_list));
    if(mode==1)CHECK(!deliver(master,"{\"status\":404,\"cause\":\"USER_NOT_FOUND\"}",404));
    else if(mode==2) {
        amf_event_t e={0};ogs_pool_id_t id=pending;
        e.h.id=OGS_EVENT_SBI_TIMER;e.h.timer_id=OGS_TIMER_SBI_CLIENT_WAIT;e.h.sbi.data=OGS_UINT_TO_POINTER(id);
        pending=0;ogs_fsm_dispatch(master,&e);CHECK(!ogs_sbi_xact_find_by_id(id));
    } else if(mode==3) {
        ogs_sbi_xact_t *xact=ogs_sbi_xact_find_by_id(pending);pending=0;
        amf_nnrf_handle_failed_amf_discovery(xact);
    } else if(mode==5) {
        ogs_sbi_xact_t *xact=ogs_sbi_xact_find_by_id(pending);OpenAPI_search_result_t search={0};ogs_sbi_message_t m={0};
        pending=0;search.validity_period=10;search.nf_instances=OpenAPI_list_create();m.SearchResult=&search;
        amf_nnrf_handle_nf_discover(xact,&m);OpenAPI_list_free(search.nf_instances);
    } else {
        CHECK(!deliver(master,am,200));CHECK(queries==2 && pending && !replies);
        CHECK(!deliver(master,mode==4 ? partial : selection,200));CHECK(subscribed_at_reply==(mode==0));
    }
    CHECK(!pending && replies==1 && commits==1);
    CHECK(last_cause==(mode ? OGS_GTP2_CAUSE_SYSTEM_FAILURE : OGS_GTP2_CAUSE_SERVICE_NOT_SUPPORTED));
    CHECK(!amf_ue_find_by_id(ue_id) && !ran_ue_find_by_id(ran_id) && amf_sess_available()==before);
    return 0;
}

#include "amf-target-coordinator.inc"
#include "amf-nr-source-coordinator.inc"

int main(int argc,char **argv)
{
    const char *args[]={"amf-target-ingress",NULL};ogs_fsm_t master;ogs_sock_t socket={0};ogs_socknode_t listener={0};
    amf_gnb_t *gnb;ogs_sockaddr_t *addr=NULL;unsigned i;
    const char *mode=ogs_env_get("N26_TEST_TARGET_COORDINATOR");coordinator_mode=mode && !strcmp(mode,"1");
    mode=ogs_env_get("N26_TEST_NR_SOURCE_COORDINATOR");nr_source_mode=mode && !strcmp(mode,"1");
    CHECK(argc==2 && ogs_app_initialize(NULL,argv[1],args)==OGS_OK && ogs_app_parse_local_conf("amf")==OGS_OK);
    amf_metrics_init();ogs_sbi_context_init(OpenAPI_nf_type_AMF);amf_context_init();ogs_gtp_context_init(1);
    listener.sock=&socket;ogs_list_add(&amf_self()->ngap_list,&listener);
    CHECK(ogs_getaddrinfo(&addr,AF_INET,"127.0.0.2",38412,0)==OGS_OK);gnb=amf_gnb_add(&socket,addr);CHECK(gnb);
    CHECK(amf_gnb_set_gnb_id(gnb,0x4000,22)==OGS_OK);ogs_plmn_id_build(&gnb->plmn_id,460,88,2);
    gnb->state.ng_setup_success=true;gnb->max_num_of_ostreams=4;
    gnb->num_of_supported_ta_list=1;gnb->supported_ta_list[0].tac.v=1;gnb->supported_ta_list[0].num_of_bplmn_list=1;
    gnb->supported_ta_list[0].bplmn_list[0].plmn_id=gnb->plmn_id;
    gnb->supported_ta_list[0].bplmn_list[0].num_of_s_nssai=1;
    gnb->supported_ta_list[0].bplmn_list[0].s_nssai[0].sst=1;gnb->supported_ta_list[0].bplmn_list[0].s_nssai[0].sd.v=0;
    amf_self()->num_of_served_guami=1;amf_self()->served_guami[0].plmn_id=gnb->plmn_id;
    amf_self()->num_of_served_tai=1;amf_self()->served_tai[0].list2.type=OGS_TAI2_TYPE;
    amf_self()->served_tai[0].list2.num=1;amf_self()->served_tai[0].list2.tai[0].plmn_id=gnb->plmn_id;
    amf_self()->served_tai[0].list2.tai[0].tac.v=1;
    amf_self()->num_of_integrity_order=1;amf_self()->integrity_order[0]=2;
    amf_self()->num_of_ciphering_order=1;amf_self()->ciphering_order[0]=2;
    ogs_fsm_init(&master,amf_state_initial,amf_state_final,NULL);
    if(nr_source_mode)CHECK(!exercise_nr_source(&master,gnb));
    else if(coordinator_mode)CHECK(!exercise_coordinator(&master,gnb));
    else for(i=0;i<6;i++)CHECK(!exercise_ingress(&master,i));
    CHECK(!ogs_list_count(&gnb->ran_ue_list) && !ogs_list_count(&amf_self()->amf_ue_list));
    ogs_fsm_fini(&master,NULL);amf_gnb_remove(gnb);ogs_list_remove(&amf_self()->ngap_list,&listener);
    amf_context_final();ogs_gtp_context_final();ogs_sbi_context_final();amf_metrics_final();ogs_app_terminate();
    puts(coordinator_mode ? "PASS AMF target coordinator component: actual pooled contexts/transactions/NGAP handlers, modeled SMF preparation/ACK/Notify commit/source receipt; partial failure retains UNKNOWN; live N4/RAN/SIP NOT_RUN" :
        "PASS ingress admission component: actual FR/master FSM/SDM GET transactions, full two-PDN subscription, wait/discovery failure cleanup; Cause68 only, live NF/NGAP handover NOT_RUN");return 0;
}
