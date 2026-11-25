/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Production coordinator + PFCP/NGAP codecs; local PDR allocation and explicit
 * transport-result models. The source operation is a fixture: this does not
 * test HTTP ingress, Nsmf Create prechecks, real PCF/UPF, or a completed call. */
#include "n26-native.h"
#include "n26.h"
#include "n26-plane.h"
#include "sbi-path.h"

#define CHECK(c) do { if (!(c)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c); return 1; } } while(0)
static smf_sess_t *current;
static smf_ue_t ue;
static ogs_pfcp_pdr_t *allocated[OGS_MAX_NUM_OF_BEARER];
static unsigned allocated_count, source_removed, policy_calls, tx_count;
static unsigned uecm_calls;
static unsigned sdm_calls;
bool __wrap_smf_nudm_sdm_handle_subscription(smf_sess_t *sess,ogs_sbi_stream_t *stream,ogs_sbi_message_t *message);
bool __wrap_smf_nudm_sdm_handle_subscription(smf_sess_t *sess,ogs_sbi_stream_t *stream,ogs_sbi_message_t *message)
{
    ogs_assert(!stream && smf_n26_native_sdm_pending(sess) && message->http.location);
    UDM_SDM_STORE(sess,message->http.location,"model-sm-data");return true;
}
static void model_sdm_confirm(smf_sess_t *sess)
{
    ogs_sbi_message_t m={0};m.res_status=201;m.http.location=(char *)"http://127.0.0.12:7777/nudm-sdm/v2/imsi-test/sdm-subscriptions/model-sm-data";
    smf_n26_native_sdm_result(sess,sess->n26_operation->generation,&m);
}
static unsigned reply_created, reply_prepared, reply_completed, reply_cancelled,reply_retrieved,reply_home;
static int reply_error;
bool __wrap_smf_n26_set_visited_uri(smf_sess_t *sess,const char *uri);
bool __wrap_smf_n26_set_visited_uri(smf_sess_t *sess,const char *uri)
{
    ogs_assert(uri && !strcmp(uri,"http://127.0.0.4:7777/nsmf-pdusession/v1/vsmf-pdu-session/visited"));
    ogs_free(sess->vsmf_pdu_session_uri);sess->vsmf_pdu_session_uri=ogs_strdup(uri);return true;
}
static ogs_gtp_xact_t eps_xact;static unsigned eps_replies,eps_rejections;
static ogs_pkbuf_t *tx[8];
static ogs_pfcp_xact_t xacts[8];
static ogs_sbi_stream_t *test_stream = (ogs_sbi_stream_t *)1;

static ogs_pfcp_pdr_t *model_pdr_add(ogs_pfcp_sess_t *sess)
{
    ogs_pfcp_pdr_t *p=ogs_calloc(1,sizeof(*p));
    ogs_assert(allocated_count<OGS_MAX_NUM_OF_BEARER);
    p->id=8+allocated_count; p->teid=1000+p->id; p->sess=sess;
    allocated[allocated_count++]=p; sess->pdr_id_pool.avail--; return p;
}
static void model_pdr_remove(ogs_pfcp_pdr_t *p)
{
    unsigned i;
    p->sess->pdr_id_pool.avail++;
    for(i=0;i<allocated_count;i++) if(allocated[i]==p) {
        allocated[i]=NULL; ogs_free(p->dnn); ogs_free(p); return;
    }
    source_removed++;
}
#define ogs_pfcp_pdr_add model_pdr_add
#define ogs_pfcp_pdr_remove model_pdr_remove
#include "n26-plane.c"
#undef ogs_pfcp_pdr_add
#undef ogs_pfcp_pdr_remove
#include "n26-native.c"

ogs_gtp_xact_t *__wrap_ogs_gtp_xact_find_by_id(ogs_pool_id_t id);
int __wrap_ogs_gtp_xact_update_tx(ogs_gtp_xact_t *xact,ogs_gtp2_header_t *header,ogs_pkbuf_t *packet);
int __wrap_ogs_gtp_xact_commit(ogs_gtp_xact_t *xact);
void __wrap_ogs_gtp_send_error_message(ogs_gtp_xact_t *xact,uint32_t teid,uint8_t type,uint8_t cause);
ogs_gtp_xact_t *__wrap_ogs_gtp_xact_find_by_id(ogs_pool_id_t id){return id==777 ? &eps_xact : NULL;}
int __wrap_ogs_gtp_xact_update_tx(ogs_gtp_xact_t *xact,ogs_gtp2_header_t *header,ogs_pkbuf_t *packet)
{
    ogs_gtp2_modify_bearer_response_t *r=ogs_calloc(1,sizeof(*r));
    ogs_assert(xact==&eps_xact && header->type==OGS_GTP2_MODIFY_BEARER_RESPONSE_TYPE && header->teid==123);
    ogs_assert(ogs_tlv_parse_msg(r,&ogs_gtp2_tlv_desc_modify_bearer_response,packet,OGS_TLV_MODE_T1_L2_I1)==OGS_OK);
    ogs_assert(((ogs_gtp2_cause_t *)r->cause.data)->value==16 && r->bearer_contexts_modified[0].eps_bearer_id.u8==5 &&
        r->bearer_contexts_modified[1].eps_bearer_id.u8==6 && r->bearer_contexts_modified[1].cause.presence);
    ogs_free(r);ogs_pkbuf_free(packet);eps_replies++;return OGS_OK;
}
int __wrap_ogs_gtp_xact_commit(ogs_gtp_xact_t *xact){ogs_assert(xact==&eps_xact);return OGS_OK;}
void __wrap_ogs_gtp_send_error_message(ogs_gtp_xact_t *xact,uint32_t teid,uint8_t type,uint8_t cause)
{ogs_assert(xact==&eps_xact && type==OGS_GTP2_MODIFY_BEARER_RESPONSE_TYPE && cause!=16);eps_rejections++;}

smf_sess_t *__wrap_smf_sess_find_by_id(ogs_pool_id_t id);
smf_sess_t *__wrap_smf_sess_find_by_sm_context_ref(const char *ref);
smf_ue_t *__wrap_smf_ue_find_by_id(ogs_pool_id_t id);
ogs_pool_id_t __wrap_ogs_sbi_id_from_stream(ogs_sbi_stream_t *stream);
ogs_sbi_stream_t *__wrap_ogs_sbi_stream_find_by_id(ogs_pool_id_t id);
ogs_sbi_server_t *__wrap_ogs_sbi_server_from_stream(ogs_sbi_stream_t *stream);
char *__wrap_ogs_sbi_server_uri(ogs_sbi_server_t *server,ogs_sbi_header_t *header);
ogs_sbi_response_t *__wrap_ogs_sbi_build_response(ogs_sbi_message_t *m,int status);
bool __wrap_ogs_sbi_server_send_response(ogs_sbi_stream_t *stream,ogs_sbi_response_t *response);
bool __wrap_ogs_sbi_send_response(ogs_sbi_stream_t *stream,int status);
bool __wrap_ogs_sbi_server_send_error(ogs_sbi_stream_t *stream,int status,
        ogs_sbi_message_t *message,const char *title,const char *detail,const char *cause);
void __wrap_smf_sbi_send_sm_context_updated_data(smf_sess_t *sess,ogs_sbi_stream_t *stream,
        OpenAPI_up_cnx_state_e state,OpenAPI_ho_state_e handover,ogs_pkbuf_t *n1,
        OpenAPI_n2_sm_info_type_e type,ogs_pkbuf_t *n2);
bool __wrap_smf_policy_start_access_update(smf_sess_t *sess,bool to_eps);
ogs_pfcp_xact_t *__wrap_ogs_pfcp_xact_local_create(ogs_pfcp_node_t *node,
        void (*callback)(ogs_pfcp_xact_t *,void *),void *data);
int __wrap_ogs_pfcp_xact_update_tx(ogs_pfcp_xact_t *xact,ogs_pfcp_header_t *header,ogs_pkbuf_t *packet);
int __wrap_ogs_pfcp_xact_commit(ogs_pfcp_xact_t *xact);
int __wrap_smf_sbi_discover_and_send(OpenAPI_service_name_e service,ogs_sbi_discovery_option_t *option,
        ogs_sbi_request_t *(*build)(smf_sess_t *,void *),smf_sess_t *sess,ogs_sbi_stream_t *stream,int state,void *data);

/* Only lookups and transport are replaced. NGAP handover ACK decoding and
 * the existing SMF ACK handler execute their production implementations. */
smf_sess_t *__wrap_smf_sess_find_by_id(ogs_pool_id_t id)
{ return current && current->id==id ? current : NULL; }
smf_sess_t *__wrap_smf_sess_find_by_sm_context_ref(const char *ref)
{ if(ref && !strncmp(ref,"ho-",3))return smf_n26_native_find_ref(ref);
  return current && current->sm_context_ref && !strcmp(current->sm_context_ref,ref) ? current : NULL; }
smf_ue_t *__wrap_smf_ue_find_by_id(ogs_pool_id_t id)
{ return current && current->smf_ue_id==id ? &ue : NULL; }
ogs_pool_id_t __wrap_ogs_sbi_id_from_stream(ogs_sbi_stream_t *stream)
{ ogs_assert(stream==test_stream); return 11; }
ogs_sbi_stream_t *__wrap_ogs_sbi_stream_find_by_id(ogs_pool_id_t id)
{ return id==11 ? test_stream : NULL; }
ogs_sbi_server_t *__wrap_ogs_sbi_server_from_stream(ogs_sbi_stream_t *stream)
{ ogs_assert(stream==test_stream); return NULL; }
char *__wrap_ogs_sbi_server_uri(ogs_sbi_server_t *server,ogs_sbi_header_t *header)
{ return ogs_msprintf("http://127.0.0.4:7777/nsmf-pdusession/v1/sm-contexts/%s",header->resource.component[1]); }
ogs_sbi_response_t *__wrap_ogs_sbi_build_response(ogs_sbi_message_t *m,int status)
{
    if(status==201 && m->PduSessionCreatedData) {
        OpenAPI_pdu_session_created_data_t *d=m->PduSessionCreatedData,*parsed;
        OpenAPI_qos_flow_setup_item_t *voice; cJSON *json;
        ogs_assert(d->pdu_session_id==5 && d->qos_flows_setup_list->count==2 && d->eps_bearer_info->count==2 &&
            d->hcn_tunnel_info && d->hcn_tunnel_info->gtp_teid && !d->n1_sm_info_to_ue && m->http.location);
        voice=d->qos_flows_setup_list->last->data;
        ogs_assert(voice->qfi==2 && voice->is_ebi && voice->ebi==6 && voice->qos_rules && voice->qos_flow_description &&
            voice->qos_flow_profile->_5qi==1 && voice->qos_flow_profile->gbr_qos_flow_info &&
            !strcmp(voice->qos_flow_profile->gbr_qos_flow_info->gua_fbr_ul,"64000 bps"));
        json=OpenAPI_pdu_session_created_data_convertToJSON(d);ogs_assert(json);
        parsed=OpenAPI_pdu_session_created_data_parseFromJSON(json);ogs_assert(parsed && parsed->qos_flows_setup_list->count==2);
        OpenAPI_pdu_session_created_data_free(parsed);cJSON_Delete(json);reply_home++;
    } else if(status==201) {
        ogs_assert(m->SmContextCreatedData && m->SmContextCreatedData->ho_state==OpenAPI_ho_state_PREPARING);
        ogs_assert(m->num_of_part==1 && m->part[0].pkbuf && m->part[0].pkbuf->len);
        reply_created++;
    } else if(status==200) {
        ogs_pkbuf_t *packet;ogs_gtp2_tlv_pdn_connection_t p;int size;
        ogs_assert(m->SmContextRetrievedData && m->SmContextRetrievedData->ue_eps_pdn_connection && m->http.location);
        packet=ogs_pkbuf_alloc(NULL,ogs_base64_decoded_size(m->SmContextRetrievedData->ue_eps_pdn_connection));
        size=ogs_base64_decode_to_buffer(packet->data,ogs_pkbuf_tailroom(packet),m->SmContextRetrievedData->ue_eps_pdn_connection);
        ogs_assert(size>0);ogs_pkbuf_put(packet,size);
        ogs_assert(ogs_gtp2_n26_unpack_pdn(&p,packet)==OGS_OK && p.bearer_contexts[1].presence && p.bearer_contexts[1].tft.presence);
        ogs_pkbuf_free(packet);reply_retrieved++;
    } else if(status==204) reply_cancelled++;
    else ogs_assert(!"Unexpected HTTP status in positive coordinator model");
    return (ogs_sbi_response_t *)1;
}
bool __wrap_ogs_sbi_server_send_response(ogs_sbi_stream_t *stream,ogs_sbi_response_t *response)
{ ogs_assert(stream==test_stream); return true; }
bool __wrap_ogs_sbi_send_response(ogs_sbi_stream_t *stream,int status)
{
    /* Intercept the public helper too: calls within libogssbi itself do not
     * pass through executable --wrap handlers for build/send_response. */
    ogs_assert(stream==test_stream && status==OGS_SBI_HTTP_STATUS_NO_CONTENT);
    reply_cancelled++; return true;
}
bool __wrap_ogs_sbi_server_send_error(ogs_sbi_stream_t *stream,int status,
        ogs_sbi_message_t *message,const char *title,const char *detail,const char *cause)
{ reply_error=status; return true; }
void __wrap_smf_sbi_send_sm_context_updated_data(smf_sess_t *sess,ogs_sbi_stream_t *stream,
        OpenAPI_up_cnx_state_e state,OpenAPI_ho_state_e handover,ogs_pkbuf_t *n1,
        OpenAPI_n2_sm_info_type_e type,ogs_pkbuf_t *n2)
{
    ogs_assert(stream==test_stream);
    if(handover==OpenAPI_ho_state_PREPARED) {
        ogs_assert(type==OpenAPI_n2_sm_info_type_HANDOVER_CMD && n2); reply_prepared++;
    } else if(handover==OpenAPI_ho_state_COMPLETED) {
        ogs_assert(state==OpenAPI_up_cnx_state_ACTIVATED); reply_completed++;
    } else ogs_assert(!"Unexpected updated context response");
    if(n1) ogs_pkbuf_free(n1);
    if(n2) ogs_pkbuf_free(n2);
}
bool __wrap_smf_policy_start_access_update(smf_sess_t *sess,bool to_eps)
{ ogs_assert(to_eps==native_stage(sess)->to_eps && sess==current); policy_calls++; return true; }
int __wrap_smf_sbi_discover_and_send(OpenAPI_service_name_e service,ogs_sbi_discovery_option_t *option,
        ogs_sbi_request_t *(*build)(smf_sess_t *,void *),smf_sess_t *sess,ogs_sbi_stream_t *stream,int state,void *data)
{
    if(state==SMF_N26_NATIVE_SDM_CHANGE) {
        ogs_assert(service==OpenAPI_service_name_nudm_sdm && !stream && sess==current &&
            build==(native_stage(sess)->to_eps ? smf_nudm_sdm_build_subscription_delete : smf_nudm_sdm_build_subscription));
        sdm_calls++;return OGS_OK;
    }
    ogs_assert(service==OpenAPI_service_name_nudm_uecm && build==(native_stage(sess)->to_eps ? smf_nudm_uecm_build_deregistration : smf_nudm_uecm_build_registration) &&
        sess==current && !stream && state==SMF_N26_NATIVE_UECM_REGISTER);
    uecm_calls++;return OGS_OK;
}
ogs_pfcp_xact_t *__wrap_ogs_pfcp_xact_local_create(ogs_pfcp_node_t *node,
        void (*callback)(ogs_pfcp_xact_t *,void *),void *data)
{
    ogs_assert(tx_count<8); xacts[tx_count].id=100+tx_count; return &xacts[tx_count];
}
int __wrap_ogs_pfcp_xact_update_tx(ogs_pfcp_xact_t *xact,ogs_pfcp_header_t *header,ogs_pkbuf_t *packet)
{
    ogs_assert(xact==&xacts[tx_count] && header->seid==current->upf_n4_seid);
    tx[tx_count++]=packet; return OGS_OK;
}
int __wrap_ogs_pfcp_xact_commit(ogs_pfcp_xact_t *xact) { return OGS_OK; }

static ogs_pfcp_message_t *wire_request(unsigned index)
{
    ogs_pfcp_message_t *m=ogs_calloc(1,sizeof(*m));
    ogs_assert(index<tx_count);
    ogs_assert(ogs_tlv_parse_msg(&m->pfcp_session_modification_request,
        &ogs_pfcp_msg_desc_pfcp_session_modification_request,tx[index],OGS_TLV_MODE_T2_L2)==OGS_OK);
    return m;
}
static ogs_pkbuf_t *target_ack(void)
{
    NGAP_HandoverRequestAcknowledgeTransfer_t m={0};
    NGAP_GTPTunnel_t *tunnel; ogs_ip_t ip={0}; unsigned i;
    m.dL_NGU_UP_TNLInformation=CALLOC(1,sizeof(*m.dL_NGU_UP_TNLInformation));
    m.dL_NGU_UP_TNLInformation->present=NGAP_UPTransportLayerInformation_PR_gTPTunnel;
    m.dL_NGU_UP_TNLInformation->choice.gTPTunnel=tunnel=CALLOC(1,sizeof(*tunnel));
    ip.ipv4=1; ip.len=4; ip.addr=htobe32(0x7f000002);
    ogs_asn_ip_to_BIT_STRING(&ip,&tunnel->transportLayerAddress);
    ogs_asn_uint32_to_OCTET_STRING(900,&tunnel->gTP_TEID);
    m.qosFlowSetupResponseList=CALLOC(1,sizeof(*m.qosFlowSetupResponseList));
    for(i=1;i<=2;i++) {
        NGAP_QosFlowItemWithDataForwarding_t *item=CALLOC(1,sizeof(*item));
        item->qosFlowIdentifier=i; ASN_SEQUENCE_ADD(&m.qosFlowSetupResponseList->list,item);
    }
    /* ogs_asn_encode releases the ASN tree, as in production NGAP builders. */
    return ogs_asn_encode(&asn_DEF_NGAP_HandoverRequestAcknowledgeTransfer,&m);
}
static void timer_unused(void *data) { }

/* 0 commits; 1/2 cancel before/after target ACK; 3/4 reject/time out UECM;
 * 5 checks operation-generation/deadline ownership. All peer results here
 * are explicit local model inputs, not a live UDM/UPF acceptance. */
static int exercise(int ending)
{
    smf_sess_t sess={0}; smf_bearer_t b[2]={0};
    ogs_pfcp_pdr_t source[4]={0}; ogs_pfcp_far_t far[4]={0}; ogs_pfcp_qer_t qer[2]={0};
    ogs_pfcp_node_t node={0}; smf_n26_operation_t op={0}; struct smf_n26_native_s *stage;
    ogs_pfcp_session_modification_response_t accepted={0}; ogs_pfcp_message_t *wire;
    ogs_sbi_message_t message={0}; OpenAPI_sm_context_update_data_t update={0};
    OpenAPI_ref_to_binary_data_t binary={0}; ogs_pkbuf_t *ack=NULL;
    ogs_timer_mgr_t *timers=ogs_timer_mgr_create(4); cJSON *json=NULL; unsigned i;
    bool home=ending>=8,reverse=ending>=6 && !home;smf_pf_t filter={0};ogs_sockaddr_t anchor={0},up_address={0},*old_anchor=ogs_gtp_self()->gtpc_addr;
    ogs_pfcp_pdr_t *persistent[2]={NULL,NULL};
    ogs_sbi_nf_instance_t nf={0},*old_nf=ogs_sbi_self()->nf_instance;
    memset(allocated,0,sizeof(allocated)); memset(xacts,0,sizeof(xacts)); memset(tx,0,sizeof(tx));
    allocated_count=source_removed=policy_calls=tx_count=uecm_calls=sdm_calls=0;
    eps_replies=eps_rejections=0;
    reply_created=reply_prepared=reply_completed=reply_cancelled=reply_retrieved=reply_home=0; reply_error=0;
    current=&sess; ue.supi=(char *)"imsi-460880000203191";
    sess.id=10; sess.smf_ue_id=7; sess.epc=!reverse; sess.n26=true; sess.psi=5; sess.policy_n7=true;
    sess.pfcp_node=&node; node.remote_recovery=100;
    sess.smf_n4_seid=21; sess.upf_n4_seid=22; sess.pfcp.pdr_id_pool.avail=12;
    sess.session.ambr.uplink=sess.session.ambr.downlink=1000000;
    sess.session.session_type=OGS_PDU_SESSION_TYPE_IPV4;
    sess.session.name=ogs_strdup("ims");sess.paa.addr=htobe32(0x0a380002);sess.smf_n4_teid=33;
    if(reverse || home){anchor.sin.sin_family=AF_INET;anchor.sin.sin_addr.s_addr=htobe32(0x7f000004);ogs_gtp_self()->gtpc_addr=&anchor;}
    if(home){nf.id=(char *)"home-nf";ogs_sbi_self()->nf_instance=&nf;}
    sess.n26_operation=&op; sess.n26_switching=true;
    op.generation=30; op.owner_sess_id=10; op.to_eps=reverse; op.phase=SMF_N26_OP_PREPARING;
    op.deadline_timer=ogs_timer_add(timers,timer_unused,NULL);
    ogs_pool_create(&sess.qfi_pool,4); ogs_pool_sequence_id_generate(&sess.qfi_pool);
    for(i=0;i<2;i++) {
        b[i].id=40+i; b[i].sess_id=10; b[i].ebi=5+i;
        b[i].ul_pdr=&source[i*2]; b[i].dl_pdr=&source[i*2+1];
        b[i].ul_far=&far[i*2]; b[i].dl_far=&far[i*2+1]; b[i].qer=&qer[i];
        source[i*2].id=i*2+1; source[i*2+1].id=i*2+2;
        source[i*2].f_teid.ipv4=1; source[i*2].f_teid.addr=htobe32(0x7f000007);
        source[i*2].f_teid.teid=reverse ? 100 : 100+i; source[i*2].f_teid_len=9;
        source[i*2].precedence=10+i; source[i*2].sess=source[i*2+1].sess=&sess.pfcp;
        if(home){b[i].pgw_s5u_addr=&anchor;b[i].pgw_s5u_teid=100+i;}
        source[i*2].src_if=OGS_PFCP_INTERFACE_ACCESS; source[i*2].far=b[i].ul_far; source[i*2].qer=&qer[i];
        far[i*2].id=i*2+1; far[i*2+1].id=i*2+2; far[i*2].sess=far[i*2+1].sess=&sess.pfcp;
        far[i*2+1].dst_if=OGS_PFCP_INTERFACE_ACCESS; far[i*2+1].apply_action=OGS_PFCP_APPLY_ACTION_FORW;
        far[i*2+1].outer_header_creation.teid=700+i;
        qer[i].id=i+1; qer[i].mbr.uplink=qer[i].mbr.downlink=i ? 80000 : 1000000;
        qer[i].gbr.uplink=qer[i].gbr.downlink=i ? 64000 : 0;
        b[i].qos.index=i ? 1 : 5; b[i].qos.arp.priority_level=i ? 2 : 1;
        /* Protocol QoS and PFCP rates have different types/field order. */
        /* The default non-GBR bearer uses QER AMBR, not bearer GBR/MBR. */
        b[i].qos.mbr.uplink=i ? qer[i].mbr.uplink : 0;
        b[i].qos.mbr.downlink=i ? qer[i].mbr.downlink : 0;
        b[i].qos.gbr.uplink=qer[i].gbr.uplink;
        b[i].qos.gbr.downlink=qer[i].gbr.downlink;
        if(i) {if(reverse)b[i].pcc_rule.id=ogs_strdup("original-voice-owner");else b[i].pcc_rule.name=ogs_strdup("original-voice-owner");}
        if(!i || reverse) { ogs_pool_alloc(&sess.qfi_pool,&b[i].qfi_node); b[i].qfi=*b[i].qfi_node; }
        qer[i].qfi=reverse ? b[i].qfi : 0;
        ogs_list_add(&sess.bearer_list,&b[i]);
    }
    filter.identifier=filter.precedence=1;filter.direction=OGS_FLOW_BIDIRECTIONAL;
    filter.bearer_id=b[1].id;filter.ipfw_rule.proto=17;ogs_list_add(&b[1].pf_list,&filter);
    if(ending==15) {
        up_address.sin.sin_family=AF_INET;up_address.sin.sin_addr.s_addr=htobe32(0x7f000007);
        for(i=0;i<2;i++) {
            persistent[i]=model_pdr_add(&sess.pfcp);persistent[i]->f_teid=source[i*2].f_teid;persistent[i]->f_teid.teid=300+i;
            persistent[i]->f_teid_len=9;persistent[i]->far=b[i].ul_far;persistent[i]->qer=b[i].qer;
            persistent[i]->src_if=OGS_PFCP_INTERFACE_ACCESS;persistent[i]->src_if_type=OGS_PFCP_3GPP_INTERFACE_TYPE_S5_S8_U;
            b[i].n26_s8_pdr=persistent[i];b[i].pgw_s5u_addr=&up_address;b[i].pgw_s5u_teid=300+i;
        }
    }
    stage=ogs_calloc(1,sizeof(*stage)); op.native=stage; stage->stream_id=11;
    stage->reference=ogs_strdup("ho-10-30-test"); stage->to_eps=reverse;
    stage->home=home;
    stage->idle_home=ending==16;
    if(home) {
        stage->home_callback=ogs_strdup("http://127.0.0.4:7777/nsmf-pdusession/v1/vsmf-pdu-session/visited");
        stage->visited_id=ogs_strdup("visited-nf");stage->downlink_ip.ipv4=1;stage->downlink_ip.len=4;
        stage->downlink_ip.addr=htobe32(0x7f000007);stage->downlink_teid=0x900;
    }
    if(!reverse && !home)stage->old_reference=ogs_strdup("10");
    sess.sm_context_ref=ogs_strdup(reverse || home ? "10" : stage->reference);
    stage->amf_id=ogs_strdup("target-amf"); stage->callback=ogs_strdup("http://127.0.0.5/callback");
    stage->prepared_qos=sess.session.qos; stage->prepared_ambr=sess.session.ambr;
    stage->plane=smf_n26_plane_new(&sess,reverse ? OGS_PFCP_3GPP_INTERFACE_TYPE_S5_S8_U :
        home ? OGS_PFCP_3GPP_INTERFACE_TYPE_N9_FOR_ROAMING : OGS_PFCP_3GPP_INTERFACE_TYPE_N3_3GPP_ACCESS); CHECK(stage->plane);
    CHECK(native_packet(&sess,NATIVE_WAIT_PREPARE)); CHECK(tx_count==1);
    wire=wire_request(0);
    CHECK(wire->pfcp_session_modification_request.create_pdr[1].presence);
    CHECK(!wire->pfcp_session_modification_request.update_far[0].presence);
    CHECK(!wire->pfcp_session_modification_request.remove_pdr[0].presence); ogs_free(wire);
    accepted.cause.presence=1; accepted.cause.u8=OGS_PFCP_CAUSE_REQUEST_ACCEPTED;
    smf_n26_native_pfcp(&sess,&xacts[0],&accepted);
    if(ending==16) {
        CHECK(stage->phase==NATIVE_POLICY_COMMIT && stage->idle_created && policy_calls==1 && !reply_home && sess.epc);
        CHECK(far[3].outer_header_creation.teid==701 && !source_removed);
        CHECK(smf_n26_native_policy(&sess,true) && uecm_calls==1 && tx_count==1 && !reply_home);
        smf_n26_native_uecm_result(&sess,op.generation,201);CHECK(sdm_calls==1 && !reply_home && sess.epc);
        model_sdm_confirm(&sess);CHECK(tx_count==2 && !reply_home && sess.epc);
        smf_n26_native_pfcp(&sess,&xacts[1],&accepted);
        CHECK(stage->phase==NATIVE_COMMITTED && reply_home==1 && !stage->idle_created && !stage->plane && !sess.epc &&
            !reply_error && !source_removed && b[0].n26_s8_pdr==&source[0] && b[1].n26_s8_pdr==&source[2] &&
            far[3].dst_if_type==OGS_PFCP_3GPP_INTERFACE_TYPE_N9_FOR_ROAMING && far[3].outer_header_creation.teid==0x900);
        model_pdr_remove(b[0].ul_pdr);model_pdr_remove(b[1].ul_pdr);
        model_pdr_remove(b[0].n26_s8_pdr);model_pdr_remove(b[1].n26_s8_pdr);
        goto cleanup_fixture;
    }
    CHECK(stage->phase==NATIVE_PREPARED && reply_created==(reverse || home ? 0 : 1) && reply_retrieved==(reverse ? 1 : 0) && reply_home==home && !reply_error);
    CHECK(sess.epc==!reverse && b[1].qfi==(reverse ? 2 : 0) && source_removed==0 && far[3].outer_header_creation.teid==701);
    CHECK(!sess.n26_mapped_context_ready);
    message.h.resource.component[0]=(char *)OGS_SBI_RESOURCE_NAME_SM_CONTEXTS;
    message.h.resource.component[1]=stage->reference; message.SmContextUpdateData=&update;
    if(ending!=1 && !reverse && !home) {
        ack=target_ack(); CHECK(ack);
        binary.content_id=(char *)OGS_SBI_CONTENT_NGAP_SM_ID;
        update.n2_sm_info=&binary; update.n2_sm_info_type=OpenAPI_n2_sm_info_type_HANDOVER_REQ_ACK;
        message.num_of_part=1; message.part[0].content_id=binary.content_id; message.part[0].pkbuf=ack;
        CHECK(smf_n26_native_sbi(test_stream,&message));
        CHECK(stage->phase==NATIVE_RAN_READY && reply_prepared==1 && !reply_error);
        CHECK(tx_count==1 && !policy_calls && sess.epc && !far[3].handover.prepared);
        CHECK(far[3].outer_header_creation.teid==701 && qer[1].gbr.uplink==64000);
        update.n2_sm_info=NULL; update.n2_sm_info_type=OpenAPI_n2_sm_info_type_NULL;
        message.num_of_part=0; ogs_pkbuf_free(ack); ack=NULL;
    }
    if(home) {
        OpenAPI_hsmf_update_data_t cancel={0};OpenAPI_list_t *empty=OpenAPI_list_create();
        message.SmContextUpdateData=NULL;message.HsmfUpdateData=&cancel;
        message.h.method=(char *)OGS_SBI_HTTP_METHOD_POST;
        message.h.resource.component[0]=(char *)OGS_SBI_RESOURCE_NAME_PDU_SESSIONS;
        message.h.resource.component[1]=stage->reference;
        message.h.resource.component[2]=(char *)OGS_SBI_RESOURCE_NAME_MODIFY;
        CHECK(smf_n26_native_find_home_ref(stage->reference)==&sess && !smf_n26_native_find_ref(stage->reference));
        CHECK(!smf_n26_native_find_home_ref("ho-10-29-test"));
        cancel.request_indication=OpenAPI_request_indication_PDU_SES_MOB;
        if(ending>=11) {
            double ebis[2]={5,6};OpenAPI_list_add(empty,&ebis[0]);OpenAPI_list_add(empty,&ebis[1]);
            cancel.is_ho_preparation_indication=true;cancel.an_type=OpenAPI_access_type_3GPP_ACCESS;cancel.rat_type=OpenAPI_rat_type_NR;
            cancel.eps_bearer_id=empty;
            json=cJSON_Parse("{\"nrLocation\":{\"tai\":{\"plmnId\":{\"mcc\":\"460\",\"mnc\":\"88\"},\"tac\":\"000001\"},\"ncgi\":{\"plmnId\":{\"mcc\":\"460\",\"mnc\":\"88\"},\"nrCellId\":\"000000001\"}}}");
            cancel.ue_location=OpenAPI_user_location_parseFromJSON(json);CHECK(cancel.ue_location);
            CHECK(smf_n26_native_sbi(test_stream,&message) && policy_calls==1 && tx_count==1 && !reply_cancelled && sess.epc);
            CHECK(smf_n26_native_policy(&sess,ending!=12));
            if(ending==12 || ending==13 || ending==14) {
                if(ending==13)smf_n26_native_uecm_result(&sess,op.generation,404);
                if(ending==14) {
                    ogs_sbi_message_t failed={0};failed.res_status=504;
                    smf_n26_native_uecm_result(&sess,op.generation,201);
                    CHECK(stage->phase==NATIVE_SDM_CHANGING && tx_count==1 && !reply_cancelled);
                    smf_n26_native_sdm_result(&sess,op.generation,&failed);
                }
                CHECK(stage->phase==NATIVE_UNKNOWN && tx_count==1 && sess.epc && !reply_cancelled && reply_error==503 && far[3].outer_header_creation.teid==701);
                stage->plane->phase=PLANE_NEW;CHECK(smf_n26_plane_free(&sess,stage->plane));stage->plane=NULL;
            } else {
                CHECK(uecm_calls==1 && tx_count==1 && stage->phase==NATIVE_UECM_REGISTERING);
                smf_n26_native_uecm_result(&sess,op.generation,201);
                CHECK(sdm_calls==1 && stage->phase==NATIVE_SDM_CHANGING && tx_count==1 && !reply_cancelled && sess.epc);
                model_sdm_confirm(&sess);CHECK(tx_count==2 && !reply_cancelled && sess.epc);
                smf_n26_native_pfcp(&sess,&xacts[1],&accepted);
                CHECK(stage->phase==NATIVE_COMMITTED && !sess.epc && !sess.n26_switching && reply_cancelled==1 && !reply_completed &&
                    sess.pdu_session_ref && !strcmp(sess.pdu_session_ref,stage->reference) && sess.vsmf_pdu_session_uri &&
                    far[3].dst_if_type==OGS_PFCP_3GPP_INTERFACE_TYPE_N9_FOR_ROAMING && far[3].outer_header_creation.teid==0x900 && source_removed==(ending==15 ? 2 : 0) &&
                    b[0].n26_s8_pdr==(ending==15 ? persistent[0] : &source[0]) && b[1].n26_s8_pdr==(ending==15 ? persistent[1] : &source[2]));
                CHECK(smf_n26_native_sbi(test_stream,&message) && reply_cancelled==2 && tx_count==2);
                message.HsmfUpdateData=NULL;CHECK(!smf_n26_native_sbi(test_stream,&message));
                model_pdr_remove(b[0].ul_pdr);model_pdr_remove(b[1].ul_pdr);
                model_pdr_remove(b[0].n26_s8_pdr);model_pdr_remove(b[1].n26_s8_pdr);
            }
            OpenAPI_user_location_free(cancel.ue_location);cJSON_Delete(json);json=NULL;OpenAPI_list_free(empty);
            goto cleanup_fixture;
        }
        cancel.is_ho_preparation_indication=true;cancel.cause=OpenAPI_cause_HO_CANCEL;cancel.eps_bearer_id=empty;
        cancel.ho_preparation_indication=true;
        CHECK(smf_n26_native_sbi(test_stream,&message) && reply_error==409 && tx_count==1 && !reply_cancelled);
        cancel.ho_preparation_indication=false;reply_error=0;
        CHECK(smf_n26_native_sbi(test_stream,&message) && tx_count==2 && !reply_cancelled);
        wire=wire_request(1);
        CHECK(wire->pfcp_session_modification_request.remove_pdr[0].pdr_id.u16==8 &&
            wire->pfcp_session_modification_request.remove_pdr[1].pdr_id.u16==9 &&
            !wire->pfcp_session_modification_request.update_far[0].presence);ogs_free(wire);
        if(ending==9) {
            xacts[1].resource_operation_generation++;
            smf_n26_native_pfcp(&sess,&xacts[1],&accepted);
            CHECK(stage->phase==NATIVE_ABORTING && !reply_cancelled && !reply_error);
            xacts[1].resource_operation_generation--;
        }
        if(ending==10) {
            smf_n26_native_pfcp(&sess,&xacts[1],NULL);
            CHECK(stage->phase==NATIVE_UNKNOWN && reply_error==503 && !reply_cancelled &&
                sess.epc && sess.n26_switching && !smf_n26_native_free(&sess));
            /* Discard the local result model only; production retains its owner. */
            stage->plane->phase=PLANE_NEW;CHECK(smf_n26_plane_free(&sess,stage->plane));stage->plane=NULL;
        } else {
            smf_n26_native_pfcp(&sess,&xacts[1],&accepted);
            CHECK(stage->phase==NATIVE_ABORTED && reply_cancelled==1 && !stage->plane && !reply_error);
            CHECK(smf_n26_native_sbi(test_stream,&message) && reply_cancelled==2 && tx_count==2);
            CHECK(sess.epc && !sess.n26_switching && !strcmp(sess.sm_context_ref,"10") && !b[1].qfi && !policy_calls && !uecm_calls);
            CHECK(far[3].outer_header_creation.teid==701 && !source_removed && qer[1].gbr.uplink==64000 &&
                sess.pfcp.pdr_id_pool.avail==12 && sess.qfi_pool.avail==3);
        }
        OpenAPI_list_free(empty);
    } else if(ending==7) {
        ogs_gtp2_message_t *gtp=ogs_calloc(1,sizeof(*gtp));ogs_gtp2_modify_bearer_request_t *r=&gtp->modify_bearer_request;
        ogs_gtp2_f_teid_t cp={0},up[2]={{0}};ogs_gtp2_uli_t uli={0};uint8_t buffer[OGS_GTP2_MAX_ULI_LEN];ogs_gtp_node_t peer={0};
        eps_xact.id=777;eps_xact.gnode=&peer;sess.gtp.version=2;
        gtp->h.type=OGS_GTP2_MODIFY_BEARER_REQUEST_TYPE;cp.ipv4=1;cp.addr=htobe32(0x7f000003);cp.teid=htobe32(123);cp.interface_type=OGS_GTP2_F_TEID_S5_S8_SGW_GTP_C;
        r->sender_f_teid_for_control_plane.presence=1;r->sender_f_teid_for_control_plane.data=&cp;r->sender_f_teid_for_control_plane.len=9;
        uli.flags.tai=uli.flags.e_cgi=1;uli.tai.tac=1;uli.e_cgi.cell_id=0x54f6401;
        ogs_gtp2_build_uli(&r->user_location_information,&uli,buffer,sizeof(buffer));r->user_location_information.presence=1;
        for(i=0;i<2;i++) {
            ogs_gtp2_tlv_bearer_context_t *bc=&r->bearer_contexts_to_be_modified[i];
            up[i].ipv4=1;up[i].addr=htobe32(0x7f000006);up[i].teid=htobe32(900+i);up[i].interface_type=OGS_GTP2_F_TEID_S5_S8_SGW_GTP_U;
            bc->presence=1;bc->eps_bearer_id.presence=1;bc->eps_bearer_id.u8=5+i;
            bc->s4_u_sgsn_f_teid.presence=1;bc->s4_u_sgsn_f_teid.data=&up[i];bc->s4_u_sgsn_f_teid.len=9;
        }
        r->bearer_contexts_to_be_modified[1].presence=0;
        CHECK(smf_n26_native_gtp(&sess,&eps_xact,gtp) && eps_rejections==1 && !policy_calls && !sess.sgw_s5c_teid && tx_count==1);
        r->bearer_contexts_to_be_modified[1].presence=1;up[1].teid=up[0].teid;
        CHECK(smf_n26_native_gtp(&sess,&eps_xact,gtp) && eps_rejections==2 && !policy_calls && tx_count==1);
        up[1].teid=htobe32(901);
        CHECK(smf_n26_native_gtp(&sess,&eps_xact,gtp) && policy_calls==1 && !eps_replies && tx_count==1);
        CHECK(!sess.epc && far[3].outer_header_creation.teid==701 && !source_removed);
        UDM_SDM_STORE(current,"http://127.0.0.12:7777/nudm-sdm/v2/imsi-test/sdm-subscriptions/reverse-model","reverse-model");
        CHECK(smf_n26_native_policy(&sess,true) && stage->phase==NATIVE_SDM_CHANGING && !uecm_calls && tx_count==1);
        {ogs_sbi_message_t deleted={0};deleted.res_status=204;smf_n26_native_sdm_result(&sess,op.generation,&deleted);}
        CHECK(uecm_calls==1 && !UDM_SDM_SUBSCRIBED(current) && tx_count==1 && !eps_replies);
        smf_n26_native_uecm_result(&sess,op.generation,204);CHECK(tx_count==2 && !eps_replies && !sess.epc);
        wire=wire_request(1);CHECK(wire->pfcp_session_modification_request.remove_pdr[0].pdr_id.u16==1 &&
            wire->pfcp_session_modification_request.remove_pdr[1].pdr_id.u16==3 && wire->pfcp_session_modification_request.update_far[1].presence);ogs_free(wire);
        smf_n26_native_pfcp(&sess,&xacts[1],&accepted);
        CHECK(sess.epc && !sess.n26_switching && eps_replies==1 && !reply_error && source_removed==2 && stage->phase==NATIVE_COMMITTED);
        CHECK(far[1].outer_header_creation.teid==900 && far[3].outer_header_creation.teid==901 && qer[1].gbr.uplink==64000 &&
            b[0].pgw_s5u_teid!=b[1].pgw_s5u_teid && b[1].pcc_rule.name && !strcmp(b[1].pcc_rule.name,b[1].pcc_rule.id));
        CHECK(!smf_n26_native_gtp(&sess,&eps_xact,gtp)); /* Later ordinary EPS mobility keeps the original handler. */
        CHECK(!smf_n26_native_find_ref(stage->reference) && !__wrap_smf_sess_find_by_sm_context_ref("10") &&
            !__wrap_smf_sess_find_by_sm_context_ref(stage->reference));
        CHECK(!strcmp(sess.sm_context_ref,stage->reference) && stage->old_reference && !strcmp(stage->old_reference,"10"));
        model_pdr_remove(b[0].ul_pdr);model_pdr_remove(b[1].ul_pdr);ogs_free(gtp);
    } else if(ending==1 || ending==2 || reverse) {
        update.ho_state=OpenAPI_ho_state_CANCELLED;
        CHECK(smf_n26_native_sbi(test_stream,&message)); CHECK(tx_count==2 && !reply_cancelled);
        wire=wire_request(1);
        CHECK(wire->pfcp_session_modification_request.remove_pdr[0].pdr_id.u16==8);
        CHECK(wire->pfcp_session_modification_request.remove_pdr[1].pdr_id.u16==9);
        CHECK(!wire->pfcp_session_modification_request.update_far[0].presence); ogs_free(wire);
        smf_n26_native_pfcp(&sess,&xacts[1],&accepted);
        CHECK(stage->phase==NATIVE_ABORTED && reply_cancelled==1 && !stage->plane);
        CHECK(sess.epc==!reverse && !sess.n26_switching && b[1].qfi==(reverse ? 2 : 0) && source_removed==0);
        CHECK(!strcmp(sess.sm_context_ref,"10") && sess.pfcp.pdr_id_pool.avail==12 && sess.qfi_pool.avail==(reverse ? 2 : 3));
        CHECK(!policy_calls && !reply_error && far[3].outer_header_creation.teid==701);
    } else {
        json=cJSON_Parse("{\"nrLocation\":{\"tai\":{\"plmnId\":{\"mcc\":\"460\",\"mnc\":\"88\"},\"tac\":\"000001\"},\"ncgi\":{\"plmnId\":{\"mcc\":\"460\",\"mnc\":\"88\"},\"nrCellId\":\"000000001\"}}}");
        update.ue_location=OpenAPI_user_location_parseFromJSON(json); CHECK(update.ue_location);
        update.ho_state=OpenAPI_ho_state_COMPLETED;
        CHECK(smf_n26_native_sbi(test_stream,&message)); CHECK(policy_calls==1 && tx_count==1);
        CHECK(sess.epc && !reply_completed && far[3].outer_header_creation.teid==701);
        CHECK(smf_n26_native_policy(&sess,true)); CHECK(tx_count==1 && uecm_calls==1 && !reply_completed);
        CHECK(stage->phase==NATIVE_UECM_REGISTERING && op.phase==SMF_N26_OP_UECM_PENDING && sess.epc);
        {
            smf_n26_native_uecm_token_t *token=smf_n26_native_uecm_token_new(&sess);CHECK(token);
            CHECK(token->sess_id==sess.id && token->generation==op.generation);smf_n26_native_uecm_token_free(token);
        }
        if(ending>=3) {
            if(ending==5) {
                smf_n26_native_uecm_result(&sess,op.generation+1,201);
                CHECK(stage->phase==NATIVE_UECM_REGISTERING && tx_count==1 && !stage->uecm_registered);
                op.phase=SMF_N26_OP_MANUAL_BLOCKED;
                smf_n26_native_uecm_result(&sess,op.generation,201);
                CHECK(op.phase==SMF_N26_OP_MANUAL_BLOCKED && stage->uecm_registered);
            } else smf_n26_native_uecm_result(&sess,op.generation,ending==3 ? 404 : 504);
            CHECK(stage->phase==NATIVE_UNKNOWN && tx_count==1 && sess.epc && !b[1].qfi &&
                !reply_completed && reply_error==503 && far[3].outer_header_creation.teid==701);
            OpenAPI_user_location_free(update.ue_location);cJSON_Delete(json);
            /* End only this local transport model. Production must retain
             * its uncertain UECM/UPF resources; this is not recovery proof. */
            stage->plane->phase=PLANE_NEW;CHECK(smf_n26_plane_free(&sess,stage->plane));stage->plane=NULL;
            goto cleanup_fixture;
        }
        smf_n26_native_uecm_result(&sess,op.generation,201);
        CHECK(sdm_calls==1 && stage->phase==NATIVE_SDM_CHANGING && tx_count==1 && !reply_completed);
        model_sdm_confirm(&sess);CHECK(tx_count==2 && stage->uecm_registered && !reply_completed);
        wire=wire_request(1);
        CHECK(wire->pfcp_session_modification_request.update_far[1].presence);
        CHECK(wire->pfcp_session_modification_request.remove_pdr[0].pdr_id.u16==1);
        CHECK(wire->pfcp_session_modification_request.remove_pdr[1].pdr_id.u16==3); ogs_free(wire);
        CHECK(sess.epc && !b[1].qfi && qer[1].gbr.uplink==64000);
        smf_n26_native_pfcp(&sess,&xacts[1],&accepted);
        CHECK(stage->phase==NATIVE_COMMITTED && !stage->plane && reply_completed==1 && !reply_error);
        CHECK(!sess.epc && !sess.n26_switching && b[1].qfi==2 && qer[1].qfi==2 && source_removed==2);
        CHECK(sess.n26_mapped_context_ready && !sess.establishment_accept_sent);
        CHECK(far[3].outer_header_creation.teid==900 && qer[1].gbr.uplink==64000);
        CHECK(b[1].pcc_rule.id && !strcmp(b[1].pcc_rule.id,b[1].pcc_rule.name));
        CHECK(!strcmp(sess.amf_nf_id,"target-amf"));
        update.ho_state=OpenAPI_ho_state_NULL;update.n2_sm_info_type=OpenAPI_n2_sm_info_type_PDU_RES_MOD_RSP;
        update.n2_sm_info=&binary;CHECK(!smf_n26_native_sbi(test_stream,&message));
        update.n2_sm_info_type=OpenAPI_n2_sm_info_type_HANDOVER_REQ_ACK;
        CHECK(smf_n26_native_sbi(test_stream,&message) && reply_error==409);reply_error=0;update.n2_sm_info=NULL;
        OpenAPI_user_location_free(update.ue_location); cJSON_Delete(json);
        model_pdr_remove(b[0].ul_pdr); model_pdr_remove(b[1].ul_pdr);
    }
cleanup_fixture:
    CHECK(smf_n26_native_free(&sess));
    for(i=0;i<2;i++) {
        if(b[i].qfi_node) ogs_pool_free(&sess.qfi_pool,b[i].qfi_node);
        ogs_free(b[i].pcc_rule.id); ogs_free(b[i].pcc_rule.name);
    }
    for(i=0;i<tx_count;i++) ogs_pkbuf_free(tx[i]);
    ogs_free(sess.sm_context_ref); ogs_free(sess.amf_nf_id); ogs_free(sess.sm_context_status_uri);
    ogs_free(sess.session.name);ogs_gtp_self()->gtpc_addr=old_anchor;ogs_sbi_self()->nf_instance=old_nf;
    ogs_free(sess.vsmf_pdu_session_uri);ogs_free(sess.pdu_session_ref);
    UDM_SDM_CLEAR(current);
    if(sess.local_ul_addr) ogs_freeaddrinfo(sess.local_ul_addr);
    ogs_timer_delete(op.deadline_timer); ogs_timer_mgr_destroy(timers);
    ogs_pool_destroy(&sess.qfi_pool); current=NULL; return 0;
}
static int wire_qos_equivalence(void)
{
    smf_sess_t sess={0};smf_bearer_t bearer={0};ogs_sockaddr_t address={0};
    ogs_gtp2_tlv_pdn_connection_t pdn={0};ogs_gtp2_bearer_qos_t qos={0};
    ogs_gtp2_f_teid_t up={0};uint8_t bytes[GTP2_BEARER_QOS_LEN];
    ogs_gtp2_tlv_bearer_context_t *context=&pdn.bearer_contexts[0];
    address.sin.sin_family=AF_INET;address.sin.sin_addr.s_addr=htobe32(0x7f000007);
    bearer.ebi=7;bearer.pgw_s5u_addr=&address;bearer.pgw_s5u_teid=0x1234;
    bearer.qos.index=1;bearer.qos.arp.priority_level=2;
    bearer.qos.mbr.uplink=100800;bearer.qos.mbr.downlink=100801;
    bearer.qos.gbr.uplink=64000;bearer.qos.gbr.downlink=64001;
    ogs_list_add(&sess.bearer_list,&bearer);
    context->presence=context->eps_bearer_id.presence=context->s5_s8_u_pgw_f_teid.presence=context->bearer_level_qos.presence=1;
    context->eps_bearer_id.u8=7;up.ipv4=1;up.interface_type=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U;
    up.addr=address.sin.sin_addr.s_addr;up.teid=htobe32(0x1234);
    context->s5_s8_u_pgw_f_teid.data=&up;context->s5_s8_u_pgw_f_teid.len=9;
    qos.qci=1;qos.priority_level=2;qos.ul_mbr=100800;qos.dl_mbr=100801;qos.ul_gbr=64000;qos.dl_gbr=64001;
    CHECK(ogs_gtp2_build_bearer_qos(&context->bearer_level_qos,&qos,bytes,sizeof(bytes))==GTP2_BEARER_QOS_LEN);
    CHECK(native_members_match(&sess,&pdn));
    /* Equivalence is limited to the actual original GTP representation;
     * distinct encoded rates, ARP/QCI and tunnel owners remain rejected. */
    qos.ul_mbr=99000;ogs_gtp2_build_bearer_qos(&context->bearer_level_qos,&qos,bytes,sizeof(bytes));CHECK(!native_members_match(&sess,&pdn));
    qos.ul_mbr=100800;qos.dl_gbr=63000;ogs_gtp2_build_bearer_qos(&context->bearer_level_qos,&qos,bytes,sizeof(bytes));CHECK(!native_members_match(&sess,&pdn));
    qos.dl_gbr=64001;qos.priority_level=3;ogs_gtp2_build_bearer_qos(&context->bearer_level_qos,&qos,bytes,sizeof(bytes));CHECK(!native_members_match(&sess,&pdn));
    qos.priority_level=2;qos.qci=2;ogs_gtp2_build_bearer_qos(&context->bearer_level_qos,&qos,bytes,sizeof(bytes));CHECK(!native_members_match(&sess,&pdn));
    qos.qci=1;ogs_gtp2_build_bearer_qos(&context->bearer_level_qos,&qos,bytes,sizeof(bytes));up.teid=htobe32(0x1235);CHECK(!native_members_match(&sess,&pdn));
    {
        ogs_gtp2_bearer_qos_t home=qos,source;
        ogs_tlv_octet_t wire=context->bearer_level_qos;
        CHECK(ogs_gtp2_parse_bearer_qos(&source,&wire)==GTP2_BEARER_QOS_LEN);
        CHECK(source.ul_mbr==100000 && home.ul_mbr==100800 && ogs_gtp2_n26_qos_same_wire(&home,&source));
        source.ul_mbr=101000;CHECK(!ogs_gtp2_n26_qos_same_wire(&home,&source));
        source.ul_mbr=100000;source.pre_emption_capability=!home.pre_emption_capability;
        CHECK(!ogs_gtp2_n26_qos_same_wire(&home,&source));
        CHECK(home.ul_mbr==100800 && home.dl_gbr==64001);
    }
    CHECK(bearer.qos.mbr.uplink==100800 && bearer.qos.mbr.downlink==100801 && bearer.qos.gbr.downlink==64001);
    ogs_list_remove(&sess.bearer_list,&bearer);return 0;
}
int main(int argc,char **argv)
{
    ogs_pkbuf_config_t config;
    ogs_core_initialize(); ogs_pkbuf_default_init(&config); ogs_pkbuf_default_create(&config);
    ogs_log_install_domain(&__smf_log_domain,"smf",OGS_LOG_WARN);
    ogs_log_install_domain(&__ogs_pfcp_domain,"pfcp",OGS_LOG_WARN);
    CHECK(!wire_qos_equivalence());
    if(argc==2 && !strcmp(argv[1],"--home")) {
        CHECK(!exercise(8));CHECK(!exercise(9));CHECK(!exercise(10));
        CHECK(!exercise(11));CHECK(!exercise(12));CHECK(!exercise(13));CHECK(!exercise(14));CHECK(!exercise(15));
        CHECK(!exercise(16));
        ogs_pkbuf_default_destroy();ogs_core_terminate();
        puts("PASS home N16 preparation/cancel model: complete default/GBR, source unchanged, stale ACK ignored and unknown cleanup retained");
        return 0;
    }
    puts("BEGIN prepare -> target ACK -> policy -> UECM -> N4 commit"); fflush(stdout);
    CHECK(!exercise(0));
    puts("PASS commit model; BEGIN prepare -> cancel"); fflush(stdout);
    CHECK(!exercise(1));
    puts("PASS prepared cancel model; BEGIN target ACK -> cancel"); fflush(stdout);
    CHECK(!exercise(2));
    puts("PASS target-ready cancel model"); fflush(stdout);
    CHECK(!exercise(3));CHECK(!exercise(4));CHECK(!exercise(5));
    CHECK(!exercise(6));
    CHECK(!exercise(7));
    ogs_pkbuf_default_destroy(); ogs_core_terminate();
    puts("PASS coordinator model: commit waits for N7, owned UECM success and N4; rejected/timed-out/stale UECM cannot commit source resources");
    return 0;
}
