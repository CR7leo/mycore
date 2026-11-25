/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Native Nsmf coordinator and owned H-SMF N16 preparation/cancellation.
 * Visited-side HR admission remains blocked until its coordinator is ready. */
#include "n26-native.h"
#include "n26.h"
#include "n26-plane.h"
#include "policy.h"
#include "sbi-path.h"
#include "nudm-build.h"
#include "nudm-handler.h"
#include "ogs-gtp-n26-qos.h"

enum native_phase { NATIVE_PREPARING, NATIVE_PREPARED, NATIVE_RAN_READY,
    NATIVE_POLICY_COMMIT, NATIVE_UECM_REGISTERING, NATIVE_SDM_CHANGING, NATIVE_COMMITTING, NATIVE_ABORTING,
    NATIVE_COMMITTED, NATIVE_ABORTED, NATIVE_UNKNOWN };
enum native_wait { NATIVE_WAIT_PREPARE, NATIVE_WAIT_COMMIT, NATIVE_WAIT_ABORT };
struct smf_n26_native_s {
    smf_n26_plane_t *plane;
    enum native_phase phase;
    enum native_wait wait;
    ogs_pool_id_t stream_id, xact_id,gtp_id;
    char *amf_id, *callback, *reference, *old_reference;
    ogs_guami_t guami;
    ogs_qos_t prepared_qos;
    ogs_bitrate_t prepared_ambr;
    ogs_ip_t downlink_ip;
    uint32_t downlink_teid;
    uint32_t eps_downlink_teid[OGS_MAX_NUM_OF_BEARER];
    bool policy_started;
    bool to_eps;
    bool home;
    bool idle_home;
    OpenAPI_pdu_session_created_data_t *idle_created;
    char *home_callback, *visited_id;
    bool uecm_started,uecm_registered;
    uint8_t request_digest[32], ack_digest[32];
};
static struct smf_n26_native_s *native_stage(smf_sess_t *sess)
{ return sess && sess->n26_operation ? sess->n26_operation->native : NULL; }
smf_n26_native_uecm_token_t *smf_n26_native_uecm_token_new(smf_sess_t *sess)
{
    smf_n26_native_uecm_token_t *token;struct smf_n26_native_s *s=native_stage(sess);
    if(!s || (s->phase!=NATIVE_UECM_REGISTERING && s->phase!=NATIVE_SDM_CHANGING) || !sess->n26_operation->generation ||
        sess->n26_operation->owner_sess_id!=sess->id) return NULL;
    token=ogs_calloc(1,sizeof(*token));if(!token) return NULL;
    token->sess_id=sess->id;token->generation=sess->n26_operation->generation;return token;
}
void smf_n26_native_uecm_token_free(void *token) {ogs_free(token);}
static void native_digest(const void *bytes,size_t length,uint8_t out[32])
{
    ogs_sha256_ctx context; ogs_sha256_init(&context);
    ogs_sha256_update(&context,bytes,length); ogs_sha256_final(&context,out);
}
static bool native_request_digest(OpenAPI_sm_context_create_data_t *r,uint8_t out[32])
{
    cJSON *json=OpenAPI_sm_context_create_data_convertToJSON(r);
    char *text=json ? cJSON_PrintUnformatted(json) : NULL;
    if(!text) { if(json) cJSON_Delete(json); return false; }
    native_digest(text,strlen(text),out); cJSON_free(text); cJSON_Delete(json); return true;
}
static void native_error(smf_sess_t *sess,int status,const char *message)
{
    struct smf_n26_native_s *s=native_stage(sess);
    ogs_sbi_stream_t *stream=s ? ogs_sbi_stream_find_by_id(s->stream_id) : NULL;
    if(stream) ogs_sbi_server_send_error(stream,status,NULL,message,NULL,NULL);
    if(s) s->stream_id=OGS_INVALID_POOL_ID;
}
static void native_unknown(smf_sess_t *sess,const char *message)
{
    struct smf_n26_native_s *s=native_stage(sess);
    if(s) s->phase=NATIVE_UNKNOWN;
    smf_n26_operation_unknown(sess,message); native_error(sess,503,message);
}
static void native_restore_reference(smf_sess_t *sess)
{
    struct smf_n26_native_s *s=native_stage(sess);
    if(s->to_eps || s->home)return; /* source references stay live during preparation */
    ogs_free(sess->sm_context_ref); sess->sm_context_ref=s->old_reference; s->old_reference=NULL;
}
bool smf_n26_native_free(smf_sess_t *sess)
{
    struct smf_n26_native_s *s=native_stage(sess);
    if(!s) return true;
    if(!smf_n26_plane_free(sess,s->plane)) return false;
    ogs_free(s->amf_id); ogs_free(s->callback); ogs_free(s->reference); ogs_free(s->old_reference);
    ogs_free(s->home_callback);ogs_free(s->visited_id);
    if(s->idle_created)OpenAPI_pdu_session_created_data_free(s->idle_created);
    ogs_free(s); sess->n26_operation->native=NULL; return true;
}
smf_sess_t *smf_n26_native_find_ref(const char *reference)
{
    unsigned long id; char *end; smf_sess_t *sess; struct smf_n26_native_s *s;
    if(!reference || strncmp(reference,"ho-",3) || reference[3]<'0' || reference[3]>'9') return NULL;
    id=strtoul(reference+3,&end,10);
    if(!id || id>OGS_MAX_POOL_ID || *end!='-') return NULL;
    sess=smf_sess_find_by_id(id); if(!sess) return NULL;
    s=native_stage(sess);
    if(s && s->home)return NULL;
    if(s && s->to_eps && s->phase==NATIVE_COMMITTED)return NULL;
    if(sess->sm_context_ref && !strcmp(sess->sm_context_ref,reference)) return sess;
    if(s && s->to_eps && !strcmp(s->reference,reference))return sess;
    return s && s->phase==NATIVE_ABORTED && !strcmp(s->reference,reference) ? sess : NULL;
}
static void native_retrieved(smf_sess_t *sess,ogs_sbi_stream_t *stream)
{
    struct smf_n26_native_s *s=native_stage(sess);ogs_gtp2_f_teid_t anchor={0};int length;
    ogs_pkbuf_t *packet;ogs_sbi_message_t message={0};ogs_sbi_header_t header={0};
    OpenAPI_sm_context_retrieved_data_t data={0};char *encoded;int size;
    if(!ogs_gtp_self()->gtpc_addr || ogs_gtp_self()->gtpc_addr6 || !sess->smf_n4_teid ||
        ogs_gtp2_sockaddr_to_f_teid(ogs_gtp_self()->gtpc_addr,NULL,&anchor,&length)!=OGS_OK || length!=9) {
        native_unknown(sess,"Reverse home control anchor unavailable");return;
    }
    anchor.interface_type=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C;anchor.teid=htobe32(sess->smf_n4_teid);
    packet=smf_n26_plane_eps_context(sess,s->plane,&anchor);
    if(!packet){native_unknown(sess,"Complete prepared reverse EPS context unavailable");return;}
    size=ogs_base64_encoded_size(packet->len);encoded=ogs_malloc(size);
    if(!encoded){ogs_pkbuf_free(packet);native_unknown(sess,"Reverse EPS encoding allocation failed");return;}
    ogs_base64_encode_from_buffer(encoded,size,packet->data,packet->len);ogs_pkbuf_free(packet);
    header.service.name=OpenAPI_service_name_ToString(OpenAPI_service_name_nsmf_pdusession);
    header.api.version=(char *)OGS_SBI_API_V1;header.resource.component[0]=(char *)OGS_SBI_RESOURCE_NAME_SM_CONTEXTS;
    header.resource.component[1]=s->reference;
    message.http.location=ogs_sbi_server_uri(ogs_sbi_server_from_stream(stream),&header);
    data.ue_eps_pdn_connection=encoded;message.SmContextRetrievedData=&data;
    ogs_sbi_server_send_response(stream,ogs_sbi_build_response(&message,200));
    ogs_free(message.http.location);ogs_free(encoded);s->stream_id=OGS_INVALID_POOL_ID;
}
static void native_created(smf_sess_t *sess,ogs_sbi_stream_t *stream)
{
    struct smf_n26_native_s *s=native_stage(sess);
    OpenAPI_sm_context_created_data_t data={0}; OpenAPI_snssai_t slice={0};
    OpenAPI_ref_to_binary_data_t binary={0}; ogs_sbi_message_t message={0}; ogs_sbi_header_t header={0};
    ogs_pkbuf_t *n2=smf_n26_plane_nr_setup(sess,s->plane);
    if(!n2) { native_unknown(sess,"Prepared target N2 context is unavailable"); return; }
    header.service.name=OpenAPI_service_name_ToString(OpenAPI_service_name_nsmf_pdusession);
    header.api.version=(char *)OGS_SBI_API_V1;
    header.resource.component[0]=(char *)OGS_SBI_RESOURCE_NAME_SM_CONTEXTS;
    header.resource.component[1]=s->reference;
    message.http.location=ogs_sbi_server_uri(ogs_sbi_server_from_stream(stream),&header);
    data.is_pdu_session_id=true; data.pdu_session_id=sess->psi;
    slice.sst=sess->s_nssai.sst; slice.sd=ogs_s_nssai_sd_to_string(sess->s_nssai.sd); data.s_nssai=&slice;
    data.ho_state=OpenAPI_ho_state_PREPARING;
    data.n2_sm_info_type=OpenAPI_n2_sm_info_type_PDU_RES_SETUP_REQ;
    binary.content_id=(char *)OGS_SBI_CONTENT_NGAP_SM_ID; data.n2_sm_info=&binary;
    message.SmContextCreatedData=&data; message.num_of_part=1;
    message.part[0].content_id=binary.content_id;
    message.part[0].content_type=(char *)OGS_SBI_CONTENT_NGAP_TYPE; message.part[0].pkbuf=n2;
    ogs_sbi_server_send_response(stream,ogs_sbi_build_response(&message,201));
    ogs_pkbuf_free(n2); ogs_free(message.http.location); ogs_free(slice.sd);
    s->stream_id=OGS_INVALID_POOL_ID;
}
static bool native_packet(smf_sess_t *sess,enum native_wait purpose);
static bool native_eps_reply(smf_sess_t *sess)
{
    struct smf_n26_native_s *s=native_stage(sess);ogs_gtp_xact_t *xact=ogs_gtp_xact_find_by_id(s->gtp_id);
    ogs_gtp2_message_t *m;ogs_gtp2_cause_t cause={0};ogs_pkbuf_t *packet;smf_bearer_t *b;unsigned i=0;int result;
    if(!xact)return false;
    m=ogs_calloc(1,sizeof(*m));m->h.type=OGS_GTP2_MODIFY_BEARER_RESPONSE_TYPE;m->h.teid=sess->sgw_s5c_teid;
    cause.value=OGS_GTP2_CAUSE_REQUEST_ACCEPTED;
    m->modify_bearer_response.cause.presence=1;m->modify_bearer_response.cause.data=&cause;m->modify_bearer_response.cause.len=sizeof(cause);
    ogs_list_for_each(&sess->bearer_list,b) {
        ogs_gtp2_tlv_bearer_context_t *bc=&m->modify_bearer_response.bearer_contexts_modified[i++];
        bc->presence=1;bc->eps_bearer_id.presence=1;bc->eps_bearer_id.u8=b->ebi;
        bc->cause.presence=1;bc->cause.data=&cause;bc->cause.len=sizeof(cause);
    }
    packet=ogs_gtp2_build_msg(m);result=packet ? ogs_gtp_xact_update_tx(xact,&m->h,packet) : OGS_ERROR;
    if(result==OGS_OK)result=ogs_gtp_xact_commit(xact);
    ogs_free(m);return result==OGS_OK;
}
static void native_timeout(ogs_pfcp_xact_t *xact,void *data)
{
    smf_sess_t *sess=smf_sess_find_by_id(OGS_POINTER_TO_UINT(data));
    struct smf_n26_native_s *s=native_stage(sess);
    if(!s || s->xact_id!=xact->id || xact->resource_operation_generation!=sess->n26_operation->generation) return;
    if(s->wait==NATIVE_WAIT_PREPARE) smf_n26_plane_prepared(sess,s->plane,xact,NULL);
    else if(s->wait==NATIVE_WAIT_COMMIT) smf_n26_plane_committed(sess,s->plane,xact,NULL);
    else smf_n26_plane_aborted(sess,s->plane,xact,NULL);
    native_unknown(sess,"Handover PFCP result is unknown; retain operation resources");
}
static bool native_packet(smf_sess_t *sess,enum native_wait purpose)
{
    struct smf_n26_native_s *s=native_stage(sess);
    ogs_pfcp_xact_t *xact; ogs_pfcp_header_t h={0}; ogs_pkbuf_t *packet;
    uint32_t teid[OGS_MAX_NUM_OF_BEARER]; unsigned int i;
    for(i=0;i<OGS_MAX_NUM_OF_BEARER;i++) teid[i]=s->downlink_teid;
    if(purpose==NATIVE_WAIT_PREPARE) packet=smf_n26_plane_prepare(sess,s->plane);
    else if(purpose==NATIVE_WAIT_COMMIT) packet=smf_n26_plane_commit(sess,s->plane,&s->downlink_ip,s->to_eps ? s->eps_downlink_teid : teid);
    else packet=smf_n26_plane_abort(sess,s->plane);
    if(!packet) return false;
    xact=ogs_pfcp_xact_local_create(sess->pfcp_node,native_timeout,OGS_UINT_TO_POINTER(sess->id));
    if(!xact) { ogs_pkbuf_free(packet); return false; }
    xact->local_seid=sess->smf_n4_seid; xact->resource_operation_generation=sess->n26_operation->generation;
    xact->modify_flags=OGS_PFCP_MODIFY_N26|SMF_N26_NATIVE_FLAG;
    h.type=OGS_PFCP_SESSION_MODIFICATION_REQUEST_TYPE; h.seid=sess->upf_n4_seid;
    if(ogs_pfcp_xact_update_tx(xact,&h,packet)!=OGS_OK) return false;
    sess->n26_operation->phase=SMF_N26_OP_N4_PENDING; s->xact_id=xact->id; s->wait=purpose;
    if(purpose==NATIVE_WAIT_PREPARE && !smf_n26_plane_prepare_sent(sess,s->plane,xact)) return false;
    if(purpose==NATIVE_WAIT_COMMIT && !smf_n26_plane_commit_sent(sess,s->plane,xact)) return false;
    if(purpose==NATIVE_WAIT_ABORT && !smf_n26_plane_abort_sent(sess,s->plane,xact)) return false;
    return ogs_pfcp_xact_commit(xact)==OGS_OK;
}

#include "n26-native-home.inc"

void smf_n26_native_pfcp(smf_sess_t *sess,ogs_pfcp_xact_t *xact,const ogs_pfcp_session_modification_response_t *r)
{
    struct smf_n26_native_s *s=native_stage(sess); bool success=false;
    ogs_sbi_stream_t *stream;
    bool stopped;
    if(!s || s->xact_id!=xact->id || xact->resource_operation_generation!=sess->n26_operation->generation) {
        ogs_pfcp_xact_commit(xact); return;
    }
    stopped=sess->n26_operation->phase==SMF_N26_OP_UNKNOWN || sess->n26_operation->phase==SMF_N26_OP_MANUAL_BLOCKED;
    if(s->wait==NATIVE_WAIT_PREPARE) success=smf_n26_plane_prepared(sess,s->plane,xact,r);
    else if(s->wait==NATIVE_WAIT_COMMIT) success=smf_n26_plane_committed(sess,s->plane,xact,r);
    else success=smf_n26_plane_aborted(sess,s->plane,xact,r);
    ogs_pfcp_xact_commit(xact);
    s->xact_id=OGS_INVALID_POOL_ID;
    if(!success || (stopped && s->wait!=NATIVE_WAIT_ABORT)) { native_unknown(sess,"Handover PFCP confirmation did not commit the owned stage"); return; }
    stream=ogs_sbi_stream_find_by_id(s->stream_id);
    if(s->wait==NATIVE_WAIT_PREPARE) {
        s->phase=NATIVE_PREPARED;
        if(s->home && s->idle_home) {
            s->idle_created=smf_n26_plane_home_created(sess,s->plane,NF_INSTANCE_ID(ogs_sbi_self()->nf_instance));
            if(!s->idle_created){native_unknown(sess,"Idle home prepared N16 snapshot unavailable");return;}
            s->phase=NATIVE_POLICY_COMMIT;s->policy_started=true;
            if(!smf_policy_start_access_update(sess,false))native_unknown(sess,"Idle home access update dispatch unconfirmed");
            return;
        }
        if(stream) {
            if(s->home)native_home_created(sess,stream);
            else if(s->to_eps)native_retrieved(sess,stream);
            else native_created(sess,stream);
        }
    } else if(s->wait==NATIVE_WAIT_COMMIT) {
        if(!smf_n26_plane_free(sess,s->plane)) { native_unknown(sess,"Committed plane ownership could not be transferred"); return; }
        s->plane=NULL;
        if(s->home) {
            if(!smf_n26_set_visited_uri(sess,s->home_callback)) {
                native_unknown(sess,"Committed home N9 callback ownership unavailable");return;
            }
            ogs_free(sess->pdu_session_ref);sess->pdu_session_ref=ogs_strdup(s->reference);
            sess->remote_dl_ip=s->downlink_ip;sess->remote_dl_teid=s->downlink_teid;
        } else if(!s->to_eps) {
            ogs_free(sess->amf_nf_id); sess->amf_nf_id=s->amf_id; s->amf_id=NULL;
            ogs_free(sess->sm_context_status_uri); sess->sm_context_status_uri=s->callback; s->callback=NULL;
            sess->guami=s->guami;
        }
        sess->sbi_rat_type=s->to_eps ? OpenAPI_rat_type_EUTRA : OpenAPI_rat_type_NR;
        sess->n26_mapped_context_ready=!s->to_eps;
        sess->up_cnx_state=OpenAPI_up_cnx_state_ACTIVATED;
        s->phase=NATIVE_COMMITTED;
        sess->n26_operation->phase=SMF_N26_OP_COMMITTED; sess->n26_switching=false;
        ogs_timer_stop(sess->n26_operation->deadline_timer);
        if(s->to_eps) {
            char *retired=ogs_strdup(s->reference);
            if(!retired){native_unknown(sess,"Committed reverse source reference retirement unconfirmed");return;}
            s->old_reference=sess->sm_context_ref;sess->sm_context_ref=retired;
            if(sess->vsmf_pdu_session_uri) {
                ogs_free(sess->vsmf_pdu_session_uri);sess->vsmf_pdu_session_uri=NULL;
                ogs_free(sess->pdu_session_ref);sess->pdu_session_ref=NULL;
                if(sess->v_smf.client){ogs_sbi_client_remove(sess->v_smf.client);sess->v_smf.client=NULL;}
            }
            if(!native_eps_reply(sess)){native_unknown(sess,"Reverse S5 commit response dispatch unconfirmed");return;}
            ogs_info("N26 reverse home default/GBR committed after N7, UECM deletion and N4 confirmation");
        } else if(s->home) {
            if(stream) {
                if(s->idle_home)native_home_created(sess,stream);
                else ogs_sbi_send_http_status_no_content(stream);
            }
            ogs_info("N26 home N9 committed after visited Notify, N7, UECM and N4 confirmation");
        } else if(stream) smf_sbi_send_sm_context_updated_data(sess,stream,OpenAPI_up_cnx_state_ACTIVATED,
            OpenAPI_ho_state_COMPLETED,NULL,0,NULL);
        s->stream_id=OGS_INVALID_POOL_ID;
    } else {
        if(!smf_n26_plane_free(sess,s->plane)) { native_unknown(sess,"Confirmed target cleanup could not release local reservations"); return; }
        s->plane=NULL;
        native_restore_reference(sess); s->phase=NATIVE_ABORTED;
        sess->n26_operation->phase=SMF_N26_OP_COMMITTED; sess->n26_switching=false;
        ogs_timer_stop(sess->n26_operation->deadline_timer);
        if(stream) ogs_sbi_send_http_status_no_content(stream);
        s->stream_id=OGS_INVALID_POOL_ID;
    }
}
static void native_start_uecm(smf_sess_t *sess)
{
    struct smf_n26_native_s *s=native_stage(sess);
    s->phase=NATIVE_UECM_REGISTERING;s->uecm_started=true;sess->n26_operation->phase=SMF_N26_OP_UECM_PENDING;
    if(smf_sbi_discover_and_send(OpenAPI_service_name_nudm_uecm,NULL,
        s->to_eps ? smf_nudm_uecm_build_deregistration : smf_nudm_uecm_build_registration,
        sess,NULL,SMF_N26_NATIVE_UECM_REGISTER,NULL)!=OGS_OK)
        native_unknown(sess,"Target UDM SMF registration dispatch unconfirmed");
}
static void native_start_sdm(smf_sess_t *sess)
{
    struct smf_n26_native_s *s=native_stage(sess);s->phase=NATIVE_SDM_CHANGING;
    if(smf_sbi_discover_and_send(OpenAPI_service_name_nudm_sdm,NULL,
        s->to_eps ? smf_nudm_sdm_build_subscription_delete : smf_nudm_sdm_build_subscription,
        sess,NULL,SMF_N26_NATIVE_SDM_CHANGE,(void *)OGS_SBI_RESOURCE_NAME_SM_DATA)!=OGS_OK)
        native_unknown(sess,"Owned UDM SM data subscription dispatch unconfirmed");
}
bool smf_n26_native_sdm_pending(smf_sess_t *sess)
{struct smf_n26_native_s *s=native_stage(sess);return s && s->phase==NATIVE_SDM_CHANGING;}
void smf_n26_native_sdm_result(smf_sess_t *sess,uint64_t generation,ogs_sbi_message_t *m)
{
    struct smf_n26_native_s *s=native_stage(sess);
    if(!s || s->phase!=NATIVE_SDM_CHANGING || sess->n26_operation->generation!=generation)return;
    if(sess->n26_operation->phase==SMF_N26_OP_UNKNOWN || sess->n26_operation->phase==SMF_N26_OP_MANUAL_BLOCKED ||
        (s->to_eps ? m->res_status!=204 : (m->res_status!=201 || !m->http.location))) {
        native_unknown(sess,"Owned UDM SM data subscription result unconfirmed");return;
    }
    if(s->to_eps){UDM_SDM_CLEAR(sess);native_start_uecm(sess);return;}
    if(!smf_nudm_sdm_handle_subscription(sess,NULL,m)){native_unknown(sess,"Owned SM data subscription reference unavailable");return;}
    s->phase=NATIVE_COMMITTING;
    if(!native_packet(sess,NATIVE_WAIT_COMMIT))native_unknown(sess,"Target N4 commit dispatch unconfirmed after SM data subscription");
}
bool smf_n26_native_policy(smf_sess_t *sess,bool success)
{
    struct smf_n26_native_s *s=native_stage(sess);
    if(!s) return false;
    if(s->phase!=NATIVE_POLICY_COMMIT || !success ||
        memcmp(&sess->session.qos,&s->prepared_qos,sizeof(s->prepared_qos)) ||
        sess->session.ambr.uplink!=s->prepared_ambr.uplink || sess->session.ambr.downlink!=s->prepared_ambr.downlink) {
        native_unknown(sess,"Target N7 result differs from the prepared resources; reconciliation required"); return true;
    }
    /* EPS source sessions have no 5GS UECM registration. Establish the real
     * target SMF registration after completion/N7 confirmation, before N4
     * commit; ordinary 5GS release must later delete an actual resource. */
    if(s->to_eps && UDM_SDM_SUBSCRIBED(sess))native_start_sdm(sess);
    else native_start_uecm(sess);
    return true;
}
void smf_n26_native_uecm_result(smf_sess_t *sess,uint64_t generation,int status)
{
    struct smf_n26_native_s *s=native_stage(sess);
    if(!s || !sess->n26_operation || sess->n26_operation->generation!=generation) return;
    if(s->phase!=NATIVE_UECM_REGISTERING) return;
    if(s->to_eps ? status==OGS_SBI_HTTP_STATUS_NO_CONTENT :
        (status==OGS_SBI_HTTP_STATUS_OK || status==OGS_SBI_HTTP_STATUS_CREATED)) s->uecm_registered=true;
    if(sess->n26_operation->phase!=SMF_N26_OP_UECM_PENDING || !s->uecm_registered) {
        native_unknown(sess,"Target UDM SMF registration not confirmed within the owned operation");return;
    }
    if(!s->to_eps && !UDM_SDM_SUBSCRIBED(sess)){native_start_sdm(sess);return;}
    s->phase=NATIVE_COMMITTING;
    if(!native_packet(sess,NATIVE_WAIT_COMMIT)) native_unknown(sess,"Target commit dispatch unconfirmed after UECM registration");
}
static bool native_members_match(smf_sess_t *sess,const ogs_gtp2_tlv_pdn_connection_t *p)
{
    smf_bearer_t *b; unsigned int j,count=0,matched=0;
    for(j=0;j<OGS_BEARER_PER_UE;j++) if(p->bearer_contexts[j].presence) count++;
    if(count!=ogs_list_count(&sess->bearer_list)) return false;
    ogs_list_for_each(&sess->bearer_list,b) {
        const ogs_gtp2_tlv_bearer_context_t *context=NULL; ogs_gtp2_f_teid_t up={0};
        ogs_gtp2_bearer_qos_t qos,expected={0}; ogs_ip_t ip; ogs_tlv_octet_t q;
        for(j=0;j<OGS_BEARER_PER_UE;j++) if(p->bearer_contexts[j].presence &&
            p->bearer_contexts[j].eps_bearer_id.presence && p->bearer_contexts[j].eps_bearer_id.u8==b->ebi) {
            if(context) return false;
            context=&p->bearer_contexts[j];
        }
        if(!context || !context->s5_s8_u_pgw_f_teid.presence || context->s5_s8_u_pgw_f_teid.len!=9 ||
            !context->s5_s8_u_pgw_f_teid.data || !b->pgw_s5u_addr ||
            ogs_sockaddr_to_ip(b->pgw_s5u_addr,b->pgw_s5u_addr6,&ip)!=OGS_OK) return false;
        memcpy(&up,context->s5_s8_u_pgw_f_teid.data,9); q=context->bearer_level_qos;
        /* The source MME can only return the GTP Bearer QoS representation
         * originally sent to it (whole kbps), while the policy/QER retains
         * bps precision, e.g. 100800 bps -> 100 kbps. Compare that exact
         * representation; never replace the authoritative policy rates. */
        expected.qci=b->qos.index;expected.priority_level=b->qos.arp.priority_level;
        expected.pre_emption_capability=b->qos.arp.pre_emption_capability;
        expected.pre_emption_vulnerability=b->qos.arp.pre_emption_vulnerability;
        expected.ul_mbr=b->qos.mbr.uplink;expected.dl_mbr=b->qos.mbr.downlink;
        expected.ul_gbr=b->qos.gbr.uplink;expected.dl_gbr=b->qos.gbr.downlink;
        if(!up.ipv4 || up.ipv6 || up.interface_type!=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U ||
            up.addr!=ip.addr || be32toh(up.teid)!=b->pgw_s5u_teid ||
            !q.presence || !q.data || ogs_gtp2_parse_bearer_qos(&qos,&q)!=GTP2_BEARER_QOS_LEN ||
            !ogs_gtp2_n26_qos_same_wire(&expected,&qos)) return false;
        matched++;
    }
    return matched==count;
}
static bool native_local_guami(const ogs_guami_t *guami)
{
    int i;
    for(i=0;i<ogs_local_conf()->num_of_serving_plmn_id;i++)
        if(!memcmp(&guami->plmn_id,&ogs_local_conf()->serving_plmn_id[i],sizeof(guami->plmn_id))) return true;
    return false;
}
bool smf_n26_native_gtp(smf_sess_t *sess,ogs_gtp_xact_t *xact,ogs_gtp2_message_t *message)
{
    struct smf_n26_native_s *s=native_stage(sess);ogs_gtp2_modify_bearer_request_t *r;
    ogs_gtp2_f_teid_t cp,up[OGS_MAX_NUM_OF_BEARER];ogs_ip_t ip={0},current;
    smf_bearer_t *b;unsigned i,j,count=0,seen=0;uint32_t teid[OGS_MAX_NUM_OF_BEARER];ogs_gtp2_uli_t uli;bool fresh=false;
    if(sess && !sess->epc && HOME_ROUTED_ROAMING_IN_HSMF(sess) &&
        message->h.type==OGS_GTP2_MODIFY_BEARER_REQUEST_TYPE &&
        (!s || s->phase==NATIVE_COMMITTED || s->phase==NATIVE_ABORTED)) {
        if(!sess->n26 || !sess->policy_n7 || sess->n26_switching || !smf_n26_operation_begin(sess,true))goto rejected;
        s=ogs_calloc(1,sizeof(*s));sess->n26_operation->native=s;s->to_eps=true;fresh=true;
        s->prepared_qos=sess->session.qos;s->prepared_ambr=sess->session.ambr;
        s->reference=ogs_msprintf("ho-%u-%llu-%s",sess->id,(unsigned long long)sess->n26_operation->generation,NF_INSTANCE_ID(ogs_sbi_self()->nf_instance));
        s->plane=smf_n26_plane_existing_s8(sess);if(!s->plane)goto rejected;
        s->phase=NATIVE_PREPARED;sess->n26_operation->phase=SMF_N26_OP_N4_PENDING;
    }
    if(!s || !s->to_eps || message->h.type!=OGS_GTP2_MODIFY_BEARER_REQUEST_TYPE)return false;
    if(s->phase==NATIVE_COMMITTED && sess->epc)return false;
    r=&message->modify_bearer_request;
    if(s->phase!=NATIVE_PREPARED || sess->epc || !s->plane || !sess->n26_operation ||
        sess->n26_operation->phase==SMF_N26_OP_UNKNOWN || sess->n26_operation->phase==SMF_N26_OP_MANUAL_BLOCKED ||
        !r->sender_f_teid_for_control_plane.presence || !r->sender_f_teid_for_control_plane.data ||
        r->sender_f_teid_for_control_plane.len!=9 || !r->user_location_information.presence ||
        ogs_gtp2_parse_uli(&uli,&r->user_location_information)!=r->user_location_information.len ||
        !uli.flags.tai || !uli.flags.e_cgi)goto rejected;
    memcpy(&cp,r->sender_f_teid_for_control_plane.data,9);
    if(!cp.ipv4 || cp.ipv6 || !cp.addr || !cp.teid || cp.interface_type!=OGS_GTP2_F_TEID_S5_S8_SGW_GTP_C)goto rejected;
    ogs_list_for_each(&sess->bearer_list,b) {
        const ogs_gtp2_tlv_bearer_context_t *bc=NULL;
        if(count>=OGS_MAX_NUM_OF_BEARER || b->ebi<5 || b->ebi>15)goto rejected;
        for(j=0;j<OGS_BEARER_PER_UE;j++)if(r->bearer_contexts_to_be_modified[j].presence &&
            r->bearer_contexts_to_be_modified[j].eps_bearer_id.presence &&
            r->bearer_contexts_to_be_modified[j].eps_bearer_id.u8==b->ebi) {
            if(bc)goto rejected;
            bc=&r->bearer_contexts_to_be_modified[j];
        }
        if(!bc || !bc->s4_u_sgsn_f_teid.presence || !bc->s4_u_sgsn_f_teid.data || bc->s4_u_sgsn_f_teid.len!=9)goto rejected;
        memcpy(&up[count],bc->s4_u_sgsn_f_teid.data,9);
        if(!up[count].ipv4 || up[count].ipv6 || !up[count].addr || !up[count].teid ||
            up[count].interface_type!=OGS_GTP2_F_TEID_S5_S8_SGW_GTP_U ||
            ogs_gtp2_f_teid_to_ip(&up[count],&current)!=OGS_OK)goto rejected;
        if(count && memcmp(&ip,&current,sizeof(ip)))goto rejected;
        for(i=0;i<count;i++)if(up[i].teid==up[count].teid)goto rejected;
        ip=current;teid[count]=be32toh(up[count].teid);seen|=1u<<b->ebi;count++;
    }
    for(j=0,i=0;j<OGS_BEARER_PER_UE;j++)if(r->bearer_contexts_to_be_modified[j].presence) {
        const ogs_gtp2_tlv_bearer_context_t *bc=&r->bearer_contexts_to_be_modified[j];
        if(!bc->eps_bearer_id.presence || bc->eps_bearer_id.u8>15 || !(seen&(1u<<bc->eps_bearer_id.u8)))goto rejected;
        i++;
    }
    if(!count || count!=i)goto rejected;
    /* Publish endpoints only after the complete member set has been checked.
     * The owned plane keeps source FAR/PDR identities until N4 confirmation. */
    s->gtp_id=xact->id;s->downlink_ip=ip;memcpy(s->eps_downlink_teid,teid,count*sizeof(*teid));
    sess->sgw_s5c_teid=be32toh(cp.teid);ogs_gtp2_f_teid_to_ip(&cp,&sess->sgw_s5c_ip);OGS_SETUP_GTP_NODE(sess,xact->gnode);
    for(i=0,b=ogs_list_first(&sess->bearer_list);b;b=ogs_list_next(b),i++) {
        b->sgw_s5u_ip=ip;b->sgw_s5u_teid=teid[i];
    }
    ogs_nas_to_plmn_id(&sess->e_tai.plmn_id,&uli.tai.nas_plmn_id);sess->e_tai.tac=uli.tai.tac;
    ogs_nas_to_plmn_id(&sess->e_cgi.plmn_id,&uli.e_cgi.nas_plmn_id);sess->e_cgi.cell_id=uli.e_cgi.cell_id;
    sess->gtp_rat_type=OGS_GTP2_RAT_TYPE_EUTRAN;
    if(sess->gtp.version!=2)smf_metrics_inst_global_inc(SMF_METR_GLOB_GAUGE_GTP2_SESSIONS_ACTIVE);
    sess->gtp.version=2;
    s->phase=NATIVE_POLICY_COMMIT;s->policy_started=true;
    if(!smf_policy_start_access_update(sess,true))native_unknown(sess,"Reverse EPS policy update dispatch unconfirmed");
    return true;
rejected:
    if(fresh) {
        sess->n26_operation->phase=SMF_N26_OP_COMMITTED;sess->n26_switching=false;
        smf_n26_operation_free(sess);
    }
    ogs_gtp_send_error_message(xact,sess->sgw_s5c_teid,OGS_GTP2_MODIFY_BEARER_RESPONSE_TYPE,OGS_GTP2_CAUSE_TEMPORARILY_REJECTED_DUE_TO_HANDOVER_IN_PROGRESS);
    return true;
}
bool smf_n26_native_sbi(ogs_sbi_stream_t *stream,ogs_sbi_message_t *message)
{
    if(native_home_sbi(stream,message))return true;
    OpenAPI_sm_context_create_data_t *r=message->SmContextCreateData;
    OpenAPI_sm_context_update_data_t *u=message->SmContextUpdateData;
    smf_sess_t *sess=NULL; struct smf_n26_native_s *s;
    if(message->SmContextRetrieveData && message->SmContextRetrieveData->target_mme_cap &&
        message->SmContextRetrieveData->sm_context_type==OpenAPI_sm_context_type_EPS_PDN_CONNECTION &&
        message->h.resource.component[1]) {
        uint8_t digest[32];cJSON *json;char *text;
        sess=smf_sess_find_by_sm_context_ref(message->h.resource.component[1]);
        if(!sess || HOME_ROUTED_ROAMING_IN_VSMF(sess))return false;
        json=OpenAPI_sm_context_retrieve_data_convertToJSON(message->SmContextRetrieveData);
        text=json ? cJSON_PrintUnformatted(json) : NULL;
        if(!text){cJSON_Delete(json);ogs_sbi_server_send_error(stream,400,message,"Reverse prepare request unavailable",NULL,NULL);return true;}
        native_digest(text,strlen(text),digest);cJSON_free(text);cJSON_Delete(json);s=native_stage(sess);
        if(s && s->to_eps && s->phase==NATIVE_PREPARED && !memcmp(s->request_digest,digest,32)) {
            native_retrieved(sess,stream);return true;
        }
        if(!smf_self()->n26 || sess->epc || !sess->n26 || !sess->psi || sess->policy_psi_internal || !sess->policy_n7 ||
            smf_n26_operation_busy(sess) || sess->n26_switching || !sess->sm_context_ref ||
            !smf_n26_operation_begin(sess,true)) {
            ogs_sbi_server_send_error(stream,409,message,"Reverse source resource ownership unavailable",NULL,NULL);return true;
        }
        s=ogs_calloc(1,sizeof(*s));sess->n26_operation->native=s;s->to_eps=true;
        memcpy(s->request_digest,digest,32);s->prepared_qos=sess->session.qos;s->prepared_ambr=sess->session.ambr;
        s->stream_id=ogs_sbi_id_from_stream(stream);
        s->reference=ogs_msprintf("ho-%u-%llu-%s",sess->id,(unsigned long long)sess->n26_operation->generation,
            NF_INSTANCE_ID(ogs_sbi_self()->nf_instance));
        s->plane=smf_n26_plane_new(sess,OGS_PFCP_3GPP_INTERFACE_TYPE_S5_S8_U);
        if(!s->plane) {
            native_error(sess,409,"Reverse EPS ingress unavailable before dispatch");
            sess->n26_operation->phase=SMF_N26_OP_COMMITTED;sess->n26_switching=false;smf_n26_operation_free(sess);return true;
        }
        if(!native_packet(sess,NATIVE_WAIT_PREPARE))native_unknown(sess,"Reverse preparation dispatch unconfirmed");
        return true;
    }
    if(r && r->ho_state==OpenAPI_ho_state_PREPARING && r->ue_eps_pdn_connection) {
        ogs_pkbuf_t *packet=NULL; ogs_gtp2_tlv_pdn_connection_t p;
        ogs_gtp2_f_teid_t cp={0}; ogs_guami_t guami; uint8_t digest[32]; int size;
        if(!r->h_smf_uri && r->supi && r->dnn && r->s_nssai && r->serving_nf_id && *r->serving_nf_id &&
            r->sm_context_status_uri && r->guami && ogs_sbi_parse_guami(&guami,r->guami) && native_local_guami(&guami) &&
            strlen(r->ue_eps_pdn_connection)<=OGS_MAX_SDU_LEN*2 && native_request_digest(r,digest)) {
            packet=ogs_pkbuf_alloc(NULL,ogs_base64_decoded_size(r->ue_eps_pdn_connection));
            size=ogs_base64_decode_to_buffer(packet->data,ogs_pkbuf_tailroom(packet),r->ue_eps_pdn_connection);
            if(size>0) {
                ogs_pkbuf_put(packet,size);
                if(ogs_gtp2_n26_unpack_pdn(&p,packet)==OGS_OK && p.pgw_s5_s8_ip_address_for_control_plane_or_pmip.presence &&
                    p.pgw_s5_s8_ip_address_for_control_plane_or_pmip.data && p.pgw_s5_s8_ip_address_for_control_plane_or_pmip.len==9) {
                    memcpy(&cp,p.pgw_s5_s8_ip_address_for_control_plane_or_pmip.data,9);
                    if(cp.ipv4 && !cp.ipv6 && cp.interface_type==OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C &&
                        ogs_gtp_self()->gtpc_addr && cp.addr==ogs_gtp_self()->gtpc_addr->sin.sin_addr.s_addr)
                        sess=smf_sess_find_by_teid(be32toh(cp.teid));
                }
            }
        }
        s=native_stage(sess);
        if(s && (s->phase==NATIVE_PREPARED || s->phase==NATIVE_RAN_READY) && !memcmp(s->request_digest,digest,32)) {
            native_created(sess,stream); if(packet) ogs_pkbuf_free(packet); return true;
        }
        if(!sess || !smf_self()->n26 || !sess->epc || !sess->n26 || !sess->policy_n7 || sess->policy_psi_internal ||
            smf_n26_operation_busy(sess) || sess->n26_switching ||
            strcmp(smf_ue_find_by_id(sess->smf_ue_id)->supi,r->supi) || strcmp(sess->session.name,r->dnn) ||
            r->s_nssai->sst!=sess->s_nssai.sst || ogs_s_nssai_sd_from_string(r->s_nssai->sd).v!=sess->s_nssai.sd.v ||
            !p.ipv4_address.presence || p.ipv4_address.len!=4 || !p.ipv4_address.data ||
            memcmp(p.ipv4_address.data,&sess->paa.addr,4) || !native_members_match(sess,&p)) {
            if(packet) ogs_pkbuf_free(packet);
            ogs_sbi_server_send_error(stream,409,message,"Native handover source/context precheck failed",NULL,NULL); return true;
        }
        ogs_pkbuf_free(packet);
        if(!smf_n26_operation_begin(sess,false)) {
            ogs_sbi_server_send_error(stream,409,message,"Source resource operation is busy",NULL,NULL); return true;
        }
        s=ogs_calloc(1,sizeof(*s)); sess->n26_operation->native=s;
        s->amf_id=ogs_strdup(r->serving_nf_id); s->callback=ogs_strdup(r->sm_context_status_uri); s->guami=guami;
        memcpy(s->request_digest,digest,32); s->prepared_qos=sess->session.qos; s->prepared_ambr=sess->session.ambr;
        s->stream_id=ogs_sbi_id_from_stream(stream); s->old_reference=sess->sm_context_ref;
        s->reference=ogs_msprintf("ho-%u-%llu-%s",sess->id,(unsigned long long)sess->n26_operation->generation,
            NF_INSTANCE_ID(ogs_sbi_self()->nf_instance));
        sess->sm_context_ref=ogs_strdup(s->reference);
        s->plane=smf_n26_plane_new(sess,OGS_PFCP_3GPP_INTERFACE_TYPE_N3_3GPP_ACCESS);
        if(!s->plane) {
            native_restore_reference(sess); native_error(sess,409,"Target ingress resources unavailable before N4 dispatch");
            sess->n26_operation->phase=SMF_N26_OP_COMMITTED; sess->n26_switching=false;
            smf_n26_operation_free(sess); return true;
        }
        if(!native_packet(sess,NATIVE_WAIT_PREPARE)) native_unknown(sess,"Handover preparation dispatch unconfirmed");
        return true;
    }
    /* Ordinary/legacy requests must continue through their original handler;
     * in particular no session lookup is needed for an unrelated message. */
    if((!u || (!u->ho_state && u->n2_sm_info_type!=OpenAPI_n2_sm_info_type_HANDOVER_REQ_ACK)) &&
        (!message->h.resource.component[1] || strncmp(message->h.resource.component[1],"ho-",3))) return false;
    if(!message->h.resource.component[0] || strcmp(message->h.resource.component[0],OGS_SBI_RESOURCE_NAME_SM_CONTEXTS) ||
        !message->h.resource.component[1] || !(sess=smf_sess_find_by_sm_context_ref(message->h.resource.component[1])) ||
        !(s=native_stage(sess))) return false;
    if(s->phase==NATIVE_ABORTED) {
        if(strcmp(message->h.resource.component[1],s->reference) && sess->sm_context_ref &&
            !strcmp(message->h.resource.component[1],sess->sm_context_ref) &&
            (!u || (!u->ho_state && u->n2_sm_info_type!=OpenAPI_n2_sm_info_type_HANDOVER_REQ_ACK)))return false;
        if(!strcmp(message->h.resource.component[1],s->reference) && u && u->ho_state==OpenAPI_ho_state_CANCELLED) ogs_sbi_send_http_status_no_content(stream);
        else ogs_sbi_server_send_error(stream,410,message,"Handover reference retired",NULL,NULL);
        return true;
    }
    if(s->phase==NATIVE_COMMITTED && sess->sm_context_ref && !strcmp(message->h.resource.component[1],sess->sm_context_ref) &&
        (!u || (!u->ho_state && u->n2_sm_info_type!=OpenAPI_n2_sm_info_type_HANDOVER_REQ_ACK)))return false;
    if(!u || (!u->ho_state && !u->n2_sm_info)) return false;
    if(u->ho_state==OpenAPI_ho_state_CANCELLED) {
        if(s->policy_started) goto pending;
        if(s->phase!=NATIVE_PREPARED && s->phase!=NATIVE_RAN_READY && s->phase!=NATIVE_UNKNOWN) goto pending;
        s->stream_id=ogs_sbi_id_from_stream(stream); s->phase=NATIVE_ABORTING;
        if(!native_packet(sess,NATIVE_WAIT_ABORT)) native_unknown(sess,"Prepared ingress cleanup dispatch unconfirmed");
        return true;
    }
    if(s->to_eps)goto pending; /* no reverse commit before target MME coordination */
    if(sess->n26_operation->phase==SMF_N26_OP_MANUAL_BLOCKED || sess->n26_operation->phase==SMF_N26_OP_UNKNOWN) goto pending;
    if(u->n2_sm_info_type==OpenAPI_n2_sm_info_type_HANDOVER_REQ_ACK && u->n2_sm_info) {
        ogs_pkbuf_t *n2=ogs_sbi_find_part_by_content_id(message,u->n2_sm_info->content_id); uint8_t digest[32];
        if(!n2 || (s->phase!=NATIVE_PREPARED && s->phase!=NATIVE_RAN_READY)) goto pending;
        native_digest(n2->data,n2->len,digest);
        if(s->phase==NATIVE_RAN_READY && memcmp(digest,s->ack_digest,32)) goto pending;
        if(smf_n26_plane_nr_ack(sess,s->plane,stream,n2,&s->downlink_ip,&s->downlink_teid)) {
            memcpy(s->ack_digest,digest,32); s->phase=NATIVE_RAN_READY;
        }
        return true;
    }
    if(u->ho_state==OpenAPI_ho_state_COMPLETED) {
        if(s->phase==NATIVE_COMMITTED) {
            smf_sbi_send_sm_context_updated_data(sess,stream,OpenAPI_up_cnx_state_ACTIVATED,OpenAPI_ho_state_COMPLETED,NULL,0,NULL); return true;
        }
        if(s->phase!=NATIVE_RAN_READY || !u->ue_location || !u->ue_location->nr_location ||
            !ogs_sbi_parse_nr_location(&sess->nr_tai,&sess->nr_cgi,u->ue_location->nr_location)) goto pending;
        s->stream_id=ogs_sbi_id_from_stream(stream); s->phase=NATIVE_POLICY_COMMIT; s->policy_started=true;
        if(!smf_policy_start_access_update(sess,false)) native_unknown(sess,"Target access policy update unconfirmed");
        return true;
    }
pending:
    ogs_sbi_server_send_error(stream,409,message,"Handover stage/ownership does not permit this request",NULL,NULL); return true;
}
