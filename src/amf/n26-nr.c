/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26.h"
#include "sbi-path.h"
#include "ngap-path.h"

static bool nr_stopping;
static uint64_t nr_generation;
void amf_n26_nr_init(void){nr_stopping=false;}
void amf_n26_nr_final(void){nr_stopping=true;}
static void nr_failure(amf_ue_t *ue,bool unknown);
bool amf_n26_nr_removable(amf_ue_t *ue)
{
    if(nr_stopping || !ue || ue->n26_nr_phase==AMF_N26_NR_NONE)return true;
    nr_failure(ue,true);return false;
}
bool amf_n26_nr_session_removable(amf_sess_t *sess)
{
    amf_ue_t *ue=amf_ue_find_by_id(sess->amf_ue_id);unsigned i;
    if(nr_stopping || !ue || ue->n26_nr_phase==AMF_N26_NR_NONE)return true;
    for(i=0;i<ue->n26_nr_count;i++)if(ue->n26_nr_member[i].id==sess->id){nr_failure(ue,true);return false;}
    return true;
}
static bool nr_source_owner(amf_ue_t *ue)
{
    unsigned i;ran_ue_t *ran=ran_ue_find_by_id(ue->n26_nr_source_ran);
    if(!ran || ran->amf_ue_id!=ue->id || ran->id!=ue->ran_ue_id || ogs_list_count(&ue->sess_list)!=ue->n26_nr_count)return false;
    for(i=0;i<ue->n26_nr_count;i++) {
        amf_sess_t *sess=amf_sess_find_by_id(ue->n26_nr_member[i].id);
        if(!sess || sess->amf_ue_id!=ue->id || sess->psi!=ue->n26_nr_member[i].psi)return false;
    }
    return true;
}

bool amf_n26_pack_eps_target(const NGAP_TargetID_t *id, uint8_t wire[9])
{
    const NGAP_TargeteNB_ID_t *target;
    const BIT_STRING_t *bits;
    uint32_t enb;
    if (!id || !wire || id->present!=NGAP_TargetID_PR_targeteNB_ID ||
        !(target=id->choice.targeteNB_ID) || !target->globalENB_ID ||
        !target->globalENB_ID->ngENB_ID || !target->selected_EPS_TAI ||
        target->globalENB_ID->ngENB_ID->present!=NGAP_NgENB_ID_PR_macroNgENB_ID ||
        target->globalENB_ID->pLMNIdentity.size!=3 || !target->globalENB_ID->pLMNIdentity.buf ||
        target->selected_EPS_TAI->pLMNIdentity.size!=3 || !target->selected_EPS_TAI->pLMNIdentity.buf ||
        target->selected_EPS_TAI->ePS_TAC.size!=2 || !target->selected_EPS_TAI->ePS_TAC.buf ||
        memcmp(target->globalENB_ID->pLMNIdentity.buf,target->selected_EPS_TAI->pLMNIdentity.buf,3)) return false;
    bits=&target->globalENB_ID->ngENB_ID->choice.macroNgENB_ID;
    if (!bits->buf || bits->size!=3 || bits->bits_unused!=4) return false;
    { BIT_STRING_t view=*bits; ogs_asn_BIT_STRING_to_uint32(&view,&enb); }
    wire[0]=1; memcpy(wire+1,target->globalENB_ID->pLMNIdentity.buf,3);
    wire[4]=enb>>16; wire[5]=enb>>8; wire[6]=enb;
    memcpy(wire+7,target->selected_EPS_TAI->ePS_TAC.buf,2); return true;
}

ogs_pkbuf_t *amf_n26_build_nr_relocation(amf_ue_t *ue,
        const ogs_gtp2_f_teid_t *sender, const uint8_t target[9], const ogs_pkbuf_t *container)
{
    ogs_gtp2_message_t *message;
    ogs_gtp2_forward_relocation_request_t *r;
    ogs_gtp2_n26_mm_context_t context={0};
    uint8_t mm[OGS_GTP2_N26_MM_CONTEXT_MAX_LEN], imsi[8], kenb[32], nh[32];
    uint8_t cause[2]={0,16}, *transparent;
    amf_sess_t *sess; ogs_pkbuf_t *packet=NULL;
    int i=0, imsi_len;
    if (!ue || !ue->supi || strncmp(ue->supi,"imsi-",5) || strlen(ue->supi+5)>15 ||
        !SECURITY_CONTEXT_IS_VALID(ue) || !ue->n26_eps_int || ue->dl_count>=0xffffff ||
        !sender || !sender->ipv4 || sender->ipv6 || !sender->teid ||
        sender->interface_type!=OGS_GTP2_F_TEID_N26_AMF_GTP_C ||
        !target || target[0]!=1 || (target[4]&0xf0) || !container || !container->len ||
        container->len>=OGS_MAX_SDU_LEN) return NULL;
    message=ogs_calloc(1,sizeof(*message)); r=&message->forward_relocation_request;
    transparent=ogs_malloc(container->len+1); transparent[0]=3;
    memcpy(transparent+1,container->data,container->len);
    context.ksi=ue->nas.amf.ksi; context.integrity_algorithm=ue->n26_eps_int;
    context.cipher_algorithm=ue->n26_eps_enc;
    context.dl_count=ue->dl_count; context.ul_count=ue->ul_count.i32;
    /* TS 33.501 8.3.2: use current DL COUNT (not idle UL COUNT); caller burns
     * that COUNT exactly once before sending. NH is derived twice, NCC=2. */
    ogs_kdf_kasme_from_kamf_handover(ue->kamf,ue->dl_count,context.kasme);
    ogs_kdf_kenb(context.kasme,UINT32_MAX,kenb);
    ogs_kdf_nh_enb(context.kasme,kenb,nh); ogs_kdf_nh_enb(context.kasme,nh,context.nh);
    context.nh_present=true; context.ncc=2; context.eps_context_type=2;
    context.ue_capability_len=context.nr_capability_len=2;
    context.ue_capability[0]=ue->ue_security_capability.eutra_ea;
    context.ue_capability[1]=ue->ue_security_capability.eutra_ia;
    context.nr_capability[0]=ue->ue_security_capability.nr_ea;
    context.nr_capability[1]=ue->ue_security_capability.nr_ia;
    if (ogs_gtp2_build_n26_mm_context(&r->mme_sgsn_amf_ue_mm_context,&context,mm,sizeof(mm))<0) goto out;
    ogs_list_for_each(&ue->sess_list,sess) {
        ogs_gtp2_tlv_pdn_connection_t *p;
        unsigned int j,k, count=0;
        if (i==OGS_MAX_NUM_OF_SESS || !sess->n26_eps_pdn) goto out;
        p=&r->mme_sgsn_amf_ue_eps_pdn_connections[i];
        if (ogs_gtp2_n26_unpack_pdn(p,sess->n26_eps_pdn)!=OGS_OK) goto out;
        for(j=0;j<OGS_BEARER_PER_UE;j++) {
            if (!p->bearer_contexts[j].presence) continue;
            if (++count>OGS_MAX_NUM_OF_BEARER || !p->bearer_contexts[j].s5_s8_u_pgw_f_teid.presence ||
                p->bearer_contexts[j].s5_s8_u_pgw_f_teid.len!=9) goto out;
            /* Distinct EPS ingress tunnels are required for distinct EBIs.
             * Repeating the shared NR tunnel without QFI would misroute GBR. */
            for(k=0;k<j;k++)
                if (p->bearer_contexts[k].presence &&
                    !memcmp(p->bearer_contexts[k].s5_s8_u_pgw_f_teid.data,
                        p->bearer_contexts[j].s5_s8_u_pgw_f_teid.data,9)) goto out;
        }
        if (!count) goto out;
        i++;
    }
    if (!i) goto out;
    ogs_bcd_to_buffer(ue->supi+5,imsi,&imsi_len);
    r->imsi.presence=1; r->imsi.data=imsi; r->imsi.len=imsi_len;
    r->sender_s_f_teid_for_control_plane.presence=1;
    r->sender_s_f_teid_for_control_plane.data=(void *)sender; r->sender_s_f_teid_for_control_plane.len=9;
    r->target_identification.presence=1; r->target_identification.data=(void *)target; r->target_identification.len=9;
    r->selected_plmn_id.presence=1; r->selected_plmn_id.data=(void *)(target+1); r->selected_plmn_id.len=3;
    r->e_utran_transparent_container.presence=1; r->e_utran_transparent_container.data=transparent;
    r->e_utran_transparent_container.len=container->len+1;
    r->s1_ap_cause.presence=1; r->s1_ap_cause.data=cause; r->s1_ap_cause.len=2;
    message->h.type=OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE; packet=ogs_gtp2_build_msg(message);
out:
    ogs_free(transparent); ogs_free(message); return packet;
}

static void nr_failure(amf_ue_t *ue, bool unknown)
{
    ran_ue_t *ran=ran_ue_find_by_id(ue->n26_nr_source_ran);
    bool commanded=ue->n26_nr_phase==AMF_N26_NR_COMMAND_SENT || ue->n26_nr_phase==AMF_N26_NR_SOURCE_WAIT_RAN ||
        ue->n26_nr_phase==AMF_N26_NR_SOURCE_CLEANING;
    bool already_unknown=ue->n26_nr_phase==AMF_N26_NR_UNKNOWN;
    amf_sess_t *sess;
    ue->n26_nr_phase=unknown ? AMF_N26_NR_UNKNOWN : AMF_N26_NR_NONE;
    if(ue->n26_nr_timer) ogs_timer_stop(ue->n26_nr_timer);
    if (!unknown) {
        if(ue->n26_nr_container) ogs_pkbuf_free(ue->n26_nr_container);
        ue->n26_nr_container=NULL;
        ogs_list_for_each(&ue->sess_list,sess) {
            if(sess->n26_eps_pdn) ogs_pkbuf_free(sess->n26_eps_pdn);
            sess->n26_eps_pdn=NULL;
            ogs_free(sess->n26_reverse_ref);sess->n26_reverse_ref=NULL;
        }
    }
    if(ran && ran->amf_ue_id==ue->id && !commanded && !already_unknown) {
        NGAP_Cause_t cause={0}; cause.present=NGAP_Cause_PR_radioNetwork;
        cause.choice.radioNetwork=NGAP_CauseRadioNetwork_ho_failure_in_target_5GC_ngran_node_or_target_system;
        ngap_send_handover_preparation_failure(ran,&cause);
    }
    ogs_warn("N26 NR-to-LTE preparation %s; original NR owner retained",unknown ? "UNKNOWN" : "not transferred");
}
static ogs_sbi_request_t *nr_cancel_request(amf_sess_t *sess,void *unused)
{
    ogs_sbi_message_t message={0};OpenAPI_sm_context_update_data_t data={0};char *uri;ogs_sbi_request_t *request;
    if(!sess->n26_reverse_ref)return NULL;
    uri=ogs_msprintf("%s/modify",sess->n26_reverse_ref);if(!uri)return NULL;
    data.ho_state=OpenAPI_ho_state_CANCELLED;message.SmContextUpdateData=&data;
    message.h.method=(char *)OGS_SBI_HTTP_METHOD_POST;message.h.uri=uri;request=ogs_sbi_build_request(&message);
    ogs_free(uri);return request;
}
static void nr_cancelled(amf_sess_t *sess,int status)
{
    amf_ue_t *ue=amf_ue_find_by_id(sess->amf_ue_id);unsigned i;
    if(!ue || ue->n26_nr_phase!=AMF_N26_NR_CANCELLING)return;
    for(i=0;i<ue->n26_nr_count;i++)if(ue->n26_nr_member[i].id==sess->id && ue->n26_nr_member[i].psi==sess->psi)break;
    if(i==ue->n26_nr_count || ue->n26_nr_member[i].done)return;
    ue->n26_nr_member[i].done=true;
    if(status!=204 || !nr_source_owner(ue) || !ue->n26_nr_pending){nr_failure(ue,true);return;}
    if(--ue->n26_nr_pending)return;
    ogs_info("N26 reverse preparations cancelled after explicit target rejection; original NR owner retained");
    nr_failure(ue,false);
}
static void nr_cancel_start(amf_ue_t *ue)
{
    unsigned i;amf_sess_t *sess;ran_ue_t *ran=ran_ue_find_by_id(ue->n26_nr_source_ran);
    if(!nr_source_owner(ue)){nr_failure(ue,true);return;}
    ue->n26_nr_pending=0;
    for(i=0;i<ue->n26_nr_count;i++) {
        sess=amf_sess_find_by_id(ue->n26_nr_member[i].id);ue->n26_nr_member[i].done=false;
        if(sess->n26_reverse_ref)ue->n26_nr_pending++;
    }
    if(!ue->n26_nr_pending){nr_failure(ue,false);return;}
    ue->n26_nr_phase=AMF_N26_NR_CANCELLING;
    for(i=0;i<ue->n26_nr_count;i++) {
        sess=amf_sess_find_by_id(ue->n26_nr_member[i].id);
        if(sess->n26_reverse_ref && amf_sess_sbi_discover_and_send(OpenAPI_service_name_nsmf_pdusession,NULL,
            nr_cancel_request,ran,sess,AMF_N26_NR_CANCEL_STATE,NULL)!=OGS_OK)nr_cancelled(sess,504);
    }
}
void amf_n26_nr_sbi_result(ogs_sbi_xact_t *xact,ogs_sbi_message_t *message)
{
    amf_sbi_xact_ctx_t context;ogs_pool_id_t sid;int state;amf_sess_t *sess;amf_ue_t *ue;
    if(!xact || !xact->user_data)return;
    context=*(amf_sbi_xact_ctx_t *)xact->user_data;sid=xact->sbi_object_id;state=xact->state;
    ogs_sbi_xact_remove(xact);sess=amf_sess_find_by_id(sid);if(!sess)return;
    ue=amf_ue_find_by_id(sess->amf_ue_id);if(!ue || !context.n26_generation || context.n26_generation!=ue->n26_nr_generation)return;
    if(state==AMF_N26_NR_RETRIEVE_STATE) {
        if(ogs_time_now()>context.n26_deadline || context.ran_ue_id!=ue->n26_nr_source_ran)ue->n26_nr_unconfirmed=true;
        amf_n26_nr_retrieved(sess,message);
    } else if(state==AMF_N26_NR_CANCEL_STATE) {
        if(ogs_time_now()>context.n26_deadline || context.ran_ue_id!=ue->n26_nr_source_ran){nr_failure(ue,true);return;}
        nr_cancelled(sess,message ? message->res_status : 504);
    }
}
static void nr_retrieve_timeout(void *data)
{
    amf_ue_t *ue=amf_ue_find_by_id(OGS_POINTER_TO_UINT(data));
    if(ue && (ue->n26_nr_phase==AMF_N26_NR_RETRIEVING || ue->n26_nr_phase==AMF_N26_NR_COMMAND_SENT ||
        ue->n26_nr_phase==AMF_N26_NR_SOURCE_WAIT_RAN)) nr_failure(ue,true);
}
static void nr_timeout(ogs_gtp_xact_t *xact, void *data)
{
    amf_ue_t *ue=amf_ue_find_by_id(OGS_POINTER_TO_UINT(data));
    if(ue && ue->n26_nr_phase==AMF_N26_NR_RELOCATING && ue->n26_nr_xact==xact->id) nr_failure(ue,true);
}
static ogs_sbi_request_t *nr_retrieve(amf_sess_t *sess, void *unused)
{
    amf_ue_t *ue=amf_ue_find_by_id(sess->amf_ue_id);
    ogs_sbi_message_t message={0}; OpenAPI_sm_context_retrieve_data_t body={0};
    OpenAPI_mme_capabilities_t capabilities={0}; ogs_sbi_request_t *request;
    ogs_plmn_id_t plmn; ogs_nas_plmn_id_t nas_plmn;
    if(!ue || ue->n26_nr_phase!=AMF_N26_NR_RETRIEVING) return NULL;
    message.h.method=(char *)OGS_SBI_HTTP_METHOD_POST;
    message.h.service.name=OpenAPI_service_name_ToString(OpenAPI_service_name_nsmf_pdusession);
    message.h.api.version=(char *)OGS_SBI_API_V1;
    message.h.resource.component[0]=(char *)OGS_SBI_RESOURCE_NAME_SM_CONTEXTS;
    message.h.resource.component[1]=sess->sm_context_ref;
    message.h.resource.component[2]=(char *)OGS_SBI_RESOURCE_NAME_RETRIEVE;
    body.sm_context_type=OpenAPI_sm_context_type_EPS_PDN_CONNECTION;
    body.target_mme_cap=&capabilities;
    memcpy(&nas_plmn,ue->n26_nr_target+1,3); ogs_nas_to_plmn_id(&plmn,&nas_plmn);
    body.serving_network=ogs_sbi_build_plmn_id(&plmn);
    message.SmContextRetrieveData=&body;
    request=ogs_sbi_build_request(&message); OpenAPI_plmn_id_free(body.serving_network); return request;
}

int amf_n26_nr_handover_required(ran_ue_t *source,const NGAP_TargetID_t *target,
        const NGAP_Cause_t *cause,const NGAP_SourceToTarget_TransparentContainer_t *container)
{
    amf_ue_t *ue=source ? amf_ue_find_by_id(source->amf_ue_id) : NULL;
    amf_sess_t *sess; unsigned int i=0;
    if(!ue || !ogs_n26_peer() || ue->n26_pending || ue->n26_departed ||
        ue->n26_nr_phase!=AMF_N26_NR_NONE || !SECURITY_CONTEXT_IS_VALID(ue) || !ue->n26_eps_int ||
        !cause || cause->present!=NGAP_Cause_PR_radioNetwork ||
        cause->choice.radioNetwork!=NGAP_CauseRadioNetwork_handover_desirable_for_radio_reason ||
        !container || !container->buf || !container->size || container->size>=OGS_MAX_SDU_LEN ||
        !amf_n26_pack_eps_target(target,ue->n26_nr_target)) return OGS_ERROR;
    ogs_list_for_each(&ue->sess_list,sess) {
        if(i==OGS_MAX_NUM_OF_SESS || !sess->sm_context_ref) return OGS_ERROR;
        ue->n26_nr_member[i].id=sess->id; ue->n26_nr_member[i].psi=sess->psi;
        ue->n26_nr_member[i++].done=false;
    }
    if(!i) return OGS_ERROR;
    ue->n26_nr_count=ue->n26_nr_pending=i; ue->n26_nr_failed=ue->n26_nr_unconfirmed=false;
    ue->n26_nr_generation=++nr_generation;ue->n26_nr_source_ran=source->id;
    ue->n26_nr_container=ogs_pkbuf_alloc(NULL,container->size);
    ogs_pkbuf_put_data(ue->n26_nr_container,container->buf,container->size);
    ue->n26_nr_phase=AMF_N26_NR_RETRIEVING;
    if(!ue->n26_nr_timer) ue->n26_nr_timer=ogs_timer_add(ogs_app()->timer_mgr,nr_retrieve_timeout,OGS_UINT_TO_POINTER(ue->id));
    if(!ue->n26_nr_timer) { nr_failure(ue,false); return OGS_ERROR; }
    ogs_timer_start(ue->n26_nr_timer,ogs_local_conf()->time.message.sbi.client_wait_duration*2);
    /* Count all members before dispatch, including synchronous send failure. */
    ogs_list_for_each(&ue->sess_list,sess) {
        if(sess->n26_eps_pdn) ogs_pkbuf_free(sess->n26_eps_pdn);
        sess->n26_eps_pdn=NULL;
        if(amf_sess_sbi_discover_and_send(OpenAPI_service_name_nsmf_pdusession,NULL,
            nr_retrieve,source,sess,AMF_N26_NR_RETRIEVE_STATE,NULL)!=OGS_OK)
            amf_n26_nr_retrieved(sess,NULL);
    }
    return OGS_OK;
}

void amf_n26_nr_retrieved(amf_sess_t *sess,ogs_sbi_message_t *message)
{
    amf_ue_t *ue=amf_ue_find_by_id(sess->amf_ue_id);
    ogs_gtp2_f_teid_t sender={0}; ogs_gtp2_header_t h={0};
    ogs_sockaddr_t *address; ogs_pkbuf_t *packet;
    ogs_gtp_xact_t *xact; unsigned int i; int length;
    const char *encoded=message && message->SmContextRetrievedData ? message->SmContextRetrievedData->ue_eps_pdn_connection : NULL;
    if(!ue || (ue->n26_nr_phase!=AMF_N26_NR_RETRIEVING && ue->n26_nr_phase!=AMF_N26_NR_UNKNOWN)) return;
    for(i=0;i<ue->n26_nr_count;i++) if(ue->n26_nr_member[i].id==sess->id && ue->n26_nr_member[i].psi==sess->psi) break;
    if(i==ue->n26_nr_count || ue->n26_nr_member[i].done) return;
    ue->n26_nr_member[i].done=true;
    if(message && message->res_status==200 && message->http.location && sess->sm_context_resource_uri) {
        const char *base=strstr(sess->sm_context_resource_uri,"/nsmf-pdusession/v1/sm-contexts/");
        size_t length=base ? base-sess->sm_context_resource_uri+strlen("/nsmf-pdusession/v1/sm-contexts/") : 0;
        if(length && !strncmp(message->http.location,sess->sm_context_resource_uri,length) &&
            !strncmp(message->http.location+length,"ho-",3) && !strpbrk(message->http.location,"?# \t\r\n")) {
            ogs_free(sess->n26_reverse_ref);sess->n26_reverse_ref=ogs_strdup(message->http.location);
        }
    }
    if(!message || message->res_status!=200 || !encoded || !sess->n26_reverse_ref || strlen(encoded)>OGS_MAX_SDU_LEN*2) {
        ue->n26_nr_failed=true;
        if(!message || (message->res_status!=409 && message->res_status!=404)) ue->n26_nr_unconfirmed=true;
    }
    else {
        int size;
        sess->n26_eps_pdn=ogs_pkbuf_alloc(NULL,ogs_base64_decoded_size(encoded));
        size=ogs_base64_decode_to_buffer(sess->n26_eps_pdn->data,ogs_pkbuf_tailroom(sess->n26_eps_pdn),encoded);
        if(size<=0) { ogs_pkbuf_free(sess->n26_eps_pdn); sess->n26_eps_pdn=NULL; ue->n26_nr_failed=ue->n26_nr_unconfirmed=true; }
        else ogs_pkbuf_put(sess->n26_eps_pdn,size);
    }
    ogs_info("N26 NR-to-LTE EPS context retrieve HTTP[%d] remaining[%u]",message ? message->res_status : 504,ue->n26_nr_pending-1);
    if(--ue->n26_nr_pending) return;
    if(ue->n26_nr_phase==AMF_N26_NR_UNKNOWN)return;
    if(ue->n26_nr_failed || ue->n26_nr_unconfirmed || !nr_source_owner(ue)) {
        if(ue->n26_nr_unconfirmed || !nr_source_owner(ue))nr_failure(ue,true);
        else nr_cancel_start(ue);
        return;
    }
    ogs_timer_stop(ue->n26_nr_timer);
    address=ogs_n26_address();
    if(!address || address->ogs_sa_family!=AF_INET ||
        ogs_gtp2_sockaddr_to_f_teid(address,NULL,&sender,&length)!=OGS_OK) { nr_failure(ue,true); return; }
    sender.interface_type=OGS_GTP2_F_TEID_N26_AMF_GTP_C; sender.teid=htobe32(ue->id);
    packet=amf_n26_build_nr_relocation(ue,&sender,ue->n26_nr_target,ue->n26_nr_container);
    if(!packet) { nr_failure(ue,true); return; }
    ue->n26_nr_dl_count=ue->dl_count++; /* Never roll back a used derivation COUNT. */
    h.type=OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE;
    xact=ogs_gtp_xact_local_create(ogs_n26_peer(),&h,packet,nr_timeout,OGS_UINT_TO_POINTER(ue->id));
    if(!xact) { nr_failure(ue,true); return; }
    ue->n26_nr_phase=AMF_N26_NR_RELOCATING; ue->n26_nr_xact=xact->id;
    if(ogs_gtp_xact_commit(xact)!=OGS_OK) nr_failure(ue,true);
}

ogs_pkbuf_t *amf_n26_nr_command(ran_ue_t *ran,const ogs_tlv_octet_t *container,uint32_t count)
{
    NGAP_NGAP_PDU_t pdu={0};NGAP_SuccessfulOutcome_t *outcome;NGAP_HandoverCommand_t *command;
    NGAP_HandoverCommandIEs_t *ie;uint8_t sequence=count&255;
    if(!ran || !container || !container->presence || !container->data || container->len<2 ||
        container->len>OGS_MAX_SDU_LEN || ((uint8_t *)container->data)[0]!=3 || count>=0xffffff)return NULL;
    pdu.present=NGAP_NGAP_PDU_PR_successfulOutcome;pdu.choice.successfulOutcome=outcome=CALLOC(1,sizeof(*outcome));
    outcome->procedureCode=NGAP_ProcedureCode_id_HandoverPreparation;outcome->criticality=NGAP_Criticality_reject;
    outcome->value.present=NGAP_SuccessfulOutcome__value_PR_HandoverCommand;
    outcome->value.choice.HandoverCommand=command=CALLOC(1,sizeof(*command));
    command->protocolIEs=ogs_asn_calloc_protocol_ies(&asn_DEF_NGAP_HandoverCommand);
    ie=CALLOC(1,sizeof(*ie));ASN_SEQUENCE_ADD(command->protocolIEs,ie);ie->id=NGAP_ProtocolIE_ID_id_AMF_UE_NGAP_ID;
    ie->criticality=NGAP_Criticality_reject;ie->value.present=NGAP_HandoverCommandIEs__value_PR_AMF_UE_NGAP_ID;
    ie->value.choice.AMF_UE_NGAP_ID=CALLOC(1,sizeof(*ie->value.choice.AMF_UE_NGAP_ID));asn_uint642INTEGER(ie->value.choice.AMF_UE_NGAP_ID,ran->amf_ue_ngap_id);
    ie=CALLOC(1,sizeof(*ie));ASN_SEQUENCE_ADD(command->protocolIEs,ie);ie->id=NGAP_ProtocolIE_ID_id_RAN_UE_NGAP_ID;
    ie->criticality=NGAP_Criticality_reject;ie->value.present=NGAP_HandoverCommandIEs__value_PR_RAN_UE_NGAP_ID;
    ie->value.choice.RAN_UE_NGAP_ID=CALLOC(1,sizeof(*ie->value.choice.RAN_UE_NGAP_ID));*ie->value.choice.RAN_UE_NGAP_ID=ran->ran_ue_ngap_id;
    ie=CALLOC(1,sizeof(*ie));ASN_SEQUENCE_ADD(command->protocolIEs,ie);ie->id=NGAP_ProtocolIE_ID_id_HandoverType;
    ie->criticality=NGAP_Criticality_reject;ie->value.present=NGAP_HandoverCommandIEs__value_PR_HandoverType;
    ie->value.choice.HandoverType=CALLOC(1,sizeof(*ie->value.choice.HandoverType));*ie->value.choice.HandoverType=NGAP_HandoverType_fivegs_to_eps;
    ie=CALLOC(1,sizeof(*ie));ASN_SEQUENCE_ADD(command->protocolIEs,ie);ie->id=NGAP_ProtocolIE_ID_id_NASSecurityParametersFromNGRAN;
    ie->criticality=NGAP_Criticality_reject;ie->value.present=NGAP_HandoverCommandIEs__value_PR_NASSecurityParametersFromNGRAN;
    ie->value.choice.NASSecurityParametersFromNGRAN=CALLOC(1,sizeof(*ie->value.choice.NASSecurityParametersFromNGRAN));
    ogs_asn_buffer_to_OCTET_STRING(&sequence,1,ie->value.choice.NASSecurityParametersFromNGRAN);
    ie=CALLOC(1,sizeof(*ie));ASN_SEQUENCE_ADD(command->protocolIEs,ie);ie->id=NGAP_ProtocolIE_ID_id_TargetToSource_TransparentContainer;
    ie->criticality=NGAP_Criticality_reject;ie->value.present=NGAP_HandoverCommandIEs__value_PR_TargetToSource_TransparentContainer;
    ie->value.choice.TargetToSource_TransparentContainer=CALLOC(1,sizeof(*ie->value.choice.TargetToSource_TransparentContainer));
    ogs_asn_buffer_to_OCTET_STRING((uint8_t *)container->data+1,container->len-1,ie->value.choice.TargetToSource_TransparentContainer);
    return ogs_ngap_encode(&pdu);
}
void amf_n26_nr_response(amf_ue_t *ue,ogs_gtp_xact_t *xact,
        const ogs_gtp2_forward_relocation_response_t *response)
{
    bool owner=ue->n26_nr_phase==AMF_N26_NR_RELOCATING && ue->n26_nr_xact==xact->id;
    int status=response->cause.presence && response->cause.data && response->cause.len>=2 ?
        ((ogs_gtp2_cause_t *)response->cause.data)->value : 0;
    ogs_gtp_xact_commit(xact);
    if(!owner) return;
    if(status==OGS_GTP2_CAUSE_REQUEST_ACCEPTED) {
        ogs_gtp2_f_teid_t remote;ogs_pkbuf_t *command;ran_ue_t *ran=ran_ue_find_by_id(ue->n26_nr_source_ran);
        if(!nr_source_owner(ue) || !response->sender_s_f_teid_for_control_plane.presence ||
            !response->sender_s_f_teid_for_control_plane.data || response->sender_s_f_teid_for_control_plane.len!=9 ||
            response->list_of_set_up_bearers.presence || response->list_of_set_up_rabs.presence || response->list_of_set_up_pfcs.presence) {
            nr_failure(ue,true);return;
        }
        memcpy(&remote,response->sender_s_f_teid_for_control_plane.data,9);
        if(!remote.ipv4 || remote.ipv6 || !remote.addr || !remote.teid || remote.interface_type!=OGS_GTP2_F_TEID_S10_MME_GTP_C ||
            !(command=amf_n26_nr_command(ran,&response->e_utran_transparent_container,ue->n26_nr_dl_count))) {
            nr_failure(ue,true);return;
        }
        ue->n26_remote_teid=be32toh(remote.teid);ue->n26_nr_phase=AMF_N26_NR_COMMAND_SENT;
        ogs_timer_start(ue->n26_nr_timer,ogs_local_conf()->time.message.duration*2);
        if(ngap_send_to_ran_ue(ran,command)!=OGS_OK){nr_failure(ue,true);return;}
        ogs_info("N26 reverse all target bearers prepared; source NGAP command sent; NR owner retained until target completion");return;
    }
    if(status==OGS_GTP2_CAUSE_SERVICE_NOT_SUPPORTED ||
        (status==OGS_GTP2_CAUSE_NO_RESOURCES_AVAILABLE && !response->sender_s_f_teid_for_control_plane.presence &&
         !response->e_utran_transparent_container.presence))nr_cancel_start(ue);
    else nr_failure(ue,true);
}
void amf_n26_nr_source_complete(amf_ue_t *ue,ogs_gtp_xact_t *xact)
{
    ogs_gtp2_message_t *m;ogs_gtp2_header_t h={0};ogs_gtp2_cause_t cause={0};ogs_pkbuf_t *packet;ran_ue_t *ran;
    bool owned=ue && ue->n26_remote_teid && nr_source_owner(ue) &&
        (ue->n26_nr_phase==AMF_N26_NR_COMMAND_SENT || ue->n26_nr_phase==AMF_N26_NR_SOURCE_WAIT_RAN);
    m=ogs_calloc(1,sizeof(*m));m->h.type=OGS_GTP2_FORWARD_RELOCATION_COMPLETE_ACKNOWLEDGE_TYPE;
    cause.value=owned ? OGS_GTP2_CAUSE_REQUEST_ACCEPTED : OGS_GTP2_CAUSE_CONTEXT_NOT_FOUND;
    m->forward_relocation_complete_acknowledge.cause.presence=1;m->forward_relocation_complete_acknowledge.cause.data=&cause;
    m->forward_relocation_complete_acknowledge.cause.len=sizeof(cause);packet=ogs_gtp2_build_msg(m);ogs_free(m);
    h.type=OGS_GTP2_FORWARD_RELOCATION_COMPLETE_ACKNOWLEDGE_TYPE;h.teid=ue ? ue->n26_remote_teid : 0;
    if(!packet || ogs_gtp_xact_update_tx(xact,&h,packet)!=OGS_OK || ogs_gtp_xact_commit(xact)!=OGS_OK) {
        if(ue)nr_failure(ue,true);
        return;
    }
    if(!owned || ue->n26_nr_phase==AMF_N26_NR_SOURCE_WAIT_RAN)return;
    ran=ran_ue_find_by_id(ue->n26_nr_source_ran);ue->n26_nr_phase=AMF_N26_NR_SOURCE_WAIT_RAN;
    if(ngap_send_ran_ue_context_release_command(ran,NGAP_Cause_PR_radioNetwork,NGAP_CauseRadioNetwork_successful_handover,
        NGAP_UE_CTX_REL_N26_SOURCE_COMPLETE,0)!=OGS_OK)nr_failure(ue,true);
    else ogs_info("N26 reverse target completion received; awaiting real source NGAP release complete");
}
void amf_n26_nr_source_ran_complete(ran_ue_t *ran)
{
    amf_ue_t *ue=ran ? amf_ue_find_by_id(ran->amf_ue_id) : NULL;
    if(!ue || ue->n26_nr_phase!=AMF_N26_NR_SOURCE_WAIT_RAN || ran->id!=ue->n26_nr_source_ran || !nr_source_owner(ue))return;
    ue->n26_nr_phase=AMF_N26_NR_SOURCE_CLEANING;ue->n26_departed=true;
    amf_ue_deassociate_ran_ue(ue,ran);ran_ue_remove(ran);
    ogs_info("N26 reverse source RAN release confirmed; source registration cleanup begins without anchor release");
    amf_n26_cleanup(ue,0);
}
void amf_n26_nr_source_ran_timeout(ran_ue_t *ran)
{
    amf_ue_t *ue=ran ? amf_ue_find_by_id(ran->amf_ue_id) : NULL;
    if(ue && ran->id==ue->n26_nr_source_ran && ue->n26_nr_phase!=AMF_N26_NR_NONE)nr_failure(ue,true);
}
