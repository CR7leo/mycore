/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Included by n26.c. A fresh V-UPF CN tunnel and every home EPS/QFI member
 * must be confirmed before AMF preparation. Only Notify may start commit. */
#include "ogs-gtp-n26-qos.h"
enum visited_phase { V_BOOTSTRAP,V_HOME_PREPARING,V_ACCESS_PREPARING,V_PREPARED,
    V_RAN_READY,V_HOME_COMMITTING,V_COMMITTING,V_HOME_CANCELLING,V_CANCELLING,
    V_COMMITTED,V_ABORTED,V_UNKNOWN,V_REVERSE_PREPARED,V_REVERSE_DELETING };
struct smf_n26_visited_s {
    enum visited_phase phase;
    uint64_t generation;
    ogs_pool_id_t sess_id,stream_id,pending_n4;
    uint32_t recovery;
    ogs_timer_t *timer;
    ogs_time_t deadline;
    uint8_t digest[32],ack_digest[32];
    ogs_ip_t target_ip;uint32_t target_teid;
    int reject_status;
    char *home_reference;
    bool reverse;
    char *reverse_reference;
    ogs_pkbuf_t *reverse_context;
};
static uint64_t visited_generation;
static struct {char *ref;ogs_time_t deadline;} visited_cancelled[64];
static unsigned visited_cancelled_next;
static void visited_free_ebis(OpenAPI_list_t *list)
{
    OpenAPI_lnode_t *node;OpenAPI_list_for_each(list,node)ogs_free(node->data);OpenAPI_list_free(list);
}
static void visited_error(smf_sess_t *sess,int status,const char *why)
{
    struct smf_n26_visited_s *v=sess->n26_visited;
    ogs_sbi_stream_t *stream=v ? ogs_sbi_stream_find_by_id(v->stream_id) : NULL;
    if(stream)ogs_sbi_server_send_error(stream,status,NULL,why,NULL,NULL);
    if(v)v->stream_id=OGS_INVALID_POOL_ID;
}
static void visited_unknown(smf_sess_t *sess,const char *why)
{
    sess->n26_visited->phase=V_UNKNOWN;sess->n26_importing=true;sess->n26_switching=true;
    if(sess->n26_visited->reverse)smf_n26_operation_unknown(sess,why);
    ogs_error("N26 visited UNKNOWN generation[%llu]: %s; home/local cleanup owners retained",
        (unsigned long long)sess->n26_visited->generation,why);
    visited_error(sess,503,why);
}
static void visited_digest(const void *bytes,size_t size,uint8_t out[32])
{
    ogs_sha256_ctx sha;ogs_sha256_init(&sha);ogs_sha256_update(&sha,bytes,size);ogs_sha256_final(&sha,out);
}
static void visited_timer(void *data)
{
    struct smf_n26_visited_s *v=data;smf_event_t *e=smf_event_new(SMF_EVT_N26_OPERATION_TIMER);
    e->sess_id=v->sess_id;e->n26_operation_generation=v->generation;
    if(ogs_queue_push(ogs_app()->queue,e)!=OGS_OK)ogs_event_free(e);
}
bool smf_n26_visited_deadline(smf_sess_t *sess,uint64_t generation)
{
    struct smf_n26_visited_s *v=sess ? sess->n26_visited : NULL;
    if(!v || v->generation!=generation)return false;
    if(v->phase!=V_COMMITTED && v->phase!=V_ABORTED) {
        visited_unknown(sess,"visited preparation/Notify deadline expired");
        if(v->reverse && sess->n26_operation)sess->n26_operation->phase=SMF_N26_OP_MANUAL_BLOCKED;
    }
    return true;
}
void smf_n26_visited_free(smf_sess_t *sess)
{
    struct smf_n26_visited_s *v=sess->n26_visited;if(!v)return;
    if(v->timer)ogs_timer_delete(v->timer);
    ogs_free(v->home_reference);ogs_free(v->reverse_reference);
    if(v->reverse_context)ogs_pkbuf_free(v->reverse_context);
    ogs_free(v);sess->n26_visited=NULL;
}
smf_sess_t *smf_n26_visited_find_ref(const char *ref)
{
    unsigned long id;char *end;smf_sess_t *sess;
    if(!ref || strncmp(ref,"ho-",3) || ref[3]<'0' || ref[3]>'9')return NULL;
    id=strtoul(ref+3,&end,10);if(!id || id>OGS_MAX_POOL_ID || *end!='-')return NULL;
    sess=smf_sess_find_by_id(id);
    if(sess && sess->n26_visited && sess->n26_visited->reverse &&
        !strcmp(sess->n26_visited->reverse_reference,ref))return sess;
    return sess && sess->n26_visited && sess->sm_context_ref && !strcmp(sess->sm_context_ref,ref) ? sess : NULL;
}
smf_n26_visited_token_t *smf_n26_visited_token_new(smf_sess_t *sess)
{
    smf_n26_visited_token_t *t;if(!sess->n26_visited)return NULL;
    t=ogs_calloc(1,sizeof(*t));t->sess_id=sess->id;t->generation=sess->n26_visited->generation;return t;
}
void smf_n26_visited_token_free(void *token){ogs_free(token);}
void smf_n26_visited_bind_pfcp(smf_sess_t *sess,ogs_pfcp_xact_t *xact)
{
    struct smf_n26_visited_s *v=sess->n26_visited;
    if(!v || (v->phase!=V_BOOTSTRAP && v->phase!=V_ACCESS_PREPARING && v->phase!=V_COMMITTING && v->phase!=V_CANCELLING && v->phase!=V_REVERSE_DELETING))return;
    xact->modify_flags|=SMF_N26_VISITED_FLAG;xact->resource_operation_generation=v->generation;
    v->pending_n4=xact->id;v->recovery=sess->pfcp_node->remote_recovery;
}
bool smf_n26_visited_timeout(smf_sess_t *sess,ogs_pfcp_xact_t *xact)
{
    struct smf_n26_visited_s *v=sess ? sess->n26_visited : NULL;
    if(!(xact->modify_flags&SMF_N26_VISITED_FLAG))return false;
    if(v && v->generation==xact->resource_operation_generation && v->pending_n4==xact->id)
        visited_unknown(sess,"owned visited N4 result timed out");
    return true;
}
static ogs_sbi_request_t *visited_home_update(smf_sess_t *sess,void *unused)
{
    struct smf_n26_visited_s *v=sess->n26_visited;ogs_sbi_message_t m={0};
    OpenAPI_hsmf_update_data_t data={0};OpenAPI_user_location_t location={0};ogs_sbi_request_t *request;
    ogs_gtp2_tlv_pdn_connection_t pdn;OpenAPI_list_t *ebis=OpenAPI_list_create();unsigned i;
    if(!v || !v->home_reference || !sess->n26_import_pdn || ogs_gtp2_n26_unpack_pdn(&pdn,sess->n26_import_pdn)!=OGS_OK)goto fail;
    data.request_indication=OpenAPI_request_indication_PDU_SES_MOB;
    data.is_ho_preparation_indication=true;data.ho_preparation_indication=false;data.eps_bearer_id=ebis;
    if(v->phase==V_HOME_CANCELLING)data.cause=OpenAPI_cause_HO_CANCEL;
    else {
        if(v->phase!=V_HOME_COMMITTING)goto fail;
        data.an_type=OpenAPI_access_type_3GPP_ACCESS;data.rat_type=OpenAPI_rat_type_NR;
        location.nr_location=ogs_sbi_build_nr_location(&sess->nr_tai,&sess->nr_cgi);data.ue_location=&location;
        if(!location.nr_location)goto fail;
        for(i=0;i<OGS_BEARER_PER_UE;i++)if(pdn.bearer_contexts[i].presence) {
            double *e=ogs_malloc(sizeof(*e));*e=pdn.bearer_contexts[i].eps_bearer_id.u8;OpenAPI_list_add(ebis,e);
        }
    }
    m.h.method=(char *)OGS_SBI_HTTP_METHOD_POST;m.h.uri=ogs_msprintf("%s/modify",v->home_reference);m.HsmfUpdateData=&data;
    request=ogs_sbi_build_request(&m);ogs_free(m.h.uri);
    if(location.nr_location)ogs_sbi_free_nr_location(location.nr_location);
    visited_free_ebis(ebis);return request;
fail:
    if(location.nr_location)ogs_sbi_free_nr_location(location.nr_location);
    visited_free_ebis(ebis);return NULL;
}
static bool visited_send_home(smf_sess_t *sess,bool create)
{
    return smf_sbi_discover_and_send(OpenAPI_service_name_nsmf_pdusession,NULL,
        create ? smf_nsmf_pdusession_build_create_data : visited_home_update,sess,NULL,SMF_N26_VISITED_STATE,NULL)==OGS_OK;
}
/* Check every source EBI and the full EPS QoS before publishing even the
 * default cache through the legacy normal HR decoder. */
static bool visited_home_members(smf_sess_t *sess,OpenAPI_pdu_session_created_data_t *data)
{
    ogs_gtp2_tlv_pdn_connection_t p;OpenAPI_lnode_t *n;unsigned count=0,seen=0,qfis=0,i;
    ogs_pkbuf_t *cp=NULL;bool ok=false;smf_ue_t *ue=smf_ue_find_by_id(sess->smf_ue_id);smf_sess_t *other;
    OpenAPI_eps_bearer_info_t *default_info=NULL;OpenAPI_list_t list={0};OpenAPI_lnode_t node={0};OpenAPI_pdu_session_created_data_t view;
    if(!data || !sess->n26_import_pdn || ogs_gtp2_n26_unpack_pdn(&p,sess->n26_import_pdn)!=OGS_OK ||
        !data->is_pdu_session_id || data->pdu_session_id<1 || data->pdu_session_id>15 ||
        !data->eps_pdn_cnx_info || !data->eps_pdn_cnx_info->is_linked_bearer_id ||
        data->eps_pdn_cnx_info->linked_bearer_id!=p.linked_eps_bearer_id.u8 || !data->eps_bearer_info || !data->qos_flows_setup_list)return false;
    if(!data->h_smf_instance_id || !*data->h_smf_instance_id || data->pdu_session_type!=OpenAPI_pdu_session_type_IPV4 ||
        !data->ssc_mode || strcmp(data->ssc_mode,"1") || !data->ue_ipv4_address || !data->session_ambr ||
        !data->session_ambr->uplink || !data->session_ambr->downlink || !data->hcn_tunnel_info ||
        !data->hcn_tunnel_info->ipv4_addr || data->hcn_tunnel_info->ipv6_addr || !data->hcn_tunnel_info->gtp_teid)return false;
    {
        uint32_t address;ogs_gtp2_ambr_t ambr;uint64_t teid;char *end;
        if(ogs_ipv4_from_string(&address,data->ue_ipv4_address)!=OGS_OK || memcmp(&address,p.ipv4_address.data,4) ||
            !p.aggregate_maximum_bit_rate.presence || p.aggregate_maximum_bit_rate.len!=sizeof(ambr))return false;
        memcpy(&ambr,p.aggregate_maximum_bit_rate.data,sizeof(ambr));
        if(ogs_sbi_bitrate_from_string(data->session_ambr->uplink)!=(uint64_t)be32toh(ambr.uplink)*1000 ||
            ogs_sbi_bitrate_from_string(data->session_ambr->downlink)!=(uint64_t)be32toh(ambr.downlink)*1000 ||
            ogs_ipv4_from_string(&address,data->hcn_tunnel_info->ipv4_addr)!=OGS_OK || !address)return false;
        teid=strtoull(data->hcn_tunnel_info->gtp_teid,&end,16);
        if(!*data->hcn_tunnel_info->gtp_teid || *end || !teid || teid>UINT32_MAX)return false;
    }
    other=smf_sess_find_by_psi(ue,data->pdu_session_id);if(other && other!=sess)return false;
    cp=decode_ie(data->eps_pdn_cnx_info->pgw_s8c_fteid,87,9);
    if(!cp || memcmp(cp->data,p.pgw_s5_s8_ip_address_for_control_plane_or_pmip.data,9))goto done;
    for(i=0;i<OGS_BEARER_PER_UE;i++)if(p.bearer_contexts[i].presence)count++;
    if(count>OGS_MAX_NUM_OF_BEARER || data->eps_bearer_info->count!=count || data->qos_flows_setup_list->count!=count)goto done;
    OpenAPI_list_for_each(data->eps_bearer_info,n) {
        OpenAPI_eps_bearer_info_t *b=n->data;ogs_pkbuf_t *up,*q;
        if(!b || b->ebi<5 || b->ebi>15 || (seen&(1u<<b->ebi)))goto done;
        for(i=0;i<OGS_BEARER_PER_UE;i++)if(p.bearer_contexts[i].presence && p.bearer_contexts[i].eps_bearer_id.u8==b->ebi)break;
        if(i==OGS_BEARER_PER_UE)goto done;
        up=decode_ie(b->pgw_s8u_fteid,87,9);q=decode_ie(b->bearer_level_qo_s,80,GTP2_BEARER_QOS_LEN);
        ok=up && q && !memcmp(up->data,p.bearer_contexts[i].s5_s8_u_pgw_f_teid.data,9) &&
            !memcmp(q->data,p.bearer_contexts[i].bearer_level_qos.data,GTP2_BEARER_QOS_LEN);
        if(up)ogs_pkbuf_free(up);
        if(q)ogs_pkbuf_free(q);
        if(!ok)goto done;
        seen|=1u<<b->ebi;if(b->ebi==p.linked_eps_bearer_id.u8)default_info=b;
    }
    seen=0;
    OpenAPI_list_for_each(data->qos_flows_setup_list,n) {
        OpenAPI_qos_flow_setup_item_t *f=n->data;ogs_gtp2_bearer_qos_t q;ogs_tlv_octet_t tlv;
        OpenAPI_qos_flow_profile_t *profile;ogs_nas_qos_rule_t rules[OGS_NAS_MAX_NUM_OF_QOS_RULE];
        ogs_nas_qos_rules_t encoded={0};uint8_t buffer[OGS_MAX_SDU_LEN];int length;
        if(!f || !f->is_ebi || f->ebi<5 || f->ebi>15 || (seen&(1u<<f->ebi)) || f->qfi<1 || f->qfi>63 ||
            !f->qos_rules || !f->qos_flow_description || !f->qos_flow_profile)goto done;
        /* QFIs use 64 bits; reject duplicates independently of EBI order. */
        for(OpenAPI_lnode_t *m=data->qos_flows_setup_list->first;m!=n;m=m->next)
            if(((OpenAPI_qos_flow_setup_item_t *)m->data)->qfi==f->qfi)goto done;
        for(i=0;i<OGS_BEARER_PER_UE;i++)if(p.bearer_contexts[i].presence && p.bearer_contexts[i].eps_bearer_id.u8==f->ebi)break;
        if(i==OGS_BEARER_PER_UE)goto done;
        tlv=p.bearer_contexts[i].bearer_level_qos;if(ogs_gtp2_parse_bearer_qos(&q,&tlv)!=GTP2_BEARER_QOS_LEN)goto done;
        profile=f->qos_flow_profile;
        if(profile->_5qi!=q.qci || !profile->arp || profile->arp->priority_level!=q.priority_level ||
            profile->arp->preempt_cap!=(q.pre_emption_capability==OGS_EPC_PRE_EMPTION_ENABLED ? OpenAPI_preemption_capability_MAY_PREEMPT : OpenAPI_preemption_capability_NOT_PREEMPT) ||
            profile->arp->preempt_vuln!=(q.pre_emption_vulnerability==OGS_EPC_PRE_EMPTION_ENABLED ? OpenAPI_preemption_vulnerability_PREEMPTABLE : OpenAPI_preemption_vulnerability_NOT_PREEMPTABLE))goto done;
        if(q.ul_gbr || q.dl_gbr) {
            OpenAPI_gbr_qos_flow_information_t *g=profile->gbr_qos_flow_info;
            ogs_gtp2_bearer_qos_t home=q;
            if(!g || !g->gua_fbr_ul || !g->gua_fbr_dl || !g->max_fbr_ul || !g->max_fbr_dl)goto done;
            home.ul_gbr=ogs_sbi_bitrate_from_string(g->gua_fbr_ul);home.dl_gbr=ogs_sbi_bitrate_from_string(g->gua_fbr_dl);
            home.ul_mbr=ogs_sbi_bitrate_from_string(g->max_fbr_ul);home.dl_mbr=ogs_sbi_bitrate_from_string(g->max_fbr_dl);
            if(!ogs_gtp2_n26_qos_same_wire(&home,&q))goto done;
        }
        if(strlen(f->qos_rules)>sizeof(buffer) || strlen(f->qos_flow_description)>sizeof(buffer))goto done;
        length=ogs_base64_decode_to_buffer(buffer,sizeof(buffer),f->qos_rules);if(length<=0)goto done;
        encoded.buffer=buffer;encoded.length=length;memset(rules,0,sizeof(rules));
        if(ogs_nas_parse_qos_rules(rules,&encoded)!=1 || rules[0].identifier!=f->qfi || rules[0].code!=OGS_NAS_QOS_CODE_CREATE_NEW_QOS_RULE ||
            !!rules[0].DQR_bit!=(f->ebi==p.linked_eps_bearer_id.u8) || !rules[0].num_of_packet_filter)goto done;
        seen|=1u<<f->ebi;qfis++;
    }
    if(!default_info || qfis!=count)goto done;
    view=*data;node.data=default_info;list.first=list.last=&node;list.count=1;view.eps_bearer_info=&list;
    ok=smf_n26_hr_store(sess,&view);
    if(ok) {
        uint8_t bytes[SMF_N26_MAPPED_EPS_MAX_LEN];ogs_nas_mapped_eps_bearer_contexts_t mapped={0};
        /* The UE already owns these EPS contexts. Retain the complete,
         * home-confirmed QoS/TFT mapping for later normal NR updates and
         * reverse transfer; a default-only cache cannot authorize deletion. */
        ok=smf_n26_s8_mapped_pdn(&p,&mapped,bytes,sizeof(bytes)) && smf_n26_hr_cache_mapping(sess,&mapped);
        if(ok)ok=smf_n26_s8_cache_created(sess,data);
    }
done:
    if(cp)ogs_pkbuf_free(cp);
    return ok && default_info && qfis==count;
}
static smf_sess_t *visited_view(smf_sess_t *sess,smf_bearer_t *members,ogs_pfcp_far_t *fars)
{
    smf_sess_t *view=ogs_malloc(sizeof(*view));OpenAPI_lnode_t *n;unsigned i=0;
    smf_bearer_t *vcn=smf_default_bearer_in_sess(sess);*view=*sess;view->h_smf_uri=NULL;
    ogs_list_init(&view->bearer_list);memset(&view->handover,0,sizeof(view->handover));view->handover.data_forwarding_not_possible=true;
    OpenAPI_list_for_each(sess->h_smf_qos_flows_setup_list,n) {
        OpenAPI_qos_flow_setup_item_t *f=n->data;OpenAPI_qos_flow_profile_t *p=f->qos_flow_profile;smf_bearer_t *b=&members[i];
        *b=*vcn;b->qfi=f->qfi;b->ebi=f->ebi;memset(&b->qos,0,sizeof(b->qos));
        b->qos.index=p->_5qi;b->qos.arp.priority_level=p->arp->priority_level;
        b->qos.arp.pre_emption_capability=p->arp->preempt_cap==OpenAPI_preemption_capability_MAY_PREEMPT ? OGS_5GC_PRE_EMPTION_ENABLED : OGS_5GC_PRE_EMPTION_DISABLED;
        b->qos.arp.pre_emption_vulnerability=p->arp->preempt_vuln==OpenAPI_preemption_vulnerability_PREEMPTABLE ? OGS_5GC_PRE_EMPTION_ENABLED : OGS_5GC_PRE_EMPTION_DISABLED;
        if(p->gbr_qos_flow_info) {
            OpenAPI_gbr_qos_flow_information_t *g=p->gbr_qos_flow_info;
            b->qos.gbr.uplink=ogs_sbi_bitrate_from_string(g->gua_fbr_ul);b->qos.gbr.downlink=ogs_sbi_bitrate_from_string(g->gua_fbr_dl);
            b->qos.mbr.uplink=ogs_sbi_bitrate_from_string(g->max_fbr_ul);b->qos.mbr.downlink=ogs_sbi_bitrate_from_string(g->max_fbr_dl);
        }
        if(fars){fars[i]=*vcn->dl_far;b->dl_far=&fars[i];}
        ogs_list_add(&view->bearer_list,b);i++;
    }
    return view;
}
static void visited_created(smf_sess_t *sess,ogs_sbi_stream_t *stream)
{
    smf_bearer_t members[OGS_MAX_NUM_OF_BEARER];smf_sess_t *view=visited_view(sess,members,NULL);
    ogs_pkbuf_t *n2=ngap_build_handover_setup_request_transfer(view);ogs_sbi_header_t h={0};ogs_sbi_message_t m={0};
    OpenAPI_sm_context_created_data_t data={0};OpenAPI_ref_to_binary_data_t binary={0};OpenAPI_snssai_t slice={0};
    ogs_free(view);if(!n2){visited_unknown(sess,"visited N2 preparation unavailable");return;}
    h.service.name=OpenAPI_service_name_ToString(OpenAPI_service_name_nsmf_pdusession);h.api.version=(char *)OGS_SBI_API_V1;
    h.resource.component[0]=(char *)OGS_SBI_RESOURCE_NAME_SM_CONTEXTS;h.resource.component[1]=sess->sm_context_ref;
    m.http.location=ogs_sbi_server_uri(ogs_sbi_server_from_stream(stream),&h);
    data.is_pdu_session_id=true;data.pdu_session_id=sess->psi;data.ho_state=OpenAPI_ho_state_PREPARING;
    slice.sst=sess->s_nssai.sst;slice.sd=ogs_s_nssai_sd_to_string(sess->s_nssai.sd);data.s_nssai=&slice;
    binary.content_id=(char *)OGS_SBI_CONTENT_NGAP_SM_ID;data.n2_sm_info=&binary;data.n2_sm_info_type=OpenAPI_n2_sm_info_type_PDU_RES_SETUP_REQ;
    m.SmContextCreatedData=&data;m.num_of_part=1;m.part[0].content_id=binary.content_id;m.part[0].content_type=(char *)OGS_SBI_CONTENT_NGAP_TYPE;m.part[0].pkbuf=n2;
    ogs_sbi_server_send_response(stream,ogs_sbi_build_response(&m,201));
    ogs_free(m.http.location);ogs_free(slice.sd);ogs_pkbuf_free(n2);sess->n26_visited->stream_id=OGS_INVALID_POOL_ID;
}
void smf_n26_visited_result(smf_sess_t *sess,const smf_n26_visited_token_t *token,ogs_sbi_message_t *m)
{
    struct smf_n26_visited_s *v=sess->n26_visited;smf_bearer_t *b=smf_default_bearer_in_sess(sess);
    if(!v || token->sess_id!=sess->id || token->generation!=v->generation)return;
    if(v->phase==V_HOME_PREPARING) {
        if(m->res_status==201 && m->http.location) {ogs_free(v->home_reference);v->home_reference=ogs_strdup(m->http.location);}
        if(m->res_status!=201 || !v->home_reference || !visited_home_members(sess,m->PduSessionCreatedData)) {
            visited_unknown(sess,"complete owned home preparation was not confirmed");return;
        }
        v->phase=V_ACCESS_PREPARING;
        if(!smf_nsmf_handle_created_data_in_vsmf(sess,m))visited_unknown(sess,"visited N4 preparation after home response failed");
    } else if(v->phase==V_HOME_CANCELLING) {
        if(m->res_status!=204){visited_unknown(sess,"home cancellation unconfirmed");return;}
        v->phase=V_CANCELLING;
        if(smf_5gc_pfcp_send_session_deletion_request(sess,NULL,OGS_PFCP_DELETE_TRIGGER_N26_VSMF_ONLY)!=OGS_OK)
            visited_unknown(sess,"visited target deletion dispatch unconfirmed");
    } else if(v->phase==V_HOME_COMMITTING) {
        if(m->res_status!=204){visited_unknown(sess,"home Notify commit unconfirmed");return;}
        v->phase=V_COMMITTING;
        b->dl_far->apply_action=OGS_PFCP_APPLY_ACTION_FORW;
        ogs_pfcp_ip_to_outer_header_creation(&v->target_ip,&b->dl_far->outer_header_creation,&b->dl_far->outer_header_creation_len);
        b->dl_far->outer_header_creation.teid=v->target_teid;
        if(smf_5gc_pfcp_send_one_qos_flow_modification_request(b,NULL,
            OGS_PFCP_MODIFY_HOME_ROUTED_ROAMING|OGS_PFCP_MODIFY_DL_ONLY|OGS_PFCP_MODIFY_ACTIVATE,0)!=OGS_OK)
            visited_unknown(sess,"visited Notify N4 dispatch unconfirmed");
    }
}
bool smf_n26_visited_pfcp(smf_sess_t *sess,ogs_pfcp_xact_t *xact,ogs_pfcp_message_t *m)
{
    struct smf_n26_visited_s *v=sess ? sess->n26_visited : NULL;ogs_sbi_stream_t *stream;enum visited_phase phase;
    if(!(xact->modify_flags&SMF_N26_VISITED_FLAG))return false;
    if(!v || v->generation!=xact->resource_operation_generation || v->pending_n4!=xact->id){ogs_pfcp_xact_commit(xact);return true;}
    if(sess->pfcp_node->remote_recovery!=v->recovery || ogs_get_monotonic_time()>v->deadline){ogs_pfcp_xact_commit(xact);visited_unknown(sess,"visited N4 peer/deadline mismatch");return true;}
    phase=v->phase;v->pending_n4=0;
    if(phase==V_BOOTSTRAP) {
        if(m->h.type!=OGS_PFCP_SESSION_ESTABLISHMENT_RESPONSE_TYPE ||
            smf_5gc_n4_handle_session_establishment_response(sess,xact,&m->pfcp_session_establishment_response)!=OGS_PFCP_CAUSE_REQUEST_ACCEPTED) {
            visited_unknown(sess,"visited initial CN tunnel unconfirmed");return true;
        }
        OGS_FSM_TRAN(&sess->sm,smf_gsm_state_operational);v->phase=V_HOME_PREPARING;
        if(!visited_send_home(sess,true))visited_unknown(sess,"home preparation dispatch unconfirmed");
        return true;
    }
    {
        ogs_pfcp_tlv_cause_t *cause=m->h.type==OGS_PFCP_SESSION_MODIFICATION_RESPONSE_TYPE ?
            &m->pfcp_session_modification_response.cause : &m->pfcp_session_deletion_response.cause;
        bool accepted=cause->presence && cause->u8==OGS_PFCP_CAUSE_REQUEST_ACCEPTED;
        ogs_pfcp_xact_commit(xact);if(!accepted){visited_unknown(sess,"visited N4 result not accepted");return true;}
    }
    stream=ogs_sbi_stream_find_by_id(v->stream_id);
    if(phase==V_ACCESS_PREPARING) {
        v->phase=V_PREPARED;
        if(stream)visited_created(sess,stream);
        ogs_info("N26 visited all home EPS/QFI and local N3/N9 preparation confirmed; target not ACTIVE");
    } else if(phase==V_COMMITTING) {
        v->phase=V_COMMITTED;sess->n26_importing=false;sess->n26_switching=false;sess->up_cnx_state=OpenAPI_up_cnx_state_ACTIVATED;
        sess->n26_mapped_context_ready=true;
        sess->remote_dl_ip=v->target_ip;sess->remote_dl_teid=v->target_teid;ogs_timer_stop(v->timer);
        if(stream)smf_sbi_send_sm_context_updated_data(sess,stream,OpenAPI_up_cnx_state_ACTIVATED,OpenAPI_ho_state_COMPLETED,NULL,0,NULL);
        v->stream_id=OGS_INVALID_POOL_ID;
        ogs_info("N26 visited Notify committed after home N16 and local N4 confirmation");
    } else if(phase==V_REVERSE_DELETING) {
        if(stream)ogs_sbi_send_http_status_no_content(stream);
        ogs_info("N26 reverse visited-only N4 deletion confirmed; home EPS anchor preserved");
        v->phase=V_ABORTED;sess->n26_switching=false;sess->n26_operation->phase=SMF_N26_OP_COMMITTED;
        ogs_timer_stop(sess->n26_operation->deadline_timer);SMF_SESS_CLEAR(sess);
    } else if(phase==V_CANCELLING) {
        unsigned slot=visited_cancelled_next++%OGS_ARRAY_SIZE(visited_cancelled);
        ogs_free(visited_cancelled[slot].ref);visited_cancelled[slot].ref=ogs_strdup(sess->sm_context_ref);
        visited_cancelled[slot].deadline=ogs_get_monotonic_time()+ogs_time_from_sec(60);
        v->phase=V_ABORTED;sess->n26_importing=false;sess->n26_switching=false;
        if(stream)ogs_sbi_send_http_status_no_content(stream);
        ogs_info("N26 visited cancellation confirmed: home prepared PDRs and visited session deleted before source failure");
        SMF_SESS_CLEAR(sess);
    } else visited_unknown(sess,"unexpected owned visited N4 completion phase");
    return true;
}
#include "n26-visited-reverse.inc"
bool smf_n26_visited_sbi(ogs_sbi_stream_t *stream,ogs_sbi_message_t *m)
{
    if(visited_reverse_sbi(stream,m))return true;
    OpenAPI_sm_context_create_data_t *r=m->SmContextCreateData;OpenAPI_sm_context_update_data_t *u=m->SmContextUpdateData;
    smf_sess_t *sess;struct smf_n26_visited_s *v;
    if(r && r->h_smf_uri && r->ho_state==OpenAPI_ho_state_PREPARING && r->ue_eps_pdn_connection) {
        ogs_pkbuf_t *packet=decode(r->ue_eps_pdn_connection);ogs_gtp2_tlv_pdn_connection_t p;smf_ue_t *ue;int psi;
        cJSON *json;char *text;uint8_t fingerprint[32];ogs_s_nssai_t slice;unsigned count=0,seen=0,i;
        if(!smf_self()->n26 || !packet || !r->supi || !r->dnn || !r->s_nssai || !r->serving_nf_id || !r->guami ||
            !r->sm_context_status_uri || !r->serving_network || r->an_type!=OpenAPI_access_type_3GPP_ACCESS || r->rat_type!=OpenAPI_rat_type_NR ||
            ogs_gtp2_n26_unpack_pdn(&p,packet)!=OGS_OK || !p.ipv4_address.presence || p.ipv4_address.len!=4 ||
            !p.pgw_s5_s8_ip_address_for_control_plane_or_pmip.presence || p.pgw_s5_s8_ip_address_for_control_plane_or_pmip.len!=9)goto create_fail;
        for(i=0;i<OGS_BEARER_PER_UE;i++)if(p.bearer_contexts[i].presence) {
            ogs_gtp2_tlv_bearer_context_t *b=&p.bearer_contexts[i];ogs_gtp2_bearer_qos_t q;ogs_tlv_octet_t t=b->bearer_level_qos;
            if(!b->eps_bearer_id.presence || b->eps_bearer_id.u8<5 || b->eps_bearer_id.u8>15 || (seen&(1u<<b->eps_bearer_id.u8)) ||
                !b->s5_s8_u_pgw_f_teid.presence || b->s5_s8_u_pgw_f_teid.len!=9 || !t.presence || !t.data ||
                ogs_gtp2_parse_bearer_qos(&q,&t)!=GTP2_BEARER_QOS_LEN || (count && (!b->tft.presence || !b->tft.len)))goto create_fail;
            seen|=1u<<b->eps_bearer_id.u8;count++;
        }
        if(!count || count>OGS_MAX_NUM_OF_BEARER)goto create_fail;
        json=OpenAPI_sm_context_create_data_convertToJSON(r);text=json ? cJSON_PrintUnformatted(json) : NULL;
        if(!text){cJSON_Delete(json);goto create_fail;}
        visited_digest(text,strlen(text),fingerprint);cJSON_free(text);cJSON_Delete(json);
        slice.sst=r->s_nssai->sst;slice.sd=ogs_s_nssai_sd_from_string(r->s_nssai->sd);
        ue=smf_ue_find_by_supi(r->supi);
        if(ue)ogs_list_for_each(&ue->sess_list,sess)if(sess->session.name &&
            (!strcmp(sess->session.name,r->dnn) || (sess->full_dnn && !strcmp(sess->full_dnn,r->dnn))) &&
            sess->s_nssai.sst==slice.sst && sess->s_nssai.sd.v==slice.sd.v) {
            v=sess->n26_visited;
            if(v && (v->phase==V_PREPARED || v->phase==V_RAN_READY) && !memcmp(v->digest,fingerprint,32)) {
                visited_created(sess,stream);ogs_pkbuf_free(packet);return true;
            }
            goto create_fail;
        }
        if(!ue)ue=smf_ue_add_by_supi(r->supi);
        if(!ue)goto create_fail;
        for(psi=1;psi<16 && smf_sess_find_by_psi(ue,psi);psi++);
        if(psi==16)goto create_fail;
        sess=smf_sess_add_by_psi(ue,psi);if(!sess)goto create_fail;
        v=ogs_calloc(1,sizeof(*v));sess->n26_visited=v;v->sess_id=sess->id;v->generation=++visited_generation;
        v->stream_id=ogs_sbi_id_from_stream(stream);memcpy(v->digest,fingerprint,32);
        v->deadline=ogs_get_monotonic_time()+ogs_local_conf()->time.message.sbi.client_wait_duration*4;
        v->timer=ogs_timer_add(ogs_app()->timer_mgr,visited_timer,v);ogs_timer_start(v->timer,ogs_local_conf()->time.message.sbi.client_wait_duration*4);
        ogs_free(sess->sm_context_ref);sess->sm_context_ref=ogs_msprintf("ho-%u-%llu-%s",sess->id,(unsigned long long)v->generation,NF_INSTANCE_ID(ogs_sbi_self()->nf_instance));
        sess->n26_import_pdn=packet;sess->n26_importing=true;sess->n26_switching=true;sess->up_cnx_state=OpenAPI_up_cnx_state_ACTIVATING;
        if(!smf_nsmf_handle_create_sm_context(sess,stream,m)){visited_unknown(sess,"visited Create prechecks did not finish");return true;}
        OGS_FSM_TRAN(&sess->sm,smf_gsm_state_wait_pfcp_establishment);return true;
create_fail:
        if(packet)ogs_pkbuf_free(packet);
        ogs_sbi_server_send_error(stream,409,m,"Visited handover source/preconditions unavailable",NULL,NULL);return true;
    }
    if(!m->h.resource.component[0] || strcmp(m->h.resource.component[0],OGS_SBI_RESOURCE_NAME_SM_CONTEXTS) ||
        !m->h.resource.component[1] || strncmp(m->h.resource.component[1],"ho-",3))return false;
    sess=smf_n26_visited_find_ref(m->h.resource.component[1]);
    if(!sess) {
        unsigned i;
        for(i=0;i<OGS_ARRAY_SIZE(visited_cancelled);i++)if(visited_cancelled[i].ref &&
            !strcmp(visited_cancelled[i].ref,m->h.resource.component[1]) && ogs_get_monotonic_time()<visited_cancelled[i].deadline &&
            u && u->ho_state==OpenAPI_ho_state_CANCELLED) {ogs_sbi_send_http_status_no_content(stream);return true;}
        return false;
    }
    v=sess->n26_visited;
    if(v->reverse && v->phase==V_ABORTED && strcmp(m->h.resource.component[1],v->reverse_reference))return false;
    if(v->phase==V_COMMITTED && (!u || (!u->ho_state && u->n2_sm_info_type!=OpenAPI_n2_sm_info_type_HANDOVER_REQ_ACK)))return false;
    if(!u || !m->h.resource.component[2] || strcmp(m->h.resource.component[2],OGS_SBI_RESOURCE_NAME_MODIFY))goto conflict;
    if(u->ho_state==OpenAPI_ho_state_CANCELLED) {
        if(v->phase!=V_PREPARED && v->phase!=V_RAN_READY)goto conflict;
        v->stream_id=ogs_sbi_id_from_stream(stream);v->phase=V_HOME_CANCELLING;
        if(!visited_send_home(sess,false))visited_unknown(sess,"home cancel dispatch unconfirmed");
        return true;
    }
    if(u->n2_sm_info_type==OpenAPI_n2_sm_info_type_HANDOVER_REQ_ACK && u->n2_sm_info) {
        NGAP_HandoverRequestAcknowledgeTransfer_t ack={0};ogs_pkbuf_t *packet=ogs_sbi_find_part_by_content_id(m,u->n2_sm_info->content_id);
        smf_bearer_t members[OGS_MAX_NUM_OF_BEARER];ogs_pfcp_far_t fars[OGS_MAX_NUM_OF_BEARER];smf_sess_t *view;uint64_t qfis=0;unsigned i;
        bool valid=(v->phase==V_PREPARED || v->phase==V_RAN_READY) && packet;
        if(valid)valid=ogs_asn_decode(&asn_DEF_NGAP_HandoverRequestAcknowledgeTransfer,&ack,sizeof(ack),packet)==OGS_OK;
        if(valid)valid=ack.qosFlowSetupResponseList && OGS_ASN_LIST_COUNT(ack.qosFlowSetupResponseList)==sess->h_smf_qos_flows_setup_list->count && !ack.qosFlowFailedToSetupList && !ack.dLForwardingUP_TNLInformation;
        if(valid)for(i=0;i<OGS_ASN_LIST_COUNT(ack.qosFlowSetupResponseList);i++) {
            NGAP_QosFlowItemWithDataForwarding_t *f=OGS_ASN_LIST_GET(ack.qosFlowSetupResponseList,i);OpenAPI_lnode_t *n;bool found=false;
            if(f->qosFlowIdentifier<1 || f->qosFlowIdentifier>63 || (qfis&(UINT64_C(1)<<f->qosFlowIdentifier))){valid=false;break;}
            OpenAPI_list_for_each(sess->h_smf_qos_flows_setup_list,n)if(((OpenAPI_qos_flow_setup_item_t *)n->data)->qfi==f->qosFlowIdentifier)found=true;
            if(!found){valid=false;break;}qfis|=UINT64_C(1)<<f->qosFlowIdentifier;
        }
        ogs_asn_free(&asn_DEF_NGAP_HandoverRequestAcknowledgeTransfer,&ack);
        if(!valid)goto conflict;
        {uint8_t digest[32];visited_digest(packet->data,packet->len,digest);
            if(v->phase==V_RAN_READY && memcmp(digest,v->ack_digest,32))goto conflict;
            view=visited_view(sess,members,fars);
            if(ngap_handle_handover_request_ack(view,stream,packet)==OGS_OK) {
                v->target_ip=view->handover.remote_dl_ip;v->target_teid=view->handover.remote_dl_teid;
                memcpy(v->ack_digest,digest,32);v->phase=V_RAN_READY;
            }
            ogs_free(view);return true;
        }
    }
    if(u->ho_state==OpenAPI_ho_state_COMPLETED) {
        if(v->phase==V_COMMITTED){smf_sbi_send_sm_context_updated_data(sess,stream,OpenAPI_up_cnx_state_ACTIVATED,OpenAPI_ho_state_COMPLETED,NULL,0,NULL);return true;}
        if(v->phase!=V_RAN_READY || !u->ue_location || !u->ue_location->nr_location || !v->target_ip.ipv4 || v->target_ip.ipv6 || !v->target_teid ||
            !ogs_sbi_parse_nr_location(&sess->nr_tai,&sess->nr_cgi,u->ue_location->nr_location))goto conflict;
        v->stream_id=ogs_sbi_id_from_stream(stream);v->phase=V_HOME_COMMITTING;
        if(!visited_send_home(sess,false))visited_unknown(sess,"home Notify dispatch unconfirmed");
        return true;
    }
conflict:
    ogs_sbi_server_send_error(stream,409,m,"Visited handover phase/ownership does not permit request",NULL,NULL);return true;
}
