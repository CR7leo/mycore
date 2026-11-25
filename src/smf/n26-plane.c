/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26-plane.h"
#include "n26.h"
#include "ngap-build.h"
#include "ngap-handler.h"
#include "sbi-path.h"
#include "policy.h"
#include "gsm-build.h"

enum plane_phase { PLANE_NEW, PLANE_PREPARE_BUILT, PLANE_PREPARE_SENT,
    PLANE_PREPARED, PLANE_COMMIT_BUILT, PLANE_COMMIT_SENT, PLANE_COMMITTED,
    PLANE_ABORT_BUILT, PLANE_ABORT_SENT, PLANE_ABORTED, PLANE_UNKNOWN };
struct smf_n26_plane_s {
    ogs_pool_id_t sess_id;
    uint64_t generation, cp_seid, up_seid;
    uint32_t recovery;
    bool source_epc, to_eps, commit_started, borrowed_s8;
    uint8_t target_interface;
    enum plane_phase phase;
    unsigned int count;
    ogs_pool_id_t prepare_xact, commit_xact, abort_xact;
    smf_n26_eps_mapping_plan_t *mapping;
    ogs_sockaddr_t *session_addr;
    ogs_bitrate_t source_ambr;
    uint32_t source_ipv4;
    char *source_dnn;
    struct {
        ogs_pool_id_t id;
        uint8_t ebi, source_qfi, target_qfi;
        ogs_pfcp_pdr_id_t source_ul_id, source_dl_id;
        ogs_pfcp_far_id_t source_dl_far_id;
        ogs_pfcp_qer_id_t source_qer_id;
        ogs_pfcp_pdr_id_t source_s8_id;
        uint32_t source_s8_teid;
        ogs_pfcp_far_t source_far;
        ogs_pfcp_qer_t source_qer;
        ogs_qos_t source_qos;
        uint8_t source_tft[OGS_GTP2_MAX_TRAFFIC_FLOW_TEMPLATE];
        unsigned source_tft_len;
        char *source_pcc_id, *source_pcc_name, *future_pcc_key;
        ogs_pfcp_pdr_t *target;
        ogs_pfcp_far_t future_far;
        ogs_pfcp_qer_t future_qer;
        ogs_sockaddr_t *eps_addr;
    } member[OGS_MAX_NUM_OF_BEARER];
};
unsigned smf_n26_bearer_tft(smf_bearer_t *bearer,uint8_t buffer[OGS_GTP2_MAX_TRAFFIC_FLOW_TEMPLATE])
{
    ogs_gtp2_tft_t tft={0};ogs_tlv_octet_t encoded={0};smf_pf_t *pf;unsigned i=0,used=0;int size;
    tft.code=OGS_GTP2_TFT_CODE_CREATE_NEW_TFT;
    ogs_list_for_each(&bearer->pf_list,pf) {
        if(i>=OGS_MAX_NUM_OF_FLOW_IN_GTP || !pf->identifier || !pf->precedence ||
            (used&(1u<<pf->identifier)) || pf->bearer_id!=bearer->id ||
            (pf->direction!=OGS_FLOW_DOWNLINK_ONLY && pf->direction!=OGS_FLOW_UPLINK_ONLY && pf->direction!=OGS_FLOW_BIDIRECTIONAL))return 0;
        used|=1u<<pf->identifier;tft.pf[i].identifier=pf->identifier-1;
        tft.pf[i].direction=pf->direction;tft.pf[i].precedence=pf->precedence-1;
        ogs_pf_content_from_ipfw_rule(pf->direction,&tft.pf[i].content,&pf->ipfw_rule,
            ogs_global_conf()->parameter.no_ipv4v6_local_addr_in_packet_filter);i++;
    }
    if(!i)return 0;
    tft.num_of_packet_filter=i;
    size=ogs_gtp2_build_tft(&encoded,&tft,buffer,OGS_GTP2_MAX_TRAFFIC_FLOW_TEMPLATE);
    return size>0 ? size : 0;
}
static bool plane_text_equal(const char *a,const char *b)
{
    return (!a && !b) || (a && b && !strcmp(a,b));
}

static smf_bearer_t *plane_member(smf_sess_t *sess, const smf_n26_plane_t *p, unsigned int i)
{
    smf_bearer_t *b;
    ogs_list_for_each(&sess->bearer_list,b)
        if(b->id==p->member[i].id && b->sess_id==sess->id && !b->qos_remove_pending &&
            b->ebi==p->member[i].ebi && b->qfi==p->member[i].source_qfi &&
            b->ul_pdr && b->dl_pdr && b->dl_far && b->qer &&
            b->ul_pdr->id==p->member[i].source_ul_id && b->dl_pdr->id==p->member[i].source_dl_id &&
            b->dl_far->id==p->member[i].source_dl_far_id && b->qer->id==p->member[i].source_qer_id &&
            (b->n26_s8_pdr ? b->n26_s8_pdr->id : 0)==p->member[i].source_s8_id &&
            (b->n26_s8_pdr ? b->n26_s8_pdr->f_teid.teid : 0)==p->member[i].source_s8_teid &&
            plane_text_equal(b->pcc_rule.id,p->member[i].source_pcc_id) &&
            plane_text_equal(b->pcc_rule.name,p->member[i].source_pcc_name) &&
            b->dl_far->apply_action==p->member[i].source_far.apply_action &&
            b->dl_far->outer_header_creation_len==p->member[i].source_far.outer_header_creation_len &&
            !memcmp(&b->dl_far->outer_header_creation,&p->member[i].source_far.outer_header_creation,sizeof(b->dl_far->outer_header_creation)) &&
            b->qer->qfi==p->member[i].source_qer.qfi &&
            !memcmp(&b->qer->mbr,&p->member[i].source_qer.mbr,sizeof(b->qer->mbr)) &&
            !memcmp(&b->qer->gbr,&p->member[i].source_qer.gbr,sizeof(b->qer->gbr)) &&
            !memcmp(&b->qos,&p->member[i].source_qos,sizeof(b->qos))) return b;
    return NULL;
}
static bool plane_owner(smf_sess_t *sess, const smf_n26_plane_t *p)
{
    unsigned int i;
    if(!sess || !p || !sess->n26_operation || !sess->pfcp_node ||
        sess->id!=p->sess_id || sess->n26_operation->owner_sess_id!=sess->id ||
        sess->n26_operation->generation!=p->generation || sess->epc!=p->source_epc ||
        sess->smf_n4_seid!=p->cp_seid || sess->upf_n4_seid!=p->up_seid ||
        sess->pfcp_node->remote_recovery!=p->recovery ||
        sess->paa.addr!=p->source_ipv4 || !plane_text_equal(sess->session.name,p->source_dnn) ||
        memcmp(&sess->session.ambr,&p->source_ambr,sizeof(p->source_ambr)) ||
        ogs_list_count(&sess->bearer_list)!=p->count) return false;
    for(i=0;i<p->count;i++) if(!plane_member(sess,p,i)) return false;
    return true;
}
static void plane_unknown(smf_sess_t *sess, smf_n26_plane_t *p, const char *why)
{
    p->phase=PLANE_UNKNOWN;
    smf_n26_operation_unknown(sess,why);
}
static bool plane_address(ogs_pfcp_f_teid_t *fteid,ogs_sockaddr_t **address)
{
    ogs_sockaddr_t *v6=NULL;
    int result=ogs_pfcp_f_teid_to_sockaddr(fteid,9,address,&v6);
    if(v6) ogs_freeaddrinfo(v6);
    return result==OGS_OK && *address && !v6;
}

bool smf_n26_plane_free(smf_sess_t *sess, smf_n26_plane_t *p)
{
    unsigned int i;
    if(!p) return true;
    if(!sess || sess->id!=p->sess_id ||
        (p->phase!=PLANE_NEW && p->phase!=PLANE_PREPARE_BUILT &&
         p->phase!=PLANE_ABORTED && p->phase!=PLANE_COMMITTED &&
         !(p->borrowed_s8 && p->phase==PLANE_PREPARED))) return false;
    for(i=0;i<p->count;i++) {
        if(p->member[i].target && !p->borrowed_s8) ogs_pfcp_pdr_remove(p->member[i].target);
        if(p->member[i].eps_addr) ogs_freeaddrinfo(p->member[i].eps_addr);
        ogs_free(p->member[i].source_pcc_id); ogs_free(p->member[i].source_pcc_name);
        ogs_free(p->member[i].future_pcc_key);
    }
    if(p->session_addr) ogs_freeaddrinfo(p->session_addr);
    ogs_free(p->source_dnn);
    smf_n26_eps_mapping_plan_free(sess,p->mapping);
    ogs_free(p); return true;
}

smf_n26_plane_t *smf_n26_plane_new(smf_sess_t *sess, uint8_t target_interface)
{
    smf_n26_plane_t *p; smf_bearer_t *b; unsigned int i=0;
    bool to_eps=target_interface==OGS_PFCP_3GPP_INTERFACE_TYPE_S5_S8_U;
    if(!sess || !sess->n26 || !sess->n26_operation || !sess->pfcp_node ||
        sess->n26_operation->phase!=SMF_N26_OP_PREPARING ||
        sess->n26_operation->owner_sess_id!=sess->id || !sess->n26_operation->generation ||
        sess->n26_operation->to_eps!=to_eps || sess->epc==to_eps ||
        (!to_eps && target_interface!=OGS_PFCP_3GPP_INTERFACE_TYPE_N3_3GPP_ACCESS &&
                    target_interface!=OGS_PFCP_3GPP_INTERFACE_TYPE_N9_FOR_ROAMING) ||
        !ogs_list_count(&sess->bearer_list) || ogs_list_count(&sess->bearer_list)>OGS_MAX_NUM_OF_BEARER ||
        sess->pfcp.pdr_id_pool.avail<ogs_list_count(&sess->bearer_list)) return NULL;
    p=ogs_calloc(1,sizeof(*p)); p->sess_id=sess->id; p->generation=sess->n26_operation->generation;
    p->cp_seid=sess->smf_n4_seid; p->up_seid=sess->upf_n4_seid;
    p->recovery=sess->pfcp_node->remote_recovery; p->source_epc=sess->epc;
    p->target_interface=target_interface; p->to_eps=to_eps;
    p->source_ambr=sess->session.ambr;p->source_ipv4=sess->paa.addr;
    if(sess->session.name)p->source_dnn=ogs_strdup(sess->session.name);
    if(!to_eps) { p->mapping=smf_n26_eps_mapping_plan_new(sess); if(!p->mapping) goto fail; }
    /* Validate all source members before allocating any target ingress PDR. */
    ogs_list_for_each(&sess->bearer_list,b) {
        if(!b->id || b->qos_remove_pending || b->ebi<5 || b->ebi>15 || !b->ul_pdr || !b->dl_pdr ||
            !b->ul_far || !b->dl_far || !b->qer || !b->ul_pdr->f_teid_len ||
            !b->ul_pdr->f_teid.ipv4 || b->ul_pdr->f_teid.ipv6 || b->ul_pdr->f_teid.ch ||
            b->ul_pdr->ipv4_framed_routes || b->ul_pdr->ipv6_framed_routes) goto fail;
        p->member[i].id=b->id; p->member[i].ebi=b->ebi;
        p->member[i].source_qfi=b->qfi;
        p->member[i].target_qfi=to_eps ? 0 : p->mapping->member[i].qfi;
        p->member[i].source_ul_id=b->ul_pdr->id; p->member[i].source_dl_id=b->dl_pdr->id;
        p->member[i].source_dl_far_id=b->dl_far->id; p->member[i].source_qer_id=b->qer->id;
        p->member[i].source_s8_id=b->n26_s8_pdr ? b->n26_s8_pdr->id : 0;
        p->member[i].source_s8_teid=b->n26_s8_pdr ? b->n26_s8_pdr->f_teid.teid : 0;
        p->member[i].source_far=*b->dl_far; p->member[i].source_qer=*b->qer;
        p->member[i].source_qos=b->qos;
        if(i)p->member[i].source_tft_len=smf_n26_bearer_tft(b,p->member[i].source_tft);
        if(b->pcc_rule.id) p->member[i].source_pcc_id=ogs_strdup(b->pcc_rule.id);
        if(b->pcc_rule.name) p->member[i].source_pcc_name=ogs_strdup(b->pcc_rule.name);
        if(sess->policy_n7) {
            const char *source_key=to_eps ? b->pcc_rule.id : b->pcc_rule.name;
            const char *target_key=to_eps ? b->pcc_rule.name : b->pcc_rule.id;
            /* The fusion N7 EPS binding explicitly uses the PCF rule ID as
             * its EPC rule name. Preserve that same AF/PCC owner on switch. */
            if((b->qos.gbr.uplink || b->qos.gbr.downlink) && !source_key) { p->count=++i; goto fail; }
            if(source_key && target_key && strcmp(source_key,target_key)) { p->count=++i; goto fail; }
            if(source_key && !target_key) p->member[i].future_pcc_key=ogs_strdup(source_key);
        }
        p->count=++i;
    }
    for(i=0;i<p->count;i++) {
        ogs_pfcp_pdr_t *old,*next;
        b=plane_member(sess,p,i); if(!b) goto fail; old=b->ul_pdr;
        next=ogs_pfcp_pdr_add(&sess->pfcp); if(!next) goto fail;
        p->member[i].target=next;
        next->precedence=old->precedence; next->src_if=OGS_PFCP_INTERFACE_ACCESS;
        next->src_if_type_presence=true; next->src_if_type=target_interface;
        if(old->dnn) next->dnn=ogs_strdup(old->dnn);
        next->ue_ip_addr=old->ue_ip_addr; next->ue_ip_addr_len=old->ue_ip_addr_len;
        next->outer_header_removal=old->outer_header_removal;
        next->outer_header_removal_len=old->outer_header_removal_len;
        next->num_of_flow=old->num_of_flow; memcpy(next->flow,old->flow,sizeof(next->flow));
        next->far=b->ul_far; next->qer=b->qer;
        next->num_of_urr=old->num_of_urr; memcpy(next->urr,old->urr,sizeof(next->urr));
        next->qfi=p->member[i].target_qfi;
        if(sess->pfcp_node->up_function_features.ftup) {
            next->f_teid.ipv4=1; next->f_teid.ipv6=1; next->f_teid.ch=1; next->f_teid_len=1;
            if(!to_eps) {
                /* Reserve a separate choose group from live/default and
                 * indirect-forwarding groups. Never reuse the old EPS TEID. */
                next->f_teid.chid=1; next->f_teid.choose_id=0x80+p->member[0].target->id; next->f_teid_len=2;
            }
        } else {
            next->f_teid=old->f_teid; next->f_teid_len=old->f_teid_len;
            next->f_teid.teid=to_eps ? next->teid : p->member[0].target->teid;
        }
    }
    return p;
fail:
    smf_n26_plane_free(sess,p); return NULL;
}

smf_n26_plane_t *smf_n26_plane_existing_s8(smf_sess_t *sess)
{
    smf_n26_plane_t *p;smf_bearer_t *b;unsigned i;
    if(!sess || !HOME_ROUTED_ROAMING_IN_HSMF(sess))return NULL;
    ogs_list_for_each(&sess->bearer_list,b) {
        ogs_pfcp_pdr_t *s8=b->n26_s8_pdr;
        if(!s8 || s8==b->ul_pdr || s8->f_teid.ch || s8->f_teid_len!=9 ||
            !s8->f_teid.ipv4 || s8->f_teid.ipv6 || !s8->f_teid.addr || !s8->f_teid.teid ||
            s8->src_if!=OGS_PFCP_INTERFACE_ACCESS || s8->src_if_type!=OGS_PFCP_3GPP_INTERFACE_TYPE_S5_S8_U ||
            s8->far!=b->ul_far || s8->qer!=b->qer || s8->qfi || b->pgw_s5u_teid!=s8->f_teid.teid)return NULL;
    }
    p=smf_n26_plane_new(sess,OGS_PFCP_3GPP_INTERFACE_TYPE_S5_S8_U);if(!p)return NULL;
    for(i=0;i<p->count;i++) {ogs_pfcp_pdr_remove(p->member[i].target);p->member[i].target=NULL;}
    p->borrowed_s8=true;
    for(i=0;i<p->count;i++) {
        b=plane_member(sess,p,i);if(!b)goto fail;
        p->member[i].target=b->n26_s8_pdr;
        if(!plane_address(&b->n26_s8_pdr->f_teid,&p->member[i].eps_addr))goto fail;
    }
    if(!plane_address(&p->member[0].target->f_teid,&p->session_addr))goto fail;
    p->phase=PLANE_PREPARED;return p;
fail:smf_n26_plane_free(sess,p);return NULL;
}

ogs_pkbuf_t *smf_n26_plane_prepare(smf_sess_t *sess, smf_n26_plane_t *p)
{
    ogs_pfcp_message_t *m; ogs_pkbuf_t *packet; unsigned int i;
    if(!plane_owner(sess,p) || p->phase!=PLANE_NEW) return NULL;
    m=ogs_calloc(1,sizeof(*m)); ogs_pfcp_pdrbuf_init();
    for(i=0;i<p->count;i++) ogs_pfcp_build_create_pdr(&m->pfcp_session_modification_request.create_pdr[i],i,p->member[i].target);
    m->h.type=OGS_PFCP_SESSION_MODIFICATION_REQUEST_TYPE; m->h.seid=p->up_seid;
    packet=ogs_pfcp_build_msg(m); ogs_pfcp_pdrbuf_clear(); ogs_free(m);
    if(packet) p->phase=PLANE_PREPARE_BUILT;
    return packet;
}
static bool plane_xact(const smf_n26_plane_t *p,const ogs_pfcp_xact_t *xact,ogs_pool_id_t id)
{
    return xact && xact->id && (!id || xact->id==id) &&
        xact->resource_operation_generation==p->generation && xact->local_seid==p->cp_seid;
}
bool smf_n26_plane_prepare_sent(smf_sess_t *sess, smf_n26_plane_t *p,const ogs_pfcp_xact_t *xact)
{
    if(!plane_owner(sess,p) || p->phase!=PLANE_PREPARE_BUILT || !plane_xact(p,xact,0) || sess->n26_operation->phase!=SMF_N26_OP_N4_PENDING) return false;
    p->prepare_xact=xact->id; p->phase=PLANE_PREPARE_SENT; return true;
}

bool smf_n26_plane_prepared(smf_sess_t *sess, smf_n26_plane_t *p,const ogs_pfcp_xact_t *xact,
        const ogs_pfcp_session_modification_response_t *r)
{
    ogs_pfcp_f_teid_t staged[OGS_MAX_NUM_OF_BEARER]; unsigned int i,j,k;
    if(!p || p->phase!=PLANE_PREPARE_SENT || !plane_xact(p,xact,p->prepare_xact)) return false;
    if(!plane_owner(sess,p) || !r || !r->cause.presence || r->cause.u8!=OGS_PFCP_CAUSE_REQUEST_ACCEPTED) goto unknown;
    for(i=0;i<p->count;i++) {
        ogs_pfcp_pdr_t *target=p->member[i].target;
        staged[i]=target->f_teid;
        if(target->f_teid.ch) {
            bool found=false;
            for(j=0;j<OGS_MAX_NUM_OF_PDR;j++) {
                const ogs_pfcp_tlv_created_pdr_t *created=&r->created_pdr[j];
                if(!created->presence || !created->pdr_id.presence || created->pdr_id.u16!=target->id) continue;
                if(found || !created->local_f_teid.presence || !created->local_f_teid.data || created->local_f_teid.len!=9) goto unknown;
                memcpy(&staged[i],created->local_f_teid.data,9); staged[i].teid=be32toh(staged[i].teid); found=true;
            }
            if(!found) goto unknown;
        }
        if(!staged[i].ipv4 || staged[i].ipv6 || staged[i].ch || !staged[i].addr || !staged[i].teid) goto unknown;
        for(k=0;k<p->count;k++) {
            smf_bearer_t *source=plane_member(sess,p,k);
            if(staged[i].teid==source->ul_pdr->f_teid.teid && staged[i].addr==source->ul_pdr->f_teid.addr) goto unknown;
        }
        for(k=0;k<i;k++) {
            bool same=staged[i].teid==staged[k].teid && staged[i].addr==staged[k].addr;
            if(same==p->to_eps) goto unknown;
        }
    }
    for(i=0;i<p->count;i++) {
        p->member[i].target->f_teid=staged[i]; p->member[i].target->f_teid_len=9;
        if(p->to_eps && !plane_address(&staged[i],&p->member[i].eps_addr)) goto unknown;
    }
    if(!plane_address(&staged[0],&p->session_addr)) goto unknown;
    p->phase=PLANE_PREPARED; return true;
unknown:
    plane_unknown(sess,p,"N26 target ingress preparation unconfirmed; source plane retained"); return false;
}

ogs_pkbuf_t *smf_n26_plane_nr_setup(smf_sess_t *sess,smf_n26_plane_t *p)
{
    smf_sess_t *view; smf_bearer_t member[OGS_MAX_NUM_OF_BEARER];
    ogs_pkbuf_t *packet; unsigned int i;
    if(!plane_owner(sess,p) || p->phase!=PLANE_PREPARED || p->to_eps) return NULL;
    view=ogs_malloc(sizeof(*view)); *view=*sess;
    ogs_list_init(&view->bearer_list);
    view->local_ul_addr=p->session_addr; view->local_ul_addr6=NULL;
    view->local_ul_teid=p->member[0].target->f_teid.teid;
    view->handover.data_forwarding_not_possible=true;
    for(i=0;i<p->count;i++) {
        member[i]=*plane_member(sess,p,i); member[i].qfi=p->member[i].target_qfi;
        ogs_list_add(&view->bearer_list,&member[i]);
    }
    packet=ngap_build_handover_setup_request_transfer(view);
    ogs_free(view); return packet;
}

#include "n26-plane-home.inc"

ogs_pkbuf_t *smf_n26_plane_eps_context(smf_sess_t *sess,smf_n26_plane_t *p,const ogs_gtp2_f_teid_t *anchor)
{
    ogs_gtp2_tlv_pdn_connection_t pdn={0};ogs_gtp2_f_teid_t up[OGS_MAX_NUM_OF_BEARER];
    ogs_gtp2_ambr_t ambr;uint8_t qosbuf[OGS_MAX_NUM_OF_BEARER][GTP2_BEARER_QOS_LEN];
    uint8_t tft[OGS_GTP2_MAX_TRAFFIC_FLOW_TEMPLATE];char apn[OGS_MAX_APN_LEN+1];unsigned i,used=0;
    if(!plane_owner(sess,p) || !p->to_eps || p->phase!=PLANE_PREPARED || HOME_ROUTED_ROAMING_IN_VSMF(sess) ||
        sess->n26_operation->phase!=SMF_N26_OP_N4_PENDING || !anchor || !anchor->ipv4 || anchor->ipv6 ||
        !anchor->addr || !anchor->teid || anchor->interface_type!=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C ||
        !p->source_dnn || !*p->source_dnn || strlen(p->source_dnn)>OGS_MAX_APN_LEN || !p->source_ipv4 ||
        sess->session.session_type!=OGS_PDU_SESSION_TYPE_IPV4 || p->source_ambr.uplink/1000>UINT32_MAX ||
        p->source_ambr.downlink/1000>UINT32_MAX || !p->source_ambr.uplink || !p->source_ambr.downlink)return NULL;
    pdn.presence=pdn.apn.presence=pdn.ipv4_address.presence=pdn.linked_eps_bearer_id.presence=1;
    pdn.apn.data=apn;pdn.apn.len=ogs_fqdn_build(apn,p->source_dnn,strlen(p->source_dnn));
    pdn.ipv4_address.data=&p->source_ipv4;pdn.ipv4_address.len=4;pdn.linked_eps_bearer_id.u8=p->member[0].ebi;
    pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.presence=1;
    pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.data=(void *)anchor;
    pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.len=9;
    ambr.uplink=htobe32(p->source_ambr.uplink/1000);ambr.downlink=htobe32(p->source_ambr.downlink/1000);
    pdn.aggregate_maximum_bit_rate.presence=1;pdn.aggregate_maximum_bit_rate.data=&ambr;pdn.aggregate_maximum_bit_rate.len=sizeof(ambr);
    for(i=0;i<p->count;i++) {
        smf_bearer_t *b=plane_member(sess,p,i);ogs_gtp2_tlv_bearer_context_t *member=&pdn.bearer_contexts[i];
        const ogs_qos_t *q=&p->member[i].source_qos;ogs_gtp2_bearer_qos_t qos={0};unsigned length;
        if(!b || (used&(1u<<b->ebi)) || !q->index || !q->arp.priority_level || q->arp.priority_level>15 ||
            (!i && q->index<=4) || (q->index<=4 && (!q->gbr.uplink || !q->gbr.downlink ||
            q->mbr.uplink<q->gbr.uplink || q->mbr.downlink<q->gbr.downlink)))return NULL;
        used|=1u<<b->ebi;
        if(i) {
            length=smf_n26_bearer_tft(b,tft);
            if(!length || length!=p->member[i].source_tft_len || memcmp(tft,p->member[i].source_tft,length))return NULL;
            member->tft.presence=1;member->tft.data=p->member[i].source_tft;member->tft.len=length;
        }
        up[i].ipv4=1;up[i].ipv6=0;up[i].interface_type=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U;
        up[i].teid=htobe32(p->member[i].target->f_teid.teid);up[i].addr=p->member[i].target->f_teid.addr;
        member->presence=member->eps_bearer_id.presence=member->s5_s8_u_pgw_f_teid.presence=member->bearer_level_qos.presence=1;
        member->eps_bearer_id.u8=b->ebi;member->s5_s8_u_pgw_f_teid.data=&up[i];member->s5_s8_u_pgw_f_teid.len=9;
        qos.qci=q->index;qos.priority_level=q->arp.priority_level;
        qos.pre_emption_capability=sess->policy_n7 ? smf_policy_arp_to_eps(q->arp.pre_emption_capability) : q->arp.pre_emption_capability;
        qos.pre_emption_vulnerability=sess->policy_n7 ? smf_policy_arp_to_eps(q->arp.pre_emption_vulnerability) : q->arp.pre_emption_vulnerability;
        qos.ul_gbr=q->gbr.uplink;qos.dl_gbr=q->gbr.downlink;qos.ul_mbr=q->mbr.uplink;qos.dl_mbr=q->mbr.downlink;
        ogs_gtp2_build_bearer_qos(&member->bearer_level_qos,&qos,qosbuf[i],sizeof(qosbuf[i]));
    }
    return ogs_gtp2_n26_pack_pdn(&pdn);
}

bool smf_n26_plane_nr_ack(smf_sess_t *sess,smf_n26_plane_t *p,
        ogs_sbi_stream_t *stream,ogs_pkbuf_t *packet,ogs_ip_t *ip,uint32_t *teid)
{
    NGAP_HandoverRequestAcknowledgeTransfer_t decoded={0};
    smf_sess_t *view; smf_bearer_t member[OGS_MAX_NUM_OF_BEARER];
    ogs_pfcp_far_t far[OGS_MAX_NUM_OF_BEARER];
    unsigned int i,j,seen=0; int result;
    bool valid=plane_owner(sess,p) && p->phase==PLANE_PREPARED && !p->to_eps && packet;
    if(valid) valid=ogs_asn_decode(&asn_DEF_NGAP_HandoverRequestAcknowledgeTransfer,
        &decoded,sizeof(decoded),packet)==OGS_OK;
    if(valid) valid=decoded.qosFlowSetupResponseList &&
        OGS_ASN_LIST_COUNT(decoded.qosFlowSetupResponseList)==p->count &&
        !decoded.dLForwardingUP_TNLInformation && !decoded.qosFlowFailedToSetupList;
    if(valid) for(i=0;i<p->count;i++) {
        NGAP_QosFlowItemWithDataForwarding_t *item=OGS_ASN_LIST_GET(decoded.qosFlowSetupResponseList,i);
        for(j=0;j<p->count;j++) if(item->qosFlowIdentifier==p->member[j].target_qfi) break;
        if(j==p->count || (seen&(1u<<j))) { valid=false; break; }
        seen|=1u<<j;
    }
    ogs_asn_free(&asn_DEF_NGAP_HandoverRequestAcknowledgeTransfer,&decoded);
    if(!valid) {
        ogs_sbi_server_send_error(stream,400,NULL,"Target ACK does not cover the prepared flows",NULL,NULL); return false;
    }
    view=ogs_malloc(sizeof(*view)); *view=*sess;
    ogs_list_init(&view->bearer_list); memset(&view->handover,0,sizeof(view->handover)); view->epc=false;
    for(i=0;i<p->count;i++) {
        member[i]=*plane_member(sess,p,i); member[i].qfi=p->member[i].target_qfi;
        far[i]=*member[i].dl_far; member[i].dl_far=&far[i];
        ogs_list_add(&view->bearer_list,&member[i]);
    }
    /* Reuse normal NGAP/security validation on a detached view. No source
     * FAR preparation flags or destination address are changed by the ACK. */
    result=ngap_handle_handover_request_ack(view,stream,packet);
    if(result==OGS_OK) { *ip=view->handover.remote_dl_ip; *teid=view->handover.remote_dl_teid; }
    ogs_free(view); return result==OGS_OK;
}

ogs_pkbuf_t *smf_n26_plane_commit(smf_sess_t *sess,smf_n26_plane_t *p,
        const ogs_ip_t *ip,const uint32_t *teid)
{
    ogs_pfcp_message_t *m; ogs_pfcp_session_modification_request_t *r;
    ogs_pkbuf_t *packet; unsigned int i,removed=0,updated=0;
    if(!plane_owner(sess,p) || p->phase!=PLANE_PREPARED || !ip || !ip->ipv4 || ip->ipv6 || !ip->addr || !teid) return NULL;
    for(i=0;i<p->count;i++) if(!teid[i] || (!p->to_eps && teid[i]!=teid[0])) return NULL;
    m=ogs_calloc(1,sizeof(*m)); r=&m->pfcp_session_modification_request;
    ogs_pfcp_pdrbuf_init();
    for(i=0;i<p->count;i++) {
        smf_bearer_t *b=plane_member(sess,p,i);
        ogs_pfcp_tlv_create_far_t built={0};
        ogs_ip_t address=*ip;
        p->member[i].future_far=*b->dl_far;
        p->member[i].future_far.apply_action=OGS_PFCP_APPLY_ACTION_FORW;
        p->member[i].future_far.dst_if_type_presence=true;
        p->member[i].future_far.dst_if_type=p->target_interface;
        ogs_pfcp_ip_to_outer_header_creation(&address,&p->member[i].future_far.outer_header_creation,
            &p->member[i].future_far.outer_header_creation_len);
        p->member[i].future_far.outer_header_creation.teid=teid[i];
        ogs_pfcp_build_create_far(&built,i,&p->member[i].future_far);
        r->update_far[i].presence=1; r->update_far[i].far_id=built.far_id;
        r->update_far[i].apply_action=built.apply_action;
        r->update_far[i].update_forwarding_parameters.presence=1;
        r->update_far[i].update_forwarding_parameters.destination_interface=built.forwarding_parameters.destination_interface;
        r->update_far[i].update_forwarding_parameters.destination_interface_type=built.forwarding_parameters.destination_interface_type;
        r->update_far[i].update_forwarding_parameters.outer_header_creation=built.forwarding_parameters.outer_header_creation;
        if(p->target_interface!=OGS_PFCP_3GPP_INTERFACE_TYPE_N9_FOR_ROAMING || (b->n26_s8_pdr && b->n26_s8_pdr!=b->ul_pdr)) {
            r->remove_pdr[removed].presence=1; r->remove_pdr[removed].pdr_id.presence=1;
            r->remove_pdr[removed++].pdr_id.u16=b->ul_pdr->id;
        } else {
            ogs_pfcp_pdr_t ingress=*b->ul_pdr;ogs_pfcp_tlv_create_pdr_t built_pdr={0};
            ingress.src_if=OGS_PFCP_INTERFACE_ACCESS;ingress.src_if_type_presence=true;ingress.src_if_type=OGS_PFCP_3GPP_INTERFACE_TYPE_S5_S8_U;
            ingress.qfi=0;ingress.num_of_flow=0;memset(ingress.flow,0,sizeof(ingress.flow));
            ogs_pfcp_build_create_pdr(&built_pdr,updated,&ingress);
            r->update_pdr[updated].presence=1;r->update_pdr[updated].pdr_id=built_pdr.pdr_id;r->update_pdr[updated].pdi=built_pdr.pdi;
            r->update_pdr[updated].outer_header_removal=built_pdr.outer_header_removal;r->update_pdr[updated].far_id=built_pdr.far_id;r->update_pdr[updated++].qer_id=built_pdr.qer_id;
        }
        p->member[i].future_qer=*b->qer;
        if(!i) {
            p->member[i].future_qer.mbr.uplink=sess->session.ambr.uplink;
            p->member[i].future_qer.mbr.downlink=sess->session.ambr.downlink;
        }
        if(!p->to_eps) p->member[i].future_qer.qfi=p->member[i].target_qfi;
        ogs_pfcp_build_update_qer(&r->update_qer[i],i,&p->member[i].future_qer,OGS_PFCP_MODIFY_QOS_MODIFY);
        if(!p->to_eps) { r->update_qer[i].qos_flow_identifier.presence=1; r->update_qer[i].qos_flow_identifier.u8=p->member[i].target_qfi; }
    }
    m->h.type=OGS_PFCP_SESSION_MODIFICATION_REQUEST_TYPE; m->h.seid=p->up_seid;
    packet=ogs_pfcp_build_msg(m); ogs_pfcp_pdrbuf_clear();ogs_free(m);
    if(packet) p->phase=PLANE_COMMIT_BUILT;
    return packet;
}
bool smf_n26_plane_commit_sent(smf_sess_t *sess,smf_n26_plane_t *p,const ogs_pfcp_xact_t *xact)
{
    if(!plane_owner(sess,p) || p->phase!=PLANE_COMMIT_BUILT || !plane_xact(p,xact,0) || xact->id==p->prepare_xact) return false;
    p->commit_xact=xact->id; p->phase=PLANE_COMMIT_SENT; p->commit_started=true; return true;
}
bool smf_n26_plane_committed(smf_sess_t *sess,smf_n26_plane_t *p,const ogs_pfcp_xact_t *xact,
        const ogs_pfcp_session_modification_response_t *r)
{
    smf_bearer_t *member[OGS_MAX_NUM_OF_BEARER]; unsigned int i;
    if(!p || p->phase!=PLANE_COMMIT_SENT || !plane_xact(p,xact,p->commit_xact)) return false;
    if(!plane_owner(sess,p) || !r || !r->cause.presence || r->cause.u8!=OGS_PFCP_CAUSE_REQUEST_ACCEPTED) goto unknown;
    for(i=0;i<p->count;i++) member[i]=plane_member(sess,p,i);
    if(p->mapping && !smf_n26_eps_mapping_plan_apply(sess,p->mapping)) goto unknown;
    for(i=0;i<p->count;i++) {
        smf_bearer_t *b=member[i]; ogs_pfcp_pdr_t *old=b->ul_pdr;
        b->ul_pdr=p->member[i].target; p->member[i].target=NULL;
        b->dl_far->apply_action=p->member[i].future_far.apply_action;
        b->dl_far->dst_if_type_presence=true; b->dl_far->dst_if_type=p->target_interface;
        b->dl_far->outer_header_creation=p->member[i].future_far.outer_header_creation;
        b->dl_far->outer_header_creation_len=p->member[i].future_far.outer_header_creation_len;
        b->qer->qfi=p->member[i].future_qer.qfi;
        b->qer->mbr=p->member[i].future_qer.mbr; b->qer->gbr=p->member[i].future_qer.gbr;
        if(p->member[i].future_pcc_key) {
            if(p->to_eps) b->pcc_rule.name=p->member[i].future_pcc_key;
            else b->pcc_rule.id=p->member[i].future_pcc_key;
            p->member[i].future_pcc_key=NULL;
        }
        if(p->to_eps) {
            if(b->n26_s8_pdr==b->ul_pdr)b->n26_s8_pdr=NULL;
            b->pgw_s5u_teid=b->ul_pdr->f_teid.teid;
            if(b->pgw_s5u_addr) ogs_freeaddrinfo(b->pgw_s5u_addr);
            if(b->pgw_s5u_addr6) ogs_freeaddrinfo(b->pgw_s5u_addr6);
            b->pgw_s5u_addr=p->member[i].eps_addr; b->pgw_s5u_addr6=NULL; p->member[i].eps_addr=NULL;
        }
        if(p->target_interface==OGS_PFCP_3GPP_INTERFACE_TYPE_N9_FOR_ROAMING) {
            if(b->n26_s8_pdr && b->n26_s8_pdr!=old)ogs_pfcp_pdr_remove(old);
            else {
                b->n26_s8_pdr=old;old->src_if=OGS_PFCP_INTERFACE_ACCESS;old->src_if_type_presence=true;old->src_if_type=OGS_PFCP_3GPP_INTERFACE_TYPE_S5_S8_U;
                old->qfi=0;old->num_of_flow=0;memset(old->flow,0,sizeof(old->flow));
            }
        }
        else ogs_pfcp_pdr_remove(old);
    }
    if(sess->local_ul_addr) ogs_freeaddrinfo(sess->local_ul_addr);
    if(sess->local_ul_addr6) ogs_freeaddrinfo(sess->local_ul_addr6);
    sess->local_ul_addr=p->session_addr; sess->local_ul_addr6=NULL; p->session_addr=NULL;
    sess->local_ul_teid=member[0]->ul_pdr->f_teid.teid; sess->epc=p->to_eps;
    p->phase=PLANE_COMMITTED;
    /* The outer coordinator still owns N7/N16/N26 completion and cleanup. */
    return true;
unknown:
    plane_unknown(sess,p,"N26 target commit unconfirmed; retain source/target identities"); return false;
}

ogs_pkbuf_t *smf_n26_plane_abort(smf_sess_t *sess,smf_n26_plane_t *p)
{
    ogs_pfcp_message_t *m; ogs_pkbuf_t *packet; unsigned int i;
    if(!p || p->commit_started || !plane_owner(sess,p) ||
        (p->phase!=PLANE_PREPARED && p->phase!=PLANE_UNKNOWN && p->phase!=PLANE_COMMIT_BUILT)) return NULL;
    m=ogs_calloc(1,sizeof(*m));
    for(i=0;i<p->count;i++) {
        m->pfcp_session_modification_request.remove_pdr[i].presence=1;
        m->pfcp_session_modification_request.remove_pdr[i].pdr_id.presence=1;
        m->pfcp_session_modification_request.remove_pdr[i].pdr_id.u16=p->member[i].target->id;
    }
    m->h.type=OGS_PFCP_SESSION_MODIFICATION_REQUEST_TYPE; m->h.seid=p->up_seid;
    packet=ogs_pfcp_build_msg(m); ogs_free(m);
    if(packet) p->phase=PLANE_ABORT_BUILT;
    return packet;
}
bool smf_n26_plane_abort_sent(smf_sess_t *sess,smf_n26_plane_t *p,const ogs_pfcp_xact_t *xact)
{
    if(!plane_owner(sess,p) || p->phase!=PLANE_ABORT_BUILT || !plane_xact(p,xact,0) || xact->id==p->prepare_xact) return false;
    p->abort_xact=xact->id; p->phase=PLANE_ABORT_SENT; return true;
}
bool smf_n26_plane_aborted(smf_sess_t *sess,smf_n26_plane_t *p,const ogs_pfcp_xact_t *xact,
        const ogs_pfcp_session_modification_response_t *r)
{
    if(!p || p->phase!=PLANE_ABORT_SENT || !plane_xact(p,xact,p->abort_xact)) return false;
    if(!plane_owner(sess,p) || !r || !r->cause.presence || r->cause.u8!=OGS_PFCP_CAUSE_REQUEST_ACCEPTED) {
        plane_unknown(sess,p,"N26 prepared ingress cleanup unconfirmed"); return false;
    }
    p->phase=PLANE_ABORTED; return true;
}
