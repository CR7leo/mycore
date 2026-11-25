/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26-target.h"
#include "ogs-gtp-n26-qos.h"
struct amf_n26_target_plan_s {
    amf_n26_target_phase_t phase;unsigned count,ready;
    char *supi;ogs_plmn_id_t plmn,home_plmn;
    struct {
        char *dnn,*reference,*conflict;ogs_s_nssai_t slice;uint8_t psi;
        ogs_pkbuf_t *pdn,*n2;
        uint32_t uplink_addr,uplink_teid;
    } member[OGS_MAX_NUM_OF_SESS];
};
void amf_n26_target_plan_free(amf_n26_target_plan_t *p)
{
    unsigned i;if(!p)return;
    for(i=0;i<p->count;i++) {
        ogs_free(p->member[i].dnn);ogs_free(p->member[i].reference);ogs_free(p->member[i].conflict);
        if(p->member[i].pdn)ogs_pkbuf_free(p->member[i].pdn);
        if(p->member[i].n2)ogs_pkbuf_free(p->member[i].n2);
    }
    ogs_free(p->supi);ogs_free(p);
}
amf_n26_target_plan_t *amf_n26_target_plan_new(const amf_n26_handover_request_t *r,const ogs_s_nssai_t *slices)
{
    amf_n26_target_plan_t *p;unsigned i,j,total=0;
    if(!r || !slices || !r->pdn_count || r->pdn_count>OGS_MAX_NUM_OF_SESS || !r->imsi[0])return NULL;
    p=ogs_calloc(1,sizeof(*p));if(!p)return NULL;
    p->count=r->pdn_count;p->plmn=r->target_plmn;p->home_plmn=r->home_plmn;p->supi=ogs_msprintf("imsi-%s",r->imsi);
    if(!p->supi)goto fail;
    for(i=0;i<p->count;i++) {
        ogs_gtp2_tlv_pdn_connection_t pdn;char dnn[OGS_MAX_APN_LEN+1];
        if(!r->pdn[i] || !slices[i].sst || ogs_gtp2_n26_unpack_pdn(&pdn,r->pdn[i])!=OGS_OK ||
            !pdn.apn.presence || !pdn.apn.data || !pdn.apn.len || pdn.apn.len>OGS_MAX_APN_LEN ||
            ogs_fqdn_parse(dnn,pdn.apn.data,pdn.apn.len)<=0)goto fail;
        for(j=0;j<i;j++)if(!strcmp(p->member[j].dnn,dnn) && p->member[j].slice.sst==slices[i].sst &&
            p->member[j].slice.sd.v==slices[i].sd.v)goto fail;
        p->member[i].dnn=ogs_strdup(dnn);p->member[i].slice=slices[i];
        if(!p->member[i].dnn)goto fail;
        p->member[i].pdn=ogs_pkbuf_copy(r->pdn[i]);if(!p->member[i].pdn)goto fail;
        for(j=0;j<OGS_BEARER_PER_UE;j++)if(pdn.bearer_contexts[j].presence)total++;
    }
    if(total!=r->bearer_count)goto fail;
    return p;
fail:amf_n26_target_plan_free(p);return NULL;
}
OpenAPI_sm_context_create_data_t *amf_n26_target_create_data(const amf_n26_target_plan_t *p,
        unsigned i,const char *nf,const ogs_guami_t *guami,const char *callback)
{
    OpenAPI_sm_context_create_data_t *r;ogs_guami_t guami_view;ogs_plmn_id_t plmn;int size;
    if(!p || i>=p->count || p->phase!=AMF_N26_TARGET_PREPARING || !nf || !*nf || !callback || !*callback ||
        !guami || memcmp(&p->plmn,&guami->plmn_id,sizeof(p->plmn)))return NULL;
    r=ogs_calloc(1,sizeof(*r));if(!r)return NULL;
    guami_view=*guami;plmn=p->plmn;
    r->supi=ogs_strdup(p->supi);r->dnn=ogs_strdup(p->member[i].dnn);r->serving_nf_id=ogs_strdup(nf);
    r->sm_context_status_uri=ogs_strdup(callback);r->guami=ogs_sbi_build_guami(&guami_view);
    r->serving_network=ogs_sbi_build_plmn_id_nid(&plmn);
    r->s_nssai=ogs_calloc(1,sizeof(*r->s_nssai));
    if(!r->s_nssai || !r->guami || !r->serving_network)goto fail;
    r->s_nssai->sst=p->member[i].slice.sst;
    r->s_nssai->sd=ogs_s_nssai_sd_to_string(p->member[i].slice.sd);
    r->an_type=OpenAPI_access_type_3GPP_ACCESS;r->rat_type=OpenAPI_rat_type_NR;r->ho_state=OpenAPI_ho_state_PREPARING;
    /* EPS PDN input identifies the existing anchor. PSI comes from its 201,
     * never from the request's PDN index. No fabricated UE N1 request. */
    size=ogs_base64_encoded_size(p->member[i].pdn->len);r->ue_eps_pdn_connection=ogs_malloc(size);
    if(!r->ue_eps_pdn_connection)goto fail;
    ogs_base64_encode_from_buffer(r->ue_eps_pdn_connection,size,p->member[i].pdn->data,p->member[i].pdn->len);
    return r;
fail:OpenAPI_sm_context_create_data_free(r);return NULL;
}
static bool target_location(const char *uri)
{
    const char *ref;
    if(!uri || (strncmp(uri,"http://",7) && strncmp(uri,"https://",8)))return false;
    ref=strstr(uri,"/nsmf-pdusession/v1/sm-contexts/ho-");
    return ref && ref[strlen("/nsmf-pdusession/v1/sm-contexts/ho-")] &&
        !strchr(ref+strlen("/nsmf-pdusession/v1/sm-contexts/ho-"),'/') && !strchr(ref,'?') && !strchr(ref,'#');
}
static bool n2_matches(amf_n26_target_plan_t *p,unsigned index,ogs_pkbuf_t *packet,uint32_t *address,uint32_t *tunnel_id)
{
    ogs_gtp2_tlv_pdn_connection_t pdn;NGAP_PDUSessionResourceSetupRequestTransfer_t n2={0};
    unsigned i,j,k,count=0;uint64_t qfis=0;unsigned ebis=0;
    bool valid=false,tunnel=false,flows=false,ipv4=false,ambr=false;
    if(ogs_gtp2_n26_unpack_pdn(&pdn,p->member[index].pdn)!=OGS_OK)return false;
    for(i=0;i<OGS_BEARER_PER_UE;i++)if(pdn.bearer_contexts[i].presence)count++;
    if(ogs_asn_decode(&asn_DEF_NGAP_PDUSessionResourceSetupRequestTransfer,&n2,sizeof(n2),packet)!=OGS_OK)goto done;
    for(i=0;i<OGS_ASN_LIST_COUNT(n2.protocolIEs);i++) {
        NGAP_PDUSessionResourceSetupRequestTransferIEs_t *ie=OGS_ASN_LIST_GET(n2.protocolIEs,i);
        if(ie->id==NGAP_ProtocolIE_ID_id_PDUSessionType) {
            if(ipv4 || !ie->value.choice.PDUSessionType || *ie->value.choice.PDUSessionType!=NGAP_PDUSessionType_ipv4)goto done;
            ipv4=true;
        }
        if(ie->id==NGAP_ProtocolIE_ID_id_PDUSessionAggregateMaximumBitRate) {
            NGAP_PDUSessionAggregateMaximumBitRate_t *a=ie->value.choice.PDUSessionAggregateMaximumBitRate;
            ogs_gtp2_ambr_t source;uint64_t ul,dl;
            if(ambr || !a || !pdn.aggregate_maximum_bit_rate.presence || !pdn.aggregate_maximum_bit_rate.data || pdn.aggregate_maximum_bit_rate.len!=sizeof(source))goto done;
            memcpy(&source,pdn.aggregate_maximum_bit_rate.data,sizeof(source));
            if(asn_INTEGER2uint64(&a->pDUSessionAggregateMaximumBitRateUL,&ul) || asn_INTEGER2uint64(&a->pDUSessionAggregateMaximumBitRateDL,&dl) ||
                ul!=(uint64_t)be32toh(source.uplink)*1000 || dl!=(uint64_t)be32toh(source.downlink)*1000)goto done;
            ambr=true;
        }
        if(ie->id==NGAP_ProtocolIE_ID_id_UL_NGU_UP_TNLInformation) {
            NGAP_UPTransportLayerInformation_t *info=ie->value.choice.UPTransportLayerInformation;ogs_ip_t ip={0};uint32_t teid=0;
            if(tunnel || !info || info->present!=NGAP_UPTransportLayerInformation_PR_gTPTunnel || !info->choice.gTPTunnel ||
                ogs_asn_BIT_STRING_to_ip(&info->choice.gTPTunnel->transportLayerAddress,&ip)!=OGS_OK || !ip.ipv4 || ip.ipv6 || !ip.addr)goto done;
            ogs_asn_OCTET_STRING_to_uint32(&info->choice.gTPTunnel->gTP_TEID,&teid);
            if(!teid)goto done;
            *address=ip.addr;*tunnel_id=teid;
            tunnel=true;
        }
        if(ie->id!=NGAP_ProtocolIE_ID_id_QosFlowSetupRequestList)continue;
        if(flows || !ie->value.choice.QosFlowSetupRequestList || OGS_ASN_LIST_COUNT(ie->value.choice.QosFlowSetupRequestList)!=count)goto done;
        flows=true;
        for(j=0;j<count;j++) {
            NGAP_QosFlowSetupRequestItem_t *f=OGS_ASN_LIST_GET(ie->value.choice.QosFlowSetupRequestList,j);
            NGAP_QosFlowLevelQosParameters_t *q;NGAP_AllocationAndRetentionPriority_t *arp;ogs_gtp2_bearer_qos_t source;
            ogs_tlv_octet_t qos;uint64_t ul,dl;
            if(!f || !f->e_RAB_ID || *f->e_RAB_ID<5 || *f->e_RAB_ID>15 || f->qosFlowIdentifier<1 || f->qosFlowIdentifier>63 ||
                (qfis&(UINT64_C(1)<<f->qosFlowIdentifier)) || (ebis&(1u<<*f->e_RAB_ID)))goto done;
            for(k=0;k<OGS_BEARER_PER_UE;k++)if(pdn.bearer_contexts[k].presence && pdn.bearer_contexts[k].eps_bearer_id.u8==*f->e_RAB_ID)break;
            if(k==OGS_BEARER_PER_UE)goto done;
            qos=pdn.bearer_contexts[k].bearer_level_qos;
            if(ogs_gtp2_parse_bearer_qos(&source,&qos)!=GTP2_BEARER_QOS_LEN)goto done;
            q=f->qosFlowLevelQosParameters;arp=q ? q->allocationAndRetentionPriority : NULL;
            if(!q || !arp || !q->qosCharacteristics || q->qosCharacteristics->present!=NGAP_QosCharacteristics_PR_nonDynamic5QI ||
                !q->qosCharacteristics->choice.nonDynamic5QI || q->qosCharacteristics->choice.nonDynamic5QI->fiveQI!=source.qci ||
                arp->priorityLevelARP!=source.priority_level ||
                arp->pre_emptionCapability!=(source.pre_emption_capability==OGS_EPC_PRE_EMPTION_ENABLED ? NGAP_Pre_emptionCapability_may_trigger_pre_emption : NGAP_Pre_emptionCapability_shall_not_trigger_pre_emption) ||
                arp->pre_emptionVulnerability!=(source.pre_emption_vulnerability==OGS_EPC_PRE_EMPTION_ENABLED ? NGAP_Pre_emptionVulnerability_pre_emptable : NGAP_Pre_emptionVulnerability_not_pre_emptable))goto done;
            if(source.ul_gbr || source.dl_gbr) {
                NGAP_GBR_QosInformation_t *g=q->gBR_QosInformation;
                ogs_gtp2_bearer_qos_t target=source;
                if(!g || asn_INTEGER2uint64(&g->guaranteedFlowBitRateUL,&ul) || asn_INTEGER2uint64(&g->guaranteedFlowBitRateDL,&dl))goto done;
                target.ul_gbr=ul;target.dl_gbr=dl;
                if(asn_INTEGER2uint64(&g->maximumFlowBitRateUL,&ul) || asn_INTEGER2uint64(&g->maximumFlowBitRateDL,&dl))goto done;
                target.ul_mbr=ul;target.dl_mbr=dl;
                if(!ogs_gtp2_n26_qos_same_wire(&target,&source))goto done;
            } else if(q->gBR_QosInformation)goto done;
            qfis|=UINT64_C(1)<<f->qosFlowIdentifier;ebis|=1u<<*f->e_RAB_ID;
        }
    }
    valid=tunnel && flows && ipv4 && ambr;
done:ogs_asn_free(&asn_DEF_NGAP_PDUSessionResourceSetupRequestTransfer,&n2);return valid;
}
bool amf_n26_target_created(amf_n26_target_plan_t *p,unsigned i,ogs_sbi_message_t *m)
{
    OpenAPI_sm_context_created_data_t *r;ogs_pkbuf_t *n2;unsigned j;uint32_t address=0,teid=0;
    if(!p || i>=p->count || !m)return false;
    if(m->res_status==201 && target_location(m->http.location)) {
        if(!p->member[i].reference)p->member[i].reference=ogs_strdup(m->http.location);
        else if(strcmp(p->member[i].reference,m->http.location)) {
            if(!p->member[i].conflict)p->member[i].conflict=ogs_strdup(m->http.location);
            p->phase=AMF_N26_TARGET_UNKNOWN;return false;
        }
    }
    if(p->phase==AMF_N26_TARGET_UNKNOWN)return false;
    r=m->SmContextCreatedData;
    if(m->res_status!=201 || !p->member[i].reference || !r || !r->is_pdu_session_id || r->pdu_session_id<1 || r->pdu_session_id>15 ||
        r->ho_state!=OpenAPI_ho_state_PREPARING || r->n2_sm_info_type!=OpenAPI_n2_sm_info_type_PDU_RES_SETUP_REQ || !r->n2_sm_info ||
        !r->n2_sm_info->content_id || !r->s_nssai || r->s_nssai->sst!=p->member[i].slice.sst ||
        ogs_s_nssai_sd_from_string(r->s_nssai->sd).v!=p->member[i].slice.sd.v)goto unknown;
    n2=ogs_sbi_find_part_by_content_id(m,r->n2_sm_info->content_id);if(!n2 || !n2_matches(p,i,n2,&address,&teid))goto unknown;
    for(j=0;j<p->count;j++)if(j!=i && p->member[j].n2 && p->member[j].uplink_addr==address &&
        p->member[j].uplink_teid==teid)goto unknown;
    for(j=0;j<p->count;j++)if(j!=i && p->member[j].psi==r->pdu_session_id)goto unknown;
    if(p->member[i].n2) {
        if(p->member[i].psi!=r->pdu_session_id || p->member[i].n2->len!=n2->len || memcmp(p->member[i].n2->data,n2->data,n2->len))goto unknown;
        return true;
    }
    p->member[i].n2=ogs_pkbuf_copy(n2);if(!p->member[i].n2)goto unknown;
    p->member[i].psi=r->pdu_session_id;p->member[i].uplink_addr=address;p->member[i].uplink_teid=teid;
    if(++p->ready==p->count)p->phase=AMF_N26_TARGET_READY;
    return true;
unknown:p->phase=AMF_N26_TARGET_UNKNOWN;return false;
}
amf_n26_target_phase_t amf_n26_target_phase(const amf_n26_target_plan_t *p){return p ? p->phase : AMF_N26_TARGET_UNKNOWN;}
const char *amf_n26_target_ref(const amf_n26_target_plan_t *p,unsigned i){return p && i<p->count ? p->member[i].reference : NULL;}
const char *amf_n26_target_conflicting_ref(const amf_n26_target_plan_t *p,unsigned i){return p && i<p->count ? p->member[i].conflict : NULL;}
uint8_t amf_n26_target_psi(const amf_n26_target_plan_t *p,unsigned i){return p && i<p->count ? p->member[i].psi : 0;}
ogs_pkbuf_t *amf_n26_target_n2_copy(const amf_n26_target_plan_t *p,unsigned i)
{return p && i<p->count && p->phase==AMF_N26_TARGET_READY && p->member[i].n2 ? ogs_pkbuf_copy(p->member[i].n2) : NULL;}
unsigned amf_n26_target_count(const amf_n26_target_plan_t *p){return p ? p->count : 0;}
const char *amf_n26_target_dnn(const amf_n26_target_plan_t *p,unsigned i)
{return p && i<p->count ? p->member[i].dnn : NULL;}
const ogs_s_nssai_t *amf_n26_target_slice(const amf_n26_target_plan_t *p,unsigned i)
{return p && i<p->count ? &p->member[i].slice : NULL;}
bool amf_n26_target_input_matches(const amf_n26_target_plan_t *p,const amf_n26_handover_request_t *r)
{
    unsigned i;
    if(!p || !r || r->pdn_count!=p->count || strncmp(p->supi,"imsi-",5) ||
        strcmp(p->supi+5,r->imsi) || memcmp(&p->plmn,&r->target_plmn,sizeof(p->plmn)) ||
        memcmp(&r->home_plmn,&p->home_plmn,sizeof(r->home_plmn)))return false;
    for(i=0;i<p->count;i++)
        if(!r->pdn[i] || r->pdn[i]->len!=p->member[i].pdn->len ||
            memcmp(r->pdn[i]->data,p->member[i].pdn->data,r->pdn[i]->len))return false;
    return true;
}
