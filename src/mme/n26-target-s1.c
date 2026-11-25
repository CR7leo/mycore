/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26-target.h"

static S1AP_HandoverRequestIEs_t *target_s1_ie(S1AP_HandoverRequest_t *request,long id,int kind)
{
    S1AP_HandoverRequestIEs_t *ie=CALLOC(1,sizeof(*ie));
    ie->id=id;ie->criticality=id==S1AP_ProtocolIE_ID_id_Cause ? S1AP_Criticality_ignore : S1AP_Criticality_reject;
    ie->value.present=kind;ASN_SEQUENCE_ADD(request->protocolIEs,ie);return ie;
}
ogs_pkbuf_t *mme_n26_target_s1_request(const mme_n26_target_request_t *r,uint32_t mme_id,
    const mme_n26_target_s1_bearer_t *bearers,unsigned count)
{
    ogs_gtp2_tlv_pdn_connection_t *pdn;unsigned i,j,k,used=0,required=0,total=0;
    int by_ebi[16];ogs_pkbuf_t *packet=NULL;
    S1AP_S1AP_PDU_t pdu={0};S1AP_InitiatingMessage_t *out;S1AP_HandoverRequest_t *request;
    S1AP_HandoverRequestIEs_t *ie;struct S1AP_E_RABToBeSetupListHOReq *list;
    if(!r || !mme_id || !bearers || !count || count!=r->bearer_count || count>11 || !r->pdn_count ||
        r->pdn_count>OGS_MAX_NUM_OF_SESS || !r->transparent || !r->transparent->len ||
        !r->ambr_ul || !r->ambr_dl || r->ambr_ul>OGS_MAX_BITRATE_S1AP || r->ambr_dl>OGS_MAX_BITRATE_S1AP ||
        !r->security.nh_present || r->security.ncc>7 || r->security.ue_capability_len<2 || r->source_cause_group>4)return NULL;
    memset(by_ebi,-1,sizeof(by_ebi));
    for(i=0;i<count;i++) {
        const ogs_gtp2_f_teid_t *f=&bearers[i].uplink;unsigned ebi=bearers[i].ebi;
        if(ebi<5 || ebi>15 || (used&(1u<<ebi)) || !f->ipv4 || f->ipv6 || !f->addr || !f->teid ||
            f->interface_type!=OGS_GTP2_F_TEID_S1_U_SGW_GTP_U)return NULL;
        for(k=0;k<i;k++)if(bearers[k].uplink.addr==f->addr && bearers[k].uplink.teid==f->teid)return NULL;
        by_ebi[ebi]=i;used|=1u<<ebi;
    }
    pdn=ogs_calloc(r->pdn_count,sizeof(*pdn));if(!pdn)return NULL;
    for(i=0;i<r->pdn_count;i++) {
        if(!r->pdn[i] || ogs_gtp2_n26_unpack_pdn(&pdn[i],r->pdn[i])!=OGS_OK)goto done;
        for(j=0;j<OGS_BEARER_PER_UE;j++)if(pdn[i].bearer_contexts[j].presence) {
            ogs_gtp2_tlv_bearer_context_t *b=&pdn[i].bearer_contexts[j];ogs_gtp2_bearer_qos_t q;
            ogs_tlv_octet_t qos=b->bearer_level_qos;unsigned ebi=b->eps_bearer_id.u8;
            if(!b->eps_bearer_id.presence || ebi<5 || ebi>15 || (required&(1u<<ebi)) || by_ebi[ebi]<0 ||
                !qos.presence || !qos.data || ogs_gtp2_parse_bearer_qos(&q,&qos)!=GTP2_BEARER_QOS_LEN ||
                !q.qci || !q.priority_level || q.priority_level>15 || q.ul_mbr<q.ul_gbr || q.dl_mbr<q.dl_gbr ||
                q.ul_mbr>OGS_MAX_BITRATE_S1AP || q.dl_mbr>OGS_MAX_BITRATE_S1AP ||
                (q.qci<=4 && (!q.ul_gbr || !q.dl_gbr)))goto done;
            required|=1u<<ebi;total++;
        }
    }
    if(used!=required || total!=count)goto done;
    pdu.present=S1AP_S1AP_PDU_PR_initiatingMessage;pdu.choice.initiatingMessage=out=CALLOC(1,sizeof(*out));
    out->procedureCode=S1AP_ProcedureCode_id_HandoverResourceAllocation;out->criticality=S1AP_Criticality_reject;
    out->value.present=S1AP_InitiatingMessage__value_PR_HandoverRequest;
    out->value.choice.HandoverRequest=request=CALLOC(1,sizeof(*request));
    request->protocolIEs=ogs_asn_calloc_protocol_ies(&asn_DEF_S1AP_HandoverRequest);
    ie=target_s1_ie(request,S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID,S1AP_HandoverRequestIEs__value_PR_MME_UE_S1AP_ID);
    ie->value.choice.MME_UE_S1AP_ID=CALLOC(1,sizeof(*ie->value.choice.MME_UE_S1AP_ID));*ie->value.choice.MME_UE_S1AP_ID=mme_id;
    ie=target_s1_ie(request,S1AP_ProtocolIE_ID_id_HandoverType,S1AP_HandoverRequestIEs__value_PR_HandoverType);
    ie->value.choice.HandoverType=CALLOC(1,sizeof(*ie->value.choice.HandoverType));*ie->value.choice.HandoverType=S1AP_HandoverType_fivegs_to_eps;
    ie=target_s1_ie(request,S1AP_ProtocolIE_ID_id_Cause,S1AP_HandoverRequestIEs__value_PR_Cause);
    ie->value.choice.Cause=CALLOC(1,sizeof(*ie->value.choice.Cause));ie->value.choice.Cause->present=r->source_cause_group+1;
    ie->value.choice.Cause->choice.radioNetwork=r->source_cause_value;
    ie=target_s1_ie(request,S1AP_ProtocolIE_ID_id_uEaggregateMaximumBitrate,S1AP_HandoverRequestIEs__value_PR_UEAggregateMaximumBitrate);
    ie->value.choice.UEAggregateMaximumBitrate=CALLOC(1,sizeof(*ie->value.choice.UEAggregateMaximumBitrate));
    asn_uint642INTEGER(&ie->value.choice.UEAggregateMaximumBitrate->uEaggregateMaximumBitRateUL,r->ambr_ul);
    asn_uint642INTEGER(&ie->value.choice.UEAggregateMaximumBitrate->uEaggregateMaximumBitRateDL,r->ambr_dl);
    ie=target_s1_ie(request,S1AP_ProtocolIE_ID_id_E_RABToBeSetupListHOReq,S1AP_HandoverRequestIEs__value_PR_E_RABToBeSetupListHOReq);
    ie->value.choice.E_RABToBeSetupListHOReq=ogs_asn_calloc_constructed(&asn_DEF_S1AP_E_RABToBeSetupListHOReq);
    list=ie->value.choice.E_RABToBeSetupListHOReq;
    for(i=0;i<r->pdn_count;i++)for(j=0;j<OGS_BEARER_PER_UE;j++)if(pdn[i].bearer_contexts[j].presence) {
        ogs_gtp2_tlv_bearer_context_t *b=&pdn[i].bearer_contexts[j];ogs_gtp2_bearer_qos_t qos;
        ogs_tlv_octet_t q=b->bearer_level_qos;ogs_ip_t ip={0};
        const ogs_gtp2_f_teid_t *f=&bearers[by_ebi[b->eps_bearer_id.u8]].uplink;
        S1AP_E_RABToBeSetupItemHOReqIEs_t *item=CALLOC(1,sizeof(*item));S1AP_E_RABToBeSetupItemHOReq_t *erab;
        ogs_gtp2_parse_bearer_qos(&qos,&q);
        item->id=S1AP_ProtocolIE_ID_id_E_RABToBeSetupItemHOReq;item->criticality=S1AP_Criticality_reject;
        item->value.present=S1AP_E_RABToBeSetupItemHOReqIEs__value_PR_E_RABToBeSetupItemHOReq;
        item->value.choice.E_RABToBeSetupItemHOReq=erab=CALLOC(1,sizeof(*erab));ASN_SEQUENCE_ADD(list,item);
        erab->e_RAB_ID=b->eps_bearer_id.u8;erab->e_RABlevelQosParameters=CALLOC(1,sizeof(*erab->e_RABlevelQosParameters));
        erab->e_RABlevelQosParameters->qCI=qos.qci;
        erab->e_RABlevelQosParameters->allocationRetentionPriority=CALLOC(1,sizeof(*erab->e_RABlevelQosParameters->allocationRetentionPriority));
        erab->e_RABlevelQosParameters->allocationRetentionPriority->priorityLevel=qos.priority_level;
        erab->e_RABlevelQosParameters->allocationRetentionPriority->pre_emptionCapability=!qos.pre_emption_capability;
        erab->e_RABlevelQosParameters->allocationRetentionPriority->pre_emptionVulnerability=!qos.pre_emption_vulnerability;
        if(qos.qci<=4) {
            S1AP_GBR_QosInformation_t *g=CALLOC(1,sizeof(*g));erab->e_RABlevelQosParameters->gbrQosInformation=g;
            asn_uint642INTEGER(&g->e_RAB_MaximumBitrateUL,qos.ul_mbr);asn_uint642INTEGER(&g->e_RAB_MaximumBitrateDL,qos.dl_mbr);
            asn_uint642INTEGER(&g->e_RAB_GuaranteedBitrateUL,qos.ul_gbr);asn_uint642INTEGER(&g->e_RAB_GuaranteedBitrateDL,qos.dl_gbr);
        }
        ip.ipv4=1;ip.len=4;ip.addr=f->addr;ogs_asn_ip_to_BIT_STRING(&ip,&erab->transportLayerAddress);
        ogs_asn_uint32_to_OCTET_STRING(be32toh(f->teid),&erab->gTP_TEID);
    }
    ie=target_s1_ie(request,S1AP_ProtocolIE_ID_id_Source_ToTarget_TransparentContainer,S1AP_HandoverRequestIEs__value_PR_Source_ToTarget_TransparentContainer);
    ie->value.choice.Source_ToTarget_TransparentContainer=CALLOC(1,sizeof(*ie->value.choice.Source_ToTarget_TransparentContainer));
    ogs_asn_buffer_to_OCTET_STRING(r->transparent->data,r->transparent->len,ie->value.choice.Source_ToTarget_TransparentContainer);
    ie=target_s1_ie(request,S1AP_ProtocolIE_ID_id_UESecurityCapabilities,S1AP_HandoverRequestIEs__value_PR_UESecurityCapabilities);
    ie->value.choice.UESecurityCapabilities=CALLOC(1,sizeof(*ie->value.choice.UESecurityCapabilities));
    {
        uint8_t ea[2]={r->security.ue_capability[0]<<1,0},ia[2]={r->security.ue_capability[1]<<1,0};
        BIT_STRING_t *bits=&ie->value.choice.UESecurityCapabilities->encryptionAlgorithms;
        bits->buf=CALLOC(2,1);bits->size=2;memcpy(bits->buf,ea,2);
        bits=&ie->value.choice.UESecurityCapabilities->integrityProtectionAlgorithms;
        bits->buf=CALLOC(2,1);bits->size=2;memcpy(bits->buf,ia,2);
    }
    ie=target_s1_ie(request,S1AP_ProtocolIE_ID_id_SecurityContext,S1AP_HandoverRequestIEs__value_PR_SecurityContext);
    ie->value.choice.SecurityContext=CALLOC(1,sizeof(*ie->value.choice.SecurityContext));
    ie->value.choice.SecurityContext->nextHopChainingCount=r->security.ncc;
    ie->value.choice.SecurityContext->nextHopParameter.buf=CALLOC(32,1);
    ie->value.choice.SecurityContext->nextHopParameter.size=32;
    memcpy(ie->value.choice.SecurityContext->nextHopParameter.buf,r->security.nh,32);
    packet=ogs_s1ap_encode(&pdu);
done:
    ogs_free(pdn);return packet;
}
