/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26-target.h"

static bool target_fteid(const ogs_tlv_octet_t *ie,uint8_t kind,ogs_gtp2_f_teid_t *f)
{
    if(!ie->presence || !ie->data || ie->len!=9)return false;
    memset(f,0,sizeof(*f));memcpy(f,ie->data,9);
    return f->ipv4 && !f->ipv6 && f->addr && f->teid && f->interface_type==kind;
}
void mme_n26_target_free(mme_n26_target_request_t *r)
{
    unsigned i;if(!r)return;
    for(i=0;i<OGS_MAX_NUM_OF_SESS;i++)if(r->pdn[i])ogs_pkbuf_free(r->pdn[i]);
    if(r->transparent)ogs_pkbuf_free(r->transparent);
    ogs_free(r);
}
mme_n26_target_request_t *mme_n26_target_parse(
    const ogs_gtp2_forward_relocation_request_t *request,uint8_t *cause)
{
    mme_n26_target_request_t *r;const uint8_t *target,*radio;ogs_nas_plmn_id_t plmn;
    unsigned i,j,k,used_ebi=0,up_count=0;bool ended=false;char imsi[17];
    ogs_gtp2_f_teid_t anchors[OGS_MAX_NUM_OF_SESS],ingress[OGS_BEARER_PER_UE];
    uint8_t zero[32]={0};
    if(!cause)return NULL;
    *cause=OGS_GTP2_CAUSE_MANDATORY_IE_INCORRECT;
    if(!request || !request->imsi.presence || !request->imsi.data || request->imsi.len<3 || request->imsi.len>8 ||
        !request->target_identification.presence || request->target_identification.len!=9 ||
        !(target=request->target_identification.data) || target[0]!=1 || (target[4]&0xf0) ||
        !request->selected_plmn_id.presence || request->selected_plmn_id.len!=3 || !request->selected_plmn_id.data ||
        memcmp(target+1,request->selected_plmn_id.data,3) ||
        !request->s1_ap_cause.presence || !request->s1_ap_cause.data || request->s1_ap_cause.len!=2 ||
        ((uint8_t *)request->s1_ap_cause.data)[0]>4 ||
        !request->e_utran_transparent_container.presence || request->e_utran_transparent_container.len<2 ||
        request->e_utran_transparent_container.len>OGS_MAX_SDU_LEN ||
        !(radio=request->e_utran_transparent_container.data) || radio[0]!=3)return NULL;
    r=ogs_calloc(1,sizeof(*r));if(!r)return NULL;
    ogs_buffer_to_bcd(request->imsi.data,request->imsi.len,imsi);
    if(strlen(imsi)>OGS_MAX_IMSI_BCD_LEN)goto fail;
    ogs_cpystrn(r->imsi,imsi,sizeof(r->imsi));
    if(ogs_n26_home_plmn(r->imsi,&r->home_plmn)!=OGS_OK){*cause=OGS_GTP2_CAUSE_SERVICE_NOT_SUPPORTED;goto fail;}
    memcpy(&plmn,target+1,3);ogs_nas_to_plmn_id(&r->target_plmn,&plmn);
    r->target_enb_id=((uint32_t)target[4]<<16)|((uint32_t)target[5]<<8)|target[6];
    r->target_tac=((uint16_t)target[7]<<8)|target[8];
    r->source_cause_group=((uint8_t *)request->s1_ap_cause.data)[0];
    r->source_cause_value=((uint8_t *)request->s1_ap_cause.data)[1];
    r->home_routed=memcmp(&r->home_plmn,&r->target_plmn,OGS_PLMN_ID_LEN)!=0;
    if(!target_fteid(&request->sender_s_f_teid_for_control_plane,OGS_GTP2_F_TEID_N26_AMF_GTP_C,&r->source_amf) ||
        ogs_gtp2_parse_n26_mm_context(&r->security,&request->mme_sgsn_amf_ue_mm_context)!=OGS_OK ||
        r->security.eps_context_type!=2 || !r->security.nh_present ||
        r->security.integrity_algorithm<1 || r->security.integrity_algorithm>3 || r->security.cipher_algorithm>3 ||
        r->security.ue_capability_len<2 || r->security.nr_capability_len<2 ||
        !memcmp(r->security.kasme,zero,32) || !memcmp(r->security.nh,zero,32))goto fail;
    for(i=0;i<OGS_MAX_NUM_OF_SESS;i++) {
        const ogs_gtp2_tlv_pdn_connection_t *p=&request->mme_sgsn_amf_ue_eps_pdn_connections[i];
        ogs_gtp2_tlv_pdn_connection_t canonical;char apn[OGS_MAX_APN_LEN+1];
        ogs_gtp2_ambr_t ambr;int default_index=-1;unsigned members=0;bool bearer_ended=false;
        if(!p->presence){ended=true;continue;}
        if(ended || !p->apn.presence || !p->apn.data || !p->apn.len || p->apn.len>OGS_MAX_APN_LEN ||
            ogs_fqdn_parse(apn,p->apn.data,p->apn.len)<=0 ||
            !p->ipv4_address.presence || !p->ipv4_address.data || p->ipv4_address.len!=4 || p->ipv6_address.presence ||
            !p->linked_eps_bearer_id.presence || p->linked_eps_bearer_id.u8<5 || p->linked_eps_bearer_id.u8>15 ||
            !p->aggregate_maximum_bit_rate.presence || !p->aggregate_maximum_bit_rate.data ||
            p->aggregate_maximum_bit_rate.len!=sizeof(ambr) ||
            !target_fteid(&p->pgw_s5_s8_ip_address_for_control_plane_or_pmip,OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C,&anchors[i]))goto fail;
        for(k=0;k<i;k++)if(anchors[k].addr==anchors[i].addr && anchors[k].teid==anchors[i].teid)goto fail;
        memcpy(&ambr,p->aggregate_maximum_bit_rate.data,sizeof(ambr));
        r->ambr_ul+=(uint64_t)be32toh(ambr.uplink)*1000;r->ambr_dl+=(uint64_t)be32toh(ambr.downlink)*1000;
        if(!ambr.uplink || !ambr.downlink || r->ambr_ul>OGS_MAX_BITRATE_S1AP || r->ambr_dl>OGS_MAX_BITRATE_S1AP)goto fail;
        for(j=0;j<OGS_BEARER_PER_UE;j++) {
            const ogs_gtp2_tlv_bearer_context_t *b=&p->bearer_contexts[j];ogs_gtp2_bearer_qos_t qos;
            ogs_tlv_octet_t q=b->bearer_level_qos;
            if(!b->presence){bearer_ended=true;continue;}
            if(bearer_ended || ++members>OGS_MAX_NUM_OF_BEARER || !b->eps_bearer_id.presence ||
                b->eps_bearer_id.u8<5 || b->eps_bearer_id.u8>15 || (used_ebi&(1u<<b->eps_bearer_id.u8)) ||
                up_count>=OGS_BEARER_PER_UE ||
                !target_fteid(&b->s5_s8_u_pgw_f_teid,OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U,&ingress[up_count]) ||
                !q.presence || !q.data || ogs_gtp2_parse_bearer_qos(&qos,&q)!=GTP2_BEARER_QOS_LEN ||
                !qos.qci || !qos.priority_level || qos.priority_level>15 || qos.ul_mbr<qos.ul_gbr || qos.dl_mbr<qos.dl_gbr ||
                qos.ul_mbr>OGS_MAX_BITRATE_S1AP || qos.dl_mbr>OGS_MAX_BITRATE_S1AP ||
                (qos.qci<=4 && (!qos.ul_gbr || !qos.dl_gbr)))goto fail;
            for(k=0;k<up_count;k++)if(ingress[k].addr==ingress[up_count].addr && ingress[k].teid==ingress[up_count].teid)goto fail;
            up_count++;used_ebi|=1u<<b->eps_bearer_id.u8;
            if(b->eps_bearer_id.u8==p->linked_eps_bearer_id.u8){if(qos.qci<=4)goto fail;default_index=j;}
            else {
                ogs_gtp2_tft_t tft;ogs_tlv_octet_t t=b->tft;
                if(!t.presence || !t.data || !t.len || ogs_gtp2_parse_tft(&tft,&t)!=t.len ||
                    tft.code!=OGS_GTP2_TFT_CODE_CREATE_NEW_TFT || !tft.num_of_packet_filter)goto fail;
            }
        }
        if(!members || default_index<0)goto fail;
        canonical=*p;
        if(default_index){canonical.bearer_contexts[default_index]=p->bearer_contexts[0];canonical.bearer_contexts[0]=p->bearer_contexts[default_index];}
        r->pdn[i]=ogs_gtp2_n26_pack_pdn(&canonical);if(!r->pdn[i])goto fail;
        r->pdn_count++;r->bearer_count+=members;
    }
    if(!r->pdn_count)goto fail;
    r->transparent=ogs_pkbuf_alloc(NULL,request->e_utran_transparent_container.len-1);if(!r->transparent)goto fail;
    ogs_pkbuf_put_data(r->transparent,radio+1,request->e_utran_transparent_container.len-1);
    *cause=OGS_GTP2_CAUSE_REQUEST_ACCEPTED;return r;
fail:
    mme_n26_target_free(r);return NULL;
}

/* No target resource work is started until subscription, mapped UE ownership,
 * S11 preparation and commit/cancel coordination are implemented together. */
void mme_n26_target_receive(ogs_gtp_xact_t *xact,const ogs_gtp2_forward_relocation_request_t *request)
{
    ogs_gtp2_f_teid_t source;mme_n26_target_request_t *r;uint8_t status;
    ogs_gtp2_message_t *reply;ogs_gtp2_cause_t cause={0};ogs_pkbuf_t *packet;
    if(!xact || !request || !target_fteid(&request->sender_s_f_teid_for_control_plane,OGS_GTP2_F_TEID_N26_AMF_GTP_C,&source))return;
    r=mme_n26_target_parse(request,&status);
    if(r) {
        ogs_info("N26 reverse target input validated: PDNs[%u] bearers[%u] HR[%d]; target allocation not started",r->pdn_count,r->bearer_count,r->home_routed);
        status=OGS_GTP2_CAUSE_SERVICE_NOT_SUPPORTED;
        if(mme_self()->n26_connected_target && mme_n26_target_begin(xact,r,&status))return;
        mme_n26_target_free(r);
    }
    reply=ogs_calloc(1,sizeof(*reply));ogs_assert(reply);
    reply->h.type=OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE;reply->h.teid=be32toh(source.teid);cause.value=status;
    reply->forward_relocation_response.cause.presence=1;reply->forward_relocation_response.cause.data=&cause;
    reply->forward_relocation_response.cause.len=sizeof(cause);packet=ogs_gtp2_build_msg(reply);
    if(packet && ogs_gtp_xact_update_tx(xact,&reply->h,packet)==OGS_OK)ogs_gtp_xact_commit(xact);
    ogs_free(reply);
}
