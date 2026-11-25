/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26.h"
#include "n26-target-ingress.h"

static bool handover_fteid(const ogs_tlv_octet_t *tlv,
        uint8_t interface_type, ogs_gtp2_f_teid_t *result)
{
    ogs_gtp2_f_teid_t value = {0};
    if (!tlv->presence || !tlv->data || tlv->len != OGS_GTP2_F_TEID_IPV4_LEN) return false;
    memcpy(&value,tlv->data,tlv->len);
    if (!value.ipv4 || value.ipv6 || !value.addr || !value.teid ||
        value.interface_type != interface_type) return false;
    *result = value; return true;
}

void amf_n26_handover_request_free(amf_n26_handover_request_t *request)
{
    unsigned int i;
    if (!request) return;
    for (i=0;i<OGS_MAX_NUM_OF_SESS;i++)
        if (request->pdn[i]) ogs_pkbuf_free(request->pdn[i]);
    if (request->transparent) ogs_pkbuf_free(request->transparent);
    ogs_free(request);
}

amf_n26_handover_request_t *amf_n26_parse_forward_relocation_request(
        const ogs_gtp2_forward_relocation_request_t *request, uint8_t *cause)
{
    amf_n26_handover_request_t *owned;
    ogs_gtp2_f_teid_t pgwc[OGS_MAX_NUM_OF_SESS];
    const uint8_t *target, *container;
    ogs_nas_plmn_id_t target_plmn;
    unsigned int i, j, k, used_ebi=0;
    bool ended=false;
    if (!cause) return NULL;
    *cause=OGS_GTP2_CAUSE_MANDATORY_IE_INCORRECT;
    if (!request || !request->imsi.presence || !request->imsi.data ||
        request->imsi.len < 3 || request->imsi.len > 8 ||
        !request->target_identification.presence || request->target_identification.len != 12 ||
        !(target=request->target_identification.data) || target[0] != 5 ||
        target[4] < 22 || target[4] > 32 ||
        !request->e_utran_transparent_container.presence ||
        request->e_utran_transparent_container.len < 2 ||
        request->e_utran_transparent_container.len > OGS_MAX_SDU_LEN ||
        !(container=request->e_utran_transparent_container.data) || container[0] != 3)
        return NULL;
    owned=ogs_calloc(1,sizeof(*owned));
    ogs_buffer_to_bcd(request->imsi.data,request->imsi.len,owned->imsi);
    if (ogs_n26_home_plmn(owned->imsi,&owned->home_plmn)!=OGS_OK) {
        *cause=OGS_GTP2_CAUSE_SERVICE_NOT_SUPPORTED; goto fail;
    }
    if (!handover_fteid(&request->sender_s_f_teid_for_control_plane,
            OGS_GTP2_F_TEID_S10_MME_GTP_C,&owned->source_mme) ||
        !handover_fteid(&request->sgw_s11_s4_ip_address_and_teid_for_control_plane,
            OGS_GTP2_F_TEID_S11_S4_SGW_GTP_C,&owned->source_sgw) ||
        ogs_gtp2_parse_n26_mm_context(&owned->security,&request->mme_sgsn_amf_ue_mm_context)!=OGS_OK ||
        !owned->security.nh_present || owned->security.ue_capability_len < 2 ||
        !owned->security.integrity_algorithm ||
        (owned->security.eps_context_type != 1 && owned->security.eps_context_type != 2)) goto fail;
    memcpy(&target_plmn,target+1,3); ogs_nas_to_plmn_id(&owned->target_plmn,&target_plmn);
    owned->target_gnb_bits=target[4];
    owned->target_gnb_id=((uint32_t)target[5]<<24)|((uint32_t)target[6]<<16)|((uint32_t)target[7]<<8)|target[8];
    if (owned->target_gnb_bits < 32 && owned->target_gnb_id >= (1u<<owned->target_gnb_bits)) goto fail;
    owned->target_tac=((uint32_t)target[9]<<16)|((uint32_t)target[10]<<8)|target[11];
    for (i=0;i<OGS_MAX_NUM_OF_SESS;i++) {
        const ogs_gtp2_tlv_pdn_connection_t *pdn=&request->mme_sgsn_amf_ue_eps_pdn_connections[i];
        ogs_gtp2_tlv_pdn_connection_t canonical;
        char apn[OGS_MAX_APN_LEN+1];
        int default_index=-1;
        unsigned int members=0;
        bool bearer_ended=false;
        if (!pdn->presence) { ended=true; continue; }
        if (ended || !pdn->apn.presence || !pdn->apn.data || !pdn->apn.len || pdn->apn.len > OGS_MAX_APN_LEN ||
            ogs_fqdn_parse(apn,pdn->apn.data,pdn->apn.len)<=0 ||
            !pdn->ipv4_address.presence || !pdn->ipv4_address.data || pdn->ipv4_address.len!=4 ||
            pdn->ipv6_address.presence || !pdn->linked_eps_bearer_id.presence ||
            pdn->linked_eps_bearer_id.u8<5 || pdn->linked_eps_bearer_id.u8>15 ||
            !pdn->aggregate_maximum_bit_rate.presence || pdn->aggregate_maximum_bit_rate.len!=sizeof(ogs_gtp2_ambr_t) ||
            !handover_fteid(&pdn->pgw_s5_s8_ip_address_for_control_plane_or_pmip,
                OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C,&pgwc[i])) goto fail;
        for (k=0;k<i;k++)
            if (pgwc[k].teid==pgwc[i].teid && pgwc[k].addr==pgwc[i].addr) goto fail;
        for (j=0;j<OGS_BEARER_PER_UE;j++) {
            const ogs_gtp2_tlv_bearer_context_t *bearer=&pdn->bearer_contexts[j];
            ogs_gtp2_bearer_qos_t qos;
            ogs_gtp2_f_teid_t up;
            ogs_tlv_octet_t qos_tlv=bearer->bearer_level_qos;
            if (!bearer->presence) { bearer_ended=true; continue; }
            if (bearer_ended || ++members>OGS_MAX_NUM_OF_BEARER || !bearer->eps_bearer_id.presence ||
                bearer->eps_bearer_id.u8<5 || bearer->eps_bearer_id.u8>15 ||
                (used_ebi&(1u<<bearer->eps_bearer_id.u8)) ||
                !handover_fteid(&bearer->s5_s8_u_pgw_f_teid,OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U,&up) ||
                !qos_tlv.presence || !qos_tlv.data ||
                ogs_gtp2_parse_bearer_qos(&qos,&qos_tlv)!=GTP2_BEARER_QOS_LEN ||
                !qos.qci || !qos.priority_level || qos.priority_level>15 ||
                qos.ul_mbr<qos.ul_gbr || qos.dl_mbr<qos.dl_gbr ||
                (qos.qci<=4 && (!qos.ul_gbr || !qos.dl_gbr))) goto fail;
            used_ebi|=1u<<bearer->eps_bearer_id.u8;
            if (bearer->eps_bearer_id.u8==pdn->linked_eps_bearer_id.u8) default_index=j;
            else {
                ogs_gtp2_tft_t tft;
                ogs_tlv_octet_t tft_tlv=bearer->tft;
                if (!tft_tlv.presence || !tft_tlv.data || !tft_tlv.len ||
                    ogs_gtp2_parse_tft(&tft,&tft_tlv)!=tft_tlv.len ||
                    tft.code!=OGS_GTP2_TFT_CODE_CREATE_NEW_TFT || !tft.num_of_packet_filter) goto fail;
            }
        }
        if (!members || default_index<0) goto fail;
        canonical=*pdn;
        if (default_index) {
            canonical.bearer_contexts[default_index]=pdn->bearer_contexts[0];
            canonical.bearer_contexts[0]=pdn->bearer_contexts[default_index];
        }
        owned->pdn[i]=ogs_gtp2_n26_pack_pdn(&canonical);
        if (!owned->pdn[i]) goto fail;
        owned->pdn_count++; owned->bearer_count+=members;
    }
    if (!owned->pdn_count) goto fail;
    owned->transparent=ogs_pkbuf_alloc(NULL,request->e_utran_transparent_container.len-1);
    if (!owned->transparent) goto fail;
    ogs_pkbuf_put_data(owned->transparent,container+1,request->e_utran_transparent_container.len-1);
    *cause=OGS_GTP2_CAUSE_REQUEST_ACCEPTED;
    return owned;
fail:
    amf_n26_handover_request_free(owned); return NULL;
}

void amf_n26_handle_forward_relocation_request(ogs_gtp_xact_t *xact,
        const ogs_gtp2_forward_relocation_request_t *request)
{
    ogs_gtp2_f_teid_t source;
    ogs_gtp2_message_t *response;
    ogs_gtp2_cause_t cause = {0};
    ogs_pkbuf_t *packet;
    amf_n26_handover_request_t *owned;
    uint8_t status;
    if (!handover_fteid(&request->sender_s_f_teid_for_control_plane,
            OGS_GTP2_F_TEID_S10_MME_GTP_C,&source)) return;
    owned=amf_n26_parse_forward_relocation_request(request,&status);
    if (owned) {
        if(amf_n26_target_ingress_start(xact,owned))return;
        /* Do not turn validated input into a false prepared response. The
         * live Nsmf/N4 preparation/commit path is still unavailable. No target
         * UE, SM context or user-plane member has been allocated here. */
        ogs_warn("N26 connected target preparation unavailable: PDNs[%u] bearers[%u]; no target allocation",
            owned->pdn_count,owned->bearer_count);
        status=OGS_GTP2_CAUSE_SERVICE_NOT_SUPPORTED;
        amf_n26_handover_request_free(owned);
    }
    response=ogs_calloc(1,sizeof(*response));
    response->h.type=OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE;
    response->h.teid=be32toh(source.teid);
    cause.value=status;
    response->forward_relocation_response.cause.presence=1;
    response->forward_relocation_response.cause.data=&cause;
    response->forward_relocation_response.cause.len=sizeof(cause);
    packet=ogs_gtp2_build_msg(response);
    if (packet && ogs_gtp_xact_update_tx(xact,&response->h,packet)==OGS_OK)
        ogs_gtp_xact_commit(xact);
    ogs_free(response);
}
