/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26.h"

/* TS 29.274 7.3.1, 8.48, 8.49 and 8.51.7. Build owned wire bytes without
 * changing any source NAS, S1, SGW, bearer, or session state. IPv4 PDNs only. */
ogs_pkbuf_t *mme_n26_build_forward_relocation_request(mme_ue_t *ue,
        const ogs_gtp2_f_teid_t *sender, const ogs_gtp2_f_teid_t *sgw,
        const S1AP_TargetID_t *target_id, const S1AP_Cause_t *cause,
        const S1AP_Source_ToTarget_TransparentContainer_t *container)
{
    ogs_gtp2_message_t *message;
    ogs_gtp2_forward_relocation_request_t *req;
    ogs_gtp2_n26_mm_context_t context = {0};
    const S1AP_TargetNgRanNode_ID_t *target;
    const S1AP_Global_GNB_ID_t *gnb;
    const BIT_STRING_t *gnb_bits;
    mme_sess_t *sess;
    mme_bearer_t *bearer;
    ogs_pkbuf_t *packet = NULL;
    ogs_gtp2_f_teid_t cp[OGS_MAX_NUM_OF_SESS];
    ogs_gtp2_f_teid_t up[OGS_MAX_NUM_OF_SESS][OGS_MAX_NUM_OF_BEARER];
    ogs_gtp2_ambr_t ambr[OGS_MAX_NUM_OF_SESS];
    uint8_t qosbuf[OGS_MAX_NUM_OF_SESS][OGS_MAX_NUM_OF_BEARER][GTP2_BEARER_QOS_LEN];
    char apn[OGS_MAX_NUM_OF_SESS][OGS_MAX_APN_LEN+1];
    uint8_t mm[OGS_GTP2_N26_MM_CONTEXT_MAX_LEN], target_wire[12], cause_wire[2];
    uint8_t *transparent;
    uint32_t gnb_id;
    unsigned used_ebi = 0;
    int i = 0, j, length, bits;
    if (!ue || !SECURITY_CONTEXT_IS_VALID(ue) || !ue->imsi_len || ue->imsi_len > 8 ||
        !sender || !sender->ipv4 || sender->ipv6 || !sender->teid ||
        sender->interface_type != OGS_GTP2_F_TEID_S10_MME_GTP_C ||
        !sgw || !sgw->ipv4 || sgw->ipv6 || !sgw->teid ||
        sgw->interface_type != OGS_GTP2_F_TEID_S11_S4_SGW_GTP_C ||
        !target_id || target_id->present != S1AP_TargetID_PR_targetgNgRanNode_ID ||
        !(target = target_id->choice.targetgNgRanNode_ID) ||
        !target->global_RAN_NODE_ID || target->global_RAN_NODE_ID->present != S1AP_Global_RAN_NODE_ID_PR_gNB ||
        !target->global_RAN_NODE_ID->choice.gNB ||
        !(gnb = target->global_RAN_NODE_ID->choice.gNB->global_gNB_ID) ||
        !gnb->gNB_ID || gnb->gNB_ID->present != S1AP_GNB_Identity_PR_gNB_ID ||
        !target->selected_TAI || gnb->pLMN_Identity.size != 3 || !gnb->pLMN_Identity.buf ||
        target->selected_TAI->pLMNidentity.size != 3 || !target->selected_TAI->pLMNidentity.buf ||
        target->selected_TAI->fiveGSTAC.size != 3 || !target->selected_TAI->fiveGSTAC.buf ||
        !cause || cause->present < S1AP_Cause_PR_radioNetwork || cause->present > S1AP_Cause_PR_misc ||
        cause->choice.radioNetwork < 0 || cause->choice.radioNetwork > 255 ||
        !container || !container->buf || !container->size || container->size > OGS_MAX_SDU_LEN-1)
        return NULL;
    gnb_bits = &gnb->gNB_ID->choice.gNB_ID;
    bits = gnb_bits->size*8 - gnb_bits->bits_unused;
    if (!gnb_bits->buf || gnb_bits->size < 3 || gnb_bits->size > 4 ||
        gnb_bits->bits_unused < 0 || gnb_bits->bits_unused > 7 || bits < 22 || bits > 32 ||
        memcmp(gnb->pLMN_Identity.buf, target->selected_TAI->pLMNidentity.buf, 3)) return NULL;
    /* ASN.1 INTEGER/bit helpers require a mutable view but do not own it. */
    {
        BIT_STRING_t view = *gnb_bits;
        ogs_asn_BIT_STRING_to_uint32(&view, &gnb_id);
    }
    target_wire[0] = 5; /* gNodeB ID */
    memcpy(target_wire+1, gnb->pLMN_Identity.buf, 3); target_wire[4] = bits;
    gnb_id = htobe32(gnb_id); memcpy(target_wire+5, &gnb_id, 4);
    memcpy(target_wire+9, target->selected_TAI->fiveGSTAC.buf, 3);
    cause_wire[0] = cause->present-1; cause_wire[1] = cause->choice.radioNetwork;
    message = ogs_calloc(1, sizeof(*message));
    transparent = ogs_malloc(container->size+1);
    transparent[0] = 3; memcpy(transparent+1, container->buf, container->size);
    req = &message->forward_relocation_request;
    req->imsi.presence = 1; req->imsi.data = ue->imsi; req->imsi.len = ue->imsi_len;
    req->sender_s_f_teid_for_control_plane.presence = 1;
    req->sender_s_f_teid_for_control_plane.data = (void *)sender;
    req->sender_s_f_teid_for_control_plane.len = OGS_GTP2_F_TEID_IPV4_LEN;
    req->sgw_s11_s4_ip_address_and_teid_for_control_plane.presence = 1;
    req->sgw_s11_s4_ip_address_and_teid_for_control_plane.data = (void *)sgw;
    req->sgw_s11_s4_ip_address_and_teid_for_control_plane.len = OGS_GTP2_F_TEID_IPV4_LEN;
    req->target_identification.presence = 1;
    req->target_identification.data = target_wire; req->target_identification.len = sizeof(target_wire);
    req->e_utran_transparent_container.presence = 1;
    req->e_utran_transparent_container.data = transparent;
    req->e_utran_transparent_container.len = container->size+1;
    req->s1_ap_cause.presence = 1; req->s1_ap_cause.data = cause_wire; req->s1_ap_cause.len = 2;
    req->selected_plmn_id.presence = 1; req->selected_plmn_id.data = gnb->pLMN_Identity.buf;
    req->selected_plmn_id.len = 3;
    context.ksi = ue->nas_eps.mme.ksi;
    context.integrity_algorithm = ue->selected_int_algorithm;
    context.cipher_algorithm = ue->selected_enc_algorithm;
    context.ul_count = ue->ul_count.i32; context.dl_count = ue->dl_count;
    memcpy(context.kasme, ue->kasme, sizeof(context.kasme));
    context.nh_present = true; context.ncc = ue->nhcc;
    memcpy(context.nh, ue->nh, sizeof(context.nh));
    context.ue_capability_len = ue->ue_network_capability.length;
    if (context.ue_capability_len > sizeof(context.ue_capability)) goto done;
    memcpy(context.ue_capability, (uint8_t *)&ue->ue_network_capability+1, context.ue_capability_len);
    if (ue->ue_additional_security_capability.length >= 4) {
        context.nr_capability_len = 2;
        context.nr_capability[0] = ue->ue_additional_security_capability.nea;
        context.nr_capability[1] = ue->ue_additional_security_capability.nia;
    }
    context.eps_context_type = ue->nas_eps.mme.tsc ? 2 : 1;
    if (ogs_gtp2_build_n26_mm_context(&req->mme_sgsn_amf_ue_mm_context,
        &context, mm, sizeof(mm)) < 0) goto done;
    ogs_list_for_each(&ue->sess_list, sess) {
        ogs_gtp2_tlv_pdn_connection_t *pdn;
        if (i >= OGS_MAX_NUM_OF_SESS || !sess->session || !sess->session->name ||
            strlen(sess->session->name) > OGS_MAX_APN_LEN ||
            sess->paa.session_type != OGS_PDU_SESSION_TYPE_IPV4 || !sess->paa.addr ||
            !sess->pgw_s5c_teid || !sess->pgw_s5c_ip.ipv4 || sess->pgw_s5c_ip.ipv6 ||
            sess->session->ambr.uplink/1000 > UINT32_MAX || sess->session->ambr.downlink/1000 > UINT32_MAX)
            goto done;
        pdn = &req->mme_sgsn_amf_ue_eps_pdn_connections[i];
        pdn->presence = pdn->apn.presence = 1; pdn->apn.data = apn[i];
        pdn->apn.len = ogs_fqdn_build(apn[i], sess->session->name, strlen(sess->session->name));
        pdn->ipv4_address.presence = 1; pdn->ipv4_address.data = &sess->paa.addr; pdn->ipv4_address.len = 4;
        memset(&cp[i], 0, sizeof(cp[i])); cp[i].teid = htobe32(sess->pgw_s5c_teid);
        cp[i].interface_type = OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C;
        if (ogs_gtp2_ip_to_f_teid(&sess->pgw_s5c_ip, &cp[i], &length) != OGS_OK) goto done;
        pdn->pgw_s5_s8_ip_address_for_control_plane_or_pmip.presence = 1;
        pdn->pgw_s5_s8_ip_address_for_control_plane_or_pmip.data = &cp[i];
        pdn->pgw_s5_s8_ip_address_for_control_plane_or_pmip.len = length;
        j = 0;
        ogs_list_for_each(&sess->bearer_list, bearer) {
            ogs_gtp2_bearer_qos_t qos = {0};
            ogs_gtp2_tlv_bearer_context_t *b;
            if (j >= OGS_MAX_NUM_OF_BEARER || bearer->ebi < 5 || bearer->ebi > 15 ||
                (used_ebi & (1u << bearer->ebi)) || !bearer->pgw_s5u_teid ||
                !bearer->pgw_s5u_ip.ipv4 || bearer->pgw_s5u_ip.ipv6 ||
                !bearer->qos.index || !bearer->qos.arp.priority_level || bearer->qos.arp.priority_level > 15 ||
                (j && (!bearer->tft.presence || !bearer->tft.len || !bearer->tft.data))) goto done;
            used_ebi |= 1u << bearer->ebi;
            b = &pdn->bearer_contexts[j]; b->presence = b->eps_bearer_id.presence = 1;
            b->eps_bearer_id.u8 = bearer->ebi;
            if (!j) pdn->linked_eps_bearer_id = b->eps_bearer_id;
            memset(&up[i][j], 0, sizeof(up[i][j])); up[i][j].teid = htobe32(bearer->pgw_s5u_teid);
            up[i][j].interface_type = OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U;
            if (ogs_gtp2_ip_to_f_teid(&bearer->pgw_s5u_ip, &up[i][j], &length) != OGS_OK) goto done;
            b->s5_s8_u_pgw_f_teid.presence = 1; b->s5_s8_u_pgw_f_teid.data = &up[i][j];
            b->s5_s8_u_pgw_f_teid.len = length; b->tft = bearer->tft;
            qos.qci = bearer->qos.index; qos.priority_level = bearer->qos.arp.priority_level;
            qos.pre_emption_capability = bearer->qos.arp.pre_emption_capability;
            qos.pre_emption_vulnerability = bearer->qos.arp.pre_emption_vulnerability;
            qos.ul_mbr = bearer->qos.mbr.uplink; qos.dl_mbr = bearer->qos.mbr.downlink;
            qos.ul_gbr = bearer->qos.gbr.uplink; qos.dl_gbr = bearer->qos.gbr.downlink;
            if (qos.ul_mbr < qos.ul_gbr || qos.dl_mbr < qos.dl_gbr ||
                (qos.qci <= 4 && (!qos.ul_gbr || !qos.dl_gbr))) goto done;
            b->bearer_level_qos.presence = 1;
            ogs_gtp2_build_bearer_qos(&b->bearer_level_qos, &qos, qosbuf[i][j], GTP2_BEARER_QOS_LEN);
            j++;
        }
        if (!j) goto done;
        ambr[i].uplink = htobe32(sess->session->ambr.uplink/1000);
        ambr[i].downlink = htobe32(sess->session->ambr.downlink/1000);
        pdn->aggregate_maximum_bit_rate.presence = 1;
        pdn->aggregate_maximum_bit_rate.data = &ambr[i]; pdn->aggregate_maximum_bit_rate.len = sizeof(ambr[i]);
        i++;
    }
    if (!i) goto done;
    message->h.type = OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE;
    packet = ogs_gtp2_build_msg(message);
done:
    ogs_free(transparent); ogs_free(message);
    return packet;
}
