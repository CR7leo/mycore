/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26.h"
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c); return 1; } } while (0)
int main(void)
{
    mme_ue_t ue = {0}; mme_sess_t sess = {0}; mme_bearer_t bearer[2];
    ogs_session_t subscription = {0};
    S1AP_TargetID_t id = {0}; S1AP_TargetNgRanNode_ID_t *target;
    S1AP_Global_GNB_ID_t *gnb; S1AP_Cause_t cause = {0};
    S1AP_Source_ToTarget_TransparentContainer_t container = {0};
    ogs_gtp2_f_teid_t sender = {0}, sgw = {0}, decoded_up;
    ogs_gtp2_forward_relocation_request_t *decoded;
    ogs_gtp2_n26_mm_context_t security;
    ogs_gtp2_bearer_qos_t qos;
    ogs_pkbuf_config_t config; ogs_pkbuf_t *packet;
    uint8_t tft[] = {0x21,0x31,0,5,0x30,17,0x40,0x9c,0x40};
    uint8_t radio[] = {0x40,0x03,0,0x11};
    uint8_t *target_wire;
    int i;
    memset(bearer, 0, sizeof(bearer));
    ogs_core_initialize(); ogs_pkbuf_default_init(&config); ogs_pkbuf_default_create(&config);
    ogs_log_install_domain(&__mme_log_domain,"mme",OGS_LOG_WARN);
    ogs_log_install_domain(&__ogs_gtp_domain,"gtp",OGS_LOG_WARN);
    ue.id = 7; ue.security_context_available = 1; ue.nas_eps.mme.ksi = 1;
    ogs_bcd_to_buffer("460880000021309", ue.imsi, &ue.imsi_len);
    ue.selected_int_algorithm = 2; ue.selected_enc_algorithm = 0;
    ue.ue_network_capability.length = 2; ue.ue_network_capability.eea = 0xe0; ue.ue_network_capability.eia = 0x60;
    ue.ue_additional_security_capability.length = 4;
    ue.ue_additional_security_capability.nea = 0xe0; ue.ue_additional_security_capability.nia = 0x60;
    ue.nhcc = 2; memset(ue.nh, 0x21, sizeof(ue.nh)); memset(ue.kasme, 0x12, sizeof(ue.kasme));
    subscription.name = (char *)"ims"; subscription.ambr.uplink = subscription.ambr.downlink = 1000000;
    sess.session = &subscription; sess.paa.session_type = OGS_PDU_SESSION_TYPE_IPV4;
    sess.paa.addr = htobe32(0x0a2d0002); sess.pgw_s5c_teid = 44;
    sess.pgw_s5c_ip.ipv4 = 1; sess.pgw_s5c_ip.addr = htobe32(0x7f000004);
    ogs_list_add(&ue.sess_list, &sess);
    for (i = 0; i < 2; i++) {
        bearer[i].ebi = 5+i; bearer[i].pgw_s5u_teid = 100+i;
        bearer[i].pgw_s5u_ip.ipv4 = 1; bearer[i].pgw_s5u_ip.addr = htobe32(0x7f000007);
        bearer[i].qos.index = i ? 1 : 5; bearer[i].qos.arp.priority_level = i ? 2 : 1;
        if (i) {
            bearer[i].qos.mbr.uplink = bearer[i].qos.mbr.downlink = 80000;
            bearer[i].qos.gbr.uplink = bearer[i].qos.gbr.downlink = 64000;
            bearer[i].tft.presence = 1; bearer[i].tft.data = tft; bearer[i].tft.len = sizeof(tft);
        }
        ogs_list_add(&sess.bearer_list, &bearer[i]);
    }
    sender.ipv4 = sgw.ipv4 = 1; sender.teid = htobe32(7); sgw.teid = htobe32(42);
    sender.interface_type = OGS_GTP2_F_TEID_S10_MME_GTP_C;
    sgw.interface_type = OGS_GTP2_F_TEID_S11_S4_SGW_GTP_C;
    sender.addr = htobe32(0x7f000015); sgw.addr = htobe32(0x7f000003);
    id.present = S1AP_TargetID_PR_targetgNgRanNode_ID;
    id.choice.targetgNgRanNode_ID = target = CALLOC(1,sizeof(*target));
    target->global_RAN_NODE_ID = CALLOC(1,sizeof(*target->global_RAN_NODE_ID));
    target->global_RAN_NODE_ID->present = S1AP_Global_RAN_NODE_ID_PR_gNB;
    target->global_RAN_NODE_ID->choice.gNB = CALLOC(1,sizeof(*target->global_RAN_NODE_ID->choice.gNB));
    target->global_RAN_NODE_ID->choice.gNB->global_gNB_ID = gnb = CALLOC(1,sizeof(*gnb));
    ogs_asn_buffer_to_OCTET_STRING((void *)"\x64\xf0\x88",3,&gnb->pLMN_Identity);
    gnb->gNB_ID = CALLOC(1,sizeof(*gnb->gNB_ID)); gnb->gNB_ID->present = S1AP_GNB_Identity_PR_gNB_ID;
    ogs_asn_uint32_to_BIT_STRING(0x4000,22,&gnb->gNB_ID->choice.gNB_ID);
    target->selected_TAI = CALLOC(1,sizeof(*target->selected_TAI));
    ogs_asn_buffer_to_OCTET_STRING((void *)"\x64\xf0\x88",3,&target->selected_TAI->pLMNidentity);
    ogs_asn_buffer_to_OCTET_STRING((void *)"\0\0\1",3,&target->selected_TAI->fiveGSTAC);
    cause.present = S1AP_Cause_PR_radioNetwork; cause.choice.radioNetwork = S1AP_CauseRadioNetwork_handover_desirable_for_radio_reason;
    container.buf = radio; container.size = sizeof(radio);
    packet = mme_n26_build_forward_relocation_request(&ue,&sender,&sgw,&id,&cause,&container); CHECK(packet);
    /* Source-owned objects can change after construction; wire bytes cannot. */
    bearer[1].qos.gbr.uplink = 32000; radio[1] = 0xff;
    decoded = ogs_calloc(1,sizeof(*decoded)); CHECK(decoded);
    CHECK(ogs_tlv_parse_msg(decoded,&ogs_gtp2_tlv_desc_forward_relocation_request,packet,OGS_TLV_MODE_T1_L2_I1)==OGS_OK);
    target_wire = decoded->target_identification.data;
    CHECK(decoded->target_identification.len==12 && target_wire[0]==5 && target_wire[4]==22);
    CHECK(!memcmp(target_wire+5,"\0\0\x40\0",4));
    CHECK(decoded->e_utran_transparent_container.len==5 && ((uint8_t *)decoded->e_utran_transparent_container.data)[1]==0x40 && ((uint8_t *)decoded->e_utran_transparent_container.data)[2]==3);
    CHECK(ogs_gtp2_parse_n26_mm_context(&security,&decoded->mme_sgsn_amf_ue_mm_context)==OGS_OK);
    CHECK(security.nh_present && security.ncc==2 && security.nr_capability_len==2);
    CHECK(decoded->mme_sgsn_amf_ue_eps_pdn_connections[0].linked_eps_bearer_id.u8==5);
    CHECK(decoded->mme_sgsn_amf_ue_eps_pdn_connections[0].bearer_contexts[1].presence);
    CHECK(ogs_gtp2_parse_bearer_qos(&qos,&decoded->mme_sgsn_amf_ue_eps_pdn_connections[0].bearer_contexts[1].bearer_level_qos)==GTP2_BEARER_QOS_LEN);
    CHECK(qos.qci==1 && qos.ul_gbr==64000 && qos.dl_gbr==64000 && qos.ul_mbr==80000);
    CHECK(decoded->mme_sgsn_amf_ue_eps_pdn_connections[0].bearer_contexts[1].tft.len==sizeof(tft));
    memcpy(&decoded_up,decoded->mme_sgsn_amf_ue_eps_pdn_connections[0].bearer_contexts[1].s5_s8_u_pgw_f_teid.data,9);
    CHECK(be32toh(decoded_up.teid)==101);
    ogs_free(decoded); ogs_pkbuf_free(packet);
    bearer[1].ebi = 5;
    CHECK(!mme_n26_build_forward_relocation_request(&ue,&sender,&sgw,&id,&cause,&container));
    bearer[1].ebi = 6; bearer[1].tft.presence = 0;
    CHECK(!mme_n26_build_forward_relocation_request(&ue,&sender,&sgw,&id,&cause,&container));
    CHECK(ogs_list_count(&sess.bearer_list)==2 && ue.security_context_available==1);
    ASN_STRUCT_RESET(asn_DEF_S1AP_TargetID,&id);
    ogs_pkbuf_default_destroy(); ogs_core_terminate();
    puts("PASS MME Forward Relocation preserves default/GBR members, TFT, target identity and source ownership");return 0;
}
