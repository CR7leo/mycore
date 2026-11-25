/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Exercise the actual operation snapshot and PFCP encoder, without a peer. */
#include "n26.c"
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c); return 1; } } while (0)

int main(void)
{
    smf_sess_t sess = {0};
    smf_bearer_t bearer[2];
    ogs_pfcp_pdr_t pdr[4];
    ogs_pfcp_far_t far[4];
    ogs_pfcp_qer_t qer[2];
    ogs_pfcp_bar_t bar = {0};
    ogs_pfcp_message_t *decoded;
    ogs_pfcp_session_modification_request_t *req;
    ogs_pkbuf_config_t config;
    ogs_pkbuf_t *packet;
    ogs_pfcp_bitrate_t rate;
    int i, j;
    memset(bearer, 0, sizeof(bearer)); memset(pdr, 0, sizeof(pdr));
    memset(far, 0, sizeof(far)); memset(qer, 0, sizeof(qer));
    ogs_core_initialize();
    ogs_pkbuf_default_init(&config); ogs_pkbuf_default_create(&config);
    ogs_log_install_domain(&__smf_log_domain, "smf", OGS_LOG_WARN);
    ogs_log_install_domain(&__ogs_pfcp_domain, "pfcp", OGS_LOG_WARN);
    sess.upf_n4_seid = 12345;
    sess.pfcp.bar = &bar; bar.id = 7;
    for (i = 0; i < 2; i++) {
        bearer[i].id = i + 10; bearer[i].qfi = i + 1; bearer[i].ebi = i + 5;
        bearer[i].ul_pdr = &pdr[i*2]; bearer[i].dl_pdr = &pdr[i*2+1];
        bearer[i].ul_far = &far[i*2]; bearer[i].dl_far = &far[i*2+1];
        bearer[i].qer = &qer[i];
        qer[i].id = i + 11; qer[i].qfi = bearer[i].qfi;
        qer[i].mbr.uplink = qer[i].mbr.downlink = i ? 80000 : 1000000;
        qer[i].gbr.uplink = qer[i].gbr.downlink = i ? 64000 : 0;
        qer[i].gate_status.value = i ? 5 : 0;
        for (j = i*2; j < i*2+2; j++) {
            pdr[j].id = j + 1; pdr[j].src_if = j % 2 ? OGS_PFCP_INTERFACE_CORE : OGS_PFCP_INTERFACE_ACCESS;
            pdr[j].precedence = 100 + j; pdr[j].qfi = bearer[i].qfi;
            pdr[j].far = &far[j]; pdr[j].qer = &qer[i];
            far[j].id = j + 21;
            far[j].sess = &sess.pfcp;
            far[j].dst_if = j % 2 ? OGS_PFCP_INTERFACE_ACCESS : OGS_PFCP_INTERFACE_CORE;
            far[j].apply_action = OGS_PFCP_APPLY_ACTION_FORW;
            far[j].dnn = (char *)"ims";
        }
        ogs_list_add(&sess.bearer_list, &bearer[i]);
    }
    packet = source_plane(&sess); CHECK(packet);
    /* The snapshot must own bytes: later live changes cannot alter it. */
    pdr[2].precedence = 999; qer[1].gbr.uplink = 32000;
    decoded = ogs_calloc(1, sizeof(*decoded)); CHECK(decoded);
    CHECK(ogs_tlv_parse_msg(&decoded->pfcp_session_modification_request,
        &ogs_pfcp_msg_desc_pfcp_session_modification_request, packet, OGS_TLV_MODE_T2_L2) == OGS_OK);
    req = &decoded->pfcp_session_modification_request;
    CHECK(req->update_pdr[2].presence && req->update_pdr[3].presence);
    CHECK(req->update_far[2].presence && req->update_far[3].presence);
    CHECK(req->update_pdr[2].pdr_id.u16 == 3 && req->update_pdr[2].precedence.u32 == 102);
    CHECK(req->update_far[3].far_id.u32 == 24);
    CHECK(req->update_far[3].update_forwarding_parameters.network_instance.presence);
    CHECK(req->update_qer[1].presence && req->update_qer[1].qer_id.u32 == 12);
    CHECK(req->update_qer[1].qos_flow_identifier.u8 == 2);
    CHECK(req->update_qer[1].gate_status.presence && req->update_qer[1].gate_status.u8 == 5);
    CHECK(req->update_qer[1].guaranteed_bitrate.presence);
    CHECK(ogs_pfcp_parse_bitrate(&rate, &req->update_qer[1].guaranteed_bitrate) == OGS_PFCP_BITRATE_LEN);
    CHECK(rate.uplink == 64000 && rate.downlink == 64000);
    ogs_free(decoded); ogs_pkbuf_free(packet);
    far[3].apply_action = OGS_PFCP_APPLY_ACTION_BUFF | OGS_PFCP_APPLY_ACTION_NOCP;
    packet = source_plane(&sess); CHECK(packet);
    decoded = ogs_calloc(1, sizeof(*decoded)); CHECK(decoded);
    CHECK(ogs_tlv_parse_msg(&decoded->pfcp_session_modification_request,
        &ogs_pfcp_msg_desc_pfcp_session_modification_request, packet, OGS_TLV_MODE_T2_L2) == OGS_OK);
    req = &decoded->pfcp_session_modification_request;
    CHECK(req->update_far[3].bar_id.presence && req->update_far[3].bar_id.u8 == 7);
    ogs_free(decoded); ogs_pkbuf_free(packet);
    bearer[1].qos_remove_pending = true;
    CHECK(!source_plane(&sess));
    bearer[1].qos_remove_pending = false;
    bearer[1].dl_far = NULL;
    CHECK(!source_plane(&sess));
    ogs_pkbuf_default_destroy(); ogs_core_terminate();
    puts("PASS N26 snapshot owns all default/GBR PDR/FAR/QER bytes and rejects incomplete members");
    return 0;
}
