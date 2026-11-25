static void control_modification_probe(abts_case *tc, test_ue_t *ue,
        test_sess_t *sess, ogs_socknode_t *ngap, ogs_socknode_t *gtpu)
{
    ogs_nas_5gs_message_t nas;
    ogs_nas_5gs_pdu_session_modification_request_t *request;
    ogs_pco_t query, response;
    ogs_pkbuf_t *p;
    uint8_t buffer[32];
    int i;
    bool dns = false, pcscf = false, mtu = false;
    memset(&query, 0, sizeof(query));
    query.ext = 1;
    query.num_of_id = 3;
    query.ids[0].id = OGS_PCO_ID_DNS_SERVER_IPV4_ADDRESS_REQUEST;
    query.ids[1].id = OGS_PCO_ID_P_CSCF_IPV4_ADDRESS_REQUEST;
    query.ids[2].id = OGS_PCO_ID_IPV4_LINK_MTU_REQUEST;
    memset(&nas, 0, sizeof(nas));
    nas.gsm.h.extended_protocol_discriminator = OGS_NAS_EXTENDED_PROTOCOL_DISCRIMINATOR_5GSM;
    nas.gsm.h.pdu_session_identity = sess->psi;
    nas.gsm.h.procedure_transaction_identity = 46;
    nas.gsm.h.message_type = OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST;
    request = &nas.gsm.pdu_session_modification_request;
    request->presencemask =
        OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_5GSM_CAPABILITY_PRESENT |
        OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_MAXIMUM_NUMBER_OF_SUPPORTED_PACKET_FILTERS_PRESENT |
        OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_INTEGRITY_PROTECTION_MAXIMUM_DATA_RATE_PRESENT |
        OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_ALWAYS_ON_PDU_SESSION_REQUESTED_PRESENT |
        OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_EXTENDED_PROTOCOL_CONFIGURATION_OPTIONS_PRESENT;
    request->gsm_capability.length = 1;
    request->maximum_number_of_supported_packet_filters.max1 = 3;
    request->integrity_protection_maximum_data_rate.ul = 0xff;
    request->integrity_protection_maximum_data_rate.dl = 0xff;
    request->always_on_pdu_session_requested.always_on_pdu_session_requested = 1;
    request->extended_protocol_configuration_options.buffer = buffer;
    request->extended_protocol_configuration_options.length = ogs_pco_build(buffer, sizeof(buffer), &query);
    sess->ul_nas_transport_param.request_type = 0;
    sess->ul_nas_transport_param.dnn = 0;
    sess->ul_nas_transport_param.s_nssai = 0;
    p = ogs_nas_5gs_plain_encode(&nas);
    p = testgmm_build_ul_nas_transport(sess, OGS_NAS_PAYLOAD_CONTAINER_N1_SM_INFORMATION, p);
    p = testngap_build_uplink_nas_transport(ue, p);
    ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    p = testgnb_ngap_read(ngap); ogs_assert(p); testngap_recv(ue, p);
    ABTS_INT_EQUAL(tc, OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND, ue->gsm_message_type);
    ogs_assert(ue->gsm_message_type == OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND);
    ABTS_INT_EQUAL(tc, 46, sess->pti);
    {
        ogs_nas_qos_flow_description_t flow[OGS_NAS_MAX_NUM_OF_QOS_FLOW_DESCRIPTION];
        ogs_nas_qos_flow_descriptions_t encoded;
        bool associated = false;
        unsigned length;
        encoded.length = ue->gsm_mod_qfd_len; encoded.buffer = ue->gsm_mod_qfd;
        ABTS_TRUE(tc, ue->gsm_mod_mapped_len >= 10);
        ogs_assert(ue->gsm_mod_mapped_len >= 10);
        length = ((unsigned)ue->gsm_mod_mapped[1] << 8) | ue->gsm_mod_mapped[2];
        ABTS_INT_EQUAL(tc, ue->gsm_mod_mapped_len, length + 3);
        ABTS_TRUE(tc, (ue->gsm_mod_mapped[3] >> 6) == 1 ||
                (ue->gsm_mod_mapped[3] >> 6) == 3);
        if ((ue->gsm_mod_mapped[3] >> 6) == 3)
            ABTS_INT_EQUAL(tc, 0, ue->gsm_mod_mapped[3] & 0x10);
        ABTS_INT_EQUAL(tc, !strcmp(sess->dnn, "ims") ? 5 : 9, ue->gsm_mod_mapped[6]);
        ABTS_INT_EQUAL(tc, 1, ogs_nas_parse_qos_flow_descriptions(flow, &encoded));
        ABTS_INT_EQUAL(tc, 1, flow[0].identifier);
        for (i = 0; i < flow[0].num_of_parameter; i++)
            if (flow[0].param[i].identifier == OGS_NAX_QOS_FLOW_PARAMETER_ID_EPS_BEARER_IDENTITY)
                associated = flow[0].param[i].qos_index == (ue->gsm_mod_mapped[0] & 0xf0);
        ABTS_TRUE(tc, associated);
    }
    ABTS_TRUE(tc, ue->gsm_mod_presence &
            OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND_ALWAYS_ON_PDU_SESSION_INDICATION_PRESENT);
    ABTS_INT_EQUAL(tc, 0, ue->gsm_mod_always_on);
    ABTS_INT_EQUAL(tc, ue->gsm_mod_epco_len,
            ogs_pco_parse(&response, ue->gsm_mod_epco, ue->gsm_mod_epco_len));
    for (i = 0; i < response.num_of_id; i++) {
        ogs_pco_id_t *id = &response.ids[i];
        if (id->id == OGS_PCO_ID_DNS_SERVER_IPV4_ADDRESS_REQUEST && id->len == 4) {
            uint32_t expected;
            ogs_ipv4_from_string(&expected, test_hr ? "1.1.1.1" : "8.8.8.8");
            dns |= !memcmp(id->data, &expected, 4);
        } else if (id->id == OGS_PCO_ID_P_CSCF_IPV4_ADDRESS_REQUEST && id->len == 4) {
            uint32_t expected;
            ogs_ipv4_from_string(&expected, "10.45.0.1");
            pcscf |= !memcmp(id->data, &expected, 4);
        } else if (id->id == OGS_PCO_ID_IPV4_LINK_MTU_REQUEST && id->len == 2) {
            uint16_t value;
            memcpy(&value, id->data, 2);
            mtu = be16toh(value) == 1400;
        }
    }
    ABTS_TRUE(tc, dns && pcscf && mtu);
    {
        uint16_t mapped_len = ue->gsm_mod_mapped_len;
        uint8_t previous[128];
        memcpy(previous, ue->gsm_mod_mapped, mapped_len);
        /* Repeat the same request before Complete: even recreation must
         * retransmit Create, rather than turning into Modify mid-procedure. */
        p = ogs_nas_5gs_plain_encode(&nas);
        p = testgmm_build_ul_nas_transport(sess, OGS_NAS_PAYLOAD_CONTAINER_N1_SM_INFORMATION, p);
        p = testngap_build_uplink_nas_transport(ue, p);
        ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
        p = testgnb_ngap_read(ngap); ogs_assert(p); testngap_recv(ue, p);
        ABTS_INT_EQUAL(tc, OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND, ue->gsm_message_type);
        ABTS_INT_EQUAL(tc, 46, sess->pti);
        ABTS_INT_EQUAL(tc, mapped_len, ue->gsm_mod_mapped_len);
        ABTS_TRUE(tc, !memcmp(previous, ue->gsm_mod_mapped, mapped_len));
    }
    p = testgsm_build_pdu_session_modification_complete(sess);
    p = testgmm_build_ul_nas_transport(sess, OGS_NAS_PAYLOAD_CONTAINER_N1_SM_INFORMATION, p);
    p = testngap_build_uplink_nas_transport(ue, p);
    ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    ogs_msleep(20);
    tcp_exchange(tc, gtpu, test_qos_flow_find_by_qfi(sess, 1), "after-control-modification");
    fprintf(stderr, "N26 control modification: capability/EPCO and home configuration verified DNN[%s]\n", sess->dnn);
}

static void mapped_request_exchange(abts_case *tc, test_ue_t *ue,
        test_sess_t *sess, ogs_socknode_t *ngap, uint8_t *data, size_t length,
        uint8_t expected_cause)
{
    ogs_nas_5gs_message_t nas;
    ogs_nas_5gs_pdu_session_modification_request_t *request;
    ogs_pkbuf_t *p;
    memset(&nas, 0, sizeof(nas));
    nas.gsm.h.extended_protocol_discriminator = OGS_NAS_EXTENDED_PROTOCOL_DISCRIMINATOR_5GSM;
    nas.gsm.h.pdu_session_identity = sess->psi;
    nas.gsm.h.procedure_transaction_identity = 47;
    nas.gsm.h.message_type = OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST;
    request = &nas.gsm.pdu_session_modification_request;
    request->presencemask =
        OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_MAPPED_EPS_BEARER_CONTEXTS_PRESENT |
        OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_5GSM_CAUSE_PRESENT;
    request->gsm_cause = OGS_5GSM_CAUSE_INVALID_MAPPED_EPS_BEARER_IDENTITY;
    request->mapped_eps_bearer_contexts.length = length;
    request->mapped_eps_bearer_contexts.buffer = data;
    p = ogs_nas_5gs_plain_encode(&nas);
    p = testgmm_build_ul_nas_transport(sess, OGS_NAS_PAYLOAD_CONTAINER_N1_SM_INFORMATION, p);
    p = testngap_build_uplink_nas_transport(ue, p);
    ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    p = testgnb_ngap_read(ngap); ogs_assert(p); testngap_recv(ue, p);
    ABTS_INT_EQUAL(tc, 47, sess->pti);
    if (expected_cause) {
        ABTS_INT_EQUAL(tc, OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REJECT, ue->gsm_message_type);
        ABTS_INT_EQUAL(tc, expected_cause, ue->gsm_cause);
    } else {
        ogs_nas_qos_flow_description_t flows[OGS_NAS_MAX_NUM_OF_QOS_FLOW_DESCRIPTION];
        ogs_nas_qos_flow_descriptions_t encoded;
        int i;
        ABTS_INT_EQUAL(tc, OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND, ue->gsm_message_type);
        ogs_assert(ue->gsm_message_type == OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND);
        ABTS_INT_EQUAL(tc, 4, ue->gsm_mod_mapped_len);
        ABTS_INT_EQUAL(tc, 2, ue->gsm_mod_mapped[3] >> 6);
        encoded.buffer = ue->gsm_mod_qfd; encoded.length = ue->gsm_mod_qfd_len;
        ABTS_INT_EQUAL(tc, 1, ogs_nas_parse_qos_flow_descriptions(flows, &encoded));
        ABTS_INT_EQUAL(tc, OGS_NAS_MODIFY_NEW_QOS_FLOW_DESCRIPTION, flows[0].code);
        ABTS_INT_EQUAL(tc, 1, flows[0].E_bit);
        for (i = 0; i < flows[0].num_of_parameter; i++)
            ABTS_TRUE(tc, flows[0].param[i].identifier != OGS_NAX_QOS_FLOW_PARAMETER_ID_EPS_BEARER_IDENTITY);
        p = testgsm_build_pdu_session_modification_complete(sess);
        p = testgmm_build_ul_nas_transport(sess, OGS_NAS_PAYLOAD_CONTAINER_N1_SM_INFORMATION, p);
        p = testngap_build_uplink_nas_transport(ue, p);
        ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
        ogs_msleep(20);
    }
}

static void mapped_modification_probe(abts_case *tc, test_ue_t *ue,
        test_sess_t *sess, ogs_socknode_t *ngap, ogs_socknode_t *gtpu)
{
    uint8_t mapping[8] = {ue->gsm_mod_mapped[0], 0, 1, 0x80, 0xf0, 0, 1, 0x80};
    uint8_t ebi = mapping[0];
    /* A valid first context plus a foreign EBI must leave both DNNs intact. */
    mapped_request_exchange(tc, ue, sess, ngap, mapping, 8,
            OGS_5GSM_CAUSE_INVALID_MAPPED_EPS_BEARER_IDENTITY);
    mapping[2] = 9;
    mapped_request_exchange(tc, ue, sess, ngap, mapping, 4,
            OGS_5GSM_CAUSE_INVALID_MANDATORY_INFORMATION);
    mapping[2] = 1; mapping[3] = 0xc0;
    mapped_request_exchange(tc, ue, sess, ngap, mapping, 4,
            OGS_5GSM_CAUSE_SERVICE_OPTION_NOT_SUPPORTED);
    control_modification_probe(tc, ue, sess, ngap, gtpu);
    ABTS_INT_EQUAL(tc, 3, ue->gsm_mod_mapped[3] >> 6);
    mapping[3] = 0x80;
    mapped_request_exchange(tc, ue, sess, ngap, mapping, 4, 0);
    tcp_exchange(tc, gtpu, test_qos_flow_find_by_qfi(sess, 1), "mapping-deleted-PDU-retained");
    /* Retransmission is idempotent while the original EBI stays reserved. */
    mapped_request_exchange(tc, ue, sess, ngap, mapping, 4, 0);
    control_modification_probe(tc, ue, sess, ngap, gtpu);
    ABTS_INT_EQUAL(tc, 1, ue->gsm_mod_mapped[3] >> 6);
    ABTS_INT_EQUAL(tc, ebi, ue->gsm_mod_mapped[0]);
    fprintf(stderr, "N26 mapped EPS: modification, atomic rejection, duplicate delete and recreation verified DNN[%s]\n", sess->dnn);
}
