/* A rejected UE modification must leave the established PDU session active. */
static void modification_reject_probe(abts_case *tc, test_ue_t *ue,
        ogs_socknode_t *ngap, ogs_socknode_t *gtpu)
{
    test_sess_t *sess;
    ogs_pkbuf_t *p, *inner;
    uint16_t mask = 0;

    ogs_list_for_each(&ue->sess_list, sess) {
        uint8_t pti = sess->pti;
        if (test_business) {
            control_modification_probe(tc, ue, sess, ngap, gtpu);
            mapped_modification_probe(tc, ue, sess, ngap, gtpu);
        }
        sess->pti = 45;
        sess->ul_nas_transport_param.request_type = 0;
        sess->ul_nas_transport_param.dnn = 0;
        sess->ul_nas_transport_param.s_nssai = 0;
        p = testgsm_build_pdu_session_modification_request(
                test_qos_flow_find_by_qfi(sess, 1), 0, 0, 0);
        p = testgmm_build_ul_nas_transport(sess,
                OGS_NAS_PAYLOAD_CONTAINER_N1_SM_INFORMATION, p);
        p = testngap_build_uplink_nas_transport(ue, p);
        ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
        ue->gsm_message_type = 0;
        ue->gsm_cause = 0;
        p = testgnb_ngap_read(ngap); ogs_assert(p);
        testngap_recv(ue, p);
        ABTS_INT_EQUAL(tc, OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REJECT,
                ue->gsm_message_type);
        ogs_assert(ue->gsm_message_type ==
                OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REJECT);
        ABTS_INT_EQUAL(tc, 45, sess->pti);
        ABTS_INT_EQUAL(tc, OGS_5GSM_CAUSE_SERVICE_OPTION_NOT_SUPPORTED, ue->gsm_cause);
        sess->pti = pti;
        mask |= 1u << sess->psi;
    }

    p = testngap_build_ue_context_release_request(ue,
            NGAP_Cause_PR_radioNetwork,
            NGAP_CauseRadioNetwork_user_inactivity, true);
    ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    p = testgnb_ngap_read(ngap); ogs_assert(p); testngap_recv(ue, p);
    ABTS_INT_EQUAL(tc, NGAP_ProcedureCode_id_UEContextRelease, ue->ngap_procedure_code);
    p = testngap_build_ue_context_release_complete(ue);
    ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    ogs_msleep(50);

    memset(&ue->service_request_param, 0, sizeof(ue->service_request_param));
    ue->service_request_param.uplink_data_status = 1;
    ue->service_request_param.psimask.uplink_data_status = mask;
    inner = testgmm_build_service_request(
            ue, OGS_NAS_SERVICE_TYPE_DATA, NULL, false, false);
    ue->service_request_param.uplink_data_status = 0;
    p = testgmm_build_service_request(
            ue, OGS_NAS_SERVICE_TYPE_DATA, inner, true, false);
    p = testngap_build_initial_ue_message(ue, p,
            NGAP_RRCEstablishmentCause_mo_Signalling, true, true);
    ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    p = testgnb_ngap_read(ngap); ogs_assert(p); testngap_recv(ue, p);
    ABTS_INT_EQUAL(tc, NGAP_ProcedureCode_id_InitialContextSetup, ue->ngap_procedure_code);
    ogs_assert(ue->ngap_procedure_code == NGAP_ProcedureCode_id_InitialContextSetup);
    ABTS_INT_EQUAL(tc, OGS_NAS_5GS_SERVICE_ACCEPT, ue->gmm_message_type);
    ABTS_INT_EQUAL(tc, 0, ue->pdu_session_reactivation_result);
    p = testngap_build_initial_context_setup_response(ue, true);
    ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    ogs_msleep(50);
    ogs_list_for_each(&ue->sess_list, sess) {
        test_bearer_t *flow = test_qos_flow_find_by_qfi(sess, 1);
        tcp_exchange(tc, gtpu, flow, "after-mod-reject-service-request");
    }
    fprintf(stderr, "N26 modification reject: sessions and TCP retained after Service Request\n");
}
