/* SPDX-License-Identifier: AGPL-3.0-or-later */
static ogs_pkbuf_t *eps_info(test_sess_t *sess)
{
    ogs_nas_eps_message_t m;
    ogs_nas_eps_esm_information_response_t *r = &m.esm.esm_information_response;
    uint8_t pco[] = {0x80, 0x00, 0x1a, 1, 5, 0x00, 0x0d, 0};
    uint8_t legacy_pco[] = {0x80, 0x00, 0x0d, 0};
    memset(&m, 0, sizeof(m));
    m.h.security_header_type = OGS_NAS_SECURITY_HEADER_INTEGRITY_PROTECTED_AND_CIPHERED;
    m.h.protocol_discriminator = OGS_NAS_PROTOCOL_DISCRIMINATOR_EMM;
    m.esm.h.protocol_discriminator = OGS_NAS_PROTOCOL_DISCRIMINATOR_ESM;
    m.esm.h.procedure_transaction_identity = sess->pti;
    m.esm.h.message_type = OGS_NAS_EPS_ESM_INFORMATION_RESPONSE;
    if (sess->psi) pco[4] = sess->psi;
    r->presencemask = OGS_NAS_EPS_ESM_INFORMATION_RESPONSE_ACCESS_POINT_NAME_PRESENT |
        OGS_NAS_EPS_ESM_INFORMATION_RESPONSE_EXTENDED_PROTOCOL_CONFIGURATION_OPTIONS_PRESENT;
    r->access_point_name.length = strlen(sess->apn);
    ogs_cpystrn(r->access_point_name.apn, sess->apn, sizeof(r->access_point_name.apn));
    r->extended_protocol_configuration_options.length = sizeof(pco);
    r->extended_protocol_configuration_options.buffer = pco;
    if (test_eps_voice && !getenv("N26_TEST_SMF_NATIVE_PREPARE_CANCEL")) {
        r->extended_protocol_configuration_options.length = sizeof(legacy_pco);
        r->extended_protocol_configuration_options.buffer = legacy_pco;
    }
    return test_nas_eps_security_encode(sess->test_ue, &m);
}


/* A second normal EPS PDN, with its own original IP/default bearer. */
static void connected_dual_eps_pdn(abts_case *tc,test_ue_t *ue,ogs_socknode_t *s1,ogs_socknode_t *gtpu)
{
    test_sess_t *sess=test_sess_add_by_apn(ue,"ctnet",OGS_GTP2_RAT_TYPE_EUTRAN);
    test_bearer_t *def;ogs_pkbuf_t *packet;struct pollfd fd={s1->sock->fd,POLLIN,0};
    ogs_assert(sess);sess->pti=10;sess->psi=6;sess->pdn_connectivity_param.apn=1;sess->pdn_connectivity_param.eit=1;
    sess->pdn_connectivity_param.request_type=OGS_NAS_EPS_REQUEST_TYPE_INITIAL;
    packet=testesm_build_pdn_connectivity_request(sess,true,OGS_NAS_EPS_PDN_TYPE_IPV4);
    ogs_assert(testenb_s1ap_send(s1,test_s1ap_build_uplink_nas_transport(ue,packet))==OGS_OK);
    ogs_assert(poll(&fd,1,12000)==1);packet=testenb_s1ap_read(s1);ogs_assert(packet);tests1ap_recv(ue,packet);
    ogs_assert(!ue->mac_failed && ue->esm_message_type==OGS_NAS_EPS_ESM_INFORMATION_REQUEST);
    packet=eps_info(sess);
    ogs_assert(testenb_s1ap_send(s1,test_s1ap_build_uplink_nas_transport(ue,packet))==OGS_OK);
    ogs_assert(poll(&fd,1,12000)==1);packet=testenb_s1ap_read(s1);ogs_assert(packet);tests1ap_recv(ue,packet);
    ogs_assert(!ue->mac_failed && ue->s1ap_procedure_code==S1AP_ProcedureCode_id_E_RABSetup);
    def=ogs_list_first(&sess->bearer_list);ogs_assert(def && def->ebi==6 && sess->ue_ip.addr);
    ogs_assert(testenb_s1ap_send(s1,test_s1ap_build_e_rab_setup_response(def))==OGS_OK);
    packet=testesm_build_activate_default_eps_bearer_context_accept(def,true);
    ogs_assert(testenb_s1ap_send(s1,test_s1ap_build_uplink_nas_transport(ue,packet))==OGS_OK);
    ogs_msleep(50);eps_media_probe(tc,gtpu,def,41002);
    if(test_original_sip)fprintf(stderr,"ORIGINAL_SIP: second original EPS PDN established; no diagnostic RTP injected\n");
    else fprintf(stderr,"CONNECTED_DUAL: original ctnet EPS PDN/default media verified before IMS GBR handover\n");
}

#include "sip-plane.inc"

static void eps_origin(abts_case *tc, void *data)
{
    int rv;
    ogs_socknode_t *s1ap;
    ogs_socknode_t *gtpu;
    ogs_pkbuf_t *emmbuf;
    ogs_pkbuf_t *esmbuf;
    ogs_pkbuf_t *sendbuf;
    ogs_pkbuf_t *recvbuf;


    ogs_nas_5gs_mobile_identity_suci_t mobile_identity_suci;
    test_ue_t *test_ue = NULL;
    test_sess_t *sess = NULL;
    test_bearer_t *bearer = NULL;



    bson_t *doc = NULL;

    /* Setup Test UE & Session Context */
    memset(&mobile_identity_suci, 0, sizeof(mobile_identity_suci));

    mobile_identity_suci.h.supi_format = OGS_NAS_5GS_SUPI_FORMAT_IMSI;
    mobile_identity_suci.h.type = OGS_NAS_5GS_MOBILE_IDENTITY_SUCI;
    mobile_identity_suci.routing_indicator1 = 0;
    mobile_identity_suci.routing_indicator2 = 0xf;
    mobile_identity_suci.routing_indicator3 = 0xf;
    mobile_identity_suci.routing_indicator4 = 0xf;
    mobile_identity_suci.protection_scheme_id = OGS_PROTECTION_SCHEME_NULL;
    mobile_identity_suci.home_network_pki_value = 0;

    test_ue = test_ue_add_by_suci(&mobile_identity_suci, "0000203191");
    ogs_assert(test_ue);

    test_ue->e_cgi.cell_id = 0x1079baf0;
    test_ue->nas.ksi = OGS_NAS_KSI_NO_KEY_IS_AVAILABLE;
    test_ue->nas.value = OGS_NAS_ATTACH_TYPE_COMBINED_EPS_IMSI_ATTACH;

    test_ue->k_string = "465b5ce8b199b49faa5f0a2ee238a6bc";
    test_ue->opc_string = "e8ed289deba952e4283b54e88e6183ca";
    if(test_external_sip) {
        test_ue->opc_string="cd63cb71954a9f4e48a5994e37a02baf";
        ogs_assert(!strcmp(test_ue->supi,"imsi-460880000021319"));
        test_ue->e_cgi.cell_id=0x54f6401;
    }

    sess = test_sess_add_by_apn(test_ue, test_dnn, OGS_GTP2_RAT_TYPE_EUTRAN);
    ogs_assert(sess);

    /* eNB connects to MME */
    s1ap = tests1ap_client(AF_INET);
    ABTS_PTR_NOTNULL(tc, s1ap);

    /* eNB connects to SGW */
    if(test_external_sip) {
        ogs_sockaddr_t *addr=NULL;
        ogs_assert(ogs_copyaddrinfo(&addr,test_self()->gnb1_addr)==OGS_OK);
        ogs_assert(addr->ogs_sa_family==AF_INET && addr->sin.sin_addr.s_addr==inet_addr("127.0.0.90"));
        gtpu=ogs_socknode_new(addr); /* Packet broker, not this control fixture, owns the real UDP socket. */
    } else gtpu = test_gtpu_server(1, AF_INET);
    ABTS_PTR_NOTNULL(tc, gtpu);

    /* Send S1-Setup Reqeust */
    sendbuf = test_s1ap_build_s1_setup_request(
            S1AP_ENB_ID_PR_macroENB_ID, 0x54f64);
    ABTS_PTR_NOTNULL(tc, sendbuf);
    rv = testenb_s1ap_send(s1ap, sendbuf);
    ABTS_INT_EQUAL(tc, OGS_OK, rv);

    /* Receive S1-Setup Response */
    recvbuf = testenb_s1ap_read(s1ap);
    ABTS_PTR_NOTNULL(tc, recvbuf);
    tests1ap_recv(NULL, recvbuf);

    /********** Insert Subscriber in Database */
    if(!test_external_sip) {
        doc = n26_subscription(test_ue);
        ABTS_PTR_NOTNULL(tc, doc);
        ABTS_INT_EQUAL(tc, OGS_OK, test_db_insert_ue(test_ue, doc));
    }

    /* Send Attach Request */
    memset(&sess->pdn_connectivity_param,
            0, sizeof(sess->pdn_connectivity_param));
    sess->pdn_connectivity_param.eit = 1;
    sess->pdn_connectivity_param.request_type =
        OGS_NAS_EPS_REQUEST_TYPE_INITIAL;
    esmbuf = testesm_build_pdn_connectivity_request(
            sess, false, OGS_NAS_EPS_PDN_TYPE_IPV4);
    ABTS_PTR_NOTNULL(tc, esmbuf);

    memset(&test_ue->attach_request_param,
            0, sizeof(test_ue->attach_request_param));
    test_ue->attach_request_param.drx_parameter = 1;
    test_ue->attach_request_param.ms_network_capability = 1;
    test_ue->attach_request_param.tmsi_status = 1;
    test_ue->attach_request_param.mobile_station_classmark_2 = 1;
    test_ue->attach_request_param.ue_usage_setting = 1;
    emmbuf = testemm_build_attach_request(test_ue, esmbuf, true, false);
    ABTS_PTR_NOTNULL(tc, emmbuf);

    memset(&test_ue->initial_ue_param, 0, sizeof(test_ue->initial_ue_param));
    sendbuf = test_s1ap_build_initial_ue_message(
            test_ue, emmbuf, S1AP_RRC_Establishment_Cause_mo_Signalling, false);
    ABTS_INT_EQUAL(tc, OGS_OK, rv);
    rv = testenb_s1ap_send(s1ap, sendbuf);
    ABTS_INT_EQUAL(tc, OGS_OK, rv);

    /* Receive Authentication Request */
    recvbuf = testenb_s1ap_read(s1ap);
    ABTS_PTR_NOTNULL(tc, recvbuf);
    tests1ap_recv(test_ue, recvbuf);

    /* Send Authentication response */
    emmbuf = testemm_build_authentication_response(test_ue);
    ABTS_PTR_NOTNULL(tc, emmbuf);
    sendbuf = test_s1ap_build_uplink_nas_transport(test_ue, emmbuf);
    ABTS_PTR_NOTNULL(tc, sendbuf);
    rv = testenb_s1ap_send(s1ap, sendbuf);
    ABTS_INT_EQUAL(tc, OGS_OK, rv);

    /* Receive Security mode Command */
    recvbuf = testenb_s1ap_read(s1ap);
    ABTS_PTR_NOTNULL(tc, recvbuf);
    tests1ap_recv(test_ue, recvbuf);

    /* Send Security mode complete */
    test_ue->mobile_identity_imeisv_presence = true;
    emmbuf = testemm_build_security_mode_complete(test_ue);
    if (getenv("N26_TEST_AMF_TARGET_NAS_RELEASE")) {
        amf_nas_source_smc_count = (test_ue->ul_count - 1) & 0xffffff;
        amf_nas_source_count_known = true;
    }
    ABTS_PTR_NOTNULL(tc, emmbuf);
    sendbuf = test_s1ap_build_uplink_nas_transport(test_ue, emmbuf);
    ABTS_PTR_NOTNULL(tc, sendbuf);
    rv = testenb_s1ap_send(s1ap, sendbuf);
    ABTS_INT_EQUAL(tc, OGS_OK, rv);

    /* Receive ESM Information Request */
    recvbuf = testenb_s1ap_read(s1ap);
    ABTS_PTR_NOTNULL(tc, recvbuf);
    tests1ap_recv(test_ue, recvbuf);

    /* Send ESM Information Response */
    sess->esm_information_param.epco = 1;
    esmbuf = eps_info(sess);
    ABTS_PTR_NOTNULL(tc, esmbuf);
    sendbuf = test_s1ap_build_uplink_nas_transport(test_ue, esmbuf);
    ABTS_PTR_NOTNULL(tc, sendbuf);
    rv = testenb_s1ap_send(s1ap, sendbuf);
    ABTS_INT_EQUAL(tc, OGS_OK, rv);

    /* Receive Initial Context Setup Request +
     * Attach Accept +
     * Activate Default Bearer Context Request */
    recvbuf = testenb_s1ap_read(s1ap);
    ABTS_PTR_NOTNULL(tc, recvbuf);
    if (getenv("N26_TEST_AMF_TARGET_NAS_RELEASE"))
        amf_nas_check_source_key(test_ue, recvbuf);
    tests1ap_recv(test_ue, recvbuf);

    /* Send UE Capability Info Indication */
    sendbuf = tests1ap_build_ue_radio_capability_info_indication(test_ue);
    ABTS_PTR_NOTNULL(tc, sendbuf);
    rv = testenb_s1ap_send(s1ap, sendbuf);
    ABTS_INT_EQUAL(tc, OGS_OK, rv);

    /* Send Initial Context Setup Response */
    sendbuf = test_s1ap_build_initial_context_setup_response(test_ue);
    ABTS_PTR_NOTNULL(tc, sendbuf);
    rv = testenb_s1ap_send(s1ap, sendbuf);
    ABTS_INT_EQUAL(tc, OGS_OK, rv);

    /* Send Attach Complete + Activate default EPS bearer cotext accept */
    test_ue->nr_cgi.cell_id = 0x1234502;
    bearer = test_bearer_find_by_ue_ebi(test_ue, 5);
    ogs_assert(bearer);
    esmbuf = testesm_build_activate_default_eps_bearer_context_accept(
            bearer, false);
    ABTS_PTR_NOTNULL(tc, esmbuf);
    emmbuf = testemm_build_attach_complete(test_ue, esmbuf);
    ABTS_PTR_NOTNULL(tc, emmbuf);
    sendbuf = test_s1ap_build_uplink_nas_transport(test_ue, emmbuf);
    ABTS_PTR_NOTNULL(tc, sendbuf);
    rv = testenb_s1ap_send(s1ap, sendbuf);
    ABTS_INT_EQUAL(tc, OGS_OK, rv);

    /* Receive EMM information */
    recvbuf = testenb_s1ap_read(s1ap);
    ABTS_PTR_NOTNULL(tc, recvbuf);
    tests1ap_recv(test_ue, recvbuf);

    if(test_external_sip) {
        if(test_original_sip && getenv("N26_TEST_CONNECTED_DUAL"))connected_dual_eps_pdn(tc,test_ue,s1ap,gtpu);
        sip_external_eps_driver(tc,test_ue,sess,s1ap,gtpu,false);
        testenb_s1ap_close(s1ap);test_gtpu_close(gtpu);test_ue_remove(test_ue);return;
    }
    if(getenv("N26_TEST_CONNECTED_DUAL"))connected_dual_eps_pdn(tc,test_ue,s1ap,gtpu);
    policy_signal_probe(tc, sess->ue_ip.addr);
    if (test_eps_voice) {
        struct pollfd fd = {s1ap->sock->fd, POLLIN, 0};
        int i, release_wait_ms = 5000;
        if (getenv("N7_FAULT_MODE"))
            release_wait_ms = ogs_time_to_msec(
                ogs_local_conf()->time.message.sbi.client_wait_duration +
                ogs_local_conf()->time.message.pfcp.t1_response_duration *
                (ogs_local_conf()->time.message.pfcp.n1_response_rcount + 1) +
                ogs_local_conf()->time.message.pfcp.t1_holding_duration);
        if (!getenv("N26_TEST_CONNECTED_PREPARATION")) policy_api_probe(tc, test_ue);
        policy_eps_voice_probe(tc, test_ue, sess, s1ap, gtpu);
        if(getenv("N26_TEST_SMF_NATIVE_COMMIT") && !getenv("N26_TEST_AMF_TARGET_RAN_REJECT")) {
            /* Source-only cleanup and target PDU release have explicit
             * subcase paths; an ordinary EPS detach must not substitute for
             * either step after the access commit. */
            if(getenv("N26_TEST_AMF_TARGET_WIRE")) {
                if(getenv("N26_TEST_AMF_TARGET_NAS_RELEASE"))
                    fprintf(stderr,"AMF_TARGET_NAS: positive registration/release subcase finished; full RRC/SIP continuity NOT accepted\n");
                else fprintf(stderr,"AMF_TARGET_WIRE: finished; target session retained, full UE/RRC/SIP release NOT accepted\n");
            } else if(getenv("N26_TEST_TARGET_PDU_RELEASE")) {
                ABTS_INT_EQUAL(tc,OGS_OK,test_db_remove_ue(test_ue));
                fprintf(stderr,"N26_TARGET_RELEASE: resource release subcase finished; real target AMF/UE/SIP continuity NOT accepted\n");
            } else if(getenv("N26_TEST_SOURCE_WIRE_CLEANUP"))
                fprintf(stderr,"N26_SOURCE_WIRE: source cleanup subcase finished; target PDU/SIP release NOT accepted\n");
            else fprintf(stderr,"SMF_NATIVE_COMMIT: boundary test finished; source release and original SIP continuity NOT accepted\n");
            testenb_s1ap_close(s1ap);test_gtpu_close(gtpu);test_ue_remove(test_ue);
            return;
        }
        sendbuf = test_s1ap_build_uplink_nas_transport(test_ue,
                testemm_build_detach_request(test_ue, 1, true, false));
        ogs_assert(testenb_s1ap_send(s1ap, sendbuf) == OGS_OK);
        for (i = 0; i < 4; i++) {
            ogs_assert(poll(&fd, 1, release_wait_ms) == 1);
            recvbuf = testenb_s1ap_read(s1ap); ogs_assert(recvbuf); tests1ap_recv(test_ue, recvbuf);
            if (test_ue->s1ap_procedure_code == S1AP_ProcedureCode_id_UEContextRelease) break;
        }
        ogs_assert(i < 4);
        sendbuf = test_s1ap_build_ue_context_release_complete(test_ue);
        ogs_assert(testenb_s1ap_send(s1ap, sendbuf) == OGS_OK);
        ogs_msleep(100);
        if (getenv("N7_FAULT_MODE")) fault_hold(tc);
        ABTS_INT_EQUAL(tc, OGS_OK, test_db_remove_ue(test_ue));
        if(getenv("N26_TEST_AMF_TARGET_RAN_REJECT"))
            fprintf(stderr,"AMF_TARGET_CANCEL: ordinary source NAS detach and S1 release complete; checkpoint before producer shutdown\n");
        testenb_s1ap_close(s1ap); test_gtpu_close(gtpu); test_ue_remove(test_ue);
        return;
    }
    {
        test_ue_t *nr = test_ue_add_by_suci(&mobile_identity_suci, "0000203191");
        test_sess_t *nr_sess = test_sess_add_by_dnn_and_psi(nr, test_dnn, 5);
        ogs_socknode_t *ngap = testngap_client(1, AF_INET);
        nr->k_string = test_ue->k_string; nr->opc_string = test_ue->opc_string;
        memcpy(nr->k, test_ue->k, sizeof(nr->k));
        memcpy(nr->opc, test_ue->opc, sizeof(nr->opc));
        nr->nr_cgi.cell_id = 0x40001;
        nr->ue_security_capability.eutra_ea = nr->ue_security_capability.eutra_ia = 0xf0;
        nr_sess->ue_ip = sess->ue_ip;
        sendbuf = testngap_build_ng_setup_request(0x4000, 22);
        ogs_assert(testgnb_ngap_send(ngap, sendbuf) == OGS_OK);
        recvbuf = testgnb_ngap_read(ngap); ogs_assert(recvbuf); testngap_recv(nr, recvbuf);
        ping(tc, gtpu, bearer);
        tcp_begin(tc, gtpu, bearer);
        lte_to_nr(tc, test_ue, sess, nr, nr_sess, ngap, gtpu, s1ap);
        if (!test_eps_import_fault)
            tcp_end(gtpu, test_qos_flow_find_by_qfi(nr_sess, 1));
        if (test_nr_voice) nr_pressure_drain(tc,nr,ngap);
        test_db_remove_ue(nr);
        testgnb_ngap_close(ngap); test_gtpu_close(gtpu); test_ue_remove(nr);
        fprintf(stderr, "N26 native EPS origin: PCO PSI/QoS and retained TCP verified\n");
    }
}
