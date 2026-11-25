/* SPDX-License-Identifier: AGPL-3.0-or-later */
static void access_expect_setup(abts_case *tc, ogs_pkbuf_t *packet, uint8_t psi)
{
    ogs_ngap_message_t message;
    NGAP_PDUSessionResourceSetupRequest_t *request;
    int i, found = 0;
    memset(&message, 0, sizeof(message));
    ogs_assert(ogs_ngap_decode(&message, packet) == OGS_OK);
    ogs_assert(message.present == NGAP_NGAP_PDU_PR_initiatingMessage);
    ogs_assert(message.choice.initiatingMessage->procedureCode == NGAP_ProcedureCode_id_PDUSessionResourceSetup);
    request = message.choice.initiatingMessage->value.choice.PDUSessionResourceSetupRequest;
    for (i = 0; i < OGS_ASN_LIST_COUNT(request->protocolIEs); i++) {
        NGAP_PDUSessionResourceSetupRequestIEs_t *ie = OGS_ASN_LIST_GET(request->protocolIEs, i);
        if (ie->id == NGAP_ProtocolIE_ID_id_PDUSessionResourceSetupListSUReq) {
            NGAP_PDUSessionResourceSetupListSUReq_t *list = ie->value.choice.PDUSessionResourceSetupListSUReq;
            NGAP_PDUSessionResourceSetupItemSUReq_t *item;
            ogs_assert(OGS_ASN_LIST_COUNT(list) == 1);
            item = OGS_ASN_LIST_GET(list, 0);
            ABTS_INT_EQUAL(tc, psi, item->pDUSessionID);
            ogs_assert(item->pDUSessionID == psi);
            found++;
        }
    }
    ogs_assert(found == 1);
    ogs_ngap_free(&message);
}

static void access_lifecycle_probe(abts_case *tc, test_ue_t *ue,
        ogs_socknode_t *ngap, ogs_socknode_t *gtpu)
{
    test_ue_t old = *ue;
    test_sess_t *ctnet = test_sess_find_by_psi(ue, 5);
    test_sess_t *ims = test_sess_find_by_psi(ue, 6);
    ogs_pkbuf_t *inner, *p;
    struct sockaddr_in destination;
    struct pollfd control = {ngap->sock->fd, POLLIN, 0};
    struct pollfd user = {gtpu->sock->fd, POLLIN, 0};
    const char payload[] = "passive-IMS-downlink-no-UE-uplink";
    int fd, i;
    bool late_release = getenv("N26_TEST_LATE_RELEASE") != NULL;
    uint32_t old_teid;
    ogs_assert(ctnet && ims);

    ue->nas.registration.value = OGS_NAS_5GS_REGISTRATION_TYPE_MOBILITY_UPDATING;
    memset(&ue->registration_request_param, 0, sizeof(ue->registration_request_param));
    ue->registration_request_param.uplink_data_status = 1;
    ue->registration_request_param.psimask.uplink_data_status = 1u << ctnet->psi;
    inner = testgmm_build_registration_request(ue, NULL, false, false);
    memset(&ue->registration_request_param, 0, sizeof(ue->registration_request_param));
    ue->registration_request_param.guti = 1;
    p = testgmm_build_registration_request(ue, inner, true, false);
    p = testngap_build_initial_ue_message(ue, p,
            NGAP_RRCEstablishmentCause_mo_Signalling, true, true);
    ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    /* Old and new NGAP identifiers are kept separate throughout the test. */
    ogs_assert(poll(&control, 1, 5000) == 1);
    p = testgnb_ngap_read(ngap); ogs_assert(p); testngap_recv(&old, p);
    ABTS_INT_EQUAL(tc, NGAP_ProcedureCode_id_UEContextRelease, old.ngap_procedure_code);
    if (!late_release) {
        p = testngap_build_ue_context_release_complete(&old);
        ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    }
    ogs_assert(poll(&control, 1, 5000) == 1);
    p = testgnb_ngap_read(ngap); ogs_assert(p); testngap_recv(ue, p);
    ABTS_INT_EQUAL(tc, NGAP_ProcedureCode_id_InitialContextSetup, ue->ngap_procedure_code);
    ABTS_INT_EQUAL(tc, OGS_NAS_5GS_REGISTRATION_ACCEPT, ue->gmm_message_type);

    /* Respond only for the requested ctnet resource, never silently restore ims. */
    ctnet->gnb_n3_teid += 0x100;
    ogs_list_remove(&ue->sess_list, ims);
    p = testngap_build_initial_context_setup_response(ue, true);
    ogs_list_add(&ue->sess_list, ims);
    ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    p = testngap_build_uplink_nas_transport(ue, testgmm_build_registration_complete(ue));
    ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    /* Configuration update is permitted, but no proactive IMS packets are sent. */
    if (poll(&control, 1, 300) == 1) {
        p = testgnb_ngap_read(ngap); ogs_assert(p); testngap_recv(ue, p);
    }
    ping(tc, gtpu, test_qos_flow_find_by_qfi(ctnet, 1));
    if (late_release) {
        /* The new ctnet tunnel is already carrying traffic. Retiring the
         * old context must leave it active while retiring only old ims. */
        p = testngap_build_ue_context_release_complete(&old);
        ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
        ogs_msleep(150);
        ping(tc, gtpu, test_qos_flow_find_by_qfi(ctnet, 1));
    }
    old_teid = ims->gnb_n3_teid;
    fd = socket(AF_INET, SOCK_DGRAM, 0); ogs_assert(fd >= 0);
    memset(&destination, 0, sizeof(destination));
    destination.sin_family = AF_INET;
    destination.sin_addr.s_addr = ims->ue_ip.addr;
    destination.sin_port = htobe16(6000);
    ogs_assert(sendto(fd, payload, sizeof(payload), 0,
                (struct sockaddr *)&destination, sizeof(destination)) == sizeof(payload));
    close(fd);
    /* A stale FAR sends GTP-U to the old TEID and never produces this N2 setup. */
    i = poll(&control, 1, 5000);
    ABTS_INT_EQUAL(tc, 1, i);
    if (i != 1) {
        fprintf(stderr, "FUSION: passive IMS recovery FAILED: no network-triggered N2 setup\n");
        return;
    }
    p = testgnb_ngap_read(ngap); ogs_assert(p);
    access_expect_setup(tc, p, ims->psi);
    testngap_recv(ue, p);
    ABTS_INT_EQUAL(tc, NGAP_ProcedureCode_id_PDUSessionResourceSetup, ue->ngap_procedure_code);
    ims->gnb_n3_teid = old_teid + 0x200;
    p = testngap_sess_build_pdu_session_resource_setup_response(ims);
    ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    for (i = 0; i < 12; i++) {
        ogs_gtp2_header_desc_t header;
        int length;
        ogs_assert(poll(&user, 1, 3000) == 1);
        p = test_gtpu_read(gtpu); ogs_assert(p);
        memset(&header, 0, sizeof(header));
        length = ogs_gtpu_parse_header(&header, p);
        ABTS_TRUE(tc, header.teid != old_teid);
        if (length > 0 && p->len >= (unsigned int)length + 28 + sizeof(payload) &&
            !memcmp(p->data + length + 28, payload, sizeof(payload))) {
            ABTS_INT_EQUAL(tc, ims->gnb_n3_teid, header.teid);
            ogs_pkbuf_free(p);
            break;
        }
        ogs_pkbuf_free(p);
    }
    ABTS_TRUE(tc, i < 12);
    ping(tc, gtpu, test_qos_flow_find_by_qfi(ims, 1));
    fprintf(stderr, "FUSION: retired N2 (%s release), ctnet-only restore, passive IMS N2/new-TEID recovery PASS\n",
            late_release ? "late old" : "early old");
}
