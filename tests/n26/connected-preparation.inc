/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* First preparation boundary only: established source + active GBR, registered
 * target RAN, inter-system Handover Required. This is not full HO/media PASS. */
typedef struct connected_reject_peer_s {
    ogs_sock_t *socket;
    bool received, valid;
    ogs_pkbuf_t *pdn;
} connected_reject_peer_t;
static ogs_pkbuf_t *native_preparation_pdn;

/* Deliberate capability rejection from a test peer. This verifies the real
 * MME source boundary; it never stands in for a successful target AMF. */
static void connected_reject_peer(void *data)
{
    connected_reject_peer_t *peer = data;
    struct pollfd fd = {peer->socket->fd, POLLIN, 0};
    ogs_sockaddr_t from;
    ogs_pkbuf_t *packet;
    ogs_gtp2_message_t *message;
    ogs_gtp2_forward_relocation_request_t *req;
    ogs_gtp2_f_teid_t sender;
    ogs_gtp2_bearer_qos_t qos;
    uint8_t header[12], response[18];
    uint16_t length = htobe16(14);
    ssize_t size;
    if (poll(&fd,1,4000)!=1) return;
    packet = ogs_pkbuf_alloc(NULL,OGS_MAX_SDU_LEN); ogs_assert(packet);
    size = ogs_recvfrom(peer->socket->fd,ogs_pkbuf_put(packet,OGS_MAX_SDU_LEN),OGS_MAX_SDU_LEN,0,&from);
    if (size < 12) { ogs_pkbuf_free(packet); return; }
    ogs_pkbuf_trim(packet,size); memcpy(header,packet->data,12);
    message = ogs_calloc(1,sizeof(*message)); ogs_assert(message);
    if (ogs_gtp2_parse_msg(message,packet)!=OGS_OK || message->h.type!=OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE) goto done;
    peer->received=true; req=&message->forward_relocation_request;
    if (!req->sender_s_f_teid_for_control_plane.presence || req->sender_s_f_teid_for_control_plane.len!=9 ||
        !req->mme_sgsn_amf_ue_eps_pdn_connections[0].bearer_contexts[1].presence ||
        !req->mme_sgsn_amf_ue_eps_pdn_connections[0].bearer_contexts[1].tft.presence ||
        ogs_gtp2_parse_bearer_qos(&qos,&req->mme_sgsn_amf_ue_eps_pdn_connections[0].bearer_contexts[1].bearer_level_qos)!=GTP2_BEARER_QOS_LEN ||
        qos.qci!=1 || qos.ul_gbr!=64000 || qos.dl_gbr!=64000) goto done;
    memcpy(&sender,req->sender_s_f_teid_for_control_plane.data,9);
    if(getenv("N26_TEST_SMF_NATIVE_PREPARE_CANCEL")) {
        peer->pdn=ogs_gtp2_n26_pack_pdn(&req->mme_sgsn_amf_ue_eps_pdn_connections[0]);
        if(!peer->pdn) goto done;
    }
    memcpy(response,header,12); response[1]=OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE;
    memcpy(response+2,&length,2); memcpy(response+4,&sender.teid,4);
    response[12]=OGS_GTP2_CAUSE_TYPE; response[13]=0; response[14]=2;
    response[15]=0; response[16]=OGS_GTP2_CAUSE_SERVICE_NOT_SUPPORTED; response[17]=0;
    if (ogs_sendto(peer->socket->fd,response,sizeof(response),0,&from)==sizeof(response)) peer->valid=true;
done:
    ogs_free(message); ogs_pkbuf_free(packet);
}

static ogs_pkbuf_t *connected_required(test_ue_t *ue, bool to_eps)
{
    ogs_pkbuf_t *packet, *result;
    unsigned i;
    if (to_eps) {
        ogs_ngap_message_t message = {0};
        NGAP_HandoverRequired_t *required;
        packet = testngap_build_handover_required(ue, NGAP_HandoverType_fivegs_to_eps,
            0x4000, 22, NGAP_Cause_PR_radioNetwork,
            NGAP_CauseRadioNetwork_handover_desirable_for_radio_reason, false);
        ogs_assert(packet && ogs_ngap_decode(&message, packet) == OGS_OK);
        ogs_pkbuf_free(packet);
        required = message.choice.initiatingMessage->value.choice.HandoverRequired;
        for (i = 0; i < OGS_ASN_LIST_COUNT(required->protocolIEs); i++) {
            NGAP_HandoverRequiredIEs_t *ie = OGS_ASN_LIST_GET(required->protocolIEs, i);
            NGAP_TargetID_t *id;
            NGAP_TargeteNB_ID_t *target;
            if (ie->id != NGAP_ProtocolIE_ID_id_TargetID) continue;
            id = ie->value.choice.TargetID;
            ASN_STRUCT_RESET(asn_DEF_NGAP_TargetID, id);
            id->present = NGAP_TargetID_PR_targeteNB_ID;
            id->choice.targeteNB_ID = target = CALLOC(1, sizeof(*target));
            target->globalENB_ID = CALLOC(1, sizeof(*target->globalENB_ID));
            target->globalENB_ID->ngENB_ID = CALLOC(1, sizeof(*target->globalENB_ID->ngENB_ID));
            target->globalENB_ID->ngENB_ID->present = NGAP_NgENB_ID_PR_macroNgENB_ID;
            ogs_asn_uint32_to_BIT_STRING(0x54f64, 20,
                &target->globalENB_ID->ngENB_ID->choice.macroNgENB_ID);
            ogs_asn_buffer_to_OCTET_STRING(&ue->nr_tai.plmn_id, 3, &target->globalENB_ID->pLMNIdentity);
            target->selected_EPS_TAI = CALLOC(1, sizeof(*target->selected_EPS_TAI));
            ogs_asn_buffer_to_OCTET_STRING(&ue->nr_tai.plmn_id, 3, &target->selected_EPS_TAI->pLMNIdentity);
            ogs_asn_uint16_to_OCTET_STRING(ue->e_tai.tac, &target->selected_EPS_TAI->ePS_TAC);
        }
        result = ogs_ngap_encode(&message);
    } else {
        ogs_s1ap_message_t message = {0};
        S1AP_HandoverRequired_t *required;
        packet = test_s1ap_build_handover_required(ue, S1AP_HandoverType_eps_to_5gs,
            S1AP_ENB_ID_PR_macroENB_ID, 0x54f64, S1AP_Cause_PR_radioNetwork,
            S1AP_CauseRadioNetwork_handover_desirable_for_radio_reason);
        ogs_assert(packet && ogs_s1ap_decode(&message, packet) == OGS_OK);
        ogs_pkbuf_free(packet);
        required = message.choice.initiatingMessage->value.choice.HandoverRequired;
        for (i = 0; i < OGS_ASN_LIST_COUNT(required->protocolIEs); i++) {
            S1AP_HandoverRequiredIEs_t *ie = OGS_ASN_LIST_GET(required->protocolIEs, i);
            S1AP_TargetID_t *id;
            S1AP_TargetNgRanNode_ID_t *target;
            S1AP_Global_GNB_ID_t *gnb;
            if (ie->id != S1AP_ProtocolIE_ID_id_TargetID) continue;
            id = ie->value.choice.TargetID;
            ASN_STRUCT_RESET(asn_DEF_S1AP_TargetID, id);
            id->present = S1AP_TargetID_PR_targetgNgRanNode_ID;
            id->choice.targetgNgRanNode_ID = target = CALLOC(1, sizeof(*target));
            target->global_RAN_NODE_ID = CALLOC(1, sizeof(*target->global_RAN_NODE_ID));
            target->global_RAN_NODE_ID->present = S1AP_Global_RAN_NODE_ID_PR_gNB;
            target->global_RAN_NODE_ID->choice.gNB = CALLOC(1, sizeof(*target->global_RAN_NODE_ID->choice.gNB));
            target->global_RAN_NODE_ID->choice.gNB->global_gNB_ID = gnb = CALLOC(1, sizeof(*gnb));
            ogs_asn_buffer_to_OCTET_STRING(&ue->e_tai.plmn_id, 3, &gnb->pLMN_Identity);
            gnb->gNB_ID = CALLOC(1, sizeof(*gnb->gNB_ID));
            gnb->gNB_ID->present = S1AP_GNB_Identity_PR_gNB_ID;
            ogs_asn_uint32_to_BIT_STRING(test_original_sip ? 0x6800 : 0x4000, 22, &gnb->gNB_ID->choice.gNB_ID);
            target->selected_TAI = CALLOC(1, sizeof(*target->selected_TAI));
            ogs_asn_buffer_to_OCTET_STRING(&ue->e_tai.plmn_id, 3, &target->selected_TAI->pLMNidentity);
            ogs_asn_uint24_to_OCTET_STRING(ue->nr_tai.tac, &target->selected_TAI->fiveGSTAC);
        }
        result = ogs_s1ap_encode(&message);
    }
    ogs_assert(result);
    return result;
}

#include "nr-target-sgw.inc"
static void connected_preparation_probe(abts_case *tc, test_ue_t *ue,
        ogs_socknode_t *source, bool to_eps)
{
    ogs_socknode_t *target;
    ogs_pkbuf_t *packet;
    struct pollfd fd[2];
    bool reached = false;
    bool rejected = false;
    connected_reject_peer_t peer = {0};
    ogs_thread_t *worker = NULL;
    if (getenv("N26_TEST_MME_REJECT_PEER")) {
        ogs_sockaddr_t *address = NULL;
        ogs_assert(!to_eps && ogs_getaddrinfo(&address,AF_INET,"127.0.0.122",2123,0)==OGS_OK);
        peer.socket=ogs_udp_server(address,NULL); ogs_freeaddrinfo(address); ogs_assert(peer.socket);
        worker=ogs_thread_create(connected_reject_peer,&peer); ogs_assert(worker);
    }
    /* Register the target RAN before asking the source CN to relocate. */
    if (to_eps) {
        target = tests1ap_client(AF_INET); ogs_assert(target);
        packet = test_s1ap_build_s1_setup_request(S1AP_ENB_ID_PR_macroENB_ID, 0x54f64);
        ogs_assert(testenb_s1ap_send(target, packet) == OGS_OK);
        packet = testenb_s1ap_read(target); ogs_assert(packet); tests1ap_recv(NULL, packet);
    } else {
        target = testngap_client(1, AF_INET); ogs_assert(target);
        packet = testngap_build_ng_setup_request(0x4000, 22);
        ogs_assert(testgnb_ngap_send(target, packet) == OGS_OK);
        packet = testgnb_ngap_read(target); ogs_assert(packet);
        {
            ogs_ngap_message_t setup = {0};
            ogs_assert(ogs_ngap_decode(&setup, packet) == OGS_OK &&
                setup.present == NGAP_NGAP_PDU_PR_successfulOutcome &&
                setup.choice.successfulOutcome->procedureCode == NGAP_ProcedureCode_id_NGSetup);
            ogs_ngap_free(&setup); ogs_pkbuf_free(packet);
        }
    }
    packet = connected_required(ue, to_eps);
    ogs_assert((to_eps ? testgnb_ngap_send(source, packet) : testenb_s1ap_send(source, packet)) == OGS_OK);
    fd[0].fd = source->sock->fd; fd[1].fd = target->sock->fd;
    fd[0].events = fd[1].events = POLLIN; fd[0].revents = fd[1].revents = 0;
    if (poll(fd, 2, ogs_time_to_msec(ogs_local_conf()->time.message.sbi.client_wait_duration*2)) > 0) {
        if (fd[1].revents & POLLIN) {
            if (to_eps) {
                ogs_s1ap_message_t message = {0};
                packet = testenb_s1ap_read(target); ogs_assert(packet);
                ogs_assert(ogs_s1ap_decode(&message, packet) == OGS_OK);
                reached = message.present == S1AP_S1AP_PDU_PR_initiatingMessage &&
                    message.choice.initiatingMessage->procedureCode == S1AP_ProcedureCode_id_HandoverResourceAllocation;
                ogs_s1ap_free(&message);
                if(reached && getenv("N26_TEST_NR_TARGET_RAN_REJECT")) {
                    ogs_pkbuf_t *reject=reverse_target_reject(packet,ue);ogs_assert(testenb_s1ap_send(target,reject)==OGS_OK);
                    fd[0].revents=0;ogs_assert(poll(&fd[0],1,ogs_time_to_msec(ogs_local_conf()->time.message.sbi.client_wait_duration))==1);
                }
                ogs_pkbuf_free(packet);
            } else {
                ogs_ngap_message_t message = {0};
                packet = testgnb_ngap_read(target); ogs_assert(packet);
                ogs_assert(ogs_ngap_decode(&message, packet) == OGS_OK);
                reached = message.present == NGAP_NGAP_PDU_PR_initiatingMessage &&
                    message.choice.initiatingMessage->procedureCode == NGAP_ProcedureCode_id_HandoverResourceAllocation;
                ogs_ngap_free(&message); ogs_pkbuf_free(packet);
            }
        }
        if (fd[0].revents & POLLIN) {
            if (to_eps) { packet = testgnb_ngap_read(source); }
            else { packet = testenb_s1ap_read(source); }
            ogs_assert(packet);
            if (to_eps && getenv("N26_TEST_NR_SOURCE_REFUSAL")) {
                ogs_ngap_message_t message={0};
                ogs_assert(ogs_ngap_decode(&message,packet)==OGS_OK);
                rejected=message.present==NGAP_NGAP_PDU_PR_unsuccessfulOutcome &&
                    message.choice.unsuccessfulOutcome->procedureCode==NGAP_ProcedureCode_id_HandoverPreparation;
                ogs_ngap_free(&message);
            } else if (!to_eps) {
                ogs_s1ap_message_t message = {0};
                ogs_assert(ogs_s1ap_decode(&message,packet)==OGS_OK);
                rejected=message.present==S1AP_S1AP_PDU_PR_unsuccessfulOutcome &&
                    message.choice.unsuccessfulOutcome->procedureCode==S1AP_ProcedureCode_id_HandoverPreparation;
                ogs_s1ap_free(&message);
            }
            fprintf(stderr, "CONNECTED_PREPARATION: source returned before target preparation [%s] bytes[%u]\n",
                to_eps ? "NR-to-LTE" : "LTE-to-NR", packet->len);
            ogs_pkbuf_free(packet);
        }
    }
    fprintf(stderr, "CONNECTED_PREPARATION: %s active-GBR target-request=%d; full handover/media NOT accepted\n",
        to_eps ? "NR-to-LTE" : "LTE-to-NR", reached);
    if (worker) {
        ogs_thread_destroy(worker); ogs_sock_destroy(peer.socket);
        fprintf(stderr,"MME_SOURCE_BOUNDARY: request=%d GBR/TFT=%d S1-rejection=%d; successful target handover NOT tested\n",
            peer.received,peer.valid,rejected);
        ABTS_TRUE(tc,peer.received && peer.valid && rejected && !reached);
        if(getenv("N26_TEST_SMF_NATIVE_PREPARE_CANCEL")) {
            ogs_assert(!native_preparation_pdn && peer.pdn && peer.valid && rejected);
            native_preparation_pdn=peer.pdn; peer.pdn=NULL;
        }
        if(peer.pdn) ogs_pkbuf_free(peer.pdn);
    } else if (getenv("N26_TEST_MME_REAL_PEER_REJECTION")) {
        fprintf(stderr,"MME_REAL_PEER_BOUNDARY: S1-rejection=%d; successful target handover NOT tested\n",rejected);
        ABTS_TRUE(tc,rejected && !reached);
    } else if(to_eps && getenv("N26_TEST_NR_SOURCE_REFUSAL")) {
        fprintf(stderr,"NR_REVERSE_BOUNDARY: real source preparation failure received; successful target handover NOT tested\n");
        ABTS_TRUE(tc,rejected && (getenv("N26_TEST_NR_TARGET_RAN_REJECT") ? reached : !reached));
    } else ABTS_TRUE(tc, reached);
    if (to_eps) testenb_s1ap_close(target); else testgnb_ngap_close(target);
}
