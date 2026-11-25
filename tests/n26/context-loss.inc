/* Real process restart: the AMF retains URIs while SMF loses its contexts. */
#include <fcntl.h>
static void context_loss_probe(abts_case *tc, test_ue_t *ue,
        ogs_socknode_t *ngap, ogs_socknode_t *gtpu)
{
    const char *command[OGS_ARG_MAX];
    ogs_pkbuf_t *p, *inner;
    int i, round;
    p = testngap_build_ue_context_release_request(ue, NGAP_Cause_PR_radioNetwork,
            NGAP_CauseRadioNetwork_user_inactivity, true);
    ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    p = testgnb_ngap_read(ngap); ogs_assert(p); testngap_recv(ue, p);
    p = testngap_build_ue_context_release_complete(ue);
    ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    ogs_msleep(100);
    test_child_terminate_with_name("smf", 0);
    /* The replacement NF must not inherit the emulated gNB sockets. */
    ogs_assert(fcntl(ngap->sock->fd, F_SETFD, FD_CLOEXEC) == 0);
    ogs_assert(fcntl(gtpu->sock->fd, F_SETFD, FD_CLOEXEC) == 0);
    if (test_hr) {
        ogs_thread_destroy(hr_threads[2]); hr_threads[2] = NULL;
    } else ogs_msleep(200);
    for (i = 0; restart_argv[i]; i++) command[i] = restart_argv[i];
    command[i++] = "-k"; command[i++] = "0"; command[i] = NULL;
    restarted_smf = test_child_create("smf", 0, command);
    ogs_msleep(3000);
    /* UE omits PDU status. The AMF must initiate synchronization itself. */
    for (round = 0; round < 2; round++) {
        memset(&ue->service_request_param, 0, sizeof(ue->service_request_param));
        ue->service_request_param.uplink_data_status = 1;
        ue->service_request_param.psimask.uplink_data_status = (1u << 5) | (1u << 6);
        inner = testgmm_build_service_request(ue, OGS_NAS_SERVICE_TYPE_DATA, NULL, false, false);
        ue->service_request_param.uplink_data_status = 0;
        p = testgmm_build_service_request(ue, OGS_NAS_SERVICE_TYPE_DATA, inner, true, false);
        if (!round) p = testngap_build_initial_ue_message(ue, p,
                NGAP_RRCEstablishmentCause_mo_Signalling, true, true);
        else p = testngap_build_uplink_nas_transport(ue, p);
        ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
        p = testgnb_ngap_read(ngap); ogs_assert(p); testngap_recv(ue, p);
        ABTS_INT_EQUAL(tc, OGS_NAS_5GS_SERVICE_ACCEPT, ue->gmm_message_type);
        ABTS_TRUE(tc, ue->gmm_service_presence & OGS_NAS_5GS_SERVICE_ACCEPT_PDU_SESSION_STATUS_PRESENT);
        ABTS_INT_EQUAL(tc, 0, ue->pdu_session_status);
        ABTS_INT_EQUAL(tc, 0x6000, ue->pdu_session_reactivation_result);
        if (!round) {
            ABTS_INT_EQUAL(tc, NGAP_ProcedureCode_id_InitialContextSetup, ue->ngap_procedure_code);
            p = testngap_build_initial_context_setup_response(ue, false);
            ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
        }
        ogs_msleep(100);
    }
    test_sess_remove_all(ue);
    establish_pdu(tc, ue, ngap, gtpu, test_dnn, 5);
    establish_pdu(tc, ue, ngap, gtpu, "ims", 6);
    {
        test_sess_t *sess;
        ogs_list_for_each(&ue->sess_list, sess) {
            test_bearer_t *flow = test_qos_flow_find_by_qfi(sess, 1);
            tcp_begin(tc, gtpu, flow);
            tcp_exchange(tc, gtpu, flow, "new-session-after-SMF-context-loss");
            tcp_end(gtpu, flow);
        }
    }
    fprintf(stderr, "N26 context loss: typed 404 synchronized both PDU states, repeated Service Request and new dual-DNN TCP verified\n");
}
