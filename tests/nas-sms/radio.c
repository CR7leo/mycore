/* Exercise the 46088 isolated test network with two UEs and no PDU sessions. */
#include "test-app.h"

typedef struct {
    test_ue_t *ue;
    ogs_socknode_t *gnb;
} endpoint_t;

static void read_ng(endpoint_t *ep)
{
    ogs_pkbuf_t *p = testgnb_ngap_read(ep->gnb);
    ogs_assert(p);
    ep->ue->sms_len = 0;
    testngap_recv(ep->ue, p);
}

static void send_ng(endpoint_t *ep, ogs_pkbuf_t *p)
{
    ogs_assert(p);
    ogs_assert(testgnb_ngap_send(ep->gnb, p) == OGS_OK);
}

static void send_nas(endpoint_t *ep, ogs_pkbuf_t *p)
{
    send_ng(ep, testngap_build_uplink_nas_transport(ep->ue, p));
}

static void attach_user(endpoint_t *ep, const char *msin, const char *number, int cell,
        bool subscribed, bool expected_sms)
{
    ogs_nas_5gs_mobile_identity_suci_t id = {0};
    id.h.type = OGS_NAS_5GS_MOBILE_IDENTITY_SUCI;
    id.routing_indicator2 = id.routing_indicator3 = id.routing_indicator4 = 15;
    test_ue_t *ue = ep->ue = test_ue_add_by_suci(&id, (char *)msin);
    ogs_assert(ue && !strncmp(ue->imsi, "46088", 5));
    ue->k_string = "465b5ce8b199b49faa5f0a2ee238a6bc";
    ue->opc_string = "e8ed289deba952e4283b54e88e6183ca";
    ue->nr_cgi.cell_id = cell;
    ue->nas.registration.ksi = OGS_NAS_KSI_NO_KEY_IS_AVAILABLE;
    ue->nas.registration.follow_on_request = 1;
    ue->nas.registration.value = OGS_NAS_5GS_REGISTRATION_TYPE_INITIAL;

    bson_t *original = test_db_new_simple(ue);
    bson_t doc = BSON_INITIALIZER, numbers;
    bson_copy_to_excluding_noinit(original, &doc, "msisdn", NULL);
    BSON_APPEND_ARRAY_BEGIN(&doc, "msisdn", &numbers);
    BSON_APPEND_UTF8(&numbers, "0", number);
    bson_append_array_end(&doc, &numbers);
    if (subscribed) BSON_APPEND_BOOL(&doc, "sms_over_nas", true);
    ogs_assert(test_db_insert_ue(ue, &doc) == OGS_OK);
    bson_destroy(original);

    ep->gnb = testngap_client(1, AF_INET);
    ogs_assert(ep->gnb);
    send_ng(ep, testngap_build_ng_setup_request(cell, 22));
    read_ng(ep);
    ogs_pkbuf_t *initial = testgmm_build_registration_request(ue, NULL, false, false);
    ue->registration_request_param.gmm_capability = 1;
    ue->registration_request_param.requested_nssai = 1;
    ue->registration_request_param.update_type = 1;
    ogs_pkbuf_t *inner = testgmm_build_registration_request(ue, NULL, false, false);
    send_ng(ep, testngap_build_initial_ue_message(ue, initial,
        NGAP_RRCEstablishmentCause_mo_Signalling, false, true));
    read_ng(ep);
    ogs_assert(ue->gmm_message_type == OGS_NAS_5GS_AUTHENTICATION_REQUEST);
    send_nas(ep, testgmm_build_authentication_response(ue));
    read_ng(ep);
    ogs_assert(ue->gmm_message_type == OGS_NAS_5GS_SECURITY_MODE_COMMAND);
    send_nas(ep, testgmm_build_security_mode_complete(ue, inner));
    read_ng(ep);
    ogs_assert(ue->gmm_message_type == OGS_NAS_5GS_REGISTRATION_ACCEPT && ue->sms_allowed == expected_sms);
    send_ng(ep, testngap_build_initial_context_setup_response(ue, false));
    send_nas(ep, testgmm_build_registration_complete(ue));
    read_ng(ep);
    ogs_assert(ue->gmm_message_type == OGS_NAS_5GS_CONFIGURATION_UPDATE_COMMAND);
}

static void attach(endpoint_t *ep, const char *msin, const char *number, int cell)
{
    attach_user(ep, msin, number, cell, true, true);
}

static void send_cp(endpoint_t *ep, uint8_t *bytes, size_t len)
{
    ogs_nas_5gs_message_t msg = {0};
    msg.h.security_header_type = OGS_NAS_SECURITY_HEADER_INTEGRITY_PROTECTED_AND_CIPHERED;
    msg.h.extended_protocol_discriminator = msg.gmm.h.extended_protocol_discriminator =
        OGS_NAS_EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM;
    msg.gmm.h.message_type = OGS_NAS_5GS_UL_NAS_TRANSPORT;
    msg.gmm.ul_nas_transport.payload_container_type.value = OGS_NAS_PAYLOAD_CONTAINER_SMS;
    msg.gmm.ul_nas_transport.payload_container.length = len;
    msg.gmm.ul_nas_transport.payload_container.buffer = bytes;
    send_nas(ep, test_nas_5gs_security_encode(ep->ue, &msg));
}

static void submit_part(endpoint_t *mo, uint8_t last_digit, uint8_t part)
{
    /* One GSM-7 'A', destination +8619200000001/2, SC +12025550100. */
    uint8_t cp[] = {9,1,26, 0,0x33,0,7,0x91,0x21,0x20,0x55,0x05,0x01,0xf0,
                    15,1,0x23,13,0x91,0x68,0x91,0x02,0,0,0,0xf0,0,0,1,0x41,0,0,0,0,0,0,0};
    size_t length = 30;
    if (part) {
        uint8_t ud[] = {5,0,3,0x5f,2,part,0x4f,0x60};
        cp[15] = 0x61; /* TP-UDHI and TP-SRR */
        cp[16] += part;
        cp[27] = 8;
        cp[28] = sizeof(ud);
        memcpy(cp+29, ud, sizeof(ud));
        length = 29 + sizeof(ud);
    }
    cp[25] = 0xf0 | last_digit;
    cp[2] = length-3;
    cp[14] = length-15;
    if (getenv("NAS_SMS_MATRIX_GATE"))
        printf("TIME mo %lld\n", (long long)ogs_time_now());
    send_cp(mo, cp, length);
    bool accepted = false, acknowledged = false;
    int i;
    for (i = 0; i < 2; i++) {
        do { read_ng(mo); } while (mo->ue->ngap_procedure_code == NGAP_ProcedureCode_id_Paging);
        uint8_t *data = mo->ue->sms_buffer;
        if (mo->ue->sms_len == 2 && data[0] == 0x89 && data[1] == 4) acknowledged = true;
        else {
            ogs_assert(mo->ue->sms_len >= 5 && data[0] == 0x89 && data[1] == 1 &&
                    data[3] == 3 && data[4] == 0x33);
            uint8_t ack[] = {9,4};
            send_cp(mo, ack, sizeof(ack));
            accepted = true;
        }
    }
    ogs_assert(accepted && acknowledged);
}

static void submit(endpoint_t *mo, uint8_t digit)
{
    submit_part(mo, digit, 0);
}

static void receive_part(endpoint_t *mt, int part, bool status_report)
{
    do { read_ng(mt); } while (mt->ue->ngap_procedure_code == NGAP_ProcedureCode_id_Paging);
    uint8_t *data = mt->ue->sms_buffer;
    size_t len = mt->ue->sms_len;
    ogs_assert(len >= 8 && data[1] == 1 && data[3] == 1);
    if (status_report) {
        size_t tp = 8 + data[5];
        ogs_assert(tp+2 < len && (data[tp] & 3) == 2 &&
                data[tp+1] == 0x23+part && data[len-1] == 0);
    } else if (part) {
        uint8_t expected[] = {5,0,3,0x5f,2,part,0x4f,0x60};
        ogs_assert(len >= sizeof(expected) && !memcmp(data+len-sizeof(expected), expected, sizeof(expected)));
    } else {
        ogs_assert(data[len-1] == 0x41);
    }
    if (getenv("NAS_SMS_MATRIX_GATE"))
        printf("TIME mt %lld %d %d\n", (long long)ogs_time_now(), (data[0] >> 4) & 7, data[4]);
    uint8_t ti = data[0] ^ 0x80;
    uint8_t report[] = {ti,1,2,2,data[4]};
    uint8_t ack[] = {ti,4};
    send_cp(mt, ack, sizeof(ack));
    if (getenv("NAS_SMS_MATRIX_GATE"))
        printf("TIME rp %lld\n", (long long)ogs_time_now());
    send_cp(mt, report, sizeof(report));
    read_ng(mt);
    ogs_assert(mt->ue->sms_len == 2 && mt->ue->sms_buffer[1] == 4);

}

static void delivery(endpoint_t *ep)
{
    receive_part(ep, 0, false);
}

static void detach(endpoint_t *ep)
{
    send_nas(ep, testgmm_build_de_registration_request(ep->ue, 1, true, true));
    do { read_ng(ep); } while (ep->ue->ngap_procedure_code == NGAP_ProcedureCode_id_Paging);
    ogs_assert(ep->ue->ngap_procedure_code == NGAP_ProcedureCode_id_UEContextRelease);
    send_ng(ep, testngap_build_ue_context_release_complete(ep->ue));
    testgnb_ngap_close(ep->gnb);
}

static void initialize(const char *const argv[])
{
    ogs_assert(ogs_app_initialize(NULL,NULL,argv) == OGS_OK);
    const char *db = getenv("NAS_SMS_TEST_DATABASE");
    if (!db)
        db = "nas_sms_test";
    ogs_assert(!strncmp(db, "nas_sms_test", 12) && strlen(db) < 64 &&
               strspn(db, "abcdefghijklmnopqrstuvwxyz0123456789_") == strlen(db));
    char uri[96];
    ogs_snprintf(uri, sizeof(uri), "mongodb://127.0.0.1/%s", db);
    ogs_assert(ogs_app()->db_uri && !strcmp(ogs_app()->db_uri, uri));
    test_5gc_init();
}

int main(int argc, const char *const argv[])
{
    endpoint_t a = {0}, b = {0};
    setvbuf(stdout, NULL, _IOLBF, 0);
    test_app_run(argc, argv, "sample.yaml", initialize);
    if (getenv("NAS_SMS_NEGATIVE")) {
        bool backend_down = getenv("NAS_SMS_BACKEND_DOWN") != NULL;
        attach_user(&a, "0000000004", "8619200000004", 0x4004, backend_down, false);
        puts("PASS normal registration with SMS not allowed");
        detach(&a);
        ogs_assert(test_db_remove_ue(a.ue) == OGS_OK);
        test_ue_remove(a.ue);
        test_5gc_final();
        ogs_app_terminate();
        return 0;
    }
    attach(&a, "0000000001", "8619200000001", 0x4001);
    attach(&b, "0000000002", "8619200000002", 0x4002);
    const char *fence_gate = getenv("NAS_SMS_FENCE_GATE");
    if (fence_gate) {
        int wait;
        printf("READY registered for fence check imsi-%s\n", b.ue->imsi);
        for (wait = 0; wait < 250 && access(fence_gate, F_OK); ++wait)
            ogs_msleep(100);
        ogs_assert(access(fence_gate, F_OK) == 0);
    }
    submit(&a, 2);
    delivery(&b);
    submit(&b, 1);
    delivery(&a);
    puts("PASS connected NAS both directions");
    const char *matrix_gate = getenv("NAS_SMS_MATRIX_GATE");
    if (matrix_gate) {
        int waits;
        puts("READY NAS-only pair confirmed");
        for (waits = 0; waits < 1200 && access(matrix_gate, F_OK); ++waits)
            ogs_msleep(100);
        ogs_assert(access(matrix_gate, F_OK) == 0);
        endpoint_t c = {0};
        attach(&c, "0000000003", "8619200000003", 0x4003);
        submit(&a, 3);
        delivery(&a);
        puts("PASS mixed NAS submission and IMS-originated NAS delivery");
        detach(&c);
        ogs_assert(test_db_remove_ue(c.ue) == OGS_OK);
        test_ue_remove(c.ue);
        goto release_pair;
    }
    int part;
    for (part = 1; part <= 2; part++) {
        submit_part(&a, 2, part);
        receive_part(&b, part, false);
        receive_part(&a, part, true);
    }
    puts("PASS two UCS2 segments with UDH and correlated success reports");
    send_ng(&b, testngap_build_ue_context_release_request(b.ue,
            NGAP_Cause_PR_radioNetwork, NGAP_CauseRadioNetwork_user_inactivity, false));
    read_ng(&b);
    ogs_assert(b.ue->ngap_procedure_code == NGAP_ProcedureCode_id_UEContextRelease);
    send_ng(&b, testngap_build_ue_context_release_complete(b.ue));
    submit(&a, 2);
    read_ng(&b);
    ogs_assert(b.ue->ngap_procedure_code == NGAP_ProcedureCode_id_Paging);
    ogs_pkbuf_t *srv = testgmm_build_service_request(b.ue,
            OGS_NAS_SERVICE_TYPE_MOBILE_TERMINATED_SERVICES, NULL, true, false);
    send_ng(&b, testngap_build_initial_ue_message(b.ue, srv,
            NGAP_RRCEstablishmentCause_mt_Access, true, true));
    read_ng(&b);
    ogs_assert(b.ue->gmm_message_type == OGS_NAS_5GS_SERVICE_ACCEPT);
    send_ng(&b, testngap_build_initial_context_setup_response(b.ue, false));
    delivery(&b);
    puts("PASS CM-IDLE paging and NAS MT without PDU sessions");
    if (getenv("NAS_SMS_MIXED")) {
        detach(&b);
        test_ue_remove(b.ue);
        submit(&a, 2);
        const char *gate = getenv("NAS_SMS_RESTART_GATE");
        if (gate) {
            int waits;
            puts("READY offline restart");
            for (waits = 0; waits < 150 && access(gate, F_OK); waits++) ogs_msleep(200);
            ogs_assert(access(gate, F_OK) == 0);
        }
        attach(&b, "0000000002", "8619200000002", 0x4002);
        delivery(&b);
        puts("PASS offline queue delivery after re-registration");
        endpoint_t c = {0};
        attach(&c, "0000000003", "8619200000003", 0x4003);
        submit(&a, 3);
        delivery(&a);
        detach(&c);
        ogs_assert(test_db_remove_ue(c.ue) == OGS_OK);
        test_ue_remove(c.ue);
        puts("PASS NAS to IMS and IMS to NAS with dual-registered recipient");
    }
release_pair:
    detach(&a);
    detach(&b);
    ogs_assert(test_db_remove_ue(a.ue) == OGS_OK && test_db_remove_ue(b.ue) == OGS_OK);
    test_ue_remove(a.ue);
    test_ue_remove(b.ue);
    test_5gc_final();
    ogs_app_terminate();
    return 0;
}
