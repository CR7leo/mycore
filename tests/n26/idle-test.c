/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "test-app.h"
#include "tcp-proof.inc"

static const char *test_dnn;
static bool test_hr;
static bool test_dual;
static bool test_mod_reject;
static bool test_business;
static bool test_context_loss;
static bool test_fusion;
static bool test_access;
static bool test_eps_voice;
static bool test_nr_voice;
static bool test_ims_module;
static bool test_fault;
static bool test_eps_import_fault;
static bool test_external_sip;
static bool test_original_sip;
static bool sip_source_preparation_rejected;
static char n26_test_active_af_uri[1024];
static long policy_http(const char *method,const char *url,const char *body,char *location);
static void nr_modify_complete(test_ue_t *ue,test_sess_t *sess,ogs_socknode_t *ngap);
static void reverse_commit_probe(abts_case *tc,test_ue_t *source,test_sess_t *original,
        ogs_socknode_t *ngap,ogs_socknode_t *gtpu);
static void sip_eps_publish(test_ue_t *ue,test_sess_t *sess,const char *phase,bool activate);
static void sip_nr_publish(test_ue_t *ue,test_sess_t *sess,test_bearer_t *def,test_bearer_t *voice,const char *phase,bool activate);
static void sip_external_eps_driver(abts_case *tc,test_ue_t *ue,test_sess_t *sess,ogs_socknode_t *s1,ogs_socknode_t *gtpu,bool post_handover);
static void sip_wait_nr_reverse(test_ue_t *ue,ogs_socknode_t *radio);
#include "fault-hold.inc"
#include "connected-preparation.inc"
#include "eps-media.inc"
#include "n26-source-wire.inc"
#include "smf-native-preparation.inc"
#include "hr-home-preparation.inc"
#include "amf-target-nas.inc"
#include "amf-target-wire.inc"
#include "policy-probe.inc"
#include "nr-target-commit.inc"
#include "nr-pressure.inc"
static char *restart_argv[OGS_ARG_MAX];
static ogs_thread_t *restarted_smf;
static ogs_thread_t *hr_threads[4];
#include "hr-negative.inc"
static bson_t *n26_subscription(test_ue_t *ue)
{
    bool voice = test_eps_voice || test_nr_voice;
    bson_t *old = voice ? test_db_new_ims(ue) : test_db_new_simple(ue), *doc;
    bson_error_t error;
    char *json = bson_as_relaxed_extended_json(old, NULL), *encoded;
    cJSON *root = cJSON_Parse(json);
    cJSON *slice = cJSON_GetArrayItem(cJSON_GetObjectItem(root, "slice"), 0);
    cJSON *session = cJSON_GetArrayItem(cJSON_GetObjectItem(slice, "session"), voice ? 1 : 0);
    if (voice) cJSON_DeleteItemFromArray(cJSON_GetObjectItem(slice, "session"), 0);
    cJSON *qos = cJSON_GetObjectItem(session, "qos");
    cJSON_SetValuestring(cJSON_GetObjectItem(session, "name"), test_dnn);
    cJSON_SetNumberValue(cJSON_GetObjectItem(session, "type"), 1);
    cJSON_SetNumberValue(cJSON_GetObjectItem(qos, "index"), !strcmp(test_dnn, "ims") ? 5 : 9);
    cJSON_AddStringToObject(slice, "sd", "000000");
    if (test_fusion && !strcmp(test_dnn, "ims"))
        cJSON_SetNumberValue(cJSON_GetObjectItem(cJSON_GetObjectItem(qos, "arp"), "priority_level"), 1);
    if (test_dual) {
        cJSON *ims = cJSON_Duplicate(session, 1);
        cJSON_SetValuestring(cJSON_GetObjectItem(ims, "name"), "ims");
        cJSON_SetNumberValue(cJSON_GetObjectItem(cJSON_GetObjectItem(ims, "qos"), "index"), 5);
        cJSON_AddItemToArray(cJSON_GetObjectItem(slice, "session"), ims);
    }
    if (getenv("N26_TEST_CONNECTED_DUAL")) {
        cJSON *data = cJSON_Duplicate(session, 1);
        cJSON_SetValuestring(cJSON_GetObjectItem(data, "name"), "ctnet");
        cJSON_SetNumberValue(cJSON_GetObjectItem(cJSON_GetObjectItem(data, "qos"), "index"), 9);
        cJSON_AddItemToArray(cJSON_GetObjectItem(slice, "session"), data);
    }
    encoded = cJSON_PrintUnformatted(root);
    doc = bson_new_from_json((uint8_t *)encoded, -1, &error); ogs_assert(doc);
    cJSON_free(encoded); cJSON_Delete(root); bson_free(json); bson_destroy(old);
    return doc;
}

static ogs_pkbuf_t *proof(test_ue_t *ue, bool fivegs)
{
    ogs_pkbuf_t *plain, *packet;
    ogs_nas_eps_message_t message;
    uint8_t mac[4];
    ue->tau_request_param.ue_network_capability = 1;
    plain = testemm_build_tau_request(ue, true, OGS_NAS_EPS_UPDATE_TYPE_TA_UPDATING, false, false);
    ogs_assert(ogs_nas_emm_decode(&message, plain) == OGS_OK);
    message.emm.tracking_area_update_request.eps_update_type.tsc = 1;
    packet = ogs_nas_eps_plain_encode(&message);
    ogs_pkbuf_free(plain);
    *(uint8_t *)ogs_pkbuf_push(packet, 1) = ue->ul_count & 255;
    ogs_nas_mac_calculate(ue->selected_int_algorithm, ue->knas_int,
            ue->ul_count, fivegs ? 1 : 0, 0, packet, mac);
    ogs_pkbuf_push(packet, 5); packet->data[0] = 0x17;
    memcpy(packet->data + 1, mac, sizeof(mac)); ue->ul_count++;
    return packet;
}

static void ping(abts_case *tc, ogs_socknode_t *gtpu, test_bearer_t *b)
{
    ogs_pkbuf_t *reply;
    ABTS_INT_EQUAL(tc, OGS_OK, test_gtpu_send_ping(gtpu, b, TEST_PING_IPV4));
    reply = test_gtpu_read(gtpu); ABTS_PTR_NOTNULL(tc, reply);
    ogs_assert(reply); ogs_pkbuf_free(reply);
}

static void negative_tau(abts_case *tc, test_ue_t *nr, ogs_socknode_t *gtpu,
        test_bearer_t *flow)
{
    int i;
    if(getenv("N26_TEST_SKIP_SECURITY_SPECIAL") || !getenv("N26_TEST_RUN_SECURITY_SPECIAL")) {
        fprintf(stderr,"N26 bad-MAC/unknown-GUTI probes SKIPPED by test scope; normal mobility continues\n");
        return;
    }
    for (i = 0; i < 2; i++) {
        ogs_nas_5gs_mobile_identity_suci_t suci;
        test_ue_t *eps;
        ogs_socknode_t *s1ap;
        ogs_pkbuf_t *p, *tau;
        memset(&suci, 0, sizeof(suci)); suci.h.type = OGS_NAS_5GS_MOBILE_IDENTITY_SUCI;
        eps = test_ue_add_by_suci(&suci, "0000203190");
        eps->nas.ksi = nr->nas.ksi;
        eps->nas_eps_guti.nas_plmn_id = nr->nas_5gs_guti.nas_plmn_id;
        eps->nas_eps_guti.mme_gid = (nr->nas_5gs_guti.amf_id.region << 8) | nr->nas_5gs_guti.amf_id.set1;
        eps->nas_eps_guti.mme_code = (nr->nas_5gs_guti.amf_id.set2 << 6) | nr->nas_5gs_guti.amf_id.pointer;
        eps->nas_eps_guti.m_tmsi = nr->nas_5gs_guti.m_tmsi + i;
        eps->selected_int_algorithm = nr->selected_int_algorithm;
        memcpy(eps->knas_int, nr->knas_int, sizeof(eps->knas_int));
        eps->ul_count = nr->ul_count;
        tau = proof(eps, true);
        if (!i) tau->data[1] ^= 0x80;
        s1ap = tests1ap_client(AF_INET); ogs_assert(s1ap);
        p = test_s1ap_build_s1_setup_request(S1AP_ENB_ID_PR_macroENB_ID, 0x54f64);
        ogs_assert(testenb_s1ap_send(s1ap, p) == OGS_OK);
        p = testenb_s1ap_read(s1ap); ogs_assert(p); tests1ap_recv(NULL, p);
        p = test_s1ap_build_initial_ue_message(eps, tau, S1AP_RRC_Establishment_Cause_mo_Signalling, false);
        ogs_assert(testenb_s1ap_send(s1ap, p) == OGS_OK);
        p = testenb_s1ap_read(s1ap); ogs_assert(p); tests1ap_recv(eps, p);
        ABTS_INT_EQUAL(tc, OGS_NAS_EPS_TRACKING_AREA_UPDATE_REJECT, eps->emm_message_type);
        p = testenb_s1ap_read(s1ap); ogs_assert(p); tests1ap_recv(eps, p);
        ogs_assert(eps->s1ap_procedure_code == S1AP_ProcedureCode_id_UEContextRelease);
        p = test_s1ap_build_ue_context_release_complete(eps);
        ogs_assert(testenb_s1ap_send(s1ap, p) == OGS_OK);
        testenb_s1ap_close(s1ap); test_ue_remove(eps);
        tcp_exchange(tc, gtpu, flow, i ? "after-unknown-GUTI" : "after-bad-MAC");
    }
    fprintf(stderr, "N26 negative: bad MAC and unknown GUTI rejected; source TCP retained\n");
}

#include "control-modification.inc"
#include "modification-reject.inc"

static void lte_to_nr(abts_case *tc, test_ue_t *eps, test_sess_t *eps_sess,
        test_ue_t *nr, test_sess_t *nr_sess, ogs_socknode_t *ngap,
        ogs_socknode_t *gtpu, ogs_socknode_t *s1ap)
{
    ogs_pkbuf_t *p, *tau, *registration, *saved;
    ogs_nas_5gs_message_t message;
    test_bearer_t *b;
    uint32_t original_ip = eps_sess->ue_ip.addr;
    int i;
    if (test_hr) {
        if(getenv("N26_TEST_SKIP_SECURITY_SPECIAL") || !getenv("N26_TEST_RUN_SECURITY_SPECIAL"))
            fprintf(stderr,"N26 HR identity/parameter probes SKIPPED by explicit test scope; normal mobility continues\n");
        else hr_negative(tc, eps, eps_sess, gtpu);
    }
    p = test_s1ap_build_ue_context_release_request(eps, S1AP_Cause_PR_radioNetwork, S1AP_CauseRadioNetwork_user_inactivity);
    ogs_assert(testenb_s1ap_send(s1ap, p) == OGS_OK);
    p = testenb_s1ap_read(s1ap); ogs_assert(p); tests1ap_recv(eps, p);
    p = test_s1ap_build_ue_context_release_complete(eps);
    ogs_assert(testenb_s1ap_send(s1ap, p) == OGS_OK); ogs_msleep(50);
    tau = proof(eps, false);
    memcpy(&nr->nas_5gs_guti.nas_plmn_id, &eps->nas_eps_guti.nas_plmn_id, 3);
    nr->nas_5gs_guti.amf_id.region = eps->nas_eps_guti.mme_gid >> 8;
    nr->nas_5gs_guti.amf_id.set1 = eps->nas_eps_guti.mme_gid & 255;
    nr->nas_5gs_guti.amf_id.set2 = eps->nas_eps_guti.mme_code >> 6;
    nr->nas_5gs_guti.amf_id.pointer = eps->nas_eps_guti.mme_code & 63;
    nr->nas_5gs_guti.m_tmsi = eps->nas_eps_guti.m_tmsi;
    nr->nas.registration.value = OGS_NAS_5GS_REGISTRATION_TYPE_MOBILITY_UPDATING;
    nr->nas.registration.ksi = 7; nr->security_context_available = 0;
    memset(&nr->registration_request_param, 0, sizeof(nr->registration_request_param));
    nr->registration_request_param.guti = 1;
    nr->registration_request_param.uplink_data_status = 1;
    {
        test_sess_t *other;
        ogs_list_for_each(&nr->sess_list, other)
            nr->registration_request_param.psimask.uplink_data_status |= 1u << other->psi;
    }
    p = testgmm_build_registration_request(nr, NULL, false, false);
    ogs_assert(ogs_nas_5gmm_decode(&message, p) == OGS_OK);
    message.gmm.registration_request.presencemask |= OGS_NAS_5GS_REGISTRATION_REQUEST_EPS_NAS_MESSAGE_CONTAINER_PRESENT;
    message.gmm.registration_request.eps_nas_message_container.buffer = tau->data;
    message.gmm.registration_request.eps_nas_message_container.length = tau->len;
    registration = ogs_nas_5gs_plain_encode(&message);
    ogs_pkbuf_free(tau); ogs_pkbuf_free(p);
    saved = ogs_pkbuf_copy(registration);
    ogs_pkbuf_free(registration);
    /* Uplink data status belongs in the protected full request, not the
     * initial cleartext request (TS 24.501 4.4.6). */
    ogs_assert(ogs_nas_5gmm_decode(&message, saved) == OGS_OK);
    message.gmm.registration_request.presencemask &=
        ~OGS_NAS_5GS_REGISTRATION_REQUEST_UPLINK_DATA_STATUS_PRESENT;
    registration = ogs_nas_5gs_plain_encode(&message);
    p = testngap_build_initial_ue_message(nr, registration, NGAP_RRCEstablishmentCause_mo_Signalling, true, false);
    ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    for (i = 0; i < 10; i++) {
        nr->gmm_message_type = 0;
        p = testgnb_ngap_read(ngap); ogs_assert(p); testngap_recv(nr, p);
        if (test_eps_import_fault && nr->gmm_message_type == OGS_NAS_5GS_REGISTRATION_REJECT) {
            fault_hold(tc);
            if (saved) ogs_pkbuf_free(saved);
            testenb_s1ap_close(s1ap); test_ue_remove(eps);
            return;
        }
        if (nr->gmm_message_type == OGS_NAS_5GS_REGISTRATION_ACCEPT) break;
        if (nr->gmm_message_type == OGS_NAS_5GS_IDENTITY_REQUEST)
            p = testgmm_build_identity_response(nr);
        else if (nr->gmm_message_type == OGS_NAS_5GS_AUTHENTICATION_REQUEST)
            p = testgmm_build_authentication_response(nr);
        else if (nr->gmm_message_type == OGS_NAS_5GS_SECURITY_MODE_COMMAND) {
            p = testgmm_build_security_mode_complete(nr, saved); saved = NULL;
        } else { ABTS_INT_EQUAL(tc, OGS_NAS_5GS_REGISTRATION_ACCEPT, nr->gmm_message_type); ogs_assert_if_reached(); }
        ogs_assert(testgnb_ngap_send(ngap, testngap_build_uplink_nas_transport(nr, p)) == OGS_OK);
    }
    ABTS_TRUE(tc, i < 10);
    if (saved) ogs_pkbuf_free(saved);
    ABTS_INT_EQUAL(tc, NGAP_ProcedureCode_id_InitialContextSetup, nr->ngap_procedure_code);
    p = testngap_build_initial_context_setup_response(nr, true);
    ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    p = testngap_build_uplink_nas_transport(nr, testgmm_build_registration_complete(nr));
    ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    p = testgnb_ngap_read(ngap); ogs_assert(p); testngap_recv(nr, p);
    {
        test_sess_t *other;
        ogs_list_for_each(&nr->sess_list, other) {
            test_sess_t *source = test_sess_find_by_apn(eps, other->dnn, OGS_GTP2_RAT_TYPE_EUTRAN);
            ogs_assert(source);
            b = test_qos_flow_find_by_qfi(other, 1); ogs_assert(b);
            ping(tc, gtpu, b);
            tcp_exchange(tc, gtpu, b, "after-LTE-to-NR");
            policy_signal_probe(tc, other->ue_ip.addr);
            ABTS_INT_EQUAL(tc, source->ue_ip.addr, other->ue_ip.addr);
        }
    }
    ABTS_INT_EQUAL(tc, original_ip, nr_sess->ue_ip.addr);
    if (test_mod_reject)
        modification_reject_probe(tc, nr, ngap, gtpu);
    fprintf(stderr, "N26: LTE->NR registration accepted and user plane retained\n");
    testenb_s1ap_close(s1ap); test_ue_remove(eps);
}

static void n26_roundtrip(abts_case *tc, test_ue_t *nr, test_sess_t *nr_sess,
        ogs_socknode_t *ngap, ogs_socknode_t *gtpu)
{
    test_ue_t *eps;
    test_sess_t *eps_sess;
    test_bearer_t *b;
    ogs_socknode_t *s1ap;
    ogs_nas_5gs_mobile_identity_suci_t suci;
    ogs_pkbuf_t *p, *tau;
    uint32_t count, original_ip = nr_sess->ue_ip.addr;
    memset(&suci, 0, sizeof(suci));
    suci.h.type = OGS_NAS_5GS_MOBILE_IDENTITY_SUCI;
    suci.routing_indicator2 = suci.routing_indicator3 = suci.routing_indicator4 = 15;
    eps = test_ue_add_by_suci(&suci, "0000203190"); ogs_assert(eps);
    eps->k_string = nr->k_string; eps->opc_string = nr->opc_string;
    eps->e_cgi.cell_id = 0x1079baf0;
    eps->nas.ksi = nr->nas.ksi;
    memcpy(&eps->nas_eps_guti.nas_plmn_id, &nr->nas_5gs_guti.nas_plmn_id, 3);
    eps->nas_eps_guti.mme_gid = ((uint16_t)nr->nas_5gs_guti.amf_id.region << 8) | nr->nas_5gs_guti.amf_id.set1;
    eps->nas_eps_guti.mme_code = (nr->nas_5gs_guti.amf_id.set2 << 6) | nr->nas_5gs_guti.amf_id.pointer;
    eps->nas_eps_guti.m_tmsi = nr->nas_5gs_guti.m_tmsi;
    eps->selected_int_algorithm = nr->selected_int_algorithm;
    eps->selected_enc_algorithm = 0;
    memcpy(eps->knas_int, nr->knas_int, sizeof(eps->knas_int));
    eps->ul_count = nr->ul_count; eps->dl_count.i32 = nr->dl_count.i32;
    count = eps->ul_count;
    tau = proof(eps, true);
    ogs_kdf_kasme_from_kamf_idle(nr->kamf, count, eps->kasme);
    ogs_kdf_nas_eps(OGS_KDF_NAS_INT_ALG, eps->selected_int_algorithm, eps->kasme, eps->knas_int);
    ogs_kdf_nas_eps(OGS_KDF_NAS_ENC_ALG, 0, eps->kasme, eps->knas_enc);
    eps->security_context_available = 1;
    {
        test_sess_t *other;
        uint8_t ebi = 5;
        ogs_list_for_each(&nr->sess_list, other) {
            test_sess_t *target = test_sess_add_by_apn(eps, other->dnn, OGS_GTP2_RAT_TYPE_EUTRAN);
            target->ue_ip = other->ue_ip;
            ogs_assert(test_bearer_add(target, ebi++));
        }
    }
    eps_sess = test_sess_find_by_apn(eps, nr_sess->dnn, OGS_GTP2_RAT_TYPE_EUTRAN);
    ogs_assert(eps_sess);
    s1ap = tests1ap_client(AF_INET); ogs_assert(s1ap);
    p = test_s1ap_build_s1_setup_request(S1AP_ENB_ID_PR_macroENB_ID, 0x54f64);
    ogs_assert(testenb_s1ap_send(s1ap, p) == OGS_OK);
    p = testenb_s1ap_read(s1ap); ogs_assert(p); tests1ap_recv(NULL, p);
    p = test_s1ap_build_initial_ue_message(eps, tau, S1AP_RRC_Establishment_Cause_mo_Signalling, false);
    ogs_assert(testenb_s1ap_send(s1ap, p) == OGS_OK);
    p = testenb_s1ap_read(s1ap); ogs_assert(p); tests1ap_recv(eps, p);
    if (test_fault) {
        ABTS_INT_EQUAL(tc, OGS_NAS_EPS_TRACKING_AREA_UPDATE_REJECT, eps->emm_message_type);
        ogs_assert(eps->emm_message_type == OGS_NAS_EPS_TRACKING_AREA_UPDATE_REJECT);
        p = testenb_s1ap_read(s1ap); ogs_assert(p); tests1ap_recv(eps,p);
        ABTS_INT_EQUAL(tc,S1AP_ProcedureCode_id_UEContextRelease,eps->s1ap_procedure_code);
        p = test_s1ap_build_ue_context_release_complete(eps);
        ogs_assert(testenb_s1ap_send(s1ap,p) == OGS_OK);
        fault_hold(tc);
        testenb_s1ap_close(s1ap); test_ue_remove(eps);
        return;
    }
    ABTS_INT_EQUAL(tc, S1AP_ProcedureCode_id_InitialContextSetup, eps->s1ap_procedure_code);
    ABTS_INT_EQUAL(tc, OGS_NAS_EPS_TRACKING_AREA_UPDATE_ACCEPT, eps->emm_message_type);
    p = test_s1ap_build_initial_context_setup_response(eps);
    ogs_assert(testenb_s1ap_send(s1ap, p) == OGS_OK);
    p = test_s1ap_build_uplink_nas_transport(eps, testemm_build_tau_complete(eps));
    ogs_assert(testenb_s1ap_send(s1ap, p) == OGS_OK);
    ogs_msleep(100);
    {
        test_sess_t *other;
        ogs_list_for_each(&eps->sess_list, other) {
            b = ogs_list_first(&other->bearer_list); ogs_assert(b);
            ping(tc, gtpu, b);
            tcp_exchange(tc, gtpu, b, "after-NR-to-LTE");
        }
    }
    ABTS_INT_EQUAL(tc, original_ip, eps_sess->ue_ip.addr);
    fprintf(stderr, "N26: NR->LTE TAU accepted and user plane retained\n");

    if(getenv("N26_TEST_VSMF_RELEASE_HOLD")) {
        fault_hold(tc);
        testenb_s1ap_close(s1ap);test_ue_remove(eps);return;
    }

    lte_to_nr(tc, eps, eps_sess, nr, nr_sess, ngap, gtpu, s1ap);
}

static void establish_pdu(abts_case *tc, test_ue_t *ue, ogs_socknode_t *ngap,
        ogs_socknode_t *gtpu, const char *dnn, uint8_t psi)
{
    test_sess_t *sess = test_sess_add_by_dnn_and_psi(ue, dnn, psi);
    ogs_pkbuf_t *p;
    sess->pdu_session_type = OGS_PDU_SESSION_TYPE_IPV4;
    sess->ul_nas_transport_param.request_type = OGS_NAS_5GS_REQUEST_TYPE_INITIAL;
    sess->ul_nas_transport_param.dnn = 1;
    sess->pdu_session_establishment_param.ssc_mode = 1;
    sess->pdu_session_establishment_param.epco = 1;
    p = testgsm_build_pdu_session_establishment_request(sess);
    p = testgmm_build_ul_nas_transport(sess, OGS_NAS_PAYLOAD_CONTAINER_N1_SM_INFORMATION, p);
    p = testngap_build_uplink_nas_transport(ue, p);
    ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    p = testgnb_ngap_read(ngap); ogs_assert(p); testngap_recv(ue, p);
    ABTS_INT_EQUAL(tc, NGAP_ProcedureCode_id_PDUSessionResourceSetup, ue->ngap_procedure_code);
    p = testngap_sess_build_pdu_session_resource_setup_response(sess);
    ogs_assert(testgnb_ngap_send(ngap, p) == OGS_OK);
    ogs_msleep(30);
    ping(tc, gtpu, test_qos_flow_find_by_qfi(sess, 1));
}

static void additional_pdu(abts_case *tc, test_ue_t *ue, ogs_socknode_t *ngap,
        ogs_socknode_t *gtpu)
{
    establish_pdu(tc, ue, ngap, gtpu, "ims", 6);
}

#include "context-loss.inc"
#include "access-lifecycle.inc"
#include "idle-test-body.inc"
#include "eps-origin.inc"

static void initialize(const char *const argv[])
{
    int saved;
    for (saved = 0; argv[saved]; saved++) restart_argv[saved] = ogs_strdup(argv[saved]);
    ogs_assert(ogs_app_initialize(NULL, NULL, argv) == OGS_OK);
    test_app_init();
    if(test_external_sip) {
        ogs_assert(getenv("N26_TEST_EXTERNAL_SIP") && !strcmp(getenv("N26_TEST_EXTERNAL_SIP"),"fixed-fusion-synthetic-v1"));
        ogs_assert(!strcmp(ogs_app()->db_uri,"mongodb://127.0.0.1/open5gs_46088"));
        fprintf(stderr,"EXTERNAL_SIP_PLANE: no NF child startup; no subscriber database writes\n");return;
    }
    ogs_assert(app_initialize(argv) == OGS_OK);
    if (test_hr) {
        const char *extra[OGS_ARG_MAX];
        int i, n;
        for (i = 0; i < 4; i++) {
            for (n = 0; argv[n]; n++) extra[n] = argv[n];
            extra[n++] = "-k"; extra[n++] = (i & 1) ? "1" : "0"; extra[n] = NULL;
            hr_threads[i] = test_child_create(i < 2 ? "upf" : "smf", i & 1, extra);
        }
        ogs_msleep(5000);
    }
}
static void terminate(void)
{
    int i;
    test_child_terminate();
    for (i = 0; i < 4; i++) if (hr_threads[i]) ogs_thread_destroy(hr_threads[i]);
    if (restarted_smf) ogs_thread_destroy(restarted_smf);
    app_terminate(); test_app_final(); ogs_app_terminate();
    for (i = 0; restart_argv[i]; i++) ogs_free(restart_argv[i]);
}
int main(int argc, const char *const argv[])
{
    abts_suite *suite = NULL;
    test_hr = getenv("N26_TEST_HR") != NULL;
    test_dual = getenv("N26_TEST_DUAL") != NULL;
    test_mod_reject = getenv("N26_TEST_MOD_REJECT") != NULL;
    test_business = getenv("N26_TEST_BUSINESS") != NULL;
    test_context_loss = getenv("N26_TEST_CONTEXT_LOSS") != NULL;
    test_fusion = getenv("N26_TEST_FUSION") != NULL;
    test_access = getenv("N26_TEST_ACCESS") != NULL;
    test_eps_voice = getenv("N26_TEST_EPS_VOICE") != NULL;
    test_nr_voice = getenv("N26_TEST_NR_VOICE") != NULL;
    test_ims_module = getenv("N26_TEST_IMS_MODULE") != NULL;
    test_fault = getenv("N26_TEST_FAULT") != NULL;
    test_eps_import_fault = getenv("N26_TEST_EPS_IMPORT_FAULT") != NULL;
    test_external_sip = getenv("N26_TEST_EXTERNAL_SIP") != NULL;
    test_original_sip = getenv("N26_TEST_ORIGINAL_SIP") != NULL;
    test_dnn = getenv("N26_TEST_DNN");
    if (!test_dnn) test_dnn = "ctnet";
    if(test_external_sip)ogs_assert(test_eps_voice && !test_hr && !test_fault && !strcmp(test_dnn,"ims"));
    if(test_original_sip)ogs_assert(test_external_sip && !strcmp(getenv("N26_TEST_ORIGINAL_SIP"),"native-one-round-v1") &&
        getenv("N26_TEST_CONNECTED_PREPARATION") && getenv("N26_TEST_AMF_TARGET_WIRE") && getenv("N26_TEST_AMF_TARGET_NAS_RELEASE") && getenv("N26_TEST_POST_HO_REVERSE") &&
        !getenv("N26_TEST_CONNECTED_ROUNDS") && !getenv("N26_TEST_AMF_TARGET_RAN_REJECT") && !getenv("N26_TEST_NR_TARGET_PARTIAL"));
    atexit(terminate);
    test_app_run(argc, argv, test_hr ? "n26-hr.yaml" : "n26.yaml", initialize);
    if(test_external_sip) {
        ogs_assert(test_self()->gnb1_addr && test_self()->gnb1_addr->ogs_sa_family==AF_INET);
        test_self()->gnb1_addr->sin.sin_addr.s_addr=inet_addr("127.0.0.90");
        ogs_freeaddrinfo(test_self()->gnb1_addr6);test_self()->gnb1_addr6=NULL;
    }
    suite = ADD_SUITE(suite)
    if (!test_eps_voice && !test_eps_import_fault) abts_run_test(suite, test1_func, NULL);
    if (!test_fault && !getenv("N26_TEST_VSMF_RELEASE_HOLD") && !getenv("N26_TEST_HR_NAS_MAPPING_ONLY") &&
        (!getenv("N26_TEST_CONNECTED_PREPARATION") || test_eps_voice)) abts_run_test(suite, eps_origin, NULL);
    return abts_report(suite);
}
