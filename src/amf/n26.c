/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26.h"
#include "n26-target-coordinator.h"
#include "sbi-path.h"
#include "nsmf-build.h"
#include "nas-path.h"
#include "nudm-build.h"
#include "npcf-build.h"
OGS_STATIC_ASSERT(offsetof(amf_ue_t, sbi) == 0);
OGS_STATIC_ASSERT(offsetof(amf_sess_t, sbi) == 0);

static void reject(amf_ue_t *ue)
{
    ran_ue_t *ran = ran_ue_find_by_id(ue->ran_ue_id);
    ue->n26_failed = true;
    if (ran) nas_5gs_send_registration_reject(ran, ue, OGS_5GMM_CAUSE_CONGESTION);
}
void amf_n26_fail_session(amf_sess_t *sess)
{
    amf_ue_t *ue = amf_ue_find_by_id(sess->amf_ue_id);
    if (ue && ue->n26_pending && !ue->n26_failed) reject(ue);
}

static void timeout(ogs_gtp_xact_t *xact, void *data)
{
    amf_ue_t *ue = amf_ue_find_by_id(OGS_POINTER_TO_UINT(data));
    if (ue && ue->n26_pending) reject(ue);
}
static int control(ogs_gtp2_f_teid_t *f, uint32_t teid)
{
    int len;
    ogs_sockaddr_t *a = ogs_n26_address();
    memset(f, 0, sizeof(*f));
    if (!a) return OGS_ERROR;
    if (ogs_gtp2_sockaddr_to_f_teid(a->ogs_sa_family == AF_INET ? a : NULL,
                a->ogs_sa_family == AF_INET6 ? a : NULL, f, &len) != OGS_OK)
        return OGS_ERROR;
    f->interface_type = OGS_GTP2_F_TEID_N26_AMF_GTP_C;
    f->teid = htobe32(teid); return len;
}
static bool get_control(ogs_tlv_octet_t *t, ogs_gtp2_f_teid_t *f)
{
    if (!t->presence || !t->data || (t->len != 9 && t->len != 21 && t->len != 25))
        return false;
    memset(f, 0, sizeof(*f)); memcpy(f, t->data, t->len); return true;
}
static ogs_pkbuf_t *decode(const char *s)
{
    ogs_pkbuf_t *p;
    int n;
    if (!s || strlen(s) > OGS_MAX_SDU_LEN * 2) return NULL;
    p = ogs_pkbuf_alloc(NULL, ogs_base64_decoded_size(s));
    if (!p) return NULL;
    n = ogs_base64_decode_to_buffer(p->data, ogs_pkbuf_tailroom(p), s);
    if (n <= 0) { ogs_pkbuf_free(p); return NULL; }
    ogs_pkbuf_put(p, n); return p;
}

static ogs_sbi_request_t *retrieve(amf_sess_t *sess, void *data)
{
    ogs_sbi_message_t message;
    OpenAPI_sm_context_retrieve_data_t request;
    memset(&message, 0, sizeof(message)); memset(&request, 0, sizeof(request));
    message.h.method = (char *)OGS_SBI_HTTP_METHOD_POST;
    message.h.service.name = OpenAPI_service_name_ToString(OpenAPI_service_name_nsmf_pdusession);
    message.h.api.version = (char *)OGS_SBI_API_V1;
    message.h.resource.component[0] = (char *)OGS_SBI_RESOURCE_NAME_SM_CONTEXTS;
    message.h.resource.component[1] = sess->sm_context_ref;
    message.h.resource.component[2] = (char *)OGS_SBI_RESOURCE_NAME_RETRIEVE;
    request.sm_context_type = OpenAPI_sm_context_type_EPS_PDN_CONNECTION;
    message.SmContextRetrieveData = &request;
    return ogs_sbi_build_request(&message);
}

static void send_source_context(amf_ue_t *ue)
{
    ogs_gtp_xact_t *xact = ogs_gtp_xact_find_by_id(ue->n26_reply_xact);
    ogs_gtp2_message_t *m;
    ogs_gtp2_n26_mm_context_t c;
    ogs_gtp2_cause_t cause;
    ogs_gtp2_f_teid_t sender;
    ogs_pkbuf_t *packet;
    amf_sess_t *sess;
    uint8_t mm[OGS_GTP2_N26_MM_CONTEXT_MAX_LEN];
    uint8_t imsi[8];
    int i = 0, imsi_len;
    if (!xact) return;
    m = ogs_calloc(1, sizeof(*m)); memset(&cause, 0, sizeof(cause));
    cause.value = OGS_GTP2_CAUSE_SYSTEM_FAILURE;
    if (ue->n26_failed) goto reply;
    memset(&c, 0, sizeof(c));
    c.ksi = ue->nas.amf.ksi;
    c.integrity_algorithm = ue->n26_eps_int;
    c.cipher_algorithm = ue->n26_eps_enc;
    c.dl_count = ue->dl_count; c.ul_count = ue->ul_count.i32;
    ogs_kdf_kasme_from_kamf_idle(ue->kamf, ue->ul_count.i32, c.kasme);
    c.ue_capability_len = 2;
    c.ue_capability[0] = ue->ue_security_capability.eutra_ea;
    c.ue_capability[1] = ue->ue_security_capability.eutra_ia;
    c.nr_capability_len = 2;
    c.nr_capability[0] = ue->ue_security_capability.nr_ea;
    c.nr_capability[1] = ue->ue_security_capability.nr_ia;
    c.eps_context_type = 2;
    if (ogs_gtp2_build_n26_mm_context(&m->context_response.mme_sgsn_amf_ue_mm_context,
                &c, mm, sizeof(mm)) < 0) goto reply;
    ogs_list_for_each(&ue->sess_list, sess) {
        if (i == OGS_MAX_NUM_OF_SESS || !sess->n26_eps_pdn ||
            ogs_gtp2_n26_unpack_pdn(&m->context_response.mme_sgsn_amf_ue_eps_pdn_connections[i],
                sess->n26_eps_pdn) != OGS_OK) goto reply;
        i++;
    }
    if (!i) goto reply;
    ogs_bcd_to_buffer(ue->supi + 5, imsi, &imsi_len);
    m->context_response.imsi.presence = 1;
    m->context_response.imsi.data = imsi; m->context_response.imsi.len = imsi_len;
    m->context_response.sender_f_teid_for_control_plane.len = control(&sender, ue->id);
    m->context_response.sender_f_teid_for_control_plane.presence = 1;
    m->context_response.sender_f_teid_for_control_plane.data = &sender;
    cause.value = OGS_GTP2_CAUSE_REQUEST_ACCEPTED;
    xact->data = OGS_UINT_TO_POINTER(ue->id);
reply:
    ogs_info("N26 source Context Response cause[%u] PDNs[%d]", cause.value, i);
    if (cause.value != OGS_GTP2_CAUSE_REQUEST_ACCEPTED)
        memset(&m->context_response, 0, sizeof(m->context_response));
    m->context_response.cause.presence = 1;
    m->context_response.cause.data = &cause; m->context_response.cause.len = sizeof(cause);
    m->h.type = OGS_GTP2_CONTEXT_RESPONSE_TYPE; m->h.teid = ue->n26_remote_teid;
    packet = ogs_gtp2_build_msg(m);
    if (packet && ogs_gtp_xact_update_tx(xact, &m->h, packet) == OGS_OK)
        ogs_gtp_xact_commit(xact);
    ogs_free(m);
}

void amf_n26_retrieved(amf_sess_t *sess, ogs_sbi_message_t *message)
{
    amf_ue_t *ue = amf_ue_find_by_id(sess->amf_ue_id);
    if(ue && ue->n26_nr_phase==AMF_N26_NR_RETRIEVING) { amf_n26_nr_retrieved(sess,message); return; }
    if (!ue || !ue->n26_reply_xact) return;
    if (sess->n26_eps_pdn) ogs_pkbuf_free(sess->n26_eps_pdn);
    sess->n26_eps_pdn = message->SmContextRetrievedData ?
        decode(message->SmContextRetrievedData->ue_eps_pdn_connection) : NULL;
    if (message->res_status != 200 || !sess->n26_eps_pdn) ue->n26_failed = true;
    ogs_info("N26 SM context retrieve HTTP[%d] container[%d]", message->res_status, sess->n26_eps_pdn != NULL);
    if (ue->n26_retrieve_pending && --ue->n26_retrieve_pending == 0)
        send_source_context(ue);
}

static ogs_sbi_request_t *release_vsmf(amf_sess_t *sess, void *unused)
{
    ogs_sbi_message_t message;
    OpenAPI_sm_context_release_data_t data;
    ogs_sbi_request_t *request;
    memset(&message, 0, sizeof(message)); memset(&data, 0, sizeof(data));
    message.h.method = (char *)OGS_SBI_HTTP_METHOD_POST;
    message.h.uri = ogs_msprintf("%s/release", sess->sm_context_resource_uri);
    data.is_vsmf_release_only = true; data.vsmf_release_only = true;
    data.cause = OpenAPI_cause_PDU_SESSION_HANDED_OVER;
    message.SmContextReleaseData = &data;
    request = ogs_sbi_build_request(&message);
    ogs_free(message.h.uri);
    return request;
}

void amf_n26_vsmf_released(amf_sess_t *sess, int status)
{
    amf_ue_t *ue = amf_ue_find_by_id(sess->amf_ue_id);
    if (!ue || !ue->n26_departed || !sess->n26_vsmf_release_pending) return;
    if (status != 204) {
        /* A missing API object or failed request is not evidence that the
         * visited user-plane resources have been released. Keep the owner. */
        ogs_warn("N26 visited-only release HTTP[%d]: cleanup responsibility retained", status);
        return;
    }
    sess->n26_vsmf_release_pending = false;
    if (ue->n26_vsmf_release_pending && --ue->n26_vsmf_release_pending == 0)
        amf_n26_cleanup(ue, 0);
}

void amf_n26_cleanup(amf_ue_t *ue, int status)
{
    if(ue->n26_nr_phase==AMF_N26_NR_UNKNOWN && ue->n26_departed)return;
    if(ue->n26_nr_phase==AMF_N26_NR_SOURCE_CLEANING && status && status!=204) {
        ue->n26_nr_phase=AMF_N26_NR_UNKNOWN;
        ogs_error("N26 reverse source registration cleanup UNKNOWN HTTP[%d]; owner retained",status);return;
    }
    if (!ue->n26_vsmf_release_sent) {
        amf_sess_t *sess;
        ue->n26_vsmf_release_sent = true;
        if (ogs_sbi_plmn_id_in_vplmn(&ue->home_plmn_id)) {
            ogs_list_for_each(&ue->sess_list, sess)
                if (!sess->lbo_roaming_allowed && sess->sm_context_resource_uri) {
                    sess->n26_vsmf_release_pending = true;
                    ue->n26_vsmf_release_pending++;
                }
            ogs_list_for_each(&ue->sess_list, sess)
                if (!sess->lbo_roaming_allowed && sess->sm_context_resource_uri &&
                    amf_sess_sbi_discover_and_send(OpenAPI_service_name_nsmf_pdusession,
                        NULL, release_vsmf, NULL, sess, AMF_N26_VSMF_RELEASE_STATE, NULL) != OGS_OK)
                    ogs_warn("N26 visited-only release send failed: cleanup responsibility retained");
        }
        if (ue->n26_vsmf_release_pending) return;
    }
    /* Re-entry must not bypass unresolved member ownership. */
    if (ue->n26_vsmf_release_pending) return;
    if (status && status != 204 && status != 404)
        ogs_warn("N26 source registration cleanup HTTP[%d] step[%u]", status, ue->n26_cleanup_step);
    while (ue->n26_cleanup_step < 3) {
        unsigned int step = ue->n26_cleanup_step++;
        OpenAPI_service_name_e service;
        ogs_sbi_request_t *(*build)(amf_ue_t *, void *);
        if (step == 0) {
            service = OpenAPI_service_name_nudm_uecm;
            build = amf_nudm_uecm_build_registration_delete;
        } else if (step == 1) {
            if (!UDM_SDM_SUBSCRIBED(ue)) continue;
            service = OpenAPI_service_name_nudm_sdm;
            build = amf_nudm_sdm_build_subscription_delete;
        } else {
            if (!PCF_AM_POLICY_ASSOCIATED(ue)) continue;
            service = OpenAPI_service_name_npcf_am_policy_control;
            build = amf_npcf_am_policy_control_build_delete;
        }
        if (amf_ue_sbi_discover_and_send(service, NULL, build, ue,
                    AMF_N26_CLEANUP_STATE, NULL) == OGS_OK) return;
        if(ue->n26_nr_phase==AMF_N26_NR_SOURCE_CLEANING) {
            ue->n26_nr_phase=AMF_N26_NR_UNKNOWN;
            ogs_error("N26 reverse source registration cleanup dispatch UNKNOWN; owner retained");return;
        }
        ogs_warn("N26 source registration cleanup could not be sent");
    }
    /* Remove only the AMF wrappers; no Nsmf release or PFCP deletion. */
    if(ue->n26_nr_phase==AMF_N26_NR_SOURCE_CLEANING) {
        ue->n26_nr_phase=AMF_N26_NR_NONE;
        ogs_info("N26 reverse source registration cleanup confirmed; local NR owner removed; home EPS anchor retained");
    }
    amf_ue_remove(ue);
}

static void source_reject(ogs_gtp_xact_t *xact, uint32_t teid, uint8_t value)
{
    ogs_gtp2_message_t *m = ogs_calloc(1, sizeof(*m));
    ogs_gtp2_cause_t cause;
    ogs_pkbuf_t *p;
    memset(&cause, 0, sizeof(cause)); cause.value = value;
    m->h.type = OGS_GTP2_CONTEXT_RESPONSE_TYPE; m->h.teid = teid;
    m->context_response.cause.presence = 1;
    m->context_response.cause.data = &cause;
    m->context_response.cause.len = sizeof(cause);
    p = ogs_gtp2_build_msg(m);
    if (p && ogs_gtp_xact_update_tx(xact, &m->h, p) == OGS_OK)
        ogs_gtp_xact_commit_context_error(xact);
    ogs_free(m);
}

static void context_request(ogs_gtp_xact_t *xact, ogs_gtp2_context_request_t *req)
{
    ogs_gtp2_f_teid_t remote;
    ogs_nas_5gs_guti_t guti;
    amf_ue_t *ue;
    amf_sess_t *sess;
    ogs_pkbuf_t *proof, *plain;
    uint32_t count;
    if (!get_control(&req->s3_s16_s10_n26_address_and_teid_for_control_plane, &remote) ||
        !req->guti.presence || req->guti.len != sizeof(guti) ||
        !req->complete_tau_request_message.presence || req->complete_tau_request_message.len < 10)
        { ogs_warn("N26 malformed Context Request"); return; }
    /* The three octets MMEGI/MMEC and AMF-ID have the same bit layout. */
    memcpy(&guti, req->guti.data, sizeof(guti)); guti.m_tmsi = be32toh(guti.m_tmsi);
    ue = amf_ue_find_by_guti(&guti);
    if (!ue || ue->n26_departed || ue->n26_nr_phase!=AMF_N26_NR_NONE || !SECURITY_CONTEXT_IS_VALID(ue) || !ue->n26_eps_int) {
        ogs_warn("N26 source context unavailable UE[%d] security[%d] EPS-IA[%u]",
                ue != NULL, ue ? SECURITY_CONTEXT_IS_VALID(ue) : 0,
                ue ? ue->n26_eps_int : 0);
        source_reject(xact, be32toh(remote.teid), OGS_GTP2_CAUSE_CONTEXT_NOT_FOUND); return;
    }
    if (((uint8_t *)req->complete_tau_request_message.data)[0]) return;
    proof = ogs_pkbuf_alloc(NULL, req->complete_tau_request_message.len);
    if (!proof) return;
    ogs_pkbuf_put_data(proof, (uint8_t *)req->complete_tau_request_message.data + 1,
            req->complete_tau_request_message.len - 1);
    plain = ogs_nas_n26_decode_tau(true, ue->selected_int_algorithm,
            ue->selected_enc_algorithm, ue->knas_int, ue->knas_enc, ue->ul_count.i32,
            proof, &count);
    ogs_pkbuf_free(proof);
    if (!plain) {
        ogs_warn("N26 TAU integrity or COUNT validation failed");
        source_reject(xact, be32toh(remote.teid), OGS_GTP2_CAUSE_USER_AUTHENTICATION_FAILED); return;
    }
    if (((plain->data[2] >> 4) & 7) != ue->nas.amf.ksi) {
        ogs_warn("N26 TAU KSI does not match source context"); ogs_pkbuf_free(plain);
        source_reject(xact, be32toh(remote.teid), OGS_GTP2_CAUSE_USER_AUTHENTICATION_FAILED); return;
    }
    ogs_pkbuf_free(plain);
    ue->ul_count.i32 = count;
    ue->n26_remote_teid = be32toh(remote.teid); ue->n26_reply_xact = xact->id;
    ue->n26_failed = false;
    ue->n26_retrieve_pending = ogs_list_count(&ue->sess_list);
    if (!ue->n26_retrieve_pending) {
        ue->n26_failed = true; send_source_context(ue); return;
    }
    ogs_list_for_each(&ue->sess_list, sess)
        if (amf_sess_sbi_discover_and_send(OpenAPI_service_name_nsmf_pdusession,
                    NULL, retrieve, NULL, sess, 61, NULL) != OGS_OK) {
            ue->n26_failed = true;
            if (--ue->n26_retrieve_pending == 0) send_source_context(ue);
        }
}

static void receive(ogs_gtp_node_t *peer, ogs_gtp_xact_t *xact, ogs_gtp2_message_t *m)
{
    amf_ue_t *ue;
    ogs_gtp2_n26_mm_context_t c;
    ogs_gtp2_f_teid_t remote;
    if (m->h.type == OGS_GTP2_CONTEXT_REQUEST_TYPE) {
        context_request(xact, &m->context_request); return;
    }
    if (m->h.type == OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE) {
        amf_n26_handle_forward_relocation_request(xact,&m->forward_relocation_request); return;
    }
    if(m->h.type==OGS_GTP2_FORWARD_RELOCATION_COMPLETE_NOTIFICATION_TYPE) {
        amf_n26_nr_source_complete(amf_ue_find_by_id(m->h.teid),xact);return;
    }
    if(m->h.type==OGS_GTP2_FORWARD_RELOCATION_COMPLETE_ACKNOWLEDGE_TYPE) {
        amf_n26_target_coordinator_complete_response(xact,m->h.teid==OGS_POINTER_TO_UINT(xact->data) ?
            &m->forward_relocation_complete_acknowledge : NULL);return;
    }
    ue = amf_ue_find_by_id(OGS_POINTER_TO_UINT(xact->data));
    if (!ue || m->h.teid != ue->id) return;
    if(m->h.type==OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE) {
        amf_n26_nr_response(ue,xact,&m->forward_relocation_response); return;
    }
    if (m->h.type == OGS_GTP2_CONTEXT_ACKNOWLEDGE_TYPE) {
        ogs_gtp_xact_commit(xact);
        if (m->context_acknowledge.cause.presence && m->context_acknowledge.cause.len >= 2 &&
            ((ogs_gtp2_cause_t *)m->context_acknowledge.cause.data)->value == OGS_GTP2_CAUSE_REQUEST_ACCEPTED)
        {
            ue->n26_departed = true;
            amf_n26_cleanup(ue, 0);
        }
        return;
    }
    if (m->h.type != OGS_GTP2_CONTEXT_RESPONSE_TYPE || !ue->n26_pending) return;
    if (m->context_response.cause.presence && m->context_response.cause.len >= 2 &&
        ((ogs_gtp2_cause_t *)m->context_response.cause.data)->value != OGS_GTP2_CAUSE_REQUEST_ACCEPTED) {
        ogs_gtp_xact_commit_context_error(xact); reject(ue); return;
    }
    if (!m->context_response.cause.presence || m->context_response.cause.len < 2 ||
        ((ogs_gtp2_cause_t *)m->context_response.cause.data)->value != OGS_GTP2_CAUSE_REQUEST_ACCEPTED ||
        !m->context_response.imsi.presence || m->context_response.imsi.len > 8 ||
        !get_control(&m->context_response.sender_f_teid_for_control_plane, &remote) ||
        ogs_gtp2_parse_n26_mm_context(&c, &m->context_response.mme_sgsn_amf_ue_mm_context) != OGS_OK) {
        reject(ue); return;
    }
    ue->n26_context = ogs_gtp2_build_msg(m);
    ue->n26_reply_xact = xact->id;
    ue->n26_remote_teid = be32toh(remote.teid);
    /* Primary authentication is allowed by TS 23.502 4.11.1.3.3.
     * Get the real SUCI/HPLMN from UE rather than guessing MNC length. */
    nas_5gs_send_identity_request(ue);
}

int amf_n26_open(void) { return ogs_n26_open("amf", receive); }

bool amf_n26_registration(amf_ue_t *ue, ogs_nas_5gs_registration_request_t *req)
{
    ogs_gtp2_message_t *m;
    ogs_gtp2_f_teid_t sender;
    ogs_pkbuf_t *packet;
    ogs_gtp_xact_t *xact;
    uint8_t guti[10], *complete;
    uint32_t tmsi;
    int len;
    if (!ogs_n26_peer() || !(req->presencemask &
            OGS_NAS_5GS_REGISTRATION_REQUEST_EPS_NAS_MESSAGE_CONTAINER_PRESENT)) return false;
    if (ue->n26_pending) return true;
    if (req->eps_nas_message_container.length < 9) return false;
    m = ogs_calloc(1, sizeof(*m));
    memcpy(guti, &ue->old_guti, sizeof(guti));
    tmsi = htobe32(ue->old_guti.m_tmsi); memcpy(guti + 6, &tmsi, 4);
    m->context_request.guti.presence = 1; m->context_request.guti.data = guti;
    m->context_request.guti.len = sizeof(guti);
    complete = ogs_malloc(req->eps_nas_message_container.length + 1);
    complete[0] = 0;
    memcpy(complete + 1, req->eps_nas_message_container.buffer, req->eps_nas_message_container.length);
    m->context_request.complete_tau_request_message.presence = 1;
    m->context_request.complete_tau_request_message.data = complete;
    m->context_request.complete_tau_request_message.len = req->eps_nas_message_container.length + 1;
    len = control(&sender, ue->id);
    m->context_request.s3_s16_s10_n26_address_and_teid_for_control_plane.presence = 1;
    m->context_request.s3_s16_s10_n26_address_and_teid_for_control_plane.data = &sender;
    m->context_request.s3_s16_s10_n26_address_and_teid_for_control_plane.len = len;
    m->h.type = OGS_GTP2_CONTEXT_REQUEST_TYPE;
    packet = ogs_gtp2_build_msg(m);
    xact = ogs_gtp_xact_local_create(ogs_n26_peer(), &m->h, packet, timeout, OGS_UINT_TO_POINTER(ue->id));
    if (xact) { ue->n26_pending = true; ogs_gtp_xact_commit(xact); }
    else reject(ue);
    ogs_free(complete); ogs_free(m); return true;
}

void amf_n26_created(amf_sess_t *sess, ogs_sbi_message_t *message)
{
    amf_ue_t *ue = amf_ue_find_by_id(sess->amf_ue_id);
    OpenAPI_sm_context_created_data_t *r = message->SmContextCreatedData;
    ogs_pkbuf_t *n2;
    if (!ue || !ue->n26_pending || ue->n26_failed) return;
    if (message->res_status != 201 || !r || !r->is_pdu_session_id ||
        r->pdu_session_id < 1 || r->pdu_session_id > 15 || !r->n2_sm_info) {
        reject(ue); return;
    }
    sess->psi = r->pdu_session_id;
    n2 = ogs_sbi_find_part_by_content_id(message, r->n2_sm_info->content_id);
    if (!n2) { reject(ue); return; }
    AMF_SESS_STORE_N2_TRANSFER(sess, pdu_session_resource_setup_request, ogs_pkbuf_copy(n2));
    ogs_free(sess->n26_pdn); sess->n26_pdn = NULL;
    if (ue->n26_import_pending && --ue->n26_import_pending == 0) {
        ogs_gtp_xact_t *xact = ogs_gtp_xact_find_by_id(ue->n26_reply_xact);
        ogs_gtp2_message_t *ack = ogs_calloc(1, sizeof(*ack));
        ogs_gtp2_cause_t cause;
        ogs_pkbuf_t *packet;
        if (!xact) { ogs_free(ack); reject(ue); return; }
        memset(&cause, 0, sizeof(cause)); cause.value = OGS_GTP2_CAUSE_REQUEST_ACCEPTED;
        ack->context_acknowledge.cause.presence = 1;
        ack->context_acknowledge.cause.data = &cause;
        ack->context_acknowledge.cause.len = sizeof(cause);
        ack->h.type = OGS_GTP2_CONTEXT_ACKNOWLEDGE_TYPE; ack->h.teid = ue->n26_remote_teid;
        packet = ogs_gtp2_build_msg(ack);
        if (ogs_gtp_xact_update_tx(xact, &ack->h, packet) == OGS_OK) ogs_gtp_xact_commit(xact);
        ogs_free(ack); ue->n26_pending = false;
        nas_5gs_send_registration_accept(ue);
    }
}

bool amf_n26_registration_accept(amf_ue_t *ue)
{
    ogs_gtp2_context_response_t *r;
    amf_sess_t *sess;
    int i;
    char imsi[OGS_MAX_IMSI_BCD_LEN + 1];
    if (!ue->n26_pending) return false;
    if (ue->n26_import_started || ue->n26_failed) return true;
    if (!ue->n26_context) { reject(ue); return true; }
    ue->n26_import_started = true;
    r = ogs_calloc(1, sizeof(*r));
    if (ogs_tlv_parse_msg(r, &ogs_gtp2_tlv_desc_context_response, ue->n26_context,
                OGS_TLV_MODE_T1_L2_I1) != OGS_OK) goto fail;
    ogs_buffer_to_bcd(r->imsi.data, r->imsi.len, imsi);
    if (!ue->supi || strncmp(ue->supi, "imsi-", 5) || strcmp(imsi, ue->supi + 5)) goto fail;
    for (i = 0; i < OGS_MAX_NUM_OF_SESS && r->mme_sgsn_amf_ue_eps_pdn_connections[i].presence; i++) {
        ogs_gtp2_tlv_pdn_connection_t *p = &r->mme_sgsn_amf_ue_eps_pdn_connections[i];
        ogs_pkbuf_t *pdn;
        char apn[OGS_MAX_APN_LEN + 1];
        if (!p->apn.presence || p->apn.len > OGS_MAX_APN_LEN ||
            ogs_fqdn_parse(apn, p->apn.data, p->apn.len) <= 0) goto fail;
        sess = amf_sess_add(ue, i + 1); if (!sess) goto fail;
        sess->dnn = ogs_strdup(apn);
        sess->s_nssai.sst = ue->allowed_nssai.s_nssai[0].sst;
        sess->s_nssai.sd = ue->allowed_nssai.s_nssai[0].sd;
        {
            int j, k;
            bool subscribed = false;
            for (j = 0; j < ue->num_of_slice; j++)
                for (k = 0; k < ue->slice[j].num_of_session; k++)
                    if (!strcmp(ue->slice[j].session[k].name, apn) &&
                        ue->slice[j].s_nssai.sst == sess->s_nssai.sst &&
                        ue->slice[j].s_nssai.sd.v == sess->s_nssai.sd.v) {
                        sess->lbo_roaming_allowed = ue->slice[j].session[k].lbo_roaming_allowed;
                        subscribed = true;
                    }
            if (!subscribed) goto fail;
        }
        pdn = ogs_gtp2_n26_pack_pdn(p); if (!pdn) goto fail;
        sess->n26_pdn = ogs_malloc(ogs_base64_encoded_size(pdn->len));
        ogs_base64_encode_from_buffer(sess->n26_pdn, ogs_base64_encoded_size(pdn->len), pdn->data, pdn->len);
        ogs_pkbuf_free(pdn);
        ue->n26_import_pending++;
    }
    if (!i) goto fail;
    ogs_list_for_each(&ue->sess_list, sess)
        if (sess->n26_pdn && amf_sess_sbi_select_smf(
                    ran_ue_find_by_id(ue->ran_ue_id), ue, sess) != OGS_OK) goto fail;
    ogs_free(r); return true;
fail:
    ogs_free(r); reject(ue); return true;
}
