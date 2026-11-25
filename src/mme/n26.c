/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26.h"
#include "n26-target.h"
#include "mme-sm.h"
#include "mme-fd-path.h"
#include "mme-gtp-path.h"
#include "nas-path.h"
#include "s1ap-path.h"
OGS_STATIC_ASSERT(offsetof(mme_ue_t, lnode) == 0);

static void handover_failure(mme_ue_t *ue, bool confirmed_rejection)
{
    enb_ue_t *source = enb_ue_find_by_id(ue->enb_ue_id);
    bool command_sent = ue->n26_handover_phase == MME_N26_HO_COMMAND_SENT;
    /* A lost completion cannot prove that the target never allocated state.
     * Keep the source owner and forbid another relocation until reconciled. */
    ue->n26_handover_phase = confirmed_rejection ? MME_N26_HO_NONE : MME_N26_HO_UNKNOWN;
    ue->n26_handover_xact = OGS_INVALID_POOL_ID;
    if (source && !command_sent)
        s1ap_send_handover_preparation_failure(source, S1AP_Cause_PR_radioNetwork,
            S1AP_CauseRadioNetwork_ho_failure_in_target_EPC_eNB_or_target_system);
    ogs_warn("N26 connected preparation %s; original EPS sessions and NAS context retained",
        confirmed_rejection ? "rejected before target commit" : "UNKNOWN, reconciliation required");
}

static void handover_timeout(ogs_gtp_xact_t *xact, void *data)
{
    mme_ue_t *ue = mme_ue_find_by_id(OGS_POINTER_TO_UINT(data));
    if (ue && ue->n26_handover_phase == MME_N26_HO_PREPARING &&
        ue->n26_handover_xact == xact->id) handover_failure(ue, false);
}

static void reject(mme_ue_t *ue)
{
    enb_ue_t *enb = enb_ue_find_by_id(ue->enb_ue_id);
    ue->n26_pending = false;
    if (enb) {
        nas_eps_send_tau_reject(enb, ue, OGS_NAS_EMM_CAUSE_NETWORK_FAILURE);
        if (!MME_UE_HAVE_IMSI(ue) && ogs_list_empty(&ue->sess_list))
            s1ap_send_ue_context_release_command(enb, S1AP_Cause_PR_nas,
                    S1AP_CauseNas_normal_release, S1AP_UE_CTX_REL_UE_CONTEXT_REMOVE, 0);
    }
}
static void timeout(ogs_gtp_xact_t *xact, void *data)
{
    mme_ue_t *ue = mme_ue_find_by_id(OGS_POINTER_TO_UINT(data));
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
    f->interface_type = OGS_GTP2_F_TEID_S10_MME_GTP_C;
    f->teid = htobe32(teid);
    return len;
}
static bool fteid(const ogs_tlv_octet_t *t, ogs_gtp2_f_teid_t *f)
{
    if (!t->presence || !t->data ||
        (t->len != OGS_GTP2_F_TEID_IPV4_LEN &&
         t->len != OGS_GTP2_F_TEID_IPV6_LEN &&
         t->len != OGS_GTP2_F_TEID_IPV4V6_LEN)) return false;
    memset(f, 0, sizeof(*f)); memcpy(f, t->data, t->len);
    return true;
}

int mme_n26_handover_required(enb_ue_t *source,
        const S1AP_TargetID_t *target, const S1AP_Cause_t *cause,
        const S1AP_Source_ToTarget_TransparentContainer_t *container)
{
    mme_ue_t *ue = source ? mme_ue_find_by_id(source->mme_ue_id) : NULL;
    sgw_ue_t *sgw = ue ? sgw_ue_find_by_id(ue->sgw_ue_id) : NULL;
    ogs_gtp2_f_teid_t sender, serving;
    ogs_gtp2_header_t h = {0};
    ogs_gtp_xact_t *xact;
    ogs_pkbuf_t *packet;
    int length;
    if (!ue || !sgw || !sgw->gnode || !ogs_n26_peer() || ue->n26_pending ||
        ue->n26_handover_phase != MME_N26_HO_NONE ||
        source->target_ue_id != OGS_INVALID_POOL_ID || !sgw->sgw_s11_teid)
        return OGS_ERROR;
    if (control(&sender, ue->id) != OGS_GTP2_F_TEID_IPV4_LEN) return OGS_ERROR;
    memset(&serving, 0, sizeof(serving));
    serving.interface_type = OGS_GTP2_F_TEID_S11_S4_SGW_GTP_C;
    serving.teid = htobe32(sgw->sgw_s11_teid);
    if (ogs_gtp2_sockaddr_to_f_teid(sgw->gnode->addr.ogs_sa_family == AF_INET ? &sgw->gnode->addr : NULL,
            sgw->gnode->addr.ogs_sa_family == AF_INET6 ? &sgw->gnode->addr : NULL,
            &serving, &length) != OGS_OK || length != OGS_GTP2_F_TEID_IPV4_LEN)
        return OGS_ERROR;
    packet = mme_n26_build_forward_relocation_request(ue, &sender, &serving, target, cause, container);
    if (!packet) return OGS_ERROR;
    h.type = OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE;
    xact = ogs_gtp_xact_local_create(ogs_n26_peer(), &h, packet,
        handover_timeout, OGS_UINT_TO_POINTER(ue->id));
    if (!xact) return OGS_ERROR;
    ue->n26_handover_phase = MME_N26_HO_PREPARING;
    ue->n26_handover_xact = xact->id;
    if (ogs_gtp_xact_commit(xact) != OGS_OK) {
        handover_failure(ue, false); return OGS_ERROR;
    }
    ogs_info("N26 LTE-to-NR Forward Relocation Request sent; source S1/SGW retained");
    return OGS_OK;
}

static void handover_response(mme_ue_t *ue, ogs_gtp_xact_t *xact,
        ogs_gtp2_forward_relocation_response_t *response)
{
    ogs_gtp2_f_teid_t remote;
    enb_ue_t *source;
    const uint8_t *transparent = response->e_utran_transparent_container.data;
    int status = response->cause.presence && response->cause.len >= 2 && response->cause.data ?
        ((ogs_gtp2_cause_t *)response->cause.data)->value : 0;
    bool owned = ue->n26_handover_phase == MME_N26_HO_PREPARING &&
        ue->n26_handover_xact == xact->id;
    ogs_gtp_xact_commit(xact);
    if (!owned) return;
    if (status && status != OGS_GTP2_CAUSE_REQUEST_ACCEPTED) {
        /* The configured target reports no-resources only after every known
         * preparation is cancelled. It must not return a target context or
         * command container with that rejection. Partial/other errors and
         * timeouts retain the original reconciliation boundary. */
        bool rejected=status==OGS_GTP2_CAUSE_SERVICE_NOT_SUPPORTED ||
            (status==OGS_GTP2_CAUSE_NO_RESOURCES_AVAILABLE &&
             !response->sender_s_f_teid_for_control_plane.presence &&
             !response->e_utran_transparent_container.presence);
        handover_failure(ue,rejected); return;
    }
    source = enb_ue_find_by_id(ue->enb_ue_id);
    if (!status || !source ||
        !fteid(&response->sender_s_f_teid_for_control_plane, &remote) ||
        remote.interface_type != OGS_GTP2_F_TEID_N26_AMF_GTP_C || !remote.teid ||
        !response->e_utran_transparent_container.presence ||
        response->e_utran_transparent_container.len < 2 || !transparent || transparent[0] != 3) {
        handover_failure(ue, false); return;
    }
    ue->n26_remote_teid = be32toh(remote.teid);
    {
        OCTET_STRING_t container = {0}, *stored = &container;
        container.buf = (uint8_t *)transparent+1;
        container.size = response->e_utran_transparent_container.len-1;
        OGS_ASN_STORE_DATA(&ue->container, stored);
    }
    source->handover_type = S1AP_HandoverType_eps_to_5gs;
    ue->n26_handover_phase = MME_N26_HO_COMMAND_SENT;
    ue->n26_handover_xact = OGS_INVALID_POOL_ID;
    if (s1ap_send_handover_command(source) != OGS_OK) handover_failure(ue, false);
    /* No source deletion here: target preparation is not target completion. */
}

static void context_request(ogs_gtp_xact_t *xact, ogs_gtp2_context_request_t *req)
{
    ogs_gtp2_message_t *message = ogs_calloc(1, sizeof(*message));
    ogs_gtp2_context_response_t *rsp = &message->context_response;
    ogs_gtp2_cause_t cause;
    ogs_gtp2_f_teid_t remote, sender, pgwc[OGS_MAX_NUM_OF_SESS], pgwu[OGS_MAX_NUM_OF_SESS];
    ogs_gtp2_ambr_t ambr[OGS_MAX_NUM_OF_SESS];
    ogs_gtp2_bearer_qos_t qos;
    uint8_t qosbuf[OGS_MAX_NUM_OF_SESS][GTP2_BEARER_QOS_LEN];
    char apn[OGS_MAX_NUM_OF_SESS][OGS_MAX_APN_LEN + 1];
    uint8_t mm[OGS_GTP2_N26_MM_CONTEXT_MAX_LEN];
    ogs_gtp2_n26_mm_context_t c;
    ogs_nas_eps_guti_t guti;
    mme_ue_t *ue = NULL;
    mme_sess_t *sess;
    ogs_pkbuf_t *proof = NULL, *plain = NULL, *packet;
    uint32_t count = 0;
    int i = 0, len;
    memset(&cause, 0, sizeof(cause));
    cause.value = OGS_GTP2_CAUSE_MANDATORY_IE_INCORRECT;
    memset(&remote, 0, sizeof(remote));
    if (!fteid(&req->s3_s16_s10_n26_address_and_teid_for_control_plane, &remote) ||
        remote.interface_type != OGS_GTP2_F_TEID_N26_AMF_GTP_C) goto reply;
    if (!req->guti.presence || req->guti.len != sizeof(guti) ||
        !req->complete_tau_request_message.presence ||
        req->complete_tau_request_message.len < 10) goto reply;
    memcpy(&guti, req->guti.data, sizeof(guti));
    guti.mme_gid = be16toh(guti.mme_gid); guti.m_tmsi = be32toh(guti.m_tmsi);
    ue = mme_ue_find_by_guti(&guti);
    cause.value = OGS_GTP2_CAUSE_CONTEXT_NOT_FOUND;
    if (!ue || !SECURITY_CONTEXT_IS_VALID(ue)) goto reply;
    proof = ogs_pkbuf_alloc(NULL, req->complete_tau_request_message.len);
    if (!proof) goto reply;
    if (((uint8_t *)req->complete_tau_request_message.data)[0] != 0) goto reply;
    ogs_pkbuf_put_data(proof, (uint8_t *)req->complete_tau_request_message.data + 1,
            req->complete_tau_request_message.len - 1);
    plain = ogs_nas_n26_decode_tau(false, ue->selected_int_algorithm,
            ue->selected_enc_algorithm, ue->knas_int, ue->knas_enc,
            ue->ul_count.i32, proof, &count);
    cause.value = OGS_GTP2_CAUSE_USER_AUTHENTICATION_FAILED;
    if (!plain || ((plain->data[2] >> 4) & 7) != ue->nas_eps.mme.ksi)
        goto reply;
    memset(&c, 0, sizeof(c));
    c.ksi = ue->nas_eps.mme.ksi; c.integrity_algorithm = ue->selected_int_algorithm;
    c.cipher_algorithm = ue->selected_enc_algorithm;
    c.ul_count = count; c.dl_count = ue->dl_count;
    memcpy(c.kasme, ue->kasme, sizeof(c.kasme));
    c.ue_capability_len = ue->ue_network_capability.length;
    if (c.ue_capability_len > sizeof(c.ue_capability)) goto reply;
    memcpy(c.ue_capability, (uint8_t *)&ue->ue_network_capability + 1, c.ue_capability_len);
    c.eps_context_type = ue->nas_eps.mme.tsc ? 2 : 1;
    if (ogs_gtp2_build_n26_mm_context(&rsp->mme_sgsn_amf_ue_mm_context,
                &c, mm, sizeof(mm)) < 0) goto reply;
    ogs_list_for_each(&ue->sess_list, sess) {
        mme_bearer_t *b = mme_default_bearer_in_sess(sess);
        ogs_gtp2_tlv_pdn_connection_t *p;
        if (i == OGS_MAX_NUM_OF_SESS || !b || !sess->session ||
            sess->paa.session_type != OGS_PDU_SESSION_TYPE_IPV4 ||
            ogs_list_count(&sess->bearer_list) != 1) goto reply;
        p = &rsp->mme_sgsn_amf_ue_eps_pdn_connections[i]; p->presence = 1;
        p->apn.presence = 1; p->apn.data = apn[i];
        p->apn.len = ogs_fqdn_build(apn[i], sess->session->name, strlen(sess->session->name));
        p->linked_eps_bearer_id.presence = 1; p->linked_eps_bearer_id.u8 = b->ebi;
        p->ipv4_address.presence = 1; p->ipv4_address.data = &sess->paa.addr;
        p->ipv4_address.len = 4;
        memset(&pgwc[i], 0, sizeof(pgwc[i]));
        pgwc[i].interface_type = OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C;
        pgwc[i].teid = htobe32(sess->pgw_s5c_teid);
        ogs_gtp2_ip_to_f_teid(&sess->pgw_s5c_ip, &pgwc[i], &len);
        p->pgw_s5_s8_ip_address_for_control_plane_or_pmip.presence = 1;
        p->pgw_s5_s8_ip_address_for_control_plane_or_pmip.data = &pgwc[i];
        p->pgw_s5_s8_ip_address_for_control_plane_or_pmip.len = len;
        memset(&pgwu[i], 0, sizeof(pgwu[i]));
        pgwu[i].interface_type = OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U;
        pgwu[i].teid = htobe32(b->pgw_s5u_teid);
        ogs_gtp2_ip_to_f_teid(&b->pgw_s5u_ip, &pgwu[i], &len);
        p->bearer_contexts[0].presence = 1;
        p->bearer_contexts[0].eps_bearer_id = p->linked_eps_bearer_id;
        p->bearer_contexts[0].s5_s8_u_pgw_f_teid.presence = 1;
        p->bearer_contexts[0].s5_s8_u_pgw_f_teid.data = &pgwu[i];
        p->bearer_contexts[0].s5_s8_u_pgw_f_teid.len = len;
        memset(&qos, 0, sizeof(qos));
        qos.qci = b->qos.index; qos.priority_level = b->qos.arp.priority_level;
        qos.pre_emption_capability = b->qos.arp.pre_emption_capability;
        qos.pre_emption_vulnerability = b->qos.arp.pre_emption_vulnerability;
        p->bearer_contexts[0].bearer_level_qos.presence = 1;
        ogs_gtp2_build_bearer_qos(&p->bearer_contexts[0].bearer_level_qos,
                &qos, qosbuf[i], sizeof(qosbuf[i]));
        ambr[i].uplink = htobe32(sess->session->ambr.uplink / 1000);
        ambr[i].downlink = htobe32(sess->session->ambr.downlink / 1000);
        p->aggregate_maximum_bit_rate.presence = 1;
        p->aggregate_maximum_bit_rate.data = &ambr[i];
        p->aggregate_maximum_bit_rate.len = sizeof(ambr[i]); i++;
    }
    if (!i) goto reply;
    len = control(&sender, ue->id);
    rsp->sender_f_teid_for_control_plane.presence = 1;
    rsp->sender_f_teid_for_control_plane.data = &sender;
    rsp->sender_f_teid_for_control_plane.len = len;
    rsp->imsi.presence = 1; rsp->imsi.data = ue->imsi; rsp->imsi.len = ue->imsi_len;
    cause.value = OGS_GTP2_CAUSE_REQUEST_ACCEPTED;
    ue->ul_count.i32 = count;
    xact->data = OGS_UINT_TO_POINTER(ue->id);
reply:
    if (cause.value != OGS_GTP2_CAUSE_REQUEST_ACCEPTED)
        memset(rsp, 0, sizeof(*rsp));
    rsp->cause.presence = 1; rsp->cause.data = &cause; rsp->cause.len = sizeof(cause);
    message->h.type = OGS_GTP2_CONTEXT_RESPONSE_TYPE;
    message->h.teid = be32toh(remote.teid);
    packet = ogs_gtp2_build_msg(message);
    if (packet && ogs_gtp_xact_update_tx(xact, &message->h, packet) == OGS_OK) {
        if (cause.value == OGS_GTP2_CAUSE_REQUEST_ACCEPTED) ogs_gtp_xact_commit(xact);
        else ogs_gtp_xact_commit_context_error(xact);
    }
    if (plain) ogs_pkbuf_free(plain);
    if (proof) ogs_pkbuf_free(proof);
    ogs_free(message);
}

static void receive(ogs_gtp_node_t *peer, ogs_gtp_xact_t *xact, ogs_gtp2_message_t *m)
{
    mme_ue_t *ue;
    ogs_gtp2_n26_mm_context_t c;
    ogs_gtp2_f_teid_t remote;
    char imsi[OGS_MAX_IMSI_BCD_LEN + 1];
    if(m->h.type==OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE) {
        mme_n26_target_receive(xact,&m->forward_relocation_request);return;
    }
    if (m->h.type == OGS_GTP2_CONTEXT_REQUEST_TYPE) {
        context_request(xact, &m->context_request); return;
    }
    if(m->h.type==OGS_GTP2_FORWARD_RELOCATION_COMPLETE_NOTIFICATION_TYPE) {
        /* This is a new remote transaction, not a reply with xact->data. */
        mme_n26_source_complete(mme_ue_find_by_id(m->h.teid),xact);return;
    }
    if(m->h.type==OGS_GTP2_FORWARD_RELOCATION_COMPLETE_ACKNOWLEDGE_TYPE) {
        mme_n26_target_complete_response(xact,m->h.teid==OGS_POINTER_TO_UINT(xact->data) ? &m->forward_relocation_complete_acknowledge : NULL);return;
    }
    ue = mme_ue_find_by_id(OGS_POINTER_TO_UINT(xact->data));
    if (!ue || m->h.teid != ue->id) return;
    if (m->h.type == OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE) {
        handover_response(ue, xact, &m->forward_relocation_response); return;
    }
    if (m->h.type == OGS_GTP2_CONTEXT_ACKNOWLEDGE_TYPE) {
        ogs_gtp_xact_commit(xact);
        if (ue && m->context_acknowledge.cause.presence && m->context_acknowledge.cause.len >= 2 &&
            ((ogs_gtp2_cause_t *)m->context_acknowledge.cause.data)->value == OGS_GTP2_CAUSE_REQUEST_ACCEPTED) {
            sgw_ue_t *sgw = sgw_ue_find_by_id(ue->sgw_ue_id);
            mme_sess_t *sess;
            if (sgw) ogs_list_for_each(&ue->sess_list, sess)
                mme_gtp_send_delete_session_request(NULL, sgw, sess, OGS_GTP_DELETE_N26_SOURCE);
        }
        return;
    }
    if (m->h.type != OGS_GTP2_CONTEXT_RESPONSE_TYPE || !ue || !ue->n26_pending) return;
    if (m->context_response.cause.presence && m->context_response.cause.len >= 2 &&
        ((ogs_gtp2_cause_t *)m->context_response.cause.data)->value != OGS_GTP2_CAUSE_REQUEST_ACCEPTED) {
        ogs_gtp_xact_commit_context_error(xact); reject(ue); return;
    }
    ogs_info("N26 Context Response cause[%u] IMSI[%u] MM[%u] sender[%u]",
            m->context_response.cause.presence && m->context_response.cause.len >= 2 ?
            ((ogs_gtp2_cause_t *)m->context_response.cause.data)->value : 0,
            (unsigned)m->context_response.imsi.presence, (unsigned)m->context_response.mme_sgsn_amf_ue_mm_context.presence,
            (unsigned)m->context_response.sender_f_teid_for_control_plane.presence);
    if (!m->context_response.cause.presence || m->context_response.cause.len < 2 ||
        ((ogs_gtp2_cause_t *)m->context_response.cause.data)->value != OGS_GTP2_CAUSE_REQUEST_ACCEPTED ||
        !m->context_response.imsi.presence || m->context_response.imsi.len > 8 ||
        !fteid(&m->context_response.sender_f_teid_for_control_plane, &remote) ||
        ogs_gtp2_parse_n26_mm_context(&c, &m->context_response.mme_sgsn_amf_ue_mm_context) != OGS_OK) {
        reject(ue); return;
    }
    ogs_buffer_to_bcd(m->context_response.imsi.data, m->context_response.imsi.len, imsi);
    mme_ue_set_imsi(ue, imsi);
    ue->n26_context = ogs_gtp2_build_msg(m);
    if (!ue->n26_context) { reject(ue); return; }
    ue->selected_int_algorithm = c.integrity_algorithm;
    ue->selected_enc_algorithm = c.cipher_algorithm;
    ue->nas_eps.mme.ksi = c.ksi; ue->nas_eps.mme.tsc = 1;
    memcpy(ue->kasme, c.kasme, sizeof(ue->kasme));
    ue->ul_count.i32 = c.ul_count; ue->dl_count = c.dl_count;
    ogs_kdf_nas_eps(OGS_KDF_NAS_INT_ALG, c.integrity_algorithm, ue->kasme, ue->knas_int);
    ogs_kdf_nas_eps(OGS_KDF_NAS_ENC_ALG, c.cipher_algorithm, ue->kasme, ue->knas_enc);
    ue->security_context_available = 1; ue->mac_failed = 0;
    ogs_kdf_kenb(ue->kasme, ue->ul_count.i32, ue->kenb);
    ogs_kdf_nh_enb(ue->kasme, ue->kenb, ue->nh); ue->nhcc = 1;
    ue->n26_reply_xact = xact->id;
    ue->n26_remote_teid = be32toh(remote.teid);
    OGS_FSM_TRAN(&ue->sm, emm_state_initial_context_setup);
    mme_s6a_send_ulr(enb_ue_find_by_id(ue->enb_ue_id), ue, OGS_DIAM_S6A_ULR_SINGLE_REGISTRATION_IND);
}

int mme_n26_open(void) { return ogs_n26_open("mme", receive); }

int mme_n26_complete(mme_ue_t *ue)
{
    ogs_gtp_xact_t *xact = ogs_gtp_xact_find_by_id(ue->n26_reply_xact);
    ogs_gtp2_message_t *ack;
    ogs_gtp2_cause_t cause;
    ogs_pkbuf_t *packet;
    int rv;
    if (!xact) { reject(ue); return OGS_ERROR; }
    ack = ogs_calloc(1, sizeof(*ack));
    memset(&cause, 0, sizeof(cause)); cause.value = OGS_GTP2_CAUSE_REQUEST_ACCEPTED;
    ack->context_acknowledge.cause.presence = 1;
    ack->context_acknowledge.cause.data = &cause;
    ack->context_acknowledge.cause.len = sizeof(cause);
    ack->h.type = OGS_GTP2_CONTEXT_ACKNOWLEDGE_TYPE;
    ack->h.teid = ue->n26_remote_teid;
    packet = ogs_gtp2_build_msg(ack);
    rv = packet ? ogs_gtp_xact_update_tx(xact, &ack->h, packet) : OGS_ERROR;
    if (rv == OGS_OK) rv = ogs_gtp_xact_commit(xact);
    ogs_free(ack);
    if (rv == OGS_OK) ue->n26_pending = false;
    else reject(ue);
    return rv;
}

bool mme_n26_tau(mme_ue_t *ue, ogs_nas_eps_tracking_area_update_request_t *req,
        ogs_pkbuf_t *nas, uint8_t security_type)
{
    ogs_gtp2_message_t *m;
    ogs_gtp2_f_teid_t sender;
    ogs_nas_eps_guti_t guti;
    ogs_gtp_xact_t *xact;
    ogs_pkbuf_t *packet;
    uint8_t *complete;
    int length;
    if (!ogs_n26_peer() || MME_UE_HAVE_IMSI(ue) || !(security_type & 1)) return false;
    if (ue->n26_pending) return true;
    if (ogs_pkbuf_headroom(nas) < 6) return false;
    m = ogs_calloc(1, sizeof(*m)); complete = ogs_malloc(nas->len + 7);
    complete[0] = 0; memcpy(complete + 1, nas->data - 6, nas->len + 6);
    guti = ue->next.guti;
    guti.mme_gid = htobe16(guti.mme_gid); guti.m_tmsi = htobe32(guti.m_tmsi);
    m->context_request.guti.presence = 1; m->context_request.guti.data = &guti;
    m->context_request.guti.len = sizeof(guti);
    m->context_request.complete_tau_request_message.presence = 1;
    m->context_request.complete_tau_request_message.data = complete;
    m->context_request.complete_tau_request_message.len = nas->len + 7;
    length = control(&sender, ue->id);
    m->context_request.s3_s16_s10_n26_address_and_teid_for_control_plane.presence = 1;
    m->context_request.s3_s16_s10_n26_address_and_teid_for_control_plane.data = &sender;
    m->context_request.s3_s16_s10_n26_address_and_teid_for_control_plane.len = length;
    m->h.type = OGS_GTP2_CONTEXT_REQUEST_TYPE;
    packet = ogs_gtp2_build_msg(m);
    xact = ogs_gtp_xact_local_create(ogs_n26_peer(), &m->h, packet, timeout, OGS_UINT_TO_POINTER(ue->id));
    if (xact) { ue->n26_pending = true; ogs_gtp_xact_commit(xact); }
    else reject(ue);
    ogs_free(complete); ogs_free(m);
    return true;
}

uint8_t mme_n26_ula(mme_ue_t *ue)
{
    ogs_gtp2_context_response_t *r = ogs_calloc(1, sizeof(*r));
    mme_sess_t *sess;
    enb_ue_t *enb = enb_ue_find_by_id(ue->enb_ue_id);
    int i;
    if (!ue->n26_context || !enb || ogs_tlv_parse_msg(r, &ogs_gtp2_tlv_desc_context_response,
                ue->n26_context, OGS_TLV_MODE_T1_L2_I1) != OGS_OK) goto fail;
    for (i = 0; i < OGS_MAX_NUM_OF_SESS && r->mme_sgsn_amf_ue_eps_pdn_connections[i].presence; i++) {
        ogs_gtp2_tlv_pdn_connection_t *p = &r->mme_sgsn_amf_ue_eps_pdn_connections[i];
        ogs_gtp2_f_teid_t pgwc, pgwu;
        ogs_session_t *sub;
        mme_bearer_t *b;
        char apn[OGS_MAX_APN_LEN + 1];
        if (!p->apn.presence || p->apn.len > OGS_MAX_APN_LEN ||
            ogs_fqdn_parse(apn, p->apn.data, p->apn.len) <= 0 ||
            !p->ipv4_address.presence || p->ipv4_address.len != 4 ||
            !p->linked_eps_bearer_id.presence ||
            !fteid(&p->pgw_s5_s8_ip_address_for_control_plane_or_pmip, &pgwc) ||
            !fteid(&p->bearer_contexts[0].s5_s8_u_pgw_f_teid, &pgwu)) goto fail;
        sub = mme_session_find_by_apn(ue, apn);
        if (!sub) goto fail;
        sess = mme_sess_add(ue, i + 1); if (!sess) goto fail;
        sess->session = sub; sess->pgw_s5c_teid = be32toh(pgwc.teid);
        ogs_gtp2_f_teid_to_ip(&pgwc, &sess->pgw_s5c_ip);
        sub->smf_ip = sess->pgw_s5c_ip;
        sess->paa.session_type = OGS_PDU_SESSION_TYPE_IPV4;
        memcpy(&sess->paa.addr, p->ipv4_address.data, 4);
        sess->ue_request_type.type = OGS_NAS_EPS_PDN_TYPE_IPV4;
        sess->ue_request_type.value = OGS_NAS_EPS_REQUEST_TYPE_HANDOVER;
        b = mme_default_bearer_in_sess(sess);
        b->ebi = p->linked_eps_bearer_id.u8;
        b->qos = sub->qos;
        b->pgw_s5u_teid = be32toh(pgwu.teid);
        ogs_gtp2_f_teid_to_ip(&pgwu, &b->pgw_s5u_ip);
        OGS_FSM_TRAN(&b->sm, esm_state_active);
        ue->n26_pending_sessions++;
    }
    if (!i) goto fail;
    mme_ue_new_guti(ue);
    OGS_FSM_TRAN(&ue->sm, emm_state_registered);
    /* The first response assigns the SGW S11 TEID. Sending several initial
     * requests with TEID 0 makes the SGW treat them as competing new UEs. */
    sess = mme_sess_first(ue);
    mme_gtp_send_create_session_request(enb, sess, OGS_GTP_CREATE_IN_N26_TAU);
    ogs_pkbuf_free(ue->n26_context); ue->n26_context = NULL;
    ogs_free(r);
    return OGS_NAS_EMM_CAUSE_REQUEST_ACCEPTED;
fail:
    ogs_free(r); reject(ue);
    return OGS_NAS_EMM_CAUSE_NETWORK_FAILURE;
}
