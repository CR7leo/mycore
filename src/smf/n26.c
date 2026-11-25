/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26.h"
#include "policy.h"
#include "gsm-build.h"
#include "nsmf-handler.h"
#include "nsmf-build.h"
#include "ngap-build.h"
#include "gtp-path.h"
#include "pfcp-path.h"
#include "smf-sm.h"
#include "sbi-path.h"
#include "n26-native.h"
#include "n26-visited.h"
#include "n26-s8.h"
#include "ngap-build.h"
#include "ngap-handler.h"
#include "n4-handler.h"
#include "n26-plane.h"
OGS_STATIC_ASSERT(offsetof(smf_sess_t, sbi) == 0);

static uint64_t next_operation_generation;

static void bind_operation_request(smf_sess_t *sess, const void *data, size_t length)
{
    smf_n26_operation_t *op = sess->n26_operation;
    ogs_sha256_ctx sha;
    uint8_t digest[32];
    int i;
    if (!op || !data || !length) return;
    ogs_sha256_init(&sha);
    ogs_sha256_update(&sha, (uint8_t *)op->fingerprint, strlen(op->fingerprint));
    ogs_sha256_update(&sha, data, length);
    ogs_sha256_final(&sha, digest);
    for (i = 0; i < 32; i++) ogs_snprintf(op->fingerprint + i*2, 3, "%02x", digest[i]);
    ogs_info("N26 operation[%llu] PDN[%u] request/resource fingerprint[%s]",
        (unsigned long long)op->generation, sess->id, op->fingerprint);
}

bool smf_n26_operation_busy(smf_sess_t *sess)
{
    return sess && sess->n26_operation &&
        sess->n26_operation->phase != SMF_N26_OP_COMMITTED;
}

void smf_n26_operation_free(smf_sess_t *sess)
{
    smf_n26_operation_t *op = sess->n26_operation;
    if (!op) return;
    if(!smf_n26_native_free(sess)) { op->phase=SMF_N26_OP_MANUAL_BLOCKED; return; }
    if (op->deadline_timer) ogs_timer_delete(op->deadline_timer);
    if (op->source_pfcp) ogs_pkbuf_free(op->source_pfcp);
    ogs_free(op->policy_uri);
    ogs_free(op->visited_uri);
    ogs_free(op->home_uri);
    ogs_free(op);
    sess->n26_operation = NULL;
}

static void operation_timer(void *data)
{
    smf_n26_operation_t *op = data;
    smf_event_t *event = smf_event_new(SMF_EVT_N26_OPERATION_TIMER);
    event->sess_id = op->owner_sess_id;
    event->n26_operation_generation = op->generation;
    if (ogs_queue_push(ogs_app()->queue, event) != OGS_OK)
        ogs_event_free(event);
}

/* Immutable wire-form copy of every source bearer PDR/FAR/QER. The snapshot
 * owns bytes, including GBR and QFI, rather than pointers into live rules. */
static ogs_pkbuf_t *source_plane(smf_sess_t *sess)
{
    smf_bearer_t *b;
    ogs_pfcp_message_t *message;
    ogs_pfcp_session_modification_request_t *req;
    ogs_pkbuf_t *packet;
    ogs_pfcp_pdr_t *pdrs[2];
    ogs_pfcp_far_t *fars[2];
    int i, member = 0, n;
    /* Validate the whole set before serializing. An incomplete or removing
     * member cannot be omitted from the operation's recovery responsibility. */
    ogs_list_for_each(&sess->bearer_list, b) {
        if (++member > OGS_MAX_NUM_OF_BEARER || member*2 > OGS_MAX_NUM_OF_PDR ||
            member*2 > OGS_MAX_NUM_OF_FAR || member > OGS_MAX_NUM_OF_QER ||
            b->qos_remove_pending || !b->ul_pdr || !b->dl_pdr ||
            !b->ul_far || !b->dl_far) return NULL;
    }
    if (!member) return NULL;
    message = ogs_calloc(1, sizeof(*message));
    req = &message->pfcp_session_modification_request;
    ogs_pfcp_pdrbuf_init();
    member = 0;
    ogs_list_for_each(&sess->bearer_list, b) {
        pdrs[0] = b->ul_pdr; pdrs[1] = b->dl_pdr;
        fars[0] = b->ul_far; fars[1] = b->dl_far;
        for (n = 0; n < 2; n++) {
        i = member*2 + n;
        ogs_pfcp_tlv_create_pdr_t p = {0};
        ogs_pfcp_tlv_create_far_t f = {0};
        ogs_pfcp_build_create_pdr(&p, i, pdrs[n]);
        req->update_pdr[i].presence = 1;
        req->update_pdr[i].pdr_id = p.pdr_id;
        req->update_pdr[i].pdi = p.pdi;
        req->update_pdr[i].precedence = p.precedence;
        req->update_pdr[i].qer_id = p.qer_id;
        req->update_pdr[i].far_id = p.far_id;
        req->update_pdr[i].outer_header_removal = p.outer_header_removal;
        ogs_pfcp_build_create_far(&f, i, fars[n]);
        req->update_far[i].presence = 1;
        req->update_far[i].far_id = f.far_id;
        req->update_far[i].apply_action = f.apply_action;
        req->update_far[i].bar_id = f.bar_id;
        if (f.forwarding_parameters.presence) {
            req->update_far[i].update_forwarding_parameters.presence = 1;
            req->update_far[i].update_forwarding_parameters.destination_interface = f.forwarding_parameters.destination_interface;
            req->update_far[i].update_forwarding_parameters.destination_interface_type = f.forwarding_parameters.destination_interface_type;
            req->update_far[i].update_forwarding_parameters.network_instance = f.forwarding_parameters.network_instance;
            req->update_far[i].update_forwarding_parameters.outer_header_creation = f.forwarding_parameters.outer_header_creation;
        }
        }
        if (b->qer) {
        ogs_pfcp_build_update_qer(&req->update_qer[member], member, b->qer, OGS_PFCP_MODIFY_QOS_MODIFY);
        req->update_qer[member].gate_status.presence = 1;
        req->update_qer[member].gate_status.u8 = b->qer->gate_status.value;
        if (b->qer->qfi) {
            req->update_qer[member].qos_flow_identifier.presence = 1;
            req->update_qer[member].qos_flow_identifier.u8 = b->qer->qfi;
        }
        }
        member++;
    }
    message->h.type = OGS_PFCP_SESSION_MODIFICATION_REQUEST_TYPE;
    message->h.seid = sess->upf_n4_seid;
    packet = ogs_pfcp_build_msg(message);
    ogs_pfcp_pdrbuf_clear();
    ogs_free(message);
    return packet;
}

bool smf_n26_operation_begin(smf_sess_t *sess, bool to_eps)
{
    smf_n26_operation_t *op;
    ogs_pfcp_xact_t *xact;
    ogs_sha256_ctx sha;
    uint8_t digest[32];
    char identity[160];
    int i, length;
    if (smf_n26_operation_busy(sess) || !sess->pfcp_node ||
        !ogs_app()->timer_mgr || sess->policy_access_pending ||
        sess->policy_create_pending || sess->policy_delete_pending)
        return false;
    /* Do not overtake an AF/AN/charging resource transaction. */
    ogs_list_for_each(&sess->pfcp_node->local_list, xact)
        if (xact->local_seid == sess->smf_n4_seid) return false;
    smf_n26_operation_free(sess);
    if(sess->n26_operation) return false;
    op = ogs_calloc(1, sizeof(*op));
    op->source_pfcp = source_plane(sess);
    op->budget = ogs_local_conf()->time.message.sbi.client_wait_duration +
        ogs_local_conf()->time.message.pfcp.t1_response_duration *
        (ogs_local_conf()->time.message.pfcp.n1_response_rcount + 1) +
        ogs_local_conf()->time.message.pfcp.t1_holding_duration;
    if (!op->source_pfcp || op->budget <= 0) {
        if (op->source_pfcp) ogs_pkbuf_free(op->source_pfcp);
        ogs_free(op);
        return false;
    }
    op->generation = ++next_operation_generation;
    op->phase = SMF_N26_OP_PREPARING;
    op->owner_sess_id = sess->id;
    op->source_epc = sess->epc;
    op->to_eps = to_eps;
    op->cp_seid = sess->smf_n4_seid;
    op->up_seid = sess->upf_n4_seid;
    op->peer_recovery = sess->pfcp_node->remote_recovery;
    op->source_qos = sess->session.qos;
    op->source_ambr = sess->session.ambr;
    if (sess->policy_association.resource_uri)
        op->policy_uri = ogs_strdup(sess->policy_association.resource_uri);
    if (sess->vsmf_pdu_session_uri)
        op->visited_uri = ogs_strdup(sess->vsmf_pdu_session_uri);
    if (sess->h_smf_uri) op->home_uri = ogs_strdup(sess->h_smf_uri);
    length = ogs_snprintf(identity, sizeof(identity), "%u|%u|%llu|%llu|%u|%u",
        sess->id, sess->psi, (unsigned long long)op->cp_seid,
        (unsigned long long)op->up_seid, op->peer_recovery, to_eps);
    ogs_sha256_init(&sha);
    ogs_sha256_update(&sha, (uint8_t *)identity, length);
    ogs_sha256_update(&sha, op->source_pfcp->data, op->source_pfcp->len);
    if (sess->n26_import_pdn)
        ogs_sha256_update(&sha, sess->n26_import_pdn->data, sess->n26_import_pdn->len);
    ogs_sha256_final(&sha, digest);
    for (i = 0; i < 32; i++) ogs_snprintf(op->fingerprint + i*2, 3, "%02x", digest[i]);
    op->started = ogs_get_monotonic_time();
    op->deadline_timer = ogs_timer_add(ogs_app()->timer_mgr, operation_timer, op);
    ogs_assert(op->deadline_timer);
    sess->n26_operation = op;
    sess->n26_switching = true;
    ogs_timer_start(op->deadline_timer, op->budget);
    ogs_info("N26 operation[%llu] PDN[%u] peer-recovery[%u] budget-us[%lld] fingerprint[%s]",
        (unsigned long long)op->generation, sess->id, op->peer_recovery,
        (long long)op->budget, op->fingerprint);
    return true;
}

void smf_n26_operation_unknown(smf_sess_t *sess, const char *reason)
{
    smf_n26_operation_t *op = sess->n26_operation;
    sess->n26_switching = true;
    if (!op) {
        /* A missing owner is itself an immediate manual stop, never CLEAN. */
        op = sess->n26_operation = ogs_calloc(1, sizeof(*op));
        op->generation = ++next_operation_generation;
        op->owner_sess_id = sess->id;
        op->cp_seid = sess->smf_n4_seid; op->up_seid = sess->upf_n4_seid;
        if (sess->policy_association.resource_uri)
            op->policy_uri = ogs_strdup(sess->policy_association.resource_uri);
        if (sess->vsmf_pdu_session_uri)
            op->visited_uri = ogs_strdup(sess->vsmf_pdu_session_uri);
        if (sess->h_smf_uri) op->home_uri = ogs_strdup(sess->h_smf_uri);
        if (sess->pfcp_node) op->peer_recovery = sess->pfcp_node->remote_recovery;
        op->phase = SMF_N26_OP_MANUAL_BLOCKED;
    } else if (op->phase != SMF_N26_OP_MANUAL_BLOCKED) op->phase = SMF_N26_OP_UNKNOWN;
    ogs_error("N26 operation[%llu] PDN[%u] UNKNOWN owner retained: %s; fence-confirmed[%d]",
        (unsigned long long)op->generation, sess->id, reason,
        op->fence == SMF_N26_FENCED_CONFIRMED);
}

void smf_n26_operation_deadline(smf_sess_t *sess, uint64_t generation)
{
    if(smf_n26_visited_deadline(sess,generation))return;
    smf_n26_operation_t *op = sess ? sess->n26_operation : NULL;
    if (!op || op->generation != generation || op->phase == SMF_N26_OP_COMMITTED) return;
    op->phase = SMF_N26_OP_MANUAL_BLOCKED;
    sess->n26_switching = true;
    ogs_error("N26 operation[%llu] PDN[%u] MANUAL_BLOCKED; address and cleanup owner retained",
        (unsigned long long)generation, sess->id);
}

static char *encode(ogs_pkbuf_t *p)
{
    int len = ogs_base64_encoded_size(p->len);
    char *s = ogs_malloc(len);
    if (s) ogs_base64_encode_from_buffer(s, len, p->data, p->len);
    return s;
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

bool smf_n26_home_dnn_matches(smf_sess_t *sess, const char *dnn)
{
    char *oi = ogs_dnn_oi_from_plmn_id(&ogs_local_conf()->serving_plmn_id[0]);
    char *expected = ogs_msprintf("%s.%s", sess->session.name, oi);
    bool match = dnn && !ogs_strcasecmp(dnn, expected);
    ogs_free(expected); ogs_free(oi);
    return match;
}

bool smf_n26_set_visited_uri(smf_sess_t *sess, const char *uri)
{
    OpenAPI_uri_scheme_e scheme;
    char *fqdn = NULL;
    uint16_t port = 0;
    ogs_sockaddr_t *addr = NULL, *addr6 = NULL;
    ogs_sbi_client_t *client = NULL;
    if (!ogs_sbi_getaddr_from_uri(&scheme, &fqdn, &port, &addr, &addr6, (char *)uri) ||
        scheme == OpenAPI_uri_scheme_NULL) return false;
    client = ogs_sbi_client_find(scheme, fqdn, port, addr, addr6);
    if (!client) client = ogs_sbi_client_add(scheme, fqdn, port, addr, addr6);
    if (fqdn) ogs_free(fqdn);
    if (addr) ogs_freeaddrinfo(addr);
    if (addr6) ogs_freeaddrinfo(addr6);
    if (!client) return false;
    if (sess->vsmf_pdu_session_uri) ogs_free(sess->vsmf_pdu_session_uri);
    sess->vsmf_pdu_session_uri = ogs_strdup(uri);
    OGS_SBI_SETUP_CLIENT(&sess->v_smf, client);
    return true;
}

bool smf_n26_prepare(smf_sess_t *sess)
{
    smf_bearer_t *b = smf_default_bearer_in_sess(sess), *other;
    smf_sess_t *s;
    smf_ue_t *ue = smf_ue_find_by_id(sess->smf_ue_id);
    unsigned int used = 0;
    int i;
    if (sess->n26_mapping_deleted || sess->policy_psi_internal || !smf_self()->n26 || !ue || !b || sess->session.session_type != OGS_PDU_SESSION_TYPE_IPV4 ||
        !ogs_list_count(&sess->bearer_list) || (sess->epc && ogs_list_count(&sess->bearer_list)!=1)) return false;
    if (sess->session.ssc_mode && sess->session.ssc_mode != OGS_SSC_MODE_1) return false;
    if (!sess->session.ssc_mode) sess->session.ssc_mode = OGS_SSC_MODE_1;
    if (HOME_ROUTED_ROAMING_IN_VSMF(sess))
        return sess->n26_home_info && sess->n26;
    if(!sess->epc) {
        smf_bearer_t *pending[OGS_MAX_NUM_OF_BEARER];uint8_t ebi[OGS_MAX_NUM_OF_BEARER];unsigned count=0,j;
        /* EBI is UE-wide and is not the QFI. Validate the whole active set
         * before publishing any new EPS identity into NAS. */
        ogs_list_for_each(&ue->sess_list,s)ogs_list_for_each(&s->bearer_list,other)if(other->ebi) {
            if(other->ebi<5 || other->ebi>15 || (used&(1u<<other->ebi)))return false;
            used|=1u<<other->ebi;
        }
        ogs_list_for_each(&sess->bearer_list,other) {
            if(other->qos_remove_pending || !other->qfi_node || !other->qfi || other->qfi>OGS_MAX_QOS_FLOW_ID || *other->qfi_node!=other->qfi)return false;
            if(other->ebi)continue;
            if(count>=OGS_MAX_NUM_OF_BEARER)return false;
            for(j=5;j<=15 && (used&(1u<<j));j++);
            if(j>15)return false;
            pending[count]=other;ebi[count++]=j;used|=1u<<j;
        }
        for(j=0;j<count;j++)pending[j]->ebi=ebi[j];
    }
    if (!sess->s_nssai.sst) {
        ogs_sbi_nf_info_t *info;
        ogs_list_for_each(&ogs_sbi_self()->nf_instance->nf_info_list, info) {
            int j, k;
            for (j = 0; j < info->smf.num_of_slice; j++)
                for (k = 0; k < info->smf.slice[j].num_of_dnn; k++)
                    if (!strcmp(info->smf.slice[j].dnn[k], sess->session.name)) {
                        if (sess->s_nssai.sst &&
                            (sess->s_nssai.sst != info->smf.slice[j].s_nssai.sst ||
                             sess->s_nssai.sd.v != info->smf.slice[j].s_nssai.sd.v))
                            return false; /* No arbitrary choice between slices. */
                        sess->s_nssai = info->smf.slice[j].s_nssai;
                    }
        }
        if (!sess->s_nssai.sst) return false;
    }
    if (!b->ebi) {
        ogs_list_for_each(&ue->sess_list, s)
            ogs_list_for_each(&s->bearer_list, other)
                if (other->ebi < 16) used |= 1u << other->ebi;
        for (i = 5; i <= 15 && (used & (1u << i)); i++);
        if (i > 15) return false;
        b->ebi = i;
    }
    if (!b->qfi_node) {
        ogs_pool_alloc(&sess->qfi_pool, &b->qfi_node);
        if (!b->qfi_node) return false;
        b->qfi = *b->qfi_node;
    }
    if (!b->qos.index) b->qos = sess->session.qos;
    sess->n26 = true;
    return true;
}

static ogs_pkbuf_t *pdn(smf_sess_t *sess)
{
    ogs_gtp2_tlv_pdn_connection_t p;
    ogs_gtp2_f_teid_t cp, up;
    ogs_gtp2_bearer_qos_t qos;
    ogs_gtp2_ambr_t ambr;
    uint8_t qbuf[GTP2_BEARER_QOS_LEN];
    char apn[OGS_MAX_APN_LEN + 1];
    int len;
    smf_bearer_t *b = smf_default_bearer_in_sess(sess);
    if (sess->n26_switching || ogs_list_count(&sess->bearer_list)!=1 || !smf_n26_prepare(sess) || !sess->psi) return NULL;
    memset(&p, 0, sizeof(p)); memset(&cp, 0, sizeof(cp)); memset(&up, 0, sizeof(up));
    p.presence = 1; p.apn.presence = 1; p.apn.data = apn;
    p.apn.len = ogs_fqdn_build(apn, sess->session.name, strlen(sess->session.name));
    p.linked_eps_bearer_id.presence = 1; p.linked_eps_bearer_id.u8 = b->ebi;
    p.ipv4_address.presence = 1; p.ipv4_address.data = &sess->paa.addr; p.ipv4_address.len = 4;
    ogs_gtp2_sockaddr_to_f_teid(ogs_gtp_self()->gtpc_addr, ogs_gtp_self()->gtpc_addr6, &cp, &len);
    cp.interface_type = OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C; cp.teid = htobe32(sess->smf_n4_teid);
    if (HOME_ROUTED_ROAMING_IN_VSMF(sess)) {
        cp = sess->n26_home_c;
        len = OGS_GTP2_F_TEID_IPV4_LEN;
    }
    p.pgw_s5_s8_ip_address_for_control_plane_or_pmip.presence = 1;
    p.pgw_s5_s8_ip_address_for_control_plane_or_pmip.data = &cp;
    p.pgw_s5_s8_ip_address_for_control_plane_or_pmip.len = len;
    ogs_gtp2_sockaddr_to_f_teid(sess->local_ul_addr ? sess->local_ul_addr : b->pgw_s5u_addr,
            sess->local_ul_addr6 ? sess->local_ul_addr6 : b->pgw_s5u_addr6, &up, &len);
    up.interface_type = OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U;
    up.teid = htobe32(sess->local_ul_teid ? sess->local_ul_teid : b->pgw_s5u_teid);
    if(HOME_ROUTED_ROAMING_IN_HSMF(sess) && b->n26_s8_pdr) {
        if(!b->pgw_s5u_addr || b->pgw_s5u_addr6 || b->n26_s8_pdr->f_teid.ch ||
            b->pgw_s5u_teid!=b->n26_s8_pdr->f_teid.teid || !b->pgw_s5u_teid)return NULL;
        ogs_gtp2_sockaddr_to_f_teid(b->pgw_s5u_addr,NULL,&up,&len);
        up.interface_type=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U;up.teid=htobe32(b->pgw_s5u_teid);
    }
    if (HOME_ROUTED_ROAMING_IN_VSMF(sess)) {
        up = sess->n26_home_u;
        len = OGS_GTP2_F_TEID_IPV4_LEN;
    }
    p.bearer_contexts[0].presence = 1;
    p.bearer_contexts[0].eps_bearer_id = p.linked_eps_bearer_id;
    p.bearer_contexts[0].s5_s8_u_pgw_f_teid.presence = 1;
    p.bearer_contexts[0].s5_s8_u_pgw_f_teid.data = &up;
    p.bearer_contexts[0].s5_s8_u_pgw_f_teid.len = len;
    memset(&qos, 0, sizeof(qos));
    qos.qci = b->qos.index; qos.priority_level = b->qos.arp.priority_level;
    qos.pre_emption_capability = b->qos.arp.pre_emption_capability;
    qos.pre_emption_vulnerability = b->qos.arp.pre_emption_vulnerability;
    if (sess->policy_n7) {
        qos.pre_emption_capability = smf_policy_arp_to_eps(b->qos.arp.pre_emption_capability);
        qos.pre_emption_vulnerability = smf_policy_arp_to_eps(b->qos.arp.pre_emption_vulnerability);
    }
    if (HOME_ROUTED_ROAMING_IN_VSMF(sess)) qos = sess->n26_home_qos;
    p.bearer_contexts[0].bearer_level_qos.presence = 1;
    ogs_gtp2_build_bearer_qos(&p.bearer_contexts[0].bearer_level_qos, &qos, qbuf, sizeof(qbuf));
    ambr.uplink = htobe32(sess->session.ambr.uplink / 1000);
    ambr.downlink = htobe32(sess->session.ambr.downlink / 1000);
    p.aggregate_maximum_bit_rate.presence = 1; p.aggregate_maximum_bit_rate.data = &ambr;
    p.aggregate_maximum_bit_rate.len = sizeof(ambr);
    return ogs_gtp2_n26_pack_pdn(&p);
}

/* TS 29.502 6.1.6.2.31/32: Bytes include the complete GTP IE header. */
static char *encode_ie(uint8_t type, const ogs_tlv_octet_t *tlv)
{
    ogs_pkbuf_t *p = ogs_pkbuf_alloc(NULL, tlv->len + 4);
    uint16_t len = htobe16(tlv->len);
    char *s;
    if (!p) return NULL;
    ogs_pkbuf_put_u8(p, type);
    ogs_pkbuf_put_data(p, &len, 2);
    ogs_pkbuf_put_u8(p, 0);
    ogs_pkbuf_put_data(p, tlv->data, tlv->len);
    s = encode(p); ogs_pkbuf_free(p); return s;
}

static ogs_pkbuf_t *decode_ie(const char *s, uint8_t type, size_t size)
{
    ogs_pkbuf_t *p = decode(s);
    uint16_t len;
    if (!p) return NULL;
    if (p->len != size + 4 || p->data[0] != type || p->data[3]) goto fail;
    memcpy(&len, p->data + 1, 2);
    if (be16toh(len) != size) goto fail;
    ogs_pkbuf_pull(p, 4); return p;
fail:
    ogs_warn("N26 invalid encoded IE type[%u] expected-size[%zu] decoded[%u]",
            type, size, p->len);
    ogs_pkbuf_free(p); return NULL;
}

#include "n26-s8.inc"

bool smf_n26_hr_export(smf_sess_t *sess, OpenAPI_pdu_session_created_data_t *data)
{
    ogs_pkbuf_t *packet = pdn(sess);
    ogs_gtp2_tlv_pdn_connection_t p;
    OpenAPI_eps_bearer_info_t *b;
    if (!packet) return false;
    if (ogs_gtp2_n26_unpack_pdn(&p, packet) != OGS_OK) {
        ogs_pkbuf_free(packet); return false;
    }
    data->eps_pdn_cnx_info = OpenAPI_eps_pdn_cnx_info_create(
            encode_ie(87, &p.pgw_s5_s8_ip_address_for_control_plane_or_pmip),
            NULL, NULL, true, p.linked_eps_bearer_id.u8);
    b = OpenAPI_eps_bearer_info_create(p.linked_eps_bearer_id.u8,
            encode_ie(87, &p.bearer_contexts[0].s5_s8_u_pgw_f_teid),
            encode_ie(80, &p.bearer_contexts[0].bearer_level_qos));
    data->eps_bearer_info = OpenAPI_list_create();
    OpenAPI_list_add(data->eps_bearer_info, b);
    ogs_pkbuf_free(packet);
    return true;
}

bool smf_n26_hr_cache_mapping(smf_sess_t *sess,const ogs_nas_mapped_eps_bearer_contexts_t *mapped)
{
    const uint8_t *raw;size_t pos=0;unsigned used=0,i;ogs_pkbuf_t *staged[16]={0};void *delta=NULL;
    if(!sess || !HOME_ROUTED_ROAMING_IN_VSMF(sess) || !sess->n26 || smf_n26_operation_busy(sess) ||
        !mapped || !mapped->buffer || !mapped->length || mapped->length>SMF_N26_MAPPED_EPS_MAX_LEN)return false;
    raw=mapped->buffer;
    while(pos<mapped->length) {
        unsigned ebi,op,parameters,j,qci=0;size_t end,p;bool qos=false,tft=false;
        if(mapped->length-pos<4)goto fail;
        ebi=raw[pos]>>4;op=raw[pos+3]>>6;parameters=raw[pos+3]&15;
        end=pos+3+((unsigned)raw[pos+1]<<8)+raw[pos+2];p=pos+4;
        if(ebi<5 || ebi>15 || (raw[pos]&15) || (raw[pos+3]&0x20) || (used&(1u<<ebi)) || end<p || end>mapped->length)goto fail;
        used|=1u<<ebi;
        if(op==2) {
            if((raw[pos+3]&0x10) || parameters || end!=p || !sess->n26_hr_mapped_context[ebi])goto fail;
        } else if(op==1) {
            unsigned kinds=0;
            if(!(raw[pos+3]&0x10))goto fail; /* Complete replacement, not a partial cached parameter set. */
            for(j=0;j<parameters;j++) {
                unsigned kind,length;
                if(end-p<2)goto fail;
                kind=raw[p++];length=raw[p++];if(!length || length>end-p || kind>15 || (kinds&(1u<<kind)))goto fail;
                kinds|=1u<<kind;
                if(kind==1) {
                    if((length!=1 && length!=5 && length!=9 && length!=13) || !(qci=raw[p]))goto fail;
                    qos=true;
                } else if(kind==3) {
                    ogs_gtp2_tft_t value;ogs_tlv_octet_t encoded={0};encoded.presence=1;encoded.data=(void *)(raw+p);encoded.len=length;
                    if(ogs_gtp2_parse_tft(&value,&encoded)!=(int)length || value.code!=OGS_GTP2_TFT_CODE_CREATE_NEW_TFT || !value.num_of_packet_filter)goto fail;
                    tft=true;
                }
                p+=length;
            }
            if(p!=end || !qos || (qci<=4 && !tft))goto fail;
            staged[ebi]=ogs_pkbuf_alloc(NULL,end-pos);if(!staged[ebi])goto fail;
            ogs_pkbuf_put_data(staged[ebi],raw+pos,end-pos);
        } else goto fail;
        pos=end;
    }
    delta=ogs_memdup(mapped->buffer,mapped->length);if(!delta)goto fail;
    /* No partial publication when another member or parameter is invalid. */
    for(i=5;i<16;i++)if(used&(1u<<i)) {
        if(sess->n26_hr_mapped_context[i])ogs_pkbuf_free(sess->n26_hr_mapped_context[i]);
        sess->n26_hr_mapped_context[i]=staged[i];staged[i]=NULL;
        sess->n26_home_eps_mask&=~(1u<<i);sess->n26_home_eps_qfi[i]=0;
    }
    OGS_NAS_CLEAR_DATA(&sess->h_smf_mapped_eps_bearer_contexts);
    sess->h_smf_mapped_eps_bearer_contexts.buffer=delta;sess->h_smf_mapped_eps_bearer_contexts.length=mapped->length;
    return true;
fail:
    for(i=0;i<16;i++)if(staged[i])ogs_pkbuf_free(staged[i]);
    ogs_free(delta);return false;
}
bool smf_n26_hr_store(smf_sess_t *sess, OpenAPI_pdu_session_created_data_t *data)
{
    OpenAPI_eps_bearer_info_t *b;
    ogs_pkbuf_t *cp = NULL, *up = NULL, *qos = NULL;
    ogs_tlv_octet_t t;
    smf_bearer_t *bearer = smf_default_bearer_in_sess(sess);
    bool ok = false;
    if (!data->eps_pdn_cnx_info && !data->eps_bearer_info) return !sess->n26_importing;
    if (!smf_self()->n26) return true;
    if (!data->eps_pdn_cnx_info || !data->eps_pdn_cnx_info->is_linked_bearer_id ||
        !data->eps_bearer_info || data->eps_bearer_info->count != 1 || !bearer) {
        ogs_warn("N26 incomplete EPS metadata connection[%d] linked[%d] bearers[%d] default[%d]",
            data->eps_pdn_cnx_info != NULL, data->eps_pdn_cnx_info ? data->eps_pdn_cnx_info->is_linked_bearer_id : 0,
            data->eps_bearer_info ? (int)data->eps_bearer_info->count : 0, bearer != NULL);
        return false;
    }
    b = data->eps_bearer_info->first->data;
    if (b->ebi < 5 || b->ebi > 15 || b->ebi != data->eps_pdn_cnx_info->linked_bearer_id) {
        ogs_warn("N26 invalid EBI metadata [%d:%d]", b->ebi, data->eps_pdn_cnx_info->linked_bearer_id); return false;
    }
    cp = decode_ie(data->eps_pdn_cnx_info->pgw_s8c_fteid, 87, 9);
    up = decode_ie(b->pgw_s8u_fteid, 87, 9);
    qos = decode_ie(b->bearer_level_qo_s, 80, GTP2_BEARER_QOS_LEN);
    if (!cp || !up || !qos) goto out;
    memset(&sess->n26_home_c, 0, sizeof(sess->n26_home_c));
    memset(&sess->n26_home_u, 0, sizeof(sess->n26_home_u));
    memcpy(&sess->n26_home_c, cp->data, 9); memcpy(&sess->n26_home_u, up->data, 9);
    if (!sess->n26_home_c.ipv4 || sess->n26_home_c.ipv6 ||
        !sess->n26_home_u.ipv4 || sess->n26_home_u.ipv6 ||
        sess->n26_home_c.interface_type != OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C ||
        sess->n26_home_u.interface_type != OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U ||
        !sess->n26_home_c.teid || !sess->n26_home_u.teid) {
        ogs_warn("N26 invalid home F-TEIDs CP[%u:%u] UP[%u:%u]",
                sess->n26_home_c.interface_type, be32toh(sess->n26_home_c.teid),
                sess->n26_home_u.interface_type, be32toh(sess->n26_home_u.teid)); goto out;
    }
    memset(&t, 0, sizeof(t)); t.presence = 1; t.data = qos->data; t.len = qos->len;
    if (ogs_gtp2_parse_bearer_qos(&sess->n26_home_qos, &t) != GTP2_BEARER_QOS_LEN) goto out;
    bearer->ebi = b->ebi;
    sess->session.qos.index = bearer->qos.index = sess->n26_home_qos.qci;
    sess->session.qos.arp.priority_level = bearer->qos.arp.priority_level = sess->n26_home_qos.priority_level;
    sess->session.qos.arp.pre_emption_capability = bearer->qos.arp.pre_emption_capability = sess->n26_home_qos.pre_emption_capability;
    sess->session.qos.arp.pre_emption_vulnerability = bearer->qos.arp.pre_emption_vulnerability = sess->n26_home_qos.pre_emption_vulnerability;
    if (sess->policy_n7) {
        sess->session.qos.arp.pre_emption_capability = bearer->qos.arp.pre_emption_capability =
            smf_policy_arp_from_eps(sess->n26_home_qos.pre_emption_capability);
        sess->session.qos.arp.pre_emption_vulnerability = bearer->qos.arp.pre_emption_vulnerability =
            smf_policy_arp_from_eps(sess->n26_home_qos.pre_emption_vulnerability);
    }
    sess->n26_home_info = sess->n26 = true;
    {
        if(!smf_n26_s8_cache_created(sess,data))goto out;
    }
    ok = true;
out:
    if (cp) ogs_pkbuf_free(cp);
    if (up) ogs_pkbuf_free(up);
    if (qos) ogs_pkbuf_free(qos);
    return ok;
}

bool smf_n26_hr_fill_create(smf_sess_t *sess, OpenAPI_pdu_session_create_data_t *data)
{
    ogs_gtp2_tlv_pdn_connection_t p;
    double *ebi;
    if (!sess->n26_import_pdn ||
        ogs_gtp2_n26_unpack_pdn(&p, sess->n26_import_pdn) != OGS_OK) return false;
    data->is_pdu_session_id = false;
    data->pdu_session_id = 0;
    data->request_type = OpenAPI_request_type_NULL;
    data->pgw_s8c_fteid = encode_ie(87, &p.pgw_s5_s8_ip_address_for_control_plane_or_pmip);
    data->eps_bearer_id = OpenAPI_list_create();
    if(sess->n26_visited) {
        unsigned i;
        data->is_ho_preparation_indication=true;data->ho_preparation_indication=true;
        for(i=0;i<OGS_BEARER_PER_UE;i++)if(p.bearer_contexts[i].presence) {
            ebi=ogs_malloc(sizeof(*ebi));*ebi=p.bearer_contexts[i].eps_bearer_id.u8;
            OpenAPI_list_add(data->eps_bearer_id,ebi);
        }
    } else {
        ebi = ogs_malloc(sizeof(*ebi)); *ebi = p.linked_eps_bearer_id.u8;
        OpenAPI_list_add(data->eps_bearer_id, ebi);
    }
    return data->pgw_s8c_fteid != NULL;
}

static void retrieve(smf_sess_t *sess, ogs_sbi_stream_t *stream)
{
    ogs_pkbuf_t *p = pdn(sess);
    ogs_sbi_message_t response;
    OpenAPI_sm_context_retrieved_data_t data;
    char *s;
    if (!p) {
        ogs_sbi_server_send_error(stream, 409, NULL, "EPS interworking unavailable", NULL, NULL);
        return;
    }
    s = encode(p); ogs_pkbuf_free(p);
    memset(&response, 0, sizeof(response)); memset(&data, 0, sizeof(data));
    data.ue_eps_pdn_connection = s; response.SmContextRetrievedData = &data;
    ogs_sbi_server_send_response(stream, ogs_sbi_build_response(&response, 200));
    ogs_free(s);
}

static void pfcp_timeout(ogs_pfcp_xact_t *xact, void *data)
{
    smf_sess_t *sess = smf_sess_find_by_id(OGS_POINTER_TO_UINT(data));
    ogs_sbi_stream_t *stream;
    if (!sess) return;
    if (xact && sess->n26_operation &&
        xact->resource_operation_generation != sess->n26_operation->generation) return;
    stream = ogs_sbi_stream_find_by_id(sess->n26_stream);
    if (stream) ogs_sbi_server_send_error(stream, 504, NULL, "N26 user plane update timed out", NULL, NULL);
    smf_n26_operation_unknown(sess, "PFCP response timeout; forwarding result is unknown");
}

static bool update_plane(smf_sess_t *sess, bool to_eps)
{
    ogs_pfcp_message_t *m = ogs_calloc(1, sizeof(*m));
    ogs_pfcp_session_modification_request_t *req = &m->pfcp_session_modification_request;
    ogs_pfcp_xact_t *xact;
    ogs_pkbuf_t *packet;
    smf_bearer_t *b = smf_default_bearer_in_sess(sess);
    ogs_pfcp_pdr_t *pdrs[2] = {b->ul_pdr, b->dl_pdr};
    ogs_pfcp_far_t *fars[2] = {b->ul_far, b->dl_far};
    int i;
    if (!b->qer) {
        b->qer = ogs_pfcp_qer_add(&sess->pfcp);
        if (!b->qer) { ogs_free(m); return false; }
        b->qer->qfi = b->qfi;
        b->qer->mbr.uplink = sess->session.ambr.uplink;
        b->qer->mbr.downlink = sess->session.ambr.downlink;
        ogs_pfcp_pdr_associate_qer(b->ul_pdr, b->qer);
        ogs_pfcp_pdr_associate_qer(b->dl_pdr, b->qer);
        ogs_pfcp_build_create_qer(&req->create_qer[0], 0, b->qer);
    } else {
        /* Apply the N7-authorized AMBR to the real default-bearer QER,
         * including when the QFI did not change during the access switch. */
        b->qer->mbr.uplink = sess->session.ambr.uplink;
        b->qer->mbr.downlink = sess->session.ambr.downlink;
        b->qer->qfi = b->qfi;
        ogs_pfcp_build_update_qer(&req->update_qer[0], 0, b->qer,
                OGS_PFCP_MODIFY_QOS_MODIFY);
        req->update_qer[0].qos_flow_identifier.presence = 1;
        req->update_qer[0].qos_flow_identifier.u8 = b->qfi;
    }
    b->ul_pdr->qfi = to_eps ? 0 : b->qfi;
    b->ul_pdr->src_if_type_presence = true;
    b->ul_pdr->src_if_type = to_eps ? OGS_PFCP_3GPP_INTERFACE_TYPE_S5_S8_U :
        sess->n26_hr_h_import ? OGS_PFCP_3GPP_INTERFACE_TYPE_N9_FOR_ROAMING :
        OGS_PFCP_3GPP_INTERFACE_TYPE_N3_3GPP_ACCESS;
    b->dl_far->dst_if_type_presence = true;
    b->dl_far->dst_if_type = b->ul_pdr->src_if_type;
    b->dl_far->apply_action = (to_eps || sess->n26_hr_h_import) ? OGS_PFCP_APPLY_ACTION_FORW :
        OGS_PFCP_APPLY_ACTION_BUFF | OGS_PFCP_APPLY_ACTION_NOCP;
    ogs_pfcp_pdrbuf_init();
    for (i = 0; i < 2; i++) {
        ogs_pfcp_tlv_create_pdr_t p;
        ogs_pfcp_tlv_create_far_t f;
        memset(&p, 0, sizeof(p)); memset(&f, 0, sizeof(f));
        ogs_pfcp_build_create_pdr(&p, i, pdrs[i]);
        req->update_pdr[i].presence = 1;
        req->update_pdr[i].pdr_id = p.pdr_id;
        req->update_pdr[i].pdi = p.pdi;
        req->update_pdr[i].precedence = p.precedence;
        req->update_pdr[i].qer_id = p.qer_id;
        req->update_pdr[i].far_id = p.far_id;
        req->update_pdr[i].outer_header_removal = p.outer_header_removal;
        ogs_pfcp_build_create_far(&f, i, fars[i]);
        req->update_far[i].presence = 1; req->update_far[i].far_id = f.far_id;
        req->update_far[i].apply_action = f.apply_action;
        if (f.forwarding_parameters.presence) {
            req->update_far[i].update_forwarding_parameters.presence = 1;
            req->update_far[i].update_forwarding_parameters.destination_interface = f.forwarding_parameters.destination_interface;
            req->update_far[i].update_forwarding_parameters.destination_interface_type = f.forwarding_parameters.destination_interface_type;
            req->update_far[i].update_forwarding_parameters.outer_header_creation = f.forwarding_parameters.outer_header_creation;
        }
    }
    m->h.type = OGS_PFCP_SESSION_MODIFICATION_REQUEST_TYPE; m->h.seid = sess->upf_n4_seid;
    packet = ogs_pfcp_build_msg(m);
    ogs_pfcp_pdrbuf_clear(); ogs_free(m);
    if (!packet) return false;
    xact = ogs_pfcp_xact_local_create(sess->pfcp_node, pfcp_timeout, OGS_UINT_TO_POINTER(sess->id));
    if (!xact) { ogs_pkbuf_free(packet); return false; }
    xact->local_seid = sess->smf_n4_seid;
    if (sess->n26_operation) {
        xact->resource_operation_generation = sess->n26_operation->generation;
        sess->n26_operation->phase = SMF_N26_OP_N4_PENDING;
    }
    xact->modify_flags = OGS_PFCP_MODIFY_N26 | OGS_PFCP_MODIFY_SESSION;
    {
        ogs_pfcp_header_t h;
        memset(&h, 0, sizeof(h)); h.type = OGS_PFCP_SESSION_MODIFICATION_REQUEST_TYPE;
        h.seid = sess->upf_n4_seid;
        if (ogs_pfcp_xact_update_tx(xact, &h, packet) != OGS_OK) return false;
    }
    sess->n26_switching = true;
    return ogs_pfcp_xact_commit(xact) == OGS_OK;
}

static bool update_access(smf_sess_t *sess, bool to_eps)
{
    if (sess->policy_n7)
        return smf_policy_start_access_update(sess, to_eps);
    return update_plane(sess, to_eps);
}

void smf_n26_policy_updated(smf_sess_t *sess, bool success)
{
    if(smf_n26_native_policy(sess,success)) return;
    ogs_sbi_stream_t *stream = ogs_sbi_stream_find_by_id(sess->n26_stream);
    ogs_gtp_xact_t *gtp = ogs_gtp_xact_find_by_id(sess->n26_gtp_xact);
    if (success && update_plane(sess, sess->n26_to_eps)) return;
    smf_n26_operation_unknown(sess, "N7/access result cannot be committed; compensation owner retained");
    if (stream) ogs_sbi_server_send_error(stream, 503, NULL,
            "N26 policy/access update unavailable", NULL, NULL);
    if (gtp) ogs_gtp_send_error_message(gtp, sess->sgw_s5c_teid,
            gtp->seq[0].type == OGS_GTP2_MODIFY_BEARER_REQUEST_TYPE ?
                OGS_GTP2_MODIFY_BEARER_RESPONSE_TYPE : OGS_GTP2_CREATE_SESSION_RESPONSE_TYPE,
            OGS_GTP2_CAUSE_SYSTEM_FAILURE);
}

bool smf_n26_import_start(smf_sess_t *sess, ogs_sbi_stream_t *stream)
{
    smf_bearer_t *b = smf_default_bearer_in_sess(sess);
    sess->n26_stream = ogs_sbi_id_from_stream(stream);
    sess->n26_to_eps = false;
    if (!smf_n26_prepare(sess) || !b->pgw_s5u_addr) {
        ogs_sbi_server_send_error(stream, 409, NULL, "N26 anchor unavailable", NULL, NULL);
        return false;
    }
    if (!sess->n26_operation && !smf_n26_operation_begin(sess, false)) {
        ogs_sbi_server_send_error(stream, 409, NULL, "PDN resource operation busy", NULL, NULL);
        return false;
    }
    sess->local_ul_teid = b->pgw_s5u_teid;
    if (sess->local_ul_addr) ogs_freeaddrinfo(sess->local_ul_addr);
    sess->local_ul_addr = NULL;
    ogs_copyaddrinfo(&sess->local_ul_addr, b->pgw_s5u_addr);
    sess->up_cnx_state = OpenAPI_up_cnx_state_ACTIVATING;
    if (update_access(sess, false)) return true;
    ogs_sbi_server_send_error(stream, 503, NULL, "N26 PFCP update unavailable", NULL, NULL);
    return false;
}

#include "n26-visited.inc"

bool smf_n26_sbi(ogs_sbi_stream_t *stream, ogs_sbi_message_t *message)
{
    if(smf_n26_visited_sbi(stream,message))return true;
    if(smf_n26_native_sbi(stream,message)) return true;
    smf_sess_t *sess;
    OpenAPI_sm_context_create_data_t *r = message->SmContextCreateData;
    OpenAPI_pdu_session_create_data_t *hr = message->PduSessionCreateData;
    /* Reject before dispatch to the session FSM. Some release states
     * deliberately advance after their handler returns, so a handler-only
     * 409 cannot protect a pending operation from deletion side effects. */
    if (message->h.method && !strcmp(message->h.method, OGS_SBI_HTTP_METHOD_POST) &&
        message->h.resource.component[0] && message->h.resource.component[1] &&
        message->h.resource.component[2] &&
        (!strcmp(message->h.resource.component[2], OGS_SBI_RESOURCE_NAME_MODIFY) ||
         !strcmp(message->h.resource.component[2], OGS_SBI_RESOURCE_NAME_RELEASE))) {
        sess = NULL;
        if (!strcmp(message->h.resource.component[0], OGS_SBI_RESOURCE_NAME_PDU_SESSIONS))
            sess = smf_sess_find_by_pdu_session_ref(message->h.resource.component[1]);
        else if (!strcmp(message->h.resource.component[0], OGS_SBI_RESOURCE_NAME_SM_CONTEXTS) ||
                 !strcmp(message->h.resource.component[0], OGS_SBI_RESOURCE_NAME_VSMF_PDU_SESSIONS))
            sess = smf_sess_find_by_sm_context_ref(message->h.resource.component[1]);
        if (smf_n26_operation_busy(sess) || (sess &&
                    (sess->n26_importing || sess->policy_delete_pending))) {
            if (sess->n26_operation &&
                    !strcmp(message->h.resource.component[2], OGS_SBI_RESOURCE_NAME_RELEASE))
                sess->n26_operation->removal_requested = true;
            ogs_sbi_server_send_error(stream, 409, message,
                    "PDN resource operation pending; request was not applied", NULL, NULL);
            return true;
        }
    }
    if (message->SmContextReleaseData && message->SmContextReleaseData->is_vsmf_release_only &&
        message->SmContextReleaseData->vsmf_release_only) {
        sess = message->h.resource.component[1] ? smf_sess_find_by_sm_context_ref(message->h.resource.component[1]) : NULL;
        if (!smf_self()->n26 || !sess || !HOME_ROUTED_ROAMING_IN_VSMF(sess) || !sess->n26_home_info) {
            ogs_sbi_server_send_error(stream, 404, message, "No visited N26 context", NULL, NULL);
            return true;
        }
        if (smf_5gc_pfcp_send_session_deletion_request(sess, stream, OGS_PFCP_DELETE_TRIGGER_N26_VSMF_ONLY) != OGS_OK)
            ogs_sbi_server_send_error(stream, 503, message, "Visited user plane release unavailable", NULL, NULL);
        return true;
    }
    if (hr && hr->pgw_s8c_fteid) {
        ogs_pkbuf_t *cp = decode_ie(hr->pgw_s8c_fteid, 87, 9);
        ogs_gtp2_f_teid_t f;
        smf_bearer_t *b;
        OpenAPI_tunnel_info_t *v = hr->vcn_tunnel_info;
        OpenAPI_lnode_t *node;
        bool found_ebi = false;
        char *end;
        uint64_t teid;
        sess = NULL;
        if (!smf_self()->n26 || !cp || !hr->supi || !hr->dnn ||
            !hr->vsmf_id || !hr->vsmf_pdu_session_uri ||
            !v || !v->ipv4_addr || v->ipv6_addr || !v->gtp_teid) goto hr_fail;
        memset(&f, 0, sizeof(f)); memcpy(&f, cp->data, 9);
        if (!f.ipv4 || f.ipv6 || f.interface_type != OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C ||
            !ogs_gtp_self()->gtpc_addr || f.addr != ogs_gtp_self()->gtpc_addr->sin.sin_addr.s_addr) goto hr_fail;
        sess = smf_sess_find_by_teid(be32toh(f.teid));
        if (!sess || !sess->epc || !sess->n26 || !sess->psi || sess->n26_switching ||
            strcmp(smf_ue_find_by_id(sess->smf_ue_id)->supi, hr->supi) ||
            !smf_n26_home_dnn_matches(sess, hr->dnn)) goto hr_fail;
        b = smf_default_bearer_in_sess(sess);
        if (!b || !hr->eps_bearer_id || !hr->s_nssai ||
            hr->s_nssai->sst != sess->s_nssai.sst ||
            ogs_s_nssai_sd_from_string(hr->s_nssai->sd).v != sess->s_nssai.sd.v) goto hr_fail;
        OpenAPI_list_for_each(hr->eps_bearer_id, node) {
            double value = node->data ? *(double *)node->data : 0;
            if (b->ebi >= 5 && b->ebi <= 15 && value >= b->ebi && value <= b->ebi)
                found_ebi = true;
        }
        if (!found_ebi || !smf_n26_prepare(sess)) goto hr_fail;
        teid = strtoull(v->gtp_teid, &end, 16);
        if (!*v->gtp_teid || *end || !teid || teid > UINT32_MAX) goto hr_fail;
        {
            uint32_t address;
            if (ogs_ipv4_from_string(&address, v->ipv4_addr) != OGS_OK) goto hr_fail;
            if (!smf_n26_operation_begin(sess, false)) goto hr_fail;
            {
                cJSON *json = OpenAPI_pdu_session_create_data_convertToJSON(hr);
                char *body = json ? cJSON_PrintUnformatted(json) : NULL;
                if (body) bind_operation_request(sess, body, strlen(body));
                cJSON_free(body); cJSON_Delete(json);
            }
            if (!smf_n26_set_visited_uri(sess, hr->vsmf_pdu_session_uri)) {
                smf_n26_operation_free(sess); sess->n26_switching = false;
                goto hr_fail;
            }
            memset(&sess->remote_dl_ip, 0, sizeof(sess->remote_dl_ip));
            sess->remote_dl_ip.addr = address;
        }
        sess->remote_dl_ip.ipv4 = 1; sess->remote_dl_ip.len = 4;
        sess->remote_dl_teid = teid;
        ogs_pfcp_ip_to_outer_header_creation(&sess->remote_dl_ip,
                &b->dl_far->outer_header_creation, &b->dl_far->outer_header_creation_len);
        b->dl_far->outer_header_creation.teid = teid;
        if (!sess->pdu_session_ref) sess->pdu_session_ref = ogs_msprintf("%d", sess->index);
        sess->n26_hr_h_import = true; sess->n26_to_eps = false;
        sess->n26_stream = ogs_sbi_id_from_stream(stream);
        if (!sess->local_ul_addr && b->pgw_s5u_addr)
            ogs_copyaddrinfo(&sess->local_ul_addr, b->pgw_s5u_addr);
        if (!sess->local_ul_teid) sess->local_ul_teid = b->pgw_s5u_teid;
        ogs_pkbuf_free(cp);
        if (!update_access(sess, false))
            ogs_sbi_server_send_error(stream, 503, message, "N26 home anchor modification unavailable", NULL, NULL);
        return true;
hr_fail:
        if (cp) ogs_pkbuf_free(cp);
        ogs_sbi_server_send_error(stream, 409, message, "No matching home EPS anchor", NULL, NULL);
        return true;
    }
    if (message->SmContextRetrieveData) {
        sess = message->h.resource.component[1] ? smf_sess_find_by_sm_context_ref(message->h.resource.component[1]) : NULL;
        if(sess && smf_self()->n26 && message->SmContextRetrieveData->target_mme_cap &&
            HOME_ROUTED_ROAMING_IN_VSMF(sess)) {
            /* Connected HR preparation needs fresh H-SMF confirmation for
             * every EPS bearer. The legacy default-only cache is not proof
             * that active GBR has a prepared home ingress tunnel. */
            ogs_sbi_server_send_error(stream,409,message,
                "Home EPS bearer preparation is not coordinated",NULL,NULL);
            return true;
        }
        if (sess && smf_self()->n26 && message->SmContextRetrieveData->sm_context_type ==
                OpenAPI_sm_context_type_EPS_PDN_CONNECTION) retrieve(sess, stream);
        else ogs_sbi_server_send_error(stream, 404, message, "SM context unavailable", NULL, NULL);
        return true;
    }
    if (r && r->ue_eps_pdn_connection) {
        ogs_pkbuf_t *packet = decode(r->ue_eps_pdn_connection);
        ogs_gtp2_tlv_pdn_connection_t p;
        ogs_gtp2_f_teid_t f;
        char apn[OGS_MAX_APN_LEN + 1];
        sess = NULL;
        if (!smf_self()->n26 || !packet || !r->supi ||
            ogs_gtp2_n26_unpack_pdn(&p, packet) != OGS_OK ||
            !p.pgw_s5_s8_ip_address_for_control_plane_or_pmip.presence ||
            p.pgw_s5_s8_ip_address_for_control_plane_or_pmip.len != OGS_GTP2_F_TEID_IPV4_LEN ||
            !p.apn.presence || p.apn.len > OGS_MAX_APN_LEN ||
            ogs_fqdn_parse(apn, p.apn.data, p.apn.len) <= 0) goto fail;
        memset(&f, 0, sizeof(f)); memcpy(&f, p.pgw_s5_s8_ip_address_for_control_plane_or_pmip.data, OGS_GTP2_F_TEID_IPV4_LEN);
        if (r->h_smf_uri) {
            smf_ue_t *ue = smf_ue_find_by_supi(r->supi);
            if (!r->dnn || !r->s_nssai || !p.linked_eps_bearer_id.presence ||
                p.linked_eps_bearer_id.u8 < 5 || p.linked_eps_bearer_id.u8 > 15 ||
                f.interface_type != OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C || !f.ipv4 || f.ipv6) goto fail;
            if (!ue) ue = smf_ue_add_by_supi(r->supi);
            if (!ue) goto fail;
            {
                int psi;
                for (psi = 1; psi < 16 && smf_sess_find_by_psi(ue, psi); psi++);
                if (psi == 16) goto fail;
                sess = smf_sess_add_by_psi(ue, psi); /* Replaced by H-SMF PSI. */
            }
            if (!sess) goto fail;
            sess->n26_import_pdn = packet;
            sess->n26_importing = true;
            sess->n26_stream = ogs_sbi_id_from_stream(stream);
            sess->up_cnx_state = OpenAPI_up_cnx_state_ACTIVATING;
            if (!smf_nsmf_handle_create_sm_context(sess, stream, message)) {
                sess->n26_importing = false;
                SMF_SESS_CLEAR(sess); return true;
            }
            OGS_FSM_TRAN(&sess->sm, smf_gsm_state_wait_pfcp_establishment);
            return true;
        }
        sess = smf_sess_find_by_teid(be32toh(f.teid));
        if (!sess || !sess->epc || !sess->n26 || !sess->psi || sess->n26_switching ||
            !r->dnn || !r->s_nssai || r->s_nssai->sst != sess->s_nssai.sst ||
            ogs_s_nssai_sd_from_string(r->s_nssai->sd).v != sess->s_nssai.sd.v ||
            !p.ipv4_address.presence || p.ipv4_address.len != 4 ||
            memcmp(p.ipv4_address.data, &sess->paa.addr, 4) ||
            !p.linked_eps_bearer_id.presence || p.linked_eps_bearer_id.u8 != smf_default_bearer_in_sess(sess)->ebi ||
            f.interface_type != OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C ||
            f.addr != ogs_gtp_self()->gtpc_addr->sin.sin_addr.s_addr ||
            strcmp(smf_ue_find_by_id(sess->smf_ue_id)->supi, r->supi) ||
            strcmp(sess->session.name, r->dnn) || strcmp(sess->session.name, apn)) goto fail;
        if (!smf_n26_operation_begin(sess, false)) goto fail;
        {
            cJSON *json = OpenAPI_sm_context_create_data_convertToJSON(r);
            char *body = json ? cJSON_PrintUnformatted(json) : NULL;
            if (body) bind_operation_request(sess, body, strlen(body));
            cJSON_free(body); cJSON_Delete(json);
        }
        ogs_pkbuf_free(packet);
        if (!sess->sm_context_ref)
            sess->sm_context_ref = ogs_msprintf("%d", sess->index);
        if (!sess->pdu_session_ref)
            sess->pdu_session_ref = ogs_msprintf("%d", sess->index);
        sess->n26_importing = true;
        if (!smf_nsmf_handle_create_sm_context(sess, stream, message)) sess->n26_importing = false;
        return true;
fail:
        if (packet) ogs_pkbuf_free(packet);
        ogs_sbi_server_send_error(stream, 409, message, "No transferable EPS PDN connection", NULL, NULL);
        return true;
    }
    return false;
}

bool smf_n26_gtp(smf_sess_t *sess, ogs_gtp_xact_t *xact, ogs_gtp2_message_t *message)
{
    if(smf_n26_native_gtp(sess,xact,message))return true;
    ogs_gtp2_create_session_request_t *r = &message->create_session_request;
    ogs_gtp2_modify_bearer_request_t *m = &message->modify_bearer_request;
    bool modify = message->h.type == OGS_GTP2_MODIFY_BEARER_REQUEST_TYPE;
    ogs_tlv_octet_t *control, *user;
    ogs_gtp2_tlv_bearer_context_t *context;
    uint8_t response_type = modify ? OGS_GTP2_MODIFY_BEARER_RESPONSE_TYPE : OGS_GTP2_CREATE_SESSION_RESPONSE_TYPE;
    ogs_gtp2_f_teid_t cp, up;
    smf_bearer_t *b;
    smf_ue_t *ue;
    if (!sess || sess->epc || !sess->n26 ||
        (!modify && message->h.type != OGS_GTP2_CREATE_SESSION_REQUEST_TYPE)) return false;
    ue = smf_ue_find_by_id(sess->smf_ue_id); b = smf_default_bearer_in_sess(sess);
    control = modify ? &m->sender_f_teid_for_control_plane : &r->sender_f_teid_for_control_plane;
    context = modify ? &m->bearer_contexts_to_be_modified[0] : &r->bearer_contexts_to_be_created[0];
    user = modify ? &context->s4_u_sgsn_f_teid : &context->s5_s8_u_sgw_f_teid;
    if (!b || sess->n26_switching ||
        (!modify && (!r->imsi.presence || r->imsi.len != ue->imsi_len ||
            memcmp(r->imsi.data, ue->imsi, ue->imsi_len))) ||
        !control->presence || control->len != 9 || !context->presence ||
        !context->eps_bearer_id.presence || context->eps_bearer_id.u8 != b->ebi ||
        !user->presence || user->len != 9) {
        ogs_gtp_send_error_message(xact, sess->sgw_s5c_teid, response_type, OGS_GTP2_CAUSE_MANDATORY_IE_INCORRECT);
        return true;
    }
    memset(&cp, 0, sizeof(cp)); memset(&up, 0, sizeof(up));
    memcpy(&cp, control->data, 9);
    memcpy(&up, user->data, 9);
    if (!smf_n26_operation_begin(sess, true)) {
        ogs_gtp_send_error_message(xact, sess->sgw_s5c_teid, response_type, OGS_GTP2_CAUSE_SYSTEM_FAILURE);
        return true;
    }
    {
        ogs_pkbuf_t *request = ogs_gtp2_build_msg(message);
        if (request) {
            bind_operation_request(sess, request->data, request->len);
            ogs_pkbuf_free(request);
        }
    }
    sess->sgw_s5c_teid = be32toh(cp.teid);
    OGS_SETUP_GTP_NODE(sess, xact->gnode);
    ogs_gtp2_f_teid_to_ip(&cp, &sess->sgw_s5c_ip);
    b->sgw_s5u_teid = be32toh(up.teid); ogs_gtp2_f_teid_to_ip(&up, &b->sgw_s5u_ip);
    b->pgw_s5u_teid = b->n26_s8_pdr ? b->n26_s8_pdr->f_teid.teid : sess->local_ul_teid;
    ogs_info("N26 uplink anchor local[%u] PDR[%u] EBI[%u]",
            sess->local_ul_teid, b->ul_pdr->f_teid.teid, b->ebi);
    if (!b->pgw_s5u_addr) ogs_copyaddrinfo(&b->pgw_s5u_addr, sess->local_ul_addr);
    ogs_pfcp_ip_to_outer_header_creation(&b->sgw_s5u_ip,
            &b->dl_far->outer_header_creation, &b->dl_far->outer_header_creation_len);
    b->dl_far->outer_header_creation.teid = b->sgw_s5u_teid;
    sess->n26_gtp_xact = xact->id; sess->n26_to_eps = true;
    sess->gtp_rat_type = OGS_GTP2_RAT_TYPE_EUTRAN;
    if (sess->gtp.version != 2)
        smf_metrics_inst_global_inc(SMF_METR_GLOB_GAUGE_GTP2_SESSIONS_ACTIVE);
    sess->gtp.version = 2;
    if (!update_access(sess, true))
        ogs_gtp_send_error_message(xact, sess->sgw_s5c_teid, response_type, OGS_GTP2_CAUSE_SYSTEM_FAILURE);
    return true;
}

void smf_n26_hr_import_failed(smf_sess_t *sess, int status, bool source_unchanged)
{
    ogs_sbi_stream_t *stream = ogs_sbi_stream_find_by_id(sess->n26_stream);
    if (stream) smf_sbi_send_sm_context_create_error(stream,
            status >= 400 && status < 600 ? status : 502, OGS_SBI_APP_ERRNO_NULL,
            "Home EPS anchor could not be resumed", NULL, NULL);
    sess->n26_importing = false;
    sess->n26_stream = OGS_INVALID_POOL_ID;
    if (source_unchanged && status == OGS_SBI_HTTP_STATUS_CONFLICT) {
        /* This is the explicit H-SMF precheck contract, before any N7/N4
         * update. It permits cleanup of the newly allocated V-side only. */
        if (smf_5gc_pfcp_send_session_deletion_request(sess, NULL,
                    OGS_PFCP_DELETE_TRIGGER_N26_VSMF_ONLY) != OGS_OK)
            smf_n26_operation_unknown(sess, "Visited precheck cleanup dispatch unconfirmed");
        return;
    }
    /* A failed/lost N16 completion does not prove that the H-SMF never
     * committed its anchor update. Preserve both the known V-side SEID and
     * the home reference; do not discard the only coordinator by deleting
     * the visited session in isolation. Scoped reconciliation is required. */
    smf_n26_operation_unknown(sess,
            "N16 home import unconfirmed; retain visited resources and home reference");
    sess->n26_operation->removal_requested = true;
    ogs_warn("N26 home import HTTP[%d] held for scoped reconciliation", status);
}

void smf_n26_hr_delete_done(smf_sess_t *sess, ogs_pfcp_xact_t *xact,
        ogs_pfcp_session_deletion_response_t *response)
{
    ogs_sbi_stream_t *stream = ogs_sbi_stream_find_by_id(xact->assoc_stream_id);
    bool success = response->cause.presence &&
        (response->cause.u8 == OGS_PFCP_CAUSE_REQUEST_ACCEPTED || response->cause.u8 == OGS_PFCP_CAUSE_SESSION_CONTEXT_NOT_FOUND);
    ogs_pfcp_xact_commit(xact);
    if (!success) {
        if (stream) ogs_sbi_server_send_error(stream, 502, NULL, "Visited user plane release rejected", NULL, NULL);
        return;
    }
    if (stream) ogs_sbi_send_http_status_no_content(stream);
    ogs_info("N26 released visited-only context; home anchor preserved");
    SMF_SESS_CLEAR(sess);
}

void smf_n26_send_created(smf_sess_t *sess, ogs_sbi_stream_t *stream)
{
    OpenAPI_sm_context_created_data_t data;
    OpenAPI_snssai_t snssai;
    OpenAPI_ref_to_binary_data_t part;
    ogs_sbi_header_t header;
    ogs_sbi_message_t response;
    ogs_pkbuf_t *n2 = ngap_build_pdu_session_resource_setup_request_transfer(sess);
    memset(&data, 0, sizeof(data)); memset(&response, 0, sizeof(response));
    memset(&header, 0, sizeof(header)); memset(&snssai, 0, sizeof(snssai));
    header.service.name = OpenAPI_service_name_ToString(OpenAPI_service_name_nsmf_pdusession);
    header.api.version = (char *)OGS_SBI_API_V1;
    header.resource.component[0] = (char *)OGS_SBI_RESOURCE_NAME_SM_CONTEXTS;
    header.resource.component[1] = sess->sm_context_ref;
    response.http.location = ogs_sbi_server_uri(ogs_sbi_server_from_stream(stream), &header);
    data.is_pdu_session_id = true; data.pdu_session_id = sess->psi;
    snssai.sst = sess->s_nssai.sst; snssai.sd = ogs_s_nssai_sd_to_string(sess->s_nssai.sd);
    data.s_nssai = &snssai; data.n2_sm_info_type = OpenAPI_n2_sm_info_type_PDU_RES_SETUP_REQ;
    part.content_id = (char *)OGS_SBI_CONTENT_NGAP_SM_ID;
    data.n2_sm_info = &part; response.SmContextCreatedData = &data;
    response.part[0].content_id = part.content_id;
    response.part[0].content_type = (char *)OGS_SBI_CONTENT_NGAP_TYPE;
    response.part[0].pkbuf = n2; response.num_of_part = 1;
    ogs_sbi_server_send_response(stream, ogs_sbi_build_response(&response, 201));
    ogs_pkbuf_free(n2); ogs_free(response.http.location); ogs_free(snssai.sd);
    sess->n26_importing = false;
    sess->n26_mapped_context_ready=true;
    if (sess->n26_import_pdn) {
        ogs_pkbuf_free(sess->n26_import_pdn); sess->n26_import_pdn = NULL;
    }
}

void smf_n26_pfcp_done(smf_sess_t *sess, ogs_pfcp_xact_t *xact,
        ogs_pfcp_session_modification_response_t *r)
{
    if(xact->modify_flags&SMF_N26_NATIVE_FLAG) { smf_n26_native_pfcp(sess,xact,r); return; }
    ogs_sbi_stream_t *stream = ogs_sbi_stream_find_by_id(sess->n26_stream);
    ogs_gtp_xact_t *gtp = ogs_gtp_xact_find_by_id(sess->n26_gtp_xact);
    bool success = r->cause.presence && r->cause.u8 == OGS_PFCP_CAUSE_REQUEST_ACCEPTED;
    bool same_owner = sess->n26_operation &&
        xact->resource_operation_generation == sess->n26_operation->generation;
    bool matching = sess->n26_operation &&
        xact->resource_operation_generation == sess->n26_operation->generation &&
        sess->n26_operation->phase == SMF_N26_OP_N4_PENDING &&
        sess->pfcp_node->remote_recovery == sess->n26_operation->peer_recovery;
    ogs_pfcp_xact_commit(xact);
    if (!same_owner && sess->n26_operation) {
        ogs_warn("Ignoring PFCP completion owned by a different N26 generation");
        return;
    }
    if (!matching) {
        smf_n26_operation_unknown(sess, "Late/stale PFCP result or changed peer incarnation");
        return;
    }
    if (!success) {
        smf_n26_operation_unknown(sess, "PFCP rejection is not proof of no partial application");
        if (stream) ogs_sbi_server_send_error(stream, 502, NULL, "N26 PFCP modification rejected", NULL, NULL);
        if (gtp) ogs_gtp_send_error_message(gtp, sess->sgw_s5c_teid,
                gtp->seq[0].type == OGS_GTP2_MODIFY_BEARER_REQUEST_TYPE ?
                    OGS_GTP2_MODIFY_BEARER_RESPONSE_TYPE : OGS_GTP2_CREATE_SESSION_RESPONSE_TYPE,
                OGS_GTP2_CAUSE_SYSTEM_FAILURE);
        return;
    }
    if (sess->n26_operation->removal_requested) {
        smf_n26_operation_unknown(sess, "PFCP completed after cancellation; cleanup is still owned");
        return;
    }
    sess->n26_operation->phase = SMF_N26_OP_COMMITTED;
    ogs_timer_stop(sess->n26_operation->deadline_timer);
    sess->n26_switching = false;
    sess->epc = sess->n26_to_eps;
    ogs_info("[%s:%u] N26 retained anchor SEID[%llu] access[%s]",
            smf_ue_find_by_id(sess->smf_ue_id)->supi, sess->psi,
            (unsigned long long)sess->smf_n4_seid,
            sess->epc ? "EPS" : "5GS");
    if (sess->epc) {
        if (sess->vsmf_pdu_session_uri) {
            ogs_free(sess->vsmf_pdu_session_uri); sess->vsmf_pdu_session_uri = NULL;
        }
        if (sess->v_smf.client) {
            ogs_sbi_client_remove(sess->v_smf.client); sess->v_smf.client = NULL;
        }
        if (gtp && gtp->seq[0].type == OGS_GTP2_MODIFY_BEARER_REQUEST_TYPE) {
            ogs_gtp2_modify_bearer_request_t *req = ogs_calloc(1, sizeof(*req));
            req->bearer_contexts_to_be_modified[0].presence = 1;
            req->bearer_contexts_to_be_modified[0].eps_bearer_id.presence = 1;
            req->bearer_contexts_to_be_modified[0].eps_bearer_id.u8 = smf_default_bearer_in_sess(sess)->ebi;
            smf_gtp2_send_modify_bearer_response(sess, gtp, req, true);
            ogs_free(req);
        } else if (gtp) smf_gtp2_send_create_session_response(sess, gtp);
    } else if (stream && sess->n26_hr_h_import) {
        smf_sbi_send_pdu_session_created_data(sess, stream);
        sess->n26_hr_h_import = false;
    } else if (stream) {
        smf_n26_send_created(sess, stream);
    }
    sess->n26_stream = OGS_INVALID_POOL_ID; sess->n26_gtp_xact = OGS_INVALID_POOL_ID;
}

int smf_n26_pco(smf_sess_t *sess, uint8_t *buffer, const uint8_t *source, int length)
{
    ogs_pco_t request, response;
    smf_bearer_t *b = smf_default_bearer_in_sess(sess);
    ogs_nas_qos_rule_t rule;
    ogs_nas_qos_rules_t rules;
    ogs_nas_qos_flow_description_t flow;
    ogs_nas_qos_flow_descriptions_t flows;
    ogs_nas_session_ambr_t ambr;
    ogs_nas_s_nssai_t snssai;
    uint8_t slice[16];
    int i, size;
    size = smf_pco_build(buffer, (uint8_t *)source, length);
    if (size <= 0 || !smf_self()->n26 || ogs_pco_parse(&request, (uint8_t *)source, length) != length)
        return size;
    for (i = 0; i < request.num_of_id; i++)
        if (request.ids[i].id == 0x001a && request.ids[i].len == 1 &&
            ((uint8_t *)request.ids[i].data)[0] >= 1 && ((uint8_t *)request.ids[i].data)[0] <= 15)
            sess->psi = ((uint8_t *)request.ids[i].data)[0];
    if (!sess->psi || sess->policy_psi_internal || !smf_n26_prepare(sess)) return size;
    if (ogs_pco_parse(&response, buffer, size) != size || response.num_of_id > (int)(sizeof(response.ids) / sizeof(response.ids[0])) - 4) return 0;
    memset(&rule, 0, sizeof(rule)); memset(&flow, 0, sizeof(flow));
    memset(&rules, 0, sizeof(rules)); memset(&flows, 0, sizeof(flows));
    gsm_encode_default_qos_rule(&rule, b);
    gsm_encode_default_qos_flow_description(&flow, b);
    ogs_nas_build_qos_rules(&rules, &rule, 1);
    ogs_nas_build_qos_flow_descriptions(&flows, &flow, 1);
    ogs_nas_build_s_nssai2(&snssai, &sess->s_nssai, NULL);
    memcpy(slice, snssai.buffer, snssai.length);
    memcpy(slice + snssai.length, &sess->serving_plmn_id, 3);
    memset(&ambr, 0, sizeof(ambr));
    ambr.length = 6;
    ogs_nas_bitrate_from_uint64(&ambr.downlink, sess->session.ambr.downlink);
    ogs_nas_bitrate_from_uint64(&ambr.uplink, sess->session.ambr.uplink);
    ambr.downlink.value = htobe16(ambr.downlink.value);
    ambr.uplink.value = htobe16(ambr.uplink.value);
    response.ids[response.num_of_id].id = 0x001b;
    response.ids[response.num_of_id].data = slice;
    response.ids[response.num_of_id++].len = snssai.length + 3;
    response.ids[response.num_of_id].id = 0x001c;
    response.ids[response.num_of_id].data = rules.buffer;
    response.ids[response.num_of_id++].len = rules.length;
    response.ids[response.num_of_id].id = 0x001d;
    response.ids[response.num_of_id].data = (uint8_t *)&ambr + 1;
    response.ids[response.num_of_id++].len = ambr.length;
    response.ids[response.num_of_id].id = 0x001f;
    response.ids[response.num_of_id].data = flows.buffer;
    response.ids[response.num_of_id++].len = flows.length;
    /* Parsed response fields point into buffer; build into separate storage. */
    {
        uint8_t *output = ogs_malloc(OGS_MAX_PCO_LEN);
        size = ogs_pco_build(output, OGS_MAX_PCO_LEN, &response);
        if (size > 0) memcpy(buffer, output, size);
        ogs_free(output);
    }
    ogs_free(rules.buffer); ogs_free(flows.buffer);
    return size;
}

void smf_n26_mapped_eps(smf_sess_t *sess, ogs_nas_mapped_eps_bearer_contexts_t *mapped, uint8_t *buffer)
{
    smf_bearer_t *b = smf_default_bearer_in_sess(sess);
    ogs_nas_apn_aggregate_maximum_bit_rate_t ambr;
    uint16_t len;
    if (!smf_n26_prepare(sess)) return;
    memset(&ambr, 0, sizeof(ambr));
    apn_ambr_build(&ambr, sess->session.ambr.downlink, sess->session.ambr.uplink);
    buffer[0] = b->ebi << 4;
    buffer[3] = 0x52; /* create, parameters included, two parameters */
    buffer[4] = 1; buffer[5] = 1; buffer[6] = b->qos.index ? b->qos.index : sess->session.qos.index;
    buffer[7] = 4; buffer[8] = ambr.length;
    memcpy(buffer + 9, (uint8_t *)&ambr + 1, ambr.length);
    len = htobe16(6 + ambr.length); memcpy(buffer + 1, &len, 2);
    mapped->buffer = buffer; mapped->length = 9 + ambr.length;
}

bool smf_n26_encode_mapped_eps(smf_sess_t *sess,smf_bearer_t *const *members,unsigned count,bool remove,
        ogs_nas_mapped_eps_bearer_contexts_t *mapped,uint8_t *buffer,size_t capacity)
{
    size_t pos=0;unsigned i,used=0;smf_bearer_t *def;
    if(!mapped)return false;
    mapped->buffer=NULL;mapped->length=0;
    if(!sess || !members || !count || count>OGS_MAX_NUM_OF_BEARER || !buffer)return false;
    def=smf_default_bearer_in_sess(sess);
    for(i=0;i<count;i++) {
        smf_bearer_t *b=members[i];ogs_nas_eps_quality_of_service_t qos={0};
        ogs_nas_apn_aggregate_maximum_bit_rate_t ambr={0};uint8_t tft[OGS_GTP2_MAX_TRAFFIC_FLOW_TEMPLATE];
        unsigned tft_len=0,parameters=0;size_t start=pos,length;
        if(!b || b->sess_id!=sess->id || b->ebi<5 || b->ebi>15 || (used&(1u<<b->ebi)) || capacity-pos<4)return false;
        used|=1u<<b->ebi;buffer[pos++]=b->ebi<<4;pos+=2;
        if(remove){buffer[pos++]=0x80;buffer[start+1]=0;buffer[start+2]=1;continue;}
        if(!b->qos.index || (b!=def && !(tft_len=smf_n26_bearer_tft(b,tft))))return false;
        eps_qos_build(&qos,b->qos.index,b->qos.mbr.downlink,b->qos.mbr.uplink,b->qos.gbr.downlink,b->qos.gbr.uplink);
        if(b==def)apn_ambr_build(&ambr,sess->session.ambr.downlink,sess->session.ambr.uplink);
        length=1+2+qos.length+(tft_len ? 2+tft_len : 0)+(b==def ? 2+ambr.length : 0);
        if(length>UINT16_MAX || capacity-start<3+length)return false;
        pos++;buffer[pos++]=1;buffer[pos++]=qos.length;memcpy(buffer+pos,(uint8_t *)&qos+1,qos.length);pos+=qos.length;parameters++;
        if(tft_len){buffer[pos++]=3;buffer[pos++]=tft_len;memcpy(buffer+pos,tft,tft_len);pos+=tft_len;parameters++;}
        if(b==def){buffer[pos++]=4;buffer[pos++]=ambr.length;memcpy(buffer+pos,(uint8_t *)&ambr+1,ambr.length);pos+=ambr.length;parameters++;}
        /* TS24.501 9.11.4.8: create/replace this PDU's owned mapped context. */
        buffer[start+3]=0x50|parameters;buffer[start+1]=length>>8;buffer[start+2]=length;
    }
    if(pos>UINT16_MAX)return false;
    mapped->buffer=buffer;mapped->length=pos;return true;
}

/* TS 24.501 8.3.7.10: a UE requests deletion, not creation or a QoS grant.
 * Validate the entire IE before changing any mapping. EBI remains reserved to
 * this session so a retransmitted deletion cannot affect another DNN. */
uint8_t smf_n26_validate_mapped_delete(smf_sess_t *sess,
        ogs_nas_mapped_eps_bearer_contexts_t *mapped)
{
    smf_bearer_t *bearer = smf_default_bearer_in_sess(sess);
    const uint8_t *p = mapped->buffer;
    size_t offset = 0;
    if (!p || !mapped->length)
        return OGS_5GSM_CAUSE_INVALID_MANDATORY_INFORMATION;
    while (offset < mapped->length) {
        unsigned length, ebi;
        if (mapped->length - offset < 4)
            return OGS_5GSM_CAUSE_INVALID_MANDATORY_INFORMATION;
        length = ((unsigned)p[offset+1] << 8) | p[offset+2];
        if (!length || length > mapped->length - offset - 3)
            return OGS_5GSM_CAUSE_INVALID_MANDATORY_INFORMATION;
        ebi = p[offset] >> 4;
        if (!bearer || ebi < 5 || ebi > 15 || ebi != bearer->ebi)
            return OGS_5GSM_CAUSE_INVALID_MAPPED_EPS_BEARER_IDENTITY;
        if ((p[offset+3] >> 6) != 2)
            return OGS_5GSM_CAUSE_SERVICE_OPTION_NOT_SUPPORTED;
        if (length != 1 || (p[offset+3] & 15))
            return OGS_5GSM_CAUSE_INVALID_MANDATORY_INFORMATION;
        offset += 3 + length;
    }
    return 0;
}

bool smf_n26_apply_mapped_command(smf_sess_t *sess,
        ogs_nas_mapped_eps_bearer_contexts_t *mapped)
{
    smf_bearer_t *bearer = smf_default_bearer_in_sess(sess);
    const uint8_t *p = mapped->buffer;
    size_t offset = 0;
    bool deleted = sess->n26_mapping_deleted;
    if (!p || !mapped->length || !bearer || bearer->ebi < 5 || bearer->ebi > 15) return false;
    while (offset < mapped->length) {
        size_t end, pos;
        unsigned length, operation, count, i;
        if (mapped->length - offset < 4) return false;
        length = ((unsigned)p[offset+1] << 8) | p[offset+2];
        if (!length || length > mapped->length - offset - 3 ||
                (p[offset] >> 4) != bearer->ebi) return false;
        operation = p[offset+3] >> 6;
        count = p[offset+3] & 15;
        end = offset + 3 + length;
        pos = offset + 4;
        if (!operation || (operation == 2 && (length != 1 || count)) ||
                (operation != 2 && !count)) return false;
        for (i = 0; i < count; i++) {
            if (end - pos < 2 || p[pos+1] > end - pos - 2) return false;
            pos += 2 + p[pos+1];
        }
        if (pos != end) return false;
        deleted = operation == 2;
        offset = end;
    }
    sess->n26_mapping_deleted = deleted;
    return true;
}
