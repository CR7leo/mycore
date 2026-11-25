/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SMF_N26_PLANE_H
#define SMF_N26_PLANE_H
#include "n26-mapping.h"
typedef struct smf_n26_plane_s smf_n26_plane_t;
unsigned smf_n26_bearer_tft(smf_bearer_t *bearer,uint8_t buffer[OGS_GTP2_MAX_TRAFFIC_FLOW_TEMPLATE]);
smf_n26_plane_t *smf_n26_plane_new(smf_sess_t *sess, uint8_t target_interface);
/* Borrow already confirmed normal H-side S8 ingress; no new endpoint. */
smf_n26_plane_t *smf_n26_plane_existing_s8(smf_sess_t *sess);
ogs_pkbuf_t *smf_n26_plane_prepare(smf_sess_t *sess, smf_n26_plane_t *plan);
bool smf_n26_plane_prepare_sent(smf_sess_t *sess, smf_n26_plane_t *plan, const ogs_pfcp_xact_t *xact);
bool smf_n26_plane_prepared(smf_sess_t *sess, smf_n26_plane_t *plan,
        const ogs_pfcp_xact_t *xact, const ogs_pfcp_session_modification_response_t *response);
ogs_pkbuf_t *smf_n26_plane_nr_setup(smf_sess_t *sess, smf_n26_plane_t *plan);
/* Owned N16 preparation response; contains staged QFIs/CN tunnel without
 * publishing them into the source EPS session or invoking UE NAS builders. */
OpenAPI_pdu_session_created_data_t *smf_n26_plane_home_created(
        smf_sess_t *sess, smf_n26_plane_t *plan, const char *home_id);
/* Complete reverse EPS context, only after the owned target-ingress N4 ACK.
 * Native/H-SMF anchors only; never export a V-SMF's cached default member. */
ogs_pkbuf_t *smf_n26_plane_eps_context(smf_sess_t *sess,smf_n26_plane_t *plan,
        const ogs_gtp2_f_teid_t *anchor);
bool smf_n26_plane_nr_ack(smf_sess_t *sess, smf_n26_plane_t *plan,
        ogs_sbi_stream_t *stream, ogs_pkbuf_t *packet, ogs_ip_t *ip, uint32_t *teid);
ogs_pkbuf_t *smf_n26_plane_commit(smf_sess_t *sess, smf_n26_plane_t *plan,
        const ogs_ip_t *downlink_ip, const uint32_t *downlink_teid);
bool smf_n26_plane_commit_sent(smf_sess_t *sess, smf_n26_plane_t *plan, const ogs_pfcp_xact_t *xact);
bool smf_n26_plane_committed(smf_sess_t *sess, smf_n26_plane_t *plan,
        const ogs_pfcp_xact_t *xact, const ogs_pfcp_session_modification_response_t *response);
ogs_pkbuf_t *smf_n26_plane_abort(smf_sess_t *sess, smf_n26_plane_t *plan);
bool smf_n26_plane_abort_sent(smf_sess_t *sess, smf_n26_plane_t *plan, const ogs_pfcp_xact_t *xact);
bool smf_n26_plane_aborted(smf_sess_t *sess, smf_n26_plane_t *plan,
        const ogs_pfcp_xact_t *xact, const ogs_pfcp_session_modification_response_t *response);
bool smf_n26_plane_free(smf_sess_t *sess, smf_n26_plane_t *plan);
#endif
