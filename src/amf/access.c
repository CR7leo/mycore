/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "access.h"
#include "sbi-path.h"

void amf_access_own(ran_ue_t *ran_ue, amf_sess_t *sess)
{
    if (sess->psi < 1 || sess->psi > 15) return;
    ran_ue->access_session[sess->psi] = sess->id;
    if (sess->access_owner != ran_ue->id) {
        sess->access_generation++;
        sess->access_owner = ran_ue->id;
    }
}

void amf_access_prepare(ran_ue_t *ran_ue, amf_sess_t *sess)
{
    ran_ue_t *old;
    if (!ran_ue || sess->psi < 1 || sess->psi > 15) return;
    if (sess->access_owner && sess->access_owner != ran_ue->id &&
        SESSION_CONTEXT_IN_SMF(sess)) {
        old = ran_ue_find_by_id(sess->access_owner);
        /* Put the old path's deactivation BEFORE the new ACTIVATING
         * request in this PDN's existing ordered SBI queue. A later old
         * NG Release must not enqueue a second deactivation after it. */
        amf_sbi_send_deactivate_session(old, sess,
                AMF_UPDATE_SM_CONTEXT_OLD_N2_RELEASED,
                NGAP_Cause_PR_nas, NGAP_CauseNas_normal_release);
        if (old) old->access_session[sess->psi] = OGS_INVALID_POOL_ID;
    }
    amf_access_own(ran_ue, sess);
}

void amf_access_release(ran_ue_t *ran_ue)
{
    int psi;
    for (psi = 1; psi <= 15; psi++) {
        amf_sess_t *sess = amf_sess_find_by_id(ran_ue->access_session[psi]);
        ran_ue->access_session[psi] = OGS_INVALID_POOL_ID;
        if (!sess || sess->access_owner != ran_ue->id ||
                !SESSION_CONTEXT_IN_SMF(sess)) continue;
        ogs_info("[PSI:%u] Retiring N3 owner[%u] generation[%llu]",
                sess->psi, ran_ue->id, (unsigned long long)sess->access_generation);
        amf_sbi_send_deactivate_session(ran_ue, sess,
                AMF_UPDATE_SM_CONTEXT_OLD_N2_RELEASED,
                NGAP_Cause_PR_nas, NGAP_CauseNas_normal_release);
        sess->access_owner = OGS_INVALID_POOL_ID;
    }
}

int amf_access_order(amf_sess_t *sess, ogs_sbi_xact_t *xact)
{
    if (!sess->access_inflight) {
        sess->access_inflight = xact->id;
        return ogs_sbi_discover_and_send(xact);
    }
    if (sess->access_queued >= OGS_ARRAY_SIZE(sess->access_queue)) {
        ogs_error("[PSI:%u] Access update queue full", sess->psi);
        return OGS_ERROR;
    }
    /* Requests are already serialized into immutable HTTP bodies. Stop the
     * per-request timer until this operation reaches the front of the queue. */
    ogs_timer_stop(xact->t_response);
    sess->access_queue[sess->access_queued++] = xact->id;
    return OGS_OK;
}

void amf_access_transaction_removed(ogs_pool_id_t sess_id, ogs_pool_id_t xact_id)
{
    amf_sess_t *sess = amf_sess_find_by_id(sess_id);
    unsigned int i;
    if (!sess || sess->access_closing) return;
    if (sess->access_inflight != xact_id) {
        for (i = 0; i < sess->access_queued; i++) {
            if (sess->access_queue[i] != xact_id) continue;
            memmove(&sess->access_queue[i], &sess->access_queue[i + 1],
                    (--sess->access_queued - i) * sizeof(sess->access_queue[0]));
            return;
        }
        return;
    }
    sess->access_inflight = OGS_INVALID_POOL_ID;
    while (sess->access_queued) {
        ogs_pool_id_t next = sess->access_queue[0];
        ogs_sbi_xact_t *xact;
        memmove(sess->access_queue, sess->access_queue + 1,
                --sess->access_queued * sizeof(sess->access_queue[0]));
        xact = ogs_sbi_xact_find_by_id(next);
        if (!xact) continue;
        sess->access_inflight = next;
        ogs_timer_start(xact->t_response,
                ogs_local_conf()->time.message.sbi.client_wait_duration);
        if (ogs_sbi_discover_and_send(xact) != OGS_OK)
            ogs_sbi_xact_remove(xact);
        return;
    }
}
