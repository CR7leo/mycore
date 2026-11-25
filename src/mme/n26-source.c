/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Connected EPS -> NR source cleanup. A target preparation response never
 * reaches this path; only the configured N26 peer's completion notification
 * after the source command can begin scope-only SGW cleanup. */
#include "n26.h"
#include "mme-gtp-path.h"
#include "s1ap-path.h"

static void source_unknown(mme_ue_t *ue,const char *reason)
{
    if(!ue) return;
    ue->n26_handover_phase=MME_N26_HO_UNKNOWN;
    ogs_error("N26 source cleanup UNKNOWN, local owner retained: %s",reason);
}
static bool source_owner(mme_ue_t *ue)
{
    enb_ue_t *radio;
    return ue && ue->n26_source_started && ue->enb_ue_id==ue->n26_source_enb_id &&
        ogs_list_count(&ue->sess_list)==ue->n26_source_total &&
        ue->sgw_ue_id==ue->n26_source_sgw_id && sgw_ue_find_by_id(ue->n26_source_sgw_id) &&
        (radio=enb_ue_find_by_id(ue->n26_source_enb_id)) && radio->mme_ue_id==ue->id;
}
static bool source_all_confirmed(mme_ue_t *ue)
{
    mme_sess_t *sess;
    if(!source_owner(ue) || ue->n26_source_pending || ogs_list_empty(&ue->sess_list)) return false;
    ogs_list_for_each(&ue->sess_list,sess)
        if(sess->mme_ue_id!=ue->id || !sess->n26_source_delete_confirmed) return false;
    return true;
}
static int source_ack(mme_ue_t *ue,ogs_gtp_xact_t *xact,uint8_t status)
{
    ogs_gtp2_message_t *m=ogs_calloc(1,sizeof(*m)); ogs_gtp2_cause_t cause={0};
    ogs_gtp2_header_t header={0}; ogs_pkbuf_t *packet; int result;
    cause.value=status;m->h.type=OGS_GTP2_FORWARD_RELOCATION_COMPLETE_ACKNOWLEDGE_TYPE;
    m->forward_relocation_complete_acknowledge.cause.presence=1;
    m->forward_relocation_complete_acknowledge.cause.data=&cause;
    m->forward_relocation_complete_acknowledge.cause.len=sizeof(cause);
    packet=ogs_gtp2_build_msg(m);ogs_free(m);if(!packet) return OGS_ERROR;
    header.type=OGS_GTP2_FORWARD_RELOCATION_COMPLETE_ACKNOWLEDGE_TYPE;
    header.teid=ue ? ue->n26_remote_teid : 0;
    result=ogs_gtp_xact_update_tx(xact,&header,packet);
    if(result!=OGS_OK) return result;
    return ogs_gtp_xact_commit(xact);
}
int mme_n26_source_complete(mme_ue_t *ue,ogs_gtp_xact_t *xact)
{
    enb_ue_t *radio;sgw_ue_t *sgw;mme_sess_t *sess;unsigned count;
    if(!ue || !ue->n26_remote_teid) return source_ack(ue,xact,OGS_GTP2_CAUSE_CONTEXT_NOT_FOUND);
    /* The transaction layer handles retransmissions of the same notification.
     * A second completed notification can repeat its ACK, not its S11 work. */
    if(ue->n26_source_started) {
        if(!source_owner(ue)) return source_ack(ue,xact,OGS_GTP2_CAUSE_CONTEXT_NOT_FOUND);
        return source_ack(ue,xact,OGS_GTP2_CAUSE_REQUEST_ACCEPTED);
    }
    radio=enb_ue_find_by_id(ue->enb_ue_id);sgw=sgw_ue_find_by_id(ue->sgw_ue_id);
    count=ogs_list_count(&ue->sess_list);
    if(ue->n26_handover_phase!=MME_N26_HO_COMMAND_SENT || !radio || radio->mme_ue_id!=ue->id ||
        !sgw || !sgw->gnode || !sgw->sgw_s11_teid || !count || count>OGS_MAX_NUM_OF_SESS)
        return source_ack(ue,xact,OGS_GTP2_CAUSE_CONTEXT_NOT_FOUND);
    ogs_list_for_each(&ue->sess_list,sess)
        if(sess->mme_ue_id!=ue->id || !mme_default_bearer_in_sess(sess))
            return source_ack(ue,xact,OGS_GTP2_CAUSE_CONTEXT_NOT_FOUND);
    if(source_ack(ue,xact,OGS_GTP2_CAUSE_REQUEST_ACCEPTED)!=OGS_OK) return OGS_ERROR;
    ue->n26_source_started=true;ue->n26_source_pending=ue->n26_source_total=count;
    ue->n26_source_enb_id=radio->id;ue->n26_source_sgw_id=sgw->id;
    ue->n26_handover_phase=MME_N26_HO_SOURCE_CLEANING;
    ogs_list_for_each(&ue->sess_list,sess) {
        sess->n26_source_delete_confirmed=false;
        sess->n26_source_delete_xact=OGS_INVALID_POOL_ID;
    }
    ogs_list_for_each(&ue->sess_list,sess) {
        if(mme_gtp_send_delete_session_request(radio,sgw,sess,OGS_GTP_DELETE_N26_CONNECTED_SOURCE)!=OGS_OK) {
            source_unknown(ue,"scope-only S11 dispatch failed");return OGS_ERROR;
        }
    }
    ogs_info("N26 source completion received; scope-only SGW cleanup started; target anchor retained");
    return OGS_OK;
}
void mme_n26_source_delete_response(mme_ue_t *ue,mme_sess_t *sess,ogs_pool_id_t xact_id,bool accepted)
{
    enb_ue_t *radio;
    if(!source_owner(ue) || !sess || sess->mme_ue_id!=ue->id ||
        sess->n26_source_delete_xact!=xact_id || sess->n26_source_delete_confirmed) return;
    if(!accepted || !ue->n26_source_pending) {source_unknown(ue,"source SGW deletion not accepted");return;}
    sess->n26_source_delete_confirmed=true;ue->n26_source_pending--;
    if(!source_all_confirmed(ue)) return;
    radio=enb_ue_find_by_id(ue->n26_source_enb_id);
    ue->n26_handover_phase=MME_N26_HO_SOURCE_WAIT_S1;
    ue->n26_source_s1_sent=true;
    if(s1ap_send_ue_context_release_command(radio,S1AP_Cause_PR_radioNetwork,
        S1AP_CauseRadioNetwork_successful_handover,S1AP_UE_CTX_REL_N26_SOURCE_COMPLETE,0)!=OGS_OK) {
        ue->n26_source_s1_sent=false;source_unknown(ue,"source S1 release command not sent");return;
    }
    ogs_info("N26 source SGW cleanup confirmed; waiting for actual source S1 release complete");
}
void mme_n26_source_delete_timeout(mme_sess_t *sess,ogs_pool_id_t xact_id)
{
    mme_ue_t *ue=sess ? mme_ue_find_by_id(sess->mme_ue_id) : NULL;
    if(source_owner(ue) && sess->n26_source_delete_xact==xact_id && !sess->n26_source_delete_confirmed)
        source_unknown(ue,"source S11 deletion timed out");
}
void mme_n26_source_s1_timeout(enb_ue_t *radio)
{
    mme_ue_t *ue=radio ? mme_ue_find_by_id(radio->mme_ue_id) : NULL;
    if(source_owner(ue) && radio->id==ue->n26_source_enb_id && ue->n26_source_s1_sent)
        source_unknown(ue,"source S1 release completion timed out");
}
bool mme_n26_source_s1_complete(mme_ue_t *ue,enb_ue_t *radio)
{
    if(!radio || !source_all_confirmed(ue) || !ue->n26_source_s1_sent ||
        radio->id!=ue->n26_source_enb_id ||
        (ue->n26_handover_phase!=MME_N26_HO_SOURCE_WAIT_S1 && ue->n26_handover_phase!=MME_N26_HO_UNKNOWN)) return false;
    /* Retain every local session until both SGW and real S1 acknowledgments.
     * Removing these MME records does not send an S5/S8 delete to the anchor. */
    enb_ue_remove(radio);mme_ue_remove(ue);
    ogs_info("N26 connected source SGW/S1 cleanup confirmed; local EPS owner removed");return true;
}
