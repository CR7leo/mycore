/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Actual SGW-C PFCP-result handler and GTP serializer; local transport model.
 * This is not an actual SGW-U deletion or a complete handover acceptance. */
#include "context.h"
#include "sxa-handler.h"
#define CHECK(c) do {if(!(c)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c);return 1;}}while(0)
static sgwc_ue_t ue;static ogs_gtp_xact_t s11;
static ogs_pkbuf_t *sent;static ogs_gtp2_header_t header;
static unsigned removed,errors,committed;static uint8_t error_cause;
sgwc_ue_t *__wrap_sgwc_ue_find_by_id(ogs_pool_id_t id);
ogs_gtp_xact_t *__wrap_ogs_gtp_xact_find_by_id(ogs_pool_id_t id);
int __wrap_ogs_pfcp_xact_commit(ogs_pfcp_xact_t *xact);
int __wrap_ogs_gtp_xact_update_tx(ogs_gtp_xact_t *xact,ogs_gtp2_header_t *h,ogs_pkbuf_t *packet);
int __wrap_ogs_gtp_xact_commit(ogs_gtp_xact_t *xact);
void __wrap_ogs_gtp_send_error_message(ogs_gtp_xact_t *xact,uint32_t teid,uint8_t type,uint8_t cause);
int __wrap_sgwc_sess_remove(sgwc_sess_t *sess);
sgwc_ue_t *__wrap_sgwc_ue_find_by_id(ogs_pool_id_t id){return id==ue.id ? &ue : NULL;}
ogs_gtp_xact_t *__wrap_ogs_gtp_xact_find_by_id(ogs_pool_id_t id){return id==s11.id ? &s11 : NULL;}
int __wrap_ogs_pfcp_xact_commit(ogs_pfcp_xact_t *xact){return OGS_OK;}
int __wrap_ogs_gtp_xact_update_tx(ogs_gtp_xact_t *xact,ogs_gtp2_header_t *h,ogs_pkbuf_t *packet)
{ogs_assert(xact==&s11 && !sent);sent=packet;header=*h;return OGS_OK;}
int __wrap_ogs_gtp_xact_commit(ogs_gtp_xact_t *xact){committed++;return OGS_OK;}
void __wrap_ogs_gtp_send_error_message(ogs_gtp_xact_t *xact,uint32_t teid,uint8_t type,uint8_t cause)
{ogs_assert(xact==&s11 && teid==1234 && type==OGS_GTP2_DELETE_SESSION_RESPONSE_TYPE);errors++;error_cause=cause;}
int __wrap_sgwc_sess_remove(sgwc_sess_t *sess){removed++;return OGS_OK;}
static int exercise(int mode)
{
    sgwc_sess_t sess={0};ogs_pfcp_xact_t pfcp={0};ogs_pfcp_session_deletion_response_t result={0};
    ogs_gtp2_message_t *m=ogs_calloc(1,sizeof(*m));ogs_gtp2_delete_session_response_t decoded={0};
    ogs_gtp2_indication_t indication={0};ogs_gtp2_cause_t cause={0},wire_cause={0};
    uint8_t uli[]={0x18,0x64,0xf0,0x88};
    memset(&ue,0,sizeof(ue));memset(&s11,0,sizeof(s11));memset(&header,0,sizeof(header));
    removed=errors=committed=0;error_cause=0;sent=NULL;
    ue.id=9;ue.mme_s11_teid=1234;sess.sgwc_ue_id=ue.id;s11.id=77;pfcp.assoc_xact_id=s11.id;
    result.cause.presence=1;result.cause.u8=mode==1 ? OGS_PFCP_CAUSE_REQUEST_REJECTED : OGS_PFCP_CAUSE_REQUEST_ACCEPTED;
    if(mode==2) {
        m->h.type=OGS_GTP2_DELETE_SESSION_RESPONSE_TYPE;cause.value=OGS_GTP2_CAUSE_REQUEST_ACCEPTED;
        m->delete_session_response.cause.presence=1;m->delete_session_response.cause.data=&cause;
        m->delete_session_response.cause.len=sizeof(cause);m->delete_session_response.recovery.presence=1;
        m->delete_session_response.recovery.u8=7;
    } else {
        m->h.type=OGS_GTP2_DELETE_SESSION_REQUEST_TYPE;
        m->delete_session_request.linked_eps_bearer_id.presence=1;m->delete_session_request.linked_eps_bearer_id.u8=5;
        indication.scope_indication=1;m->delete_session_request.indication_flags.presence=1;
        m->delete_session_request.indication_flags.data=&indication;m->delete_session_request.indication_flags.len=sizeof(indication);
        m->delete_session_request.user_location_information.presence=1;
        m->delete_session_request.user_location_information.data=uli;m->delete_session_request.user_location_information.len=sizeof(uli);
    }
    sgwc_sxa_handle_session_deletion_response(&sess,&pfcp,m,&result);
    if(mode==1) {
        CHECK(errors==1 && error_cause!=OGS_GTP2_CAUSE_REQUEST_ACCEPTED && !sent && !removed && !committed);
    } else {
        CHECK(sent && !errors && removed==1 && committed==1);
        CHECK(header.type==OGS_GTP2_DELETE_SESSION_RESPONSE_TYPE && header.teid==1234);
        CHECK(ogs_tlv_parse_msg(&decoded,&ogs_gtp2_tlv_desc_delete_session_response,sent,OGS_TLV_MODE_T1_L2_I1)==OGS_OK);
        CHECK(decoded.cause.presence && decoded.cause.len==sizeof(wire_cause));
        memcpy(&wire_cause,decoded.cause.data,sizeof(wire_cause));CHECK(wire_cause.value==OGS_GTP2_CAUSE_REQUEST_ACCEPTED);
        if(mode==0) CHECK(!decoded.recovery.presence && sent->len==4+sizeof(wire_cause));
        else CHECK(decoded.recovery.presence && decoded.recovery.u8==7);
        ogs_pkbuf_free(sent);sent=NULL;
    }
    ogs_free(m);return 0;
}
int main(void)
{
    ogs_pkbuf_config_t config;ogs_core_initialize();ogs_pkbuf_default_init(&config);ogs_pkbuf_default_create(&config);
    ogs_log_install_domain(&__sgwc_log_domain,"sgwc",OGS_LOG_WARN);
    CHECK(!exercise(0));CHECK(!exercise(1));CHECK(!exercise(2));
    ogs_pkbuf_default_destroy();ogs_core_terminate();
    puts("PASS SGW-C scope-delete component: accepted PFCP creates a fresh Cause16 response, rejection cannot fake success, forwarded PGW response preserved");return 0;
}
