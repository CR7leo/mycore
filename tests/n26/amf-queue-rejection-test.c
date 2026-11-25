/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "gmm-handler.h"
#include "sbi-path.h"
#include "access.h"
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c); return 1; } } while (0)
static bool congested=true;
static unsigned forwarded;
int __wrap_amf_sess_sbi_discover_and_send(OpenAPI_service_name_e service_name,
        ogs_sbi_discovery_option_t *option,
        ogs_sbi_request_t *(*build)(amf_sess_t *, void *),
        ran_ue_t *ran, amf_sess_t *sess, int state, void *data);
int __wrap_amf_sess_sbi_discover_and_send(OpenAPI_service_name_e service_name,
        ogs_sbi_discovery_option_t *option,
        ogs_sbi_request_t *(*build)(amf_sess_t *, void *),
        ran_ue_t *ran, amf_sess_t *sess, int state, void *data)
{
    ogs_sbi_xact_t xact={0};
    forwarded++;
    if (!congested) return OGS_OK;
    /* The transport layer already removes the unsent xact and sends the
     * standard PAYLOAD_WAS_NOT_FORWARDED response on this error path. */
    xact.id=1000;
    return amf_access_order(sess,&xact);
}
static int rejected(uint8_t type)
{
    amf_ue_t ue={0};ran_ue_t ran={0};amf_sess_t sess={0};
    ogs_nas_5gs_ul_nas_transport_t nas={0};ogs_nas_5gsm_header_t gsm={0};
    unsigned i;
    ue.id=7;ue.supi=ogs_strdup("imsi-460990000000201");ran.amf_ue_id=7;
    sess.psi=5;sess.amf_ue_id=7;sess.sm_context_ref=ogs_strdup("known-context");
    sess.access_inflight=1;sess.access_queued=OGS_ARRAY_SIZE(sess.access_queue);
    for (i=0;i<sess.access_queued;i++)sess.access_queue[i]=10+i;
    ogs_list_add(&ue.sess_list,&sess);
    nas.payload_container_type.value=OGS_NAS_PAYLOAD_CONTAINER_N1_SM_INFORMATION;
    nas.presencemask=OGS_NAS_5GS_UL_NAS_TRANSPORT_PDU_SESSION_ID_PRESENT;
    nas.pdu_session_id=5;gsm.message_type=type;
    nas.payload_container.length=sizeof(gsm);nas.payload_container.buffer=(uint8_t *)&gsm;
    forwarded=0;
    CHECK(gmm_handle_ul_nas_transport(&ran,&ue,&nas)==OGS_ERROR);
    CHECK(forwarded==1 && sess.sm_context_ref && !strcmp(sess.sm_context_ref,"known-context"));
    CHECK(sess.access_inflight==1 && sess.access_queued==OGS_ARRAY_SIZE(sess.access_queue));
    for (i=0;i<sess.access_queued;i++)CHECK(sess.access_queue[i]==10+i);
    CHECK(sess.payload_container && !memcmp(sess.payload_container->data,&gsm,sizeof(gsm)));
    congested=false;CHECK(gmm_handle_ul_nas_transport(&ran,&ue,&nas)==OGS_OK);congested=true;
    ogs_pkbuf_free(sess.payload_container);ogs_free(sess.sm_context_ref);ogs_free(ue.supi);
    return 0;
}
int main(void)
{
    ogs_pkbuf_config_t config;
    ogs_core_initialize();ogs_pkbuf_default_init(&config);ogs_pkbuf_default_create(&config);
    ogs_log_install_domain(&OGS_LOG_DOMAIN,"amf-queue-test",OGS_LOG_ERROR);
    ogs_log_install_domain(&__gmm_log_domain,"gmm-queue-test",OGS_LOG_ERROR);
    CHECK(!rejected(OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMPLETE));
    CHECK(!rejected(OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND_REJECT));
    CHECK(!rejected(OGS_NAS_5GS_PDU_SESSION_RELEASE_COMPLETE));
    ogs_pkbuf_default_destroy();ogs_core_terminate();
    puts("PASS full access queue returns handled NAS failure without abort or ownership mutation");return 0;
}
