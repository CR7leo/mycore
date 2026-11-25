/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26.h"
#include "mme-sm.h"
#include "mme-fd-path.h"
#include "mme-gtp-path.h"
#include "nas-path.h"
#include "s1ap-path.h"
static mme_ue_t current;
static enb_ue_t radio;
static int completions, failures, commands;
static int command_result = OGS_OK;
static mme_ue_t *lookup_ue(ogs_pool_id_t id) { return id == current.id ? &current : NULL; }
static enb_ue_t *lookup_radio(ogs_pool_id_t id) { return id == current.enb_ue_id ? &radio : NULL; }
static int complete_transport(ogs_gtp_xact_t *xact) { completions++; return OGS_OK; }
static int fail_preparation(enb_ue_t *ue, S1AP_Cause_PR group, long cause) { failures++; return OGS_OK; }
static int send_command(enb_ue_t *ue) { commands++; return command_result; }
#define mme_ue_find_by_id lookup_ue
#define enb_ue_find_by_id lookup_radio
#define ogs_gtp_xact_commit complete_transport
#define s1ap_send_handover_preparation_failure fail_preparation
#define s1ap_send_handover_command send_command
#include "n26.c"
#undef mme_ue_find_by_id
#undef enb_ue_find_by_id
#undef ogs_gtp_xact_commit
#undef s1ap_send_handover_preparation_failure
#undef s1ap_send_handover_command
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c); return 1; } } while (0)
int main(void)
{
    ogs_gtp_xact_t xact = {0};
    ogs_gtp2_forward_relocation_response_t response = {0};
    ogs_gtp2_cause_t cause = {0};
    ogs_gtp2_f_teid_t remote = {0};
    mme_sess_t sess = {0};
    uint8_t transparent[] = {3,0x21,0x22};
    ogs_core_initialize(); ogs_log_install_domain(&__mme_log_domain,"mme",OGS_LOG_WARN);
    current.id = 10; current.enb_ue_id = 20; current.security_context_available = 1;
    current.n26_handover_phase = MME_N26_HO_PREPARING; current.n26_handover_xact = 30;
    xact.id = 30; ogs_list_add(&current.sess_list,&sess);
    response.cause.presence = 1; response.cause.data = &cause; response.cause.len = sizeof(cause);
    cause.value = OGS_GTP2_CAUSE_SERVICE_NOT_SUPPORTED;
    handover_response(&current,&xact,&response);
    CHECK(current.n26_handover_phase==MME_N26_HO_NONE && failures==1 && commands==0);
    CHECK(ogs_list_first(&current.sess_list)==&sess && current.security_context_available==1);
    current.n26_handover_phase=MME_N26_HO_PREPARING; current.n26_handover_xact=30;
    cause.value=OGS_GTP2_CAUSE_REQUEST_ACCEPTED;
    remote.ipv4=1; remote.teid=htobe32(40); remote.addr=htobe32(0x7f000016);
    remote.interface_type=OGS_GTP2_F_TEID_N26_AMF_GTP_C;
    response.sender_s_f_teid_for_control_plane.presence=1;
    response.sender_s_f_teid_for_control_plane.data=&remote; response.sender_s_f_teid_for_control_plane.len=9;
    response.e_utran_transparent_container.presence=1;
    response.e_utran_transparent_container.data=transparent; response.e_utran_transparent_container.len=sizeof(transparent);
    handover_response(&current,&xact,&response);
    CHECK(current.n26_handover_phase==MME_N26_HO_COMMAND_SENT && commands==1 && failures==1);
    CHECK(current.n26_remote_teid==40 && radio.handover_type==S1AP_HandoverType_eps_to_5gs);
    CHECK(current.container.buf!=transparent+1 && current.container.size==2 && current.container.buf[0]==0x21);
    transparent[1]=0xee; CHECK(current.container.buf[0]==0x21);
    CHECK(ogs_list_first(&current.sess_list)==&sess && current.security_context_available==1);
    /* A duplicate prepared response cannot send a second command. */
    handover_response(&current,&xact,&response); CHECK(commands==1);
    current.n26_handover_phase=MME_N26_HO_PREPARING; current.n26_handover_xact=31;
    handover_timeout(&xact,OGS_UINT_TO_POINTER(current.id));
    CHECK(current.n26_handover_phase==MME_N26_HO_PREPARING);
    current.n26_handover_xact=30; handover_timeout(&xact,OGS_UINT_TO_POINTER(current.id));
    CHECK(current.n26_handover_phase==MME_N26_HO_UNKNOWN && failures==2);
    handover_response(&current,&xact,&response); CHECK(commands==1 && current.n26_handover_phase==MME_N26_HO_UNKNOWN);
    current.n26_handover_phase=MME_N26_HO_PREPARING; current.n26_handover_xact=30;
    cause.value=17; /* Partial acceptance is not proof that target state is absent. */
    handover_response(&current,&xact,&response); CHECK(current.n26_handover_phase==MME_N26_HO_UNKNOWN);
    current.n26_handover_phase=MME_N26_HO_PREPARING; current.n26_handover_xact=30;
    cause.value=OGS_GTP2_CAUSE_REQUEST_ACCEPTED; command_result=OGS_ERROR;
    handover_response(&current,&xact,&response); CHECK(current.n26_handover_phase==MME_N26_HO_UNKNOWN && commands==2);
    CHECK(ogs_list_first(&current.sess_list)==&sess && current.security_context_available==1);
    CHECK(completions==6);
    current.n26_handover_phase=MME_N26_HO_PREPARING;current.n26_handover_xact=30;
    cause.value=OGS_GTP2_CAUSE_NO_RESOURCES_AVAILABLE;
    response.sender_s_f_teid_for_control_plane.presence=0;response.e_utran_transparent_container.presence=0;
    handover_response(&current,&xact,&response);
    CHECK(current.n26_handover_phase==MME_N26_HO_NONE && commands==2);
    /* Repeated rejection cannot turn the failed preparation into a command. */
    handover_response(&current,&xact,&response);CHECK(current.n26_handover_phase==MME_N26_HO_NONE && commands==2);
    current.n26_handover_phase=MME_N26_HO_PREPARING;current.n26_handover_xact=30;
    response.sender_s_f_teid_for_control_plane.presence=1;
    handover_response(&current,&xact,&response);CHECK(current.n26_handover_phase==MME_N26_HO_UNKNOWN);
    current.n26_handover_phase=MME_N26_HO_PREPARING;current.n26_handover_xact=30;
    response.sender_s_f_teid_for_control_plane.presence=0;cause.value=OGS_GTP2_CAUSE_SYSTEM_FAILURE;
    handover_response(&current,&xact,&response);CHECK(current.n26_handover_phase==MME_N26_HO_UNKNOWN);
    CHECK(completions==10 && ogs_list_first(&current.sess_list)==&sess && current.security_context_available==1);
    FREEMEM(current.container.buf); current.container.buf=NULL;
    ogs_core_terminate(); puts("PASS MME preparation/command retain source ownership; timeout/partial result cannot fake completion");return 0;
}
