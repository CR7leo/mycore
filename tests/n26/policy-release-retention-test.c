/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Exercise the real EPS release state, after its N4 delete boundary. */
#include "binding.h"
#include "n26.h"
#include "sbi-path.h"
static smf_sess_t current;
static smf_sess_t *lookup_session(ogs_pool_id_t id)
{
    return id == current.id ? &current : NULL;
}
static ogs_gtp_xact_t *lookup_gtp(ogs_pool_id_t id)
{
    return NULL;
}
#define smf_sess_find_by_id lookup_session
#define ogs_gtp_xact_find_by_id lookup_gtp
#include "gsm-sm.c"
#undef smf_sess_find_by_id
#undef ogs_gtp_xact_find_by_id
#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c); return 1; } } while (0)

static int response_case(int status, bool gy_pending)
{
    smf_sess_t *sess = &current;
    smf_event_t event = {0};
    ogs_sbi_message_t message = {0};
    smf_sess_t unrelated = {0};
    bool failed = status != 204 && status != 404;
    memset(&current, 0, sizeof(current));
    current.id = 7;
    current.policy_n7 = current.policy_delete_pending = true;
    current.policy_association.id = ogs_strdup("owned-policy");
    current.policy_association.resource_uri = ogs_strdup("http://127.0.0.13:7777/npcf-smpolicycontrol/v1/sm-policies/owned-policy");
    current.sm_data.gx_cca_term_err = ER_DIAMETER_SUCCESS;
    current.sm_data.gy_cca_term_err = ER_DIAMETER_SUCCESS;
    current.sm_data.s6b_sta_err = ER_DIAMETER_SUCCESS;
    current.sm_data.gy_ccr_term_in_flight = gy_pending;
    OGS_FSM_TRAN(&current.sm, smf_gsm_state_wait_epc_auth_release);
    CHECK(!smf_sess_clear_allowed(&current));
    event.h.id = OGS_EVENT_SBI_CLIENT;
    event.sess_id = current.id;
    event.h.sbi.state = SMF_POLICY_EPS_DELETE;
    event.h.sbi.message = &message;
    message.res_status = status;
    smf_gsm_state_wait_epc_auth_release(&current.sm, &event);
    CHECK(current.policy_delete_failed == failed);
    CHECK(!current.policy_delete_pending);
    if (failed) {
        CHECK(OGS_FSM_CHECK(&current.sm, smf_gsm_state_wait_epc_auth_release));
        CHECK(current.policy_association.id && current.policy_association.resource_uri);
        CHECK(!smf_sess_clear_allowed(&current));
        CHECK(current.n26_operation && current.n26_operation->removal_requested);
        CHECK(current.n26_operation->fence != SMF_N26_FENCED_CONFIRMED);
        /* A late response cannot complete another implicit deletion. */
        message.res_status = 204;
        smf_gsm_state_wait_epc_auth_release(&current.sm, &event);
        CHECK(current.policy_association.id && !smf_sess_clear_allowed(&current));
    } else {
        CHECK(!current.policy_association.id && !current.policy_association.resource_uri);
        CHECK(gy_pending ? OGS_FSM_CHECK(&current.sm, smf_gsm_state_wait_epc_auth_release) :
            OGS_FSM_CHECK(&current.sm, smf_gsm_state_session_will_release));
        CHECK(gy_pending ? !smf_sess_clear_allowed(&current) : smf_sess_clear_allowed(&current));
    }
    CHECK(smf_sess_clear_allowed(&unrelated));
    smf_n26_operation_free(&current);
    PCF_SM_POLICY_CLEAR(sess);
    return 0;
}

int main(void)
{
    ogs_core_initialize();
    ogs_log_install_domain(&__smf_log_domain,"smf",OGS_LOG_WARN);
    CHECK(!response_case(503, false));
    CHECK(!response_case(504, false));
    CHECK(!response_case(403, false));
    CHECK(!response_case(204, false));
    CHECK(!response_case(404, false));
    CHECK(!response_case(204, true));
    CHECK(!response_case(503, true));
    ogs_core_terminate();
    puts("PASS: EPS N7 deletion failure retains owner/IP; success still waits for independent Gy");
    return 0;
}
