/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Use the actual N26 timeout callback; intercept only context lookups. */
#include "n26.h"
#include "sbi-path.h"
#include "pfcp-path.h"
static smf_sess_t current;
static int completions;
static int rejected_requests;
static int visited_deletes;
static int delete_visited(smf_sess_t *sess, ogs_sbi_stream_t *stream, int trigger)
{
    visited_deletes++;
    return OGS_OK;
}
static bool reject_request(ogs_sbi_stream_t *stream, int status, ogs_sbi_message_t *message,
        const char *title, const char *detail, const char *cause)
{
    if (status == 409) rejected_requests++;
    return true;
}
static smf_sess_t *lookup_reference(const char *reference)
{
    return !strcmp(reference, "owned") ? &current : NULL;
}
static int complete_transport(ogs_pfcp_xact_t *xact)
{
    completions++;
    return OGS_OK;
}
static ogs_gtp_xact_t *lookup_gtp(ogs_pool_id_t id)
{
    return NULL;
}
static smf_sess_t *lookup_session(ogs_pool_id_t id)
{
    return id == current.id ? &current : NULL;
}
static ogs_sbi_stream_t *lookup_stream(ogs_pool_id_t id)
{
    return NULL;
}
#define smf_sess_find_by_id lookup_session
#define ogs_sbi_stream_find_by_id lookup_stream
#define ogs_pfcp_xact_commit complete_transport
#define ogs_gtp_xact_find_by_id lookup_gtp
#define smf_sess_find_by_sm_context_ref lookup_reference
#define ogs_sbi_server_send_error reject_request
#define smf_5gc_pfcp_send_session_deletion_request delete_visited
#include "n26.c"
#undef smf_sess_find_by_id
#undef ogs_sbi_stream_find_by_id
#undef ogs_pfcp_xact_commit
#undef ogs_gtp_xact_find_by_id
#undef smf_sess_find_by_sm_context_ref
#undef ogs_sbi_server_send_error
#undef smf_5gc_pfcp_send_session_deletion_request

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #condition); return 1; } } while (0)
int main(void)
{
    smf_sess_t *pointer = &current;
    ogs_core_initialize();
    ogs_log_install_domain(&__smf_log_domain, "smf", OGS_LOG_WARN);
    memset(&current, 0, sizeof(current));
    current.id = 7;
    current.epc = true;
    current.n26_switching = true;
    pfcp_timeout(NULL, OGS_UINT_TO_POINTER(current.id));
    CHECK(current.n26_switching); /* Timeout cannot prove the UPF kept source state. */
    CHECK(current.n26_operation && current.n26_operation->phase == SMF_N26_OP_MANUAL_BLOCKED);
    CHECK(current.n26_operation->fence == SMF_N26_FENCE_NONE);
    CHECK(!smf_sess_clear_allowed(&current));
    CHECK(current.n26_operation->removal_requested);
    {
        ogs_sbi_message_t message = {0};
        message.h.method = (char *)OGS_SBI_HTTP_METHOD_POST;
        message.h.resource.component[0] = (char *)OGS_SBI_RESOURCE_NAME_SM_CONTEXTS;
        message.h.resource.component[1] = (char *)"owned";
        message.h.resource.component[2] = (char *)OGS_SBI_RESOURCE_NAME_RELEASE;
        CHECK(smf_n26_sbi(NULL, &message));
        message.h.resource.component[2] = (char *)OGS_SBI_RESOURCE_NAME_MODIFY;
        CHECK(smf_n26_sbi(NULL, &message));
        CHECK(rejected_requests == 2);
        CHECK(current.n26_operation->phase == SMF_N26_OP_MANUAL_BLOCKED);
    }
    /* Both direct removal and last-session macros must retain the owner. */
    smf_sess_remove(&current);
    SMF_SESS_CLEAR(pointer);
    CHECK(current.n26_operation && current.id == 7);
    {
        ogs_pfcp_xact_t old = {0};
        ogs_pfcp_session_modification_response_t response = {0};
        old.resource_operation_generation = current.n26_operation->generation + 1;
        response.cause.presence = 1;
        response.cause.u8 = OGS_PFCP_CAUSE_REQUEST_ACCEPTED;
        smf_n26_pfcp_done(&current, &old, &response);
        CHECK(completions == 1);
        CHECK(current.epc && current.n26_switching);
        CHECK(current.n26_operation->phase == SMF_N26_OP_MANUAL_BLOCKED);
        current.n26_operation->phase = SMF_N26_OP_COMMITTED;
        current.n26_switching = false;
        smf_n26_pfcp_done(&current, &old, &response);
        CHECK(completions == 2 && !current.n26_switching);
        CHECK(current.n26_operation->phase == SMF_N26_OP_COMMITTED);
        current.n26_operation->phase = SMF_N26_OP_UNKNOWN;
        smf_n26_operation_deadline(&current, current.n26_operation->generation + 1);
        CHECK(current.n26_operation->phase == SMF_N26_OP_UNKNOWN);
        smf_n26_operation_deadline(&current, current.n26_operation->generation);
        CHECK(current.n26_operation->phase == SMF_N26_OP_MANUAL_BLOCKED);
    }
    smf_n26_operation_free(&current);
    memset(&current, 0, sizeof(current));
    current.id = 7;
    current.n26_importing = true;
    current.upf_n4_seid = 55;
    current.h_smf_uri = ogs_strdup("http://127.0.0.24:7777");
    smf_n26_hr_import_failed(&current, 503, false);
    /* An N16 error may follow a committed H-SMF operation. Destroying
     * the only V-side owner is not evidence of home-anchor cleanup. */
    CHECK(visited_deletes == 0);
    CHECK(current.n26_operation && smf_n26_operation_busy(&current));
    CHECK(!smf_sess_clear_allowed(&current));
    CHECK(current.n26_operation->fence != SMF_N26_FENCED_CONFIRMED);
    CHECK(current.n26_operation->up_seid == 55);
    CHECK(current.n26_operation->home_uri &&
        !strcmp(current.n26_operation->home_uri, current.h_smf_uri));
    CHECK(current.n26_operation->home_uri != current.h_smf_uri);
    smf_n26_operation_free(&current);
    ogs_free(current.h_smf_uri);
    current.h_smf_uri = NULL;
    current.n26_importing = true;
    smf_n26_hr_import_failed(&current, 409, true);
    CHECK(visited_deletes == 1 && !current.n26_operation);
    ogs_core_terminate();
    puts("PASS: unknown PFCP result cannot reopen the same PDN");
    return 0;
}
