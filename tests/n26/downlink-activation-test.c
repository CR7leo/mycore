/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "context.h"
#include "n4-handler.h"
#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c); return 1; } } while (0)
int main(void)
{
    smf_sess_t sess = {0};
    ogs_pfcp_node_t node = {0};
    ogs_pfcp_xact_t xact = {0};
    smf_n26_operation_t operation = {0};
    sess.smf_n4_seid = 42;
    sess.pfcp_node = &node;
    ogs_list_init(&node.local_list);
    ogs_list_add(&node.local_list, &xact);
    xact.local_seid = 42;
    xact.org = OGS_PFCP_LOCAL_ORIGINATOR;
    xact.step = 1;
    xact.seq[0].type = OGS_PFCP_SESSION_MODIFICATION_REQUEST_TYPE;
    xact.modify_flags = OGS_PFCP_MODIFY_DL_ONLY|OGS_PFCP_MODIFY_ACTIVATE;
    CHECK(smf_n4_downlink_activation_pending(&sess));
    xact.local_seid = 43;
    CHECK(!smf_n4_downlink_activation_pending(&sess));
    sess.n26_operation = &operation;
    operation.phase = SMF_N26_OP_UNKNOWN;
    CHECK(smf_n4_downlink_activation_pending(&sess));
    operation.phase = SMF_N26_OP_COMMITTED;
    CHECK(!smf_n4_downlink_activation_pending(&sess));
    xact.local_seid = 42;
    xact.modify_flags = OGS_PFCP_MODIFY_DEACTIVATE;
    CHECK(!smf_n4_downlink_activation_pending(&sess));
    xact.modify_flags = OGS_PFCP_MODIFY_ACTIVATE;
    xact.step = 2;
    /* Receive already advanced the transport, but the queued SMF handler
     * has not committed resources or removed the owner from local_list. */
    CHECK(smf_n4_downlink_activation_pending(&sess));
    xact.step = 1;
    xact.seq[0].type = OGS_PFCP_SESSION_DELETION_REQUEST_TYPE;
    CHECK(!smf_n4_downlink_activation_pending(&sess));
    xact.seq[0].type = OGS_PFCP_SESSION_MODIFICATION_REQUEST_TYPE;
    xact.step = 2;
    CHECK(smf_n4_downlink_activation_pending(&sess));
    ogs_list_remove(&node.local_list, &xact);
    CHECK(!smf_n4_downlink_activation_pending(&sess));
    puts("PASS: downlink reports cannot overtake the same PDN's N3 activation");
    return 0;
}
