/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Keep real NF children alive after the expected migration rejection so the
 * external isolated runner can test the operation owner through its deadline. */
static void fault_hold(abts_case *tc)
{
    const char *hold = getenv("N26_FAULT_HOLD_FILE");
    char *ready;
    FILE *file;
    ogs_time_t end, budget;
    ogs_assert(hold && *hold);
    ready=ogs_msprintf("%s.ready",hold);
    file=fopen(ready,"wx"); ogs_assert(file);
    fputs("Expected N26 failure received; real NFs remain running\n",file);
    fclose(file); ogs_free(ready);
    budget=ogs_local_conf()->time.message.sbi.client_wait_duration +
        ogs_local_conf()->time.message.pfcp.t1_response_duration *
        (ogs_local_conf()->time.message.pfcp.n1_response_rcount + 1) +
        ogs_local_conf()->time.message.pfcp.t1_holding_duration;
    end=ogs_get_monotonic_time()+budget+
        2*ogs_local_conf()->time.message.sbi.client_wait_duration;
    while (access(hold,F_OK)!=0 && ogs_get_monotonic_time()<end) {
        fflush(stdout);
        ogs_msleep(25);
    }
    ABTS_INT_EQUAL(tc,0,access(hold,F_OK));
    fprintf(stderr,"N26 fault: rejected migration retained for external owner/deadline verification\n");
}
