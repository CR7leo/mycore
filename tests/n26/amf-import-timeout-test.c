/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "sbi-path.h"
#include "nas-path.h"
#include "ngap-path.h"
#include "nnrf-handler.h"
#include "n26.h"
static ran_ue_t ran;
static int rejected, generic_errors;
static ran_ue_t *lookup_ran(ogs_pool_id_t id) { return id == ran.id ? &ran : NULL; }
static void __attribute__((unused)) reject_import(amf_sess_t *sess)
{
    rejected++;
}
static int generic_error(ran_ue_t *ue, int group, long cause)
{
    generic_errors++;
    return OGS_OK;
}
#define ran_ue_find_by_id lookup_ran
#define amf_n26_fail_session reject_import
#define ngap_send_error_indication2 generic_error
#include "nnrf-handler.c"
#undef ran_ue_find_by_id
#undef amf_n26_fail_session
#undef ngap_send_error_indication2
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c); return 1; } } while (0)
int main(void)
{
    amf_ue_t ue = {0};amf_sess_t sess = {0};
    ogs_core_initialize();ogs_log_install_domain(&OGS_LOG_DOMAIN,"amf-timeout-test",OGS_LOG_WARN);
    ue.id=7;ue.ran_ue_id=9;ue.n26_pending=true;
    ran.id=9;ran.amf_ue_id=7;
    sess.amf_ue_id=7;
    amf_nnrf_send_session_failure_to_ran(&ue,&sess,ran.id);
    CHECK(rejected==1 && generic_errors==0);
    ue.n26_pending=false;
    amf_nnrf_send_session_failure_to_ran(&ue,&sess,ran.id);
    CHECK(rejected==1 && generic_errors==1);
    ue.n26_pending=true;ran.amf_ue_id=8;
    amf_nnrf_send_session_failure_to_ran(&ue,&sess,ran.id);
    CHECK(rejected==1 && generic_errors==1);
    ogs_core_terminate();puts("PASS: N26 import timeout rejects registration; unrelated/stale RAN paths preserved");
    return 0;
}
