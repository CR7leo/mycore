/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "access.h"
#include "sbi-path.h"
static ran_ue_t old_ran, new_ran;
static amf_sess_t ctnet, ims;
static int deactivations;
static ogs_pool_id_t deactivated[2], owner_at_dispatch[2];
static ran_ue_t *lookup_ran(ogs_pool_id_t id)
{
    return id == old_ran.id ? &old_ran : id == new_ran.id ? &new_ran : NULL;
}
static amf_sess_t *lookup_sess(ogs_pool_id_t id)
{
    return id == ctnet.id ? &ctnet : id == ims.id ? &ims : NULL;
}
static void deactivate(ran_ue_t *ran, amf_sess_t *sess, int state, int group, int cause)
{
    ogs_assert(ran == &old_ran && deactivations < 2);
    deactivated[deactivations] = sess->id;
    owner_at_dispatch[deactivations++] = sess->access_owner;
}
#define ran_ue_find_by_id lookup_ran
#define amf_sess_find_by_id lookup_sess
#define amf_sbi_send_deactivate_session deactivate
#include "access.c"
#undef ran_ue_find_by_id
#undef amf_sess_find_by_id
#undef amf_sbi_send_deactivate_session
#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c); return 1; } } while (0)
int main(void)
{
    ogs_core_initialize();
    ogs_log_install_domain(&__amf_log_domain,"amf",OGS_LOG_WARN);
    old_ran.id=1; new_ran.id=2;
    ctnet.id=31; ctnet.psi=5; ctnet.sm_context_ref=(char *)"ctnet";
    ims.id=32; ims.psi=6; ims.sm_context_ref=(char *)"ims";
    amf_access_own(&old_ran,&ctnet); amf_access_own(&old_ran,&ims);
    amf_access_prepare(&new_ran,&ctnet);
    CHECK(deactivations==1 && deactivated[0]==ctnet.id && owner_at_dispatch[0]==old_ran.id);
    CHECK(ctnet.access_owner==new_ran.id && ctnet.access_generation==2);
    CHECK(ims.access_owner==old_ran.id && old_ran.access_session[6]==ims.id);
    amf_access_prepare(&new_ran,&ctnet);
    CHECK(deactivations==1 && ctnet.access_generation==2);
    amf_access_release(&old_ran);
    CHECK(deactivations==2 && deactivated[1]==ims.id && owner_at_dispatch[1]==old_ran.id);
    CHECK(ctnet.access_owner==new_ran.id && new_ran.access_session[5]==ctnet.id);
    CHECK(!ims.access_owner);
    amf_access_release(&old_ran);
    CHECK(deactivations==2);
    ogs_core_terminate();
    puts("PASS: old PDN deactivation precedes target preparation; late release cannot overtake it");
    return 0;
}
