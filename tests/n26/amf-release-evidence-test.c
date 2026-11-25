/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26.h"
#include "sbi-path.h"
static amf_ue_t owner;
static amf_ue_t *lookup_owner(ogs_pool_id_t id)
{ return id == owner.id ? &owner : NULL; }
static int sends;
static bool visited(ogs_plmn_id_t *id) { return true; }
static int failed_send(OpenAPI_service_name_e service,
    ogs_sbi_discovery_option_t *option,
    ogs_sbi_request_t *(*build)(amf_sess_t *,void *),
    ran_ue_t *ran,amf_sess_t *sess,int state,void *data)
{ sends++;return OGS_ERROR; }
#define amf_ue_find_by_id lookup_owner
#define ogs_sbi_plmn_id_in_vplmn visited
#define amf_sess_sbi_discover_and_send failed_send
#include "n26.c"
#undef amf_ue_find_by_id
#undef ogs_sbi_plmn_id_in_vplmn
#undef amf_sess_sbi_discover_and_send
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); return 1; } } while (0)
int main(void)
{
    amf_sess_t sess={0};
    int statuses[]={503,404,0};
    unsigned int i;
    ogs_core_initialize();
    ogs_log_install_domain(&OGS_LOG_DOMAIN,"amf-release-test",OGS_LOG_WARN);
    owner.id=7;owner.n26_departed=true;sess.amf_ue_id=7;
    sess.n26_vsmf_release_pending=true;
    for (i=0;i<sizeof(statuses)/sizeof(statuses[0]);i++) {
        owner.n26_vsmf_release_pending=2;
        amf_n26_vsmf_released(&sess,statuses[i]);
        CHECK(owner.n26_vsmf_release_pending==2);
    }
    owner.n26_vsmf_release_pending=3;
    amf_n26_vsmf_released(&sess,204);
    CHECK(owner.n26_vsmf_release_pending==2);
    owner.n26_vsmf_release_sent=true;
    amf_n26_vsmf_released(&sess,204);
    CHECK(owner.n26_vsmf_release_pending==2);
    amf_n26_cleanup(&owner,0);
    CHECK(owner.n26_cleanup_step==0 && owner.n26_vsmf_release_pending==2);
    owner.n26_vsmf_release_sent=false;owner.n26_vsmf_release_pending=0;
    sess.sm_context_resource_uri=(char *)"http://127.0.0.4/context/owned";
    ogs_list_add(&owner.sess_list,&sess);
    amf_n26_cleanup(&owner,0);
    CHECK(sends==1 && owner.n26_vsmf_release_pending==1);
    CHECK(sess.n26_vsmf_release_pending && owner.n26_cleanup_step==0);
    amf_n26_cleanup(&owner,0);
    CHECK(sends==1 && owner.n26_vsmf_release_pending==1);
    ogs_list_remove(&owner.sess_list,&sess);
    ogs_core_terminate();
    puts("PASS: rejected, missing and unknown V-SMF release results retain cleanup responsibility");
    return 0;
}
