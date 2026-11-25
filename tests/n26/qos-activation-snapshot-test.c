/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "context.h"
#include "n4-build.h"
#include "pfcp-path.h"
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c); return 1; } } while (0)
static uint32_t far_id(ogs_pkbuf_t *p)
{
    const uint8_t *b=p->data; unsigned pos=4;
    if (p->len<12 || b[0]!=0 || b[1]!=10) return 0;
    while (pos+8<=p->len) {
        unsigned kind=(b[pos]<<8)|b[pos+1],n=(b[pos+2]<<8)|b[pos+3];
        if (kind==108 && n==4) return ((uint32_t)b[pos+4]<<24)|((uint32_t)b[pos+5]<<16)|(b[pos+6]<<8)|b[pos+7];
        pos+=4+n;
    }
    return 0;
}
int main(void)
{
    smf_sess_t sess={0}; smf_bearer_t original={0},later={0};
    ogs_pfcp_far_t old_far={0},new_far={0};
    smf_qos_activation_snapshot_t *snapshot; ogs_pkbuf_t *packet;
    ogs_pkbuf_config_t config;
    ogs_core_initialize();ogs_pkbuf_default_init(&config);ogs_pkbuf_default_create(&config);
    ogs_log_install_domain(&__smf_log_domain,"smf",OGS_LOG_WARN);
    sess.id=10;sess.smf_n4_seid=20;sess.upf_n4_seid=30;sess.remote_dl_teid=40;
    sess.remote_dl_ip.ipv4=1;sess.remote_dl_ip.addr=htobe32(0x7f000001);
    original.id=100;original.sess_id=10;original.dl_far=&old_far;original.qfi=2;
    later.id=101;later.sess_id=10;later.dl_far=&new_far;later.qfi=2;
    old_far.id=4;new_far.id=6;old_far.dst_if=new_far.dst_if=OGS_PFCP_INTERFACE_CORE;
    old_far.apply_action=new_far.apply_action=OGS_PFCP_APPLY_ACTION_FORW;
    ogs_list_add(&sess.bearer_list,&original);ogs_list_add(&sess.bearer_list,&later);
    ogs_list_add(&sess.qos_flow_to_modify_list,&original.to_modify_node);
    snapshot=smf_qos_activation_snapshot_new(&sess);CHECK(snapshot && snapshot->count==1);
    ogs_list_init(&sess.qos_flow_to_modify_list);ogs_list_add(&sess.qos_flow_to_modify_list,&later.to_modify_node);
    packet=smf_n4_build_qos_activation_snapshot(52,&sess,snapshot);CHECK(packet);
    CHECK(far_id(packet)==4);ogs_pkbuf_free(packet);
    CHECK(ogs_list_first(&sess.qos_flow_to_modify_list)==&later.to_modify_node);
    original.qos_remove_pending=true;
    CHECK(!smf_n4_build_qos_activation_snapshot(52,&sess,snapshot));
    CHECK(smf_5gc_pfcp_send_qos_activation_snapshot(&sess,snapshot)==OGS_DONE);
    original.qos_remove_pending=false;ogs_list_remove(&sess.bearer_list,&original);
    CHECK(!smf_n4_build_qos_activation_snapshot(52,&sess,snapshot));
    CHECK(smf_5gc_pfcp_send_qos_activation_snapshot(&sess,snapshot)==OGS_DONE);
    later.id=100;CHECK(!smf_n4_build_qos_activation_snapshot(52,&sess,snapshot));
    ogs_list_add(&sess.bearer_list,&original);later.id=101;
    CHECK(smf_qos_activation_response_allowed(&sess,snapshot,200));
    CHECK(smf_qos_activation_response_allowed(&sess,snapshot,204));
    CHECK(!smf_qos_activation_response_allowed(&sess,snapshot,503));
    CHECK(!smf_qos_activation_response_allowed(&sess,snapshot,404));
    CHECK(!smf_qos_activation_response_allowed(&sess,snapshot,202));
    sess.policy_delete_pending=true;CHECK(!smf_n4_build_qos_activation_snapshot(52,&sess,snapshot));sess.policy_delete_pending=false;
    sess.n26_switching=true;CHECK(!smf_n4_build_qos_activation_snapshot(52,&sess,snapshot));sess.n26_switching=false;
    sess.epc=true;CHECK(!smf_n4_build_qos_activation_snapshot(52,&sess,snapshot));sess.epc=false;
    sess.remote_dl_teid++;CHECK(!smf_n4_build_qos_activation_snapshot(52,&sess,snapshot));sess.remote_dl_teid--;
    sess.upf_n4_seid++;CHECK(!smf_n4_build_qos_activation_snapshot(52,&sess,snapshot));sess.upf_n4_seid--;
    sess.id++;CHECK(!smf_n4_build_qos_activation_snapshot(52,&sess,snapshot));sess.id--;
    smf_qos_activation_snapshot_free(snapshot);
    ogs_pkbuf_default_destroy();ogs_core_terminate();
    puts("PASS immutable N16 QoS activation cannot use newer/deleting/reused resources");return 0;
}
