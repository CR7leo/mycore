/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26-target.h"
#define CHECK(c) do {if(!(c)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c);return 1;}}while(0)
int main(void)
{
    ogs_gtp2_create_session_request_t request={0};ogs_gtp2_indication_t flags={0};ogs_gtp2_f_teid_t cp={0},up[2];
    uint8_t qosbuf[2][GTP2_BEARER_QOS_LEN];unsigned i;
    memset(up,0,sizeof(up));ogs_core_initialize();ogs_log_install_domain(&__ogs_gtp_domain,"gtp",OGS_LOG_WARN);
    flags.handover_indication=flags._5gs_interworking_indication=1;
    request.indication_flags.presence=1;request.indication_flags.data=&flags;request.indication_flags.len=sizeof(flags);
    request.rat_type.presence=1;request.rat_type.u8=OGS_GTP2_RAT_TYPE_EUTRAN;
    cp.ipv4=1;cp.interface_type=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C;cp.addr=htobe32(0x7f000004);cp.teid=htobe32(33);
    request.pgw_s5_s8_address_for_control_plane_or_pmip.presence=1;request.pgw_s5_s8_address_for_control_plane_or_pmip.data=&cp;
    request.pgw_s5_s8_address_for_control_plane_or_pmip.len=9;
    for(i=0;i<2;i++) {
        ogs_gtp2_tlv_bearer_context_t *b=&request.bearer_contexts_to_be_created[i];ogs_gtp2_bearer_qos_t qos={0};
        b->presence=b->eps_bearer_id.presence=b->s5_s8_u_sgw_f_teid.presence=b->bearer_level_qos.presence=1;b->eps_bearer_id.u8=5+i;
        up[i].ipv4=1;up[i].interface_type=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U;up[i].addr=htobe32(0x7f000007);up[i].teid=htobe32(100+i);
        b->s5_s8_u_sgw_f_teid.data=&up[i];b->s5_s8_u_sgw_f_teid.len=9;qos.qci=i ? 1 : 5;qos.priority_level=1;
        if(i){qos.ul_gbr=qos.dl_gbr=64000;qos.ul_mbr=qos.dl_mbr=80000;}
        ogs_gtp2_build_bearer_qos(&b->bearer_level_qos,&qos,qosbuf[i],sizeof(qosbuf[i]));
    }
    CHECK(sgwc_n26_preparation_indicated(&request) && sgwc_n26_preparation_valid(&request));
    flags.operation_indication=1;CHECK(!sgwc_n26_preparation_indicated(&request));flags.operation_indication=0;
    flags._5gs_interworking_without_n26_indication=1;CHECK(!sgwc_n26_preparation_indicated(&request));flags._5gs_interworking_without_n26_indication=0;
    request.indication_flags.len=1;CHECK(!sgwc_n26_preparation_indicated(&request));request.indication_flags.len=sizeof(flags);
    up[1].teid=up[0].teid;CHECK(!sgwc_n26_preparation_valid(&request));up[1].teid=htobe32(101);
    request.bearer_contexts_to_be_created[1].bearer_level_qos.presence=0;CHECK(!sgwc_n26_preparation_valid(&request));
    request.bearer_contexts_to_be_created[1].bearer_level_qos.presence=1;cp.teid=0;CHECK(!sgwc_n26_preparation_valid(&request));
    ogs_core_terminate();puts("PASS SGW N26 preparation-only flags/full default+GBR context; legacy operation indication never skips PGW modification");return 0;
}
