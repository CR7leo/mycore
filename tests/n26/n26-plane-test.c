/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Real PFCP encoders/parsers and transition logic, with a local PDR pool stub.
 * Transport results are explicit unit-model inputs; no network-peer
 * preparation, commit, or recovery acceptance is claimed by this test. */
#include "n26-plane.h"
static ogs_pfcp_pdr_t *allocated[OGS_MAX_NUM_OF_BEARER];
static unsigned allocated_count, removed_source;
static ogs_pfcp_pdr_t *allocate_pdr(ogs_pfcp_sess_t *sess)
{
    ogs_pfcp_pdr_t *p=ogs_calloc(1,sizeof(*p));
    p->id=8+allocated_count; p->teid=1000+p->id; p->sess=sess;
    allocated[allocated_count++]=p; sess->pdr_id_pool.avail--; return p;
}
static void remove_pdr(ogs_pfcp_pdr_t *p)
{
    unsigned int i;
    p->sess->pdr_id_pool.avail++;
    for(i=0;i<allocated_count;i++) if(allocated[i]==p) {
        allocated[i]=NULL; if(p->dnn) ogs_free(p->dnn); ogs_free(p); return;
    }
    removed_source++;
}
#define ogs_pfcp_pdr_add allocate_pdr
#define ogs_pfcp_pdr_remove remove_pdr
#include "n26-plane.c"
#undef ogs_pfcp_pdr_add
#undef ogs_pfcp_pdr_remove
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c); return 1; } } while(0)
static ogs_pfcp_message_t *decode(ogs_pkbuf_t *packet)
{
    ogs_pfcp_message_t *m=ogs_calloc(1,sizeof(*m));
    ogs_assert(ogs_tlv_parse_msg(&m->pfcp_session_modification_request,
        &ogs_pfcp_msg_desc_pfcp_session_modification_request,packet,OGS_TLV_MODE_T2_L2)==OGS_OK); return m;
}
static int exercise(bool epc,bool ftup,int ending,bool hr)
{
    smf_sess_t sess={0}; smf_bearer_t b[2];
    ogs_pfcp_pdr_t source[4]; ogs_pfcp_far_t far[4]; ogs_pfcp_qer_t qer[2];
    ogs_pfcp_node_t node={0}; smf_n26_operation_t op={0};
    ogs_pfcp_session_modification_response_t response={0};
    ogs_pfcp_xact_t prep={0},commit={0},abort_xact={0};
    ogs_pfcp_f_teid_t created[2]; smf_n26_plane_t *plan;
    ogs_pfcp_message_t *wire; ogs_pkbuf_t *packet;
    ogs_ip_t target={0}; uint32_t teid[2]={900,901}; int i;
    smf_pf_t filter={0};
    memset(b,0,sizeof(b)); memset(source,0,sizeof(source)); memset(far,0,sizeof(far));
    memset(qer,0,sizeof(qer)); memset(created,0,sizeof(created)); memset(allocated,0,sizeof(allocated));
    allocated_count=removed_source=0;
    sess.id=10; sess.epc=epc; sess.n26=true; sess.psi=5;
    sess.policy_n7=true;
    sess.pfcp_node=&node; node.remote_recovery=100; node.up_function_features.ftup=ftup;
    sess.smf_n4_seid=21; sess.upf_n4_seid=22; sess.pfcp.pdr_id_pool.avail=12;
    sess.session.ambr.uplink=sess.session.ambr.downlink=1000000;
    sess.session.session_type=OGS_PDU_SESSION_TYPE_IPV4;
    sess.session.name=(char *)"ims";sess.paa.addr=htobe32(hr ? 0x0a3a0002 : 0x0a380002);
    if(hr)sess.vsmf_pdu_session_uri=ogs_strdup("http://127.0.0.4:7777/nsmf-pdusession/v1/pdu-sessions/visited");
    sess.n26_operation=&op; op.generation=30; op.owner_sess_id=10; op.to_eps=!epc;
    op.phase=SMF_N26_OP_PREPARING;
    ogs_pool_create(&sess.qfi_pool,4); ogs_pool_sequence_id_generate(&sess.qfi_pool);
    for(i=0;i<2;i++) {
        b[i].id=40+i; b[i].sess_id=10; b[i].ebi=5+i;
        b[i].ul_pdr=&source[i*2]; b[i].dl_pdr=&source[i*2+1];
        b[i].ul_far=&far[i*2]; b[i].dl_far=&far[i*2+1]; b[i].qer=&qer[i];
        source[i*2].id=i*2+1; source[i*2+1].id=i*2+2;
        source[i*2].f_teid.ipv4=1; source[i*2].f_teid.addr=htobe32(hr ? 0x7f00001b : 0x7f000007);
        source[i*2].f_teid.teid=epc ? 100+i : 100; source[i*2].f_teid_len=9;
        source[i*2].precedence=10+i; source[i*2].sess=source[i*2+1].sess=&sess.pfcp;
        source[i*2].src_if=OGS_PFCP_INTERFACE_ACCESS;
        source[i*2].far=b[i].ul_far; source[i*2].qer=&qer[i];
        far[i*2].id=i*2+1; far[i*2+1].id=i*2+2;
        far[i*2].sess=far[i*2+1].sess=&sess.pfcp;
        far[i*2+1].dst_if=OGS_PFCP_INTERFACE_ACCESS;
        far[i*2+1].apply_action=OGS_PFCP_APPLY_ACTION_FORW;
        far[i*2+1].outer_header_creation.teid=700+i;
        qer[i].id=i+1; qer[i].mbr.uplink=qer[i].mbr.downlink=i ? 80000 : 1000000;
        qer[i].gbr.uplink=qer[i].gbr.downlink=i ? 64000 : 0;
        b[i].qos.index=i ? 1 : 5; b[i].qos.arp.priority_level=i ? 2 : 1;
        b[i].qos.mbr.uplink=qer[i].mbr.uplink; b[i].qos.mbr.downlink=qer[i].mbr.downlink;
        b[i].qos.gbr.uplink=qer[i].gbr.uplink; b[i].qos.gbr.downlink=qer[i].gbr.downlink;
        if(i) {
            if(epc) b[i].pcc_rule.name=ogs_strdup("original-voice-owner");
            else b[i].pcc_rule.id=ogs_strdup("original-voice-owner");
        }
        if(!epc || !i) { ogs_pool_alloc(&sess.qfi_pool,&b[i].qfi_node); b[i].qfi=*b[i].qfi_node; }
        qer[i].qfi=epc ? 0 : b[i].qfi;
        ogs_list_add(&sess.bearer_list,&b[i]);
    }
    filter.identifier=1;filter.precedence=1;filter.direction=OGS_FLOW_BIDIRECTIONAL;
    filter.bearer_id=b[1].id;filter.ipfw_rule.proto=17;ogs_list_add(&b[1].pf_list,&filter);
    if(ending>=4) {
        ogs_pfcp_pdr_t s8[2];memset(s8,0,sizeof(s8));
        CHECK(hr && !epc && !smf_n26_plane_existing_s8(&sess));
        for(i=0;i<2;i++) {
            s8[i]=source[i*2];s8[i].id=20+i;s8[i].f_teid.teid=300+i;
            s8[i].src_if_type=OGS_PFCP_3GPP_INTERFACE_TYPE_S5_S8_U;s8[i].qfi=0;
            b[i].n26_s8_pdr=&s8[i];b[i].pgw_s5u_teid=300+i;
        }
        s8[1].f_teid.ch=1;CHECK(!smf_n26_plane_existing_s8(&sess));s8[1].f_teid.ch=0;
        plan=smf_n26_plane_existing_s8(&sess);CHECK(plan && plan->borrowed_s8 && sess.pfcp.pdr_id_pool.avail==12);
        CHECK(plan->member[0].target==&s8[0] && plan->member[1].target==&s8[1] && !removed_source);
        CHECK(smf_n26_plane_free(&sess,plan) && !removed_source && b[1].n26_s8_pdr==&s8[1]);
        plan=smf_n26_plane_existing_s8(&sess);CHECK(plan);
        target.ipv4=1;target.addr=htobe32(0x7f000006);target.len=4;
        op.phase=SMF_N26_OP_N4_PENDING;commit.id=101;commit.local_seid=21;commit.resource_operation_generation=30;
        packet=smf_n26_plane_commit(&sess,plan,&target,teid);CHECK(packet);wire=decode(packet);
        CHECK(wire->pfcp_session_modification_request.remove_pdr[0].pdr_id.u16==1 &&
            wire->pfcp_session_modification_request.remove_pdr[1].pdr_id.u16==3 &&
            !wire->pfcp_session_modification_request.create_pdr[0].presence);
        ogs_free(wire);ogs_pkbuf_free(packet);
        CHECK(!sess.epc && b[1].ul_pdr==&source[2] && far[3].outer_header_creation.teid==701);
        CHECK(smf_n26_plane_commit_sent(&sess,plan,&commit));response.cause.presence=1;
        response.cause.u8=ending==5 ? 69 : OGS_PFCP_CAUSE_REQUEST_ACCEPTED;
        if(ending==5) {
            CHECK(!smf_n26_plane_committed(&sess,plan,&commit,&response) && !sess.epc && !removed_source &&
                !smf_n26_plane_free(&sess,plan) && !smf_n26_plane_abort(&sess,plan));
            plan->phase=PLANE_PREPARED;CHECK(smf_n26_plane_free(&sess,plan)); /* End transport model only. */
        } else {
            CHECK(smf_n26_plane_committed(&sess,plan,&commit,&response) && sess.epc && removed_source==2 &&
                b[0].ul_pdr==&s8[0] && b[1].ul_pdr==&s8[1] && !b[0].n26_s8_pdr && !b[1].n26_s8_pdr &&
                b[1].pgw_s5u_teid==301 && far[3].outer_header_creation.teid==901 && qer[1].gbr.uplink==64000);
            CHECK(smf_n26_plane_free(&sess,plan));
        }
        goto cleanup;
    }
    plan=smf_n26_plane_new(&sess,epc ? OGS_PFCP_3GPP_INTERFACE_TYPE_N3_3GPP_ACCESS : OGS_PFCP_3GPP_INTERFACE_TYPE_S5_S8_U); CHECK(plan);
    target.ipv4=1; target.addr=htobe32(0x7f000002); target.len=4;
    CHECK(!smf_n26_plane_commit(&sess,plan,&target,teid));
    packet=smf_n26_plane_prepare(&sess,plan); CHECK(packet); wire=decode(packet);
    CHECK(wire->pfcp_session_modification_request.create_pdr[1].presence);
    CHECK(!wire->pfcp_session_modification_request.remove_pdr[0].presence && !wire->pfcp_session_modification_request.update_far[0].presence);
    CHECK(b[0].ul_pdr==&source[0] && far[1].outer_header_creation.teid==700 && qer[1].gbr.uplink==64000);
    ogs_free(wire); ogs_pkbuf_free(packet);
    prep.id=100; prep.resource_operation_generation=30; prep.local_seid=21;
    commit=prep; commit.id=101; abort_xact=prep; abort_xact.id=102;
    op.phase=SMF_N26_OP_N4_PENDING; CHECK(smf_n26_plane_prepare_sent(&sess,plan,&prep));
    CHECK(!smf_n26_plane_free(&sess,plan));
    response.cause.presence=1; response.cause.u8=OGS_PFCP_CAUSE_REQUEST_ACCEPTED;
    if(ftup && ending!=3) for(i=0;i<2;i++) {
        response.created_pdr[i].presence=1; response.created_pdr[i].pdr_id.presence=1;
        response.created_pdr[i].pdr_id.u16=8+i;
        created[i].ipv4=1; created[i].addr=htobe32(hr ? 0x7f00001b : 0x7f000007);
        created[i].teid=htobe32(epc ? 2000 : 2000+i);
        response.created_pdr[i].local_f_teid.presence=1;
        response.created_pdr[i].local_f_teid.data=&created[i]; response.created_pdr[i].local_f_teid.len=9;
    }
    CHECK(!smf_n26_plane_prepared(&sess,plan,&commit,&response));
    if(ending==3) CHECK(!smf_n26_plane_prepared(&sess,plan,&prep,&response));
    else CHECK(smf_n26_plane_prepared(&sess,plan,&prep,&response));
    CHECK(b[1].ul_pdr==&source[2] && far[3].outer_header_creation.teid==701 && qer[1].gbr.uplink==64000);
    if(!epc && ending!=3) {
        ogs_gtp2_f_teid_t anchor={0},exported[2];ogs_gtp2_tlv_pdn_connection_t pdn;ogs_gtp2_bearer_qos_t qos;
        ogs_tlv_octet_t q;ogs_pkbuf_t *context;uint32_t address;
        anchor.ipv4=1;anchor.interface_type=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C;
        anchor.addr=htobe32(hr ? 0x7f000018 : 0x7f000004);anchor.teid=htobe32(33);
        context=smf_n26_plane_eps_context(&sess,plan,&anchor);CHECK(context);
        CHECK(ogs_gtp2_n26_unpack_pdn(&pdn,context)==OGS_OK && pdn.linked_eps_bearer_id.u8==5 &&
            pdn.bearer_contexts[1].presence && pdn.bearer_contexts[1].eps_bearer_id.u8==6 && pdn.bearer_contexts[1].tft.presence);
        memcpy(&address,pdn.ipv4_address.data,4);CHECK(address==sess.paa.addr);
        CHECK(!memcmp(pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.data,&anchor,9));
        for(i=0;i<2;i++)memcpy(&exported[i],pdn.bearer_contexts[i].s5_s8_u_pgw_f_teid.data,9);
        CHECK(exported[0].addr==source[0].f_teid.addr && exported[0].teid!=exported[1].teid &&
            be32toh(exported[0].teid)!=source[0].f_teid.teid && be32toh(exported[1].teid)!=source[2].f_teid.teid);
        q=pdn.bearer_contexts[1].bearer_level_qos;CHECK(ogs_gtp2_parse_bearer_qos(&qos,&q)==GTP2_BEARER_QOS_LEN &&
            qos.qci==1 && qos.ul_gbr==64000 && qos.dl_gbr==64000 && qos.ul_mbr==80000 && qos.dl_mbr==80000);
        ogs_pkbuf_free(context);
        filter.ipfw_rule.proto=6;CHECK(!smf_n26_plane_eps_context(&sess,plan,&anchor));filter.ipfw_rule.proto=17;
        b[1].qos.gbr.uplink=32000;CHECK(!smf_n26_plane_eps_context(&sess,plan,&anchor));b[1].qos.gbr.uplink=64000;
        sess.h_smf_uri=(char *)"http://127.0.0.24:7777";CHECK(!smf_n26_plane_eps_context(&sess,plan,&anchor));sess.h_smf_uri=NULL;
        CHECK(b[1].ul_pdr==&source[2] && far[3].outer_header_creation.teid==701 && qer[1].qfi==b[1].qfi);
    }
    if(epc && ending==0) {
        NGAP_PDUSessionResourceSetupRequestTransfer_t message={0};
        unsigned int j; bool mapped=false;
        packet=smf_n26_plane_nr_setup(&sess,plan); CHECK(packet);
        CHECK(ogs_asn_decode(&asn_DEF_NGAP_PDUSessionResourceSetupRequestTransfer,&message,sizeof(message),packet)==OGS_OK);
        for(j=0;j<OGS_ASN_LIST_COUNT(message.protocolIEs);j++) {
            NGAP_PDUSessionResourceSetupRequestTransferIEs_t *ie=OGS_ASN_LIST_GET(message.protocolIEs,j);
            if(ie->id==NGAP_ProtocolIE_ID_id_QosFlowSetupRequestList) {
                NGAP_QosFlowSetupRequestList_t *list=ie->value.choice.QosFlowSetupRequestList;
                NGAP_QosFlowSetupRequestItem_t *voice;
                CHECK(OGS_ASN_LIST_COUNT(list)==2); voice=OGS_ASN_LIST_GET(list,1);
                CHECK(voice->qosFlowIdentifier==2 && voice->e_RAB_ID && *voice->e_RAB_ID==6);
                CHECK(voice->qosFlowLevelQosParameters->qosCharacteristics->choice.nonDynamic5QI->fiveQI==1);
                CHECK(voice->qosFlowLevelQosParameters->gBR_QosInformation); mapped=true;
            }
        }
        CHECK(mapped && !b[1].qfi && !qer[1].qfi && far[3].outer_header_creation.teid==701);
        ogs_asn_free(&asn_DEF_NGAP_PDUSessionResourceSetupRequestTransfer,&message); ogs_pkbuf_free(packet);
    }
    if(ending==1 || ending==3) {
        packet=smf_n26_plane_abort(&sess,plan); CHECK(packet); wire=decode(packet);
        CHECK(wire->pfcp_session_modification_request.remove_pdr[0].pdr_id.u16==8 &&
              wire->pfcp_session_modification_request.remove_pdr[1].pdr_id.u16==9);
        ogs_free(wire); ogs_pkbuf_free(packet);
        CHECK(!smf_n26_plane_aborted(&sess,plan,&prep,&response));
        CHECK(smf_n26_plane_abort_sent(&sess,plan,&abort_xact));
        CHECK(!smf_n26_plane_aborted(&sess,plan,&prep,&response));
        CHECK(smf_n26_plane_aborted(&sess,plan,&abort_xact,&response));
        CHECK(smf_n26_plane_free(&sess,plan) && removed_source==0);
    } else {
        if(epc) teid[1]=teid[0];
        packet=smf_n26_plane_commit(&sess,plan,&target,teid); CHECK(packet); wire=decode(packet);
        CHECK(wire->pfcp_session_modification_request.remove_pdr[0].pdr_id.u16==1 &&
              wire->pfcp_session_modification_request.remove_pdr[1].pdr_id.u16==3);
        CHECK(wire->pfcp_session_modification_request.update_far[1].far_id.u32==4);
        CHECK(b[1].ul_pdr==&source[2] && far[3].outer_header_creation.teid==701);
        ogs_free(wire); ogs_pkbuf_free(packet);
        CHECK(smf_n26_plane_commit_sent(&sess,plan,&commit));
        CHECK(!smf_n26_plane_committed(&sess,plan,&prep,&response));
        if(ending==2) {
            response.cause.u8=69;
            CHECK(!smf_n26_plane_committed(&sess,plan,&commit,&response));
            CHECK(op.phase==SMF_N26_OP_UNKNOWN && b[1].ul_pdr==&source[2] && !smf_n26_plane_free(&sess,plan));
            CHECK(!smf_n26_plane_abort(&sess,plan));
            /* End this local model; no assertion of production recovery. */
            plan->phase=PLANE_NEW; CHECK(smf_n26_plane_free(&sess,plan));
        } else {
            CHECK(smf_n26_plane_committed(&sess,plan,&commit,&response));
            CHECK(sess.epc==!epc && b[1].ul_pdr!=&source[2] && far[3].outer_header_creation.teid==teid[1]);
            CHECK(qer[1].gbr.uplink==64000 && (!epc || (b[1].qfi && qer[1].qfi==b[1].qfi)));
            CHECK(b[1].pcc_rule.name && b[1].pcc_rule.id && !strcmp(b[1].pcc_rule.name,b[1].pcc_rule.id));
            CHECK(op.phase==SMF_N26_OP_N4_PENDING && removed_source==2);
            CHECK(!smf_n26_plane_committed(&sess,plan,&commit,&response));
            CHECK(smf_n26_plane_free(&sess,plan));
            remove_pdr(b[0].ul_pdr); remove_pdr(b[1].ul_pdr);
        }
    }
cleanup:
    for(i=0;i<2;i++) {
        if(b[i].qfi_node) ogs_pool_free(&sess.qfi_pool,b[i].qfi_node);
        if(b[i].pgw_s5u_addr) ogs_freeaddrinfo(b[i].pgw_s5u_addr);
        ogs_free(b[i].pcc_rule.id); ogs_free(b[i].pcc_rule.name);
    }
    if(sess.local_ul_addr) ogs_freeaddrinfo(sess.local_ul_addr);
    ogs_free(sess.vsmf_pdu_session_uri);
    ogs_pool_destroy(&sess.qfi_pool); return 0;
}
int main(void)
{
    ogs_pkbuf_config_t config;
    ogs_core_initialize(); ogs_pkbuf_default_init(&config); ogs_pkbuf_default_create(&config);
    ogs_log_install_domain(&__smf_log_domain,"smf",OGS_LOG_WARN);
    ogs_log_install_domain(&__ogs_pfcp_domain,"pfcp",OGS_LOG_WARN);
    CHECK(!exercise(false,false,0,false)); CHECK(!exercise(true,false,0,false));
    CHECK(!exercise(false,true,1,false)); CHECK(!exercise(false,true,3,false)); CHECK(!exercise(false,false,2,false));
    CHECK(!exercise(false,true,1,true));
    CHECK(!exercise(false,false,4,true));CHECK(!exercise(false,false,5,true));
    ogs_pkbuf_default_destroy(); ogs_core_terminate();
    puts("PASS N4 plane component: prepare preserves source, commit waits for owned ACK, partial results retain responsibility"); return 0;
}
