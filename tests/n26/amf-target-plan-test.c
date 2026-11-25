/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Detached AMF prepare-interface component, actual GTP/JSON/NGAP codecs.
 * No live UE, target RAN, NF request or actual handover is executed here. */
#include "n26-target.h"
#define CHECK(c) do {if(!(c)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c);return 1;}}while(0)
static uint64_t source_voice_mbr=80000,target_voice_mbr=80000;
static bool reject_rate_fixture;
static amf_n26_target_plan_t *plan_input_fixture(bool dual,amf_n26_handover_request_t *saved)
{
    amf_n26_handover_request_t input={0};ogs_s_nssai_t slices[2]={{0}};
    ogs_gtp2_tlv_pdn_connection_t pdn={0};ogs_gtp2_f_teid_t cp={0},up[2]={{0}};
    ogs_gtp2_ambr_t ambr={0};uint32_t address=htobe32(0x0a2d0002);unsigned i;
    char apn[8];uint8_t qos_bytes[2][GTP2_BEARER_QOS_LEN],tft[]={0x21,0x30,0x00};
    amf_n26_target_plan_t *plan;
    ogs_cpystrn(input.imsi,"460880000021319",sizeof(input.imsi));
    ogs_plmn_id_build(&input.home_plmn,460,88,2);input.target_plmn=input.home_plmn;
    input.pdn_count=1;input.bearer_count=2;slices[0].sst=1;slices[0].sd.v=0;slices[1]=slices[0];
    pdn.presence=pdn.apn.presence=pdn.ipv4_address.presence=pdn.linked_eps_bearer_id.presence=1;
    pdn.apn.len=ogs_fqdn_build(apn,"ims",3);pdn.apn.data=apn;
    pdn.ipv4_address.data=&address;pdn.ipv4_address.len=4;pdn.linked_eps_bearer_id.u8=5;
    cp.ipv4=1;cp.interface_type=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C;cp.addr=htobe32(0x7f000004);cp.teid=htobe32(100);
    pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.presence=1;pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.data=&cp;
    pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.len=9;
    ambr.uplink=htobe32(1000);ambr.downlink=htobe32(2000);pdn.aggregate_maximum_bit_rate.presence=1;
    pdn.aggregate_maximum_bit_rate.data=&ambr;pdn.aggregate_maximum_bit_rate.len=sizeof(ambr);
    for(i=0;i<2;i++) {
        ogs_gtp2_tlv_bearer_context_t *b=&pdn.bearer_contexts[i];ogs_gtp2_bearer_qos_t q={0};
        b->presence=b->eps_bearer_id.presence=b->s5_s8_u_pgw_f_teid.presence=b->bearer_level_qos.presence=1;
        b->eps_bearer_id.u8=5+i;up[i].ipv4=1;up[i].interface_type=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U;
        up[i].addr=htobe32(0x7f000007);up[i].teid=htobe32(200+i);b->s5_s8_u_pgw_f_teid.data=&up[i];b->s5_s8_u_pgw_f_teid.len=9;
        q.qci=i ? 1 : 5;q.priority_level=i ? 3 : 1;
        q.ul_mbr=q.dl_mbr=i ? source_voice_mbr : 0;q.ul_gbr=q.dl_gbr=i ? 64000 : 0;
        ogs_gtp2_build_bearer_qos(&b->bearer_level_qos,&q,qos_bytes[i],sizeof(qos_bytes[i]));
        if(i){b->tft.presence=1;b->tft.data=tft;b->tft.len=sizeof(tft);}
    }
    input.pdn[0]=ogs_gtp2_n26_pack_pdn(&pdn);ogs_assert(input.pdn[0]);
    if(dual) {
        ogs_gtp2_bearer_qos_t q={0};q.qci=9;q.priority_level=1;
        pdn.apn.len=ogs_fqdn_build(apn,"ctnet",5);address=htobe32(0x0a2d0003);
        cp.teid=htobe32(101);up[0].teid=htobe32(202);pdn.linked_eps_bearer_id.u8=7;
        pdn.bearer_contexts[0].eps_bearer_id.u8=7;pdn.bearer_contexts[1].presence=0;
        ogs_gtp2_build_bearer_qos(&pdn.bearer_contexts[0].bearer_level_qos,&q,qos_bytes[0],sizeof(qos_bytes[0]));
        input.pdn[1]=ogs_gtp2_n26_pack_pdn(&pdn);ogs_assert(input.pdn[1]);input.pdn_count=2;input.bearer_count=3;
    }
    plan=amf_n26_target_plan_new(&input,slices);
    if(saved)*saved=input;
    else {ogs_pkbuf_free(input.pdn[0]);if(input.pdn[1])ogs_pkbuf_free(input.pdn[1]);}
    return plan;
}
static amf_n26_target_plan_t *plan_fixture(bool dual){return plan_input_fixture(dual,NULL);}
static NGAP_PDUSessionResourceSetupRequestTransferIEs_t *add_ie(NGAP_PDUSessionResourceSetupRequestTransfer_t *m,long id,int kind)
{
    NGAP_PDUSessionResourceSetupRequestTransferIEs_t *ie=CALLOC(1,sizeof(*ie));
    ie->id=id;ie->criticality=NGAP_Criticality_reject;ie->value.present=kind;ASN_SEQUENCE_ADD(m->protocolIEs,ie);return ie;
}
static ogs_pkbuf_t *n2_fixture(bool voice,uint8_t default_ebi,uint8_t default_qci)
{
    NGAP_PDUSessionResourceSetupRequestTransfer_t m={0};NGAP_PDUSessionResourceSetupRequestTransferIEs_t *ie;
    NGAP_QosFlowSetupRequestList_t *list;NGAP_GTPTunnel_t *t;ogs_ip_t ip={0};unsigned i;
    m.protocolIEs=ogs_asn_calloc_protocol_ies(&asn_DEF_NGAP_PDUSessionResourceSetupRequestTransfer);
    ie=add_ie(&m,NGAP_ProtocolIE_ID_id_PDUSessionAggregateMaximumBitRate,NGAP_PDUSessionResourceSetupRequestTransferIEs__value_PR_PDUSessionAggregateMaximumBitRate);
    ie->value.choice.PDUSessionAggregateMaximumBitRate=CALLOC(1,sizeof(*ie->value.choice.PDUSessionAggregateMaximumBitRate));
    asn_uint642INTEGER(&ie->value.choice.PDUSessionAggregateMaximumBitRate->pDUSessionAggregateMaximumBitRateUL,1000000);
    asn_uint642INTEGER(&ie->value.choice.PDUSessionAggregateMaximumBitRate->pDUSessionAggregateMaximumBitRateDL,2000000);
    ie=add_ie(&m,NGAP_ProtocolIE_ID_id_PDUSessionType,NGAP_PDUSessionResourceSetupRequestTransferIEs__value_PR_PDUSessionType);
    ie->value.choice.PDUSessionType=CALLOC(1,sizeof(*ie->value.choice.PDUSessionType));*ie->value.choice.PDUSessionType=NGAP_PDUSessionType_ipv4;
    ie=add_ie(&m,NGAP_ProtocolIE_ID_id_UL_NGU_UP_TNLInformation,NGAP_PDUSessionResourceSetupRequestTransferIEs__value_PR_UPTransportLayerInformation);
    ie->value.choice.UPTransportLayerInformation=CALLOC(1,sizeof(*ie->value.choice.UPTransportLayerInformation));
    ie->value.choice.UPTransportLayerInformation->present=NGAP_UPTransportLayerInformation_PR_gTPTunnel;
    ie->value.choice.UPTransportLayerInformation->choice.gTPTunnel=t=CALLOC(1,sizeof(*t));
    ip.ipv4=1;ip.len=4;ip.addr=htobe32(0x7f000007);ogs_asn_ip_to_BIT_STRING(&ip,&t->transportLayerAddress);ogs_asn_uint32_to_OCTET_STRING(0x1234+default_ebi,&t->gTP_TEID);
    ie=add_ie(&m,NGAP_ProtocolIE_ID_id_QosFlowSetupRequestList,NGAP_PDUSessionResourceSetupRequestTransferIEs__value_PR_QosFlowSetupRequestList);
    ie->value.choice.QosFlowSetupRequestList=list=CALLOC(1,sizeof(*list));
    for(i=0;i<(voice ? 2u : 1u);i++) {
        NGAP_QosFlowSetupRequestItem_t *f=CALLOC(1,sizeof(*f));NGAP_QosFlowLevelQosParameters_t *q;
        ASN_SEQUENCE_ADD(&list->list,f);f->qosFlowIdentifier=i+1;f->e_RAB_ID=CALLOC(1,sizeof(*f->e_RAB_ID));*f->e_RAB_ID=default_ebi+i;
        f->qosFlowLevelQosParameters=q=CALLOC(1,sizeof(*q));q->qosCharacteristics=CALLOC(1,sizeof(*q->qosCharacteristics));
        q->qosCharacteristics->present=NGAP_QosCharacteristics_PR_nonDynamic5QI;
        q->qosCharacteristics->choice.nonDynamic5QI=CALLOC(1,sizeof(*q->qosCharacteristics->choice.nonDynamic5QI));
        q->qosCharacteristics->choice.nonDynamic5QI->fiveQI=i ? 1 : default_qci;
        q->allocationAndRetentionPriority=CALLOC(1,sizeof(*q->allocationAndRetentionPriority));
        q->allocationAndRetentionPriority->priorityLevelARP=i ? 3 : 1;
        q->allocationAndRetentionPriority->pre_emptionCapability=NGAP_Pre_emptionCapability_may_trigger_pre_emption;
        q->allocationAndRetentionPriority->pre_emptionVulnerability=NGAP_Pre_emptionVulnerability_pre_emptable;
        if(i) {
            q->gBR_QosInformation=CALLOC(1,sizeof(*q->gBR_QosInformation));
            asn_uint642INTEGER(&q->gBR_QosInformation->guaranteedFlowBitRateUL,64000);asn_uint642INTEGER(&q->gBR_QosInformation->guaranteedFlowBitRateDL,64000);
            asn_uint642INTEGER(&q->gBR_QosInformation->maximumFlowBitRateUL,target_voice_mbr);asn_uint642INTEGER(&q->gBR_QosInformation->maximumFlowBitRateDL,target_voice_mbr);
        }
    }
    return ogs_asn_encode(&asn_DEF_NGAP_PDUSessionResourceSetupRequestTransfer,&m);
}
static int exercise(bool complete)
{
    amf_n26_target_plan_t *p=plan_fixture(false);ogs_guami_t guami={0};OpenAPI_sm_context_create_data_t *request;
    ogs_sbi_message_t response={0};OpenAPI_sm_context_created_data_t data={0};OpenAPI_snssai_t slice={0};OpenAPI_ref_to_binary_data_t binary={0};
    ogs_pkbuf_t *n2=n2_fixture(complete,5,5),*copy;cJSON *json;char *encoded;ogs_gtp2_tlv_pdn_connection_t source;
    ogs_pkbuf_t *pdn;int size;
    CHECK(p && n2);ogs_plmn_id_build(&guami.plmn_id,460,88,2);
    request=amf_n26_target_create_data(p,0,"00000000-0000-4000-8000-000000000001",&guami,"http://127.0.0.5:7777/nsmf-callback/v1/sm-context-status/test");CHECK(request);
    json=OpenAPI_sm_context_create_data_convertToJSON(request);CHECK(json);
    CHECK(!strcmp(cJSON_GetObjectItemCaseSensitive(json,"hoState")->valuestring,"PREPARING"));
    CHECK(!cJSON_HasObjectItem(json,"n1SmMsg") && !cJSON_HasObjectItem(json,"pduSessionId"));
    CHECK(!strcmp(cJSON_GetObjectItemCaseSensitive(json,"dnn")->valuestring,"ims"));
    encoded=request->ue_eps_pdn_connection;pdn=ogs_pkbuf_alloc(NULL,ogs_base64_decoded_size(encoded));CHECK(pdn);
    size=ogs_base64_decode_to_buffer(pdn->data,ogs_pkbuf_tailroom(pdn),encoded);CHECK(size>0);ogs_pkbuf_put(pdn,size);
    CHECK(ogs_gtp2_n26_unpack_pdn(&source,pdn)==OGS_OK && source.bearer_contexts[1].presence && source.bearer_contexts[1].eps_bearer_id.u8==6);
    ogs_pkbuf_free(pdn);cJSON_Delete(json);OpenAPI_sm_context_create_data_free(request);
    response.res_status=201;response.http.location=(char *)"http://127.0.0.4:7777/nsmf-pdusession/v1/sm-contexts/ho-1-7-test";
    data.is_pdu_session_id=true;data.pdu_session_id=5;data.ho_state=OpenAPI_ho_state_PREPARING;data.n2_sm_info_type=OpenAPI_n2_sm_info_type_PDU_RES_SETUP_REQ;
    slice.sst=1;slice.sd=(char *)"000000";data.s_nssai=&slice;binary.content_id=(char *)OGS_SBI_CONTENT_NGAP_SM_ID;data.n2_sm_info=&binary;
    response.SmContextCreatedData=&data;response.num_of_part=1;response.part[0].content_id=binary.content_id;response.part[0].pkbuf=n2;
    if(complete && !reject_rate_fixture) {
        CHECK(amf_n26_target_created(p,0,&response));CHECK(amf_n26_target_created(p,0,&response));
        CHECK(amf_n26_target_phase(p)==AMF_N26_TARGET_READY && amf_n26_target_psi(p,0)==5);
        ogs_pkbuf_free(n2);copy=amf_n26_target_n2_copy(p,0);CHECK(copy && copy->len);
        {
            NGAP_PDUSessionResourceSetupRequestTransfer_t decoded={0};
            CHECK(ogs_asn_decode(&asn_DEF_NGAP_PDUSessionResourceSetupRequestTransfer,&decoded,sizeof(decoded),copy)==OGS_OK);
            ogs_asn_free(&asn_DEF_NGAP_PDUSessionResourceSetupRequestTransfer,&decoded);
        }
        ogs_pkbuf_free(copy);
    } else {
        CHECK(!amf_n26_target_created(p,0,&response));CHECK(amf_n26_target_phase(p)==AMF_N26_TARGET_UNKNOWN);
        CHECK(amf_n26_target_ref(p,0) && !amf_n26_target_n2_copy(p,0));ogs_pkbuf_free(n2);
    }
    amf_n26_target_plan_free(p);return 0;
}
static int aggregate(bool collision)
{
    amf_n26_target_plan_t *p=plan_fixture(true);ogs_sbi_message_t m={0};
    OpenAPI_sm_context_created_data_t data={0};OpenAPI_snssai_t slice={0};OpenAPI_ref_to_binary_data_t binary={0};
    ogs_pkbuf_t *ims=n2_fixture(true,5,5),*internet=n2_fixture(false,7,9),*copy;
    CHECK(p && ims && internet);m.res_status=201;m.SmContextCreatedData=&data;m.num_of_part=1;
    data.is_pdu_session_id=true;data.pdu_session_id=5;data.ho_state=OpenAPI_ho_state_PREPARING;
    data.n2_sm_info_type=OpenAPI_n2_sm_info_type_PDU_RES_SETUP_REQ;
    slice.sst=1;slice.sd=(char *)"000000";data.s_nssai=&slice;
    binary.content_id=(char *)OGS_SBI_CONTENT_NGAP_SM_ID;data.n2_sm_info=&binary;m.part[0].content_id=binary.content_id;
    m.http.location=(char *)"http://127.0.0.4:7777/nsmf-pdusession/v1/sm-contexts/ho-1-7-test";m.part[0].pkbuf=ims;
    CHECK(amf_n26_target_created(p,0,&m));CHECK(amf_n26_target_phase(p)==AMF_N26_TARGET_PREPARING && !amf_n26_target_n2_copy(p,0));
    data.pdu_session_id=collision ? 5 : 3;m.http.location=(char *)"http://127.0.0.4:7777/nsmf-pdusession/v1/sm-contexts/ho-2-8-test";m.part[0].pkbuf=internet;
    if(collision) {
        CHECK(!amf_n26_target_created(p,1,&m));CHECK(amf_n26_target_phase(p)==AMF_N26_TARGET_UNKNOWN);
        CHECK(amf_n26_target_ref(p,0) && amf_n26_target_ref(p,1) && !amf_n26_target_n2_copy(p,0));
    } else {
        CHECK(amf_n26_target_created(p,1,&m));CHECK(amf_n26_target_phase(p)==AMF_N26_TARGET_READY);
        CHECK(amf_n26_target_psi(p,0)==5 && amf_n26_target_psi(p,1)==3);
        copy=amf_n26_target_n2_copy(p,0);CHECK(copy);ogs_pkbuf_free(copy);
        copy=amf_n26_target_n2_copy(p,1);CHECK(copy);ogs_pkbuf_free(copy);
    }
    ogs_pkbuf_free(ims);ogs_pkbuf_free(internet);amf_n26_target_plan_free(p);return 0;
}
int main(void)
{
    ogs_pkbuf_config_t config;ogs_core_initialize();ogs_pkbuf_default_init(&config);ogs_pkbuf_default_create(&config);
    ogs_log_install_domain(&__amf_log_domain,"amf",OGS_LOG_WARN);
    CHECK(!exercise(true));CHECK(!exercise(false));CHECK(!aggregate(false));CHECK(!aggregate(true));
    source_voice_mbr=target_voice_mbr=100800;CHECK(!exercise(true));
    target_voice_mbr=101000;reject_rate_fixture=true;CHECK(!exercise(true));
    ogs_pkbuf_default_destroy();ogs_core_terminate();
    puts("PASS detached AMF target component: owned EPS input, PREPARING request, actual PSI/opaque ref, complete default+GBR N2; default-only result retains UNKNOWN ownership");return 0;
}
