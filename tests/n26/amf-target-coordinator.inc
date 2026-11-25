/* Component transports only. The opaque RRC fixture is not a UE/RAN emulator;
 * mock SMF completion is not evidence of real N7/UECM/PFCP/call acceptance. */
#include "amf-target-ran-fixture.inc"
#include "amf-target-failure.inc"

static int deliver_smf(ogs_fsm_t *master,unsigned member,unsigned kind)
{
    ogs_pool_id_t id=target_pending[member];ogs_sbi_xact_t *xact=ogs_sbi_xact_find_by_id(id);
    ogs_sbi_message_t m={0};OpenAPI_sm_context_created_data_t created={0};OpenAPI_sm_context_updated_data_t updated={0};
    OpenAPI_snssai_t slice={0};OpenAPI_ref_to_binary_data_t binary={0};ogs_pkbuf_t *part=NULL;
    ogs_sbi_response_t *response;amf_event_t e={0};char *location=NULL;
    CHECK(xact);
    binary.content_id=(char *)OGS_SBI_CONTENT_NGAP_SM_ID;
    if(!kind) {
        created.is_pdu_session_id=true;created.pdu_session_id=member ? 3 : 5;created.ho_state=OpenAPI_ho_state_PREPARING;
        slice.sst=1;slice.sd=(char *)"000000";created.s_nssai=&slice;
        created.n2_sm_info=&binary;created.n2_sm_info_type=OpenAPI_n2_sm_info_type_PDU_RES_SETUP_REQ;
        m.SmContextCreatedData=&created;part=n2_fixture(!member,member ? 7 : 5,member ? 9 : 5);
        location=ogs_msprintf("http://127.0.0.4:7777/nsmf-pdusession/v1/sm-contexts/ho-%u-7-fixture",member+1);
        m.http.location=location;
    } else {
        m.SmContextUpdatedData=&updated;
        if(kind==1) {
            NGAP_HandoverCommandTransfer_t command={0};
            updated.ho_state=OpenAPI_ho_state_PREPARED;updated.n2_sm_info_type=OpenAPI_n2_sm_info_type_HANDOVER_CMD;
            updated.n2_sm_info=&binary;part=ogs_asn_encode(&asn_DEF_NGAP_HandoverCommandTransfer,&command);
        } else if(kind==2) {
            updated.ho_state=OpenAPI_ho_state_COMPLETED;updated.up_cnx_state=OpenAPI_up_cnx_state_ACTIVATED;commit_responses++;
        }
    }
    if(part) {
        m.num_of_part=1;m.part[0].content_id=binary.content_id;m.part[0].content_type=(char *)OGS_SBI_CONTENT_NGAP_TYPE;
        m.part[0].pkbuf=part;
    }
    if(kind>=3)m.SmContextUpdatedData=NULL;
    response=ogs_sbi_build_response(&m,kind==3 ? 204 : kind==4 ? 503 : kind ? 200 : 201);CHECK(response);
    response->h.method=ogs_strdup(OGS_SBI_HTTP_METHOD_POST);response->h.uri=ogs_strdup(xact->request->h.uri);
    if(part)ogs_pkbuf_free(part);
    ogs_free(location);
    e.h.id=OGS_EVENT_SBI_CLIENT;e.h.sbi.response=response;e.h.sbi.data=OGS_UINT_TO_POINTER(id);
    target_pending[member]=0;ogs_fsm_dispatch(master,&e);CHECK(!ogs_sbi_xact_find_by_id(id));return 0;
}
static int timeout_smf(ogs_fsm_t *master,unsigned member)
{
    amf_event_t e={0};ogs_pool_id_t id=target_pending[member];CHECK(ogs_sbi_xact_find_by_id(id));
    target_pending[member]=0;e.h.id=OGS_EVENT_SBI_TIMER;e.h.timer_id=OGS_TIMER_SBI_CLIENT_WAIT;e.h.sbi.data=OGS_UINT_TO_POINTER(id);
    ogs_fsm_dispatch(master,&e);CHECK(!ogs_sbi_xact_find_by_id(id));return 0;
}
static ogs_pkbuf_t *notify_packet(ran_ue_t *ran,amf_gnb_t *gnb)
{
    NGAP_NGAP_PDU_t pdu={0};NGAP_InitiatingMessage_t *out;NGAP_HandoverNotify_t *notify;
    NGAP_HandoverNotifyIEs_t *ie;NGAP_UserLocationInformationNR_t *nr;ogs_5gs_tai_t tai={0};ogs_nr_cgi_t cgi={0};
    pdu.present=NGAP_NGAP_PDU_PR_initiatingMessage;pdu.choice.initiatingMessage=out=CALLOC(1,sizeof(*out));
    out->procedureCode=NGAP_ProcedureCode_id_HandoverNotification;out->criticality=NGAP_Criticality_ignore;
    out->value.present=NGAP_InitiatingMessage__value_PR_HandoverNotify;out->value.choice.HandoverNotify=notify=CALLOC(1,sizeof(*notify));
    notify->protocolIEs=ogs_asn_calloc_protocol_ies(&asn_DEF_NGAP_HandoverNotify);
    ie=CALLOC(1,sizeof(*ie));ie->id=NGAP_ProtocolIE_ID_id_AMF_UE_NGAP_ID;ie->criticality=NGAP_Criticality_reject;
    ie->value.present=NGAP_HandoverNotifyIEs__value_PR_AMF_UE_NGAP_ID;ie->value.choice.AMF_UE_NGAP_ID=CALLOC(1,sizeof(*ie->value.choice.AMF_UE_NGAP_ID));
    asn_uint642INTEGER(ie->value.choice.AMF_UE_NGAP_ID,ran->amf_ue_ngap_id);ASN_SEQUENCE_ADD(notify->protocolIEs,ie);
    ie=CALLOC(1,sizeof(*ie));ie->id=NGAP_ProtocolIE_ID_id_RAN_UE_NGAP_ID;ie->criticality=NGAP_Criticality_reject;
    ie->value.present=NGAP_HandoverNotifyIEs__value_PR_RAN_UE_NGAP_ID;ie->value.choice.RAN_UE_NGAP_ID=CALLOC(1,sizeof(*ie->value.choice.RAN_UE_NGAP_ID));
    *ie->value.choice.RAN_UE_NGAP_ID=77;ASN_SEQUENCE_ADD(notify->protocolIEs,ie);
    ie=CALLOC(1,sizeof(*ie));ie->id=NGAP_ProtocolIE_ID_id_UserLocationInformation;ie->criticality=NGAP_Criticality_ignore;
    ie->value.present=NGAP_HandoverNotifyIEs__value_PR_UserLocationInformation;
    ie->value.choice.UserLocationInformation=CALLOC(1,sizeof(*ie->value.choice.UserLocationInformation));
    ie->value.choice.UserLocationInformation->present=NGAP_UserLocationInformation_PR_userLocationInformationNR;
    ie->value.choice.UserLocationInformation->choice.userLocationInformationNR=nr=CALLOC(1,sizeof(*nr));
    nr->tAI=CALLOC(1,sizeof(*nr->tAI));nr->nR_CGI=CALLOC(1,sizeof(*nr->nR_CGI));
    tai.plmn_id=cgi.plmn_id=gnb->plmn_id;tai.tac.v=1;cgi.cell_id=((uint64_t)gnb->gnb_id<<(36-gnb->gnb_id_length))|1;
    ogs_ngap_5gs_tai_to_ASN(&tai,nr->tAI);ogs_ngap_nr_cgi_to_ASN(&cgi,nr->nR_CGI);ASN_SEQUENCE_ADD(notify->protocolIEs,ie);
    return ogs_ngap_encode(&pdu);
}
static ogs_pkbuf_t *partial_ack_packet(ran_ue_t *ran)
{
    ogs_pkbuf_t *packet=ack_packet(ran,2),*encoded;ogs_ngap_message_t decoded={0};
    NGAP_HandoverRequestAcknowledge_t *ack;NGAP_HandoverRequestAcknowledgeIEs_t *ie;
    NGAP_PDUSessionResourceFailedToSetupItemHOAck_t *item;
    NGAP_HandoverResourceAllocationUnsuccessfulTransfer_t failed={0};
    ogs_assert(ogs_ngap_decode(&decoded,packet)==OGS_OK);ogs_pkbuf_free(packet);
    ack=decoded.choice.successfulOutcome->value.choice.HandoverRequestAcknowledge;
    failed.cause=CALLOC(1,sizeof(*failed.cause));failed.cause->present=NGAP_Cause_PR_radioNetwork;
    failed.cause->choice.radioNetwork=NGAP_CauseRadioNetwork_no_radio_resources_available_in_target_cell;
    encoded=ogs_asn_encode(&asn_DEF_NGAP_HandoverResourceAllocationUnsuccessfulTransfer,&failed);ogs_assert(encoded);
    ie=CALLOC(1,sizeof(*ie));ie->id=NGAP_ProtocolIE_ID_id_PDUSessionResourceFailedToSetupListHOAck;ie->criticality=NGAP_Criticality_ignore;
    ie->value.present=NGAP_HandoverRequestAcknowledgeIEs__value_PR_PDUSessionResourceFailedToSetupListHOAck;
    ie->value.choice.PDUSessionResourceFailedToSetupListHOAck=CALLOC(1,sizeof(*ie->value.choice.PDUSessionResourceFailedToSetupListHOAck));
    item=CALLOC(1,sizeof(*item));item->pDUSessionID=3;
    ogs_asn_buffer_to_OCTET_STRING(encoded->data,encoded->len,&item->handoverResourceAllocationUnsuccessfulTransfer);ogs_pkbuf_free(encoded);
    ASN_SEQUENCE_ADD(&ie->value.choice.PDUSessionResourceFailedToSetupListHOAck->list,item);ASN_SEQUENCE_ADD(ack->protocolIEs,ie);
    return ogs_ngap_encode(&decoded);
}
static int coordinator_case(ogs_fsm_t *master,amf_gnb_t *gnb,unsigned mode)
{
    ogs_pkbuf_t *packet;ogs_gtp2_message_t *message;amf_ue_t *ue;ran_ue_t *ran;amf_sess_t *sess;
    ogs_ngap_message_t decoded={0};ogs_pool_id_t uid,rid;unsigned before=amf_sess_available();
    const char *am="{\"subscribedUeAmbr\":{\"uplink\":\"1 Mbps\",\"downlink\":\"2 Mbps\"},\"nssai\":{\"defaultSingleNssais\":[{\"sst\":1,\"sd\":\"000000\"}]},\"gpsis\":[\"msisdn-19200000001\"]}";
    const char *selection="{\"subscribedSnssaiInfos\":{\"1-000000\":{\"dnnInfos\":[{\"dnn\":\"ims\"},{\"dnn\":\"ctnet\"}]}}}";
    pending=owner_id=0;queries=replies=commits=creates=acks=commit_posts=commit_responses=source_notifications=cancel_posts=0;
    target_pending[0]=target_pending[1]=0;sent_ngap=NULL;memset(&gtp,0,sizeof(gtp));memset(&completion,0,sizeof(completion));
    target_release_dispatch_fail=false;
    gtp.id=9000+mode;completion_timeout=NULL;
    CHECK(amf_n26_target_add_smf_route(htobe32(0x7f000004),"http://127.0.0.4:7777"));
    packet=request_packet();message=ogs_calloc(1,sizeof(*message));CHECK(packet && message);
    CHECK(ogs_tlv_parse_msg(&message->forward_relocation_request,&ogs_gtp2_tlv_desc_forward_relocation_request,packet,OGS_TLV_MODE_T1_L2_I1)==OGS_OK);
    amf_n26_handle_forward_relocation_request(&gtp,&message->forward_relocation_request);ogs_free(message);ogs_pkbuf_free(packet);
    CHECK(pending && !replies);CHECK(!deliver(master,am,200));CHECK(pending && !replies);
    CHECK(!deliver(master,selection,200));CHECK(!pending && creates==2 && target_pending[0] && target_pending[1] && !replies);
    ue=amf_ue_find_by_id(owner_id);CHECK(ue && ue->n26_coordinator && !ue->n26_ingress);uid=ue->id;rid=ue->ran_ue_id;
    ran=ran_ue_find_by_id(rid);CHECK(ran);
    if(mode==1) {
        CHECK(!timeout_smf(master,0));CHECK(!deliver_smf(master,1,0));
        CHECK(amf_n26_target_coordinator_ref(ue,1) && !sent_ngap && !replies);goto retained;
    }
    CHECK(!deliver_smf(master,1,0));CHECK(!sent_ngap && !replies);
    CHECK(!deliver_smf(master,0,0));CHECK(sent_ngap && !replies && amf_n26_target_coordinator_phase(ue)==AMF_N26_COORD_WAIT_RAN);
    CHECK(ogs_ngap_decode(&decoded,sent_ngap)==OGS_OK);ogs_pkbuf_free(sent_ngap);sent_ngap=NULL;ogs_ngap_free(&decoded);
    if(mode>=10) {
        target_release_dispatch_fail=mode==13;
        packet=partial_ack_packet(ran);CHECK(ogs_ngap_decode(&decoded,packet)==OGS_OK);ogs_pkbuf_free(packet);
        ngap_handle_handover_request_ack(gnb,&decoded);ogs_ngap_free(&decoded);
        if(mode==13){CHECK(!sent_ngap && !cancel_posts);goto retained;}
        CHECK(sent_ngap && !cancel_posts && !acks && !commit_posts && !replies &&
            amf_n26_target_coordinator_phase(ue)==AMF_N26_COORD_RAN_RELEASE_PENDING && ran->ran_ue_ngap_id==77);
        CHECK(ogs_ngap_decode(&decoded,sent_ngap)==OGS_OK);ogs_pkbuf_free(sent_ngap);sent_ngap=NULL;
        CHECK(decoded.present==NGAP_NGAP_PDU_PR_initiatingMessage && decoded.choice.initiatingMessage->procedureCode==NGAP_ProcedureCode_id_UEContextRelease);
        ogs_ngap_free(&decoded);
        if(mode==11){amf_n26_target_coordinator_ran_released(ran,false);CHECK(!cancel_posts);goto retained;}
        if(mode==12) {
            ran_ue_t wrong=*ran;wrong.id++;
            amf_n26_target_coordinator_ran_released(&wrong,true);
            CHECK(!cancel_posts && amf_n26_target_coordinator_phase(ue)==AMF_N26_COORD_RAN_RELEASE_PENDING);
        }
        amf_n26_target_coordinator_ran_released(ran,true);
        CHECK(cancel_posts==2 && !replies && !acks && !commit_posts &&
            amf_n26_target_coordinator_phase(ue)==AMF_N26_COORD_CANCEL_PENDING);
        amf_n26_target_coordinator_ran_released(ran,true);
        amf_n26_target_coordinator_ran_failure(ue);
        CHECK(cancel_posts==2 && amf_n26_target_coordinator_phase(ue)==AMF_N26_COORD_CANCEL_PENDING);
        CHECK(!deliver_smf(master,1,3));CHECK(!replies && amf_ue_find_by_id(uid)==ue);
        if(mode==14){CHECK(!deliver_smf(master,0,4));goto retained;}
        CHECK(!deliver_smf(master,0,3));
        CHECK(replies==1 && last_cause==OGS_GTP2_CAUSE_NO_RESOURCES_AVAILABLE && !source_notifications &&
            !amf_ue_find_by_id(uid) && !ran_ue_find_by_id(rid) && amf_sess_available()==before);
        amf_n26_target_coordinator_final();amf_n26_target_coordinator_init();return 0;
    }
    if(mode>=7) {
        packet=amf_target_failure_packet(ran->amf_ue_ngap_id,true);CHECK(packet && ogs_ngap_decode(&decoded,packet)==OGS_OK);
        ogs_pkbuf_free(packet);ngap_handle_handover_failure(gnb,&decoded);
        CHECK(cancel_posts==2 && !acks && !commit_posts && !replies &&
            amf_n26_target_coordinator_phase(ue)==AMF_N26_COORD_CANCEL_PENDING);
        /* A duplicate failure neither redispatches nor creates false success. */
        ngap_handle_handover_failure(gnb,&decoded);ogs_ngap_free(&decoded);CHECK(cancel_posts==2);
        CHECK(!deliver_smf(master,1,3));CHECK(!replies && amf_ue_find_by_id(uid)==ue);
        CHECK(ogs_list_count(&ue->sess_list)==2 && ran_ue_find_by_id(rid)==ran);
        if(mode==8){CHECK(!timeout_smf(master,0));goto retained;}
        if(mode==9){CHECK(!deliver_smf(master,0,4));goto retained;}
        CHECK(!deliver_smf(master,0,3));
        CHECK(replies==1 && last_cause==OGS_GTP2_CAUSE_NO_RESOURCES_AVAILABLE && !source_notifications &&
            !amf_ue_find_by_id(uid) && !ran_ue_find_by_id(rid) && amf_sess_available()==before);
        amf_n26_target_coordinator_final();amf_n26_target_coordinator_init();return 0;
    }
    packet=ack_packet(ran,mode==2 ? 1 : mode==6 ? 3 : 0);CHECK(packet && ogs_ngap_decode(&decoded,packet)==OGS_OK);ogs_pkbuf_free(packet);
    ngap_handle_handover_request_ack(gnb,&decoded);ogs_ngap_free(&decoded);
    if(mode==2 || mode==6){CHECK(!acks && !replies);goto retained;}
    CHECK(acks==2 && !replies && !commit_posts);
    CHECK(!deliver_smf(master,1,1));CHECK(!replies);
    if(mode==3){CHECK(!timeout_smf(master,0));goto retained;}
    CHECK(!deliver_smf(master,0,1));CHECK(replies==1 && !commit_posts && amf_n26_target_coordinator_phase(ue)==AMF_N26_COORD_PREPARED);
    packet=notify_packet(ran,gnb);CHECK(packet && ogs_ngap_decode(&decoded,packet)==OGS_OK);ogs_pkbuf_free(packet);
    ngap_handle_handover_notification(gnb,&decoded);ogs_ngap_free(&decoded);
    CHECK(commit_posts==2 && !source_notifications && amf_n26_target_coordinator_phase(ue)==AMF_N26_COORD_COMMIT_PENDING);
    CHECK(!deliver_smf(master,0,2));CHECK(!source_notifications);
    if(mode==4){CHECK(!timeout_smf(master,1));goto retained;}
    CHECK(!deliver_smf(master,1,2));CHECK(source_notifications==1 && amf_n26_target_coordinator_phase(ue)==AMF_N26_COORD_WAIT_SOURCE);
    CHECK(!ran->handover_context_setup_confirmed && !ran->initial_context_setup_response_received);
    if(mode==5){CHECK(completion_timeout);completion_timeout(&completion,completion.data);goto retained;}
    {
        ogs_gtp2_forward_relocation_complete_acknowledge_t ack={0};ogs_gtp2_cause_t cause={0};
        cause.value=OGS_GTP2_CAUSE_REQUEST_ACCEPTED;ack.cause.presence=1;ack.cause.data=&cause;ack.cause.len=sizeof(cause);
        amf_n26_target_coordinator_complete_response(&completion,&ack);
    }
    CHECK(amf_n26_target_coordinator_phase(ue)==AMF_N26_COORD_ACTIVE && ogs_list_count(&ue->sess_list)==2);
    CHECK(ran->handover_context_setup_confirmed && !ran->initial_context_setup_response_received && CONTEXT_SETUP_ESTABLISHED(ue));
    ogs_list_for_each(&ue->sess_list,sess)CHECK(sess->access_owner==rid);
    goto teardown;
retained:
    CHECK(amf_n26_target_coordinator_phase(ue)==AMF_N26_COORD_UNKNOWN);
    CHECK(mode==5 ? source_notifications==1 : !source_notifications);
    CHECK(!target_pending[0] && !target_pending[1]);
    amf_ue_remove(ue);CHECK(amf_ue_find_by_id(uid)==ue && ran_ue_find_by_id(rid)==ran);
teardown:
    /* Explicit component shutdown, NOT a claim of backend cancellation or
     * successful normal target release. Remote transports are models. */
    amf_n26_target_coordinator_final();amf_ue_remove(ue);ran_ue_remove(ran);
    CHECK(!amf_ue_find_by_id(uid) && amf_sess_available()==before);
    amf_n26_target_coordinator_init();return 0;
}
static int exercise_coordinator(ogs_fsm_t *master,amf_gnb_t *gnb)
{
    ogs_sockaddr_t *addr=NULL;ogs_sbi_server_t *server;unsigned i;
    CHECK(ogs_getaddrinfo(&addr,AF_INET,"127.0.0.5",7777,0)==OGS_OK);
    server=ogs_sbi_server_add(NULL,OpenAPI_uri_scheme_http,addr,NULL);ogs_freeaddrinfo(addr);CHECK(server);
    memset(&n26_address,0,sizeof(n26_address));n26_address.sin.sin_family=AF_INET;
    n26_address.sin.sin_addr.s_addr=htobe32(0x7f000016);n26_address.sin.sin_port=htobe16(2123);
    for(i=0;i<15;i++)CHECK(!coordinator_case(master,gnb,i));
    ogs_sbi_server_remove(server);return 0;
}
