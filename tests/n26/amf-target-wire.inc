/* Real MME/AMF/SMF/N7/N4. Only the source eNB, target gNB and opaque RRC are
 * normal protocol fixtures. No direct target Nsmf prepare/ACK/commit POSTs. */
#include "amf-target-failure.inc"
static ogs_pkbuf_t *amf_wire_ack(uint64_t id,uint8_t psi,const uint8_t qfi[2],ogs_socknode_t *gtpu)
{
    NGAP_HandoverRequestAcknowledgeTransfer_t transfer={0};NGAP_GTPTunnel_t *tunnel;ogs_ip_t ip={0};
    NGAP_NGAP_PDU_t pdu={0};NGAP_SuccessfulOutcome_t *out;NGAP_HandoverRequestAcknowledge_t *ack;
    NGAP_HandoverRequestAcknowledgeIEs_t *ie;NGAP_PDUSessionResourceAdmittedItem_t *item;ogs_pkbuf_t *encoded;unsigned i;
    ogs_assert(ogs_sockaddr_to_ip(gtpu->addr,NULL,&ip)==OGS_OK && ip.ipv4 && !ip.ipv6);
    fprintf(stderr,"AMF_TARGET_WIRE: target DL endpoint[%u.%u.%u.%u] TEID[0x900]\n",
        ((uint8_t *)&ip.addr)[0],((uint8_t *)&ip.addr)[1],((uint8_t *)&ip.addr)[2],((uint8_t *)&ip.addr)[3]);
    transfer.dL_NGU_UP_TNLInformation=CALLOC(1,sizeof(*transfer.dL_NGU_UP_TNLInformation));
    transfer.dL_NGU_UP_TNLInformation->present=NGAP_UPTransportLayerInformation_PR_gTPTunnel;
    transfer.dL_NGU_UP_TNLInformation->choice.gTPTunnel=tunnel=CALLOC(1,sizeof(*tunnel));
    ogs_asn_ip_to_BIT_STRING(&ip,&tunnel->transportLayerAddress);ogs_asn_uint32_to_OCTET_STRING(0x900,&tunnel->gTP_TEID);
    transfer.qosFlowSetupResponseList=CALLOC(1,sizeof(*transfer.qosFlowSetupResponseList));
    for(i=0;i<2;i++) {
        NGAP_QosFlowItemWithDataForwarding_t *flow=CALLOC(1,sizeof(*flow));flow->qosFlowIdentifier=qfi[i];
        ASN_SEQUENCE_ADD(&transfer.qosFlowSetupResponseList->list,flow);
    }
    encoded=ogs_asn_encode(&asn_DEF_NGAP_HandoverRequestAcknowledgeTransfer,&transfer);ogs_assert(encoded);
    pdu.present=NGAP_NGAP_PDU_PR_successfulOutcome;pdu.choice.successfulOutcome=out=CALLOC(1,sizeof(*out));
    out->procedureCode=NGAP_ProcedureCode_id_HandoverResourceAllocation;out->criticality=NGAP_Criticality_reject;
    out->value.present=NGAP_SuccessfulOutcome__value_PR_HandoverRequestAcknowledge;
    out->value.choice.HandoverRequestAcknowledge=ack=CALLOC(1,sizeof(*ack));
    ack->protocolIEs=ogs_asn_calloc_protocol_ies(&asn_DEF_NGAP_HandoverRequestAcknowledge);
    ie=CALLOC(1,sizeof(*ie));ie->id=NGAP_ProtocolIE_ID_id_AMF_UE_NGAP_ID;ie->criticality=NGAP_Criticality_ignore;
    ie->value.present=NGAP_HandoverRequestAcknowledgeIEs__value_PR_AMF_UE_NGAP_ID;
    ie->value.choice.AMF_UE_NGAP_ID=CALLOC(1,sizeof(*ie->value.choice.AMF_UE_NGAP_ID));
    asn_uint642INTEGER(ie->value.choice.AMF_UE_NGAP_ID,id);ASN_SEQUENCE_ADD(ack->protocolIEs,ie);
    ie=CALLOC(1,sizeof(*ie));ie->id=NGAP_ProtocolIE_ID_id_RAN_UE_NGAP_ID;ie->criticality=NGAP_Criticality_ignore;
    ie->value.present=NGAP_HandoverRequestAcknowledgeIEs__value_PR_RAN_UE_NGAP_ID;
    ie->value.choice.RAN_UE_NGAP_ID=CALLOC(1,sizeof(*ie->value.choice.RAN_UE_NGAP_ID));*ie->value.choice.RAN_UE_NGAP_ID=77;
    ASN_SEQUENCE_ADD(ack->protocolIEs,ie);
    ie=CALLOC(1,sizeof(*ie));ie->id=NGAP_ProtocolIE_ID_id_PDUSessionResourceAdmittedList;ie->criticality=NGAP_Criticality_ignore;
    ie->value.present=NGAP_HandoverRequestAcknowledgeIEs__value_PR_PDUSessionResourceAdmittedList;
    ie->value.choice.PDUSessionResourceAdmittedList=CALLOC(1,sizeof(*ie->value.choice.PDUSessionResourceAdmittedList));
    item=CALLOC(1,sizeof(*item));item->pDUSessionID=psi;
    ogs_asn_buffer_to_OCTET_STRING(encoded->data,encoded->len,&item->handoverRequestAcknowledgeTransfer);ogs_pkbuf_free(encoded);
    ASN_SEQUENCE_ADD(&ie->value.choice.PDUSessionResourceAdmittedList->list,item);ASN_SEQUENCE_ADD(ack->protocolIEs,ie);
    ie=CALLOC(1,sizeof(*ie));ie->id=NGAP_ProtocolIE_ID_id_TargetToSource_TransparentContainer;ie->criticality=NGAP_Criticality_reject;
    ie->value.present=NGAP_HandoverRequestAcknowledgeIEs__value_PR_TargetToSource_TransparentContainer;
    ie->value.choice.TargetToSource_TransparentContainer=CALLOC(1,sizeof(*ie->value.choice.TargetToSource_TransparentContainer));
    {char opaque[]="target-rrc-fixture";
        ogs_asn_buffer_to_OCTET_STRING(opaque,sizeof(opaque)-1,ie->value.choice.TargetToSource_TransparentContainer);}
    ASN_SEQUENCE_ADD(ack->protocolIEs,ie);return ogs_ngap_encode(&pdu);
}
static ogs_pkbuf_t *amf_wire_notify(uint64_t id,test_ue_t *ue)
{
    NGAP_NGAP_PDU_t pdu={0};NGAP_InitiatingMessage_t *out;NGAP_HandoverNotify_t *notify;NGAP_HandoverNotifyIEs_t *ie;
    NGAP_UserLocationInformationNR_t *nr;ogs_nr_cgi_t cgi={0};
    pdu.present=NGAP_NGAP_PDU_PR_initiatingMessage;pdu.choice.initiatingMessage=out=CALLOC(1,sizeof(*out));
    out->procedureCode=NGAP_ProcedureCode_id_HandoverNotification;out->criticality=NGAP_Criticality_ignore;
    out->value.present=NGAP_InitiatingMessage__value_PR_HandoverNotify;out->value.choice.HandoverNotify=notify=CALLOC(1,sizeof(*notify));
    notify->protocolIEs=ogs_asn_calloc_protocol_ies(&asn_DEF_NGAP_HandoverNotify);
    ie=CALLOC(1,sizeof(*ie));ie->id=NGAP_ProtocolIE_ID_id_AMF_UE_NGAP_ID;ie->criticality=NGAP_Criticality_reject;
    ie->value.present=NGAP_HandoverNotifyIEs__value_PR_AMF_UE_NGAP_ID;ie->value.choice.AMF_UE_NGAP_ID=CALLOC(1,sizeof(*ie->value.choice.AMF_UE_NGAP_ID));
    asn_uint642INTEGER(ie->value.choice.AMF_UE_NGAP_ID,id);ASN_SEQUENCE_ADD(notify->protocolIEs,ie);
    ie=CALLOC(1,sizeof(*ie));ie->id=NGAP_ProtocolIE_ID_id_RAN_UE_NGAP_ID;ie->criticality=NGAP_Criticality_reject;
    ie->value.present=NGAP_HandoverNotifyIEs__value_PR_RAN_UE_NGAP_ID;ie->value.choice.RAN_UE_NGAP_ID=CALLOC(1,sizeof(*ie->value.choice.RAN_UE_NGAP_ID));
    *ie->value.choice.RAN_UE_NGAP_ID=77;ASN_SEQUENCE_ADD(notify->protocolIEs,ie);
    ie=CALLOC(1,sizeof(*ie));ie->id=NGAP_ProtocolIE_ID_id_UserLocationInformation;ie->criticality=NGAP_Criticality_ignore;
    ie->value.present=NGAP_HandoverNotifyIEs__value_PR_UserLocationInformation;
    ie->value.choice.UserLocationInformation=CALLOC(1,sizeof(*ie->value.choice.UserLocationInformation));
    ie->value.choice.UserLocationInformation->present=NGAP_UserLocationInformation_PR_userLocationInformationNR;
    ie->value.choice.UserLocationInformation->choice.userLocationInformationNR=nr=CALLOC(1,sizeof(*nr));
    nr->tAI=CALLOC(1,sizeof(*nr->tAI));nr->nR_CGI=CALLOC(1,sizeof(*nr->nR_CGI));
    cgi.plmn_id=ue->nr_tai.plmn_id;cgi.cell_id=((test_original_sip ? UINT64_C(0x6800) : UINT64_C(0x4000))<<14)|1;
    ogs_ngap_nr_cgi_to_ASN(&cgi,nr->nR_CGI);ogs_ngap_5gs_tai_to_ASN(&ue->nr_tai,nr->tAI);
    ASN_SEQUENCE_ADD(notify->protocolIEs,ie);return ogs_ngap_encode(&pdu);
}
static ogs_pkbuf_t *amf_wire_ack_with_data(uint64_t id,uint8_t psi,const uint8_t qfi[2],ogs_socknode_t *gtpu,test_sess_t *data)
{
    ogs_pkbuf_t *packet=amf_wire_ack(id,psi,qfi,gtpu),*encoded;ogs_ngap_message_t message={0};unsigned i;
    NGAP_HandoverRequestAcknowledge_t *ack;NGAP_PDUSessionResourceAdmittedList_t *list=NULL;
    NGAP_HandoverRequestAcknowledgeTransfer_t transfer={0};NGAP_GTPTunnel_t *tunnel;ogs_ip_t ip={0};
    NGAP_PDUSessionResourceAdmittedItem_t *item;NGAP_QosFlowItemWithDataForwarding_t *flow;
    if(!data)return packet;
    ogs_assert(data->psi==6 && ogs_ngap_decode(&message,packet)==OGS_OK);ogs_pkbuf_free(packet);
    ack=message.choice.successfulOutcome->value.choice.HandoverRequestAcknowledge;
    for(i=0;i<OGS_ASN_LIST_COUNT(ack->protocolIEs);i++) {
        NGAP_HandoverRequestAcknowledgeIEs_t *ie=OGS_ASN_LIST_GET(ack->protocolIEs,i);
        if(ie->id==NGAP_ProtocolIE_ID_id_PDUSessionResourceAdmittedList)list=ie->value.choice.PDUSessionResourceAdmittedList;
    }
    ogs_assert(list && ogs_sockaddr_to_ip(gtpu->addr,NULL,&ip)==OGS_OK && ip.ipv4 && !ip.ipv6);
    transfer.dL_NGU_UP_TNLInformation=CALLOC(1,sizeof(*transfer.dL_NGU_UP_TNLInformation));
    transfer.dL_NGU_UP_TNLInformation->present=NGAP_UPTransportLayerInformation_PR_gTPTunnel;
    transfer.dL_NGU_UP_TNLInformation->choice.gTPTunnel=tunnel=CALLOC(1,sizeof(*tunnel));
    ogs_asn_ip_to_BIT_STRING(&ip,&tunnel->transportLayerAddress);ogs_asn_uint32_to_OCTET_STRING(data->gnb_n3_teid,&tunnel->gTP_TEID);
    transfer.qosFlowSetupResponseList=CALLOC(1,sizeof(*transfer.qosFlowSetupResponseList));
    flow=CALLOC(1,sizeof(*flow));flow->qosFlowIdentifier=1;ASN_SEQUENCE_ADD(&transfer.qosFlowSetupResponseList->list,flow);
    encoded=ogs_asn_encode(&asn_DEF_NGAP_HandoverRequestAcknowledgeTransfer,&transfer);ogs_assert(encoded);
    item=CALLOC(1,sizeof(*item));item->pDUSessionID=data->psi;
    ogs_asn_buffer_to_OCTET_STRING(encoded->data,encoded->len,&item->handoverRequestAcknowledgeTransfer);ogs_pkbuf_free(encoded);
    ASN_SEQUENCE_ADD(&list->list,item);return ogs_ngap_encode(&message);
}

static ogs_pkbuf_t *amf_wire_partial_ack(uint64_t id,uint8_t psi,const uint8_t qfi[2],ogs_socknode_t *gtpu)
{
    ogs_pkbuf_t *packet=amf_wire_ack(id,psi,qfi,gtpu),*encoded;ogs_ngap_message_t message={0};
    NGAP_HandoverRequestAcknowledge_t *ack;NGAP_HandoverRequestAcknowledgeIEs_t *ie;
    NGAP_PDUSessionResourceFailedToSetupItemHOAck_t *item;
    NGAP_HandoverResourceAllocationUnsuccessfulTransfer_t failed={0};
    ogs_assert(psi==5 && ogs_ngap_decode(&message,packet)==OGS_OK);ogs_pkbuf_free(packet);
    ack=message.choice.successfulOutcome->value.choice.HandoverRequestAcknowledge;
    failed.cause=CALLOC(1,sizeof(*failed.cause));failed.cause->present=NGAP_Cause_PR_radioNetwork;
    failed.cause->choice.radioNetwork=NGAP_CauseRadioNetwork_no_radio_resources_available_in_target_cell;
    encoded=ogs_asn_encode(&asn_DEF_NGAP_HandoverResourceAllocationUnsuccessfulTransfer,&failed);ogs_assert(encoded);
    ie=CALLOC(1,sizeof(*ie));ie->id=NGAP_ProtocolIE_ID_id_PDUSessionResourceFailedToSetupListHOAck;ie->criticality=NGAP_Criticality_ignore;
    ie->value.present=NGAP_HandoverRequestAcknowledgeIEs__value_PR_PDUSessionResourceFailedToSetupListHOAck;
    ie->value.choice.PDUSessionResourceFailedToSetupListHOAck=CALLOC(1,sizeof(*ie->value.choice.PDUSessionResourceFailedToSetupListHOAck));
    item=CALLOC(1,sizeof(*item));item->pDUSessionID=6;
    ogs_asn_buffer_to_OCTET_STRING(encoded->data,encoded->len,&item->handoverResourceAllocationUnsuccessfulTransfer);ogs_pkbuf_free(encoded);
    ASN_SEQUENCE_ADD(&ie->value.choice.PDUSessionResourceFailedToSetupListHOAck->list,item);
    ASN_SEQUENCE_ADD(ack->protocolIEs,ie);
    /* Keep the opaque RRC container last so independent dissectors can read
     * the complete outer failed-PDN IE before attempting opaque RRC decoding. */
    {
        void **array=((asn_anonymous_sequence_ *)ack->protocolIEs)->array;void *container=array[3];
        array[3]=array[4];array[4]=container;
    }
    return ogs_ngap_encode(&message);
}

static void native_amf_target_wire_probe(abts_case *tc,test_ue_t *ue,ogs_socknode_t *s1,ogs_socknode_t *gtpu,test_bearer_t *voice)
{
    ogs_socknode_t *target=testngap_client(1,AF_INET);ogs_pkbuf_t *packet,*n2=NULL;ogs_ngap_message_t ng={0};ogs_s1ap_message_t source={0};
    uint64_t amf_id=0;uint8_t psi=0,qfi[2]={0};ogs_ip_t up={0};uint32_t teid=0;int i;
    uint8_t nas_container[8]={0},temporary_key[32]={0};
    bool nasc=false,nsci=false,context=false,kind=false,dual=getenv("N26_TEST_CONNECTED_DUAL")!=NULL;
    struct pollfd fd;test_sess_t nr,data_nr;test_bearer_t def,flow,data_flow;
    ogs_assert(target);
    if(dual) {
        test_sess_t *source_data=ogs_list_last(&ue->sess_list);ogs_assert(source_data!=voice->sess && !strcmp(source_data->apn,"ctnet"));
        data_nr=*source_data;data_nr.psi=6;data_nr.gnb_n3_teid=0xa00;
        data_flow=*(test_bearer_t *)ogs_list_first(&source_data->bearer_list);data_flow.sess=&data_nr;data_flow.qfi=1;
    }
    packet=testngap_build_ng_setup_request(test_original_sip ? 0x6800 : 0x4000,22);ogs_assert(testgnb_ngap_send(target,packet)==OGS_OK);
    packet=testgnb_ngap_read(target);ogs_assert(packet && ogs_ngap_decode(&ng,packet)==OGS_OK && ng.present==NGAP_NGAP_PDU_PR_successfulOutcome &&
        ng.choice.successfulOutcome->procedureCode==NGAP_ProcedureCode_id_NGSetup);
    ogs_ngap_free(&ng);ogs_pkbuf_free(packet);
    packet=connected_required(ue,false);ogs_assert(testenb_s1ap_send(s1,packet)==OGS_OK);
    fd.fd=target->sock->fd;fd.events=POLLIN;fd.revents=0;
    if(test_original_sip) {
        struct pollfd ready[2]={{target->sock->fd,POLLIN,0},{s1->sock->fd,POLLIN,0}};
        ogs_assert(poll(ready,2,12000)>0);
        if(ready[1].revents&POLLIN) {
            packet=testenb_s1ap_read(s1);ogs_assert(packet && ogs_s1ap_decode(&source,packet)==OGS_OK &&
                source.present==S1AP_S1AP_PDU_PR_unsuccessfulOutcome && source.choice.unsuccessfulOutcome->procedureCode==S1AP_ProcedureCode_id_HandoverPreparation);
            ogs_s1ap_free(&source);ogs_pkbuf_free(packet);sip_source_preparation_rejected=true;
            sip_eps_publish(ue,voice->sess,"EPS_HO_REJECTED",true);testgnb_ngap_close(target);return;
        }
        ogs_assert(ready[0].revents&POLLIN);
    } else ogs_assert(poll(&fd,1,12000)==1);
    packet=testgnb_ngap_read(target);ogs_assert(packet && ogs_ngap_decode(&ng,packet)==OGS_OK);
    ogs_assert(ng.present==NGAP_NGAP_PDU_PR_initiatingMessage && ng.choice.initiatingMessage->procedureCode==NGAP_ProcedureCode_id_HandoverResourceAllocation);
    {
        NGAP_HandoverRequest_t *request=ng.choice.initiatingMessage->value.choice.HandoverRequest;
        for(i=0;i<OGS_ASN_LIST_COUNT(request->protocolIEs);i++) {
            NGAP_HandoverRequestIEs_t *ie=OGS_ASN_LIST_GET(request->protocolIEs,i);
            if(ie->id==NGAP_ProtocolIE_ID_id_AMF_UE_NGAP_ID)ogs_assert(asn_INTEGER2uint64(ie->value.choice.AMF_UE_NGAP_ID,&amf_id)==0);
            if(ie->id==NGAP_ProtocolIE_ID_id_HandoverType)kind=*ie->value.choice.HandoverType==NGAP_HandoverType_eps_to_5gs;
            if(ie->id==NGAP_ProtocolIE_ID_id_NASC) {
                nasc=ie->value.choice.NAS_PDU && ie->value.choice.NAS_PDU->size==8;
                if(nasc)memcpy(nas_container,ie->value.choice.NAS_PDU->buf,8);
            }
            if(ie->id==NGAP_ProtocolIE_ID_id_NewSecurityContextInd)nsci=ie->value.choice.NewSecurityContextInd && *ie->value.choice.NewSecurityContextInd==NGAP_NewSecurityContextInd_true;
            if(ie->id==NGAP_ProtocolIE_ID_id_SecurityContext) {
                context=ie->value.choice.SecurityContext && ie->value.choice.SecurityContext->nextHopChainingCount==0 && ie->value.choice.SecurityContext->nextHopNH.size==32;
                if(context)memcpy(temporary_key,ie->value.choice.SecurityContext->nextHopNH.buf,32);
            }
            if(ie->id==NGAP_ProtocolIE_ID_id_PDUSessionResourceSetupListHOReq) {
                NGAP_PDUSessionResourceSetupItemHOReq_t *item;
                unsigned index,count=OGS_ASN_LIST_COUNT(ie->value.choice.PDUSessionResourceSetupListHOReq);
                ogs_assert(count==(getenv("N26_TEST_CONNECTED_DUAL") ? 2u : 1u));
                item=NULL;
                for(index=0;index<count;index++) {
                    NGAP_PDUSessionResourceSetupItemHOReq_t *member=OGS_ASN_LIST_GET(ie->value.choice.PDUSessionResourceSetupListHOReq,index);
                    if(member->pDUSessionID==5){ogs_assert(!item);item=member;}
                    else {
                        NGAP_PDUSessionResourceSetupRequestTransfer_t transfer={0};ogs_pkbuf_t *data;unsigned k;bool qos=false,endpoint=false;
                        ogs_assert(getenv("N26_TEST_CONNECTED_DUAL") && member->pDUSessionID==6);
                        data=ogs_pkbuf_alloc(NULL,member->handoverRequestTransfer.size);ogs_pkbuf_put_data(data,member->handoverRequestTransfer.buf,member->handoverRequestTransfer.size);
                        ogs_assert(ogs_asn_decode(&asn_DEF_NGAP_PDUSessionResourceSetupRequestTransfer,&transfer,sizeof(transfer),data)==OGS_OK);ogs_pkbuf_free(data);
                        for(k=0;k<OGS_ASN_LIST_COUNT(transfer.protocolIEs);k++) {
                            NGAP_PDUSessionResourceSetupRequestTransferIEs_t *part=OGS_ASN_LIST_GET(transfer.protocolIEs,k);
                            if(part->id==NGAP_ProtocolIE_ID_id_QosFlowSetupRequestList) {
                                NGAP_QosFlowSetupRequestList_t *list=part->value.choice.QosFlowSetupRequestList;NGAP_QosFlowSetupRequestItem_t *flow;
                                ogs_assert(OGS_ASN_LIST_COUNT(list)==1);flow=OGS_ASN_LIST_GET(list,0);
                                ogs_assert(flow->qosFlowIdentifier==1 && flow->e_RAB_ID && *flow->e_RAB_ID==6 &&
                                    flow->qosFlowLevelQosParameters->qosCharacteristics->choice.nonDynamic5QI->fiveQI==9);qos=true;
                            }
                            if(part->id==NGAP_ProtocolIE_ID_id_UL_NGU_UP_TNLInformation) {
                                NGAP_UPTransportLayerInformation_t *info=part->value.choice.UPTransportLayerInformation;
                                ogs_assert(info && info->present==NGAP_UPTransportLayerInformation_PR_gTPTunnel &&
                                    ogs_asn_BIT_STRING_to_ip(&info->choice.gTPTunnel->transportLayerAddress,&data_nr.upf_n3_ip)==OGS_OK);
                                ogs_asn_OCTET_STRING_to_uint32(&info->choice.gTPTunnel->gTP_TEID,&data_nr.upf_n3_teid);
                                ogs_assert(data_nr.upf_n3_ip.ipv4 && !data_nr.upf_n3_ip.ipv6 && data_nr.upf_n3_teid);endpoint=true;
                            }
                        }
                        ogs_assert(qos && endpoint);ogs_asn_free(&asn_DEF_NGAP_PDUSessionResourceSetupRequestTransfer,&transfer);
                        fprintf(stderr,"CONNECTED_DUAL: actual target ctnet PSI6/QFI1/EBI6/5QI9 N2 preparation received\n");
                    }
                }
                ogs_assert(item);psi=item->pDUSessionID;
                n2=ogs_pkbuf_alloc(NULL,item->handoverRequestTransfer.size);ogs_assert(n2);
                ogs_pkbuf_put_data(n2,item->handoverRequestTransfer.buf,item->handoverRequestTransfer.size);
            }
        }
    }
    ogs_ngap_free(&ng);ogs_pkbuf_free(packet);ogs_assert(amf_id && psi==5 && n2 && nasc && nsci && context && kind);
    native_check_n2_transfer(n2,qfi,&up,&teid,voice);
    fprintf(stderr,"AMF_TARGET_WIRE: real AMF Handover Request with complete default+GBR N2 and normal NAS parameters received\n");
    eps_media_probe(tc,gtpu,voice,40000);

    if(getenv("N26_TEST_TARGET_PARTIAL")) {
        test_ue_t admitted=*ue;test_sess_t *data_sess=ogs_list_last(&ue->sess_list);
        test_bearer_t *data_def=ogs_list_first(&data_sess->bearer_list);
        ogs_assert(dual && data_sess!=voice->sess);admitted.amf_ue_ngap_id=amf_id;admitted.ran_ue_ngap_id=77;
        packet=amf_wire_partial_ack(amf_id,psi,qfi,gtpu);ogs_assert(testgnb_ngap_send(target,packet)==OGS_OK);
        fprintf(stderr,"CONNECTED_PARTIAL: actual target admits IMS default/GBR, explicitly rejects ctnet PSI6\n");
        fd.fd=target->sock->fd;fd.revents=0;ogs_assert(poll(&fd,1,12000)==1);packet=testgnb_ngap_read(target);
        ogs_assert(packet && ogs_ngap_decode(&ng,packet)==OGS_OK && ng.present==NGAP_NGAP_PDU_PR_initiatingMessage &&
            ng.choice.initiatingMessage->procedureCode==NGAP_ProcedureCode_id_UEContextRelease);
        ogs_ngap_free(&ng);ogs_pkbuf_free(packet);
        ogs_assert(testgnb_ngap_send(target,testngap_build_ue_context_release_complete(&admitted))==OGS_OK);
        fprintf(stderr,"CONNECTED_PARTIAL: admitted target RAN resources explicitly released and acknowledged\n");
        fd.fd=s1->sock->fd;fd.revents=0;ogs_assert(poll(&fd,1,12000)==1);packet=testenb_s1ap_read(s1);
        ogs_assert(packet && ogs_s1ap_decode(&source,packet)==OGS_OK && source.present==S1AP_S1AP_PDU_PR_unsuccessfulOutcome &&
            source.choice.unsuccessfulOutcome->procedureCode==S1AP_ProcedureCode_id_HandoverPreparation);
        ogs_s1ap_free(&source);ogs_pkbuf_free(packet);
        if(getenv("N26_TEST_PARTIAL_LATE_ACK")) {
            packet=amf_wire_partial_ack(amf_id,psi,qfi,gtpu);ogs_assert(testgnb_ngap_send(target,packet)==OGS_OK);ogs_msleep(200);
            fprintf(stderr,"CONNECTED_PARTIAL: old target admission replayed only after confirmed aggregate source failure\n");
        }
        eps_media_probe(tc,gtpu,ogs_list_first(&voice->sess->bearer_list),41000);
        eps_media_probe(tc,gtpu,voice,40000);eps_media_probe(tc,gtpu,data_def,41002);
        fprintf(stderr,"CONNECTED_PARTIAL: both original EPS PDNs and IMS GBR retained after partial-admission rollback\n");
        testgnb_ngap_close(target);return;
    }

    if(getenv("N26_TEST_AMF_TARGET_RAN_REJECT")) {
        packet=amf_target_failure_packet(amf_id,true);ogs_assert(testgnb_ngap_send(target,packet)==OGS_OK);
        fd.fd=s1->sock->fd;fd.revents=0;ogs_assert(poll(&fd,1,12000)==1);
        packet=testenb_s1ap_read(s1);ogs_assert(packet && ogs_s1ap_decode(&source,packet)==OGS_OK &&
            source.present==S1AP_S1AP_PDU_PR_unsuccessfulOutcome &&
            source.choice.unsuccessfulOutcome->procedureCode==S1AP_ProcedureCode_id_HandoverPreparation);
        ogs_s1ap_free(&source);ogs_pkbuf_free(packet);
        fprintf(stderr,"AMF_TARGET_CANCEL: target RAN explicitly rejected; real source preparation failure received\n");
        eps_media_probe(tc,gtpu,ogs_list_first(&voice->sess->bearer_list),41000);
        eps_media_probe(tc,gtpu,voice,40000);
        fprintf(stderr,"AMF_TARGET_CANCEL: original EPS default and GBR media after automatic target cancellation verified\n");
        if(getenv("N26_TEST_CONNECTED_DUAL")) {
            test_sess_t *data_sess=ogs_list_last(&ue->sess_list);test_bearer_t *data_def=ogs_list_first(&data_sess->bearer_list);
            ogs_assert(data_sess!=voice->sess && !strcmp(data_sess->apn,"ctnet") && data_def->ebi==6);
            eps_media_probe(tc,gtpu,data_def,41002);
            fprintf(stderr,"CONNECTED_DUAL: both original EPS PDNs and IMS GBR retained after real target rejection\n");
        }
        testgnb_ngap_close(target);return;
    }
    if(test_original_sip) {
        nr=*voice->sess;nr.upf_n3_ip=up;nr.upf_n3_teid=teid;nr.gnb_n3_teid=0x900;
        def=*(test_bearer_t *)ogs_list_first(&voice->sess->bearer_list);def.sess=&nr;def.qfi=qfi[0];
        flow=*voice;flow.sess=&nr;flow.qfi=qfi[1];sip_nr_publish(ue,&nr,&def,&flow,"NR_TARGET_PREPARED",false);
    }
    packet=amf_wire_ack_with_data(amf_id,psi,qfi,gtpu,dual ? &data_nr : NULL);ogs_assert(testgnb_ngap_send(target,packet)==OGS_OK);
    fd.fd=s1->sock->fd;fd.revents=0;ogs_assert(poll(&fd,1,10000)==1);
    packet=testenb_s1ap_read(s1);ogs_assert(packet && ogs_s1ap_decode(&source,packet)==OGS_OK && source.present==S1AP_S1AP_PDU_PR_successfulOutcome &&
        source.choice.successfulOutcome->procedureCode==S1AP_ProcedureCode_id_HandoverPreparation);
    ogs_s1ap_free(&source);ogs_pkbuf_free(packet);
    fprintf(stderr,"AMF_TARGET_WIRE: real MME Handover Command after target AMF/SMF ACK aggregation received\n");
    eps_media_probe(tc,gtpu,voice,40000);
    if(test_original_sip)sip_nr_publish(ue,&nr,&def,&flow,"NR_NOTIFY_SENT",false);
    packet=amf_wire_notify(amf_id,ue);ogs_assert(testgnb_ngap_send(target,packet)==OGS_OK);
    fd.revents=0;ogs_assert(poll(&fd,1,12000)==1);packet=testenb_s1ap_read(s1);
    ogs_assert(packet && ogs_s1ap_decode(&source,packet)==OGS_OK && source.present==S1AP_S1AP_PDU_PR_initiatingMessage &&
        source.choice.initiatingMessage->procedureCode==S1AP_ProcedureCode_id_UEContextRelease);
    ogs_s1ap_free(&source);ogs_pkbuf_free(packet);
    if(test_original_sip)sip_nr_publish(ue,&nr,&def,&flow,"NR_COMMITTED",true);
    packet=test_s1ap_build_ue_context_release_complete(ue);ogs_assert(testenb_s1ap_send(s1,packet)==OGS_OK);ogs_msleep(100);
    fprintf(stderr,"AMF_TARGET_WIRE: real source S1 release command and release complete exchanged after Notify commit\n");
    nr=*voice->sess;nr.upf_n3_ip=up;nr.upf_n3_teid=teid;nr.gnb_n3_teid=0x900;
    def=*(test_bearer_t *)ogs_list_first(&voice->sess->bearer_list);def.sess=&nr;def.qfi=qfi[0];
    flow=*voice;flow.sess=&nr;flow.qfi=qfi[1];
    eps_media_probe(tc,gtpu,&def,41000);eps_media_probe(tc,gtpu,&flow,40000);
    if(dual)eps_media_probe(tc,gtpu,&data_flow,41002);
    if(test_original_sip)fprintf(stderr,"ORIGINAL_SIP: target NR default/GBR endpoints committed; real SIP/RTP review required\n");
    else fprintf(stderr,"AMF_TARGET_WIRE: original IP target NR default and GBR media after source cleanup verified\n");
    if(getenv("N26_TEST_AMF_TARGET_NAS_RELEASE"))
        amf_nas_register_release(tc,ue,target,gtpu,amf_id,psi,nas_container,temporary_key,&nr,&def,&flow,dual ? &data_nr : NULL,dual ? &data_flow : NULL);
    fprintf(stderr,"AMF_TARGET_WIRE: protocol checkpoint complete; producer shutdown follows\n");
    testgnb_ngap_close(target);
}
