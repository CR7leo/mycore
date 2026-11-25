/* Normal RAN ACK codec fixture; opaque RRC bytes are not an executable UE handover. */
static ogs_pkbuf_t *ack_transfer(unsigned flows,uint32_t teid)
{
    NGAP_HandoverRequestAcknowledgeTransfer_t t={0};NGAP_GTPTunnel_t *gtp;ogs_ip_t ip={0};unsigned i;
    t.dL_NGU_UP_TNLInformation=CALLOC(1,sizeof(*t.dL_NGU_UP_TNLInformation));
    t.dL_NGU_UP_TNLInformation->present=NGAP_UPTransportLayerInformation_PR_gTPTunnel;
    t.dL_NGU_UP_TNLInformation->choice.gTPTunnel=gtp=CALLOC(1,sizeof(*gtp));
    ip.ipv4=1;ip.len=4;ip.addr=htobe32(0x7f000002);
    ogs_asn_ip_to_BIT_STRING(&ip,&gtp->transportLayerAddress);ogs_asn_uint32_to_OCTET_STRING(teid,&gtp->gTP_TEID);
    t.qosFlowSetupResponseList=CALLOC(1,sizeof(*t.qosFlowSetupResponseList));
    for(i=0;i<flows;i++) {
        NGAP_QosFlowItemWithDataForwarding_t *f=CALLOC(1,sizeof(*f));
        f->qosFlowIdentifier=i+1;ASN_SEQUENCE_ADD(&t.qosFlowSetupResponseList->list,f);
    }
    return ogs_asn_encode(&asn_DEF_NGAP_HandoverRequestAcknowledgeTransfer,&t);
}

static ogs_pkbuf_t *ack_packet(ran_ue_t *ran,unsigned mode)
{
    NGAP_NGAP_PDU_t pdu={0};NGAP_SuccessfulOutcome_t *out;NGAP_HandoverRequestAcknowledge_t *ack;
    NGAP_HandoverRequestAcknowledgeIEs_t *ie;NGAP_PDUSessionResourceAdmittedList_t *list;unsigned i;
    char target_container[]="target-rrc-fixture";
    pdu.present=NGAP_NGAP_PDU_PR_successfulOutcome;pdu.choice.successfulOutcome=out=CALLOC(1,sizeof(*out));
    out->procedureCode=NGAP_ProcedureCode_id_HandoverResourceAllocation;out->criticality=NGAP_Criticality_reject;
    out->value.present=NGAP_SuccessfulOutcome__value_PR_HandoverRequestAcknowledge;
    out->value.choice.HandoverRequestAcknowledge=ack=CALLOC(1,sizeof(*ack));
    ack->protocolIEs=ogs_asn_calloc_protocol_ies(&asn_DEF_NGAP_HandoverRequestAcknowledge);
    ie=CALLOC(1,sizeof(*ie));ie->id=NGAP_ProtocolIE_ID_id_AMF_UE_NGAP_ID;ie->criticality=NGAP_Criticality_ignore;
    ie->value.present=NGAP_HandoverRequestAcknowledgeIEs__value_PR_AMF_UE_NGAP_ID;
    ie->value.choice.AMF_UE_NGAP_ID=CALLOC(1,sizeof(*ie->value.choice.AMF_UE_NGAP_ID));
    asn_uint642INTEGER(ie->value.choice.AMF_UE_NGAP_ID,ran->amf_ue_ngap_id);ASN_SEQUENCE_ADD(ack->protocolIEs,ie);
    ie=CALLOC(1,sizeof(*ie));ie->id=NGAP_ProtocolIE_ID_id_RAN_UE_NGAP_ID;ie->criticality=NGAP_Criticality_ignore;
    ie->value.present=NGAP_HandoverRequestAcknowledgeIEs__value_PR_RAN_UE_NGAP_ID;
    ie->value.choice.RAN_UE_NGAP_ID=CALLOC(1,sizeof(*ie->value.choice.RAN_UE_NGAP_ID));*ie->value.choice.RAN_UE_NGAP_ID=77;
    ASN_SEQUENCE_ADD(ack->protocolIEs,ie);
    ie=CALLOC(1,sizeof(*ie));ie->id=NGAP_ProtocolIE_ID_id_PDUSessionResourceAdmittedList;ie->criticality=NGAP_Criticality_ignore;
    ie->value.present=NGAP_HandoverRequestAcknowledgeIEs__value_PR_PDUSessionResourceAdmittedList;
    ie->value.choice.PDUSessionResourceAdmittedList=list=CALLOC(1,sizeof(*list));ASN_SEQUENCE_ADD(ack->protocolIEs,ie);
    for(i=0;i<(mode==2 ? 1u : 2u);i++) {
        NGAP_PDUSessionResourceAdmittedItem_t *item=CALLOC(1,sizeof(*item));
        ogs_pkbuf_t *transfer=ack_transfer(i || mode==1 ? 1 : 2,0x900+(mode==3 ? 0 : i));ogs_assert(transfer);
        item->pDUSessionID=i ? 3 : 5;
        ogs_asn_buffer_to_OCTET_STRING(transfer->data,transfer->len,&item->handoverRequestAcknowledgeTransfer);
        ogs_pkbuf_free(transfer);ASN_SEQUENCE_ADD(&list->list,item);
    }
    ie=CALLOC(1,sizeof(*ie));ie->id=NGAP_ProtocolIE_ID_id_TargetToSource_TransparentContainer;ie->criticality=NGAP_Criticality_reject;
    ie->value.present=NGAP_HandoverRequestAcknowledgeIEs__value_PR_TargetToSource_TransparentContainer;
    ie->value.choice.TargetToSource_TransparentContainer=CALLOC(1,sizeof(*ie->value.choice.TargetToSource_TransparentContainer));
    ogs_asn_buffer_to_OCTET_STRING(target_container,sizeof(target_container)-1,ie->value.choice.TargetToSource_TransparentContainer);
    ASN_SEQUENCE_ADD(ack->protocolIEs,ie);return ogs_ngap_encode(&pdu);
}

