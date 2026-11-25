/* Real target S1 preparation validation, followed by normal RAN no-resources.
 * A reject test cannot be counted as target handover success. */
static ogs_pkbuf_t *reverse_target_reject(ogs_pkbuf_t *request,test_ue_t *ue)
{
    ogs_s1ap_message_t decoded={0};S1AP_S1AP_PDU_t pdu={0};S1AP_UnsuccessfulOutcome_t *out;
    S1AP_HandoverFailure_t *failure;S1AP_HandoverFailureIEs_t *item;uint32_t id=0,teid[2]={0};unsigned i,j,count=0;
    bool type=false,security=false,voice=false,def=false;
    ogs_assert(ogs_s1ap_decode(&decoded,request)==OGS_OK && decoded.present==S1AP_S1AP_PDU_PR_initiatingMessage &&
        decoded.choice.initiatingMessage->procedureCode==S1AP_ProcedureCode_id_HandoverResourceAllocation);
    {
        S1AP_HandoverRequest_t *ho=decoded.choice.initiatingMessage->value.choice.HandoverRequest;
        for(i=0;i<OGS_ASN_LIST_COUNT(ho->protocolIEs);i++) {
            S1AP_HandoverRequestIEs_t *ie=OGS_ASN_LIST_GET(ho->protocolIEs,i);
            if(ie->id==S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID)id=*ie->value.choice.MME_UE_S1AP_ID;
            if(ie->id==S1AP_ProtocolIE_ID_id_HandoverType)type=*ie->value.choice.HandoverType==S1AP_HandoverType_fivegs_to_eps;
            if(ie->id==S1AP_ProtocolIE_ID_id_SecurityContext)security=ie->value.choice.SecurityContext->nextHopChainingCount==2 &&
                ie->value.choice.SecurityContext->nextHopParameter.size==32;
            if(ie->id==S1AP_ProtocolIE_ID_id_E_RABToBeSetupListHOReq) {
                ogs_assert(OGS_ASN_LIST_COUNT(ie->value.choice.E_RABToBeSetupListHOReq)==2);
                for(j=0;j<2;j++) {
                    S1AP_E_RABToBeSetupItemHOReqIEs_t *entry=OGS_ASN_LIST_GET(ie->value.choice.E_RABToBeSetupListHOReq,j);
                    S1AP_E_RABToBeSetupItemHOReq_t *b=entry->value.choice.E_RABToBeSetupItemHOReq;ogs_ip_t ip={0};
                    ogs_assert(b && b->e_RABlevelQosParameters && ogs_asn_BIT_STRING_to_ip(&b->transportLayerAddress,&ip)==OGS_OK &&
                        ip.ipv4 && !ip.ipv6 && ip.addr==inet_addr("127.0.0.6"));
                    ogs_asn_OCTET_STRING_to_uint32(&b->gTP_TEID,&teid[count++]);
                    if(b->e_RABlevelQosParameters->qCI==5)def=true;
                    if(b->e_RABlevelQosParameters->qCI==1) {
                        S1AP_GBR_QosInformation_t *g=b->e_RABlevelQosParameters->gbrQosInformation;uint64_t ul,dl;
                        ogs_assert(g && b->e_RAB_ID==(ue->gsm_mod_mapped[0]>>4));
                        ogs_assert(!asn_INTEGER2uint64(&g->e_RAB_GuaranteedBitrateUL,&ul) && !asn_INTEGER2uint64(&g->e_RAB_GuaranteedBitrateDL,&dl) && ul==64000 && dl==64000);
                        ogs_assert(!asn_INTEGER2uint64(&g->e_RAB_MaximumBitrateUL,&ul) && !asn_INTEGER2uint64(&g->e_RAB_MaximumBitrateDL,&dl) && ul==80000 && dl==80000);voice=true;
                    }
                }
            }
        }
    }
    ogs_s1ap_free(&decoded);ogs_assert((id&0x80000000u) && type && security && voice && def && count==2 && teid[0] && teid[1] && teid[0]!=teid[1]);
    fprintf(stderr,"NR_TARGET_SGW: real target S1 default and GBR preparation verified; radio explicitly rejects\n");
    pdu.present=S1AP_S1AP_PDU_PR_unsuccessfulOutcome;pdu.choice.unsuccessfulOutcome=out=CALLOC(1,sizeof(*out));
    out->procedureCode=S1AP_ProcedureCode_id_HandoverResourceAllocation;out->criticality=S1AP_Criticality_reject;
    out->value.present=S1AP_UnsuccessfulOutcome__value_PR_HandoverFailure;out->value.choice.HandoverFailure=failure=CALLOC(1,sizeof(*failure));
    failure->protocolIEs=ogs_asn_calloc_protocol_ies(&asn_DEF_S1AP_HandoverFailure);
    item=CALLOC(1,sizeof(*item));item->id=S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID;item->criticality=S1AP_Criticality_ignore;
    item->value.present=S1AP_HandoverFailureIEs__value_PR_MME_UE_S1AP_ID;
    item->value.choice.MME_UE_S1AP_ID=CALLOC(1,sizeof(*item->value.choice.MME_UE_S1AP_ID));*item->value.choice.MME_UE_S1AP_ID=id;ASN_SEQUENCE_ADD(failure->protocolIEs,item);
    item=CALLOC(1,sizeof(*item));item->id=S1AP_ProtocolIE_ID_id_Cause;item->criticality=S1AP_Criticality_ignore;
    item->value.present=S1AP_HandoverFailureIEs__value_PR_Cause;item->value.choice.Cause=CALLOC(1,sizeof(*item->value.choice.Cause));
    item->value.choice.Cause->present=S1AP_Cause_PR_radioNetwork;item->value.choice.Cause->choice.radioNetwork=S1AP_CauseRadioNetwork_no_radio_resources_available_in_target_cell;
    ASN_SEQUENCE_ADD(failure->protocolIEs,item);return ogs_s1ap_encode(&pdu);
}
