/* Explicit normal target preparation rejection, before any RAN admission. */
static ogs_pkbuf_t *amf_target_failure_packet(uint64_t id,bool cause_present)
{
    NGAP_NGAP_PDU_t pdu={0};NGAP_UnsuccessfulOutcome_t *out;NGAP_HandoverFailure_t *failure;
    NGAP_HandoverFailureIEs_t *ie;
    pdu.present=NGAP_NGAP_PDU_PR_unsuccessfulOutcome;pdu.choice.unsuccessfulOutcome=out=CALLOC(1,sizeof(*out));
    out->procedureCode=NGAP_ProcedureCode_id_HandoverResourceAllocation;out->criticality=NGAP_Criticality_reject;
    out->value.present=NGAP_UnsuccessfulOutcome__value_PR_HandoverFailure;
    out->value.choice.HandoverFailure=failure=CALLOC(1,sizeof(*failure));
    failure->protocolIEs=ogs_asn_calloc_protocol_ies(&asn_DEF_NGAP_HandoverFailure);
    ie=CALLOC(1,sizeof(*ie));ie->id=NGAP_ProtocolIE_ID_id_AMF_UE_NGAP_ID;ie->criticality=NGAP_Criticality_ignore;
    ie->value.present=NGAP_HandoverFailureIEs__value_PR_AMF_UE_NGAP_ID;
    ie->value.choice.AMF_UE_NGAP_ID=CALLOC(1,sizeof(*ie->value.choice.AMF_UE_NGAP_ID));
    asn_uint642INTEGER(ie->value.choice.AMF_UE_NGAP_ID,id);ASN_SEQUENCE_ADD(failure->protocolIEs,ie);
    if(cause_present) {
        ie=CALLOC(1,sizeof(*ie));ie->id=NGAP_ProtocolIE_ID_id_Cause;ie->criticality=NGAP_Criticality_ignore;
        ie->value.present=NGAP_HandoverFailureIEs__value_PR_Cause;ie->value.choice.Cause=CALLOC(1,sizeof(*ie->value.choice.Cause));
        ie->value.choice.Cause->present=NGAP_Cause_PR_radioNetwork;
        ie->value.choice.Cause->choice.radioNetwork=NGAP_CauseRadioNetwork_no_radio_resources_available_in_target_cell;
        ASN_SEQUENCE_ADD(failure->protocolIEs,ie);
    }
    return ogs_ngap_encode(&pdu);
}
