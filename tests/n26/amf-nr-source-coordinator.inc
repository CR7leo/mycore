/* Real AMF pools/SBI FSM and source coordination. SMF/GTP/RAN transports are
 * explicit local models, never live N4/N16/S11 or handover acceptance. */
static NGAP_TargetID_t *nr_eps_target(void)
{
    NGAP_TargetID_t *id=CALLOC(1,sizeof(*id));NGAP_TargeteNB_ID_t *target;
    id->present=NGAP_TargetID_PR_targeteNB_ID;id->choice.targeteNB_ID=target=CALLOC(1,sizeof(*target));
    target->globalENB_ID=CALLOC(1,sizeof(*target->globalENB_ID));target->globalENB_ID->ngENB_ID=CALLOC(1,sizeof(*target->globalENB_ID->ngENB_ID));
    target->globalENB_ID->ngENB_ID->present=NGAP_NgENB_ID_PR_macroNgENB_ID;
    ogs_asn_uint32_to_BIT_STRING(0x54f64,20,&target->globalENB_ID->ngENB_ID->choice.macroNgENB_ID);
    ogs_asn_buffer_to_OCTET_STRING((void *)"\x64\xf0\x88",3,&target->globalENB_ID->pLMNIdentity);
    target->selected_EPS_TAI=CALLOC(1,sizeof(*target->selected_EPS_TAI));
    ogs_asn_buffer_to_OCTET_STRING((void *)"\x64\xf0\x88",3,&target->selected_EPS_TAI->pLMNIdentity);
    ogs_asn_uint16_to_OCTET_STRING(1,&target->selected_EPS_TAI->ePS_TAC);return id;
}
static int nr_deliver(ogs_fsm_t *master,unsigned member,int status)
{
    ogs_pool_id_t id=target_pending[member];ogs_sbi_xact_t *xact=ogs_sbi_xact_find_by_id(id);
    ogs_sbi_message_t m={0};OpenAPI_sm_context_retrieved_data_t data={0};ogs_sbi_response_t *response;
    amf_event_t event={0};char *uri,*encoded=NULL,*location=NULL;bool retrieve;
    CHECK(xact);retrieve=xact->state==AMF_N26_NR_RETRIEVE_STATE;
    uri=xact->request->h.uri ? ogs_strdup(xact->request->h.uri) : ogs_msprintf(
        "http://127.0.0.4:7777/nsmf-pdusession/v1/sm-contexts/%s/retrieve",xact->request->h.resource.component[1]);
    if(retrieve && status==200) {
        amf_n26_handover_request_t input={0};amf_n26_target_plan_t *plan=plan_input_fixture(true,&input);
        ogs_pkbuf_t *packet;ogs_gtp2_tlv_pdn_connection_t pdn;uint8_t tft[]={0x21,0x31,0,5,0x30,17,0x40,0x9c,0x40};int length;
        CHECK(plan);amf_n26_target_plan_free(plan);
        CHECK(ogs_gtp2_n26_unpack_pdn(&pdn,input.pdn[member])==OGS_OK);
        if(!member){pdn.bearer_contexts[1].tft.data=tft;pdn.bearer_contexts[1].tft.len=sizeof(tft);}
        packet=ogs_gtp2_n26_pack_pdn(&pdn);CHECK(packet);length=ogs_base64_encoded_size(packet->len);encoded=ogs_malloc(length);
        ogs_base64_encode_from_buffer(encoded,length,packet->data,packet->len);ogs_pkbuf_free(packet);
        ogs_pkbuf_free(input.pdn[0]);ogs_pkbuf_free(input.pdn[1]);data.ue_eps_pdn_connection=encoded;m.SmContextRetrievedData=&data;
        location=ogs_msprintf("http://127.0.0.4:7777/nsmf-pdusession/v1/sm-contexts/ho-%u-model",member+1);m.http.location=location;
    }
    response=ogs_sbi_build_response(&m,status);CHECK(response);
    response->h.method=ogs_strdup(OGS_SBI_HTTP_METHOD_POST);response->h.uri=uri;ogs_free(encoded);ogs_free(location);
    target_pending[member]=0;event.h.id=OGS_EVENT_SBI_CLIENT;event.h.sbi.response=response;event.h.sbi.data=OGS_UINT_TO_POINTER(id);
    ogs_fsm_dispatch(master,&event);CHECK(!ogs_sbi_xact_find_by_id(id));return 0;
}
static int nr_source_case(ogs_fsm_t *master,amf_gnb_t *gnb,unsigned mode)
{
    ran_ue_t *ran=ran_ue_add(gnb,77);amf_ue_t *ue;amf_sess_t *sess[2];NGAP_TargetID_t *target=nr_eps_target();
    NGAP_Cause_t cause={0};NGAP_SourceToTarget_TransparentContainer_t radio={0};ogs_pool_id_t uid,rid;unsigned i;
    CHECK(ran && target);ue=amf_ue_add(ran);CHECK(ue);amf_ue_associate_ran_ue(ue,ran);uid=ue->id;rid=ran->id;
    amf_ue_set_supi(ue,(char *)"imsi-460880000021319");owner_id=ue->id;
    ue->security_context_available=1;ue->nas.ue.ksi=ue->nas.amf.ksi=1;ue->n26_eps_int=2;
    ue->dl_count=17;ue->ul_count.i32=11;memset(ue->kamf,0x51,sizeof(ue->kamf));
    ue->ue_security_capability.eutra_ea=ue->ue_security_capability.nr_ea=0xe0;
    ue->ue_security_capability.eutra_ia=ue->ue_security_capability.nr_ia=0x60;
    for(i=0;i<2;i++) {
        sess[i]=amf_sess_add(ue,i ? 3 : 5);CHECK(sess[i]);sess[i]->ran_ue_id=sess[i]->access_owner=ran->id;
        sess[i]->sm_context_ref=ogs_msprintf("%u",10+i);
        sess[i]->sm_context_resource_uri=ogs_msprintf("http://127.0.0.4:7777/nsmf-pdusession/v1/sm-contexts/%u",10+i);
    }
    target_pending[0]=target_pending[1]=0;nr_queries=nr_cancels=nr_relocations=0;commits=0;sent_ngap=NULL;
    memset(&completion,0,sizeof(completion));
    cause.present=NGAP_Cause_PR_radioNetwork;cause.choice.radioNetwork=NGAP_CauseRadioNetwork_handover_desirable_for_radio_reason;
    radio.buf=(uint8_t *)"RRC";radio.size=3;
    CHECK(amf_n26_nr_handover_required(ran,target,&cause,&radio)==OGS_OK && nr_queries==2 && !nr_relocations);
    CHECK(sess[0]->ran_ue_id==rid && sess[1]->ran_ue_id==rid);
    if(mode==2)CHECK(!timeout_smf(master,1));
    else {
        if(mode==4)((amf_sbi_xact_ctx_t *)ogs_sbi_xact_find_by_id(target_pending[1])->user_data)->n26_deadline=1;
        if(mode==5)((amf_sbi_xact_ctx_t *)ogs_sbi_xact_find_by_id(target_pending[1])->user_data)->n26_generation++;
        CHECK(!nr_deliver(master,1,mode==1 ? 409 : 200));
    }
    CHECK(!nr_relocations);CHECK(!nr_deliver(master,0,200));
    if(mode==2 || mode==4 || mode==5) {
        CHECK(!nr_relocations && !nr_cancels);
        if(mode==5)CHECK(ue->n26_nr_phase==AMF_N26_NR_RETRIEVING && ue->n26_nr_pending==1);
        else CHECK(ue->n26_nr_phase==AMF_N26_NR_UNKNOWN && sess[0]->n26_reverse_ref);
        amf_ue_remove(ue);CHECK(amf_ue_find_by_id(uid)==ue && ue->n26_nr_phase==AMF_N26_NR_UNKNOWN);goto teardown;
    }
    if(mode!=1) {
        ogs_gtp2_forward_relocation_response_t response={0};ogs_gtp2_cause_t rejected={0};
        CHECK(nr_relocations==1 && ue->dl_count==18 && ue->n26_nr_phase==AMF_N26_NR_RELOCATING);
        rejected.value=OGS_GTP2_CAUSE_SERVICE_NOT_SUPPORTED;response.cause.presence=1;response.cause.data=&rejected;response.cause.len=sizeof(rejected);
        amf_n26_nr_response(ue,&completion,&response);
    }
    CHECK(ue->n26_nr_phase==AMF_N26_NR_CANCELLING && nr_cancels==(mode==1 ? 1u : 2u) && !sent_ngap);
    if(mode!=1)CHECK(!nr_deliver(master,1,mode==3 ? 503 : 204));
    CHECK(!nr_deliver(master,0,204));
    if(mode==3) {
        CHECK(ue->n26_nr_phase==AMF_N26_NR_UNKNOWN && sess[0]->n26_reverse_ref && sess[1]->n26_reverse_ref);
        amf_ue_remove(ue);CHECK(amf_ue_find_by_id(uid)==ue);goto teardown;
    }
    CHECK(ue->n26_nr_phase==AMF_N26_NR_NONE && sent_ngap && !sess[0]->n26_reverse_ref && !sess[1]->n26_reverse_ref);
    CHECK(!sess[0]->n26_eps_pdn && !sess[1]->n26_eps_pdn && ue->dl_count==(mode==1 ? 17u : 18u));
teardown:
    CHECK(!target_pending[0] && !target_pending[1]);
    CHECK(sess[0]->access_owner==rid && sess[1]->access_owner==rid && sess[0]->ran_ue_id==rid && sess[1]->ran_ue_id==rid);
    if(sent_ngap){ogs_ngap_message_t ng={0};CHECK(ogs_ngap_decode(&ng,sent_ngap)==OGS_OK &&
        ng.present==NGAP_NGAP_PDU_PR_unsuccessfulOutcome && ng.choice.unsuccessfulOutcome->procedureCode==NGAP_ProcedureCode_id_HandoverPreparation);
        ogs_ngap_free(&ng);ogs_pkbuf_free(sent_ngap);sent_ngap=NULL;}
    /* Model shutdown only; UNKNOWN backend ownership is not labelled drained. */
    amf_n26_nr_final();amf_ue_remove(ue);ran_ue_remove(ran);amf_n26_nr_init();
    CHECK(!amf_ue_find_by_id(uid));ogs_asn_free(&asn_DEF_NGAP_TargetID,target);ogs_free(target);return 0;
}
static int exercise_nr_source(ogs_fsm_t *master,amf_gnb_t *gnb)
{
    unsigned i;memset(&n26_address,0,sizeof(n26_address));n26_address.sin.sin_family=AF_INET;
    n26_address.sin.sin_addr.s_addr=htobe32(0x7f000016);n26_address.sin.sin_port=htobe16(2123);
    for(i=0;i<6;i++)CHECK(!nr_source_case(master,gnb,i));
    puts("PASS source NR coordinator: all-member prepare, explicit target refusal/cancel, partial failures, late/stale SBI and removal ownership; SMF/GTP/RAN modeled only");return 0;
}
