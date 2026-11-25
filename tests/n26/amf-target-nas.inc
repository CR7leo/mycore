/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Positive mapped-context UE interoperability, then ordinary UE deregistration.
 * UE keys originate in its own successful EPS AKA, never in a core capture. */
static uint32_t amf_nas_source_smc_count;
static bool amf_nas_source_count_known;
static uint8_t amf_nas_release_psi;

static void amf_nas_check_source_key(test_ue_t *ue,ogs_pkbuf_t *packet)
{
    ogs_s1ap_message_t message={0};uint8_t expected[32];int i;bool found=false;
    ogs_assert(amf_nas_source_count_known && ogs_s1ap_decode(&message,packet)==OGS_OK);
    ogs_assert(message.present==S1AP_S1AP_PDU_PR_initiatingMessage &&
        message.choice.initiatingMessage->procedureCode==S1AP_ProcedureCode_id_InitialContextSetup);
    ogs_kdf_kenb(ue->kasme,amf_nas_source_smc_count,expected);
    {
        S1AP_InitialContextSetupRequest_t *request=message.choice.initiatingMessage->value.choice.InitialContextSetupRequest;
        for(i=0;i<OGS_ASN_LIST_COUNT(request->protocolIEs);i++) {
            S1AP_InitialContextSetupRequestIEs_t *ie=OGS_ASN_LIST_GET(request->protocolIEs,i);
            if(ie->id==S1AP_ProtocolIE_ID_id_SecurityKey) {
                ogs_assert(ie->value.choice.SecurityKey && ie->value.choice.SecurityKey->size==32 &&
                    !memcmp(expected,ie->value.choice.SecurityKey->buf,32));found=true;
            }
        }
    }
    ogs_s1ap_free(&message);ogs_assert(found);
    fprintf(stderr,"AMF_TARGET_NAS: source AKA/count independently matches source AS key\n");
}

static void amf_nas_install_ue(test_ue_t *target,const test_ue_t *source,const uint8_t nasc[8],const uint8_t temporary[32])
{
    uint8_t kenb[32],nh[32],next[32],mac[4];unsigned i,ncc=(nasc[5]>>4)&7;ogs_pkbuf_t *body;
    ogs_assert(amf_nas_source_count_known && (nasc[5]&8) && !(nasc[5]&0x80) && !nasc[6] && !nasc[7]);
    *target=*source;ogs_list_init(&target->sess_list);
    target->selected_int_algorithm=nasc[4]&15;target->selected_enc_algorithm=nasc[4]>>4;
    /* This factory's existing NEA0 selection permits independent wire decoding.
     * Do not modify NF algorithm policy to satisfy the fixture. */
    ogs_assert(target->selected_int_algorithm>=1 && target->selected_int_algorithm<=3 && target->selected_enc_algorithm==0);
    ogs_kdf_kenb(source->kasme,amf_nas_source_smc_count,kenb);
    memcpy(nh,kenb,32);
    for(i=0;i<(ncc?ncc:8);i++) {ogs_kdf_nh_enb(source->kasme,nh,next);memcpy(nh,next,32);}
    ogs_kdf_kamf_from_kasme_handover(source->kasme,nh,target->kamf);
    ogs_kdf_nas_5gs(OGS_KDF_NAS_INT_ALG,target->selected_int_algorithm,target->kamf,target->knas_int);
    ogs_kdf_nas_5gs(OGS_KDF_NAS_ENC_ALG,target->selected_enc_algorithm,target->kamf,target->knas_enc);
    body=ogs_pkbuf_alloc(NULL,16);ogs_assert(body);ogs_pkbuf_reserve(body,8);ogs_pkbuf_put_data(body,nasc+4,4);
    ogs_nas_mac_calculate(target->selected_int_algorithm,target->knas_int,UINT32_MAX,OGS_ACCESS_TYPE_3GPP,
        OGS_NAS_SECURITY_DOWNLINK_DIRECTION,body,mac);ogs_pkbuf_free(body);ogs_assert(!memcmp(mac,nasc,4));
    ogs_kdf_kgnb_and_kn3iwf(target->kamf,UINT32_MAX,OGS_ACCESS_TYPE_3GPP,target->kgnb);
    ogs_assert(!memcmp(target->kgnb,temporary,32));
    target->nas.access_type=OGS_ACCESS_TYPE_3GPP;target->nas.data=0;target->nas.tsc=1;target->nas.ksi=nasc[5]&7;
    target->nas.registration.value=OGS_NAS_5GS_REGISTRATION_TYPE_MOBILITY_UPDATING;target->nas.registration.follow_on_request=1;
    target->security_context_available=1;target->mac_failed=0;target->ul_count=0;target->dl_count.i32=0;
    target->ue_security_capability.length=4;target->ue_security_capability.nr_ea=0xe0;target->ue_security_capability.nr_ia=0x60;
    target->ue_security_capability.eutra_ea=source->ue_network_capability.eea;
    target->ue_security_capability.eutra_ia=source->ue_network_capability.eia;
    memset(&target->nas_5gs_guti,0,sizeof(target->nas_5gs_guti));
    memset(&target->registration_request_param,0,sizeof(target->registration_request_param));
    target->registration_request_param.gmm_capability=1;target->registration_request_param.requested_nssai=1;
    target->registration_request_param.last_visited_registered_tai=1;target->registration_request_param.pdu_session_status=1;
    fprintf(stderr,"AMF_TARGET_NAS: independent UE mapped context and received normal NAS container/key verified\n");
}

/* The common decoder owns the packet. Return whether an ICS actually carries
 * PDU resources, so the response never invents a second session setup. */
static bool amf_nas_receive(ogs_socknode_t *radio,test_ue_t *ue)
{
    struct pollfd fd={radio->sock->fd,POLLIN,0};ogs_pkbuf_t *packet;ogs_ngap_message_t ng={0};bool pdu=false;int i;
    ogs_assert(poll(&fd,1,12000)==1);packet=testgnb_ngap_read(radio);ogs_assert(packet && ogs_ngap_decode(&ng,packet)==OGS_OK);
    ogs_assert(ng.present==NGAP_NGAP_PDU_PR_initiatingMessage);
    if(ng.choice.initiatingMessage->procedureCode==NGAP_ProcedureCode_id_InitialContextSetup) {
        NGAP_InitialContextSetupRequest_t *request=ng.choice.initiatingMessage->value.choice.InitialContextSetupRequest;
        for(i=0;i<OGS_ASN_LIST_COUNT(request->protocolIEs);i++) {
            NGAP_InitialContextSetupRequestIEs_t *ie=OGS_ASN_LIST_GET(request->protocolIEs,i);
            if(ie->id==NGAP_ProtocolIE_ID_id_PDUSessionResourceSetupListCxtReq)pdu=true;
        }
    }
    if(ng.choice.initiatingMessage->procedureCode==NGAP_ProcedureCode_id_PDUSessionResourceRelease) {
        NGAP_PDUSessionResourceReleaseCommand_t *command=ng.choice.initiatingMessage->value.choice.PDUSessionResourceReleaseCommand;
        amf_nas_release_psi=0;
        for(i=0;i<OGS_ASN_LIST_COUNT(command->protocolIEs);i++) {
            NGAP_PDUSessionResourceReleaseCommandIEs_t *ie=OGS_ASN_LIST_GET(command->protocolIEs,i);
            if(ie->id==NGAP_ProtocolIE_ID_id_PDUSessionResourceToReleaseListRelCmd) {
                NGAP_PDUSessionResourceToReleaseListRelCmd_t *list=ie->value.choice.PDUSessionResourceToReleaseListRelCmd;
                NGAP_PDUSessionResourceToReleaseItemRelCmd_t *item;ogs_assert(OGS_ASN_LIST_COUNT(list)==1);
                item=OGS_ASN_LIST_GET(list,0);amf_nas_release_psi=item->pDUSessionID;
            }
        }
        ogs_assert(amf_nas_release_psi);
    }
    ogs_ngap_free(&ng);ue->gmm_message_type=0;testngap_recv(ue,packet);ogs_assert(!ue->mac_failed);return pdu;
}
static void amf_nas_send(ogs_socknode_t *radio,test_ue_t *ue,ogs_pkbuf_t *nas)
{
    ogs_assert(nas && testgnb_ngap_send(radio,testngap_build_uplink_nas_transport(ue,nas))==OGS_OK);
}
static void amf_nas_configuration_complete(ogs_socknode_t *radio,test_ue_t *ue)
{
    if(ue->configuration_update_ack_requested)
        amf_nas_send(radio,ue,testgmm_build_configuration_update_complete(ue));
}
static void amf_nas_idle_recover(abts_case *tc,test_ue_t *ue,test_sess_t *sess,
    test_bearer_t *def,test_bearer_t *voice,ogs_socknode_t *radio,ogs_socknode_t *gtpu)
{
    ogs_pkbuf_t *packet,*n2;ogs_ngap_message_t message={0};struct pollfd fd={radio->sock->fd,POLLIN,0};
    uint8_t key[32];uint32_t count;unsigned i,j,flows=0;bool key_ok=false,setup=false;
    packet=testngap_build_ue_context_release_request(ue,NGAP_Cause_PR_radioNetwork,NGAP_CauseRadioNetwork_user_inactivity,true);
    ogs_assert(testgnb_ngap_send(radio,packet)==OGS_OK);
    for(i=0;i<8;i++) {
        amf_nas_receive(radio,ue);if(ue->ngap_procedure_code==NGAP_ProcedureCode_id_UEContextRelease)break;
        ogs_assert(ue->ngap_procedure_code==NGAP_ProcedureCode_id_DownlinkNASTransport && ue->gmm_message_type==OGS_NAS_5GS_CONFIGURATION_UPDATE_COMMAND);
        amf_nas_configuration_complete(radio,ue);
    }
    ogs_assert(i<8 && ue->ngap_procedure_code==NGAP_ProcedureCode_id_UEContextRelease);
    ogs_assert(testgnb_ngap_send(radio,testngap_build_ue_context_release_complete(ue))==OGS_OK);ogs_msleep(100);
    ue->ran_ue_ngap_id++;sess->gnb_n3_teid+=0x100;
    memset(&ue->service_request_param,0,sizeof(ue->service_request_param));
    ue->service_request_param.uplink_data_status=ue->service_request_param.pdu_session_status=1;
    ue->service_request_param.psimask.uplink_data_status=ue->service_request_param.psimask.pdu_session_status=1u<<sess->psi;
    count=ue->ul_count;n2=testgmm_build_service_request(ue,OGS_NAS_SERVICE_TYPE_DATA,NULL,false,false);
    memset(&ue->service_request_param,0,sizeof(ue->service_request_param));
    packet=testgmm_build_service_request(ue,OGS_NAS_SERVICE_TYPE_DATA,n2,true,false);
    ogs_assert(testgnb_ngap_send(radio,testngap_build_initial_ue_message(ue,packet,NGAP_RRCEstablishmentCause_mo_Data,true,true))==OGS_OK);
    ogs_assert(poll(&fd,1,12000)==1);packet=testgnb_ngap_read(radio);
    ogs_assert(packet && ogs_ngap_decode(&message,packet)==OGS_OK && message.present==NGAP_NGAP_PDU_PR_initiatingMessage &&
        message.choice.initiatingMessage->procedureCode==NGAP_ProcedureCode_id_InitialContextSetup);
    ogs_kdf_kgnb_and_kn3iwf(ue->kamf,count,OGS_ACCESS_TYPE_3GPP,key);
    {
        NGAP_InitialContextSetupRequest_t *request=message.choice.initiatingMessage->value.choice.InitialContextSetupRequest;
        for(i=0;i<OGS_ASN_LIST_COUNT(request->protocolIEs);i++) {
            NGAP_InitialContextSetupRequestIEs_t *ie=OGS_ASN_LIST_GET(request->protocolIEs,i);
            if(ie->id==NGAP_ProtocolIE_ID_id_SecurityKey){ogs_assert(ie->value.choice.SecurityKey->size==32 && !memcmp(ie->value.choice.SecurityKey->buf,key,32));key_ok=true;}
            if(ie->id==NGAP_ProtocolIE_ID_id_PDUSessionResourceSetupListCxtReq) {
                NGAP_PDUSessionResourceSetupListCxtReq_t *list=ie->value.choice.PDUSessionResourceSetupListCxtReq;
                NGAP_PDUSessionResourceSetupItemCxtReq_t *item;NGAP_PDUSessionResourceSetupRequestTransfer_t transfer={0};
                ogs_assert(OGS_ASN_LIST_COUNT(list)==1);item=OGS_ASN_LIST_GET(list,0);ogs_assert(item->pDUSessionID==sess->psi);
                n2=ogs_pkbuf_alloc(NULL,item->pDUSessionResourceSetupRequestTransfer.size);ogs_pkbuf_put_data(n2,item->pDUSessionResourceSetupRequestTransfer.buf,item->pDUSessionResourceSetupRequestTransfer.size);
                ogs_assert(ogs_asn_decode(&asn_DEF_NGAP_PDUSessionResourceSetupRequestTransfer,&transfer,sizeof(transfer),n2)==OGS_OK);ogs_pkbuf_free(n2);
                for(j=0;j<OGS_ASN_LIST_COUNT(transfer.protocolIEs);j++) {
                    NGAP_PDUSessionResourceSetupRequestTransferIEs_t *part=OGS_ASN_LIST_GET(transfer.protocolIEs,j);
                    if(part->id==NGAP_ProtocolIE_ID_id_QosFlowSetupRequestList) {
                        NGAP_QosFlowSetupRequestList_t *q=part->value.choice.QosFlowSetupRequestList;unsigned k,seen=0;
                        flows=OGS_ASN_LIST_COUNT(q);fprintf(stderr,"POST_HO_IDLE: received %u QoS flows, expected %u\n",flows,voice ? 2u : 1u);
                        ogs_assert(flows==(voice ? 2u : 1u));
                        for(k=0;k<flows;k++) {
                            NGAP_QosFlowSetupRequestItem_t *f=OGS_ASN_LIST_GET(q,k);
                            if(f->qosFlowIdentifier==def->qfi)seen|=1;
                            else {ogs_assert(voice && f->qosFlowIdentifier==voice->qfi && f->qosFlowLevelQosParameters->gBR_QosInformation);seen|=2;}
                        }
                        ogs_assert(seen==(voice ? 3u : 1u));setup=true;
                    }
                }
                ogs_asn_free(&asn_DEF_NGAP_PDUSessionResourceSetupRequestTransfer,&transfer);
            }
        }
    }
    ogs_assert(key_ok && setup);ogs_ngap_free(&message);testngap_recv(ue,packet);ogs_assert(!ue->mac_failed);
    ogs_assert(testgnb_ngap_send(radio,testngap_build_initial_context_setup_response(ue,true))==OGS_OK);ogs_msleep(100);
    eps_media_probe(tc,gtpu,def,41000);if(voice)eps_media_probe(tc,gtpu,voice,40000);
    fprintf(stderr,"POST_HO_IDLE: own KAMF/count AS key, same PSI and original IP media verified, active flows[%u]\n",flows);
}
static void amf_nas_register_release(abts_case *tc,test_ue_t *source,ogs_socknode_t *radio,ogs_socknode_t *gtpu,
        uint64_t amf_id,uint8_t psi,const uint8_t nasc[8],const uint8_t temporary[32],test_sess_t *session,
        test_bearer_t *def,test_bearer_t *voice,test_sess_t *extra,test_bearer_t *extra_def)
{
    test_ue_t target;unsigned i;bool accepted=false,deregistered=false,released=false;
    amf_nas_install_ue(&target,source,nasc,temporary);target.amf_ue_ngap_id=amf_id;target.ran_ue_ngap_id=77;
    target.nr_cgi.plmn_id=target.nr_tai.plmn_id;target.nr_cgi.cell_id=((test_original_sip ? UINT64_C(0x6800) : UINT64_C(0x4000))<<14)|1;
    session->test_ue=&target;session->psi=psi;session->dnn=session->apn;session->gnb_n3_addr=gtpu->addr;
    session->gnb_n3_addr6=NULL;session->pdu_session_type=OGS_PDU_SESSION_TYPE_IPV4;
    ogs_list_init(&session->bearer_list);ogs_list_add(&target.sess_list,session);
    ogs_list_add(&session->bearer_list,def);ogs_list_add(&session->bearer_list,voice);
    target.registration_request_param.psimask.pdu_session_status=1u<<psi;
    if(extra) {
        ogs_assert(extra_def && extra->psi==6 && extra->ue_ip.addr!=session->ue_ip.addr);
        extra->test_ue=&target;extra->dnn=extra->apn;extra->gnb_n3_addr=gtpu->addr;extra->gnb_n3_addr6=NULL;
        extra->pdu_session_type=OGS_PDU_SESSION_TYPE_IPV4;ogs_list_init(&extra->bearer_list);
        ogs_list_add(&target.sess_list,extra);ogs_list_add(&extra->bearer_list,extra_def);
        target.registration_request_param.psimask.pdu_session_status|=1u<<extra->psi;
    }
    amf_nas_send(radio,&target,testgmm_build_registration_request(&target,NULL,true,false));
    for(i=0;i<8 && !accepted;i++) {
        bool pdu=amf_nas_receive(radio,&target);
        if(target.ngap_procedure_code==NGAP_ProcedureCode_id_InitialContextSetup)
            ogs_assert(testgnb_ngap_send(radio,testngap_build_initial_context_setup_response(&target,pdu))==OGS_OK);
        else ogs_assert(target.ngap_procedure_code==NGAP_ProcedureCode_id_DownlinkNASTransport);
        if(target.gmm_message_type==OGS_NAS_5GS_CONFIGURATION_UPDATE_COMMAND)amf_nas_configuration_complete(radio,&target);
        else {ogs_assert(target.gmm_message_type==OGS_NAS_5GS_REGISTRATION_ACCEPT);accepted=true;}
    }
    ogs_assert(accepted && target.nas_5gs_guti.m_tmsi &&
        ((((uint16_t)(target.pdu_session_status<<8))|(target.pdu_session_status>>8))&(1u<<psi)));
    if(extra)ogs_assert(((((uint16_t)(target.pdu_session_status<<8))|(target.pdu_session_status>>8))&(1u<<extra->psi)));
    amf_nas_send(radio,&target,testgmm_build_registration_complete(&target));
    fprintf(stderr,"AMF_TARGET_NAS: same target context normal registration accepted with original PSI; complete sent\n");
    eps_media_probe(tc,gtpu,def,41000);eps_media_probe(tc,gtpu,voice,40000);
    if(extra)eps_media_probe(tc,gtpu,extra_def,41002);
    if(test_original_sip)fprintf(stderr,"ORIGINAL_SIP: normal mapped NR registration completed; real SIP/RTP review required\n");
    else fprintf(stderr,"AMF_TARGET_NAS: original IP default and GBR media after normal registration verified\n");
    if(test_original_sip) {
        sip_nr_publish(&target,session,def,voice,"NR_READY",true);
        sip_wait_nr_reverse(&target,radio);
    }
    if(getenv("N26_TEST_POST_HO_REVERSE")) {
        struct pollfd pending={radio->sock->fd,POLLIN,0};
        ogs_assert(!extra || (getenv("N26_TEST_CONNECTED_DUAL") && extra->psi==6 && extra_def));
        for(i=0;i<8 && poll(&pending,1,100)==1;i++) {
            amf_nas_receive(radio,&target);
            ogs_assert(target.ngap_procedure_code==NGAP_ProcedureCode_id_DownlinkNASTransport &&
                target.gmm_message_type==OGS_NAS_5GS_CONFIGURATION_UPDATE_COMMAND);
            amf_nas_configuration_complete(radio,&target);
        }
        /* Mapped 5GS UE retains the EPS algorithms selected in its own real
         * initial EPS Security Mode Command; no second NR SMC is expected. */
        target.n26_eps_algorithms_received=true;
        target.n26_eps_integrity=source->selected_int_algorithm;target.n26_eps_cipher=source->selected_enc_algorithm;
        reverse_commit_probe(tc,&target,session,radio,gtpu);
        if(test_original_sip)fprintf(stderr,"ORIGINAL_SIP: connected roundtrip and ordinary final NAS lifecycle complete; no artificial idle recovery in this mode\n");
        else fprintf(stderr,"CONNECTED_ROUNDTRIP: original EPS to NR registration to EPS TAU/idle recovery and ordinary detach complete\n");
        return;
    }
    if(getenv("N26_TEST_POST_HO_IDLE_RECOVERY"))amf_nas_idle_recover(tc,&target,session,def,voice,radio,gtpu);
    if(getenv("N26_TEST_POST_HO_AF_RELEASE")) {
        char url[1040];ogs_assert(n26_test_active_af_uri[0]);
        snprintf(url,sizeof(url),"%s/delete",n26_test_active_af_uri);
        ABTS_INT_EQUAL(tc,204,policy_http("POST",url,"{}",NULL));
        for(i=0;i<8;i++) {
            amf_nas_receive(radio,&target);
            if(target.ngap_procedure_code==NGAP_ProcedureCode_id_PDUSessionResourceModify)break;
            ogs_assert(target.ngap_procedure_code==NGAP_ProcedureCode_id_DownlinkNASTransport &&
                target.gmm_message_type==OGS_NAS_5GS_CONFIGURATION_UPDATE_COMMAND);
            amf_nas_configuration_complete(radio,&target);
        }
        ogs_assert(i<8 && target.ngap_procedure_code==NGAP_ProcedureCode_id_PDUSessionResourceModify &&
            target.gsm_message_type==OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND &&
            target.gsm_mod_mapped_len==4 && target.gsm_mod_mapped[0]>>4==voice->ebi && target.gsm_mod_mapped[3]==0x80);
        ogs_assert(testgnb_ngap_send(radio,testngap_build_qos_flow_resource_release_response(voice))==OGS_OK);
        nr_modify_complete(&target,session,radio);ogs_msleep(30);
        eps_old_port_probe(tc,gtpu,voice);ogs_list_remove(&session->bearer_list,voice);
        eps_media_probe(tc,gtpu,def,41000);
        fprintf(stderr,"POST_HO_AF: original AF URI delete204, normal target N2/NAS voice release and default media verified\n");
        if(getenv("N26_TEST_POST_HO_IDLE_RECOVERY"))amf_nas_idle_recover(tc,&target,session,def,NULL,radio,gtpu);
    }
    amf_nas_send(radio,&target,testgmm_build_de_registration_request(&target,false,true,false));
    for(i=0;i<10 && !released;i++) {
        amf_nas_receive(radio,&target);
        if(target.ngap_procedure_code==NGAP_ProcedureCode_id_DownlinkNASTransport) {
            if(target.gmm_message_type==OGS_NAS_5GS_CONFIGURATION_UPDATE_COMMAND)amf_nas_configuration_complete(radio,&target);
            else {ogs_assert(target.gmm_message_type==OGS_NAS_5GS_DEREGISTRATION_ACCEPT_FROM_UE);deregistered=true;}
        } else if(target.ngap_procedure_code==NGAP_ProcedureCode_id_PDUSessionResourceRelease) {
            test_sess_t *released_session=amf_nas_release_psi==session->psi ? session : extra;
            ogs_assert(released_session && released_session->psi==amf_nas_release_psi);
            ogs_assert(testgnb_ngap_send(radio,testngap_build_pdu_session_resource_release_response(released_session))==OGS_OK);
        } else {
            ogs_assert(target.ngap_procedure_code==NGAP_ProcedureCode_id_UEContextRelease && deregistered);
            ogs_assert(testgnb_ngap_send(radio,testngap_build_ue_context_release_complete(&target))==OGS_OK);released=true;
        }
    }
    ogs_assert(deregistered && released);ogs_msleep(300);
    fprintf(stderr,"AMF_TARGET_NAS: normal UE deregistration accepted and target NGAP release completed\n");
    if(extra)fprintf(stderr,"CONNECTED_DUAL: both original PDNs, IMS GBR, protected registration and ordinary deregistration complete\n");
}
