/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Real N5/N7/N16/N2/N4 resource cycles; this is not a SIP call or a
 * replacement for the separate 60-second full-call media acceptance. */
#include <unistd.h>
static void nr_mapped_gbr_check(test_ue_t *ue,uint8_t qfi)
{
    ogs_nas_qos_flow_description_t flow[OGS_NAS_MAX_NUM_OF_QOS_FLOW_DESCRIPTION];
    ogs_nas_qos_flow_descriptions_t descriptions={0};const uint8_t *raw=ue->gsm_mod_mapped;
    unsigned length,pos,parameters,i,ebi;bool qos=false,tft=false,association=false;
    ogs_assert(!ue->mac_failed && ue->gsm_mod_mapped_len>=4 && ue->gsm_mod_qfd_len);
    ebi=raw[0]>>4;length=((unsigned)raw[1]<<8)|raw[2];parameters=raw[3]&15;pos=4;
    ogs_assert(ebi>=5 && ebi<=15 && length+3==ue->gsm_mod_mapped_len && raw[3]>>6==1 && parameters==2);
    for(i=0;i<parameters;i++) {
        unsigned kind,size;ogs_assert(pos+2<=length+3);kind=raw[pos++];size=raw[pos++];ogs_assert(pos+size<=length+3);
        if(kind==1){const uint8_t expected[]={1,0x42,0x42,0x40,0x40};ogs_assert(size==sizeof(expected) && !memcmp(raw+pos,expected,size));qos=true;}
        if(kind==3){ogs_assert(size && raw[pos]>>5==1 && (raw[pos]&15));tft=true;}
        pos+=size;
    }
    ogs_assert(pos==length+3 && qos && tft);
    descriptions.buffer=ue->gsm_mod_qfd;descriptions.length=ue->gsm_mod_qfd_len;memset(flow,0,sizeof(flow));
    ogs_assert(ogs_nas_parse_qos_flow_descriptions(flow,&descriptions)==1 && flow[0].identifier==qfi);
    for(i=0;i<flow[0].num_of_parameter;i++)if(flow[0].param[i].identifier==OGS_NAX_QOS_FLOW_PARAMETER_ID_EPS_BEARER_IDENTITY)
        association=flow[0].param[i].len==1 && flow[0].param[i].qos_index==(ebi<<4);
    ogs_assert(association);
    fprintf(stderr,"NR_MAPPED_GBR: QFI[%u] EBI[%u] real NAS mapped QoS/TFT and association verified\n",qfi,ebi);
}
static void nr_queue_rejection_observer(test_ue_t *ue, ogs_pkbuf_t *packet)
{
    const char *hold = getenv("N26_FAULT_HOLD_FILE");
    char ready[1024];FILE *file;
    ogs_time_t started, budget;
    ogs_ngap_message_t message;ogs_pkbuf_t *copy,*nasbuf;bool downlink;
    NGAP_DownlinkNASTransport_t *dl;NGAP_NAS_PDU_t *nas=NULL;
    ogs_nas_security_header_type_t security={0};ogs_nas_5gs_message_t decoded;
    unsigned i;uint8_t sec;
    if (!getenv("N26_TEST_QUEUE_REJECTION")) return;
    copy=ogs_pkbuf_copy(packet);ogs_assert(copy);memset(&message,0,sizeof(message));
    ogs_assert(ogs_ngap_decode(&message,copy)==OGS_OK);ogs_pkbuf_free(copy);
    downlink=message.present==NGAP_NGAP_PDU_PR_initiatingMessage &&
        message.choice.initiatingMessage->procedureCode==NGAP_ProcedureCode_id_DownlinkNASTransport;
    if(!downlink){ogs_ngap_free(&message);return;}
    ogs_assert(hold && strlen(hold) < sizeof(ready)-7);
    dl=message.choice.initiatingMessage->value.choice.DownlinkNASTransport;
    for(i=0;i<OGS_ASN_LIST_COUNT(dl->protocolIEs);i++) {
        NGAP_DownlinkNASTransport_IEs_t *ie=OGS_ASN_LIST_GET(dl->protocolIEs,i);
        if(ie->id==NGAP_ProtocolIE_ID_id_NAS_PDU)nas=ie->value.choice.NAS_PDU;
    }
    ogs_assert(nas && nas->size>7);
    nasbuf=ogs_pkbuf_alloc(NULL,OGS_NAS_HEADROOM+nas->size);ogs_assert(nasbuf);
    ogs_pkbuf_reserve(nasbuf,OGS_NAS_HEADROOM);ogs_pkbuf_put_data(nasbuf,nas->buf,nas->size);
    sec=((ogs_nas_5gs_security_header_t *)nasbuf->data)->security_header_type;
    if(sec==OGS_NAS_SECURITY_HEADER_INTEGRITY_PROTECTED || sec==OGS_NAS_SECURITY_HEADER_INTEGRITY_PROTECTED_AND_CIPHERED) {
        security.integrity_protected=1;
        security.ciphered=sec==OGS_NAS_SECURITY_HEADER_INTEGRITY_PROTECTED_AND_CIPHERED;
        ogs_pkbuf_pull(nasbuf,7);
    } else ogs_assert(sec==OGS_NAS_SECURITY_HEADER_PLAIN_NAS_MESSAGE);
    ogs_assert(test_nas_5gs_security_decode(ue,security,nasbuf)==OGS_OK && !ue->mac_failed);
    memset(&decoded,0,sizeof(decoded));ogs_assert(ogs_nas_5gmm_decode(&decoded,nasbuf)==OGS_OK);
    ogs_assert(decoded.gmm.h.message_type==OGS_NAS_5GS_DL_NAS_TRANSPORT &&
            decoded.gmm.dl_nas_transport.gmm_cause==OGS_5GMM_CAUSE_PAYLOAD_WAS_NOT_FORWARDED);
    snprintf(ready,sizeof(ready),"%s.cause",hold);file=fopen(ready,"wx");ogs_assert(file);
    fprintf(file,"90\n");for(i=0;i<nas->size;i++)fprintf(file,"%02x",nas->buf[i]);fprintf(file,"\n");fclose(file);
    ogs_pkbuf_free(nasbuf);ogs_ngap_free(&message);
    snprintf(ready,sizeof(ready),"%s.ready",hold);
    budget=ogs_local_conf()->time.message.sbi.client_wait_duration;
    file=fopen(ready,"wx");ogs_assert(file);
    fprintf(file,"%lld\n",(long long)ogs_time_to_msec(budget));fclose(file);
    fprintf(stderr,"QUEUE_REJECTION_HOLD: observe actual NAS rejection and AMF lifetime\n");
    started=ogs_time_now();
    while (access(hold,F_OK) && ogs_time_now()-started < budget*3) ogs_msleep(20);
    /* The host observer verifies cause/lifetime/ownership, then terminates
     * this dedicated factory boundary. This is not automatic recovery. */
    _exit(access(hold,F_OK) ? 2 : 0);
}
static void nr_pressure_drain(abts_case *tc, test_ue_t *ue, ogs_socknode_t *ngap)
{
    struct pollfd fd={ngap->sock->fd,POLLIN,0};
    ogs_pkbuf_t *nas=testgmm_build_de_registration_request(ue,1,true,false);
    ogs_pkbuf_t *p=testngap_build_uplink_nas_transport(ue,nas);
    int i;
    int budget=ogs_time_to_msec(ogs_local_conf()->time.message.sbi.client_wait_duration+
        ogs_local_conf()->time.message.pfcp.t1_response_duration*
        (ogs_local_conf()->time.message.pfcp.n1_response_rcount+1));
    ogs_assert(testgnb_ngap_send(ngap,p)==OGS_OK);
    for (i=0;i<8;i++) {
        ogs_assert(poll(&fd,1,budget)==1);
        p=testgnb_ngap_read(ngap);ogs_assert(p);testngap_recv(ue,p);
        if (ue->ngap_procedure_code==NGAP_ProcedureCode_id_UEContextRelease) break;
    }
    ABTS_TRUE(tc,i<8);ogs_assert(i<8);
    ogs_assert(testgnb_ngap_send(ngap,testngap_build_ue_context_release_complete(ue))==OGS_OK);
    fprintf(stderr,"FUSION NR RESOURCE: standard switch-off deregistration completed for %s\n",ue->supi);
}

static void nr_modify_complete(test_ue_t *ue, test_sess_t *sess, ogs_socknode_t *ngap)
{
    ogs_pkbuf_t *nas;
    sess->ul_nas_transport_param.request_type=OGS_NAS_5GS_REQUEST_TYPE_MODIFICATION_REQUEST;
    sess->ul_nas_transport_param.dnn=0;sess->ul_nas_transport_param.s_nssai=0;
    nas=testgmm_build_ul_nas_transport(sess,OGS_NAS_PAYLOAD_CONTAINER_N1_SM_INFORMATION,
            testgsm_build_pdu_session_modification_complete(sess));
    ogs_assert(testgnb_ngap_send(ngap,testngap_build_uplink_nas_transport(ue,nas))==OGS_OK);
}

static void nr_pressure_probe(abts_case *tc, test_ue_t *ue, test_sess_t *sess,
        ogs_socknode_t *ngap, ogs_socknode_t *gtpu)
{
    char ip[OGS_ADDRSTRLEN],body[2048],location[1024],url[1040];
    struct pollfd control={ngap->sock->fd,POLLIN,0};
    int cycle;
    int rounds = (getenv("N26_TEST_CONNECTED_PREPARATION") || getenv("N26_TEST_HR_NAS_MAPPING_ONLY")) ? 1 : 30;
    if(getenv("N26_TEST_RESOURCE_ROUNDS")) {
        char *end;long requested=strtol(getenv("N26_TEST_RESOURCE_ROUNDS"),&end,10);
        ogs_assert(!*end && requested>0 && requested<=1000);rounds=(int)requested;
    }
    inet_ntop(AF_INET,&sess->ue_ip.addr,ip,sizeof(ip));
    for (cycle=0;cycle<rounds;cycle++) {
        ogs_pkbuf_t *p;
        test_bearer_t *flow;
        uint8_t qfi,mapped_ebi=0;
        ABTS_INT_EQUAL(tc,1,ogs_list_count(&sess->bearer_list));
        snprintf(body,sizeof(body),"{\"ascReqData\":{\"suppFeat\":\"1\","
            "\"notifUri\":\"http://127.0.0.21:9080/notify\",\"supi\":\"%s\",\"gpsi\":\"msisdn-%s\",\"ueIpv4\":\"%s\","
            "\"dnn\":\"ims\",\"sliceInfo\":{\"sst\":1,\"sd\":\"000000\"},"
            "\"medComponents\":{\"0\":{\"medCompN\":0,\"medType\":\"AUDIO\","
            "\"marBwDl\":\"80 Kbps\",\"marBwUl\":\"80 Kbps\","
            "\"mirBwDl\":\"64 Kbps\",\"mirBwUl\":\"64 Kbps\","
            "\"medSubComps\":{\"0\":{\"fNum\":0,\"flowUsage\":\"NO_INFO\","
            "\"fDescs\":[\"permit out 17 from 10.45.0.1 5000 to %s 40000\","
            "\"permit in 17 from %s 40000 to 10.45.0.1 5000\"]}}}}}}",ue->supi,TEST_MSISDN,ip,ip,ip);
        ABTS_INT_EQUAL(tc,201,policy_http("POST","http://127.0.0.13:7777/npcf-policyauthorization/v1/app-sessions",body,location));
        ogs_assert(location[0] && poll(&control,1,5000)==1);
        p=testgnb_ngap_read(ngap);ogs_assert(p);nr_queue_rejection_observer(ue,p);testngap_recv(ue,p);
        ABTS_INT_EQUAL(tc,NGAP_ProcedureCode_id_PDUSessionResourceModify,ue->ngap_procedure_code);
        flow=ogs_list_last(&sess->bearer_list);ogs_assert(flow && flow->qfi>1);
        qfi=flow->qfi;ABTS_INT_EQUAL(tc,2,ogs_list_count(&sess->bearer_list));
        ogs_assert(testgnb_ngap_send(ngap,testngap_build_qos_flow_resource_modify_response(flow))==OGS_OK);
        nr_modify_complete(ue,sess,ngap);
        ogs_msleep(30);
        if(((getenv("N26_TEST_NR_SOURCE_REFUSAL") || getenv("N26_TEST_NR_TARGET_COMMIT")) && (!test_hr || getenv("N26_TEST_NR_TARGET_COMMIT"))) || getenv("N26_TEST_HR_NAS_MAPPING_ONLY")) {
            nr_mapped_gbr_check(ue,qfi);mapped_ebi=ue->gsm_mod_mapped[0]>>4;
        }
        if(getenv("N26_TEST_HR_NAS_MAPPING_ONLY") && (!cycle || cycle==rounds-1))eps_media_probe(tc,gtpu,(test_bearer_t *)ogs_list_first(&sess->bearer_list),41000);
        if (!cycle || cycle==rounds-1) eps_media_probe(tc,gtpu,flow,40000);
        if(getenv("N26_TEST_NR_TARGET_COMMIT")) {
            reverse_commit_probe(tc,ue,sess,ngap,gtpu);
            if(!getenv("N26_TEST_NR_TARGET_REJECT") && !getenv("N26_TEST_NR_TARGET_PARTIAL"))return;
            eps_media_probe(tc,gtpu,(test_bearer_t *)ogs_list_first(&sess->bearer_list),41000);
            eps_media_probe(tc,gtpu,flow,40000);
            if(getenv("N26_TEST_CONNECTED_DUAL")) {
                test_sess_t *other=test_sess_find_by_psi(ue,6);
                ogs_assert(other && other!=sess && other->ue_ip.addr!=sess->ue_ip.addr);
                eps_media_probe(tc,gtpu,(test_bearer_t *)ogs_list_first(&other->bearer_list),41002);
                fprintf(stderr,"NR_TARGET_CANCEL_DUAL: original ctnet media retained after confirmed cancellation\n");
            }
            fprintf(stderr,"NR_TARGET_CANCEL: original NR default and GBR media retained after confirmed cancellation\n");
        }
        if (getenv("N26_TEST_CONNECTED_PREPARATION") && !getenv("N26_TEST_NR_TARGET_COMMIT"))
            connected_preparation_probe(tc, ue, ngap, true);
        if (getenv("N26_TEST_NR_SOURCE_REFUSAL")) {
            eps_media_probe(tc,gtpu,flow,40000);
            fprintf(stderr,"NR_SOURCE_REFUSAL_MEDIA: original QFI%u media retained after preparation response\n",qfi);
        }
        snprintf(url,sizeof(url),"%s/delete",location);
        ABTS_INT_EQUAL(tc,204,policy_http("POST",url,"{}",NULL));
        ogs_assert(poll(&control,1,5000)==1);
        p=testgnb_ngap_read(ngap);ogs_assert(p);nr_queue_rejection_observer(ue,p);testngap_recv(ue,p);
        ABTS_INT_EQUAL(tc,NGAP_ProcedureCode_id_PDUSessionResourceModify,ue->ngap_procedure_code);
        if(getenv("N26_TEST_HR_NAS_MAPPING_ONLY")) {
            ogs_assert(!ue->mac_failed && ue->gsm_mod_mapped_len==4 && ue->gsm_mod_mapped[0]>>4==mapped_ebi &&
                !ue->gsm_mod_mapped[1] && ue->gsm_mod_mapped[2]==1 && ue->gsm_mod_mapped[3]==0x80);
            fprintf(stderr,"HR_NR_MAPPED: ordinary N16/UE NAS mapped GBR deletion verified\n");
        }
        ogs_assert(testgnb_ngap_send(ngap,testngap_build_qos_flow_resource_release_response(flow))==OGS_OK);
        nr_modify_complete(ue,sess,ngap);
        ogs_msleep(30);
        eps_old_port_probe(tc,gtpu,flow);
        test_bearer_remove(flow);
        ABTS_INT_EQUAL(tc,1,ogs_list_count(&sess->bearer_list));
        if(getenv("N26_TEST_HR_NAS_MAPPING_ONLY") && (!cycle || cycle==rounds-1))eps_media_probe(tc,gtpu,(test_bearer_t *)ogs_list_first(&sess->bearer_list),41000);
        fprintf(stderr,"FUSION NR RESOURCE: cycle %d/%d QFI%u created/released; default flow retained\n",cycle+1,rounds,qfi);
    }
}
