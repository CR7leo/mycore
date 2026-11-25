#include "S1AP_E-RABFailedToSetupItemHOReqAck.h"
#include "S1AP_E-RABFailedtoSetupListHOReqAck.h"
/* Native NR -> EPS live core handover. Software radio and opaque RRC only.
 * UE derives mapped keys from its own KAMF and received NAS sequence number. */
static bool nr_target_commit_drained;
static unsigned nr_connected_roundtrips_completed;
static void reverse_commit_probe(abts_case *tc,test_ue_t *source,test_sess_t *original,
        ogs_socknode_t *ngap,ogs_socknode_t *gtpu)
{
    test_ue_t eps=*source;test_sess_t session=*original,data_session;test_bearer_t members[3];
    ogs_socknode_t *s1=tests1ap_client(AF_INET);ogs_pkbuf_t *packet,*ack;ogs_s1ap_message_t s={0};ogs_ngap_message_t n={0};
    struct pollfd fd;uint8_t nh[32],kenb[32],next[32],actual_nh[32],*transparent=NULL;size_t transparent_size=0;
    unsigned i,j,seen=0,member_count=getenv("N26_TEST_CONNECTED_DUAL") ? 3 : 2;bool type=false,security=false,nas=false,container=false,accepted=false,released=false;uint32_t count=0;
    uint64_t amf_id=0;ogs_nas_eps_guti_t mapped_guti;uint32_t service_count;
    ogs_assert(s1 && source->n26_eps_algorithms_received && source->n26_eps_integrity && !source->n26_eps_cipher);
    ogs_list_init(&eps.sess_list);ogs_list_init(&session.bearer_list);session.test_ue=&eps;session.gtp_rat_type=OGS_GTP2_RAT_TYPE_EUTRAN;
    ogs_list_add(&eps.sess_list,&session);
    members[0]=*(test_bearer_t *)ogs_list_first(&original->bearer_list);members[1]=*(test_bearer_t *)ogs_list_last(&original->bearer_list);
    if(member_count==3) {
        test_sess_t *other=test_sess_find_by_psi(source,6);ogs_assert(other && other!=original && other->ue_ip.addr!=original->ue_ip.addr);
        data_session=*other;data_session.test_ue=&eps;data_session.gtp_rat_type=OGS_GTP2_RAT_TYPE_EUTRAN;
        ogs_list_init(&data_session.bearer_list);ogs_list_add(&eps.sess_list,&data_session);
        members[2]=*(test_bearer_t *)ogs_list_first(&other->bearer_list);
    }
    for(i=0;i<member_count;i++) {
        members[i].qfi=0;members[i].ebi=i==2 ? 6 : i ? (members[i].ebi>=5 ? members[i].ebi : source->gsm_mod_mapped[0]>>4) : 5;
        members[i].sess=i==2 ? &data_session : &session;
        members[i].enb_s1u_teid=0x1900+i;members[i].enb_s1u_addr=gtpu->addr;members[i].enb_s1u_addr6=NULL;
        ogs_list_add(&members[i].sess->bearer_list,&members[i]);
    }
    packet=test_s1ap_build_s1_setup_request(S1AP_ENB_ID_PR_macroENB_ID,0x54f64);
    ogs_assert(testenb_s1ap_send(s1,packet)==OGS_OK);packet=testenb_s1ap_read(s1);ogs_assert(packet);tests1ap_recv(NULL,packet);
    packet=connected_required(source,true);ogs_assert(testgnb_ngap_send(ngap,packet)==OGS_OK);
    fd.fd=s1->sock->fd;fd.events=POLLIN;fd.revents=0;ogs_assert(poll(&fd,1,12000)==1);
    packet=testenb_s1ap_read(s1);ogs_assert(packet && ogs_s1ap_decode(&s,packet)==OGS_OK && s.present==S1AP_S1AP_PDU_PR_initiatingMessage &&
        s.choice.initiatingMessage->procedureCode==S1AP_ProcedureCode_id_HandoverResourceAllocation);
    {
        S1AP_HandoverRequest_t *r=s.choice.initiatingMessage->value.choice.HandoverRequest;
        for(i=0;i<OGS_ASN_LIST_COUNT(r->protocolIEs);i++) {
            S1AP_HandoverRequestIEs_t *ie=OGS_ASN_LIST_GET(r->protocolIEs,i);
            if(ie->id==S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID)eps.mme_ue_s1ap_id=*ie->value.choice.MME_UE_S1AP_ID;
            if(ie->id==S1AP_ProtocolIE_ID_id_HandoverType)type=*ie->value.choice.HandoverType==S1AP_HandoverType_fivegs_to_eps;
            if(ie->id==S1AP_ProtocolIE_ID_id_SecurityContext) {
                S1AP_SecurityContext_t *sc=ie->value.choice.SecurityContext;
                ogs_assert(sc && sc->nextHopChainingCount==2 && sc->nextHopParameter.size==32 && !sc->nextHopParameter.bits_unused);
                memcpy(actual_nh,sc->nextHopParameter.buf,32);security=true;
            }
            if(ie->id==S1AP_ProtocolIE_ID_id_E_RABToBeSetupListHOReq) {
                ogs_assert(OGS_ASN_LIST_COUNT(ie->value.choice.E_RABToBeSetupListHOReq)==member_count);
                for(j=0;j<member_count;j++) {
                    S1AP_E_RABToBeSetupItemHOReqIEs_t *item=OGS_ASN_LIST_GET(ie->value.choice.E_RABToBeSetupListHOReq,j);
                    S1AP_E_RABToBeSetupItemHOReq_t *b=item->value.choice.E_RABToBeSetupItemHOReq;unsigned k;
                    for(k=0;k<member_count;k++)if(members[k].ebi==b->e_RAB_ID)break;
                    ogs_assert(k<member_count && !(seen&(1u<<k)) && b->e_RABlevelQosParameters && b->e_RABlevelQosParameters->qCI==(k==2 ? 9 : k ? 1 : 5));
                    if(k==1) {
                        uint64_t ul,dl,ul_mbr,dl_mbr;S1AP_GBR_QosInformation_t *g=b->e_RABlevelQosParameters->gbrQosInformation;ogs_assert(g);
                        ogs_assert(!asn_INTEGER2uint64(&g->e_RAB_GuaranteedBitrateUL,&ul) && !asn_INTEGER2uint64(&g->e_RAB_GuaranteedBitrateDL,&dl));
                        ogs_assert(!asn_INTEGER2uint64(&g->e_RAB_MaximumBitrateUL,&ul_mbr) && !asn_INTEGER2uint64(&g->e_RAB_MaximumBitrateDL,&dl_mbr));
                        if(test_original_sip) {
                            ogs_nas_eps_quality_of_service_t encoded={0};eps_qos_build(&encoded,1,dl_mbr,ul_mbr,dl,ul);
                            ogs_assert(members[k].received_eps_qos.length && encoded.length==members[k].received_eps_qos.length &&
                                !memcmp(&encoded.qci,&members[k].received_eps_qos.qci,encoded.length));
                        } else ogs_assert(ul==64000 && dl==64000 && ul_mbr==80000 && dl_mbr==80000);
                    }
                    ogs_assert(ogs_asn_BIT_STRING_to_ip(&b->transportLayerAddress,&members[k].sgw_s1u_ip)==OGS_OK &&
                        members[k].sgw_s1u_ip.ipv4 && !members[k].sgw_s1u_ip.ipv6 && members[k].sgw_s1u_ip.addr==inet_addr(test_original_sip ? "172.30.182.11" : "127.0.0.6"));
                    ogs_asn_OCTET_STRING_to_uint32(&b->gTP_TEID,&members[k].sgw_s1u_teid);seen|=1u<<k;
                }
            }
        }
    }
    ogs_s1ap_free(&s);ogs_pkbuf_free(packet);ogs_assert(type && security && seen==((1u<<member_count)-1) && (eps.mme_ue_s1ap_id&0x80000000u) &&
        members[0].sgw_s1u_teid && members[1].sgw_s1u_teid && members[0].sgw_s1u_teid!=members[1].sgw_s1u_teid);
    for(i=0;i<member_count;i++) {
        ogs_assert(members[i].sgw_s1u_teid);
        for(j=0;j<i;j++)ogs_assert(members[i].sgw_s1u_teid!=members[j].sgw_s1u_teid);
    }
    eps.enb_ue_s1ap_id=70;
    if(getenv("N26_TEST_NR_TARGET_REJECT")) {
        packet=test_s1ap_build_handover_failure(&eps,S1AP_Cause_PR_radioNetwork,
            S1AP_CauseRadioNetwork_no_radio_resources_available_in_target_cell);
        ogs_assert(testenb_s1ap_send(s1,packet)==OGS_OK);
        fd.fd=ngap->sock->fd;fd.revents=0;ogs_assert(poll(&fd,1,12000)==1);packet=testgnb_ngap_read(ngap);
        ogs_assert(packet && ogs_ngap_decode(&n,packet)==OGS_OK && n.present==NGAP_NGAP_PDU_PR_unsuccessfulOutcome &&
            n.choice.unsuccessfulOutcome->procedureCode==NGAP_ProcedureCode_id_HandoverPreparation);
        ogs_ngap_free(&n);ogs_pkbuf_free(packet);testenb_s1ap_close(s1);
        fprintf(stderr,"NR_TARGET_CANCEL: real target S1 rejection, target rollback and source preparation failure received\n");
        return;
    }
    if(test_original_sip)sip_eps_publish(&eps,&session,"EPS_TARGET_PREPARED",false);
    ack=test_s1ap_build_handover_request_ack(&eps);ogs_assert(ogs_s1ap_decode(&s,ack)==OGS_OK);ogs_pkbuf_free(ack);
    {
        S1AP_HandoverRequestAcknowledge_t *r=s.choice.successfulOutcome->value.choice.HandoverRequestAcknowledge;
        for(i=0;i<OGS_ASN_LIST_COUNT(r->protocolIEs);i++) {
            S1AP_HandoverRequestAcknowledgeIEs_t *ie=OGS_ASN_LIST_GET(r->protocolIEs,i);
            if(ie->id==S1AP_ProtocolIE_ID_id_Target_ToSource_TransparentContainer) {
                OCTET_STRING_t *c=ie->value.choice.Target_ToSource_TransparentContainer;
                transparent_size=c->size;transparent=ogs_memdup(c->buf,c->size);
            }
            if(ie->id==S1AP_ProtocolIE_ID_id_E_RABAdmittedList)for(j=0;j<OGS_ASN_LIST_COUNT(ie->value.choice.E_RABAdmittedList);j++) {
                S1AP_E_RABAdmittedItemIEs_t *item=OGS_ASN_LIST_GET(ie->value.choice.E_RABAdmittedList,j);S1AP_E_RABAdmittedItem_t *b=item->value.choice.E_RABAdmittedItem;
                ogs_asn_free(&asn_DEF_S1AP_TransportLayerAddress,b->dL_transportLayerAddress);ogs_free(b->dL_transportLayerAddress);b->dL_transportLayerAddress=NULL;
                ogs_asn_free(&asn_DEF_S1AP_GTP_TEID,b->dL_gTP_TEID);ogs_free(b->dL_gTP_TEID);b->dL_gTP_TEID=NULL;
                ogs_asn_free(&asn_DEF_S1AP_TransportLayerAddress,b->uL_TransportLayerAddress);ogs_free(b->uL_TransportLayerAddress);b->uL_TransportLayerAddress=NULL;
                ogs_asn_free(&asn_DEF_S1AP_GTP_TEID,b->uL_GTP_TEID);ogs_free(b->uL_GTP_TEID);b->uL_GTP_TEID=NULL;
            }
        }
    }
    if(getenv("N26_TEST_NR_TARGET_PARTIAL")) {
        S1AP_HandoverRequestAcknowledge_t *r=s.choice.successfulOutcome->value.choice.HandoverRequestAcknowledge;
        S1AP_HandoverRequestAcknowledgeIEs_t *failed_ie=CALLOC(1,sizeof(*failed_ie));
        S1AP_E_RABFailedtoSetupItemHOReqAckIEs_t *failed=CALLOC(1,sizeof(*failed));bool removed=false;
        ogs_pkbuf_t *late_ack=NULL;
        ogs_assert(member_count==3);
        for(i=0;i<OGS_ASN_LIST_COUNT(r->protocolIEs);i++) {
            S1AP_HandoverRequestAcknowledgeIEs_t *ie=OGS_ASN_LIST_GET(r->protocolIEs,i);
            if(ie->id==S1AP_ProtocolIE_ID_id_E_RABAdmittedList) {
                S1AP_E_RABAdmittedList_t *list=ie->value.choice.E_RABAdmittedList;
                for(j=0;j<OGS_ASN_LIST_COUNT(list);j++) {
                    S1AP_E_RABAdmittedItemIEs_t *item=OGS_ASN_LIST_GET(list,j);
                    if(item->value.choice.E_RABAdmittedItem->e_RAB_ID==6) {
                        asn_sequence_del(list,j,0);ASN_STRUCT_FREE(asn_DEF_S1AP_E_RABAdmittedItemIEs,item);removed=true;break;
                    }
                }
                ogs_assert(OGS_ASN_LIST_COUNT(list)==2);
            }
        }
        ogs_assert(removed);
        failed_ie->id=S1AP_ProtocolIE_ID_id_E_RABFailedToSetupListHOReqAck;failed_ie->criticality=S1AP_Criticality_ignore;
        failed_ie->value.present=S1AP_HandoverRequestAcknowledgeIEs__value_PR_E_RABFailedtoSetupListHOReqAck;
        failed_ie->value.choice.E_RABFailedtoSetupListHOReqAck=ogs_asn_calloc_constructed(&asn_DEF_S1AP_E_RABFailedtoSetupListHOReqAck);
        failed->id=S1AP_ProtocolIE_ID_id_E_RABFailedtoSetupItemHOReqAck;failed->criticality=S1AP_Criticality_ignore;
        failed->value.present=S1AP_E_RABFailedtoSetupItemHOReqAckIEs__value_PR_E_RABFailedToSetupItemHOReqAck;
        failed->value.choice.E_RABFailedToSetupItemHOReqAck=CALLOC(1,sizeof(*failed->value.choice.E_RABFailedToSetupItemHOReqAck));
        failed->value.choice.E_RABFailedToSetupItemHOReqAck->e_RAB_ID=6;
        failed->value.choice.E_RABFailedToSetupItemHOReqAck->cause=CALLOC(1,sizeof(S1AP_Cause_t));
        failed->value.choice.E_RABFailedToSetupItemHOReqAck->cause->present=S1AP_Cause_PR_radioNetwork;
        failed->value.choice.E_RABFailedToSetupItemHOReqAck->cause->choice.radioNetwork=S1AP_CauseRadioNetwork_no_radio_resources_available_in_target_cell;
        ASN_SEQUENCE_ADD(failed_ie->value.choice.E_RABFailedtoSetupListHOReqAck,failed);ASN_SEQUENCE_ADD(r->protocolIEs,failed_ie);
        ack=ogs_s1ap_encode(&s);ogs_assert(ack);
        if(getenv("N26_TEST_NR_PARTIAL_LATE_ACK")){late_ack=ogs_pkbuf_copy(ack);ogs_assert(late_ack);}
        ogs_assert(testenb_s1ap_send(s1,ack)==OGS_OK);
        fprintf(stderr,"NR_TARGET_PARTIAL: actual S1 ACK admits IMS default/GBR and explicitly rejects ctnet EBI6\n");
        fd.fd=s1->sock->fd;fd.revents=0;ogs_assert(poll(&fd,1,12000)==1);packet=testenb_s1ap_read(s1);
        ogs_assert(packet && ogs_s1ap_decode(&s,packet)==OGS_OK && s.present==S1AP_S1AP_PDU_PR_initiatingMessage && s.choice.initiatingMessage->procedureCode==S1AP_ProcedureCode_id_UEContextRelease);
        ogs_s1ap_free(&s);ogs_pkbuf_free(packet);
        ogs_assert(testenb_s1ap_send(s1,test_s1ap_build_ue_context_release_complete(&eps))==OGS_OK);
        fprintf(stderr,"NR_TARGET_PARTIAL: actual target RAN release confirmed before member rollback\n");
        fd.fd=ngap->sock->fd;fd.revents=0;ogs_assert(poll(&fd,1,12000)==1);packet=testgnb_ngap_read(ngap);
        ogs_assert(packet && ogs_ngap_decode(&n,packet)==OGS_OK && n.present==NGAP_NGAP_PDU_PR_unsuccessfulOutcome && n.choice.unsuccessfulOutcome->procedureCode==NGAP_ProcedureCode_id_HandoverPreparation);
        ogs_ngap_free(&n);ogs_pkbuf_free(packet);
        if(late_ack) {
            ogs_assert(testenb_s1ap_send(s1,late_ack)==OGS_OK);ogs_msleep(200);
            fprintf(stderr,"NR_TARGET_PARTIAL: byte-identical old S1 admission replayed after confirmed aggregate source failure\n");
        }
        testenb_s1ap_close(s1);ogs_free(transparent);
        fprintf(stderr,"NR_TARGET_PARTIAL: source preparation failure after confirmed partial target release and rollback\n");
        return;
    }
    ack=ogs_s1ap_encode(&s);ogs_assert(transparent && transparent_size && testenb_s1ap_send(s1,ack)==OGS_OK);
    fd.fd=ngap->sock->fd;fd.revents=0;ogs_assert(poll(&fd,1,12000)==1);packet=testgnb_ngap_read(ngap);
    ogs_assert(packet && ogs_ngap_decode(&n,packet)==OGS_OK && n.present==NGAP_NGAP_PDU_PR_successfulOutcome &&
        n.choice.successfulOutcome->procedureCode==NGAP_ProcedureCode_id_HandoverPreparation);
    type=false;
    {
        NGAP_HandoverCommand_t *r=n.choice.successfulOutcome->value.choice.HandoverCommand;
        for(i=0;i<OGS_ASN_LIST_COUNT(r->protocolIEs);i++) {
            NGAP_HandoverCommandIEs_t *ie=OGS_ASN_LIST_GET(r->protocolIEs,i);
            if(ie->id==NGAP_ProtocolIE_ID_id_AMF_UE_NGAP_ID)ogs_assert(!asn_INTEGER2uint64(ie->value.choice.AMF_UE_NGAP_ID,&amf_id) && amf_id==source->amf_ue_ngap_id);
            if(ie->id==NGAP_ProtocolIE_ID_id_RAN_UE_NGAP_ID)ogs_assert(*ie->value.choice.RAN_UE_NGAP_ID==source->ran_ue_ngap_id);
            if(ie->id==NGAP_ProtocolIE_ID_id_HandoverType)type=*ie->value.choice.HandoverType==NGAP_HandoverType_fivegs_to_eps;
            if(ie->id==NGAP_ProtocolIE_ID_id_NASSecurityParametersFromNGRAN) {
                OCTET_STRING_t *c=ie->value.choice.NASSecurityParametersFromNGRAN;ogs_assert(c && c->size==1);
                count=(source->dl_count.i32&~255u)|c->buf[0];if(count<=source->dl_count.i32)count+=256;nas=true;
            }
            if(ie->id==NGAP_ProtocolIE_ID_id_TargetToSource_TransparentContainer) {
                OCTET_STRING_t *c=ie->value.choice.TargetToSource_TransparentContainer;
                ogs_assert(c && c->size==transparent_size && !memcmp(c->buf,transparent,transparent_size));container=true;
            }
        }
    }
    ogs_ngap_free(&n);ogs_pkbuf_free(packet);ogs_free(transparent);ogs_assert(type && nas && container && amf_id && count<0xffffff);
    eps.selected_int_algorithm=source->n26_eps_integrity;eps.selected_enc_algorithm=source->n26_eps_cipher;eps.nas.tsc=1;
    ogs_kdf_kasme_from_kamf_handover(source->kamf,count,eps.kasme);
    ogs_kdf_nas_eps(OGS_KDF_NAS_INT_ALG,eps.selected_int_algorithm,eps.kasme,eps.knas_int);
    ogs_kdf_nas_eps(OGS_KDF_NAS_ENC_ALG,eps.selected_enc_algorithm,eps.kasme,eps.knas_enc);
    ogs_kdf_kenb(eps.kasme,UINT32_MAX,kenb);ogs_kdf_nh_enb(eps.kasme,kenb,nh);ogs_kdf_nh_enb(eps.kasme,nh,next);
    ogs_assert(!memcmp(next,actual_nh,32));eps.dl_count.i32=count;eps.security_context_available=1;eps.mac_failed=0;
    eps.nas_eps_guti.nas_plmn_id=source->nas_5gs_guti.nas_plmn_id;
    eps.nas_eps_guti.mme_gid=((uint16_t)source->nas_5gs_guti.amf_id.region<<8)|source->nas_5gs_guti.amf_id.set1;
    eps.nas_eps_guti.mme_code=(source->nas_5gs_guti.amf_id.set2<<6)|source->nas_5gs_guti.amf_id.pointer;eps.nas_eps_guti.m_tmsi=source->nas_5gs_guti.m_tmsi;
    mapped_guti=eps.nas_eps_guti;
    /* The shared S1 fixture stores the 28-bit ECGI left-aligned in 32 bits.
     * Handover Notify must encode the same eNB as the prepared target. */
    eps.e_tai.plmn_id=eps.e_cgi.plmn_id=source->nr_tai.plmn_id;eps.e_tai.tac=test_original_sip ? 81 : 1;eps.e_cgi.cell_id=0x54f64010;
    fprintf(stderr,"NR_TARGET_COMMIT: independent received NAS sequence, own KAMF mapped EPS key and real target NH verified\n");
    eps_media_probe(tc,gtpu,(test_bearer_t *)ogs_list_last(&original->bearer_list),40000);
    if(test_original_sip)sip_eps_publish(&eps,&session,"EPS_NOTIFY_SENT",false);
    packet=test_s1ap_build_handover_notify(&eps);ogs_assert(testenb_s1ap_send(s1,packet)==OGS_OK);
    fd.fd=ngap->sock->fd;fd.revents=0;ogs_assert(poll(&fd,1,12000)==1);packet=testgnb_ngap_read(ngap);
    ogs_assert(packet && ogs_ngap_decode(&n,packet)==OGS_OK && n.present==NGAP_NGAP_PDU_PR_initiatingMessage &&
        n.choice.initiatingMessage->procedureCode==NGAP_ProcedureCode_id_UEContextRelease);
    ogs_ngap_free(&n);ogs_pkbuf_free(packet);
    if(test_original_sip)sip_eps_publish(&eps,&session,"EPS_COMMITTED",true);
    ogs_assert(testgnb_ngap_send(ngap,testngap_build_ue_context_release_complete(source))==OGS_OK);
    ogs_msleep(100);eps_media_probe(tc,gtpu,&members[0],41000);eps_media_probe(tc,gtpu,&members[1],40000);
    if(member_count==3)eps_media_probe(tc,gtpu,&members[2],41002);
    if(test_original_sip)fprintf(stderr,"ORIGINAL_SIP: target EPS default/GBR endpoints committed; real SIP/RTP review required\n");
    else fprintf(stderr,"NR_TARGET_COMMIT: original IP target EPS default and GBR media after source RAN release verified\n");
    packet=testemm_build_tau_request(&eps,true,OGS_NAS_EPS_UPDATE_TYPE_TA_UPDATING,true,false);
    ogs_assert(testenb_s1ap_send(s1,test_s1ap_build_uplink_nas_transport(&eps,packet))==OGS_OK);
    fd.fd=s1->sock->fd;fd.revents=0;ogs_assert(poll(&fd,1,12000)==1);packet=testenb_s1ap_read(s1);ogs_assert(packet);
    eps.emm_message_type=0;tests1ap_recv(&eps,packet);ogs_assert(!eps.mac_failed && eps.emm_message_type==OGS_NAS_EPS_TRACKING_AREA_UPDATE_ACCEPT);
    ogs_assert(eps.nas_eps_guti.m_tmsi && memcmp(&mapped_guti,&eps.nas_eps_guti,sizeof(mapped_guti)));
    ogs_assert(testenb_s1ap_send(s1,test_s1ap_build_uplink_nas_transport(&eps,testemm_build_tau_complete(&eps)))==OGS_OK);
    fprintf(stderr,"NR_TARGET_COMMIT: normal mapped EPS protected TAU accept verified\n");
    fprintf(stderr,"NR_TARGET_IDENTITY: new target MME GUTI received; protected TAU Complete sent\n");
    if(test_original_sip) {
        sip_external_eps_driver(tc,&eps,&session,s1,gtpu,true);
        testenb_s1ap_close(s1);nr_target_commit_drained=true;
        fprintf(stderr,"ORIGINAL_SIP: target normal EPS resource handling and ordinary final detach complete\n");return;
    }
    ogs_msleep(100);
    packet=test_s1ap_build_ue_context_release_request(&eps,S1AP_Cause_PR_radioNetwork,S1AP_CauseRadioNetwork_user_inactivity);
    ogs_assert(testenb_s1ap_send(s1,packet)==OGS_OK);fd.revents=0;ogs_assert(poll(&fd,1,12000)==1);packet=testenb_s1ap_read(s1);
    ogs_assert(packet && ogs_s1ap_decode(&s,packet)==OGS_OK && s.present==S1AP_S1AP_PDU_PR_initiatingMessage &&
        s.choice.initiatingMessage->procedureCode==S1AP_ProcedureCode_id_UEContextRelease);
    ogs_s1ap_free(&s);ogs_pkbuf_free(packet);ogs_assert(testenb_s1ap_send(s1,test_s1ap_build_ue_context_release_complete(&eps))==OGS_OK);
    ogs_msleep(100);service_count=eps.ul_count;packet=testemm_build_service_request(&eps);
    ogs_assert(testenb_s1ap_send(s1,test_s1ap_build_initial_ue_message(&eps,packet,S1AP_RRC_Establishment_Cause_mo_Data,true))==OGS_OK);
    fd.revents=0;ogs_assert(poll(&fd,1,12000)==1);packet=testenb_s1ap_read(s1);
    ogs_assert(packet && ogs_s1ap_decode(&s,packet)==OGS_OK && s.present==S1AP_S1AP_PDU_PR_initiatingMessage &&
        s.choice.initiatingMessage->procedureCode==S1AP_ProcedureCode_id_InitialContextSetup);
    {
        S1AP_InitialContextSetupRequest_t *r=s.choice.initiatingMessage->value.choice.InitialContextSetupRequest;bool key=false,bearers=false;
        ogs_kdf_kenb(eps.kasme,service_count,kenb);
        for(i=0;i<OGS_ASN_LIST_COUNT(r->protocolIEs);i++) {
            S1AP_InitialContextSetupRequestIEs_t *ie=OGS_ASN_LIST_GET(r->protocolIEs,i);
            if(ie->id==S1AP_ProtocolIE_ID_id_SecurityKey) {
                ogs_assert(ie->value.choice.SecurityKey->size==32 && !memcmp(kenb,ie->value.choice.SecurityKey->buf,32));key=true;
            }
            if(ie->id==S1AP_ProtocolIE_ID_id_E_RABToBeSetupListCtxtSUReq) {
                ogs_assert(OGS_ASN_LIST_COUNT(ie->value.choice.E_RABToBeSetupListCtxtSUReq)==member_count);bearers=true;
            }
        }
        ogs_assert(key && bearers);
    }
    ogs_s1ap_free(&s);tests1ap_recv(&eps,packet);ogs_assert(!eps.mac_failed);
    ogs_assert(testenb_s1ap_send(s1,test_s1ap_build_initial_context_setup_response(&eps))==OGS_OK);ogs_msleep(100);
    eps_media_probe(tc,gtpu,&members[0],41000);eps_media_probe(tc,gtpu,&members[1],40000);
    if(member_count==3)eps_media_probe(tc,gtpu,&members[2],41002);
    fprintf(stderr,"NR_TARGET_IDENTITY: same target GUTI Service Request, own derived AS key and original default/GBR media after idle recovery verified\n");
    if(getenv("N26_TEST_CONNECTED_ROUNDS")) {
        char *end;long rounds=strtol(getenv("N26_TEST_CONNECTED_ROUNDS"),&end,10);
        ogs_assert(!*end && rounds>=2 && rounds<=3 && member_count==3 && getenv("N26_TEST_POST_HO_REVERSE"));
        nr_connected_roundtrips_completed++;
        fprintf(stderr,"CONNECTED_MULTI: original dual-PDN roundtrip %u/%ld target TAU/new GUTI/idle recovery complete\n",nr_connected_roundtrips_completed,rounds);
        if(nr_connected_roundtrips_completed<(unsigned)rounds) {
            /* Continue with this target EPS UE, its own mapped KASME/NAS
             * counts, original PDN IPs/anchors and the same active AF.
             * No detach/reattach, fresh subscription or AF create here. */
            /* The source AS context now comes from the Service Request
             * above, whose own NAS count and resulting AS key we checked.
             * Do not derive the next NH chain from the first AKA's SMC. */
            amf_nas_source_smc_count=service_count;amf_nas_source_count_known=true;
            native_amf_target_wire_probe(tc,&eps,s1,gtpu,&members[1]);
            testenb_s1ap_close(s1);return;
        }
    }
    packet=testemm_build_detach_request(&eps,false,true,false);ogs_assert(testenb_s1ap_send(s1,test_s1ap_build_uplink_nas_transport(&eps,packet))==OGS_OK);
    for(i=0;i<5 && !released;i++) {
        fd.revents=0;ogs_assert(poll(&fd,1,12000)==1);packet=testenb_s1ap_read(s1);ogs_assert(packet && ogs_s1ap_decode(&s,packet)==OGS_OK && s.present==S1AP_S1AP_PDU_PR_initiatingMessage);
        released=s.choice.initiatingMessage->procedureCode==S1AP_ProcedureCode_id_UEContextRelease;ogs_s1ap_free(&s);
        if(released){ogs_pkbuf_free(packet);ogs_assert(accepted && testenb_s1ap_send(s1,test_s1ap_build_ue_context_release_complete(&eps))==OGS_OK);}
        else {eps.emm_message_type=0;tests1ap_recv(&eps,packet);ogs_assert(!eps.mac_failed && eps.emm_message_type==OGS_NAS_EPS_DETACH_ACCEPT);accepted=true;}
    }
    ogs_assert(accepted && released);ogs_msleep(100);testenb_s1ap_close(s1);nr_target_commit_drained=true;
    fprintf(stderr,"NR_TARGET_COMMIT: ordinary target EPS NAS detach and S1 release complete; protocol checkpoint\n");
    if(member_count==3)fprintf(stderr,"NR_REVERSE_DUAL: both original IPs, three EPS bearers, TAU/idle recovery and ordinary detach complete\n");
}
