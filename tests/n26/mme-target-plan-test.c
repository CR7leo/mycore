/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Actual GTP/S1 codecs; fixed source context and target SGW replies are models.
 * No live subscriber admission, N4/S11 preparation, handover or media claim. */
#include "n26-target.h"
#define CHECK(c) do {if(!(c)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c);return 1;}}while(0)
static unsigned responses,commits;static uint8_t last_cause;
int __wrap_ogs_n26_home_plmn(const char *imsi,ogs_plmn_id_t *out);
int __wrap_ogs_gtp_xact_update_tx(ogs_gtp_xact_t *xact,ogs_gtp2_header_t *h,ogs_pkbuf_t *packet);
int __wrap_ogs_gtp_xact_commit(ogs_gtp_xact_t *xact);
int __wrap_ogs_n26_home_plmn(const char *imsi,ogs_plmn_id_t *out)
{
    /* Explicit two-route fixture; production resolver uses configured HPLMNs. */
    if(!strcmp(imsi,"460880000031901")){ogs_plmn_id_build(out,460,88,2);return OGS_OK;}
    if(!strcmp(imsi,"460990000031901")){ogs_plmn_id_build(out,460,99,2);return OGS_OK;}
    return OGS_ERROR;
}
int __wrap_ogs_gtp_xact_update_tx(ogs_gtp_xact_t *xact,ogs_gtp2_header_t *h,ogs_pkbuf_t *packet)
{
    ogs_gtp2_forward_relocation_response_t *r=ogs_calloc(1,sizeof(*r));
    ogs_assert(h->type==OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE && h->teid==17);
    ogs_assert(ogs_tlv_parse_msg(r,&ogs_gtp2_tlv_desc_forward_relocation_response,packet,OGS_TLV_MODE_T1_L2_I1)==OGS_OK);
    ogs_assert(r->cause.presence && r->cause.data && r->cause.len>=2);
    last_cause=((ogs_gtp2_cause_t *)r->cause.data)->value;
    ogs_assert(last_cause!=OGS_GTP2_CAUSE_REQUEST_ACCEPTED && !r->sender_s_f_teid_for_control_plane.presence &&
        !r->e_utran_transparent_container.presence);
    responses++;ogs_free(r);ogs_pkbuf_free(packet);return OGS_OK;
}
int __wrap_ogs_gtp_xact_commit(ogs_gtp_xact_t *xact){commits++;return OGS_OK;}

static ogs_pkbuf_t *source_fixture(bool hr,bool reorder)
{
    ogs_gtp2_message_t *m=ogs_calloc(1,sizeof(*m));ogs_gtp2_forward_relocation_request_t *r=&m->forward_relocation_request;
    ogs_gtp2_f_teid_t sender={0},cp[2]={{0}},up[3]={{0}};ogs_gtp2_n26_mm_context_t security={0};
    ogs_gtp2_ambr_t ambr[2]={{0}};uint32_t address[2];
    uint8_t imsi[8],target[]={1,0x64,0xf0,0x88,5,0x4f,0x64,0,1},radio[]={3,0x40,3,0,0x11},cause[]={0,16};
    uint8_t mm[OGS_GTP2_N26_MM_CONTEXT_MAX_LEN],qos_bytes[3][GTP2_BEARER_QOS_LEN];
    uint8_t tft[]={0x21,0x31,0,5,0x30,17,0x40,0x9c,0x40};char apn[2][8];ogs_pkbuf_t *packet;
    unsigned i,j,n=0;int len;
    ogs_bcd_to_buffer(hr ? "460990000031901" : "460880000031901",imsi,&len);
    r->imsi.presence=1;r->imsi.data=imsi;r->imsi.len=len;
    sender.ipv4=1;sender.interface_type=OGS_GTP2_F_TEID_N26_AMF_GTP_C;sender.addr=htobe32(0x7f000016);sender.teid=htobe32(17);
    r->sender_s_f_teid_for_control_plane.presence=1;r->sender_s_f_teid_for_control_plane.data=&sender;r->sender_s_f_teid_for_control_plane.len=9;
    r->target_identification.presence=1;r->target_identification.data=target;r->target_identification.len=sizeof(target);
    r->selected_plmn_id.presence=1;r->selected_plmn_id.data=target+1;r->selected_plmn_id.len=3;
    r->e_utran_transparent_container.presence=1;r->e_utran_transparent_container.data=radio;r->e_utran_transparent_container.len=sizeof(radio);
    r->s1_ap_cause.presence=1;r->s1_ap_cause.data=cause;r->s1_ap_cause.len=sizeof(cause);
    security.ksi=1;security.eps_context_type=2;security.integrity_algorithm=2;security.nh_present=true;security.ncc=2;
    security.ue_capability_len=security.nr_capability_len=2;security.ue_capability[0]=security.nr_capability[0]=0xe0;
    security.ue_capability[1]=security.nr_capability[1]=0x60;memset(security.kasme,0x12,32);memset(security.nh,0x21,32);
    ogs_assert(ogs_gtp2_build_n26_mm_context(&r->mme_sgsn_amf_ue_mm_context,&security,mm,sizeof(mm))>0);
    for(i=0;i<2;i++) {
        ogs_gtp2_tlv_pdn_connection_t *p=&r->mme_sgsn_amf_ue_eps_pdn_connections[i];
        p->presence=p->apn.presence=p->linked_eps_bearer_id.presence=p->ipv4_address.presence=1;
        p->apn.data=apn[i];p->apn.len=ogs_fqdn_build(apn[i],i ? "ctnet" : "ims",i ? 5 : 3);
        p->linked_eps_bearer_id.u8=i ? 7 : 5;address[i]=htobe32((hr ? 0x0a3a0002 : 0x0a380002)+i);
        p->ipv4_address.data=&address[i];p->ipv4_address.len=4;
        cp[i].ipv4=1;cp[i].interface_type=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C;cp[i].teid=htobe32(100+i);
        cp[i].addr=htobe32(hr ? 0x7f000018 : 0x7f000004);
        p->pgw_s5_s8_ip_address_for_control_plane_or_pmip.presence=1;p->pgw_s5_s8_ip_address_for_control_plane_or_pmip.data=&cp[i];
        p->pgw_s5_s8_ip_address_for_control_plane_or_pmip.len=9;
        ambr[i].uplink=htobe32(1000*(i+1));ambr[i].downlink=htobe32(2000*(i+1));
        p->aggregate_maximum_bit_rate.presence=1;p->aggregate_maximum_bit_rate.data=&ambr[i];p->aggregate_maximum_bit_rate.len=sizeof(ambr[i]);
        for(j=0;j<(i ? 1u : 2u);j++,n++) {
            ogs_gtp2_tlv_bearer_context_t *b=&p->bearer_contexts[j];ogs_gtp2_bearer_qos_t q={0};
            b->presence=b->eps_bearer_id.presence=b->s5_s8_u_pgw_f_teid.presence=b->bearer_level_qos.presence=1;b->eps_bearer_id.u8=5+n;
            up[n].ipv4=1;up[n].interface_type=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U;up[n].teid=htobe32(300+n);
            up[n].addr=htobe32(hr ? 0x7f00001b : 0x7f000007);b->s5_s8_u_pgw_f_teid.data=&up[n];b->s5_s8_u_pgw_f_teid.len=9;
            q.qci=i ? 9 : j ? 1 : 5;q.priority_level=j ? 3 : 1;q.pre_emption_capability=1;q.pre_emption_vulnerability=1;
            if(j){q.ul_gbr=q.dl_gbr=64000;q.ul_mbr=q.dl_mbr=80000;b->tft.presence=1;b->tft.data=tft;b->tft.len=sizeof(tft);}
            ogs_gtp2_build_bearer_qos(&b->bearer_level_qos,&q,qos_bytes[n],sizeof(qos_bytes[n]));
        }
    }
    if(reorder) {
        ogs_gtp2_tlv_pdn_connection_t *p=&r->mme_sgsn_amf_ue_eps_pdn_connections[0];
        ogs_gtp2_tlv_bearer_context_t tmp=p->bearer_contexts[0];p->bearer_contexts[0]=p->bearer_contexts[1];p->bearer_contexts[1]=tmp;
    }
    m->h.type=OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE;packet=ogs_gtp2_build_msg(m);ogs_free(m);return packet;
}

static int check_s1(mme_n26_target_request_t *r)
{
    mme_n26_target_s1_bearer_t target[3]={{0}};ogs_pkbuf_t *packet;ogs_s1ap_message_t decoded={0};
    unsigned i,j,ebis[3]={6,7,5},seen=0;bool kind=false,security=false,capabilities=false,aggregate=false,radio=false;
    for(i=0;i<3;i++) {
        target[i].ebi=ebis[i];target[i].uplink.ipv4=1;target[i].uplink.interface_type=OGS_GTP2_F_TEID_S1_U_SGW_GTP_U;
        target[i].uplink.addr=htobe32(0x7f000006);target[i].uplink.teid=htobe32(900+ebis[i]);
    }
    CHECK(!mme_n26_target_s1_request(r,900,target,2));
    target[1].ebi=6;CHECK(!mme_n26_target_s1_request(r,900,target,3));target[1].ebi=7;
    target[1].uplink.teid=target[0].uplink.teid;CHECK(!mme_n26_target_s1_request(r,900,target,3));target[1].uplink.teid=htobe32(907);
    target[1].uplink.interface_type=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U;
    CHECK(!mme_n26_target_s1_request(r,900,target,3));target[1].uplink.interface_type=OGS_GTP2_F_TEID_S1_U_SGW_GTP_U;
    packet=mme_n26_target_s1_request(r,900,target,3);CHECK(packet && ogs_s1ap_decode(&decoded,packet)==OGS_OK);ogs_pkbuf_free(packet);
    CHECK(decoded.present==S1AP_S1AP_PDU_PR_initiatingMessage && decoded.choice.initiatingMessage->procedureCode==S1AP_ProcedureCode_id_HandoverResourceAllocation);
    {
        S1AP_HandoverRequest_t *request=decoded.choice.initiatingMessage->value.choice.HandoverRequest;
        for(i=0;i<OGS_ASN_LIST_COUNT(request->protocolIEs);i++) {
            S1AP_HandoverRequestIEs_t *ie=OGS_ASN_LIST_GET(request->protocolIEs,i);
            if(ie->id==S1AP_ProtocolIE_ID_id_HandoverType)kind=*ie->value.choice.HandoverType==S1AP_HandoverType_fivegs_to_eps;
            if(ie->id==S1AP_ProtocolIE_ID_id_SecurityContext)security=ie->value.choice.SecurityContext->nextHopChainingCount==2 &&
                ie->value.choice.SecurityContext->nextHopParameter.size==32 && !memcmp(ie->value.choice.SecurityContext->nextHopParameter.buf,r->security.nh,32);
            if(ie->id==S1AP_ProtocolIE_ID_id_UESecurityCapabilities)capabilities=
                ie->value.choice.UESecurityCapabilities->encryptionAlgorithms.size==2 &&
                ie->value.choice.UESecurityCapabilities->integrityProtectionAlgorithms.size==2 &&
                ie->value.choice.UESecurityCapabilities->encryptionAlgorithms.buf[0]==0xc0 &&
                ie->value.choice.UESecurityCapabilities->integrityProtectionAlgorithms.buf[0]==0xc0;
            if(ie->id==S1AP_ProtocolIE_ID_id_uEaggregateMaximumBitrate) {
                uint64_t ul,dl;CHECK(!asn_INTEGER2uint64(&ie->value.choice.UEAggregateMaximumBitrate->uEaggregateMaximumBitRateUL,&ul));
                CHECK(!asn_INTEGER2uint64(&ie->value.choice.UEAggregateMaximumBitrate->uEaggregateMaximumBitRateDL,&dl));aggregate=ul==3000000 && dl==6000000;
            }
            if(ie->id==S1AP_ProtocolIE_ID_id_Source_ToTarget_TransparentContainer)radio=ie->value.choice.Source_ToTarget_TransparentContainer->size==r->transparent->len &&
                !memcmp(ie->value.choice.Source_ToTarget_TransparentContainer->buf,r->transparent->data,r->transparent->len);
            if(ie->id==S1AP_ProtocolIE_ID_id_E_RABToBeSetupListHOReq) {
                CHECK(OGS_ASN_LIST_COUNT(ie->value.choice.E_RABToBeSetupListHOReq)==3);
                for(j=0;j<3;j++) {
                    S1AP_E_RABToBeSetupItemHOReqIEs_t *item=OGS_ASN_LIST_GET(ie->value.choice.E_RABToBeSetupListHOReq,j);
                    S1AP_E_RABToBeSetupItemHOReq_t *erab=item->value.choice.E_RABToBeSetupItemHOReq;
                    uint32_t teid;ogs_ip_t ip={0};CHECK(erab && erab->e_RAB_ID>=5 && erab->e_RAB_ID<=7 && !(seen&(1u<<erab->e_RAB_ID)));
                    seen|=1u<<erab->e_RAB_ID;ogs_asn_OCTET_STRING_to_uint32(&erab->gTP_TEID,&teid);
                    CHECK(teid==900+erab->e_RAB_ID);CHECK(ogs_asn_BIT_STRING_to_ip(&erab->transportLayerAddress,&ip)==OGS_OK && ip.ipv4 && ip.addr==htobe32(0x7f000006));
                    CHECK(erab->e_RABlevelQosParameters->qCI==(erab->e_RAB_ID==5 ? 5 : erab->e_RAB_ID==6 ? 1 : 9));
                    CHECK(erab->e_RABlevelQosParameters->allocationRetentionPriority->priorityLevel==(erab->e_RAB_ID==6 ? 3 : 1) &&
                        erab->e_RABlevelQosParameters->allocationRetentionPriority->pre_emptionCapability==0 &&
                        erab->e_RABlevelQosParameters->allocationRetentionPriority->pre_emptionVulnerability==0);
                    if(erab->e_RAB_ID==6) {
                        uint64_t gbr_ul,gbr_dl,mbr_ul,mbr_dl;S1AP_GBR_QosInformation_t *g=erab->e_RABlevelQosParameters->gbrQosInformation;CHECK(g);
                        CHECK(!asn_INTEGER2uint64(&g->e_RAB_GuaranteedBitrateUL,&gbr_ul) && !asn_INTEGER2uint64(&g->e_RAB_GuaranteedBitrateDL,&gbr_dl) &&
                            !asn_INTEGER2uint64(&g->e_RAB_MaximumBitrateUL,&mbr_ul) && !asn_INTEGER2uint64(&g->e_RAB_MaximumBitrateDL,&mbr_dl));
                        CHECK(gbr_ul==64000 && gbr_dl==64000 && mbr_ul==80000 && mbr_dl==80000);
                    }
                }
            }
        }
    }
    CHECK(kind && security && capabilities && aggregate && radio && seen==((1u<<5)|(1u<<6)|(1u<<7)));ogs_s1ap_free(&decoded);return 0;
}

static int exercise(bool hr,bool reorder)
{
    ogs_pkbuf_t *packet=source_fixture(hr,reorder);ogs_gtp2_message_t *m=ogs_calloc(1,sizeof(*m));
    mme_n26_target_request_t *r;ogs_gtp2_tlv_pdn_connection_t p;ogs_gtp2_f_teid_t f;uint8_t cause;ogs_gtp_xact_t xact={0};
    CHECK(packet && ogs_tlv_parse_msg(&m->forward_relocation_request,&ogs_gtp2_tlv_desc_forward_relocation_request,packet,OGS_TLV_MODE_T1_L2_I1)==OGS_OK);
    r=mme_n26_target_parse(&m->forward_relocation_request,&cause);CHECK(r && cause==OGS_GTP2_CAUSE_REQUEST_ACCEPTED);
    CHECK(r->pdn_count==2 && r->bearer_count==3 && r->home_routed==hr && r->target_enb_id==0x54f64 && r->target_tac==1);
    CHECK(ogs_plmn_id_mnc(&r->home_plmn)==(hr ? 99 : 88) && ogs_plmn_id_mnc(&r->target_plmn)==88);
    mme_n26_target_receive(&xact,&m->forward_relocation_request);CHECK(last_cause==OGS_GTP2_CAUSE_SERVICE_NOT_SUPPORTED);
    /* Only an admission/template component: no accepted target response. */
    {
        ogs_gtp2_tlv_pdn_connection_t *second=&m->forward_relocation_request.mme_sgsn_amf_ue_eps_pdn_connections[1];
        second->linked_eps_bearer_id.u8=5;second->bearer_contexts[0].eps_bearer_id.u8=5;
        CHECK(!mme_n26_target_parse(&m->forward_relocation_request,&cause));
        second->linked_eps_bearer_id.u8=7;second->bearer_contexts[0].eps_bearer_id.u8=7;
    }
    {
        ogs_gtp2_tlv_pdn_connection_t *first=&m->forward_relocation_request.mme_sgsn_amf_ue_eps_pdn_connections[0];
        unsigned voice=reorder ? 0 : 1;
        first->bearer_contexts[voice].tft.presence=0;
        CHECK(!mme_n26_target_parse(&m->forward_relocation_request,&cause));first->bearer_contexts[voice].tft.presence=1;
    }
    m->forward_relocation_request.mme_sgsn_amf_ue_eps_pdn_connections[0].bearer_contexts[1].s5_s8_u_pgw_f_teid=
        m->forward_relocation_request.mme_sgsn_amf_ue_eps_pdn_connections[0].bearer_contexts[0].s5_s8_u_pgw_f_teid;
    CHECK(!mme_n26_target_parse(&m->forward_relocation_request,&cause));
    /* Owned PDNs survive source packet mutation and release. */
    memset(packet->data,0,packet->len);ogs_free(m);ogs_pkbuf_free(packet);
    CHECK(ogs_gtp2_n26_unpack_pdn(&p,r->pdn[0])==OGS_OK && p.bearer_contexts[0].eps_bearer_id.u8==5 && p.bearer_contexts[1].eps_bearer_id.u8==6);
    memcpy(&f,p.pgw_s5_s8_ip_address_for_control_plane_or_pmip.data,9);CHECK(f.addr==htobe32(hr ? 0x7f000018 : 0x7f000004));
    memcpy(&f,p.bearer_contexts[1].s5_s8_u_pgw_f_teid.data,9);CHECK(f.addr==htobe32(hr ? 0x7f00001b : 0x7f000007) && be32toh(f.teid)==301);
    CHECK(p.bearer_contexts[1].tft.len==9 && p.bearer_contexts[1].tft.presence);
    {uint32_t address;memcpy(&address,p.ipv4_address.data,4);CHECK(address==htobe32(hr ? 0x0a3a0002 : 0x0a380002));}
    CHECK(!check_s1(r));mme_n26_target_free(r);return 0;
}
int main(void)
{
    ogs_pkbuf_config_t config;ogs_core_initialize();ogs_pkbuf_default_init(&config);ogs_pkbuf_default_create(&config);
    ogs_log_install_domain(&__mme_log_domain,"mme",OGS_LOG_WARN);ogs_log_install_domain(&__ogs_gtp_domain,"gtp",OGS_LOG_WARN);
    ogs_log_install_domain(&__ogs_s1ap_domain,"s1ap",OGS_LOG_WARN);
    CHECK(!exercise(false,false) && !exercise(true,false) && !exercise(false,true) && !exercise(true,true));
    CHECK(responses==4 && commits==4);ogs_pkbuf_default_destroy();ogs_core_terminate();
    puts("PASS reverse MME native/HR input and S1 preparation template component only; target SGW/context modeled, live N4/S11/HO/SIP NOT_RUN");return 0;
}
