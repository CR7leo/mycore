/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Real AMF gNB/UE/RAN/session pools and NGAP/SBI codecs. The authorized UE data,
 * SMF 201s and SCTP send are explicit component fixtures, not live
 * subscription/security establishment, target RRC or end-to-end handover. */
#include "n26-target-context.h"
#include "n26-mapped.h"
#include "amf-mapped-normal-vectors.h"
#include "ngap-path.h"
#include "metrics.h"
int detached_component_main(void);
int __wrap_ngap_send_to_ran_ue(ran_ue_t *ran,ogs_pkbuf_t *packet);
#define main detached_component_main
#include "amf-target-plan-test.c"
#undef main

static amf_gnb_t *gnb;
static ogs_pkbuf_t *sent;
static bool mapped_normal;
int __wrap_ngap_send_to_ran_ue(ran_ue_t *ran,ogs_pkbuf_t *packet)
{
    ogs_assert(!sent && ran->gnb_id==gnb->id);sent=packet;return OGS_OK;
}

static int install_normal_mapping(amf_ue_t *ue)
{
    ogs_gtp2_n26_mm_context_t eps={0},original;amf_n26_mapped_t *m,*fallback;unsigned i;
    eps.ksi=1;eps.ncc=2;eps.nh_present=true;eps.integrity_algorithm=2;eps.cipher_algorithm=0;eps.eps_context_type=1;
    eps.ue_capability_len=eps.nr_capability_len=2;eps.ue_capability[0]=eps.nr_capability[0]=0xe0;
    eps.ue_capability[1]=eps.nr_capability[1]=0x60;
    for(i=0;i<32;i++){eps.kasme[i]=i;eps.nh[i]=i+32;}
    original=eps;
    amf_self()->num_of_integrity_order=2;amf_self()->integrity_order[0]=2;amf_self()->integrity_order[1]=1;
    amf_self()->num_of_ciphering_order=2;amf_self()->ciphering_order[0]=2;amf_self()->ciphering_order[1]=0;
    m=amf_n26_mapped_new(&eps,amf_self());CHECK(m && !memcmp(&eps,&original,sizeof(eps)));
    CHECK(m->nia==2 && m->nea==2 && m->ksi==1 && m->eps_ncc==2);
    CHECK(!memcmp(m->kamf,fixture_kamf,sizeof(fixture_kamf)));
    CHECK(!memcmp(m->knas_int,fixture_knas_int,sizeof(fixture_knas_int)));
    CHECK(!memcmp(m->knas_enc,fixture_knas_enc,sizeof(fixture_knas_enc)));
    CHECK(!memcmp(m->temporary_kgnb,fixture_temporary_kgnb,sizeof(fixture_temporary_kgnb)));
    CHECK(!memcmp(m->next_nh,fixture_next_nh,sizeof(fixture_next_nh)));
    CHECK(!memcmp(m->nasc,fixture_nasc,sizeof(fixture_nasc)));
    eps.nr_capability_len=0;original=eps;
    fallback=amf_n26_mapped_new(&eps,amf_self());CHECK(fallback && !memcmp(&eps,&original,sizeof(eps)));
    CHECK(fallback->nr_ea==0xe0 && fallback->nr_ia==0x60 && !memcmp(fallback->nasc,fixture_nasc,sizeof(fixture_nasc)));
    amf_n26_mapped_free(fallback);
    ue->security_context_available=0;CHECK(amf_n26_mapped_install(ue,m));
    CHECK(ue->n26_mapped==m && ue->nhcc==1 && ue->dl_count==1 && ue->ul_count.i32==0);
    CHECK(!memcmp(ue->nh,fixture_next_nh,sizeof(ue->nh)) && !memcmp(ue->kgnb,fixture_temporary_kgnb,sizeof(ue->kgnb)));
    return 0;
}

static int ready_plan(amf_n26_target_plan_t *p)
{
    unsigned i;ogs_sbi_message_t m={0};OpenAPI_sm_context_created_data_t d={0};
    OpenAPI_snssai_t slice={0};OpenAPI_ref_to_binary_data_t binary={0};
    m.res_status=201;m.SmContextCreatedData=&d;m.num_of_part=1;
    slice.sst=1;slice.sd=(char *)"000000";d.s_nssai=&slice;d.is_pdu_session_id=true;
    d.ho_state=OpenAPI_ho_state_PREPARING;d.n2_sm_info_type=OpenAPI_n2_sm_info_type_PDU_RES_SETUP_REQ;
    binary.content_id=(char *)OGS_SBI_CONTENT_NGAP_SM_ID;d.n2_sm_info=&binary;m.part[0].content_id=binary.content_id;
    for(i=0;i<2;i++) {
        m.http.location=i ? (char *)"http://127.0.0.4:7777/nsmf-pdusession/v1/sm-contexts/ho-2-8-test" :
            (char *)"http://127.0.0.4:7777/nsmf-pdusession/v1/sm-contexts/ho-1-7-test";
        d.pdu_session_id=i ? 3 : 5;m.part[0].pkbuf=n2_fixture(!i,i ? 7 : 5,i ? 9 : 5);
        CHECK(m.part[0].pkbuf && amf_n26_target_created(p,i,&m));ogs_pkbuf_free(m.part[0].pkbuf);
    }
    CHECK(amf_n26_target_phase(p)==AMF_N26_TARGET_READY);return 0;
}

#include "amf-target-ran-fixture.inc"

static int exercise_context(unsigned mode,ogs_sbi_client_t *client)
{
    amf_n26_handover_request_t input;amf_n26_target_plan_t *plan=plan_input_fixture(true,&input);
    amf_n26_target_context_t *c;amf_ue_t *ue;ran_ue_t *ran;amf_sess_t *s;
    ogs_sbi_client_t *clients[]={client,client};unsigned i,before=amf_sess_available();
    ogs_ngap_message_t decoded={0};ogs_pkbuf_t *packet,*container;NGAP_HandoverRequest_t *request;
    bool sessions=false,type=false,transparent=false,ambr=false,security=false,nasc=false,nsci=false;
    CHECK(plan && !ready_plan(plan));
    input.target_gnb_id=gnb->gnb_id;input.target_gnb_bits=gnb->gnb_id_length;input.target_tac=1;
    input.transparent=ogs_pkbuf_alloc(NULL,18);CHECK(input.transparent);
    ogs_pkbuf_put_data(input.transparent,"source-rrc-fixture",18);
    ran=ran_ue_add(gnb,INVALID_UE_NGAP_ID);CHECK(ran);ran->saved.nr_tai.plmn_id=input.target_plmn;ran->saved.nr_tai.tac.v=1;
    ue=amf_ue_add(ran);CHECK(ue);amf_ue_associate_ran_ue(ue,ran);
    amf_ue_set_supi(ue,(char *)"imsi-460880000021319");ue->home_plmn_id=input.home_plmn;
    ue->security_context_available=1;ue->nas.ue.ksi=ue->nas.amf.ksi=1;memset(ue->nh,0x5a,sizeof(ue->nh));ue->nhcc=2;
    ue->nas.ue.tsc=ue->nas.amf.tsc=1;
    ue->ue_security_capability.nr_ea=ue->ue_security_capability.nr_ia=0x60;
    if(mapped_normal)CHECK(!install_normal_mapping(ue));
    ue->ue_ambr.uplink=1000000;ue->ue_ambr.downlink=2000000;
    ue->allowed_nssai.num_of_s_nssai=1;ue->allowed_nssai.s_nssai[0].sst=1;ue->allowed_nssai.s_nssai[0].sd.v=0;
    ue->num_of_slice=1;ue->slice[0].s_nssai.sst=1;ue->slice[0].s_nssai.sd.v=0;ue->slice[0].num_of_session=2;
    ue->slice[0].session[0].name=ogs_strdup("ims");ue->slice[0].session[1].name=ogs_strdup("ctnet");
    ue->slice[0].num_of_session=1;
    CHECK(!amf_n26_target_context_bind(ue,ran,&input,plan,clients,19));
    CHECK(!ue->n26_target && !ogs_list_count(&ue->sess_list) && amf_sess_available()==before);
    ue->slice[0].num_of_session=2;
    c=amf_n26_target_context_bind(ue,ran,&input,plan,clients,19);CHECK(c);
    CHECK(!ran->source_ue_id && ogs_list_count(&ue->sess_list)==2 && before-amf_sess_available()==2);
    CHECK(amf_sess_find_by_psi(ue,5) && amf_sess_find_by_psi(ue,3) && !amf_sess_find_by_psi(ue,1));
    ogs_list_for_each(&ue->sess_list,s)CHECK(!s->access_owner && s->sm_context.client==client);
    for(i=0;i<input.pdn_count;i++)ogs_pkbuf_free(input.pdn[i]);
    ogs_pkbuf_free(input.transparent);
    /* Production dispatcher must use the standalone target branch, without a
     * fabricated NGAP source UE. Only the SCTP transport is modeled. */
    CHECK(ngap_send_handover_request(ue)==OGS_OK && sent);
    CHECK(amf_n26_target_context_phase(c)==AMF_N26_TARGET_NGAP_SENT);
    CHECK(ogs_ngap_decode(&decoded,sent)==OGS_OK);ogs_pkbuf_free(sent);sent=NULL;
    CHECK(decoded.present==NGAP_NGAP_PDU_PR_initiatingMessage);
    request=decoded.choice.initiatingMessage->value.choice.HandoverRequest;CHECK(request);
    for(i=0;i<(unsigned)OGS_ASN_LIST_COUNT(request->protocolIEs);i++) {
        NGAP_HandoverRequestIEs_t *ie=OGS_ASN_LIST_GET(request->protocolIEs,i);
        if(ie->id==NGAP_ProtocolIE_ID_id_HandoverType)type=*ie->value.choice.HandoverType==NGAP_HandoverType_eps_to_5gs;
        if(ie->id==NGAP_ProtocolIE_ID_id_UEAggregateMaximumBitRate) {
            uint64_t ul=0,dl=0;NGAP_UEAggregateMaximumBitRate_t *a=ie->value.choice.UEAggregateMaximumBitRate;
            CHECK(!asn_INTEGER2uint64(&a->uEAggregateMaximumBitRateUL,&ul));
            CHECK(!asn_INTEGER2uint64(&a->uEAggregateMaximumBitRateDL,&dl));ambr=ul==1000000 && dl==2000000;
        }
        if(ie->id==NGAP_ProtocolIE_ID_id_SecurityContext) {
            NGAP_SecurityContext_t *sec=ie->value.choice.SecurityContext;
            security=sec->nextHopChainingCount==(mapped_normal ? 0 : 2) && sec->nextHopNH.size==sizeof(ue->nh) &&
                !memcmp(sec->nextHopNH.buf,mapped_normal ? fixture_temporary_kgnb : ue->nh,sizeof(ue->nh));
        }
        if(ie->id==NGAP_ProtocolIE_ID_id_NASC) {
            OCTET_STRING_t *value=ie->value.choice.NAS_PDU;
            nasc=value && value->size==sizeof(fixture_nasc) && !memcmp(value->buf,fixture_nasc,sizeof(fixture_nasc));
        }
        if(ie->id==NGAP_ProtocolIE_ID_id_NewSecurityContextInd) {
            nsci=ie->value.choice.NewSecurityContextInd && *ie->value.choice.NewSecurityContextInd==NGAP_NewSecurityContextInd_true;
        }
        if(ie->id==NGAP_ProtocolIE_ID_id_PDUSessionResourceSetupListHOReq) {
            NGAP_PDUSessionResourceSetupListHOReq_t *list=ie->value.choice.PDUSessionResourceSetupListHOReq;
            CHECK(OGS_ASN_LIST_COUNT(list)==2);
            CHECK(((NGAP_PDUSessionResourceSetupItemHOReq_t *)OGS_ASN_LIST_GET(list,0))->pDUSessionID==5);
            CHECK(((NGAP_PDUSessionResourceSetupItemHOReq_t *)OGS_ASN_LIST_GET(list,1))->pDUSessionID==3);sessions=true;
        }
        if(ie->id==NGAP_ProtocolIE_ID_id_SourceToTarget_TransparentContainer) {
            OCTET_STRING_t *t=ie->value.choice.SourceToTarget_TransparentContainer;
            transparent=t->size==18 && !memcmp(t->buf,"source-rrc-fixture",18);
        }
    }
    CHECK(type && sessions && transparent && ambr && security && (!mapped_normal || (nasc && nsci)));
    if(mapped_normal)CHECK(ue->dl_count==1 && ue->ul_count.i32==0 && ue->nhcc==1);
    ogs_ngap_free(&decoded);
    CHECK(ngap_send_handover_request(ue)==OGS_ERROR && !sent);
    packet=ack_packet(ran,mode);CHECK(packet && ogs_ngap_decode(&decoded,packet)==OGS_OK);ogs_pkbuf_free(packet);
    CHECK(!amf_n26_target_context_ack(c,gnb,decoded.choice.successfulOutcome->value.choice.HandoverRequestAcknowledge,18));
    CHECK(amf_n26_target_context_phase(c)==AMF_N26_TARGET_NGAP_SENT && ran->ran_ue_ngap_id==INVALID_UE_NGAP_ID);
    if(!mode) {
        CHECK(amf_n26_target_context_ack(c,gnb,decoded.choice.successfulOutcome->value.choice.HandoverRequestAcknowledge,19));
        CHECK(amf_n26_target_context_phase(c)==AMF_N26_TARGET_RAN_ADMITTED && ran->ran_ue_ngap_id==77);
        ogs_ngap_free(&decoded);
        for(i=0;i<2;i++) {
            ogs_sbi_request_t *update=amf_n26_target_context_ack_request(c,i,19);ogs_sbi_message_t m={0};ogs_pkbuf_t *part;
            CHECK(update && ogs_sbi_parse_request(&m,update)==OGS_OK);
            CHECK(m.SmContextUpdateData && m.SmContextUpdateData->ho_state==OpenAPI_ho_state_PREPARED &&
                m.SmContextUpdateData->n2_sm_info_type==OpenAPI_n2_sm_info_type_HANDOVER_REQ_ACK);
            CHECK(m.h.uri && strstr(m.h.uri,i ? "ho-2-8-test/modify" : "ho-1-7-test/modify"));
            part=ogs_sbi_find_part_by_content_id(&m,m.SmContextUpdateData->n2_sm_info->content_id);CHECK(part && part->len);
            ogs_sbi_message_free(&m);ogs_sbi_request_free(update);
        }
        CHECK(!amf_n26_target_context_ack_request(c,0,18));
        container=amf_n26_target_context_container_copy(c);CHECK(container && container->len==18);
        ogs_pkbuf_free(container);
    } else {
        CHECK(!amf_n26_target_context_ack(c,gnb,decoded.choice.successfulOutcome->value.choice.HandoverRequestAcknowledge,19));
        CHECK(amf_n26_target_context_phase(c)==AMF_N26_TARGET_CONTEXT_UNKNOWN && ran->ran_ue_ngap_id==INVALID_UE_NGAP_ID);
        CHECK(!amf_n26_target_context_ack_request(c,0,19) && !amf_n26_target_context_container_copy(c));
        CHECK(amf_n26_target_ref(plan,0) && amf_n26_target_ref(plan,1) && ogs_list_count(&ue->sess_list)==2);
        ogs_ngap_free(&decoded);
    }
    /* Pool teardown is not a claim of remote resource cancellation. */
    amf_ue_remove(ue);ran_ue_remove(ran);CHECK(amf_sess_available()==before);
    return 0;
}

int main(int argc,char **argv)
{
    const char *args[]={"amf-target-context",NULL};ogs_sockaddr_t *addr=NULL;ogs_sbi_client_t *client;
    ogs_sock_t transport={0};ogs_socknode_t listener={0};
    const char *normal_mode=ogs_env_get("N26_TEST_MAPPED_NORMAL");
    mapped_normal=normal_mode && !strcmp(normal_mode,"1");
    CHECK(argc==2 && ogs_app_initialize(NULL,argv[1],args)==OGS_OK);
    /* Match amf_initialize(): local defaults provide the metrics spec pool
     * capacity and SBI/protocol timer durations before subsystem creation. */
    CHECK(ogs_app_parse_local_conf("amf")==OGS_OK);
    CHECK(ogs_app()->metrics.max_specs>0);
    amf_metrics_init();ogs_sbi_context_init(OpenAPI_nf_type_AMF);amf_context_init();
    CHECK(__amf_log_domain>0 && OGS_LOG_DOMAIN==__amf_log_domain);
    /* GTP codecs use their own library domain. Initialize their context without
     * opening a socket or starting N26/protocol transactions. */
    ogs_gtp_context_init(1);
    /* Socket identity only: no socket(), bind(), listen() or connect(). The
     * existing shared-listener classification avoids stream poll registration. */
    listener.sock=&transport;ogs_list_add(&amf_self()->ngap_list,&listener);
    CHECK(ogs_getaddrinfo(&addr,AF_INET,"127.0.0.2",38412,0)==OGS_OK);
    gnb=amf_gnb_add(&transport,addr);CHECK(gnb);addr=NULL;
    CHECK(amf_gnb_set_gnb_id(gnb,0x4000,22)==OGS_OK);
    ogs_plmn_id_build(&gnb->plmn_id,460,88,2);gnb->state.ng_setup_success=true;gnb->rat_type=OpenAPI_rat_type_NR;
    gnb->max_num_of_ostreams=4;
    gnb->num_of_supported_ta_list=1;gnb->supported_ta_list[0].tac.v=1;gnb->supported_ta_list[0].num_of_bplmn_list=1;
    gnb->supported_ta_list[0].bplmn_list[0].plmn_id=gnb->plmn_id;
    gnb->supported_ta_list[0].bplmn_list[0].num_of_s_nssai=1;
    gnb->supported_ta_list[0].bplmn_list[0].s_nssai[0].sst=1;gnb->supported_ta_list[0].bplmn_list[0].s_nssai[0].sd.v=0;
    amf_self()->served_guami[0].plmn_id=gnb->plmn_id;amf_self()->num_of_served_guami=1;
    amf_self()->num_of_served_tai=1;amf_self()->served_tai[0].list2.type=OGS_TAI2_TYPE;
    amf_self()->served_tai[0].list2.num=1;amf_self()->served_tai[0].list2.tai[0].plmn_id=gnb->plmn_id;
    amf_self()->served_tai[0].list2.tai[0].tac.v=1;
    CHECK(ogs_getaddrinfo(&addr,AF_INET,"127.0.0.4",7777,0)==OGS_OK);
    client=ogs_sbi_client_add(OpenAPI_uri_scheme_http,NULL,0,addr,NULL);ogs_freeaddrinfo(addr);CHECK(client);
    CHECK(!exercise_context(0,client));CHECK(!exercise_context(1,client));CHECK(!exercise_context(2,client));
    CHECK(!ogs_list_count(&gnb->ran_ue_list));
    amf_gnb_remove(gnb);ogs_list_remove(&amf_self()->ngap_list,&listener);
    amf_context_final();ogs_gtp_context_final();ogs_sbi_context_final();amf_metrics_final();ogs_app_terminate();
    puts(mapped_normal ? "PASS normal mapped NAS component: independent positive vectors, normal capability default, temporary target parameters/NASC/NSCI in actual NGAP, complete PDN/QFI ACK path; live SMF/RAN NOT_RUN" :
        "PASS target-context component: actual UE/RAN/session pools, standalone EPS-to-5GS NGAP request, complete PDN/QFI admission and multipart ACK requests; live ingress/commit NOT_RUN");
    return 0;
}
