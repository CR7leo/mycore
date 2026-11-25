/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26.h"
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c); return 1; } } while(0)
int main(int argc,char **argv)
{
    ogs_pkbuf_config_t config; ogs_pkbuf_t *input,*packet,*transparent;
    ogs_gtp2_message_t *decoded; ogs_gtp2_forward_relocation_request_t *body;
    ogs_gtp2_n26_mm_context_t context; ogs_gtp2_f_teid_t sender={0};
    amf_ue_t ue={0}; amf_sess_t sess={0};
    NGAP_TargetID_t target={0}; NGAP_TargeteNB_ID_t *eps;
    uint8_t wire[9],expected[32]; char imsi[16],supi[24]; FILE *file; long size;
    CHECK(argc==2);
    ogs_core_initialize(); ogs_pkbuf_default_init(&config); ogs_pkbuf_default_create(&config);
    ogs_log_install_domain(&__amf_log_domain,"amf",OGS_LOG_WARN);
    ogs_log_install_domain(&__ogs_gtp_domain,"gtp",OGS_LOG_WARN);
    file=fopen(argv[1],"rb"); CHECK(file); CHECK(!fseek(file,0,SEEK_END)); size=ftell(file);
    CHECK(size>=12 && size<=OGS_MAX_SDU_LEN && !fseek(file,0,SEEK_SET));
    input=ogs_pkbuf_alloc(NULL,size); CHECK(fread(ogs_pkbuf_put(input,size),1,size,file)==size); fclose(file);
    decoded=ogs_calloc(1,sizeof(*decoded)); CHECK(ogs_gtp2_parse_msg(decoded,input)==OGS_OK);
    ogs_buffer_to_bcd(decoded->forward_relocation_request.imsi.data,decoded->forward_relocation_request.imsi.len,imsi);
    snprintf(supi,sizeof(supi),"imsi-%s",imsi); ue.supi=supi;
    sess.n26_eps_pdn=ogs_gtp2_n26_pack_pdn(&decoded->forward_relocation_request.mme_sgsn_amf_ue_eps_pdn_connections[0]); CHECK(sess.n26_eps_pdn);
    ogs_list_add(&ue.sess_list,&sess);
    ogs_free(decoded); ogs_pkbuf_free(input);
    target.present=NGAP_TargetID_PR_targeteNB_ID;
    target.choice.targeteNB_ID=eps=CALLOC(1,sizeof(*eps));
    eps->globalENB_ID=CALLOC(1,sizeof(*eps->globalENB_ID));
    eps->globalENB_ID->ngENB_ID=CALLOC(1,sizeof(*eps->globalENB_ID->ngENB_ID));
    eps->globalENB_ID->ngENB_ID->present=NGAP_NgENB_ID_PR_macroNgENB_ID;
    ogs_asn_uint32_to_BIT_STRING(0x54f64,20,&eps->globalENB_ID->ngENB_ID->choice.macroNgENB_ID);
    ogs_asn_buffer_to_OCTET_STRING((void *)"\x64\xf0\x88",3,&eps->globalENB_ID->pLMNIdentity);
    eps->selected_EPS_TAI=CALLOC(1,sizeof(*eps->selected_EPS_TAI));
    ogs_asn_buffer_to_OCTET_STRING((void *)"\x64\xf0\x88",3,&eps->selected_EPS_TAI->pLMNIdentity);
    ogs_asn_uint16_to_OCTET_STRING(1,&eps->selected_EPS_TAI->ePS_TAC);
    CHECK(amf_n26_pack_eps_target(&target,wire)); CHECK(wire[0]==1 && wire[4]==5 && wire[5]==0x4f && wire[6]==0x64);
    sender.ipv4=1; sender.addr=htobe32(0x7f000016); sender.teid=htobe32(12);
    sender.interface_type=OGS_GTP2_F_TEID_N26_AMF_GTP_C;
    ue.security_context_available=1; ue.n26_eps_int=2; ue.nas.amf.ksi=1;
    ue.dl_count=17; ue.ul_count.i32=11; memset(ue.kamf,0x51,sizeof(ue.kamf));
    ue.ue_security_capability.eutra_ea=ue.ue_security_capability.nr_ea=0xe0;
    ue.ue_security_capability.eutra_ia=ue.ue_security_capability.nr_ia=0x60;
    transparent=ogs_pkbuf_alloc(NULL,3); ogs_pkbuf_put_data(transparent,"RRC",3);
    packet=amf_n26_build_nr_relocation(&ue,&sender,wire,transparent); CHECK(packet && ue.dl_count==17);
    ogs_pkbuf_free(sess.n26_eps_pdn); sess.n26_eps_pdn=NULL; ogs_pkbuf_free(transparent);
    body=ogs_calloc(1,sizeof(*body));
    CHECK(ogs_tlv_parse_msg(body,&ogs_gtp2_tlv_desc_forward_relocation_request,packet,OGS_TLV_MODE_T1_L2_I1)==OGS_OK);
    CHECK(body->target_identification.len==9 && !memcmp(body->target_identification.data,wire,9));
    CHECK(body->mme_sgsn_amf_ue_eps_pdn_connections[0].bearer_contexts[1].presence);
    CHECK(ogs_gtp2_parse_n26_mm_context(&context,&body->mme_sgsn_amf_ue_mm_context)==OGS_OK);
    ogs_kdf_kasme_from_kamf_handover(ue.kamf,17,expected);
    CHECK(!memcmp(context.kasme,expected,32) && context.ul_count==11 && context.dl_count==17 && context.nh_present && context.ncc==2);
    CHECK(((uint8_t *)body->e_utran_transparent_container.data)[0]==3 && !memcmp((uint8_t *)body->e_utran_transparent_container.data+1,"RRC",3));
    ogs_free(body); ogs_pkbuf_free(packet); ASN_STRUCT_RESET(asn_DEF_NGAP_TargetID,&target);
    ogs_pkbuf_default_destroy(); ogs_core_terminate();
    puts("PASS NR relocation builder: target eNB, owned default/GBR metadata, connected COUNT/NH; no live handover acceptance"); return 0;
}
