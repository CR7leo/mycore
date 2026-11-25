/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Actual normal NAS modification encoder/decoder and UE-wide EBI allocation.
 * No RAN/N4/HO or security-special traffic. */
#include "n26.h"
#include "gsm-build.h"
#include "gsmue-message.h"
#define CHECK(c) do {if(!(c)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c);return 1;}}while(0)
static smf_ue_t subscriber;static smf_sess_t session;
smf_ue_t *__wrap_smf_ue_find_by_id(ogs_pool_id_t id);
smf_sess_t *__wrap_smf_sess_find_by_id(ogs_pool_id_t id);
smf_ue_t *__wrap_smf_ue_find_by_id(ogs_pool_id_t id){return id==7 ? &subscriber : NULL;}
smf_sess_t *__wrap_smf_sess_find_by_id(ogs_pool_id_t id){return id==10 ? &session : NULL;}

static int nas_mapping(bool remove)
{
    ogs_pkbuf_t *packet=gsm_build_pdu_session_modification_command(&session,0,
        remove ? OGS_NAS_DELETE_NEW_QOS_FLOW_DESCRIPTION : OGS_NAS_CREATE_NEW_QOS_FLOW_DESCRIPTION);
    ogs_nas_5gs_message_t message={0};ogs_nas_5gs_pdu_session_modification_command_t *m;
    ogs_nas_qos_flow_description_t flow[OGS_NAS_MAX_NUM_OF_QOS_FLOW_DESCRIPTION];
    const uint8_t *raw;unsigned length,parameters,i,pos;bool qos=false,tft=false,associated=false;
    CHECK(packet && ogs_nas_5gsm_decode(&message,packet)==OGS_OK);
    m=&message.gsm.pdu_session_modification_command;
    CHECK(message.gsm.h.message_type==OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND &&
        (m->presencemask&OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND_MAPPED_EPS_BEARER_CONTEXTS_PRESENT) &&
        (m->presencemask&OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND_AUTHORIZED_QOS_FLOW_DESCRIPTIONS_PRESENT));
    raw=m->mapped_eps_bearer_contexts.buffer;CHECK(raw && raw[0]==0x60);
    length=((unsigned)raw[1]<<8)|raw[2];CHECK(length+3==m->mapped_eps_bearer_contexts.length);
    if(remove)CHECK(length==1 && raw[3]==0x80);
    else {
        CHECK(raw[3]>>6==1);parameters=raw[3]&15;CHECK(parameters==2);pos=4;
        for(i=0;i<parameters;i++) {
            unsigned kind,size;CHECK(pos+2<=length+3);kind=raw[pos++];size=raw[pos++];CHECK(pos+size<=length+3);
            if(kind==1) {
                const uint8_t expected[]={1,0x42,0x42,0x40,0x40};
                CHECK(size==sizeof(expected) && !memcmp(raw+pos,expected,size));qos=true;
            } else if(kind==3) {
                ogs_gtp2_tft_t decoded;ogs_tlv_octet_t encoded={0};encoded.presence=1;encoded.data=(void *)(raw+pos);encoded.len=size;
                CHECK(ogs_gtp2_parse_tft(&decoded,&encoded)==size && decoded.code==OGS_GTP2_TFT_CODE_CREATE_NEW_TFT && decoded.num_of_packet_filter==1);tft=true;
            } else CHECK(false);
            pos+=size;
        }
        CHECK(pos==length+3 && qos && tft);
    }
    memset(flow,0,sizeof(flow));CHECK(ogs_nas_parse_qos_flow_descriptions(flow,&m->authorized_qos_flow_descriptions)==1);
    CHECK(flow[0].identifier==2 && flow[0].code==(remove ? OGS_NAS_DELETE_NEW_QOS_FLOW_DESCRIPTION : OGS_NAS_CREATE_NEW_QOS_FLOW_DESCRIPTION));
    for(i=0;i<flow[0].num_of_parameter;i++)if(flow[0].param[i].identifier==OGS_NAX_QOS_FLOW_PARAMETER_ID_EPS_BEARER_IDENTITY) {
        CHECK(flow[0].param[i].len==1 && flow[0].param[i].qos_index==0x60);associated=true;
    }
    CHECK(associated==!remove);ogs_pkbuf_free(packet);return 0;
}
static int home_visited_roundtrip(smf_sess_t *visited,bool remove)
{
    ogs_pkbuf_t *home,*radio;ogs_nas_5gs_message_t decoded={0},ue={0};ogs_nas_mapped_eps_bearer_contexts_t *mapped;
    OpenAPI_qos_flow_add_modify_request_item_t add={0};OpenAPI_qos_flow_release_request_item_t del={0};
    ogs_nas_qos_flow_descriptions_t *qfd;char *encoded;int size;uint8_t malformed[SMF_N26_MAPPED_EPS_MAX_LEN];
    ogs_nas_mapped_eps_bearer_contexts_t invalid={0};ogs_pkbuf_t *old;
    session.nsmf_param.qos_flow_description_code=remove ? OGS_NAS_DELETE_NEW_QOS_FLOW_DESCRIPTION : OGS_NAS_CREATE_NEW_QOS_FLOW_DESCRIPTION;
    home=gsmue_build_pdu_session_modification_command(&session);CHECK(home && gsmue_decode_n1_sm_info(&decoded,home)==OGS_OK);
    CHECK(decoded.gsm.h.message_type==OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND &&
        decoded.gsm.pdu_session_modification_command.presencemask&OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND_MAPPED_EPS_BEARER_CONTEXTS_PRESENT);
    mapped=&decoded.gsm.pdu_session_modification_command.mapped_eps_bearer_contexts;
    if(!smf_n26_hr_cache_mapping(visited,mapped)) {
        unsigned j;fprintf(stderr,"HR mapping cache rejected length %u:",mapped->length);
        for(j=0;j<mapped->length && j<64;j++)fprintf(stderr," %02x",((uint8_t *)mapped->buffer)[j]);
        fputc('\n',stderr);CHECK(false);
    }
    CHECK(visited->h_smf_mapped_eps_bearer_contexts.buffer!=mapped->buffer &&
        !memcmp(visited->h_smf_mapped_eps_bearer_contexts.buffer,mapped->buffer,mapped->length));
    CHECK(remove ? !visited->n26_hr_mapped_context[6] : visited->n26_hr_mapped_context[6]!=NULL);
    if(!remove) {
        CHECK(mapped->length*2<=sizeof(malformed));memcpy(malformed,mapped->buffer,mapped->length);memcpy(malformed+mapped->length,mapped->buffer,mapped->length);
        invalid.buffer=malformed;invalid.length=mapped->length*2;old=visited->n26_hr_mapped_context[6];
        CHECK(!smf_n26_hr_cache_mapping(visited,&invalid) && visited->n26_hr_mapped_context[6]==old &&
            visited->h_smf_mapped_eps_bearer_contexts.length==mapped->length);
        malformed[0]=0x40;invalid.length=mapped->length;CHECK(!smf_n26_hr_cache_mapping(visited,&invalid) && visited->n26_hr_mapped_context[6]==old);
        malformed[0]=0x60;malformed[3]|=0x20;CHECK(!smf_n26_hr_cache_mapping(visited,&invalid) && visited->n26_hr_mapped_context[6]==old);
    }
    qfd=&decoded.gsm.pdu_session_modification_command.authorized_qos_flow_descriptions;
    CHECK(qfd->buffer && qfd->length);size=ogs_base64_encoded_size(qfd->length);encoded=ogs_malloc(size);
    CHECK(ogs_base64_encode_from_buffer(encoded,size,qfd->buffer,qfd->length)>0);
    if(remove) {
        del.qfi=2;del.qos_flow_description=encoded;visited->h_smf_qos_flows_rel_request_list=OpenAPI_list_create();
        OpenAPI_list_add(visited->h_smf_qos_flows_rel_request_list,&del);
    } else {
        add.qfi=2;add.is_ebi=true;add.ebi=6;add.qos_flow_description=encoded;visited->h_smf_qos_flows_add_mod_request_list=OpenAPI_list_create();
        OpenAPI_list_add(visited->h_smf_qos_flows_add_mod_request_list,&add);
    }
    radio=gsm_build_pdu_session_modification_command(visited,0,0);CHECK(radio && ogs_nas_5gsm_decode(&ue,radio)==OGS_OK);
    CHECK(ue.gsm.pdu_session_modification_command.presencemask&OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND_MAPPED_EPS_BEARER_CONTEXTS_PRESENT);
    CHECK(ue.gsm.pdu_session_modification_command.mapped_eps_bearer_contexts.length==mapped->length &&
        !memcmp(ue.gsm.pdu_session_modification_command.mapped_eps_bearer_contexts.buffer,mapped->buffer,mapped->length));
    OpenAPI_list_free(visited->h_smf_qos_flows_add_mod_request_list);visited->h_smf_qos_flows_add_mod_request_list=NULL;
    OpenAPI_list_free(visited->h_smf_qos_flows_rel_request_list);visited->h_smf_qos_flows_rel_request_list=NULL;
    ogs_free(encoded);ogs_pkbuf_free(radio);ogs_pkbuf_free(home);return 0;
}
int main(void)
{
    ogs_pkbuf_config_t config;smf_sess_t second={0};smf_bearer_t b[3],occupied[9];smf_pf_t pf={0};unsigned i;
    memset(b,0,sizeof(b));memset(occupied,0,sizeof(occupied));
    ogs_core_initialize();ogs_pkbuf_default_init(&config);ogs_pkbuf_default_create(&config);
    ogs_log_install_domain(&__smf_log_domain,"smf",OGS_LOG_WARN);ogs_log_install_domain(&__gsm_log_domain,"gsm",OGS_LOG_WARN);
    ogs_log_install_domain(&__ogs_nas_domain,"nas",OGS_LOG_WARN);ogs_log_install_domain(&__ogs_gtp_domain,"gtp",OGS_LOG_WARN);
    smf_self()->n26=true;session.id=10;session.smf_ue_id=7;session.n26=true;session.psi=5;session.s_nssai.sst=1;
    session.session.session_type=OGS_PDU_SESSION_TYPE_IPV4;session.session.ssc_mode=OGS_SSC_MODE_1;
    session.session.name=(char *)"ims";session.session.ambr.uplink=session.session.ambr.downlink=1000000;
    ogs_list_add(&subscriber.sess_list,&session);ogs_list_add(&subscriber.sess_list,&second);
    ogs_pool_create(&session.qfi_pool,4);ogs_pool_sequence_id_generate(&session.qfi_pool);
    for(i=0;i<2;i++) {
        b[i].id=40+i;b[i].sess_id=10;ogs_pool_alloc(&session.qfi_pool,&b[i].qfi_node);CHECK(b[i].qfi_node);b[i].qfi=*b[i].qfi_node;
        b[i].ebi=i ? 0 : 5;b[i].qos.index=i ? 1 : 5;b[i].qos.arp.priority_level=i ? 2 : 1;
        b[i].qos.gbr.uplink=b[i].qos.gbr.downlink=i ? 64000 : 0;b[i].qos.mbr.uplink=b[i].qos.mbr.downlink=i ? 80000 : 0;
        ogs_list_add(&session.bearer_list,&b[i]);
    }
    occupied[0].ebi=7;ogs_list_add(&second.bearer_list,&occupied[0]);
    pf.identifier=pf.precedence=1;pf.direction=OGS_FLOW_BIDIRECTIONAL;pf.bearer_id=b[1].id;pf.ipfw_rule.proto=17;
    ogs_list_add(&b[1].pf_list,&pf);ogs_list_add(&session.qos_flow_to_modify_list,&b[1].to_modify_node);
    CHECK(!b[1].ebi);CHECK(!nas_mapping(false));CHECK(b[0].ebi==5 && b[1].ebi==6 && occupied[0].ebi==7);
    CHECK(!nas_mapping(true));CHECK(b[1].ebi==6 && b[1].qfi==2);
    {
        smf_sess_t visited={0};visited.h_smf_uri=(char *)"http://home";visited.n26=true;visited.psi=5;
        session.vsmf_pdu_session_uri=(char *)"http://visited";
        CHECK(!home_visited_roundtrip(&visited,false));CHECK(!home_visited_roundtrip(&visited,true));
        OGS_NAS_CLEAR_DATA(&visited.h_smf_mapped_eps_bearer_contexts);session.vsmf_pdu_session_uri=NULL;
    }
    occupied[0].ebi=6;CHECK(!smf_n26_prepare(&session));occupied[0].ebi=7;
    /* Exhausting UE-wide identities cannot publish a partial replacement. */
    for(i=1;i<9;i++){occupied[i].ebi=7+i;ogs_list_add(&second.bearer_list,&occupied[i]);}
    b[2].id=42;b[2].sess_id=10;ogs_pool_alloc(&session.qfi_pool,&b[2].qfi_node);CHECK(b[2].qfi_node);b[2].qfi=*b[2].qfi_node;
    ogs_list_add(&session.bearer_list,&b[2]);CHECK(!smf_n26_prepare(&session) && !b[2].ebi && b[1].ebi==6 && b[0].ebi==5);
    for(i=0;i<3;i++)ogs_pool_free(&session.qfi_pool,b[i].qfi_node);
    ogs_pool_destroy(&session.qfi_pool);smf_self()->n26=false;ogs_pkbuf_default_destroy();ogs_core_terminate();
    puts("PASS NR GBR NAS mapped EPS QoS/TFT + QFI/EBI association, normal mapped delete and atomic UE-wide identity exhaustion");return 0;
}
