/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Production S8 helper, actual IE codecs; pool/EBI allocation is modeled.
 * Real PFCP confirmation/N16 provenance is a separate live wire subcase. */
#include "n26.h"
#include "n26-s8.h"
#include "policy.h"
#define CHECK(c) do {if(!(c)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c);return 1;}}while(0)
int __smf_log_domain;
static smf_context_t config;
static unsigned allocated,created,limit=16;
smf_context_t *__wrap_smf_self(void);
bool __wrap_smf_n26_prepare(smf_sess_t *sess);
ogs_pfcp_pdr_t *__wrap_ogs_pfcp_pdr_add(ogs_pfcp_sess_t *sess);
void __wrap_ogs_pfcp_pdr_remove(ogs_pfcp_pdr_t *pdr);
smf_context_t *__wrap_smf_self(void){return &config;}
bool __wrap_smf_n26_prepare(smf_sess_t *sess){return sess->n26;}
ogs_pfcp_pdr_t *__wrap_ogs_pfcp_pdr_add(ogs_pfcp_sess_t *sess)
{
    ogs_pfcp_pdr_t *p;if(allocated>=limit)return NULL;
    p=ogs_calloc(1,sizeof(*p));p->id=10+created++;p->teid=1000+p->id;p->sess=sess;
    sess->pdr_id_pool.avail--;allocated++;ogs_list_add(&sess->pdr_list,p);return p;
}
void __wrap_ogs_pfcp_pdr_remove(ogs_pfcp_pdr_t *p)
{
    p->sess->pdr_id_pool.avail++;allocated--;ogs_list_remove(&p->sess->pdr_list,p);ogs_free(p->dnn);ogs_free(p);
}
static char *encode_ie(uint8_t type,const ogs_tlv_octet_t *t)
{
    uint8_t bytes[128];uint16_t size=htobe16(t->len);char *out;int length;
    ogs_assert(t->len+4<=sizeof(bytes));bytes[0]=type;memcpy(bytes+1,&size,2);bytes[3]=0;memcpy(bytes+4,t->data,t->len);
    length=ogs_base64_encoded_size(t->len+4);out=ogs_malloc(length);ogs_base64_encode_from_buffer(out,length,bytes,t->len+4);return out;
}
static ogs_pkbuf_t *decode_ie(const char *text,uint8_t type,size_t size)
{
    uint8_t bytes[128];int count;uint16_t length;ogs_pkbuf_t *p;
    if(!text)return NULL;
    count=ogs_base64_decode_to_buffer(bytes,sizeof(bytes),text);
    if(count!=(int)(size+4) || bytes[0]!=type || bytes[3])return NULL;
    memcpy(&length,bytes+1,2);if(be16toh(length)!=size)return NULL;
    p=ogs_pkbuf_alloc(NULL,size);ogs_pkbuf_put_data(p,bytes+4,size);return p;
}
#include "n26-s8.inc"
static int qos_cache_test(void)
{
    const char *default_json="{\"qfi\":1,\"qosRules\":\"AQ==\",\"qosFlowProfile\":{\"5qi\":5,\"arp\":{\"priorityLevel\":1,\"preemptCap\":\"NOT_PREEMPT\",\"preemptVuln\":\"NOT_PREEMPTABLE\"}}}";
    const char *voice_json="{\"qfi\":2,\"qosRules\":\"Ag==\",\"qosFlowProfile\":{\"5qi\":1,\"arp\":{\"priorityLevel\":2,\"preemptCap\":\"NOT_PREEMPT\",\"preemptVuln\":\"NOT_PREEMPTABLE\"},\"gbrQosFlowInfo\":{\"maxFbrDl\":\"80 Kbps\",\"maxFbrUl\":\"80 Kbps\",\"guaFbrDl\":\"64 Kbps\",\"guaFbrUl\":\"64 Kbps\"}}}";
    OpenAPI_list_t *current=OpenAPI_list_create(),*changes=OpenAPI_list_create(),*release=OpenAPI_list_create(),*next;
    cJSON *json=cJSON_Parse(default_json);OpenAPI_qos_flow_setup_item_t *f=OpenAPI_qos_flow_setup_item_parseFromJSON(json);
    CHECK(f);OpenAPI_list_add(current,f);cJSON_Delete(json);
    json=cJSON_Parse(voice_json);f=OpenAPI_qos_flow_setup_item_parseFromJSON(json);CHECK(f);OpenAPI_list_add(current,f);cJSON_Delete(json);
    json=cJSON_Parse("{\"qfi\":2}");OpenAPI_list_add(release,OpenAPI_qos_flow_release_request_item_parseFromJSON(json));cJSON_Delete(json);
    next=smf_visited_qos_merge(current,NULL,release);CHECK(next && next->count==1 && current->count==2);CLEAR_QOS_FLOWS_SETUP_LIST(next);
    json=cJSON_Parse("{\"qfi\":2}");OpenAPI_list_add(changes,OpenAPI_qos_flow_add_modify_request_item_parseFromJSON(json));cJSON_Delete(json);
    next=smf_visited_qos_merge(current,changes,NULL);CHECK(next && next->count==2);
    f=next->last->data;CHECK(f->qfi==2 && f->qos_flow_profile && f->qos_flow_profile->gbr_qos_flow_info &&
        ogs_sbi_bitrate_from_string(f->qos_flow_profile->gbr_qos_flow_info->gua_fbr_dl)==64000);CLEAR_QOS_FLOWS_SETUP_LIST(next);
    CHECK(!smf_visited_qos_merge(current,changes,release));
    OpenAPI_list_add(changes,OpenAPI_qos_flow_add_modify_request_item_copy(NULL,changes->first->data));
    CHECK(!smf_visited_qos_merge(current,changes,NULL) && current->count==2);
    CLEAR_QOS_FLOWS_ADD_MOD_REQUEST_LIST(changes);CLEAR_QOS_FLOWS_REL_REQUEST_LIST(release);
    release=OpenAPI_list_create();json=cJSON_Parse("{\"qfi\":1}");OpenAPI_list_add(release,OpenAPI_qos_flow_release_request_item_parseFromJSON(json));cJSON_Delete(json);
    CHECK(!smf_visited_qos_merge(current,NULL,release) && current->count==2);
    CLEAR_QOS_FLOWS_REL_REQUEST_LIST(release);CLEAR_QOS_FLOWS_SETUP_LIST(current);return 0;
}
int main(void)
{
    ogs_pkbuf_config_t buffers;smf_sess_t home={0},visited={0};smf_bearer_t b[2];
    ogs_pfcp_pdr_t nr[2];ogs_pfcp_far_t far[2];ogs_pfcp_qer_t qer[2];ogs_pfcp_node_t node={0};
    OpenAPI_list_t *info,*bad;OpenAPI_lnode_t *entry;smf_n26_s8_delta_t *delta;uint8_t qfi[16]={0};unsigned i;
    memset(b,0,sizeof(b));memset(nr,0,sizeof(nr));memset(far,0,sizeof(far));memset(qer,0,sizeof(qer));
    ogs_core_initialize();ogs_pkbuf_default_init(&buffers);ogs_pkbuf_default_create(&buffers);
    ogs_log_install_domain(&__smf_log_domain,"smf",OGS_LOG_WARN);config.n26=true;
    CHECK(qos_cache_test()==0);
    home.id=1;home.n26=true;home.policy_n7=true;home.session.session_type=OGS_PDU_SESSION_TYPE_IPV4;home.pfcp_node=&node;
    home.vsmf_pdu_session_uri=(char *)"http://visited/session";home.local_ul_teid=100;home.pfcp.pdr_id_pool.avail=12;node.up_function_features.ftup=1;
    for(i=0;i<2;i++) {
        b[i].id=40+i;b[i].sess_id=1;b[i].ebi=5+i;b[i].qfi=1+i;b[i].ul_pdr=&nr[i];b[i].ul_far=&far[i];b[i].qer=&qer[i];
        nr[i].id=1+i;nr[i].src_if=OGS_PFCP_INTERFACE_ACCESS;nr[i].src_if_type=OGS_PFCP_3GPP_INTERFACE_TYPE_N9_FOR_ROAMING;
        nr[i].f_teid_len=9;nr[i].f_teid.ipv4=1;nr[i].f_teid.addr=htobe32(0x7f00001b);nr[i].f_teid.teid=100;nr[i].dnn=(char *)"ims";
        far[i].id=1+i;far[i].dst_if=OGS_PFCP_INTERFACE_CORE;qer[i].id=1+i;qer[i].qfi=1+i;
        b[i].qos.index=i ? 1 : 5;b[i].qos.arp.priority_level=i ? 2 : 1;
        b[i].qos.arp.pre_emption_capability=b[i].qos.arp.pre_emption_vulnerability=OGS_5GC_PRE_EMPTION_DISABLED;
        if(i){b[i].qos.gbr.uplink=b[i].qos.gbr.downlink=64000;b[i].qos.mbr.uplink=b[i].qos.mbr.downlink=80000;}
        ogs_list_add(&home.bearer_list,&b[i]);
    }
    limit=1;CHECK(!smf_n26_s8_prepare(&home,NULL));CHECK(!allocated && !b[0].n26_s8_pdr && !b[1].n26_s8_pdr && home.pfcp.pdr_id_pool.avail==12);
    limit=16;CHECK(smf_n26_s8_prepare(&home,NULL));CHECK(allocated==2 && !smf_n26_s8_assigned(&home));
    CHECK(!smf_n26_s8_eps_info(&home,false));
    for(i=0;i<2;i++) {
        ogs_pfcp_pdr_t *p=b[i].n26_s8_pdr;
        CHECK(p && p->src_if==OGS_PFCP_INTERFACE_ACCESS && p->src_if_type==OGS_PFCP_3GPP_INTERFACE_TYPE_S5_S8_U &&
            p->far==&far[i] && p->qer==&qer[i] && !p->qfi && !p->num_of_flow && p->f_teid.ch && p->f_teid.chid);
        memset(&p->f_teid,0,sizeof(p->f_teid));p->f_teid_len=9;p->f_teid.ipv4=1;p->f_teid.addr=htobe32(0x7f00001b);p->f_teid.teid=300+i;
    }
    CHECK(smf_n26_s8_assigned(&home));CHECK(home.local_ul_teid==100 && nr[0].f_teid.teid==100 && nr[1].f_teid.teid==100);
    CHECK(b[0].pgw_s5u_teid==300 && b[1].pgw_s5u_teid==301);
    info=smf_n26_s8_eps_info(&home,false);CHECK(info && info->count==2);
    visited.h_smf_uri=(char *)"http://home/pdu-sessions";visited.n26=true;qfi[5]=1;qfi[6]=2;
    delta=smf_n26_s8_delta_new(&visited,info,qfi);CHECK(delta && !visited.n26_home_eps_mask);
    bad=OpenAPI_list_create();entry=info->first;
    OpenAPI_list_add(bad,OpenAPI_eps_bearer_info_copy(NULL,entry->data));OpenAPI_list_add(bad,OpenAPI_eps_bearer_info_copy(NULL,entry->data));
    CHECK(!smf_n26_s8_delta_new(&visited,bad,qfi) && !visited.n26_home_eps_mask);smf_n26_s8_free_info(bad);
    smf_n26_s8_free_info(info);smf_n26_s8_delta_publish(&visited,delta);
    CHECK(visited.n26_home_eps_mask==((1u<<5)|(1u<<6)) && visited.n26_home_eps_qfi[6]==2 &&
        be32toh(visited.n26_home_eps_up[6].teid)==301 && visited.n26_home_eps_qos[6].ul_gbr==64000 && visited.n26_home_eps_qos[6].dl_mbr==80000);
    info=smf_n26_s8_eps_info(&home,false);qfi[6]=1;CHECK(!smf_n26_s8_delta_new(&visited,info,qfi));
    CHECK(visited.n26_home_eps_qfi[6]==2 && be32toh(visited.n26_home_eps_up[6].teid)==301);smf_n26_s8_free_info(info);
    {
        ogs_gtp2_tlv_pdn_connection_t pdn={0};ogs_gtp2_ambr_t ambr={0};ogs_gtp2_tft_t rule={0};
        ogs_nas_mapped_eps_bearer_contexts_t mapped={0};uint8_t buffer[512],qos_bytes[2][GTP2_BEARER_QOS_LEN],tft[OGS_GTP2_MAX_TRAFFIC_FLOW_TEMPLATE];unsigned voice;
        pdn.presence=1;pdn.linked_eps_bearer_id.presence=1;pdn.linked_eps_bearer_id.u8=5;
        ambr.uplink=ambr.downlink=htobe32(1000);pdn.aggregate_maximum_bit_rate.presence=1;
        pdn.aggregate_maximum_bit_rate.data=&ambr;pdn.aggregate_maximum_bit_rate.len=sizeof(ambr);
        for(i=0;i<2;i++) {
            ogs_gtp2_tlv_bearer_context_t *member=&pdn.bearer_contexts[i];member->presence=member->eps_bearer_id.presence=member->bearer_level_qos.presence=1;
            member->eps_bearer_id.u8=5+i;ogs_gtp2_build_bearer_qos(&member->bearer_level_qos,&visited.n26_home_eps_qos[5+i],qos_bytes[i],sizeof(qos_bytes[i]));
        }
        rule.code=OGS_GTP2_TFT_CODE_CREATE_NEW_TFT;rule.num_of_packet_filter=1;rule.pf[0].direction=OGS_FLOW_BIDIRECTIONAL;
        rule.pf[0].content.num_of_component=1;rule.pf[0].content.length=2;
        rule.pf[0].content.component[0].type=OGS_PACKET_FILTER_PROTOCOL_IDENTIFIER_NEXT_HEADER_TYPE;rule.pf[0].content.component[0].proto=17;
        pdn.bearer_contexts[1].tft.presence=1;CHECK(ogs_gtp2_build_tft(&pdn.bearer_contexts[1].tft,&rule,tft,sizeof(tft))>0);
        CHECK(smf_n26_s8_mapped_pdn(&pdn,&mapped,buffer,sizeof(buffer)) && mapped.buffer==buffer && mapped.length>16 && buffer[0]==0x50);
        voice=3+((unsigned)buffer[1]<<8)+buffer[2];CHECK(voice+13<mapped.length && buffer[voice]==0x60 && buffer[voice+3]==0x52 &&
            buffer[voice+4]==1 && buffer[voice+5]==5 && !memcmp(buffer+voice+6,(uint8_t[]){1,0x42,0x42,0x40,0x40},5) &&
            buffer[voice+11]==3 && buffer[voice+12]==pdn.bearer_contexts[1].tft.len && !memcmp(buffer+voice+13,tft,pdn.bearer_contexts[1].tft.len));
        pdn.bearer_contexts[1].eps_bearer_id.u8=5;CHECK(!smf_n26_s8_mapped_pdn(&pdn,&mapped,buffer,sizeof(buffer)) && !mapped.length);pdn.bearer_contexts[1].eps_bearer_id.u8=6;
        pdn.bearer_contexts[1].tft.presence=0;CHECK(!smf_n26_s8_mapped_pdn(&pdn,&mapped,buffer,sizeof(buffer)) && !mapped.length);pdn.bearer_contexts[1].tft.presence=1;
        CHECK(!smf_n26_s8_mapped_pdn(&pdn,&mapped,buffer,4) && !mapped.length);
    }
    {
        smf_bearer_t vb=b[0];ogs_pkbuf_t *context;ogs_gtp2_tlv_pdn_connection_t decoded;
        ogs_list_init(&visited.bearer_list);ogs_list_add(&visited.bearer_list,&vb);
        visited.n26_home_info=true;visited.psi=5;visited.session.session_type=OGS_PDU_SESSION_TYPE_IPV4;
        visited.session.name=(char *)"ims";visited.paa.addr=htobe32(0x0a380002);
        visited.session.ambr.uplink=visited.session.ambr.downlink=1000000;
        visited.n26_home_c.ipv4=1;visited.n26_home_c.addr=htobe32(0x7f000018);visited.n26_home_c.teid=htobe32(33);
        visited.n26_home_c.interface_type=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C;
        CHECK(!smf_n26_s8_visited_context(&visited)); /* Never silently drop the mapped GBR member. */
        visited.n26_home_eps_mask=1u<<5;
        context=smf_n26_s8_visited_context(&visited);CHECK(context && ogs_gtp2_n26_unpack_pdn(&decoded,context)==OGS_OK);
        CHECK(decoded.linked_eps_bearer_id.u8==5 && decoded.bearer_contexts[0].s5_s8_u_pgw_f_teid.len==9 &&
            !memcmp(decoded.bearer_contexts[0].s5_s8_u_pgw_f_teid.data,&visited.n26_home_eps_up[5],9));
        ogs_pkbuf_free(context);visited.n26_home_eps_qfi[5]=0;CHECK(!smf_n26_s8_visited_context(&visited));
    }
    for(i=0;i<2;i++){__wrap_ogs_pfcp_pdr_remove(b[i].n26_s8_pdr);ogs_freeaddrinfo(b[i].pgw_s5u_addr);}
    CHECK(!allocated && home.pfcp.pdr_id_pool.avail==12);
    ogs_pkbuf_default_destroy();ogs_core_terminate();puts("PASS normal S8 ownership: atomic pool failure, no unconfirmed export, distinct EPS TEIDs, live N9 unchanged, owned N16 cache and duplicate/invalid QFI rejection");return 0;
}
