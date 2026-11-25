/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Real HTTP/2 SMF/UPF stage subcases. The target N26/RAN control boundary
 * is an explicit fixture; no real target AMF/UE, HR or SIP-dialog claim. */
#include <curl/curl.h>
typedef struct native_http_result_s {
    uint8_t data[131072]; size_t size; char location[1024]; long status;
} native_http_result_t;
static size_t native_http_body(void *bytes,size_t size,size_t count,void *data)
{
    native_http_result_t *r=data; size_t length=size*count;
    if(length>sizeof(r->data)-r->size-1) return 0;
    memcpy(r->data+r->size,bytes,length); r->size+=length; r->data[r->size]=0; return length;
}
static size_t native_http_header(void *bytes,size_t size,size_t count,void *data)
{
    native_http_result_t *r=data; char *start=bytes,*end=start+size*count;
    if(end-start>9 && !strncasecmp(start,"location:",9)) {
        start+=9; while(start<end && (*start==' ' || *start=='\t')) start++;
        while(end>start && (end[-1]=='\r' || end[-1]=='\n')) end--;
        if((size_t)(end-start)>=sizeof(r->location)) return 0;
        memcpy(r->location,start,end-start); r->location[end-start]=0;
    }
    return size*count;
}
static void native_http_payload(const char *url,const void *body,size_t size,
        const char *type,native_http_result_t *r,const char *method)
{
    CURL *curl=curl_easy_init(); CURLcode result;
    char *content_type=ogs_msprintf("Content-Type: %s",type);
    struct curl_slist *headers=curl_slist_append(NULL,content_type);
    ogs_free(content_type);
    ogs_assert(curl && headers); memset(r,0,sizeof(*r));
    curl_easy_setopt(curl,CURLOPT_NOPROXY,"*");
    curl_easy_setopt(curl,CURLOPT_TIMEOUT_MS,6000L);
    curl_easy_setopt(curl,CURLOPT_HTTP_VERSION,CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE);
    curl_easy_setopt(curl,CURLOPT_HTTPHEADER,headers);
    curl_easy_setopt(curl,CURLOPT_URL,url);curl_easy_setopt(curl,CURLOPT_CUSTOMREQUEST,method);
    if(strcmp(method,"GET")) {
        curl_easy_setopt(curl,CURLOPT_POSTFIELDS,body);
        curl_easy_setopt(curl,CURLOPT_POSTFIELDSIZE_LARGE,(curl_off_t)size);
    }
    curl_easy_setopt(curl,CURLOPT_WRITEFUNCTION,native_http_body); curl_easy_setopt(curl,CURLOPT_WRITEDATA,r);
    curl_easy_setopt(curl,CURLOPT_HEADERFUNCTION,native_http_header); curl_easy_setopt(curl,CURLOPT_HEADERDATA,r);
    result=curl_easy_perform(curl);
    if(result==CURLE_OK) curl_easy_getinfo(curl,CURLINFO_RESPONSE_CODE,&r->status);
    curl_slist_free_all(headers); curl_easy_cleanup(curl);
    ogs_assert(result==CURLE_OK);
}
static void native_http_request(const char *url,const char *body,native_http_result_t *r)
{ native_http_payload(url,body,strlen(body),"application/json",r,"POST"); }
static uint8_t *native_bytes(uint8_t *data,size_t length,const void *needle,size_t size)
{
    size_t i;
    for(i=0;size<=length && i<=length-size;i++) if(!memcmp(data+i,needle,size)) return data+i;
    return NULL;
}
static ogs_pkbuf_t *native_response_part(native_http_result_t *r,
        const char *expected_state,const char *expected_type)
{
    uint8_t *line,*first,*second,*headers,*binary,*end; size_t delimiter_size;
    char delimiter[128]; ogs_pkbuf_t *packet; cJSON *json,*state,*type,*ref;
    line=native_bytes(r->data,r->size,"\r\n",2); ogs_assert(line);
    delimiter_size=(size_t)(line-r->data); ogs_assert(delimiter_size>2 && delimiter_size<sizeof(delimiter)-3);
    memcpy(delimiter,"\r\n",2); memcpy(delimiter+2,r->data,delimiter_size); delimiter_size+=2;
    first=native_bytes(r->data,r->size,"\r\n\r\n",4); ogs_assert(first); first+=4;
    second=native_bytes(first,r->size-(first-r->data),delimiter,delimiter_size); ogs_assert(second);
    json=cJSON_ParseWithLength((char *)first,second-first); ogs_assert(json);
    state=cJSON_GetObjectItemCaseSensitive(json,"hoState"); type=cJSON_GetObjectItemCaseSensitive(json,"n2SmInfoType");
    ref=cJSON_GetObjectItemCaseSensitive(json,"n2SmInfo");
    ogs_assert(cJSON_IsString(state) && !strcmp(state->valuestring,expected_state));
    ogs_assert(cJSON_IsString(type) && !strcmp(type->valuestring,expected_type));
    ref=cJSON_GetObjectItemCaseSensitive(ref,"contentId");
    ogs_assert(cJSON_IsString(ref) && !strcmp(ref->valuestring,OGS_SBI_CONTENT_NGAP_SM_ID));
    headers=second+delimiter_size;
    binary=native_bytes(headers,r->size-(headers-r->data),"\r\n\r\n",4); ogs_assert(binary); binary+=4;
    end=native_bytes(binary,r->size-(binary-r->data),delimiter,delimiter_size); ogs_assert(end && end>binary);
    packet=ogs_pkbuf_alloc(NULL,end-binary); ogs_assert(packet);
    memcpy(ogs_pkbuf_put(packet,end-binary),binary,end-binary);
    cJSON_Delete(json); return packet;
}
static void native_check_n2_transfer(ogs_pkbuf_t *packet,uint8_t qfi[2],ogs_ip_t *uplink_ip,uint32_t *uplink_teid,test_bearer_t *source)
{
    NGAP_PDUSessionResourceSetupRequestTransfer_t decoded={0};
    unsigned i,j; bool mapping=false,default_mapping=false,endpoint=false;
    uint64_t ul=0,dl=0;
    uint64_t expected[4]={80000,80000,64000,64000};
    if(test_original_sip) {
        const char *names[4]={"ul_mbr","dl_mbr","ul_gbr","dl_gbr"};
        char text[4096],ip[OGS_ADDRSTRLEN];size_t n;FILE *file;
        cJSON *root,*value;ogs_nas_eps_quality_of_service_t encoded={0};
        ogs_assert(source && source->received_qci==1 && source->sess && source->sess->ue_ip.ipv4);
        file=fopen("/tmp/n26-sip-fixed/authorized-qos.json","r");ogs_assert(file);
        n=fread(text,1,sizeof(text)-1,file);ogs_assert(!ferror(file) && feof(file));fclose(file);text[n]=0;
        root=cJSON_Parse(text);ogs_assert(root);
        value=cJSON_GetObjectItem(root,"operation");ogs_assert(cJSON_IsString(value) && getenv("N26_SIP_OPERATION") && !strcmp(value->valuestring,getenv("N26_SIP_OPERATION")));
        ogs_assert(inet_ntop(AF_INET,&source->sess->ue_ip.addr,ip,sizeof(ip)));
        value=cJSON_GetObjectItem(root,"ue_ip");ogs_assert(cJSON_IsString(value) && !strcmp(value->valuestring,ip));
        value=cJSON_GetObjectItem(root,"ebi");ogs_assert(cJSON_IsNumber(value) && value->valuedouble==source->ebi);
        value=cJSON_GetObjectItem(root,"qci");ogs_assert(cJSON_IsNumber(value) && value->valuedouble==1);
        for(i=0;i<4;i++) {
            value=cJSON_GetObjectItem(root,names[i]);
            ogs_assert(cJSON_IsNumber(value) && value->valuedouble>0 && value->valuedouble<=10000000000000.0);
            expected[i]=(uint64_t)value->valuedouble;ogs_assert((double)expected[i]==value->valuedouble);
        }
        ogs_assert(expected[2]<=expected[0] && expected[3]<=expected[1]);
        /* N2 retains policy bps precision. The protected source EPS NAS has
         * its own coarser representation; verify both, without a new rate constant. */
        eps_qos_build(&encoded,1,expected[1],expected[0],expected[3],expected[2]);
        ogs_assert(source->received_eps_qos.length && encoded.length==source->received_eps_qos.length &&
            !memcmp(&encoded.qci,&source->received_eps_qos.qci,encoded.length));
        cJSON_Delete(root);
    }
    ogs_assert(ogs_asn_decode(&asn_DEF_NGAP_PDUSessionResourceSetupRequestTransfer,&decoded,sizeof(decoded),packet)==OGS_OK);
    for(i=0;i<OGS_ASN_LIST_COUNT(decoded.protocolIEs);i++) {
        NGAP_PDUSessionResourceSetupRequestTransferIEs_t *ie=OGS_ASN_LIST_GET(decoded.protocolIEs,i);
        if(ie->id==NGAP_ProtocolIE_ID_id_UL_NGU_UP_TNLInformation) {
            NGAP_UPTransportLayerInformation_t *info=ie->value.choice.UPTransportLayerInformation;
            uint32_t teid=0;
            ogs_assert(info && info->present==NGAP_UPTransportLayerInformation_PR_gTPTunnel);
            ogs_asn_OCTET_STRING_to_uint32(&info->choice.gTPTunnel->gTP_TEID,&teid); ogs_assert(teid);
            ogs_assert(ogs_asn_BIT_STRING_to_ip(&info->choice.gTPTunnel->transportLayerAddress,uplink_ip)==OGS_OK);
            *uplink_teid=teid; endpoint=true;
        }
        if(ie->id==NGAP_ProtocolIE_ID_id_QosFlowSetupRequestList) {
            NGAP_QosFlowSetupRequestList_t *list=ie->value.choice.QosFlowSetupRequestList;
            unsigned seen=0; ogs_assert(list && OGS_ASN_LIST_COUNT(list)==2);
            for(j=0;j<OGS_ASN_LIST_COUNT(list);j++) {
                NGAP_QosFlowSetupRequestItem_t *item=OGS_ASN_LIST_GET(list,j);
                NGAP_NonDynamic5QIDescriptor_t *five;
                ogs_assert(item && item->e_RAB_ID && item->qosFlowIdentifier>=1 && item->qosFlowIdentifier<=2);
                ogs_assert(!(seen&(1u<<item->qosFlowIdentifier))); seen|=1u<<item->qosFlowIdentifier;
                ogs_assert(item->qosFlowLevelQosParameters && item->qosFlowLevelQosParameters->qosCharacteristics &&
                    item->qosFlowLevelQosParameters->qosCharacteristics->present==NGAP_QosCharacteristics_PR_nonDynamic5QI);
                five=item->qosFlowLevelQosParameters->qosCharacteristics->choice.nonDynamic5QI;
                if(five->fiveQI==1) {
                    NGAP_GBR_QosInformation_t *gbr=item->qosFlowLevelQosParameters->gBR_QosInformation;
                    ogs_assert(*item->e_RAB_ID!=5 && gbr);
                    ogs_assert(asn_INTEGER2uint64(&gbr->guaranteedFlowBitRateUL,&ul)==0 && ul==expected[2]);
                    ogs_assert(asn_INTEGER2uint64(&gbr->guaranteedFlowBitRateDL,&dl)==0 && dl==expected[3]);
                    ogs_assert(asn_INTEGER2uint64(&gbr->maximumFlowBitRateUL,&ul)==0 && ul==expected[0]);
                    ogs_assert(asn_INTEGER2uint64(&gbr->maximumFlowBitRateDL,&dl)==0 && dl==expected[1]);
                    if(test_original_sip)ogs_assert(*item->e_RAB_ID==source->ebi);
                    mapping=true;
                    qfi[1]=item->qosFlowIdentifier;
                } else {
                    ogs_assert(*item->e_RAB_ID==5 && five->fiveQI==5); default_mapping=true;
                    qfi[0]=item->qosFlowIdentifier;
                }
            }
        }
    }
    ogs_assert(mapping && default_mapping && endpoint && qfi[0]!=qfi[1]);
    ogs_asn_free(&asn_DEF_NGAP_PDUSessionResourceSetupRequestTransfer,&decoded);
    ogs_pkbuf_free(packet);
}
static void native_check_n2(native_http_result_t *r,uint8_t qfi[2],ogs_ip_t *uplink_ip,uint32_t *uplink_teid)
{
    native_check_n2_transfer(native_response_part(r,"PREPARING","PDU_RES_SETUP_REQ"),qfi,uplink_ip,uplink_teid,NULL);
}
/* A normal target transfer generated by the RAN test fixture, delivered at
 * the Nsmf boundary. This does not emulate a successful target AMF/N26 path. */
static void native_target_ack_cancel(const char *url,const uint8_t qfi[2],ogs_socknode_t *gtpu,native_http_result_t *r)
{
    NGAP_HandoverRequestAcknowledgeTransfer_t m={0}; NGAP_GTPTunnel_t *tunnel;
    NGAP_HandoverCommandTransfer_t command={0}; ogs_ip_t ip={0}; ogs_pkbuf_t *ack,*reply;
    const char *suffix="\r\n--native-target-ack--\r\n"; char *prefix; uint8_t *body; size_t size; unsigned i;
    m.dL_NGU_UP_TNLInformation=CALLOC(1,sizeof(*m.dL_NGU_UP_TNLInformation));
    m.dL_NGU_UP_TNLInformation->present=NGAP_UPTransportLayerInformation_PR_gTPTunnel;
    m.dL_NGU_UP_TNLInformation->choice.gTPTunnel=tunnel=CALLOC(1,sizeof(*tunnel));
    /* The fixture's actual radio socket can be .2; never advertise an
     * unbound hard-coded endpoint and misdiagnose the resulting timeout. */
    ogs_assert(gtpu && gtpu->addr && ogs_sockaddr_to_ip(gtpu->addr,NULL,&ip)==OGS_OK && ip.ipv4 && !ip.ipv6);
    fprintf(stderr,"SMF_NATIVE_TARGET_ACK_CANCEL: target DL endpoint[%u.%u.%u.%u] TEID[0x900]\n",
        ((uint8_t *)&ip.addr)[0],((uint8_t *)&ip.addr)[1],((uint8_t *)&ip.addr)[2],((uint8_t *)&ip.addr)[3]);
    ogs_assert(ogs_asn_ip_to_BIT_STRING(&ip,&tunnel->transportLayerAddress)==OGS_OK);
    ogs_asn_uint32_to_OCTET_STRING(0x900,&tunnel->gTP_TEID);
    m.qosFlowSetupResponseList=CALLOC(1,sizeof(*m.qosFlowSetupResponseList));
    for(i=0;i<2;i++) {
        NGAP_QosFlowItemWithDataForwarding_t *item=CALLOC(1,sizeof(*item));
        item->qosFlowIdentifier=qfi[i]; ASN_SEQUENCE_ADD(&m.qosFlowSetupResponseList->list,item);
    }
    ack=ogs_asn_encode(&asn_DEF_NGAP_HandoverRequestAcknowledgeTransfer,&m); ogs_assert(ack);
    prefix=ogs_msprintf("--native-target-ack\r\nContent-Type: application/json\r\n\r\n"
        "{\"n2SmInfo\":{\"contentId\":\"%s\"},\"n2SmInfoType\":\"HANDOVER_REQ_ACK\"}"
        "\r\n--native-target-ack\r\nContent-Id: %s\r\nContent-Type: application/vnd.3gpp.ngap\r\n\r\n",
        OGS_SBI_CONTENT_NGAP_SM_ID,OGS_SBI_CONTENT_NGAP_SM_ID);
    size=strlen(prefix)+ack->len+strlen(suffix); body=ogs_malloc(size);
    memcpy(body,prefix,strlen(prefix)); memcpy(body+strlen(prefix),ack->data,ack->len);
    memcpy(body+strlen(prefix)+ack->len,suffix,strlen(suffix));
    native_http_payload(url,body,size,"multipart/related; boundary=\"native-target-ack\"",r,"POST");
    fprintf(stderr,"SMF_NATIVE_TARGET_ACK_CANCEL: target ACK HTTP[%ld] QFI[%u,%u]\n",r->status,qfi[0],qfi[1]);
    ogs_assert(r->status==200); reply=native_response_part(r,"PREPARED","HANDOVER_CMD");
    ogs_assert(ogs_asn_decode(&asn_DEF_NGAP_HandoverCommandTransfer,&command,sizeof(command),reply)==OGS_OK);
    ogs_assert(!command.dLForwardingUP_TNLInformation);
    ogs_asn_free(&asn_DEF_NGAP_HandoverCommandTransfer,&command);
    ogs_pkbuf_free(reply); ogs_pkbuf_free(ack); ogs_free(body); ogs_free(prefix);
    fprintf(stderr,"SMF_NATIVE_TARGET_ACK_CANCEL: PREPARED handover command decoded; access commit NOT requested\n");
}
static void native_commit_media_probe(abts_case *tc,const char *url,const uint8_t qfi[2],
        const ogs_ip_t *uplink_ip,uint32_t uplink_teid,ogs_socknode_t *gtpu,
        test_bearer_t *voice,native_http_result_t *response)
{
    cJSON *json,*state,*up;
    test_sess_t *nr=ogs_malloc(sizeof(*nr)); test_bearer_t view;
    test_bearer_t *default_bearer=ogs_list_first(&voice->sess->bearer_list);
    const char *completed="{\"hoState\":\"COMPLETED\",\"ueLocation\":{\"nrLocation\":{"
        "\"tai\":{\"plmnId\":{\"mcc\":\"460\",\"mnc\":\"88\"},\"tac\":\"000001\"},"
        "\"ncgi\":{\"plmnId\":{\"mcc\":\"460\",\"mnc\":\"88\"},\"nrCellId\":\"000040001\"}}}}";
    native_http_request(url,completed,response);
    fprintf(stderr,"SMF_NATIVE_COMMIT: completed HTTP[%ld] bytes[%zu]\n",response->status,response->size);
    if(response->status!=200) fprintf(stderr,"SMF_NATIVE_COMMIT: error body[%.*s]\n",(int)response->size,(char *)response->data);
    ogs_assert(response->status==200);
    json=cJSON_ParseWithLength((char *)response->data,response->size); ogs_assert(json);
    state=cJSON_GetObjectItemCaseSensitive(json,"hoState");up=cJSON_GetObjectItemCaseSensitive(json,"upCnxState");
    ogs_assert(cJSON_IsString(state) && !strcmp(state->valuestring,"COMPLETED"));
    ogs_assert(cJSON_IsString(up) && !strcmp(up->valuestring,"ACTIVATED"));cJSON_Delete(json);
    /* Use the prepared endpoint and QFIs, not any replacement session/IP.
     * The target RAN is a test fixture; no UE NAS or SIP handover is claimed. */
    *nr=*voice->sess;nr->upf_n3_ip=*uplink_ip;nr->upf_n3_teid=uplink_teid;nr->gnb_n3_teid=0x900;
    ogs_assert(default_bearer);view=*default_bearer;view.sess=nr;view.qfi=qfi[0];
    eps_media_probe(tc,gtpu,&view,40010);
    fprintf(stderr,"SMF_NATIVE_COMMIT: original IP target NR default QFI media verified\n");
    view=*voice;view.sess=nr;view.qfi=qfi[1];
    eps_media_probe(tc,gtpu,&view,40000);
    fprintf(stderr,"SMF_NATIVE_COMMIT: original IP target NR GBR QFI media verified\n");
    if(getenv("N26_TEST_SOURCE_WIRE_CLEANUP")) {
        source_wire_finish();
        view=*default_bearer;view.sess=nr;view.qfi=qfi[0];eps_media_probe(tc,gtpu,&view,40010);
        view=*voice;view.sess=nr;view.qfi=qfi[1];eps_media_probe(tc,gtpu,&view,40000);
        fprintf(stderr,"N26_SOURCE_WIRE: original IP target NR default and GBR media after source cleanup verified\n");
        if(getenv("N26_TEST_TARGET_PDU_RELEASE")) {
            size_t length=strlen(url);char *release,*binding;char address[OGS_ADDRSTRLEN];ogs_time_t deadline;
            ogs_assert(inet_ntop(AF_INET,&nr->ue_ip.addr,address,sizeof(address)));
            binding=ogs_msprintf("http://127.0.0.15:7777/nbsf-management/v1/pcfBindings?ipv4Addr=%s",address);
            native_http_payload(binding,NULL,0,"application/json",response,"GET");ogs_assert(response->status==200);
            ogs_assert(length>7 && !strcmp(url+length-7,"/modify"));
            release=ogs_msprintf("%.*s/release",(int)(length-7),url);
            native_http_request(release,"{}",response);
            fprintf(stderr,"N26_TARGET_RELEASE: Nsmf release HTTP[%ld]\n",response->status);
            if(response->status!=204) fprintf(stderr,"N26_TARGET_RELEASE: error body[%.*s]\n",(int)response->size,(char *)response->data);
            ogs_assert(response->status==204);ogs_free(release);
            deadline=ogs_get_monotonic_time()+ogs_local_conf()->time.message.sbi.client_wait_duration*2;
            do {
                native_http_payload(binding,NULL,0,"application/json",response,"GET");
                ogs_assert(response->status==200 || response->status==404);
                if(response->status==404) break;
                ogs_msleep(100);
            } while(ogs_get_monotonic_time()<deadline);
            ogs_assert(response->status==404);ogs_free(binding);
            fprintf(stderr,"N26_TARGET_RELEASE: original UE IP BSF binding removed HTTP[404]\n");
        }
    } else fprintf(stderr,"SMF_NATIVE_COMMIT: source N26/SGW cleanup NOT implemented; normal release NOT accepted\n");
    ogs_free(nr);
}
static void native_smf_prepare_cancel_probe(abts_case *tc,test_ue_t *ue,
        ogs_socknode_t *gtpu,test_bearer_t *bearer)
{
    native_http_result_t *response=ogs_calloc(1,sizeof(*response));
    char *encoded,*body,*url; char reference[1024]; int size;
    uint8_t qfi[2]={0};
    ogs_ip_t uplink_ip={0};uint32_t uplink_teid=0;
    const char *prefix="http://127.0.0.4:7777/nsmf-pdusession/v1/sm-contexts/ho-";
    ogs_assert(!test_hr && (getenv("N26_TEST_MME_REJECT_PEER") || getenv("N26_TEST_SOURCE_WIRE_CLEANUP")) && native_preparation_pdn);
    size=ogs_base64_encoded_size(native_preparation_pdn->len); encoded=ogs_malloc(size);
    ogs_base64_encode_from_buffer(encoded,size,native_preparation_pdn->data,native_preparation_pdn->len);
    body=ogs_msprintf("{\"supi\":\"%s\",\"pduSessionId\":5,\"dnn\":\"ims\","
        "\"sNssai\":{\"sst\":1,\"sd\":\"000000\"},"
        "\"servingNfId\":\"00000000-0000-4000-8000-000000000001\","
        "\"guami\":{\"plmnId\":{\"mcc\":\"460\",\"mnc\":\"88\"},\"amfId\":\"020040\"},"
        "\"servingNetwork\":{\"mcc\":\"460\",\"mnc\":\"88\"},"
        "\"anType\":\"3GPP_ACCESS\",\"ratType\":\"NR\","
        "\"smContextStatusUri\":\"http://127.0.0.21:9080/context-status\","
        "\"hoState\":\"PREPARING\",\"ueEpsPdnConnection\":\"%s\"}",ue->supi,encoded);
    native_http_request("http://127.0.0.4:7777/nsmf-pdusession/v1/sm-contexts",body,response);
    fprintf(stderr,"SMF_NATIVE_PREPARE_CANCEL: create HTTP[%ld] bytes[%zu]\n",response->status,response->size);
    ogs_assert(response->status==201 && !strncmp(response->location,prefix,strlen(prefix)));
    ogs_cpystrn(reference,response->location,sizeof(reference)); native_check_n2(response,qfi,&uplink_ip,&uplink_teid);
    fprintf(stderr,"SMF_NATIVE_PREPARE_CANCEL: N2 default+GBR mapping 64000/64000 verified\n");
    if(!getenv("N26_TEST_SOURCE_WIRE_CLEANUP")) {
        eps_media_probe(tc,gtpu,bearer,40000);
        fprintf(stderr,"SMF_NATIVE_PREPARE_CANCEL: original EPS media while prepared verified\n");
    }
    url=ogs_msprintf("%s/modify",reference);
    if(getenv("N26_TEST_SMF_NATIVE_TARGET_ACK_CANCEL") || getenv("N26_TEST_SMF_NATIVE_COMMIT")) {
        native_target_ack_cancel(url,qfi,gtpu,response);
        if(getenv("N26_TEST_SOURCE_WIRE_CLEANUP")) {
            /* Return the actual prepared result within the source GTP
             * transaction budget before the long media observation window. */
            source_wire_prepared();
            eps_media_probe(tc,gtpu,bearer,40000);
            fprintf(stderr,"SMF_NATIVE_PREPARE_CANCEL: original EPS media while prepared verified\n");
        }
        eps_media_probe(tc,gtpu,bearer,40000);
        fprintf(stderr,"SMF_NATIVE_TARGET_ACK_CANCEL: original EPS media after target ACK verified\n");
    }
    if(getenv("N26_TEST_SMF_NATIVE_COMMIT")) {
        native_commit_media_probe(tc,url,qfi,&uplink_ip,uplink_teid,gtpu,bearer,response);
        ogs_free(url);ogs_free(body);ogs_free(encoded);ogs_free(response);
        ogs_pkbuf_free(native_preparation_pdn);native_preparation_pdn=NULL;return;
    }
    native_http_request(url,"{\"hoState\":\"CANCELLED\"}",response);
    fprintf(stderr,"SMF_NATIVE_PREPARE_CANCEL: cancel HTTP[%ld]\n",response->status);
    ogs_assert(response->status==204);
    ogs_free(url); ogs_free(body); ogs_free(encoded); ogs_free(response);
    ogs_pkbuf_free(native_preparation_pdn); native_preparation_pdn=NULL;
}
