/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* N16 consumer is explicit test code; H-SMF/UPF and source EPS are real NFs.
 * No target V-SMF/AMF/RAN commit or original SIP call acceptance. */
static void home_prepare_cancel_probe(abts_case *tc,test_ue_t *ue,
        ogs_socknode_t *gtpu,test_bearer_t *bearer)
{
    native_http_result_t *response=ogs_calloc(1,sizeof(*response));
    ogs_gtp2_tlv_pdn_connection_t pdn;uint8_t cp[13];char apn[OGS_MAX_APN_LEN+1];
    char *encoded,*body,*url,*bad;char reference[1024];uint16_t length=htobe16(9);
    cJSON *json,*list,*item,*tunnel,*voice=NULL;unsigned count=0,ebis=0,qfis=0;
    const char *endpoint="http://127.0.0.24:7777/nsmf-pdusession/v1/pdu-sessions";
    ogs_assert(test_hr && native_preparation_pdn &&
        ogs_gtp2_n26_unpack_pdn(&pdn,native_preparation_pdn)==OGS_OK &&
        pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.len==9 && pdn.bearer_contexts[1].presence &&
        ogs_fqdn_parse(apn,pdn.apn.data,pdn.apn.len)>0);
    cp[0]=87;memcpy(cp+1,&length,2);cp[3]=0;memcpy(cp+4,pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.data,9);
    encoded=ogs_malloc(ogs_base64_encoded_size(sizeof(cp)));
    ogs_base64_encode_from_buffer(encoded,ogs_base64_encoded_size(sizeof(cp)),cp,sizeof(cp));
    body=ogs_msprintf("{\"supi\":\"%s\",\"pduSessionId\":5,\"dnn\":\"%s\","
        "\"sNssai\":{\"sst\":1,\"sd\":\"000000\"},\"servingNetwork\":{\"mcc\":\"460\",\"mnc\":\"88\"},"
        "\"anType\":\"3GPP_ACCESS\",\"ratType\":\"NR\",\"requestType\":\"EXISTING_PDU_SESSION\","
        "\"vsmfId\":\"00000000-0000-4000-8000-000000000026\","
        "\"vsmfPduSessionUri\":\"http://127.0.0.4:7777/nsmf-pdusession/v1/vsmf-pdu-session/r26-consumer\","
        "\"vcnTunnelInfo\":{\"ipv4Addr\":\"127.0.0.7\",\"gtpTeid\":\"260026\"},"
        "\"pgwS8cFteid\":\"%s\",\"epsBearerId\":[%u,%u],\"hoPreparationIndication\":true}",
        ue->supi,apn,encoded,pdn.linked_eps_bearer_id.u8,bearer->ebi);
    json=cJSON_Parse(body);ogs_assert(json);
    cJSON_SetIntValue(cJSON_GetObjectItemCaseSensitive(json,"pduSessionId"),6);
    bad=cJSON_PrintUnformatted(json);
    native_http_request(endpoint,bad,response);ogs_assert(response->status==409);cJSON_free(bad);
    cJSON_SetIntValue(cJSON_GetObjectItemCaseSensitive(json,"pduSessionId"),5);
    fprintf(stderr,"HR_HOME_PREPARE: mismatched PSI rejected HTTP[409] before allocation\n");
    list=cJSON_GetObjectItemCaseSensitive(json,"epsBearerId");
    cJSON_DeleteItemFromArray(list,1);bad=cJSON_PrintUnformatted(json);cJSON_Delete(json);
    native_http_request(endpoint,bad,response);ogs_assert(response->status==409);cJSON_free(bad);
    fprintf(stderr,"HR_HOME_PREPARE: incomplete EBI request rejected HTTP[409] before allocation\n");
    native_http_request(endpoint,body,response);
    fprintf(stderr,"HR_HOME_PREPARE: real H-SMF Create HTTP[%ld] bytes[%zu]\n",response->status,response->size);
    ogs_assert(response->status==201 && strstr(response->location,"/pdu-sessions/ho-"));
    ogs_cpystrn(reference,response->location,sizeof(reference));
    json=cJSON_ParseWithLength((char *)response->data,response->size);ogs_assert(json);
    list=cJSON_GetObjectItemCaseSensitive(json,"qosFlowsSetupList");ogs_assert(cJSON_IsArray(list));
    cJSON_ArrayForEach(item,list) {
        cJSON *q=cJSON_GetObjectItemCaseSensitive(item,"qfi"),*e=cJSON_GetObjectItemCaseSensitive(item,"ebi");
        cJSON *profile=cJSON_GetObjectItemCaseSensitive(item,"qosFlowProfile"),*five=cJSON_GetObjectItemCaseSensitive(profile,"5qi");
        ogs_assert(cJSON_IsNumber(q) && q->valueint>=1 && q->valueint<16 && cJSON_IsNumber(e) &&
            e->valueint>=5 && e->valueint<=15 && !(ebis&(1u<<e->valueint)) && !(qfis&(1u<<q->valueint)));
        ebis|=1u<<e->valueint;qfis|=1u<<q->valueint;count++;
        if(e->valueint==bearer->ebi){ogs_assert(cJSON_IsNumber(five) && five->valueint==1);voice=item;}
    }
    ogs_assert(count==2 && voice && (ebis&(1u<<pdn.linked_eps_bearer_id.u8)));
    tunnel=cJSON_GetObjectItemCaseSensitive(json,"hcnTunnelInfo");
    item=cJSON_GetObjectItemCaseSensitive(tunnel,"gtpTeid");ogs_assert(cJSON_IsString(item) && strtoul(item->valuestring,NULL,16));
    {
        cJSON *profile=cJSON_GetObjectItemCaseSensitive(voice,"qosFlowProfile");
        cJSON *gbr=cJSON_GetObjectItemCaseSensitive(profile,"gbrQosFlowInfo");
        cJSON *ul=cJSON_GetObjectItemCaseSensitive(gbr,"guaFbrUl"),*dl=cJSON_GetObjectItemCaseSensitive(gbr,"guaFbrDl");
        cJSON *qos=cJSON_GetObjectItemCaseSensitive(voice,"qosRules"),*desc=cJSON_GetObjectItemCaseSensitive(voice,"qosFlowDescription");
        ogs_assert(cJSON_IsString(ul) && !strcmp(ul->valuestring,"64000 bps") &&
            cJSON_IsString(dl) && !strcmp(dl->valuestring,"64000 bps") && cJSON_IsString(qos) && cJSON_IsString(desc));
    }
    cJSON_Delete(json);
    fprintf(stderr,"HR_HOME_PREPARE: complete real default/GBR QFI/EBI and 64kbps N16 response verified\n");
    native_http_request(endpoint,body,response);ogs_assert(response->status==201 && !strcmp(reference,response->location));
    eps_media_probe(tc,gtpu,bearer,40000);
    fprintf(stderr,"HR_HOME_PREPARE: original EPS GBR media while N9 prepared verified\n");
    url=ogs_msprintf("%s/modify",reference);
    native_http_request(url,"{\"requestIndication\":\"PDU_SES_MOB\",\"hoPreparationIndication\":true,\"cause\":\"HO_CANCEL\",\"epsBearerId\":[]}",response);
    ogs_assert(response->status==409);
    native_http_request(url,"{\"requestIndication\":\"PDU_SES_MOB\",\"hoPreparationIndication\":false,\"cause\":\"HO_CANCEL\",\"epsBearerId\":[]}",response);
    ogs_assert(response->status==204);
    fprintf(stderr,"HR_HOME_PREPARE: real H-SMF cancel HTTP[204] after owned N4 deletion\n");
    native_http_request(url,"{\"requestIndication\":\"PDU_SES_MOB\",\"hoPreparationIndication\":false,\"cause\":\"HO_CANCEL\",\"epsBearerId\":[]}",response);
    ogs_assert(response->status==204);
    /* A later preparation must have a new producer-owned URI. An old
     * cancellation must not delete that later operation's PDR identities. */
    native_http_request(endpoint,body,response);
    ogs_assert(response->status==201 && response->location[0] && strcmp(reference,response->location));
    ogs_cpystrn(reference,response->location,sizeof(reference));
    native_http_request(url,"{\"requestIndication\":\"PDU_SES_MOB\",\"hoPreparationIndication\":false,\"cause\":\"HO_CANCEL\",\"epsBearerId\":[]}",response);
    ogs_assert(response->status==404);
    fprintf(stderr,"HR_HOME_PREPARE: next generation prepared; old N16 URI cancellation rejected HTTP[404]\n");
    ogs_free(url);url=ogs_msprintf("%s/modify",reference);
    native_http_request(url,"{\"requestIndication\":\"PDU_SES_MOB\",\"hoPreparationIndication\":false,\"cause\":\"HO_FAILURE\",\"epsBearerId\":[]}",response);
    ogs_assert(response->status==204);
    fprintf(stderr,"HR_HOME_PREPARE: next generation failure cleanup confirmed HTTP[204]\n");
    eps_media_probe(tc,gtpu,bearer,40000);
    fprintf(stderr,"HR_HOME_PREPARE: original EPS GBR media after confirmed cancellation verified\n");
    ogs_free(url);ogs_free(body);ogs_free(encoded);ogs_free(response);
    ogs_pkbuf_free(native_preparation_pdn);native_preparation_pdn=NULL;
}
