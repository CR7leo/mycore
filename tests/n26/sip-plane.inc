/* Existing isolated fusion NFs only; no test NF startup or subscriber writes.
 * Phase A exports the real EPS plane to a separate packet transport fixture.
 * It does not claim a SIP dialog or handover has been exercised. */
static const char *sip_state_path(void)
{
    const char *p=getenv("N26_SIP_STATE_PATH");
    ogs_assert(p && !strncmp(p,"/tmp/n26-sip-fixed/",19) && !strstr(p,".."));
    return p;
}
static void sip_write_state(cJSON *state)
{
    const char *path=sip_state_path();char tmp[256],*text;FILE *file;
    const char *token=getenv("N26_SIP_OPERATION");static unsigned generation;
    int fd;struct sockaddr_in remote={0},from={0};socklen_t fromlen=sizeof(from);
    struct timeval timeout={1,0};char ack[96],expected[96];ssize_t count;
    ogs_assert(token && strlen(token)==32 && strspn(token,"0123456789abcdef")==32);
    cJSON_DeleteItemFromObjectCaseSensitive(state,"operation");cJSON_DeleteItemFromObjectCaseSensitive(state,"generation");
    cJSON_AddStringToObject(state,"operation",token);cJSON_AddNumberToObject(state,"generation",++generation);
    text=cJSON_PrintUnformatted(state);
    ogs_assert(text && strlen(path)<sizeof(tmp)-5);snprintf(tmp,sizeof(tmp),"%s.tmp",path);
    file=fopen(tmp,"w");ogs_assert(file && fputs(text,file)>=0 && fclose(file)==0);
    ogs_assert(rename(tmp,path)==0);
    fd=socket(AF_INET,SOCK_DGRAM,0);ogs_assert(fd>=0);
    remote.sin_family=AF_INET;remote.sin_addr.s_addr=inet_addr("127.0.0.91");remote.sin_port=htons(9082);
    ogs_assert(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))==0);
    ogs_assert(sendto(fd,text,strlen(text),0,(struct sockaddr *)&remote,sizeof(remote))==(ssize_t)strlen(text));
    count=recvfrom(fd,ack,sizeof(ack)-1,0,(struct sockaddr *)&from,&fromlen);ogs_assert(count>0);ack[count]=0;
    snprintf(expected,sizeof(expected),"%s:%u",token,generation);
    ogs_assert(from.sin_addr.s_addr==remote.sin_addr.s_addr && from.sin_port==remote.sin_port && !strcmp(ack,expected));
    close(fd);cJSON_free(text);
}
static void sip_string(cJSON *root,const char *key,const char *value)
{cJSON_DeleteItemFromObjectCaseSensitive(root,key);cJSON_AddStringToObject(root,key,value);}
static cJSON *sip_current(test_ue_t *ue,test_sess_t *sess)
{
    char text[8192],ip[OGS_ADDRSTRLEN],other_ip[OGS_ADDRSTRLEN];FILE *file=fopen(sip_state_path(),"r");size_t n=0;cJSON *root=NULL,*others=cJSON_CreateArray();test_sess_t *other;
    ogs_assert(inet_ntop(AF_INET,&sess->ue_ip.addr,ip,sizeof(ip)));
    if(file){n=fread(text,1,sizeof(text)-1,file);ogs_assert(!ferror(file));fclose(file);text[n]=0;root=cJSON_Parse(text);}
    if(root && (!cJSON_IsString(cJSON_GetObjectItem(root,"operation")) || strcmp(cJSON_GetObjectItem(root,"operation")->valuestring,getenv("N26_SIP_OPERATION")))){cJSON_Delete(root);root=NULL;}
    if(!root)root=cJSON_CreateObject();
    if(cJSON_HasObjectItem(root,"ue_ip"))ogs_assert(!strcmp(cJSON_GetObjectItem(root,"ue_ip")->valuestring,ip));
    sip_string(root,"ue_ip",ip);sip_string(root,"supi",ue->supi);
    ogs_list_for_each(&ue->sess_list,other)if(other->ue_ip.addr && other->ue_ip.addr!=sess->ue_ip.addr) {
        ogs_assert(inet_ntop(AF_INET,&other->ue_ip.addr,other_ip,sizeof(other_ip)));cJSON_AddItemToArray(others,cJSON_CreateString(other_ip));
    }
    cJSON_DeleteItemFromObjectCaseSensitive(root,"other_pdn_ips");cJSON_AddItemToObject(root,"other_pdn_ips",others);return root;
}
static void sip_eps_publish(test_ue_t *ue,test_sess_t *sess,const char *phase,bool activate)
{
    char ip[OGS_ADDRSTRLEN],up[OGS_ADDRSTRLEN];test_bearer_t *b;
    cJSON *state=sip_current(ue,sess),*plane=cJSON_CreateObject(),*members=cJSON_CreateArray();
    ogs_assert(ue && sess && sess->ue_ip.addr && !strcmp(sess->apn,"ims"));
    ogs_assert(inet_ntop(AF_INET,&sess->ue_ip.addr,ip,sizeof(ip)));
    sip_string(state,"phase",phase);
    if(activate)sip_string(state,"active_access","eps");
    ogs_list_for_each(&sess->bearer_list,b) {
        cJSON *item=cJSON_CreateObject();
        ogs_assert(b->sgw_s1u_ip.ipv4 && b->sgw_s1u_ip.addr && b->sgw_s1u_teid && b->enb_s1u_teid);
        ogs_assert(inet_ntop(AF_INET,&b->sgw_s1u_ip.addr,up,sizeof(up)));
        cJSON_AddNumberToObject(item,"ebi",b->ebi);cJSON_AddNumberToObject(item,"qci",b->received_qci);
        cJSON_AddStringToObject(item,"uplink_ip",up);cJSON_AddNumberToObject(item,"uplink_teid",b->sgw_s1u_teid);
        cJSON_AddNumberToObject(item,"downlink_teid",b->enb_s1u_teid);cJSON_AddItemToArray(members,item);
    }
    cJSON_AddItemToObject(plane,"members",members);cJSON_DeleteItemFromObjectCaseSensitive(state,"eps");cJSON_AddItemToObject(state,"eps",plane);
    sip_write_state(state);cJSON_Delete(state);
}
static void sip_nr_publish(test_ue_t *ue,test_sess_t *sess,test_bearer_t *def,test_bearer_t *voice,const char *phase,bool activate)
{
    char up[OGS_ADDRSTRLEN];cJSON *state=sip_current(ue,sess),*plane=cJSON_CreateObject(),*members=cJSON_CreateArray();test_bearer_t *flow[2]={def,voice};unsigned i;
    ogs_assert(sess->upf_n3_ip.ipv4 && !sess->upf_n3_ip.ipv6 && sess->upf_n3_teid && sess->gnb_n3_teid && def->qfi && voice->qfi && def->qfi!=voice->qfi);
    ogs_assert(inet_ntop(AF_INET,&sess->upf_n3_ip.addr,up,sizeof(up)));
    for(i=0;i<2;i++) {
        cJSON *item=cJSON_CreateObject();cJSON_AddNumberToObject(item,"qci",i ? 1 : 5);cJSON_AddNumberToObject(item,"ebi",flow[i]->ebi);
        cJSON_AddNumberToObject(item,"qfi",flow[i]->qfi);cJSON_AddStringToObject(item,"uplink_ip",up);
        cJSON_AddNumberToObject(item,"uplink_teid",sess->upf_n3_teid);cJSON_AddNumberToObject(item,"downlink_teid",sess->gnb_n3_teid);cJSON_AddItemToArray(members,item);
    }
    sip_string(state,"phase",phase);if(activate)sip_string(state,"active_access","nr");
    cJSON_AddItemToObject(plane,"members",members);cJSON_DeleteItemFromObjectCaseSensitive(state,"nr");cJSON_AddItemToObject(state,"nr",plane);
    sip_write_state(state);cJSON_Delete(state);
}
static bool sip_command_is(const char *expected)
{
    char path[256],text[256]={0};FILE *file;cJSON *root;bool matches;
    const char *state=sip_state_path();const char *slash=strrchr(state,'/');
    ogs_assert(slash && (size_t)(slash-state)<sizeof(path)-10);
    snprintf(path,sizeof(path),"%.*s/command",(int)(slash-state),state);file=fopen(path,"r");
    if(!file)return false;
    if(!fgets(text,sizeof(text),file)){fclose(file);return false;}fclose(file);
    root=cJSON_Parse(text);if(!root)return false;
    matches=cJSON_IsString(cJSON_GetObjectItem(root,"operation")) && cJSON_IsString(cJSON_GetObjectItem(root,"command")) &&
        !strcmp(cJSON_GetObjectItem(root,"operation")->valuestring,getenv("N26_SIP_OPERATION")) &&
        !strcmp(cJSON_GetObjectItem(root,"command")->valuestring,expected);
    cJSON_Delete(root);return matches;
}
static void sip_external_eps_driver(abts_case *tc,test_ue_t *ue,test_sess_t *sess,
        ogs_socknode_t *s1,ogs_socknode_t *gtpu,bool post_handover)
{
    struct pollfd fd={s1->sock->fd,POLLIN,0};ogs_time_t started=ogs_time_now();ogs_pkbuf_t *p;
    bool accepted=false,released=false;int i;
    sip_eps_publish(ue,sess,post_handover ? "EPS_POST_HO_READY" : "EPS_DEFAULT_READY",true);
    fprintf(stderr,"EXTERNAL_SIP_PLANE: existing-core EPS default ready; no AF/SIP/migration acceptance\n");
    while(!sip_command_is("finish")) {
        int ready;
        ogs_assert(ogs_time_now()-started<ogs_time_from_sec(300));
        if(test_original_sip && !post_handover && !sip_source_preparation_rejected && sip_command_is("handover")) {
            test_bearer_t *voice=NULL,*b;unsigned count=0;
            ogs_list_for_each(&sess->bearer_list,b)if(b->received_qci==1){voice=b;count++;}
            ogs_assert(count==1 && voice);native_amf_target_wire_probe(tc,ue,s1,gtpu,voice);
            if(sip_source_preparation_rejected)continue;
            return;
        }
        ready=poll(&fd,1,100);ogs_assert(ready>=0);
        if(ready) {
            test_bearer_t *def;
            p=testenb_s1ap_read(s1);ogs_assert(p);ue->esm_message_type=0;tests1ap_recv(ue,p);
            def=test_bearer_find_by_ue_ebi(ue,ue->esm_bearer_identity);ogs_assert(!ue->mac_failed && def);
            if(ue->esm_message_type==OGS_NAS_EPS_ACTIVATE_DEDICATED_EPS_BEARER_CONTEXT_REQUEST) {
                ogs_assert(test_original_sip && def->received_qci==1 && def->sess==sess && ue->s1ap_procedure_code==S1AP_ProcedureCode_id_E_RABSetup);
                ogs_assert(testenb_s1ap_send(s1,test_s1ap_build_e_rab_setup_response(def))==OGS_OK);
                p=testesm_build_activate_dedicated_eps_bearer_context_accept(def);
            } else if(ue->esm_message_type==OGS_NAS_EPS_DEACTIVATE_EPS_BEARER_CONTEXT_REQUEST) {
                ogs_assert(test_original_sip && (post_handover || sip_source_preparation_rejected) && def->received_qci==1 && def->sess==sess && ue->s1ap_procedure_code==S1AP_ProcedureCode_id_E_RABRelease);
                ogs_assert(testenb_s1ap_send(s1,test_s1ap_build_e_rab_release_response(def))==OGS_OK);
                p=testesm_build_deactivate_eps_bearer_context_accept(def);
            } else {
                ogs_assert(ue->esm_message_type==OGS_NAS_EPS_MODIFY_EPS_BEARER_CONTEXT_REQUEST);
                if(!test_original_sip)ogs_assert(def->ebi==5 && def->received_qci==5);
                if(ue->s1ap_procedure_code==S1AP_ProcedureCode_id_E_RABModify)ogs_assert(testenb_s1ap_send(s1,test_s1ap_build_e_rab_modify_response(def))==OGS_OK);
                else ogs_assert(ue->s1ap_procedure_code==S1AP_ProcedureCode_id_downlinkNASTransport);
                p=testesm_build_modify_eps_bearer_context_accept(def);
            }
            ogs_assert(testenb_s1ap_send(s1,test_s1ap_build_uplink_nas_transport(ue,p))==OGS_OK);
            if(ue->esm_message_type==OGS_NAS_EPS_DEACTIVATE_EPS_BEARER_CONTEXT_REQUEST) {
                ogs_list_remove(&def->sess->bearer_list,def);sip_eps_publish(ue,sess,"EPS_VOICE_RELEASED",true);
            } else sip_eps_publish(ue,sess,test_original_sip ? (post_handover ? "EPS_POST_HO_VOICE_READY" : "EPS_VOICE_READY") : "EPS_DEFAULT_READY",true);
            if(test_original_sip)fprintf(stderr,"ORIGINAL_SIP: actual protected EPS resource response sent, NAS type[%u] EBI[%u]\n",ue->esm_message_type,ue->esm_bearer_identity);
            else fprintf(stderr,"EXTERNAL_SIP_PLANE: normal protected default EPS modification acknowledged\n");
        }
    }
    p=testemm_build_detach_request(ue,false,true,false);
    ogs_assert(testenb_s1ap_send(s1,test_s1ap_build_uplink_nas_transport(ue,p))==OGS_OK);
    for(i=0;i<6 && !released;i++) {
        ogs_assert(poll(&fd,1,12000)==1);p=testenb_s1ap_read(s1);ogs_assert(p);
        tests1ap_recv(ue,p);ogs_assert(!ue->mac_failed);
        if(ue->s1ap_procedure_code==S1AP_ProcedureCode_id_UEContextRelease) {
            ogs_assert(accepted && testenb_s1ap_send(s1,test_s1ap_build_ue_context_release_complete(ue))==OGS_OK);released=true;
        } else {ogs_assert(ue->emm_message_type==OGS_NAS_EPS_DETACH_ACCEPT);accepted=true;}
    }
    ABTS_TRUE(tc,accepted && released);ogs_assert(accepted && released);
    sip_eps_publish(ue,sess,"EPS_DETACHED",true);
}
static void sip_wait_nr_reverse(test_ue_t *ue,ogs_socknode_t *radio)
{
    struct pollfd fd={radio->sock->fd,POLLIN,0};ogs_time_t start=ogs_time_now();
    while(!sip_command_is("reverse")) {
        ogs_assert(ogs_time_now()-start<ogs_time_from_sec(120));
        if(poll(&fd,1,100)>0) {
            amf_nas_receive(radio,ue);
            ogs_assert(ue->ngap_procedure_code==NGAP_ProcedureCode_id_DownlinkNASTransport && ue->gmm_message_type==OGS_NAS_5GS_CONFIGURATION_UPDATE_COMMAND);
            amf_nas_configuration_complete(radio,ue);
        }
    }
}
