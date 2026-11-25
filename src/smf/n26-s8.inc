/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Normal H-SMF EPS ingress is owned by each bearer, not by a speculative
 * handover. Only confirmed PFCP endpoints may be exported through N16. */
bool smf_n26_s8_is_pdr(smf_sess_t *sess,const ogs_pfcp_pdr_t *pdr)
{
    smf_bearer_t *b;
    ogs_list_for_each(&sess->bearer_list,b)if(b->n26_s8_pdr==pdr)return true;
    return false;
}
bool smf_n26_s8_prepare(smf_sess_t *sess,smf_bearer_t *only)
{
    smf_bearer_t *b,*members[OGS_MAX_NUM_OF_BEARER];ogs_pfcp_pdr_t *staged[OGS_MAX_NUM_OF_BEARER]={0};unsigned missing=0,i=0;
    if(!smf_self()->n26 || sess->epc || !HOME_ROUTED_ROAMING_IN_HSMF(sess) || sess->session.session_type!=OGS_PDU_SESSION_TYPE_IPV4)return true;
    ogs_list_for_each(&sess->bearer_list,b)if((!only || only==b) && !b->n26_s8_pdr)missing++;
    if(!missing)return true;
    if(missing>OGS_MAX_NUM_OF_BEARER || !sess->pfcp_node || sess->pfcp.pdr_id_pool.avail<missing || ogs_list_count(&sess->pfcp.pdr_list)+missing>OGS_MAX_NUM_OF_PDR ||
        !smf_n26_prepare(sess))return false;
    ogs_list_for_each(&sess->bearer_list,b)if((!only || only==b) && !b->n26_s8_pdr) {
        if(!b->ul_pdr || !b->ul_far || !b->qer || b->qos_remove_pending || b->ebi<5 || b->ebi>15)return false;
    }
    ogs_list_for_each(&sess->bearer_list,b)if((!only || only==b) && !b->n26_s8_pdr) {
        ogs_pfcp_pdr_t *p,*old=b->ul_pdr;
        p=ogs_pfcp_pdr_add(&sess->pfcp);if(!p)goto fail;
        staged[i]=p;members[i++]=b;
        p->precedence=old->precedence;p->src_if=OGS_PFCP_INTERFACE_ACCESS;p->src_if_type_presence=true;p->src_if_type=OGS_PFCP_3GPP_INTERFACE_TYPE_S5_S8_U;
        if(old->dnn)p->dnn=ogs_strdup(old->dnn);
        p->ue_ip_addr=old->ue_ip_addr;p->ue_ip_addr_len=old->ue_ip_addr_len;
        p->outer_header_removal=old->outer_header_removal;p->outer_header_removal_len=old->outer_header_removal_len;
        p->far=b->ul_far;p->qer=b->qer;p->qfi=0;
        p->num_of_urr=old->num_of_urr;memcpy(p->urr,old->urr,sizeof(p->urr));
        /* TEID identifies the EPS bearer. Do not copy the NR QFI selector or
         * pointer-owned SDF descriptions into this independently owned PDR. */
        if(sess->pfcp_node->up_function_features.ftup) {
            p->f_teid.ipv4=1;p->f_teid.ipv6=1;p->f_teid.ch=1;p->f_teid.chid=1;
            p->f_teid.choose_id=0x40+p->id;p->f_teid_len=2;
        } else {
            p->f_teid=old->f_teid;p->f_teid_len=old->f_teid_len;p->f_teid.teid=p->teid;
        }
    }
    for(i=0;i<missing;i++)members[i]->n26_s8_pdr=staged[i];
    return true;
fail:
    for(i=0;i<missing;i++)if(staged[i])ogs_pfcp_pdr_remove(staged[i]);
    return false;
}
bool smf_n26_s8_assigned(smf_sess_t *sess)
{
    smf_bearer_t *b;ogs_sockaddr_t *address[OGS_MAX_NUM_OF_BEARER]={0};unsigned count=0,i,j;
    smf_bearer_t *members[OGS_MAX_NUM_OF_BEARER];
    ogs_list_for_each(&sess->bearer_list,b)if(b->n26_s8_pdr && !b->qos_remove_pending) {
        ogs_pfcp_pdr_t *p=b->n26_s8_pdr;ogs_sockaddr_t *v6=NULL;
        if(count==OGS_MAX_NUM_OF_BEARER || p->f_teid_len!=9 || p->f_teid.ch || !p->f_teid.ipv4 || p->f_teid.ipv6 || !p->f_teid.addr || !p->f_teid.teid ||
            p->far!=b->ul_far || p->qer!=b->qer || p->src_if!=OGS_PFCP_INTERFACE_ACCESS || p->src_if_type!=OGS_PFCP_3GPP_INTERFACE_TYPE_S5_S8_U || p->qfi)goto fail;
        for(j=0;j<count;j++)if(p->f_teid.addr==members[j]->n26_s8_pdr->f_teid.addr && p->f_teid.teid==members[j]->n26_s8_pdr->f_teid.teid)goto fail;
        if(ogs_pfcp_f_teid_to_sockaddr(&p->f_teid,p->f_teid_len,&address[count],&v6)!=OGS_OK || v6) {
            if(v6)ogs_freeaddrinfo(v6);
            goto fail;
        }
        members[count++]=b;
    }
    for(i=0;i<count;i++) {
        b=members[i];if(b->pgw_s5u_addr)ogs_freeaddrinfo(b->pgw_s5u_addr);
        if(b->pgw_s5u_addr6)ogs_freeaddrinfo(b->pgw_s5u_addr6);
        b->pgw_s5u_addr=address[i];address[i]=NULL;b->pgw_s5u_addr6=NULL;b->pgw_s5u_teid=b->n26_s8_pdr->f_teid.teid;
    }
    return true;
fail:
    for(i=0;i<OGS_MAX_NUM_OF_BEARER;i++)if(address[i])ogs_freeaddrinfo(address[i]);
    return false;
}
void smf_n26_s8_free_info(OpenAPI_list_t *list)
{
    OpenAPI_lnode_t *n;OpenAPI_list_for_each(list,n)OpenAPI_eps_bearer_info_free(n->data);if(list)OpenAPI_list_free(list);
}
OpenAPI_list_t *smf_n26_s8_eps_info(smf_sess_t *sess,bool modified_only)
{
    smf_bearer_t *b;OpenAPI_list_t *list=OpenAPI_list_create();
    ogs_list_for_each(&sess->bearer_list,b) {
        ogs_gtp2_f_teid_t up={0};ogs_gtp2_bearer_qos_t q={0};ogs_tlv_octet_t encoded={0};
        ogs_tlv_octet_t endpoint={0};uint8_t bytes[GTP2_BEARER_QOS_LEN];int length;bool selected=!modified_only;smf_bearer_t *m;
        if(modified_only)ogs_list_for_each_entry(&sess->qos_flow_to_modify_list,m,to_modify_node)if(m==b)selected=true;
        if(!selected || b->qos_remove_pending)continue;
        if(!b->n26_s8_pdr || b->n26_s8_pdr->f_teid.ch || !b->pgw_s5u_addr || b->pgw_s5u_addr6 || !b->pgw_s5u_teid ||
            b->pgw_s5u_teid!=b->n26_s8_pdr->f_teid.teid || b->ebi<5 || b->ebi>15 ||
            ogs_gtp2_sockaddr_to_f_teid(b->pgw_s5u_addr,NULL,&up,&length)!=OGS_OK || length!=9)goto fail;
        up.interface_type=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U;up.teid=htobe32(b->pgw_s5u_teid);
        q.qci=b->qos.index;q.priority_level=b->qos.arp.priority_level;
        q.pre_emption_capability=sess->policy_n7 ? smf_policy_arp_to_eps(b->qos.arp.pre_emption_capability) : b->qos.arp.pre_emption_capability;
        q.pre_emption_vulnerability=sess->policy_n7 ? smf_policy_arp_to_eps(b->qos.arp.pre_emption_vulnerability) : b->qos.arp.pre_emption_vulnerability;
        q.ul_mbr=b->qos.mbr.uplink;q.dl_mbr=b->qos.mbr.downlink;q.ul_gbr=b->qos.gbr.uplink;q.dl_gbr=b->qos.gbr.downlink;
        ogs_gtp2_build_bearer_qos(&encoded,&q,bytes,sizeof(bytes));endpoint.presence=1;endpoint.data=&up;endpoint.len=9;
        OpenAPI_list_add(list,OpenAPI_eps_bearer_info_create(b->ebi,encode_ie(87,&endpoint),encode_ie(80,&encoded)));
    }
    if(!list->count){OpenAPI_list_free(list);return NULL;}
    return list;
fail:smf_n26_s8_free_info(list);return NULL;
}
struct smf_n26_s8_delta_s {uint16_t mask;ogs_gtp2_f_teid_t up[16];ogs_gtp2_bearer_qos_t qos[16];uint8_t qfi[16];};
smf_n26_s8_delta_t *smf_n26_s8_delta_new(smf_sess_t *sess,OpenAPI_list_t *info,const uint8_t qfi[16])
{
    smf_n26_s8_delta_t *d=ogs_calloc(1,sizeof(*d));OpenAPI_lnode_t *n;
    if(!sess || !HOME_ROUTED_ROAMING_IN_VSMF(sess) || !info || !info->count)goto fail;
    OpenAPI_list_for_each(info,n) {
        OpenAPI_eps_bearer_info_t *b=n->data;ogs_pkbuf_t *up=NULL,*q=NULL;ogs_tlv_octet_t t={0};bool valid;
        if(!b || b->ebi<5 || b->ebi>15 || (d->mask&(1u<<b->ebi)))goto fail;
        up=decode_ie(b->pgw_s8u_fteid,87,9);q=decode_ie(b->bearer_level_qo_s,80,GTP2_BEARER_QOS_LEN);
        if(up)memcpy(&d->up[b->ebi],up->data,9);
        if(q){t.presence=1;t.data=q->data;t.len=q->len;}
        valid=up && q && d->up[b->ebi].ipv4 && !d->up[b->ebi].ipv6 && d->up[b->ebi].interface_type==OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U &&
            d->up[b->ebi].addr && d->up[b->ebi].teid && ogs_gtp2_parse_bearer_qos(&d->qos[b->ebi],&t)==GTP2_BEARER_QOS_LEN && d->qos[b->ebi].qci;
        if(up)ogs_pkbuf_free(up);
        if(q)ogs_pkbuf_free(q);
        if(!valid)goto fail;
        if(d->qos[b->ebi].qci<=4 && (!d->qos[b->ebi].ul_gbr || !d->qos[b->ebi].dl_gbr ||
            d->qos[b->ebi].ul_mbr<d->qos[b->ebi].ul_gbr || d->qos[b->ebi].dl_mbr<d->qos[b->ebi].dl_gbr))goto fail;
        if(qfi && (!qfi[b->ebi] || qfi[b->ebi]>63))goto fail;
        for(unsigned i=5;i<16;i++)if(i!=(unsigned)b->ebi &&
            (((d->mask&(1u<<i)) && d->up[i].addr==d->up[b->ebi].addr && d->up[i].teid==d->up[b->ebi].teid) ||
             ((sess->n26_home_eps_mask&(1u<<i)) && sess->n26_home_eps_up[i].addr==d->up[b->ebi].addr && sess->n26_home_eps_up[i].teid==d->up[b->ebi].teid)))goto fail;
        if(qfi)for(unsigned i=5;i<16;i++)if(i!=(unsigned)b->ebi &&
            (((d->mask&(1u<<i)) && d->qfi[i]==qfi[b->ebi]) || ((sess->n26_home_eps_mask&(1u<<i)) && sess->n26_home_eps_qfi[i]==qfi[b->ebi])))goto fail;
        d->qfi[b->ebi]=qfi ? qfi[b->ebi] : 0;d->mask|=1u<<b->ebi;
    }
    return d;
fail:ogs_free(d);return NULL;
}
void smf_n26_s8_delta_publish(smf_sess_t *sess,smf_n26_s8_delta_t *d)
{
    unsigned i;for(i=5;i<16;i++)if(d->mask&(1u<<i)) {
        sess->n26_home_eps_up[i]=d->up[i];sess->n26_home_eps_qos[i]=d->qos[i];sess->n26_home_eps_qfi[i]=d->qfi[i];
    }
    sess->n26_home_eps_mask|=d->mask;ogs_free(d);
}
bool smf_n26_s8_cache_created(smf_sess_t *sess,OpenAPI_pdu_session_created_data_t *data)
{
    uint8_t qfi[16]={0};OpenAPI_lnode_t *n;smf_n26_s8_delta_t *d;
    OpenAPI_list_for_each(data->qos_flows_setup_list,n) {
        OpenAPI_qos_flow_setup_item_t *f=n->data;int ebi;
        if(!f || f->qfi<1 || f->qfi>63)return false;
        ebi=f->is_ebi ? f->ebi : (f->is_default_qos_rule_ind && f->default_qos_rule_ind && data->eps_pdn_cnx_info ? data->eps_pdn_cnx_info->linked_bearer_id : 0);
        if(ebi<5 || ebi>15 || qfi[ebi])return false;
        qfi[ebi]=f->qfi;
    }
    d=smf_n26_s8_delta_new(sess,data->eps_bearer_info,data->qos_flows_setup_list ? qfi : NULL);
    if(!d)return false;
    smf_n26_s8_delta_publish(sess,d);return true;
}
/* TS 23.502 4.11.1.2.1: the V-SMF supplies the complete H-SMF mapping.
 * Never substitute its own N3/N9 tunnel or infer a dedicated EPS endpoint. */
bool smf_n26_s8_mapped_pdn(const ogs_gtp2_tlv_pdn_connection_t *p,
    ogs_nas_mapped_eps_bearer_contexts_t *mapped,uint8_t *buffer,size_t capacity)
{
    size_t pos=0;unsigned i,used=0,count=0;ogs_gtp2_ambr_t rates;
    if(!mapped)return false;
    mapped->buffer=NULL;mapped->length=0;
    if(!p || !buffer || !p->linked_eps_bearer_id.presence || p->linked_eps_bearer_id.u8<5 || p->linked_eps_bearer_id.u8>15 ||
        !p->aggregate_maximum_bit_rate.presence || !p->aggregate_maximum_bit_rate.data || p->aggregate_maximum_bit_rate.len!=sizeof(rates))return false;
    memcpy(&rates,p->aggregate_maximum_bit_rate.data,sizeof(rates));
    for(i=0;i<OGS_BEARER_PER_UE;i++)if(p->bearer_contexts[i].presence) {
        const ogs_gtp2_tlv_bearer_context_t *b=&p->bearer_contexts[i];ogs_gtp2_bearer_qos_t qos;
        ogs_tlv_octet_t encoded=b->bearer_level_qos;ogs_nas_eps_quality_of_service_t nas_qos={0};
        ogs_nas_apn_aggregate_maximum_bit_rate_t ambr={0};bool def;unsigned tft=0,parameters=1;size_t start=pos,length;
        if(++count>OGS_MAX_NUM_OF_BEARER || !b->eps_bearer_id.presence || b->eps_bearer_id.u8<5 || b->eps_bearer_id.u8>15 ||
            (used&(1u<<b->eps_bearer_id.u8)) || !encoded.presence || !encoded.data ||
            ogs_gtp2_parse_bearer_qos(&qos,&encoded)!=GTP2_BEARER_QOS_LEN || !qos.qci)return false;
        def=b->eps_bearer_id.u8==p->linked_eps_bearer_id.u8;used|=1u<<b->eps_bearer_id.u8;
        if(!def) {
            ogs_gtp2_tft_t parsed;ogs_tlv_octet_t rule=b->tft;
            if(!rule.presence || !rule.data || !rule.len || rule.len>UINT8_MAX ||
                ogs_gtp2_parse_tft(&parsed,&rule)!=rule.len || parsed.code!=OGS_GTP2_TFT_CODE_CREATE_NEW_TFT || !parsed.num_of_packet_filter)return false;
            tft=rule.len;parameters++;
        } else {apn_ambr_build(&ambr,(uint64_t)be32toh(rates.downlink)*1000,(uint64_t)be32toh(rates.uplink)*1000);parameters++;}
        eps_qos_build(&nas_qos,qos.qci,qos.dl_mbr,qos.ul_mbr,qos.dl_gbr,qos.ul_gbr);
        length=1+2+nas_qos.length+(tft ? 2+tft : 0)+(def ? 2+ambr.length : 0);
        if(capacity-pos<3+length || length>UINT16_MAX)return false;
        buffer[pos++]=b->eps_bearer_id.u8<<4;buffer[pos++]=length>>8;buffer[pos++]=length;
        buffer[pos++]=0x50|parameters;buffer[pos++]=1;buffer[pos++]=nas_qos.length;
        memcpy(buffer+pos,(uint8_t *)&nas_qos+1,nas_qos.length);pos+=nas_qos.length;
        if(tft){buffer[pos++]=3;buffer[pos++]=tft;memcpy(buffer+pos,b->tft.data,tft);pos+=tft;}
        if(def){buffer[pos++]=4;buffer[pos++]=ambr.length;memcpy(buffer+pos,(uint8_t *)&ambr+1,ambr.length);pos+=ambr.length;}
        ogs_assert(pos==start+3+length);
    }
    if(!count || !(used&(1u<<p->linked_eps_bearer_id.u8)) || pos>UINT16_MAX)return false;
    mapped->buffer=buffer;mapped->length=pos;return true;
}
/* Canonical H-authorized QoS metadata for later N3 recovery. Build a full
 * owned replacement; receipt of metadata is not a RAN allocation success. */
OpenAPI_list_t *smf_visited_qos_merge(OpenAPI_list_t *current,OpenAPI_list_t *changes,OpenAPI_list_t *releases)
{
    OpenAPI_qos_flow_setup_item_t *staged[64]={0};OpenAPI_lnode_t *node;OpenAPI_list_t *result=NULL;
    unsigned def=0,i;uint64_t added=0,removed=0;
    if(!current || !current->count)return NULL;
    OpenAPI_list_for_each(current,node) {
        OpenAPI_qos_flow_setup_item_t *f=node->data;
        if(!f || f->qfi<1 || f->qfi>63 || staged[f->qfi])goto fail;
        if(!def)def=f->qfi;
        staged[f->qfi]=OpenAPI_qos_flow_setup_item_copy(NULL,f);if(!staged[f->qfi])goto fail;
    }
    OpenAPI_list_for_each(releases,node) {
        OpenAPI_qos_flow_release_request_item_t *f=node->data;
        if(!f || f->qfi<1 || f->qfi>63 || (unsigned)f->qfi==def || !staged[f->qfi] || (removed&(UINT64_C(1)<<f->qfi)))goto fail;
        removed|=UINT64_C(1)<<f->qfi;OpenAPI_qos_flow_setup_item_free(staged[f->qfi]);staged[f->qfi]=NULL;
    }
    OpenAPI_list_for_each(changes,node) {
        OpenAPI_qos_flow_add_modify_request_item_t *f=node->data;OpenAPI_qos_flow_setup_item_t *replacement;
        cJSON *base,*delta,*member;
        if(!f || f->qfi<1 || f->qfi>63 || ((added|removed)&(UINT64_C(1)<<f->qfi)))goto fail;
        added|=UINT64_C(1)<<f->qfi;
        base=staged[f->qfi] ? OpenAPI_qos_flow_setup_item_convertToJSON(staged[f->qfi]) : cJSON_CreateObject();
        delta=OpenAPI_qos_flow_add_modify_request_item_convertToJSON(f);
        if(!base || !delta){cJSON_Delete(base);cJSON_Delete(delta);goto fail;}
        cJSON_ArrayForEach(member,delta) {
            cJSON *copy=cJSON_Duplicate(member,1);
            if(!copy){cJSON_Delete(base);cJSON_Delete(delta);goto fail;}
            cJSON_DeleteItemFromObjectCaseSensitive(base,member->string);cJSON_AddItemToObject(base,member->string,copy);
        }
        replacement=OpenAPI_qos_flow_setup_item_parseFromJSON(base);cJSON_Delete(base);cJSON_Delete(delta);
        if(!replacement)goto fail;
        OpenAPI_qos_flow_setup_item_free(staged[f->qfi]);staged[f->qfi]=replacement;
    }
    for(i=1;i<64;i++)if(staged[i]) {
        OpenAPI_qos_flow_profile_t *p=staged[i]->qos_flow_profile;
        if(!p || !p->_5qi || !p->arp || p->arp->priority_level<1 || p->arp->priority_level>15)goto fail;
        if(p->_5qi<=4) {
            OpenAPI_gbr_qos_flow_information_t *g=p->gbr_qos_flow_info;uint64_t ul,dl;
            if(!g || !g->gua_fbr_ul || !g->gua_fbr_dl || !g->max_fbr_ul || !g->max_fbr_dl ||
                !(ul=ogs_sbi_bitrate_from_string(g->gua_fbr_ul)) || !(dl=ogs_sbi_bitrate_from_string(g->gua_fbr_dl)) ||
                ogs_sbi_bitrate_from_string(g->max_fbr_ul)<ul || ogs_sbi_bitrate_from_string(g->max_fbr_dl)<dl)goto fail;
        }
    }
    result=OpenAPI_list_create();OpenAPI_list_add(result,staged[def]);staged[def]=NULL;
    for(i=1;i<64;i++)if(staged[i]){OpenAPI_list_add(result,staged[i]);staged[i]=NULL;}
    return result;
fail:
    for(i=1;i<64;i++)OpenAPI_qos_flow_setup_item_free(staged[i]);
    return NULL;
}

ogs_pkbuf_t *smf_n26_s8_visited_context(smf_sess_t *sess)
{
    ogs_gtp2_tlv_pdn_connection_t p={0};ogs_gtp2_ambr_t ambr;
    uint8_t qos[16][GTP2_BEARER_QOS_LEN];char apn[OGS_MAX_APN_LEN+1];
    smf_bearer_t *b=ogs_list_first(&sess->bearer_list);unsigned i,count=0;uint64_t qfis=0;
    if(!HOME_ROUTED_ROAMING_IN_VSMF(sess) || !sess->n26_home_info || !sess->n26 || !b ||
        sess->epc || sess->session.session_type!=OGS_PDU_SESSION_TYPE_IPV4 || !sess->psi ||
        !sess->paa.addr || !sess->session.name || strlen(sess->session.name)>OGS_MAX_APN_LEN ||
        !sess->session.ambr.uplink || !sess->session.ambr.downlink ||
        sess->session.ambr.uplink/1000>UINT32_MAX || sess->session.ambr.downlink/1000>UINT32_MAX ||
        !sess->n26_home_c.ipv4 || sess->n26_home_c.ipv6 || !sess->n26_home_c.addr || !sess->n26_home_c.teid ||
        sess->n26_home_c.interface_type!=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C ||
        b->ebi<5 || b->ebi>15 || !(sess->n26_home_eps_mask&(1u<<b->ebi)))return NULL;
    p.presence=p.apn.presence=p.ipv4_address.presence=p.linked_eps_bearer_id.presence=1;
    p.apn.data=apn;p.apn.len=ogs_fqdn_build(apn,sess->session.name,strlen(sess->session.name));
    p.ipv4_address.data=&sess->paa.addr;p.ipv4_address.len=4;p.linked_eps_bearer_id.u8=b->ebi;
    p.pgw_s5_s8_ip_address_for_control_plane_or_pmip.presence=1;
    p.pgw_s5_s8_ip_address_for_control_plane_or_pmip.data=&sess->n26_home_c;p.pgw_s5_s8_ip_address_for_control_plane_or_pmip.len=9;
    ambr.uplink=htobe32(sess->session.ambr.uplink/1000);ambr.downlink=htobe32(sess->session.ambr.downlink/1000);
    p.aggregate_maximum_bit_rate.presence=1;p.aggregate_maximum_bit_rate.data=&ambr;p.aggregate_maximum_bit_rate.len=sizeof(ambr);
    for(i=5;i<16;i++) {
        ogs_gtp2_tlv_bearer_context_t *c;ogs_pkbuf_t *mapped=sess->n26_hr_mapped_context[i];
        unsigned index=i==b->ebi ? 0 : ++count;
        if(!(sess->n26_home_eps_mask&(1u<<i))) {if(mapped)return NULL;if(i!=b->ebi)count--;continue;}
        if(index>=OGS_MAX_NUM_OF_BEARER || !sess->n26_home_eps_qfi[i] || sess->n26_home_eps_qfi[i]>63 ||
            (qfis&(UINT64_C(1)<<sess->n26_home_eps_qfi[i])) ||
            !sess->n26_home_eps_up[i].ipv4 || sess->n26_home_eps_up[i].ipv6 || !sess->n26_home_eps_up[i].addr || !sess->n26_home_eps_up[i].teid ||
            sess->n26_home_eps_up[i].interface_type!=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U || !sess->n26_home_eps_qos[i].qci)return NULL;
        qfis|=UINT64_C(1)<<sess->n26_home_eps_qfi[i];c=&p.bearer_contexts[index];
        c->presence=c->eps_bearer_id.presence=c->s5_s8_u_pgw_f_teid.presence=1;c->eps_bearer_id.u8=i;
        c->s5_s8_u_pgw_f_teid.data=&sess->n26_home_eps_up[i];c->s5_s8_u_pgw_f_teid.len=9;
        c->bearer_level_qos.presence=1;ogs_gtp2_build_bearer_qos(&c->bearer_level_qos,&sess->n26_home_eps_qos[i],qos[i],sizeof(qos[i]));
        if(i!=b->ebi) {
            const uint8_t *raw;unsigned pos=4,j,parameters;bool got_qos=false;
            if(!mapped || mapped->len<4)return NULL;
            raw=mapped->data;parameters=raw[3]&15;
            if(raw[0]>>4!=i || raw[3]>>6!=1 || ((unsigned)raw[1]<<8)+raw[2]+3!=mapped->len)return NULL;
            for(j=0;j<parameters;j++) {
                unsigned kind,len;if(pos+2>mapped->len)return NULL;kind=raw[pos++];len=raw[pos++];
                if(!len || pos+len>mapped->len)return NULL;
                if(kind==1){if(raw[pos]!=sess->n26_home_eps_qos[i].qci)return NULL;got_qos=true;}
                if(kind==3){c->tft.presence=1;c->tft.data=(void *)(raw+pos);c->tft.len=len;}
                pos+=len;
            }
            if(pos!=mapped->len || !got_qos || !c->tft.presence)return NULL;
        }
    }
    return ogs_gtp2_n26_pack_pdn(&p);
}
